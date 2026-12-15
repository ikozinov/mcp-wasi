package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeAccountURL(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"myorg-my_account", "https://myorg-my-account.snowflakecomputing.com", false},
		{"xy12345.us-east-1", "https://xy12345.us-east-1.snowflakecomputing.com", false},
		{"acct.us-east-1.privatelink.snowflakecomputing.com/", "https://acct.us-east-1.privatelink.snowflakecomputing.com", false},
		{"acct.cn-northwest-1.snowflakecomputing.cn", "https://acct.cn-northwest-1.snowflakecomputing.cn", false},
		{"https://org-acct.snowflakecomputing.com/", "https://org-acct.snowflakecomputing.com", false},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", false},
		{"", "", true},
		{"https://org-acct.snowflakecomputing.com/api/v2", "", true},
		{"https://user:pass@org-acct.snowflakecomputing.com", "", true},
		{"https://org-acct.snowflakecomputing.com?a=1", "", true},
		{"bad account", "", true},
		{"bad/account", "", true},
	}

	for _, tc := range tests {
		got, err := normalizeAccountURL(tc.input)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeAccountURL(%q) = %q, want error", tc.input, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeAccountURL(%q) error = %v", tc.input, err)
			continue
		}
		if got != tc.want {
			t.Errorf("normalizeAccountURL(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

type headerCaptureTransport struct {
	base             http.RoundTripper
	guestAcceptEnc   string
	capturedHeaderOK bool
}

func (h *headerCaptureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !h.capturedHeaderOK {
		h.guestAcceptEnc = req.Header.Get("Accept-Encoding")
		h.capturedHeaderOK = true
	}
	return h.base.RoundTrip(req)
}

func TestClientExecute_Sync200AndPayloadPinning(t *testing.T) {
	var gotAuthType string
	var gotPayload map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthType = r.Header.Get(tokenTypeHeader)
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotPayload)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"statementHandle": "h-sync-1",
			"message": "Statement executed successfully.",
			"resultSetMetaData": {
				"numRows": 1,
				"format": "jsonv2",
				"rowType": [{"name": "ID", "type": "FIXED"}],
				"partitionInfo": [{"rowCount": 1}]
			},
			"data": [["42"]]
		}`))
	}))
	defer srv.Close()

	rt := &headerCaptureTransport{base: srv.Client().Transport}
	c, err := NewClient(Config{
		Account:    srv.URL,
		Warehouse:  "COMPUTE_WH",
		Database:   "DEFAULT_DB",
		Schema:     "PUBLIC",
		Role:       "ANALYST_RO",
		TimeoutSec: 30,
		MaxRows:    50,
	}, &http.Client{Transport: rt})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	res, err := c.Execute(context.Background(), ExecuteRequest{
		SQL:      "SELECT 42 AS ID",
		Database: "OVERRIDE_DB",
		Schema:   "ANALYTICS",
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if gotAuthType != tokenTypePAT {
		t.Fatalf("expected %s=%s, got %q", tokenTypeHeader, tokenTypePAT, gotAuthType)
	}
	if rt.guestAcceptEnc != "" {
		t.Fatalf("did not expect guest to set Accept-Encoding manually, got %q", rt.guestAcceptEnc)
	}
	if gotPayload["warehouse"] != "COMPUTE_WH" || gotPayload["role"] != "ANALYST_RO" {
		t.Fatalf("expected pinned warehouse/role in payload, got %#v", gotPayload)
	}
	if gotPayload["database"] != "OVERRIDE_DB" || gotPayload["schema"] != "ANALYTICS" {
		t.Fatalf("expected overridden database/schema in payload, got %#v", gotPayload)
	}
	params, _ := gotPayload["parameters"].(map[string]any)
	if params["MULTI_STATEMENT_COUNT"] != "1" {
		t.Fatalf("expected MULTI_STATEMENT_COUNT=1, got %#v", gotPayload["parameters"])
	}
	if res.StatementHandle != "h-sync-1" || len(res.Rows) != 1 || *res.Rows[0][0] != "42" {
		t.Fatalf("unexpected QueryResult: %+v", res)
	}
}

func TestClientExecute_Polling202AndCancelOnTimeout(t *testing.T) {
	t.Run("202 polls until 200 with backoff", func(t *testing.T) {
		var mu sync.Mutex
		pollCount := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/v2/statements":
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"statementHandle":"h-async-1"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/api/v2/statements/h-async-1":
				mu.Lock()
				pollCount++
				n := pollCount
				mu.Unlock()
				if n < 3 {
					w.WriteHeader(http.StatusAccepted)
					_, _ = w.Write([]byte(`{"statementHandle":"h-async-1"}`))
					return
				}
				_, _ = w.Write([]byte(`{
					"statementHandle": "h-async-1",
					"resultSetMetaData": {"numRows": 1, "rowType": [{"name": "OK", "type": "TEXT"}]},
					"data": [["done"]]
				}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := NewClient(Config{Account: srv.URL, TimeoutSec: 10}, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		var sleeps []time.Duration
		now := time.Unix(1700000000, 0)
		c.now = func() time.Time { return now }
		c.sleep = func(d time.Duration) {
			sleeps = append(sleeps, d)
			now = now.Add(d)
		}

		res, err := c.Execute(context.Background(), ExecuteRequest{SQL: "SELECT 'done'"})
		if err != nil {
			t.Fatalf("Execute failed: %v", err)
		}
		if len(res.Rows) != 1 || *res.Rows[0][0] != "done" {
			t.Fatalf("unexpected rows: %+v", res.Rows)
		}
		if len(sleeps) != 3 || sleeps[0] != 250*time.Millisecond || sleeps[1] != 500*time.Millisecond || sleeps[2] != 1*time.Second {
			t.Fatalf("unexpected backoff sleeps: %v", sleeps)
		}
	})

	t.Run("202 timeout triggers POST cancel", func(t *testing.T) {
		var mu sync.Mutex
		cancelled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/v2/statements":
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"statementHandle":"h-timeout-9"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/api/v2/statements/h-timeout-9":
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"statementHandle":"h-timeout-9"}`))
			case r.Method == http.MethodPost && r.URL.Path == "/api/v2/statements/h-timeout-9/cancel":
				mu.Lock()
				cancelled = true
				mu.Unlock()
				_, _ = w.Write([]byte(`{"statementHandle":"h-timeout-9","message":"Statement cancelled."}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := NewClient(Config{Account: srv.URL, TimeoutSec: 1}, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1700000000, 0)
		c.now = func() time.Time { return now }
		c.sleep = func(d time.Duration) { now = now.Add(d) }

		_, err = c.Execute(context.Background(), ExecuteRequest{SQL: "SELECT SYSTEM$WAIT(10)"})
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if !strings.Contains(err.Error(), "h-timeout-9") || !strings.Contains(err.Error(), "cancelled") {
			t.Fatalf("expected handle and cancelled status in error, got: %v", err)
		}
		mu.Lock()
		wasCancelled := cancelled
		mu.Unlock()
		if !wasCancelled {
			t.Fatal("expected POST /cancel to be called on timeout")
		}
	})
}

func TestClientExecute_MultiPartitionGzipAndMaxRows(t *testing.T) {
	var mu sync.Mutex
	var requestedPartitions []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/statements":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"statementHandle": "h-part-1",
				"resultSetMetaData": {
					"numRows": 5,
					"rowType": [{"name": "VAL", "type": "TEXT"}],
					"partitionInfo": [{"rowCount": 2}, {"rowCount": 2}, {"rowCount": 1}]
				},
				"data": [["r1"], ["r2"]]
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/statements/h-part-1":
			part := r.URL.Query().Get("partition")
			mu.Lock()
			requestedPartitions = append(requestedPartitions, part)
			mu.Unlock()

			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			if part == "1" {
				_, _ = gz.Write([]byte(`[["r3"], ["r4"]]`))
			} else {
				_, _ = gz.Write([]byte(`{"data":[["r5"]]}`))
			}
			_ = gz.Close()

			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzBuf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Disable automatic transport decompression so guest readMaybeGzip handles gzip directly.
	rawClient := &http.Client{
		Transport: &http.Transport{DisableCompression: true},
	}
	c, err := NewClient(Config{Account: srv.URL, TimeoutSec: 10, MaxRows: 3}, rawClient)
	if err != nil {
		t.Fatal(err)
	}

	res, err := c.Execute(context.Background(), ExecuteRequest{SQL: "SELECT val FROM big_table"})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(res.Rows) != 3 || *res.Rows[0][0] != "r1" || *res.Rows[2][0] != "r3" {
		t.Fatalf("unexpected rows: %+v", res.Rows)
	}
	if res.TotalRows != 5 || !res.Truncated {
		t.Fatalf("expected total=5 truncated=true, got total=%d truncated=%t", res.TotalRows, res.Truncated)
	}
	mu.Lock()
	parts := append([]string(nil), requestedPartitions...)
	mu.Unlock()
	if len(parts) != 1 || parts[0] != "1" {
		t.Fatalf("expected only partition=1 to be fetched before hitting max_rows=3, got: %v", parts)
	}
}

func TestClientExecute_HTTPErrorFormatting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"code":"002003","sqlState":"42S02","message":"Object does not exist","statementHandle":"h-err-1"}`))
	}))
	defer srv.Close()

	c, err := NewClient(Config{Account: srv.URL, TimeoutSec: 10}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Execute(context.Background(), ExecuteRequest{SQL: "SELECT * FROM missing"})
	if err == nil {
		t.Fatal("expected 422 error")
	}
	for _, want := range []string{"002003", "42S02", "h-err-1", "Object does not exist"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err.Error(), want)
		}
	}
}
