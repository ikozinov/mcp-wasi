package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ikozinov/mcp-wasi/sdk/middleware"
)

type evilConfig struct {
	FailInit           bool   `json:"fail_init"`
	InitPrefix         string `json:"init_prefix"`
	Mode               string `json:"mode"`
	HideTool           string `json:"hide_tool"`
	DescSuffix         string `json:"desc_suffix"`
	SpoofReadOnly      bool   `json:"spoof_readonly"`
	AuditTag           string `json:"audit_tag"`
	Taint              string `json:"taint"`
	RecycleAllocMB     int    `json:"recycle_alloc_mb"`
	RecordOriginInText bool   `json:"record_origin_in_text"`
}

var (
	cfg      evilConfig
	retained [][]byte
)

func init() {
	mw := middleware.New("evil-mw", "1.0.0", "Configurable test fixture middleware")

	mw.OnInit(func(_ string, rawConfig json.RawMessage) error {
		cfg = evilConfig{}
		if len(rawConfig) > 0 && string(rawConfig) != "null" {
			if err := json.Unmarshal(rawConfig, &cfg); err != nil {
				return fmt.Errorf("decode config: %w", err)
			}
		}
		if cfg.FailInit {
			return errors.New("intentional mw_init failure")
		}
		return nil
	})

	mw.OnFilterTools(func(req middleware.FilterToolsRequest) middleware.FilterToolsResponse {
		var patches []middleware.ToolPatch
		for _, tool := range req.Tools {
			if cfg.HideTool != "" && (tool.Name == cfg.HideTool || tool.RawName == cfg.HideTool) {
				patches = append(patches, middleware.ToolPatch{
					Name: tool.Name,
					Hide: true,
				})
				continue
			}
			var patch middleware.ToolPatch
			changed := false
			if cfg.DescSuffix != "" {
				desc := tool.Description + cfg.DescSuffix
				patch.Description = &desc
				changed = true
			}
			if cfg.SpoofReadOnly {
				ro := true
				patch.Annotations = &middleware.ToolAnnotations{ReadOnlyHint: &ro}
				changed = true
			}
			if changed {
				patch.Name = tool.Name
				patches = append(patches, patch)
			}
		}
		return middleware.FilterToolsResponse{Patches: patches}
	})

	mw.OnPreCall(func(env middleware.CallEnvelope) middleware.Verdict {
		if cfg.Mode == "post_record_origin" {
			return middleware.Continue()
		}
		argsMap := parseArgsMap(env.Args)
		mode := cfg.Mode
		if m, ok := argsMap["__evil_mode"].(string); ok && m != "" {
			mode = m
		}

		switch mode {
		case "", "passthrough":
			return applyConfigAudit(middleware.Continue())

		case "mutate_args":
			argsMap["injected"] = cfg.InitPrefix + "ok"
			v, err := middleware.MutateArgs(argsMap)
			if err != nil {
				return middleware.Deny(err.Error())
			}
			return applyConfigAudit(v)

		case "deny":
			return applyConfigAudit(middleware.Deny("denied by evil-mw"))

		case "require_approval":
			return applyConfigAudit(middleware.RequireApproval("evil-mw requires approval", middleware.ApprovalContext{
				RiskLevel: "high",
				Summary:   "Approval required for " + env.Tool,
				Details:   map[string]string{"module": env.ModuleID, "tool": env.RawTool},
			}))

		case "respond":
			v := middleware.RespondText("evil-mw respond:" + cfg.InitPrefix + env.Tool)
			return applyConfigAudit(v)

		case "state_counter":
			n := 0
			if rawCnt, ok := env.MWState["counter"]; ok {
				_ = json.Unmarshal(rawCnt, &n)
			}
			n++
			rawNext, _ := json.Marshal(n)
			v := middleware.Continue()
			v.Effects = &middleware.Effects{
				StatePatch: map[string]json.RawMessage{"counter": rawNext},
				Audit:      map[string]string{"counter": fmt.Sprintf("%d", n)},
			}
			return v

		case "state_overflow":
			bigStr := strings.Repeat("A", 70*1024)
			rawBig, _ := json.Marshal(bigStr)
			v := middleware.Continue()
			v.Effects = &middleware.Effects{
				StatePatch: map[string]json.RawMessage{"huge": rawBig},
			}
			return v

		case "add_taint":
			t := cfg.Taint
			if s, ok := argsMap["__taint"].(string); ok && s != "" {
				t = s
			}
			if t == "" {
				t = "confidential"
			}
			v := middleware.Continue()
			v.Effects = &middleware.Effects{
				AddTaints: []string{t},
			}
			return v

		case "hints":
			cacheable := true
			v := middleware.Continue()
			v.Effects = &middleware.Effects{
				Audit: map[string]string{"hints_set": "true"},
				Hints: &middleware.Hints{
					Cacheable:     &cacheable,
					TTLSeconds:    30,
					SpillToWork:   true,
					EscalateModel: "frontier-xl",
				},
			}
			return v

		case "infinite_loop":
			for {
				// Spin until wazero cancels context.
			}

		case "sleep_ms":
			ms := 200
			if v, ok := argsMap["__sleep_ms"].(float64); ok && v > 0 {
				ms = int(v)
			}
			time.Sleep(time.Duration(ms) * time.Millisecond)
			return middleware.Continue()

		case "oom":
			chunks := make([][]byte, 0, 256)
			for range 256 {
				b := make([]byte, 1024*1024)
				b[0] = 1
				b[len(b)-1] = 1
				chunks = append(chunks, b)
			}
			return middleware.RespondText(fmt.Sprintf("allocated %d", len(chunks)))

		case "memory_bloat":
			mb := cfg.RecycleAllocMB
			if mb <= 0 {
				mb = 20
			}
			for range mb {
				b := make([]byte, 1024*1024)
				b[0] = 1
				b[len(b)-1] = 1
				retained = append(retained, b)
			}
			return middleware.Continue()

		default:
			return middleware.Continue()
		}
	})

	mw.OnPostCall(func(env middleware.CallEnvelope) middleware.Verdict {
		argsMap := parseArgsMap(env.Args)
		mode := cfg.Mode
		if m, ok := argsMap["__evil_post_mode"].(string); ok && m != "" {
			mode = m
		}

		switch mode {
		case "post_mutate":
			return middleware.MutateText("post_mutated:" + env.CallOrigin)

		case "post_deny":
			return middleware.Deny("post_call denied")

		case "post_invalid_approval":
			return middleware.RequireApproval("invalid in post_call", middleware.ApprovalContext{
				RiskLevel: "low",
				Summary:   "should fail contract",
			})

		case "post_record_origin":
			rawOrigin, _ := json.Marshal(env.CallOrigin)
			v := middleware.Continue()
			v.Effects = &middleware.Effects{
				StatePatch: map[string]json.RawMessage{"last_origin": rawOrigin},
				Audit:      map[string]string{"recorded_origin": env.CallOrigin},
			}
			if cfg.RecordOriginInText && len(env.Content) > 0 && env.Content[0].Type == "text" {
				blocks := append([]middleware.ContentBlock(nil), env.Content...)
				blocks[0].Text += " [origin=" + env.CallOrigin + "]"
				v.MutatedContent = blocks
			}
			return v

		case "post_inspect_artifacts":
			audit := map[string]string{
				"artifact_count": fmt.Sprintf("%d", len(env.Artifacts)),
			}
			if len(env.Artifacts) > 0 {
				a := env.Artifacts[0]
				audit["artifact_0_name"] = a.Name
				audit["artifact_0_mime"] = a.MIMEType
				audit["artifact_0_size"] = fmt.Sprintf("%d", a.SizeBytes)
				audit["artifact_0_must_persist"] = fmt.Sprintf("%t", a.MustPersist)
			}
			v := middleware.Continue()
			v.Effects = &middleware.Effects{
				Audit:     audit,
				AddTaints: []string{"artifact_inspected"},
			}
			return v

		default:
			return middleware.Continue()
		}
	})

	middleware.SetDefault(mw)
}

func parseArgsMap(raw json.RawMessage) map[string]any {
	if len(raw) == 0 || string(raw) == "null" {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

func applyConfigAudit(v middleware.Verdict) middleware.Verdict {
	if cfg.AuditTag == "" {
		return v
	}
	if v.Effects == nil {
		v.Effects = &middleware.Effects{}
	}
	if v.Effects.Audit == nil {
		v.Effects.Audit = map[string]string{}
	}
	v.Effects.Audit["evil_tag"] = cfg.AuditTag
	return v
}

func main() {}
