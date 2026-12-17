package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

const attachmentMaxBytes = 50 * 1024 * 1024

var imageExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".webp": true, ".svg": true, ".bmp": true,
}

func (cs *ConflServer) simplifyAttachment(att map[string]any) map[string]any {
	ext := nestedMap(att, "extensions")
	links := nestedMap(att, "_links")
	return map[string]any{
		"id":         asString(att["id"]),
		"title":      asString(att["title"]),
		"media_type": asString(ext["mediaType"]),
		"file_size":  ext["fileSize"],
		"comment":    asString(ext["comment"]),
		"download":   asString(links["download"]),
		"version":    nestedString(att, "version", "number"),
		"status":     asString(att["status"]),
	}
}

func (cs *ConflServer) listAttachments(contentID string, start, limit int, filename, mediaType string) (map[string]any, error) {
	q := url.Values{}
	q.Set("start", strconv.Itoa(start))
	q.Set("limit", strconv.Itoa(limit))
	q.Set("expand", "version")
	if filename != "" {
		q.Set("filename", filename)
	}
	if mediaType != "" {
		q.Set("mediaType", mediaType)
	}
	var out map[string]any
	path := fmt.Sprintf("/rest/api/content/%s/child/attachment", url.PathEscape(contentID))
	if err := cs.doJSON(http.MethodGet, path, q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (cs *ConflServer) confluenceGetAttachments(req guest.CallRequest) guest.CallToolResponse {
	contentID, ok := req.String("content_id")
	if !ok || contentID == "" {
		return guest.ErrorResult("content_id is required")
	}
	contentID = resolvePageID(contentID)
	start := req.Int("start", 0)
	limit := clampLimit(req.Int("limit", 50), 50, 1, 100)
	filename, _ := req.String("filename")
	mediaType, _ := req.String("media_type")

	raw, err := cs.listAttachments(contentID, start, limit, filename, mediaType)
	if err != nil {
		return jsonToolResult(map[string]any{"success": false, "error": err.Error()})
	}

	results := nestedSlice(raw, "results")
	attachments := make([]map[string]any, 0, len(results))
	for _, item := range results {
		if m, okItem := item.(map[string]any); okItem {
			attachments = append(attachments, cs.simplifyAttachment(m))
		}
	}
	return jsonToolResult(map[string]any{
		"success":     true,
		"content_id":  contentID,
		"size":        len(attachments),
		"start":       start,
		"limit":       limit,
		"attachments": attachments,
	})
}

func (cs *ConflServer) uploadAttachmentBytes(contentID, filename string, data []byte, comment string, minorEdit bool) (map[string]any, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		return nil, err
	}
	if _, writeErr := part.Write(data); writeErr != nil {
		return nil, writeErr
	}
	if comment != "" {
		_ = w.WriteField("comment", comment)
	}
	_ = w.WriteField("minorEdit", strconv.FormatBool(minorEdit))
	if closeErr := w.Close(); closeErr != nil {
		return nil, closeErr
	}

	path := fmt.Sprintf("/rest/api/content/%s/child/attachment", url.PathEscape(contentID))
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, cs.apiURL(path), &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Atlassian-Token", "nocheck")

	resp, err := cs.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upload failed: %s: %s", resp.Status, truncate(string(respBody), 500))
	}

	var out map[string]any
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (cs *ConflServer) confluenceUploadAttachment(req guest.CallRequest) guest.CallToolResponse {
	contentID, ok := req.String("content_id")
	if !ok || contentID == "" {
		return guest.ErrorResult("content_id is required")
	}
	contentID = resolvePageID(contentID)
	filePath, _ := req.String("file_path")
	contentB64, _ := req.String("content_base64")
	filename, _ := req.String("filename")
	comment, _ := req.String("comment")
	minorEdit := req.Bool("minor_edit", false)

	hasPath := strings.TrimSpace(filePath) != ""
	hasB64 := strings.TrimSpace(contentB64) != ""
	if hasPath == hasB64 {
		return guest.ErrorResult("Provide exactly one of 'file_path' or 'content_base64'.")
	}

	data, resolvedName, errResp := loadUploadPayload(hasPath, filePath, contentB64, filename)
	if errResp != nil {
		return *errResp
	}

	out, err := cs.uploadAttachmentBytes(contentID, resolvedName, data, comment, minorEdit)
	if err != nil {
		return jsonToolResult(map[string]any{"success": false, "error": err.Error()})
	}

	results := nestedSlice(out, "results")
	var att map[string]any
	if len(results) > 0 {
		att, _ = results[0].(map[string]any)
	}
	return jsonToolResult(map[string]any{
		"success":    true,
		"message":    "Attachment uploaded successfully",
		"content_id": contentID,
		"attachment": cs.simplifyAttachment(att),
	})
}

func loadUploadPayload(hasPath bool, filePath, contentB64, filename string) ([]byte, string, *guest.CallToolResponse) {
	if hasPath {
		data, err := os.ReadFile(filepath.Clean(filePath)) //nolint:gosec // G304: path is sandboxed by WASI preopened mounts
		if err != nil {
			r := guest.Errorf("failed to read file: %v", err)
			return nil, "", &r
		}
		return data, filepath.Base(filePath), nil
	}
	if strings.TrimSpace(filename) == "" {
		r := guest.ErrorResult("'filename' is required when using content_base64")
		return nil, "", &r
	}
	data, err := base64.StdEncoding.DecodeString(contentB64)
	if err != nil {
		r := guest.Errorf("invalid content_base64: %v", err)
		return nil, "", &r
	}
	return data, filename, nil
}

func (cs *ConflServer) confluenceUploadAttachments(req guest.CallRequest) guest.CallToolResponse {
	contentID, ok := req.String("content_id")
	if !ok || contentID == "" {
		return guest.ErrorResult("content_id is required")
	}
	filePaths, ok := req.String("file_paths")
	if !ok || strings.TrimSpace(filePaths) == "" {
		return guest.ErrorResult("file_paths is required")
	}
	contentID = resolvePageID(contentID)
	comment, _ := req.String("comment")
	minorEdit := req.Bool("minor_edit", false)

	parts := strings.Split(filePaths, ",")
	uploaded := make([]map[string]any, 0, len(parts))
	uploadErrs := make([]map[string]any, 0)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Clean(p)) //nolint:gosec // G304: path is sandboxed by WASI preopened mounts
		if err != nil {
			uploadErrs = append(uploadErrs, map[string]any{"file_path": p, "error": err.Error()})
			continue
		}
		out, err := cs.uploadAttachmentBytes(contentID, filepath.Base(p), data, comment, minorEdit)
		if err != nil {
			uploadErrs = append(uploadErrs, map[string]any{"file_path": p, "error": err.Error()})
			continue
		}
		results := nestedSlice(out, "results")
		var att map[string]any
		if len(results) > 0 {
			att, _ = results[0].(map[string]any)
		}
		uploaded = append(uploaded, cs.simplifyAttachment(att))
	}
	return jsonToolResult(map[string]any{
		"success":    len(uploadErrs) == 0,
		"content_id": contentID,
		"uploaded":   uploaded,
		"errors":     uploadErrs,
	})
}

func (cs *ConflServer) resolveDownloadURL(att map[string]any) string {
	attachmentID := asString(att["id"])
	download := nestedString(att, "_links", "download")
	containerID := nestedString(att, "container", "id")
	if containerID == "" {
		if _, after, found := strings.Cut(download, "download/attachments/"); found {
			if cid, _, hasSlash := strings.Cut(after, "/"); hasSlash && cid != "" {
				containerID = cid
			}
		}
	}
	if attachmentID != "" && containerID != "" {
		return fmt.Sprintf("/rest/api/content/%s/child/attachment/%s/download",
			url.PathEscape(containerID), url.PathEscape(attachmentID))
	}
	if download == "" {
		return ""
	}
	if strings.HasPrefix(download, "http") || strings.HasPrefix(download, "/") {
		return download
	}
	return "/" + download
}

func (cs *ConflServer) fetchAttachmentByID(attachmentID string) (map[string]any, error) {
	return cs.getContent(attachmentID, []string{"version", "container"}, 0, false)
}

func (cs *ConflServer) downloadAttachmentData(att map[string]any) ([]byte, string, error) {
	pathOrURL := cs.resolveDownloadURL(att)
	if pathOrURL == "" {
		return nil, "", fmt.Errorf("could not find download URL for attachment %s", asString(att["id"]))
	}
	if !strings.HasPrefix(pathOrURL, "http") {
		return cs.doRaw(http.MethodGet, pathOrURL, nil)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, pathOrURL, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := cs.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("download failed: %s", resp.Status)
	}
	return body, resp.Header.Get("Content-Type"), nil
}

func (cs *ConflServer) confluenceDownloadAttachment(req guest.CallRequest) guest.CallToolResponse {
	attachmentID, ok := req.String("attachment_id")
	if !ok || attachmentID == "" {
		return guest.ErrorResult("attachment_id is required")
	}

	att, err := cs.fetchAttachmentByID(attachmentID)
	if err != nil {
		return jsonToolResult(map[string]any{"success": false, "error": err.Error()})
	}

	filename := asString(att["title"])
	if filename == "" {
		filename = attachmentID
	}
	fileSize := 0
	if ext := nestedMap(att, "extensions"); ext != nil {
		fileSize = argIntFromMap(ext, "fileSize", 0)
	}
	if fileSize > attachmentMaxBytes {
		return jsonToolResult(map[string]any{
			"success":       false,
			"attachment_id": attachmentID,
			"filename":      filename,
			"file_size":     fileSize,
			"error": fmt.Sprintf(
				"Attachment '%s' is %d bytes which exceeds the 50 MB inline limit. Retrieve it directly from Confluence.",
				filename, fileSize,
			),
		})
	}

	data, contentType, err := cs.downloadAttachmentData(att)
	if err != nil {
		return jsonToolResult(map[string]any{"success": false, "error": err.Error()})
	}
	if len(data) > attachmentMaxBytes {
		return jsonToolResult(map[string]any{
			"success": false,
			"error":   "Downloaded attachment exceeds the 50 MB inline limit.",
		})
	}

	mimeType := nestedString(att, "extensions", "mediaType")
	if mimeType == "" {
		mimeType = contentType
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	payload := map[string]any{
		"success":       true,
		"attachment_id": attachmentID,
		"filename":      filename,
		"mime_type":     mimeType,
		"file_size":     len(data),
	}
	if !req.SupportsArtifactSink() {
		payload["content_base64"] = base64.StdEncoding.EncodeToString(data)
		return jsonToolResult(payload)
	}
	metaJSON, mErr := toJSONResult(payload)
	if mErr != nil {
		return guest.ErrorResult(mErr.Error())
	}
	art := guest.BinaryArtifact(filename, mimeType, data, map[string]string{
		"attachment_id": attachmentID,
	})
	return guest.TextResultWithArtifacts(metaJSON, art)
}

func (cs *ConflServer) confluenceDownloadContentAttachments(req guest.CallRequest) guest.CallToolResponse {
	return cs.downloadContentAttachmentsFiltered(req, false)
}

func (cs *ConflServer) confluenceGetPageImages(req guest.CallRequest) guest.CallToolResponse {
	return cs.downloadContentAttachmentsFiltered(req, true)
}

func (cs *ConflServer) downloadContentAttachmentsFiltered(req guest.CallRequest, imagesOnly bool) guest.CallToolResponse {
	contentID, ok := req.String("content_id")
	if !ok || contentID == "" {
		return guest.ErrorResult("content_id is required")
	}
	contentID = resolvePageID(contentID)

	raw, err := cs.listAttachments(contentID, 0, 100, "", "")
	if err != nil {
		return jsonToolResult(map[string]any{"success": false, "error": err.Error()})
	}

	downloaded := make([]map[string]any, 0)
	skipped := make([]map[string]any, 0)
	var artifacts []guest.Artifact

	for _, item := range nestedSlice(raw, "results") {
		att, okAtt := item.(map[string]any)
		if !okAtt || (imagesOnly && !isImageAttachment(att)) {
			continue
		}
		entry, art, skipEntry := cs.downloadOneContentAttachment(contentID, att, imagesOnly, req.SupportsArtifactSink())
		if skipEntry != nil {
			skipped = append(skipped, skipEntry)
			continue
		}
		downloaded = append(downloaded, entry)
		if art != nil {
			artifacts = append(artifacts, *art)
		}
	}

	listKey := "downloaded"
	if imagesOnly {
		listKey = "images"
	}
	metaJSON, mErr := toJSONResult(map[string]any{
		"success":    true,
		"content_id": contentID,
		listKey:      downloaded,
		"skipped":    skipped,
		"count":      len(downloaded),
	})
	if mErr != nil {
		return guest.ErrorResult(mErr.Error())
	}
	if !req.SupportsArtifactSink() || len(artifacts) == 0 {
		return guest.TextResult(metaJSON)
	}
	return guest.TextResultWithArtifacts(metaJSON, artifacts...)
}

func (cs *ConflServer) downloadOneContentAttachment(
	contentID string,
	att map[string]any,
	imagesOnly, artifactSink bool,
) (entry map[string]any, art *guest.Artifact, skip map[string]any) {
	id := asString(att["id"])
	filename := asString(att["title"])
	if filename == "" {
		filename = id
	}
	fileSize := 0
	if ext := nestedMap(att, "extensions"); ext != nil {
		fileSize = argIntFromMap(ext, "fileSize", 0)
	}
	if fileSize > attachmentMaxBytes {
		skipOut := map[string]any{
			"attachment_id": id,
			"filename":      filename,
			"reason":        "exceeds 50 MB limit",
		}
		if !imagesOnly {
			skipOut["file_size"] = fileSize
		}
		return nil, nil, skipOut
	}
	if nestedString(att, "container", "id") == "" {
		att["container"] = map[string]any{"id": contentID}
	}
	data, contentType, err := cs.downloadAttachmentData(att)
	if err != nil {
		return nil, nil, map[string]any{
			"attachment_id": id,
			"filename":      filename,
			"reason":        err.Error(),
		}
	}
	mimeType := resolveContentAttachmentMIME(att, contentType, filename, imagesOnly)
	entry = map[string]any{
		"attachment_id": id,
		"filename":      filename,
		"mime_type":     mimeType,
		"file_size":     len(data),
	}
	if !artifactSink {
		entry["content_base64"] = base64.StdEncoding.EncodeToString(data)
		return entry, nil, nil
	}
	binArt := guest.BinaryArtifact(filename, mimeType, data, map[string]string{
		"attachment_id": id,
		"content_id":    contentID,
	})
	return entry, &binArt, nil
}

func resolveContentAttachmentMIME(att map[string]any, contentType, filename string, imagesOnly bool) string {
	mimeType := nestedString(att, "extensions", "mediaType")
	if mimeType == "" || (imagesOnly && mimeType == "application/octet-stream") {
		mimeType = contentType
	}
	if imagesOnly && mimeType == "" {
		mimeType = "image/" + strings.TrimPrefix(filepath.Ext(filename), ".")
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	return mimeType
}

func (cs *ConflServer) confluenceDeleteAttachment(req guest.CallRequest) guest.CallToolResponse {
	attachmentID, ok := req.String("attachment_id")
	if !ok || attachmentID == "" {
		return guest.ErrorResult("attachment_id is required")
	}
	if err := cs.doJSON(http.MethodDelete, "/rest/api/content/"+url.PathEscape(attachmentID), nil, nil, nil); err != nil {
		return guest.Errorf("failed to delete attachment: %v", err)
	}
	return jsonToolResult(map[string]any{
		"message":       "Attachment deleted successfully",
		"attachment_id": attachmentID,
	})
}

func isImageAttachment(att map[string]any) bool {
	mediaType := strings.ToLower(nestedString(att, "extensions", "mediaType"))
	if strings.HasPrefix(mediaType, "image/") {
		return true
	}
	title := strings.ToLower(asString(att["title"]))
	return imageExts[filepath.Ext(title)]
}
