package main

import (
	"errors"
	"sync"

	"github.com/ikozinov/mcp-wasi/sdk/guest"
)

type conflHolder struct {
	mu     sync.RWMutex
	server *ConflServer
}

func (h *conflHolder) withServer(fn func(*ConflServer) guest.CallToolResponse) guest.ToolHandler {
	return func(req guest.CallRequest) guest.CallToolResponse {
		h.mu.RLock()
		cs := h.server
		h.mu.RUnlock()
		if cs == nil {
			return guest.ErrorResult("confl-mcp is not initialized")
		}
		return fn(cs)
	}
}

func (h *conflHolder) wrap(method func(*ConflServer, guest.CallRequest) guest.CallToolResponse) guest.ToolHandler {
	return func(req guest.CallRequest) guest.CallToolResponse {
		return h.withServer(func(cs *ConflServer) guest.CallToolResponse {
			return method(cs, req)
		})(req)
	}
}

func init() {
	holder := &conflHolder{}
	s := guest.NewServer("confl-mcp", "1.0.0")

	s.OnInit(func(cfg map[string]string) error {
		conflURL := cfg["CONFLUENCE_URL"]
		if conflURL == "" {
			return errors.New("CONFLUENCE_URL config is required")
		}
		cs, err := NewConflServer(&Configuration{
			URL:          conflURL,
			SpacesFilter: cfg["CONFLUENCE_SPACES_FILTER"],
		})
		if err != nil {
			return err
		}
		holder.mu.Lock()
		holder.server = cs
		holder.mu.Unlock()
		guest.Log(guest.LogInfo, "confl-mcp initialized for "+conflURL)
		return nil
	})

	registerConflTools(s, holder)
	guest.SetDefault(s)
}

func registerConflTools(s *guest.Server, h *conflHolder) {
	registerPageTools(s, h)
	registerCommentTools(s, h)
	registerAttachmentTools(s, h)
}

func registerPageTools(s *guest.Server, h *conflHolder) {
	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_page",
		Description: "Get content of a specific Confluence page by its ID, or by its title and space key",
		Scopes:      []string{"pages:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id":             guest.StringProp("Confluence page ID, full page URL, or numeric ID"),
			"title":               guest.StringProp("Exact page title (use with space_key)"),
			"space_key":           guest.StringProp("Space key (use with title)"),
			"include_metadata":    guest.StringProp("Include metadata (true/false), default true"),
			"convert_to_markdown": guest.StringProp("Convert body to markdown (true/false), default true"),
		}),
	}, h.wrap((*ConflServer).confluenceGetPage))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_page_history",
		Description: "Get a historical version of a specific Confluence page",
		Scopes:      []string{"pages:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id":             guest.StringProp("Confluence page ID", true),
			"version":             guest.StringProp("Version number (>= 1)", true),
			"convert_to_markdown": guest.StringProp("Convert body to markdown (true/false), default true"),
		}),
	}, h.wrap((*ConflServer).confluenceGetPageHistory))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_page_diff",
		Description: "Get a unified diff between two versions of a Confluence page",
		Scopes:      []string{"pages:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id":      guest.StringProp("Confluence page ID", true),
			"from_version": guest.StringProp("Source version number", true),
			"to_version":   guest.StringProp("Target version number", true),
		}),
	}, h.wrap((*ConflServer).confluenceGetPageDiff))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_search",
		Description: "Search Confluence content using simple terms or CQL",
		Scopes:      []string{"pages:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"query":         guest.StringProp("Simple text or CQL query", true),
			"limit":         guest.StringProp("Maximum number of results (1-50), default 10"),
			"spaces_filter": guest.StringProp("Optional comma-separated space keys to filter results"),
		}),
	}, h.wrap((*ConflServer).confluenceSearch))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_search_user",
		Description: "Search Confluence users using CQL",
		Scopes:      []string{"users:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"query":      guest.StringProp("Simple name or user CQL query", true),
			"limit":      guest.StringProp("Maximum number of results (1-50), default 10"),
			"group_name": guest.StringProp("Ignored on Cloud; kept for API compatibility"),
		}),
	}, h.wrap((*ConflServer).confluenceSearchUser))
}

func registerCommentTools(s *guest.Server, h *conflHolder) {
	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_comments",
		Description: "Get comments for a specific Confluence page",
		Scopes:      []string{"comments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id": guest.StringProp("Confluence page ID", true),
		}),
	}, h.wrap((*ConflServer).confluenceGetComments))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_add_comment",
		Description: "Add a comment to a Confluence page (Markdown body)",
		Scopes:      []string{"comments:write"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id": guest.StringProp("Page ID", true),
			"body":    guest.StringProp("Comment content in Markdown", true),
		}),
	}, h.wrap((*ConflServer).confluenceAddComment))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_reply_to_comment",
		Description: "Reply to an existing comment thread",
		Scopes:      []string{"comments:write"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"comment_id": guest.StringProp("Parent comment ID", true),
			"body":       guest.StringProp("Reply content in Markdown", true),
		}),
	}, h.wrap((*ConflServer).confluenceReplyToComment))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_inline_comments",
		Description: "Get all inline comments for a Confluence page",
		Scopes:      []string{"comments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id": guest.StringProp("Page ID", true),
		}),
	}, h.wrap((*ConflServer).confluenceGetInlineComments))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_add_inline_comment",
		Description: "Add an inline comment anchored to a text selection",
		Scopes:      []string{"comments:write"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"page_id":                    guest.StringProp("Page ID", true),
			"body":                       guest.StringProp("Comment content in Markdown", true),
			"text_selection":             guest.StringProp("Exact text to anchor the comment to", true),
			"text_selection_match_count": guest.StringProp("Total occurrences of the text, default 1"),
			"text_selection_match_index": guest.StringProp("Zero-based occurrence index, default 0"),
		}),
	}, h.wrap((*ConflServer).confluenceAddInlineComment))
}

func registerAttachmentTools(s *guest.Server, h *conflHolder) {
	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_attachments",
		Description: "List attachments for a Confluence page or blog post",
		Scopes:      []string{"attachments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"content_id": guest.StringProp("Page or blog post ID", true),
			"start":      guest.StringProp("Pagination start index, default 0"),
			"limit":      guest.StringProp("Max results (1-100), default 50"),
			"filename":   guest.StringProp("Optional exact filename filter"),
			"media_type": guest.StringProp("Optional MIME type filter"),
		}),
	}, h.wrap((*ConflServer).confluenceGetAttachments))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_upload_attachment",
		Description: "Upload an attachment to Confluence content (file_path or content_base64)",
		Scopes:      []string{"attachments:write"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"content_id":     guest.StringProp("Page or blog post ID", true),
			"file_path":      guest.StringProp("Server-readable file path (under /uploads mount)"),
			"content_base64": guest.StringProp("Base64-encoded file content"),
			"filename":       guest.StringProp("Required with content_base64"),
			"comment":        guest.StringProp("Optional attachment comment"),
			"minor_edit":     guest.StringProp("Minor edit flag (true/false), default false"),
		}),
	}, h.wrap((*ConflServer).confluenceUploadAttachment))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_upload_attachments",
		Description: "Upload multiple attachments from comma-separated file paths",
		Scopes:      []string{"attachments:write"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"content_id": guest.StringProp("Page or blog post ID", true),
			"file_paths": guest.StringProp("Comma-separated file paths", true),
			"comment":    guest.StringProp("Optional comment for all uploads"),
			"minor_edit": guest.StringProp("Minor edit flag (true/false), default false"),
		}),
	}, h.wrap((*ConflServer).confluenceUploadAttachments))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_download_attachment",
		Description: "Download an attachment as base64 JSON (max 50 MB)",
		Scopes:      []string{"attachments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"attachment_id": guest.StringProp("Attachment ID (e.g. att123)", true),
		}),
	}, h.wrap((*ConflServer).confluenceDownloadAttachment))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_download_content_attachments",
		Description: "Download all attachments for content as base64 JSON (skips files > 50 MB)",
		Scopes:      []string{"attachments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"content_id": guest.StringProp("Page or blog post ID", true),
		}),
	}, h.wrap((*ConflServer).confluenceDownloadContentAttachments))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_delete_attachment",
		Description: "Permanently delete an attachment and all its versions",
		Scopes:      []string{"attachments:delete"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"attachment_id": guest.StringProp("Attachment ID", true),
		}),
	}, h.wrap((*ConflServer).confluenceDeleteAttachment))

	s.AddTool(guest.ToolSpec{
		Name:        "confluence_get_page_images",
		Description: "Get image attachments for a page as base64 JSON (skips files > 50 MB)",
		Scopes:      []string{"attachments:read"},
		InputSchema: guest.ObjectSchema(map[string]guest.PropertySchema{
			"content_id": guest.StringProp("Page or blog post ID", true),
		}),
	}, h.wrap((*ConflServer).confluenceGetPageImages))
}

func main() {}
