package engine

import "github.com/ikozinov/mcp-wasi/pkg/abi"

// DeriveAnnotations computes safety-clamped ToolAnnotations from a tool's
// declared annotations and its host-granted effective scopes (REQ-006).
func DeriveAnnotations(tool abi.ToolSpec, effectiveScopes []string) *abi.ToolAnnotations {
	allRead := len(effectiveScopes) > 0
	anyDelete := false
	for _, s := range effectiveScopes {
		if !abi.IsReadScope(s) {
			allRead = false
		}
		if abi.IsDeleteScope(s) {
			anyDelete = true
		}
	}

	readOnly := allRead
	if tool.Annotations != nil && tool.Annotations.ReadOnlyHint != nil && !*tool.Annotations.ReadOnlyHint {
		readOnly = false
	}

	destructive := false
	switch {
	case allRead:
		destructive = false
	case anyDelete:
		destructive = true
	case tool.Annotations != nil && tool.Annotations.DestructiveHint != nil:
		destructive = *tool.Annotations.DestructiveHint
	}

	ann := &abi.ToolAnnotations{
		ReadOnlyHint:    new(readOnly),
		DestructiveHint: new(destructive),
	}
	if tool.Annotations != nil {
		ann.Title = tool.Annotations.Title
		if tool.Annotations.IdempotentHint != nil {
			ann.IdempotentHint = new(*tool.Annotations.IdempotentHint)
		}
		if tool.Annotations.OpenWorldHint != nil {
			ann.OpenWorldHint = new(*tool.Annotations.OpenWorldHint)
		}
	}
	return ann
}

// MergeClampedAnnotations merges a middleware-supplied annotation patch onto orig
// while enforcing monotonic safety clamping so ReadOnlyHint=false and
// DestructiveHint=true cannot be weakened.
func MergeClampedAnnotations(orig, patched *abi.ToolAnnotations) *abi.ToolAnnotations {
	if patched == nil {
		return cloneAnnotations(orig)
	}
	merged := cloneAnnotations(patched)
	if orig != nil && orig.ReadOnlyHint != nil && !*orig.ReadOnlyHint {
		merged.ReadOnlyHint = new(false)
	}
	if orig != nil && orig.DestructiveHint != nil && *orig.DestructiveHint {
		merged.DestructiveHint = new(true)
	}
	return merged
}

func cloneAnnotations(in *abi.ToolAnnotations) *abi.ToolAnnotations {
	if in == nil {
		return nil
	}
	out := &abi.ToolAnnotations{
		Title: in.Title,
	}
	if in.ReadOnlyHint != nil {
		out.ReadOnlyHint = new(*in.ReadOnlyHint)
	}
	if in.DestructiveHint != nil {
		out.DestructiveHint = new(*in.DestructiveHint)
	}
	if in.IdempotentHint != nil {
		out.IdempotentHint = new(*in.IdempotentHint)
	}
	if in.OpenWorldHint != nil {
		out.OpenWorldHint = new(*in.OpenWorldHint)
	}
	return out
}
