package abi

import (
	"errors"
	"fmt"
	"strings"
)

// MaxScopeLength caps the byte length of a concrete tool scope string.
const MaxScopeLength = 128

// ValidateScope checks that scope conforms to ^[a-z][a-z0-9_-]*(:[a-z][a-z0-9_-]*)?$
// and is at most MaxScopeLength bytes long.
func ValidateScope(scope string) error {
	if scope == "" {
		return errors.New("scope must not be empty")
	}
	if len(scope) > MaxScopeLength {
		return fmt.Errorf("scope %q exceeds max length of %d bytes", scope, MaxScopeLength)
	}
	res, action, hasColon := strings.Cut(scope, ":")
	if !hasColon {
		if !isValidScopeSegment(res) {
			return fmt.Errorf("invalid scope %q", scope)
		}
		return nil
	}
	if strings.Contains(action, ":") {
		return fmt.Errorf("invalid scope %q: at most one ':' is allowed", scope)
	}
	if !isValidScopeSegment(res) || !isValidScopeSegment(action) {
		return fmt.Errorf("invalid scope %q", scope)
	}
	return nil
}

func isValidScopeSegment(seg string) bool {
	if seg == "" {
		return false
	}
	if seg[0] < 'a' || seg[0] > 'z' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		ch := seg[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		if !isLower && !isDigit && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

// IsReadScope reports whether a concrete scope denotes a read-only operation.
func IsReadScope(scope string) bool {
	return scope == "read" || strings.HasSuffix(scope, ":read")
}

// IsWriteScope reports whether a concrete scope denotes a non-destructive write operation.
func IsWriteScope(scope string) bool {
	return scope == "write" || strings.HasSuffix(scope, ":write")
}

// IsDeleteScope reports whether a concrete scope denotes a destructive delete operation.
func IsDeleteScope(scope string) bool {
	return scope == "delete" || strings.HasSuffix(scope, ":delete")
}
