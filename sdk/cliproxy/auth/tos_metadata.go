package auth

import "strings"

// IsTOSMetadataKey reports whether key is part of the persisted TOS
// suspension metadata that operator API mutations must not edit silently.
func IsTOSMetadataKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "disabled_reason", "tos_violation", "tos_appeal_url", "tos_appeal_url_text":
		return true
	default:
		return false
	}
}

// ClearAntigravityTOSViolationMetadata removes persisted TOS suspension markers.
func ClearAntigravityTOSViolationMetadata(auth *Auth) bool {
	return clearTOSViolationMetadata(auth)
}
