package antigravity

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SandboxAccountRefHeader binds an authenticated native-ingress request to
// one sandbox account reference produced by SandboxAccountRef.
const SandboxAccountRefHeader = "X-Agy-Account-Ref"

// SandboxAccountRef returns the stable, non-secret identifier that binds one
// local per-account agy sandbox to a router credential. It is derived from the
// credential ID only; the original ID (which may contain an email address) is
// never exposed to the sandbox.
func SandboxAccountRef(accountID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(accountID)))
	return hex.EncodeToString(sum[:6])
}

// ValidSandboxAccountRef reports whether ref has the 12-hex-character shape
// produced by SandboxAccountRef.
func ValidSandboxAccountRef(ref string) bool {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if len(ref) != 12 {
		return false
	}
	for _, r := range ref {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
