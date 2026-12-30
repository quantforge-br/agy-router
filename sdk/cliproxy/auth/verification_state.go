package auth

import (
	"strings"
	"time"
)

const (
	// InferenceVerifiedMetadataKey persists the Antigravity inference
	// verification marker in the credential file so selection gating survives
	// process restarts.
	InferenceVerifiedMetadataKey = "inference_verified"
	// LastInferenceVerifiedAtMetadataKey persists when the credential last
	// completed a real inference response.
	LastInferenceVerifiedAtMetadataKey = "last_inference_verified_at"
)

func isAntigravityVerificationAuth(auth *Auth) bool {
	return auth != nil && strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity")
}

// RestoreVerificationStateFromMetadata restores the runtime verification
// fields strictly from persisted credential metadata. Fresh registrations and
// loads clear any stale runtime verification when the marker is absent or
// false; runtime-only updates use merge paths instead of calling this helper.
func RestoreVerificationStateFromMetadata(auth *Auth) {
	if !isAntigravityVerificationAuth(auth) {
		return
	}
	auth.InferenceVerified = false
	auth.LastInferenceVerifiedAt = time.Time{}
	if len(auth.Metadata) == 0 {
		return
	}
	enabled, valid := ParseCredentialBool(auth.Metadata[InferenceVerifiedMetadataKey])
	if !valid || !enabled {
		return
	}
	auth.InferenceVerified = true
	if raw, ok := auth.Metadata[LastInferenceVerifiedAtMetadataKey].(string); ok {
		if parsed, errParse := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw)); errParse == nil {
			auth.LastInferenceVerifiedAt = parsed.UTC()
		}
	}
}

// SyncVerificationMetadata mirrors the runtime verification fields into
// credential metadata before persistence.
func SyncVerificationMetadata(auth *Auth) {
	if !isAntigravityVerificationAuth(auth) || auth.Metadata == nil {
		return
	}
	if auth.InferenceVerified {
		auth.Metadata[InferenceVerifiedMetadataKey] = true
		if auth.LastInferenceVerifiedAt.IsZero() {
			delete(auth.Metadata, LastInferenceVerifiedAtMetadataKey)
		} else {
			auth.Metadata[LastInferenceVerifiedAtMetadataKey] = auth.LastInferenceVerifiedAt.UTC().Format(time.RFC3339Nano)
		}
		return
	}
	delete(auth.Metadata, InferenceVerifiedMetadataKey)
	delete(auth.Metadata, LastInferenceVerifiedAtMetadataKey)
}
