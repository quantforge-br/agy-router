package auth

import (
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestSetCredentialDisabledClearsResidualTOSStateAndVerification(t *testing.T) {
	verifiedAt := time.Now().UTC().Add(-time.Hour)
	auth := &coreauth.Auth{
		ID:                      "ag-tos-error-residual",
		Provider:                "antigravity",
		Status:                  coreauth.StatusError,
		Disabled:                false,
		StatusMessage:           "tos_violation",
		Unavailable:             true,
		InferenceVerified:       true,
		LastInferenceVerifiedAt: verifiedAt,
		LastError:               &coreauth.Error{HTTPStatus: 403, Code: "tos_violation", Message: "TOS_VIOLATION"},
		Metadata: map[string]any{
			"disabled_reason":                           "TOS_VIOLATION",
			"tos_violation":                             true,
			"tos_appeal_url":                            "https://example.invalid/appeal",
			"tos_appeal_url_text":                       "Appeal",
			coreauth.InferenceVerifiedMetadataKey:       true,
			coreauth.LastInferenceVerifiedAtMetadataKey: verifiedAt.Format(time.RFC3339Nano),
		},
	}
	SetCredentialDisabled(auth, false)
	if auth.Status != coreauth.StatusActive || auth.StatusMessage != "" || auth.Unavailable || auth.LastError != nil {
		t.Fatalf("residual TOS state not cleared: status=%q msg=%q unavailable=%v lastErr=%v", auth.Status, auth.StatusMessage, auth.Unavailable, auth.LastError)
	}
	if auth.InferenceVerified || !auth.LastInferenceVerifiedAt.IsZero() {
		t.Fatalf("verification not cleared: (%v, %v)", auth.InferenceVerified, auth.LastInferenceVerifiedAt)
	}
	for _, key := range []string{
		coreauth.InferenceVerifiedMetadataKey,
		coreauth.LastInferenceVerifiedAtMetadataKey,
		"disabled_reason",
		"tos_violation",
		"tos_appeal_url",
		"tos_appeal_url_text",
	} {
		if _, exists := auth.Metadata[key]; exists {
			t.Fatalf("metadata key %q survived re-enable: %+v", key, auth.Metadata)
		}
	}
}
