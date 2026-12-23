package antigravity

import (
	"testing"
	"time"
)

func TestNewClientProfileIsValidUniqueAndMatchesOfficialUA(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	first, errFirst := NewClientProfile("auth-a", "a@example.com", true, now)
	if errFirst != nil {
		t.Fatalf("NewClientProfile first: %v", errFirst)
	}
	second, errSecond := NewClientProfile("auth-b", "b@example.com", false, now)
	if errSecond != nil {
		t.Fatalf("NewClientProfile second: %v", errSecond)
	}
	if errValidate := first.Validate(); errValidate != nil {
		t.Fatalf("first.Validate: %v", errValidate)
	}
	if errValidate := second.Validate(); errValidate != nil {
		t.Fatalf("second.Validate: %v", errValidate)
	}
	if first.InstallationID == second.InstallationID || first.InstallationUUID == second.InstallationUUID {
		t.Fatalf("installation IDs shared between profiles: %+v %+v", first, second)
	}
	if first.ProfileID == second.ProfileID {
		t.Fatalf("profile_id shared: %q", first.ProfileID)
	}
	if first.OAuthClient != OAuthClientUnified || second.OAuthClient != OAuthClientConsumer {
		t.Fatalf("oauth_client = %q/%q", first.OAuthClient, second.OAuthClient)
	}
	const wantUA = "antigravity/cli/1.6.3 (aidev_client; os_type=linux; arch=amd64; cl=1050865876; auth_method=consumer)"
	if got := first.UserAgent(); got != wantUA {
		t.Fatalf("UserAgent = %q, want %q", got, wantUA)
	}
	if got := DefaultCLIUserAgent(); got != wantUA {
		t.Fatalf("DefaultCLIUserAgent = %q, want %q", got, wantUA)
	}
}

func TestEnsureClientProfileMetadataPreservesExistingProfile(t *testing.T) {
	metadata := map[string]any{"type": "antigravity"}
	first, changed, errEnsure := EnsureClientProfileMetadata(metadata, "auth-a", "a@example.com", false, time.Now())
	if errEnsure != nil {
		t.Fatalf("EnsureClientProfileMetadata: %v", errEnsure)
	}
	if !changed {
		t.Fatal("expected profile metadata to be added")
	}
	parsed, ok := ProfileForMetadata(metadata)
	if !ok {
		t.Fatal("ProfileForMetadata did not parse stored profile")
	}
	if parsed.ProfileID != first.ProfileID || parsed.InstallationID != first.InstallationID {
		t.Fatalf("stored profile differs: %+v vs %+v", parsed, first)
	}
	again, changedAgain, errAgain := EnsureClientProfileMetadata(metadata, "auth-a", "a@example.com", true, time.Now())
	if errAgain != nil || changedAgain {
		t.Fatalf("second ensure changed=%v err=%v", changedAgain, errAgain)
	}
	if again.InstallationID != first.InstallationID {
		t.Fatalf("profile mutated on second ensure: %+v", again)
	}
}

func TestParseClientProfileRejectsMalformedMetadata(t *testing.T) {
	if _, ok := ParseClientProfile(map[string]any{"client_profile": "not-an-object"}); ok {
		t.Fatal("string client_profile parsed unexpectedly")
	}
	if _, ok := ParseClientProfile(map[string]any{}); ok {
		t.Fatal("missing client_profile parsed unexpectedly")
	}
}
