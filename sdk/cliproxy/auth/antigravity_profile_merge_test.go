package auth

import (
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

func antigravityProfileMapForTest(t *testing.T, profile antigravity.ClientProfile) map[string]any {
	t.Helper()
	encoded, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		t.Fatalf("marshal profile: %v", errMarshal)
	}
	var out map[string]any
	if errUnmarshal := json.Unmarshal(encoded, &out); errUnmarshal != nil {
		t.Fatalf("unmarshal profile: %v", errUnmarshal)
	}
	return out
}

func TestMergeExistingAuthMetadataPreservesAntigravityClientProfileIdentity(t *testing.T) {
	existingProfile, errExisting := antigravity.NewClientProfile("antigravity-demo.json", "demo@example.com", false, time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC))
	if errExisting != nil {
		t.Fatalf("NewClientProfile(existing) error = %v", errExisting)
	}
	freshProfile, errFresh := antigravity.NewClientProfile("antigravity-demo.json", "demo@example.com", true, time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC))
	if errFresh != nil {
		t.Fatalf("NewClientProfile(fresh) error = %v", errFresh)
	}
	if existingProfile.ProfileID == freshProfile.ProfileID || existingProfile.InstallationID == freshProfile.InstallationID {
		t.Fatal("test profiles unexpectedly share identity")
	}
	target := &Auth{
		ID:       "antigravity-demo.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"email":          "demo@example.com",
			"client_profile": antigravityProfileMapForTest(t, freshProfile),
		},
	}
	existingMap := map[string]any{
		"client_profile":        antigravityProfileMapForTest(t, existingProfile),
		"disabled":              true,
		"disabled_reason":       "TOS_VIOLATION",
		"tos_violation":         true,
		"tos_appeal_url":        "https://antigravity.google.com/appeal",
		"tos_appeal_url_text":   "Submit Appeal",
		"status_message":        "TOS_VIOLATION",
		"proxy_url":             "socks5://user:pass@proxy.example:1080",
		"refresh_token":         "old-refresh-token-must-not-copy",
		"operator_custom_field": "keep-me",
	}
	MergeExistingAuthMetadata(target, existingMap)

	merged, okProfile := antigravity.ProfileForMetadata(target.Metadata)
	if !okProfile {
		t.Fatalf("merged metadata has no valid client_profile: %#v", target.Metadata["client_profile"])
	}
	if merged.ProfileID != existingProfile.ProfileID ||
		merged.InstallationID != existingProfile.InstallationID ||
		merged.InstallationUUID != existingProfile.InstallationUUID ||
		merged.MachineID != existingProfile.MachineID ||
		merged.GeneratedAt != existingProfile.GeneratedAt {
		t.Fatalf("installation identity changed on merge: got %+v, existing %+v", merged, existingProfile)
	}
	if merged.CLIVersion != freshProfile.CLIVersion ||
		merged.CL != freshProfile.CL ||
		merged.PinnedReleaseSHA256 != freshProfile.PinnedReleaseSHA256 ||
		merged.OAuthClient != antigravity.OAuthClientUnified ||
		merged.UpdatedAt != freshProfile.UpdatedAt {
		t.Fatalf("release/oauth metadata was not refreshed from fresh login: got %+v, fresh %+v", merged, freshProfile)
	}
	if !target.Disabled || target.Status == StatusActive {
		t.Fatalf("target.Disabled = %v status=%q, want preserved disabled state", target.Disabled, target.Status)
	}
	for key, want := range map[string]any{
		"disabled_reason":       "TOS_VIOLATION",
		"tos_violation":         true,
		"tos_appeal_url":        "https://antigravity.google.com/appeal",
		"tos_appeal_url_text":   "Submit Appeal",
		"operator_custom_field": "keep-me",
	} {
		if got := target.Metadata[key]; got != want {
			t.Fatalf("target.Metadata[%q] = %#v, want %#v", key, got, want)
		}
	}
	if _, exists := target.Metadata["refresh_token"]; exists {
		t.Fatal("merge copied token payload key refresh_token from existing metadata")
	}
}

func TestMergeExistingAuthMetadataPreservesClientProfileWhenFreshProfileMalformed(t *testing.T) {
	existingProfile, errExisting := antigravity.NewClientProfile("antigravity-malformed.json", "malformed@example.com", false, time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC))
	if errExisting != nil {
		t.Fatalf("NewClientProfile(existing) error = %v", errExisting)
	}
	target := &Auth{
		ID:       "antigravity-malformed.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"email":          "malformed@example.com",
			"client_profile": "not-a-profile",
		},
	}
	existingMap := map[string]any{
		"client_profile": antigravityProfileMapForTest(t, existingProfile),
	}
	MergeExistingAuthMetadata(target, existingMap)
	merged, okProfile := antigravity.ProfileForMetadata(target.Metadata)
	if !okProfile {
		t.Fatalf("malformed fresh profile was not replaced by existing profile: %#v", target.Metadata["client_profile"])
	}
	if merged.ProfileID != existingProfile.ProfileID ||
		merged.InstallationID != existingProfile.InstallationID ||
		merged.InstallationUUID != existingProfile.InstallationUUID ||
		merged.MachineID != existingProfile.MachineID ||
		merged.GeneratedAt != existingProfile.GeneratedAt {
		t.Fatalf("installation identity changed: got %+v, want %+v", merged, existingProfile)
	}
}

func TestMergeExistingAuthMetadataPreservesPlatformTupleAcrossRelogin(t *testing.T) {
	existingProfile, errExisting := antigravity.NewClientProfileForPlatform(
		"antigravity-darwin.json", "darwin@example.com", true,
		antigravity.ApprovedCLIDarwinARM64Version, "darwin", "arm64",
		time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC))
	if errExisting != nil {
		t.Fatalf("existing platform profile: %v", errExisting)
	}
	freshProfile, errFresh := antigravity.NewClientProfile(
		"antigravity-darwin.json", "darwin@example.com", false,
		time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC))
	if errFresh != nil {
		t.Fatalf("fresh default profile: %v", errFresh)
	}
	if existingProfile.OSType == freshProfile.OSType {
		t.Fatal("test setup requires distinct platforms")
	}
	target := &Auth{
		ID:       "antigravity-darwin.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"email":          "darwin@example.com",
			"client_profile": antigravityProfileMapForTest(t, freshProfile),
		},
	}
	MergeExistingAuthMetadata(target, map[string]any{
		"client_profile": antigravityProfileMapForTest(t, existingProfile),
	})
	merged, okProfile := antigravity.ProfileForMetadata(target.Metadata)
	if !okProfile {
		t.Fatalf("merged metadata missing profile: %#v", target.Metadata["client_profile"])
	}
	if merged.ProfileID != existingProfile.ProfileID ||
		merged.InstallationID != existingProfile.InstallationID ||
		merged.InstallationUUID != existingProfile.InstallationUUID ||
		merged.GeneratedAt != existingProfile.GeneratedAt {
		t.Fatalf("re-login changed device identity: got %+v, existing %+v", merged, existingProfile)
	}
	if merged.CLIVersion != existingProfile.CLIVersion || merged.CL != existingProfile.CL ||
		merged.OSType != "darwin" || merged.Arch != "arm64" ||
		merged.PinnedReleaseSHA256 != existingProfile.PinnedReleaseSHA256 ||
		merged.UpdatedAt != existingProfile.UpdatedAt {
		t.Fatalf("re-login replaced platform tuple: got %+v, existing %+v", merged, existingProfile)
	}
	if merged.OAuthClient != freshProfile.OAuthClient {
		t.Fatalf("re-login did not refresh oauth_client: got %q, fresh %q", merged.OAuthClient, freshProfile.OAuthClient)
	}
}
