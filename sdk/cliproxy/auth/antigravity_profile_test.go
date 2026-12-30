package auth

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

type profileTestStore struct {
	mu    sync.Mutex
	saved map[string]*Auth
	saves int
}

func (s *profileTestStore) List(context.Context) ([]*Auth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Auth, 0, len(s.saved))
	for _, auth := range s.saved {
		out = append(out, auth.Clone())
	}
	return out, nil
}

func (s *profileTestStore) Save(_ context.Context, auth *Auth) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saved == nil {
		s.saved = make(map[string]*Auth)
	}
	s.saved[auth.ID] = auth.Clone()
	s.saves++
	return auth.ID, nil
}

func (s *profileTestStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.saved, id)
	return nil
}

func TestBackfillAntigravityProfilesCreatesUniqueStableProfiles(t *testing.T) {
	store := &profileTestStore{}
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	now := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	makeAuth := func(id, oauthClient string) *Auth {
		metadata := map[string]any{
			"type":          "antigravity",
			"email":         id + "@example.com",
			"access_token":  "token-" + id,
			"refresh_token": "refresh-" + id,
			"expired":       now,
			"project_id":    "aicode-consumers",
		}
		if oauthClient != "" {
			metadata["oauth_client"] = oauthClient
		}
		return &Auth{
			ID:       id,
			Provider: "antigravity",
			FileName: id + ".json",
			Status:   StatusActive,
			Metadata: metadata,
			Attributes: map[string]string{
				AttributePath: "/tmp/" + id + ".json",
			},
		}
	}
	first := makeAuth("ag-legacy", "")
	second := makeAuth("ag-unified", antigravity.OAuthClientUnified)
	for _, auth := range []*Auth{first, second} {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register %s: %v", auth.ID, errRegister)
		}
	}

	updated, ids, errBackfill := manager.BackfillAntigravityProfiles(context.Background())
	if errBackfill != nil {
		t.Fatalf("BackfillAntigravityProfiles: %v", errBackfill)
	}
	if updated != 2 || len(ids) != 2 {
		t.Fatalf("updated=%d ids=%v, want 2", updated, ids)
	}
	listAfterBackfill := manager.List()
	profilesByID := make(map[string]antigravity.ClientProfile, len(listAfterBackfill))
	for _, item := range listAfterBackfill {
		profile, okProfile := antigravity.ProfileForMetadata(item.Metadata)
		if !okProfile {
			t.Fatalf("profile missing after backfill for %s", item.ID)
		}
		profilesByID[item.ID] = profile
	}
	profileLegacy, okLegacy := profilesByID["ag-legacy"]
	profileUnified, okUnified := profilesByID["ag-unified"]
	if !okLegacy || !okUnified {
		t.Fatalf("profiles missing after backfill")
	}
	if profileLegacy.InstallationID == profileUnified.InstallationID ||
		profileLegacy.InstallationUUID == profileUnified.InstallationUUID ||
		profileLegacy.ProfileID == profileUnified.ProfileID {
		t.Fatalf("profiles are not unique: %+v vs %+v", profileLegacy, profileUnified)
	}
	if profileLegacy.OAuthClient != antigravity.OAuthClientConsumer {
		t.Fatalf("legacy oauth_client=%q", profileLegacy.OAuthClient)
	}
	if profileUnified.OAuthClient != antigravity.OAuthClientUnified {
		t.Fatalf("unified oauth_client=%q", profileUnified.OAuthClient)
	}
	if store.saves < 2 {
		t.Fatalf("store saves=%d, want >=2", store.saves)
	}

	// A second backfill must be a no-op and preserve every profile field.
	updatedAgain, idsAgain, errAgain := manager.BackfillAntigravityProfiles(context.Background())
	if errAgain != nil || updatedAgain != 0 || len(idsAgain) != 0 {
		t.Fatalf("second backfill updated=%d ids=%v err=%v", updatedAgain, idsAgain, errAgain)
	}
	for _, auth := range manager.List() {
		profile, okProfile := antigravity.ProfileForMetadata(auth.Metadata)
		if !okProfile {
			t.Fatalf("profile lost after second backfill for %s", auth.ID)
		}
		if auth.ID == "ag-legacy" && (profile.InstallationID != profileLegacy.InstallationID || profile.ProfileID != profileLegacy.ProfileID) {
			t.Fatalf("legacy profile mutated on second backfill: %+v", profile)
		}
	}
}

func TestAntigravityUserAgentOverrideUsesClientProfile(t *testing.T) {
	profile, errProfile := antigravity.NewClientProfile("ag-profile", "ag@example.com", false, time.Now())
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	metadata := map[string]any{"client_profile": profile}
	auth := &Auth{ID: "ag-profile", Provider: "antigravity", Metadata: metadata}
	if got, want := AntigravityUserAgentOverride(auth, ""), profile.UserAgent(); got != want {
		t.Fatalf("UserAgentOverride = %q, want %q", got, want)
	}
	auth.Attributes = map[string]string{"user_agent": "antigravity/custom/9.9 (aidev_client)"}
	if got := AntigravityUserAgentOverride(auth, ""); got != "antigravity/custom/9.9 (aidev_client)" {
		t.Fatalf("explicit user_agent override = %q", got)
	}
	for _, tc := range []struct {
		name    string
		version string
		osType  string
		arch    string
		wantUA  string
	}{
		{
			name: "darwin_arm64", version: antigravity.ApprovedCLIDarwinARM64Version,
			osType: "darwin", arch: "arm64",
			wantUA: "antigravity/cli/1.6.6 (aidev_client; os_type=darwin; arch=arm64; cl=1054886655; auth_method=consumer)",
		},
		{
			name: "windows_amd64", version: antigravity.ApprovedCLIWindowsAMD64Version,
			osType: "windows", arch: "amd64",
			wantUA: "antigravity/cli/1.6.6 (aidev_client; os_type=windows; arch=amd64; cl=1054886655; auth_method=consumer)",
		},
	} {
		platformProfile, errProfile := antigravity.NewClientProfileForPlatform(
			"ag-"+tc.name, "ag-"+tc.name+"@example.com", true, tc.version, tc.osType, tc.arch, time.Now())
		if errProfile != nil {
			t.Fatalf("%s profile: %v", tc.name, errProfile)
		}
		platformAuth := &Auth{ID: "ag-" + tc.name, Provider: "antigravity",
			Metadata: map[string]any{"client_profile": platformProfile}}
		if got := AntigravityUserAgentOverride(platformAuth, ""); got != tc.wantUA {
			t.Fatalf("%s UserAgentOverride = %q, want %q", tc.name, got, tc.wantUA)
		}
	}
}

func TestBackfillAntigravityProfilesReconcilesBothOAuthDirections(t *testing.T) {
	store := &profileTestStore{}
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	now := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	profile, errProfile := antigravity.NewClientProfile("ag-both", "ag-both@example.com", false, time.Now())
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	profile.OAuthClient = antigravity.OAuthClientConsumer
	metadata := map[string]any{
		"type":           "antigravity",
		"email":          "ag-both@example.com",
		"access_token":   "token",
		"refresh_token":  "refresh",
		"expired":        now,
		"oauth_client":   antigravity.OAuthClientUnified,
		"client_profile": profile,
	}
	auth := &Auth{
		ID:         "ag-both",
		Provider:   "antigravity",
		FileName:   "ag-both.json",
		Status:     StatusActive,
		Metadata:   metadata,
		Attributes: map[string]string{AttributePath: "/tmp/ag-both.json"},
	}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	updated, ids, errBackfill := manager.BackfillAntigravityProfiles(context.Background())
	if errBackfill != nil || updated != 1 || len(ids) != 1 || ids[0] != "ag-both" {
		t.Fatalf("consumer->unified backfill updated=%d ids=%v err=%v", updated, ids, errBackfill)
	}
	after, ok := antigravity.ProfileForMetadata(manager.List()[0].Metadata)
	if !ok || after.OAuthClient != antigravity.OAuthClientUnified {
		t.Fatalf("profile was not reconciled to unified: %+v", after)
	}
	if after.InstallationID != profile.InstallationID || after.InstallationUUID != profile.InstallationUUID || after.ProfileID != profile.ProfileID {
		t.Fatalf("reconcile changed installation identity: %+v vs %+v", after, profile)
	}

	// Switching the credential back to legacy consumer must reconcile in the
	// opposite direction while preserving installation identity.
	modified, committed, errModify := manager.Modify(context.Background(), "ag-both", auth.RegistrationEpoch, func(current *Auth) error {
		if current.Metadata == nil {
			current.Metadata = map[string]any{}
		}
		current.Metadata["oauth_client"] = antigravity.OAuthClientConsumer
		return nil
	})
	if errModify != nil || !committed || modified == nil {
		t.Fatalf("modify to consumer err=%v committed=%v", errModify, committed)
	}
	updated, ids, errBackfill = manager.BackfillAntigravityProfiles(context.Background())
	if errBackfill != nil || updated != 1 || len(ids) != 1 || ids[0] != "ag-both" {
		t.Fatalf("unified->consumer backfill updated=%d ids=%v err=%v", updated, ids, errBackfill)
	}
	finalProfile, ok := antigravity.ProfileForMetadata(manager.List()[0].Metadata)
	if !ok || finalProfile.OAuthClient != antigravity.OAuthClientConsumer {
		t.Fatalf("profile was not reconciled to consumer: %+v", finalProfile)
	}
	if finalProfile.InstallationID != profile.InstallationID || finalProfile.ProfileID != profile.ProfileID {
		t.Fatalf("reverse reconcile changed installation identity: %+v vs %+v", finalProfile, profile)
	}
}

func TestBackfillAntigravityProfilesConcurrentDoesNotOverwrite(t *testing.T) {
	store := &profileTestStore{}
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	now := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	auth := &Auth{
		ID:       "ag-race",
		Provider: "antigravity",
		FileName: "ag-race.json",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "antigravity",
			"email":         "ag-race@example.com",
			"access_token":  "token",
			"refresh_token": "refresh",
			"expired":       now,
		},
		Attributes: map[string]string{AttributePath: "/tmp/ag-race.json"},
	}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, errBackfill := manager.BackfillAntigravityProfiles(context.Background()); errBackfill != nil {
				errs <- errBackfill
			}
		}()
	}
	wg.Wait()
	close(errs)
	for errBackfill := range errs {
		t.Fatalf("concurrent backfill: %v", errBackfill)
	}
	first, ok := antigravity.ProfileForMetadata(manager.List()[0].Metadata)
	if !ok {
		t.Fatal("profile missing after concurrent backfill")
	}
	updated, ids, errAgain := manager.BackfillAntigravityProfiles(context.Background())
	if errAgain != nil || updated != 0 || len(ids) != 0 {
		t.Fatalf("follow-up backfill updated=%d ids=%v err=%v", updated, ids, errAgain)
	}
	finalProfile, ok := antigravity.ProfileForMetadata(manager.List()[0].Metadata)
	if !ok || finalProfile.InstallationID != first.InstallationID || finalProfile.ProfileID != first.ProfileID {
		t.Fatalf("profile changed after concurrent backfill: %+v vs %+v", finalProfile, first)
	}
}

func TestMigrateAntigravityProfilesMovesOnlyListedAccounts(t *testing.T) {
	store := &profileTestStore{}
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	ctx := context.Background()
	original := make(map[string]antigravity.ClientProfile)
	for _, id := range []string{"ag-canary", "ag-waiting"} {
		profile, errProfile := antigravity.NewClientProfile(id, id+"@example.com", true, time.Now())
		if errProfile != nil {
			t.Fatal(errProfile)
		}
		profile, errProfile = profile.WithRelease(antigravity.PreviousApprovedCLIVersion, time.Now())
		if errProfile != nil {
			t.Fatal(errProfile)
		}
		original[id] = profile
		if _, errRegister := manager.Register(ctx, &Auth{
			ID: id, Provider: "antigravity", FileName: id + ".json", Status: StatusActive,
			Attributes: map[string]string{AttributePath: "/tmp/" + id + ".json"},
			Metadata: map[string]any{
				"type": "antigravity", "email": id + "@example.com", "access_token": "token", "refresh_token": "refresh",
				"oauth_client": antigravity.OAuthClientUnified, "client_profile": profile,
			},
		}); errRegister != nil {
			t.Fatal(errRegister)
		}
	}
	if _, errRegister := manager.Register(ctx, &Auth{ID: "other", Provider: "gemini", FileName: "other.json", Status: StatusActive}); errRegister != nil {
		t.Fatal(errRegister)
	}
	profileOf := func(id string) antigravity.ClientProfile {
		t.Helper()
		auth, okAuth := manager.GetByID(id)
		if !okAuth {
			t.Fatalf("auth %s missing", id)
		}
		profile, okProfile := antigravity.ProfileForMetadata(auth.Metadata)
		if !okProfile {
			t.Fatalf("auth %s has no valid profile", id)
		}
		return profile
	}

	// Startup backfill must leave accounts on the previous release untouched.
	if updated, ids, errBackfill := manager.BackfillAntigravityProfiles(ctx); errBackfill != nil || updated != 0 {
		t.Fatalf("backfill rewrote previous-release profiles: updated=%d ids=%v err=%v", updated, ids, errBackfill)
	}

	result := manager.MigrateAntigravityProfiles(ctx, []string{"ag-canary", "ag-canary", "other", "missing"}, antigravity.ApprovedCLIVersion)
	if len(result.Updated) != 1 || result.Updated[0] != "ag-canary" || len(result.Unchanged) != 0 || len(result.Failed) != 2 {
		t.Fatalf("migration result = %+v", result)
	}
	migrated := profileOf("ag-canary")
	if migrated.CLIVersion != antigravity.ApprovedCLIVersion || migrated.CL != antigravity.ApprovedCLIChangelist ||
		migrated.PinnedReleaseSHA256 != antigravity.ApprovedReleaseSHA256 {
		t.Fatalf("migrated profile = %+v", migrated)
	}
	before := original["ag-canary"]
	if migrated.InstallationID != before.InstallationID || migrated.InstallationUUID != before.InstallationUUID ||
		migrated.ProfileID != before.ProfileID || migrated.OAuthClient != before.OAuthClient || migrated.GeneratedAt != before.GeneratedAt {
		t.Fatalf("device identity changed:\n got %+v\nwant %+v", migrated, before)
	}
	if got := profileOf("ag-waiting"); got != original["ag-waiting"] {
		t.Fatalf("unlisted account changed: %+v", got)
	}
	saved, _ := antigravity.ProfileForMetadata(store.saved["ag-canary"].Metadata)
	if saved.CLIVersion != antigravity.ApprovedCLIVersion {
		t.Fatalf("migration was not persisted: %+v", saved)
	}

	if again := manager.MigrateAntigravityProfiles(ctx, []string{"ag-canary"}, antigravity.ApprovedCLIVersion); len(again.Unchanged) != 1 || len(again.Updated) != 0 {
		t.Fatalf("repeated migration = %+v", again)
	}
	if unknown := manager.MigrateAntigravityProfiles(ctx, []string{"ag-canary"}, "9.9.9"); len(unknown.Failed) != 1 {
		t.Fatalf("unknown release accepted: %+v", unknown)
	}
	if rollback := manager.MigrateAntigravityProfiles(ctx, []string{"ag-canary"}, antigravity.PreviousApprovedCLIVersion); len(rollback.Updated) != 1 {
		t.Fatalf("rollback = %+v", rollback)
	}
	restored := profileOf("ag-canary")
	restored.UpdatedAt = before.UpdatedAt
	if restored != before {
		t.Fatalf("rollback profile = %+v, want %+v", restored, before)
	}
}

func TestMigrateAntigravityProfilesToPlatformPreservesIdentity(t *testing.T) {
	store := &profileTestStore{}
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	ctx := context.Background()
	created := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	original, errProfile := antigravity.NewClientProfile("ag-platform", "platform@example.com", true, created)
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	if _, errRegister := manager.Register(ctx, &Auth{
		ID: "ag-platform", Provider: "antigravity", FileName: "ag-platform.json", Status: StatusActive,
		Attributes: map[string]string{AttributePath: "/tmp/ag-platform.json"},
		Metadata: map[string]any{
			"type": "antigravity", "email": "platform@example.com", "access_token": "token", "refresh_token": "refresh",
			"oauth_client": antigravity.OAuthClientUnified, "client_profile": original,
		},
	}); errRegister != nil {
		t.Fatal(errRegister)
	}
	profileOf := func() antigravity.ClientProfile {
		t.Helper()
		auth, okAuth := manager.GetByID("ag-platform")
		if !okAuth {
			t.Fatal("ag-platform missing")
		}
		profile, okProfile := antigravity.ProfileForMetadata(auth.Metadata)
		if !okProfile {
			t.Fatal("ag-platform profile invalid")
		}
		return profile
	}
	assertIdentity := func(stage string, got antigravity.ClientProfile) {
		t.Helper()
		if got.ProfileID != original.ProfileID || got.InstallationID != original.InstallationID ||
			got.InstallationUUID != original.InstallationUUID || got.MachineID != original.MachineID ||
			got.GeneratedAt != original.GeneratedAt || got.OAuthClient != original.OAuthClient {
			t.Fatalf("%s changed device identity: got %+v, original %+v", stage, got, original)
		}
	}

	result := manager.MigrateAntigravityProfilesToPlatform(ctx, []string{"ag-platform"},
		antigravity.ApprovedCLIDarwinARM64Version, "darwin", "arm64")
	if len(result.Updated) != 1 || result.Updated[0] != "ag-platform" || len(result.Failed) != 0 {
		t.Fatalf("darwin migration result = %+v", result)
	}
	darwinProfile := profileOf()
	assertIdentity("darwin migration", darwinProfile)
	if darwinProfile.CLIVersion != antigravity.ApprovedCLIDarwinARM64Version ||
		darwinProfile.CL != antigravity.ApprovedCLIDarwinARM64Changelist ||
		darwinProfile.OSType != "darwin" || darwinProfile.Arch != "arm64" ||
		darwinProfile.PinnedReleaseSHA256 != antigravity.ApprovedCLIDarwinARM64SHA256 {
		t.Fatalf("darwin tuple mismatch: %+v", darwinProfile)
	}
	const wantDarwinUA = "antigravity/cli/1.6.6 (aidev_client; os_type=darwin; arch=arm64; cl=1054886655; auth_method=consumer)"
	if got := darwinProfile.UserAgent(); got != wantDarwinUA {
		t.Fatalf("darwin UA = %q, want %q", got, wantDarwinUA)
	}
	if again := manager.MigrateAntigravityProfilesToPlatform(ctx, []string{"ag-platform"},
		antigravity.ApprovedCLIDarwinARM64Version, "darwin", "arm64"); len(again.Unchanged) != 1 || len(again.Updated) != 0 {
		t.Fatalf("repeated darwin migration = %+v", again)
	}

	result = manager.MigrateAntigravityProfilesToPlatform(ctx, []string{"ag-platform"},
		antigravity.ApprovedCLIWindowsAMD64Version, "windows", "amd64")
	if len(result.Updated) != 1 || len(result.Failed) != 0 {
		t.Fatalf("windows migration result = %+v", result)
	}
	windowsProfile := profileOf()
	assertIdentity("windows migration", windowsProfile)
	if windowsProfile.OSType != "windows" || windowsProfile.Arch != "amd64" ||
		windowsProfile.CLIVersion != antigravity.ApprovedCLIWindowsAMD64Version ||
		windowsProfile.PinnedReleaseSHA256 != antigravity.ApprovedCLIWindowsAMD64SHA256 {
		t.Fatalf("windows tuple mismatch: %+v", windowsProfile)
	}
	if got, want := windowsProfile.UserAgent(), "antigravity/cli/1.6.6 (aidev_client; os_type=windows; arch=amd64; cl=1054886655; auth_method=consumer)"; got != want {
		t.Fatalf("windows UA = %q, want %q", got, want)
	}

	unapproved := manager.MigrateAntigravityProfilesToPlatform(ctx, []string{"ag-platform"},
		"1.6.6", "linux", "arm64")
	if len(unapproved.Failed) != 1 || unapproved.Failed["ag-platform"] == "" || len(unapproved.Updated) != 0 {
		t.Fatalf("unapproved platform migration = %+v", unapproved)
	}
	if after := profileOf(); after != windowsProfile {
		t.Fatalf("failed migration modified profile: %+v", after)
	}

	rollback := manager.MigrateAntigravityProfilesToPlatform(ctx, []string{"ag-platform"},
		antigravity.ApprovedCLIVersion, "linux", "amd64")
	if len(rollback.Updated) != 1 || len(rollback.Failed) != 0 {
		t.Fatalf("rollback migration result = %+v", rollback)
	}
	linuxProfile := profileOf()
	assertIdentity("rollback migration", linuxProfile)
	if linuxProfile.OSType != "linux" || linuxProfile.Arch != "amd64" ||
		linuxProfile.CLIVersion != antigravity.ApprovedCLIVersion ||
		linuxProfile.PinnedReleaseSHA256 != antigravity.ApprovedReleaseSHA256 {
		t.Fatalf("rollback tuple mismatch: %+v", linuxProfile)
	}
}
