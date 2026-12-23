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
	profileLegacy, okLegacy := antigravity.ProfileForMetadata(manager.List()[0].Metadata)
	profileUnified, okUnified := antigravity.ProfileForMetadata(manager.List()[1].Metadata)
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
}
