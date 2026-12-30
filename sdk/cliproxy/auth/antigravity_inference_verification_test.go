package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func antigravityVerificationTestAuth(id string, verified bool) *Auth {
	metadata := map[string]any{
		"email":         id + "@example.com",
		"access_token":  "access-token",
		"refresh_token": "refresh-token",
		"expired":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	if verified {
		metadata[InferenceVerifiedMetadataKey] = true
	}
	return &Auth{
		ID:                id,
		Provider:          "antigravity",
		Status:            StatusActive,
		InferenceVerified: verified,
		Metadata:          metadata,
	}
}

func newAntigravityVerificationTestManager(t *testing.T, require *bool) *Manager {
	t.Helper()
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	cfg := &internalconfig.Config{}
	cfg.Antigravity.RequireInferenceVerification = require
	manager.SetConfig(cfg)
	manager.RegisterExecutor(&tosRefreshStubExecutor{})
	return manager
}

func TestAntigravitySelectionRequiresInferenceVerification(t *testing.T) {
	t.Run("default loaded config requires verification", func(t *testing.T) {
		cfg, errParse := internalconfig.ParseConfigBytes([]byte("config-version: 8\noauth:\n  providers:\n    antigravity: {}\n"))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		manager := NewManager(nil, &RoundRobinSelector{}, nil)
		manager.SetConfig(cfg)
		manager.RegisterExecutor(&tosRefreshStubExecutor{})
		if _, errReg := manager.Register(context.Background(), antigravityVerificationTestAuth("ag-unverified", false)); errReg != nil {
			t.Fatalf("Register() error = %v", errReg)
		}
		_, errSelect := manager.SelectAuth(context.Background(), "antigravity", "", cliproxyexecutor.Options{})
		var authErr *Error
		if !errors.As(errSelect, &authErr) || authErr.Code != "antigravity_inference_verification_required" || authErr.HTTPStatus != http.StatusServiceUnavailable {
			t.Fatalf("SelectAuth() error = %v, want antigravity_inference_verification_required (503)", errSelect)
		}
	})

	t.Run("verified and unverified pool selects only verified account", func(t *testing.T) {
		require := true
		manager := newAntigravityVerificationTestManager(t, &require)
		for _, account := range []*Auth{
			antigravityVerificationTestAuth("ag-unverified", false),
			antigravityVerificationTestAuth("ag-verified", true),
		} {
			if _, errReg := manager.Register(context.Background(), account); errReg != nil {
				t.Fatalf("Register(%s) error = %v", account.ID, errReg)
			}
		}
		for i := 0; i < 4; i++ {
			picked, errSelect := manager.SelectAuth(context.Background(), "antigravity", "", cliproxyexecutor.Options{})
			if errSelect != nil {
				t.Fatalf("SelectAuth() error = %v", errSelect)
			}
			if picked == nil || picked.ID != "ag-verified" {
				t.Fatalf("SelectAuth() = %v, want ag-verified", picked)
			}
		}
	})

	t.Run("explicit opt-out allows unverified account", func(t *testing.T) {
		require := false
		manager := newAntigravityVerificationTestManager(t, &require)
		if _, errReg := manager.Register(context.Background(), antigravityVerificationTestAuth("ag-unverified", false)); errReg != nil {
			t.Fatalf("Register() error = %v", errReg)
		}
		picked, errSelect := manager.SelectAuth(context.Background(), "antigravity", "", cliproxyexecutor.Options{})
		if errSelect != nil || picked == nil || picked.ID != "ag-unverified" {
			t.Fatalf("SelectAuth() = (%v, %v), want ag-unverified", picked, errSelect)
		}
	})

	t.Run("scheduler fast path with model also enforces verification", func(t *testing.T) {
		require := true
		manager := newAntigravityVerificationTestManager(t, &require)
		const modelID = "gemini-gate-fastpath"
		account := antigravityVerificationTestAuth("ag-unverified-model", false)
		if _, errReg := manager.Register(context.Background(), account); errReg != nil {
			t.Fatalf("Register() error = %v", errReg)
		}
		registry.GetGlobalRegistry().RegisterClient(account.ID, "antigravity", []*registry.ModelInfo{{ID: modelID}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(account.ID) })
		_, errSelect := manager.SelectAuth(context.Background(), "antigravity", modelID, cliproxyexecutor.Options{})
		var authErr *Error
		if !errors.As(errSelect, &authErr) || authErr.Code != "antigravity_inference_verification_required" {
			t.Fatalf("SelectAuth(model) error = %v, want antigravity_inference_verification_required", errSelect)
		}
	})

	t.Run("model mismatch does not report verification error", func(t *testing.T) {
		require := true
		manager := newAntigravityVerificationTestManager(t, &require)
		const supportedModel = "gemini-gate-supported"
		account := antigravityVerificationTestAuth("ag-unverified-unsupported-model", false)
		if _, errReg := manager.Register(context.Background(), account); errReg != nil {
			t.Fatalf("Register() error = %v", errReg)
		}
		registry.GetGlobalRegistry().RegisterClient(account.ID, "antigravity", []*registry.ModelInfo{{ID: supportedModel}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(account.ID) })
		_, errSelect := manager.SelectAuth(context.Background(), "antigravity", "gemini-gate-unsupported", cliproxyexecutor.Options{})
		var authErr *Error
		if errors.As(errSelect, &authErr) && authErr.Code == "antigravity_inference_verification_required" {
			t.Fatalf("SelectAuth(unsupported model) error = %v, want non-verification error", errSelect)
		}
	})
}

func TestAntigravityVerificationMetadataSyncRestoreAndReloginReset(t *testing.T) {
	verifiedAt := time.Date(2026, 12, 30, 1, 2, 3, 456000000, time.UTC)
	account := &Auth{Provider: "antigravity", Metadata: map[string]any{}}
	account.InferenceVerified = true
	account.LastInferenceVerifiedAt = verifiedAt
	SyncVerificationMetadata(account)
	if account.Metadata[InferenceVerifiedMetadataKey] != true {
		t.Fatalf("metadata %s = %#v, want true", InferenceVerifiedMetadataKey, account.Metadata[InferenceVerifiedMetadataKey])
	}
	if account.Metadata[LastInferenceVerifiedAtMetadataKey] != verifiedAt.Format(time.RFC3339Nano) {
		t.Fatalf("metadata %s = %#v, want %q", LastInferenceVerifiedAtMetadataKey, account.Metadata[LastInferenceVerifiedAtMetadataKey], verifiedAt.Format(time.RFC3339Nano))
	}

	restored := &Auth{Provider: "antigravity", Metadata: map[string]any{
		InferenceVerifiedMetadataKey:       true,
		LastInferenceVerifiedAtMetadataKey: verifiedAt.Format(time.RFC3339Nano),
	}}
	RestoreVerificationStateFromMetadata(restored)
	if !restored.InferenceVerified || !restored.LastInferenceVerifiedAt.Equal(verifiedAt) {
		t.Fatalf("restored verification = (%v, %v), want (true, %v)", restored.InferenceVerified, restored.LastInferenceVerifiedAt, verifiedAt)
	}

	// Fresh restoration is strict: a runtime-only true value without the
	// persisted marker must be cleared instead of surviving a registration/load.
	stale := &Auth{
		Provider:                "antigravity",
		InferenceVerified:       true,
		LastInferenceVerifiedAt: verifiedAt,
		Metadata:                map[string]any{"email": "stale@example.com"},
	}
	RestoreVerificationStateFromMetadata(stale)
	if stale.InferenceVerified || !stale.LastInferenceVerifiedAt.IsZero() {
		t.Fatalf("stale runtime verification survived restore: (%v, %v), want (false, zero)", stale.InferenceVerified, stale.LastInferenceVerifiedAt)
	}
	staleFalse := &Auth{
		Provider:                "antigravity",
		InferenceVerified:       true,
		LastInferenceVerifiedAt: verifiedAt,
		Metadata:                map[string]any{InferenceVerifiedMetadataKey: false},
	}
	RestoreVerificationStateFromMetadata(staleFalse)
	if staleFalse.InferenceVerified || !staleFalse.LastInferenceVerifiedAt.IsZero() {
		t.Fatalf("explicit false marker did not clear runtime verification: (%v, %v)", staleFalse.InferenceVerified, staleFalse.LastInferenceVerifiedAt)
	}

	account.InferenceVerified = false
	account.LastInferenceVerifiedAt = time.Time{}
	SyncVerificationMetadata(account)
	if _, exists := account.Metadata[InferenceVerifiedMetadataKey]; exists {
		t.Fatalf("sync did not clear %s", InferenceVerifiedMetadataKey)
	}
	if _, exists := account.Metadata[LastInferenceVerifiedAtMetadataKey]; exists {
		t.Fatalf("sync did not clear %s", LastInferenceVerifiedAtMetadataKey)
	}

	// Re-login must not inherit a previous verification marker.
	target := &Auth{Provider: "antigravity", Metadata: map[string]any{"email": "demo@example.com"}}
	existing := map[string]any{
		"email":                            "demo@example.com",
		InferenceVerifiedMetadataKey:       true,
		LastInferenceVerifiedAtMetadataKey: verifiedAt.Format(time.RFC3339Nano),
	}
	MergeExistingAuthMetadata(target, existing)
	if _, exists := target.Metadata[InferenceVerifiedMetadataKey]; exists {
		t.Fatal("re-login metadata merge copied old inference_verified marker")
	}
	if _, exists := target.Metadata[LastInferenceVerifiedAtMetadataKey]; exists {
		t.Fatal("re-login metadata merge copied old last_inference_verified_at marker")
	}
}

type verificationTestStore struct {
	mu    sync.Mutex
	items map[string]*Auth
}

func (s *verificationTestStore) List(context.Context) ([]*Auth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Auth, 0, len(s.items))
	for _, auth := range s.items {
		out = append(out, auth.Clone())
	}
	return out, nil
}

func (s *verificationTestStore) Save(_ context.Context, auth *Auth) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items == nil {
		s.items = make(map[string]*Auth)
	}
	s.items[auth.ID] = auth.Clone()
	return auth.ID, nil
}

func (s *verificationTestStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, id)
	return nil
}

func TestAntigravityVerificationPersistsThroughMarkResultAndLoad(t *testing.T) {
	store := &verificationTestStore{}
	manager := NewManager(store, &RoundRobinSelector{}, nil)
	account := antigravityVerificationTestAuth("ag-verify-persist", false)
	if _, errReg := manager.Register(context.Background(), account); errReg != nil {
		t.Fatalf("Register() error = %v", errReg)
	}
	manager.MarkResult(context.Background(), Result{
		AuthID:            account.ID,
		Provider:          "antigravity",
		Model:             "gemini-verify-persist",
		Success:           true,
		CompletedResponse: true,
	})
	// Simulate a file store round-trip: runtime-only fields are not serialized,
	// only the metadata marker survives a process restart.
	store.mu.Lock()
	if persisted := store.items[account.ID]; persisted != nil {
		persisted.InferenceVerified = false
		persisted.LastInferenceVerifiedAt = time.Time{}
	}
	store.mu.Unlock()
	stored, errList := store.List(context.Background())
	if errList != nil || len(stored) != 1 {
		t.Fatalf("store.List() = (%d, %v), want one credential", len(stored), errList)
	}
	if stored[0].InferenceVerified {
		t.Fatal("stored metadata should be restored only by load/register, not set field on store snapshot")
	}
	if stored[0].Metadata[InferenceVerifiedMetadataKey] != true {
		t.Fatalf("stored metadata %s = %#v, want true", InferenceVerifiedMetadataKey, stored[0].Metadata[InferenceVerifiedMetadataKey])
	}

	reloadedManager := NewManager(store, &RoundRobinSelector{}, nil)
	if errLoaded := reloadedManager.Load(context.Background()); errLoaded != nil {
		t.Fatalf("Load() error = %v", errLoaded)
	}
	reloaded, okReloaded := reloadedManager.GetByID(account.ID)
	if !okReloaded || reloaded == nil || !reloaded.InferenceVerified || reloaded.LastInferenceVerifiedAt.IsZero() {
		t.Fatalf("reloaded auth = %+v, want persisted InferenceVerified=true with timestamp", reloaded)
	}
}
