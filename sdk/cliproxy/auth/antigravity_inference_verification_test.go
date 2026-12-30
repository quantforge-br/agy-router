package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func antigravityVerificationTestAuth(id string, verified bool) *Auth {
	return &Auth{
		ID:                id,
		Provider:          "antigravity",
		Status:            StatusActive,
		InferenceVerified: verified,
		Metadata: map[string]any{
			"email":         id + "@example.com",
			"access_token":  "access-token",
			"refresh_token": "refresh-token",
			"expired":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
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
