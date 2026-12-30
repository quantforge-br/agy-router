package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

func TestNativeIngressSandboxAccountRefPinsSelection(t *testing.T) {
	var mu sync.Mutex
	var authHeaders []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.Pool = []string{"auth-a.json", "auth-b.json"}
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "auth-a", "token-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-b", "token-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	pinRef := antigravity.SandboxAccountRef("auth-b")
	for i := 0; i < 4; i++ {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{"metadata":{"ideType":"ANTIGRAVITY"}}`), map[string]string{
			"Content-Type":                      "application/json",
			"X-Agy-Ingress-Key":                 "ingress-secret",
			antigravity.SandboxAccountRefHeader: pinRef,
		})
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("pinned request status = %d body = %s", resp.StatusCode, body)
		}
	}
	mu.Lock()
	for _, header := range authHeaders {
		if header != "Bearer token-b" {
			t.Fatalf("pinned request Authorization = %q, want Bearer token-b", header)
		}
	}
	mu.Unlock()

	// A syntactically invalid ref is rejected before selection.
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{"metadata":{"ideType":"ANTIGRAVITY"}}`), map[string]string{
		"Content-Type":                      "application/json",
		"X-Agy-Ingress-Key":                 "ingress-secret",
		antigravity.SandboxAccountRefHeader: "not-a-ref",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid sandbox ref status = %d, want 400", resp.StatusCode)
	}

	// A valid ref for an account outside the pool is rejected.
	cfg.Ingress.Pool = []string{"auth-a.json"}
	router2 := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router2.Close()
	resp = doIngressRequest(t, router2.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{"metadata":{"ideType":"ANTIGRAVITY"}}`), map[string]string{
		"Content-Type":                      "application/json",
		"X-Agy-Ingress-Key":                 "ingress-secret",
		antigravity.SandboxAccountRefHeader: pinRef,
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-pool sandbox ref status = %d, want 403", resp.StatusCode)
	}
}
