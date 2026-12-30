package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

func TestNativeIngressUsesClientProfileUserAgentOverOverride(t *testing.T) {
	capturedUA := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case capturedUA <- r.Header.Get("User-Agent"):
		default:
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	account := ingressTestAuth(t, "ua-override", "token-ua-override", antigravity.OAuthClientUnified)
	account.Attributes["user_agent"] = "custom-override/1.0"
	account.Attributes["header:User-Agent"] = "custom-header-override/3.0"
	account.Metadata["user_agent"] = "custom-metadata/2.0"
	profile, okProfile := antigravity.ProfileForMetadata(account.Metadata)
	if !okProfile {
		t.Fatal("test setup: missing client_profile")
	}
	manager := newIngressTestManager(t, cfg, account)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	status, owner := postIngress(t, router, "/v1internal:generateContent", "client-ua",
		`{"model":"gemini-helium-high","request":{"sessionId":"ua-sess","labels":{"trajectory_id":"traj-ua"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`)
	if status != http.StatusOK || owner != "ua-override" {
		t.Fatalf("ingress status=%d owner=%q, want 200 ua-override", status, owner)
	}
	gotUA := <-capturedUA
	if gotUA != profile.UserAgent() {
		t.Fatalf("ingress User-Agent = %q, want profile UA %q", gotUA, profile.UserAgent())
	}
	if strings.Contains(gotUA, "custom") {
		t.Fatalf("ingress User-Agent leaked override: %q", gotUA)
	}
}
