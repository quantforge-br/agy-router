package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

func TestNativeIngressEstablishedConversationAndTrajectoryStayPinned(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	tokenCalls := map[string]int{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		tokens = append(tokens, token)
		tokenCalls[token]++
		call := tokenCalls[token]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if token == "token-cont-a" && call >= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"individual quota"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "cont-a", "token-cont-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "cont-b", "token-cont-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	const clientID = "client-continuity-lock"
	conversationBody := `{"model":"gemini-helium-high","request":{"sessionId":"sess-cont","labels":{"cascade_id":"cascade-cont","trajectory_id":"traj-cont"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`
	status, owner := postIngress(t, router, "/v1internal:streamGenerateContent", clientID, conversationBody)
	if status != http.StatusOK || owner != "cont-a" {
		t.Fatalf("turn 1 status=%d owner=%q, want 200 cont-a", status, owner)
	}

	// Established conversation: a quota failure must not move it to cont-b.
	status, owner = postIngress(t, router, "/v1internal:streamGenerateContent", clientID, conversationBody)
	if status != http.StatusTooManyRequests || owner != "cont-a" {
		t.Fatalf("turn 2 status=%d owner=%q, want upstream 429 from cont-a", status, owner)
	}
	status, owner = postIngress(t, router, "/v1internal:streamGenerateContent", clientID, conversationBody)
	if status != http.StatusConflict || owner != "" {
		t.Fatalf("turn 3 status=%d owner=%q, want 409 trajectory_auth_unavailable without failover", status, owner)
	}
	mu.Lock()
	gotTokens := append([]string(nil), tokens...)
	mu.Unlock()
	if len(gotTokens) != 2 || gotTokens[0] != "token-cont-a" || gotTokens[1] != "token-cont-a" {
		t.Fatalf("upstream tokens before new conversation = %v, want two calls on token-cont-a only", gotTokens)
	}

	// Trajectory RPCs stay pinned even when they arrive under another client ID.
	status, _ = postIngress(t, router, "/v1internal:writeTrajectoryAcls", "client-continuity-other", `{"trajectoryId":"traj-cont"}`)
	if status != http.StatusConflict {
		t.Fatalf("trajectory RPC status=%d, want 409 trajectory_auth_unavailable", status)
	}

	// Clearing session-affinity must not release the trajectory ownership pin.
	if result := manager.InvalidateSessionAffinity("session:cascade-cont"); result.Removed == 0 {
		t.Fatalf("expected cascade binding to be removed, got %+v", result)
	}
	if result := manager.InvalidateSessionAffinity("header:client:" + clientID); result.Active != true {
		t.Fatalf("unexpected invalidation result: %+v", result)
	}
	status, _ = postIngress(t, router, "/v1internal:writeTrajectoryAcls", "client-continuity-other", `{"trajectoryId":"traj-cont"}`)
	if status != http.StatusConflict {
		t.Fatalf("trajectory RPC after session clear status=%d, want 409", status)
	}
	status, _ = postIngress(t, router, "/v1internal:streamGenerateContent", clientID, conversationBody)
	if status != http.StatusConflict {
		t.Fatalf("conversation after session clear status=%d, want 409 trajectory_auth_unavailable", status)
	}

	// A genuinely new conversation with the same client may use a healthy account.
	newConversationBody := `{"model":"gemini-helium-high","request":{"sessionId":"sess-new","labels":{"cascade_id":"cascade-new","trajectory_id":"traj-new"},"contents":[{"role":"user","parts":[{"text":"new conversation"}]}]}}`
	status, owner = postIngress(t, router, "/v1internal:streamGenerateContent", clientID, newConversationBody)
	if status != http.StatusOK || owner != "cont-b" {
		t.Fatalf("new conversation status=%d owner=%q, want 200 cont-b", status, owner)
	}
	mu.Lock()
	gotTokens = append([]string(nil), tokens...)
	mu.Unlock()
	if len(gotTokens) != 3 || gotTokens[2] != "token-cont-b" {
		t.Fatalf("upstream tokens = %v, want final new-conversation call on token-cont-b", gotTokens)
	}
}

func TestNativeIngressHeaderSessionIsNotStatelessControl(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	tokenCalls := map[string]int{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		tokens = append(tokens, token)
		tokenCalls[token]++
		call := tokenCalls[token]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if token == "token-hdr-a" && call >= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "hdr-a", "token-hdr-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "hdr-b", "token-hdr-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	headers := func() map[string]string {
		return map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
			"X-Session-ID":      "explicit-header-session",
		}
	}
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), headers())
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Agy-Account-Id") != "hdr-a" {
		t.Fatalf("loadCodeAssist status=%d account=%q body=%s, want 200 hdr-a", resp.StatusCode, resp.Header.Get("X-Agy-Account-Id"), body)
	}

	// The second request carries no body session or trajectory, only the same
	// explicit X-Session-ID header. It must be treated as a bound session, not
	// stateless control, and must not fail over to hdr-b.
	payload := []byte(`{"model":"gemini-helium-high","request":{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`)
	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", payload, headers())
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("X-Agy-Account-Id") != "hdr-a" {
		t.Fatalf("stream status=%d account=%q body=%s, want upstream 429 on hdr-a only", resp.StatusCode, resp.Header.Get("X-Agy-Account-Id"), body)
	}
	mu.Lock()
	gotTokens := append([]string(nil), tokens...)
	mu.Unlock()
	if len(gotTokens) != 2 || gotTokens[0] != "token-hdr-a" || gotTokens[1] != "token-hdr-a" {
		t.Fatalf("upstream tokens = %v, want only token-hdr-a", gotTokens)
	}
}
