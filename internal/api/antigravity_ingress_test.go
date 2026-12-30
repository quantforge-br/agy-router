package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
)

type ingressTestEnv struct {
	router   *httptest.Server
	manager  coreauth.Manager
	upstream *httptest.Server
}

func newIngressTestManager(t *testing.T, cfg *config.Config, auths ...*coreauth.Auth) *coreauth.Manager {
	t.Helper()
	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.RoundRobinSelector{},
		TTL:      time.Hour,
		RebindOn: coreauth.SessionAffinityRebindOnQuota,
	})
	manager := coreauth.NewManager(nil, selector, nil)
	manager.SetConfig(cfg)
	manager.RegisterExecutor(executor.NewAntigravityExecutor(cfg))
	for _, auth := range auths {
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register auth %s: %v", auth.ID, errRegister)
		}
	}
	return manager
}

func ingressProfileMap(t *testing.T, authID, oauthClient string) map[string]any {
	t.Helper()
	profile, errProfile := antigravity.NewClientProfile(authID, authID+"@example.com", oauthClient == antigravity.OAuthClientUnified, time.Now())
	if errProfile != nil {
		t.Fatalf("NewClientProfile: %v", errProfile)
	}
	encoded, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	var out map[string]any
	if errUnmarshal := json.Unmarshal(encoded, &out); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	return out
}

func ingressTestAuth(t *testing.T, id, token, oauthClient string) *coreauth.Auth {
	t.Helper()
	metadata := map[string]any{
		"type":           "antigravity",
		"email":          id + "@example.com",
		"access_token":   token,
		"refresh_token":  "refresh-" + id,
		"expired":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"project_id":     "aicode-consumers",
		"base_url":       antigravity.DailyAPIEndpoint,
		"client_profile": ingressProfileMap(t, id, oauthClient),
	}
	if oauthClient == antigravity.OAuthClientUnified {
		metadata["oauth_client"] = antigravity.OAuthClientUnified
	}
	return &coreauth.Auth{
		ID:       id,
		Provider: "antigravity",
		FileName: id + ".json",
		Status:   coreauth.StatusActive,
		Metadata: metadata,
		Attributes: map[string]string{
			coreauth.AttributePath: "/tmp/" + id + ".json",
			"email":                id + "@example.com",
		},
	}
}

func newIngressTestServer(t *testing.T, cfg *config.Config, manager *coreauth.Manager, upstreamURL string, decorator httptransport.Decorator) *httptest.Server {
	t.Helper()
	ts, _ := newIngressTestServerWithState(t, cfg, manager, upstreamURL, decorator)
	return ts
}

func newIngressTestServerWithState(t *testing.T, cfg *config.Config, manager *coreauth.Manager, upstreamURL string, decorator httptransport.Decorator) (*httptest.Server, *Server) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	if cfg != nil && strings.TrimSpace(cfg.AuthDir) == "" {
		cfg.AuthDir = t.TempDir()
	}
	engine := gin.New()
	target, errParse := url.Parse(upstreamURL)
	if errParse != nil {
		t.Fatalf("parse upstream URL %q: %v", upstreamURL, errParse)
	}
	rewrite := func(next http.RoundTripper) http.RoundTripper {
		return roundTripperFuncIngress(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			clone.URL.Scheme = target.Scheme
			clone.URL.Host = target.Host
			clone.Host = target.Host
			return next.RoundTrip(clone)
		})
	}
	combined := rewrite
	if decorator != nil {
		combined = func(next http.RoundTripper) http.RoundTripper {
			return decorator(rewrite(next))
		}
	}
	engine.Use(func(c *gin.Context) {
		ctx := httptransport.WithDecorator(c.Request.Context(), combined)
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	})
	server := &Server{
		engine:   engine,
		cfg:      cfg,
		handlers: handlers.NewBaseAPIHandlers(effectiveSDKConfig(cfg), manager),
		mgmtV8:   nil,
	}
	server.nativeIngressTrajectories = newNativeIngressTrajectoryStore(cfg)
	engine.NoRoute(server.pluginManagementNoRoute)
	return httptest.NewServer(engine), server
}

func ingressConfig(upstreamURL string) *config.Config {
	cfg := &config.Config{}
	cfg.Ingress.Key = "ingress-secret"
	cfg.Ingress.Header = "X-Agy-Ingress-Key"
	cfg.Ingress.KeyFile = ""
	// Per-account pacing has dedicated tests; keep unrelated ingress tests fast.
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.MaxConcurrentAccount = -1
	return cfg
}

func doIngressRequest(t *testing.T, baseURL, method, path string, body []byte, headers map[string]string) *http.Response {
	t.Helper()
	req, errReq := http.NewRequest(method, baseURL+path, bytes.NewReader(body))
	if errReq != nil {
		t.Fatal(errReq)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatal(errDo)
	}
	return resp
}

func TestNativeIngressRequiresIngressKeyAndSupportsOptions(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-a", "token-a", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{"metadata":{"ideType":"ANTIGRAVITY"}}`), map[string]string{"Content-Type": "application/json"})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), `"error"`) {
		t.Fatalf("missing key: status=%d body=%s", resp.StatusCode, body)
	}
	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{"X-Agy-Ingress-Key": "wrong"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key status=%d", resp.StatusCode)
	}
	resp = doIngressRequest(t, router.URL, http.MethodOptions, "/v1internal:loadCodeAssist", nil, map[string]string{"X-Agy-Ingress-Key": "ingress-secret"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("options status=%d", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("OPTIONS/unauthorized calls reached upstream: %d", upstreamHits.Load())
	}
	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{"metadata":{"ideType":"ANTIGRAVITY"}}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
		"Authorization":     "Bearer local-cli-token",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid key status=%d", resp.StatusCode)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstream hits=%d, want 1", upstreamHits.Load())
	}
}

func TestNativeIngressForwardsRawRequestWithProfileHeaders(t *testing.T) {
	type capturedRequest struct {
		method, path, rawQuery string
		headers                http.Header
		body                   []byte
	}
	captured := make(chan capturedRequest, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		captured <- capturedRequest{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery, headers: r.Header.Clone(), body: bodyBytes}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream-Header", "preserved")
		_, _ = io.WriteString(w, `{"response":{"candidates":[]}}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-unified", "token-unified", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	payload := []byte(`{"project":"aicode-consumers","requestId":"agent/cascade-1/123/traj-1/1","request":{"contents":[],"labels":{"cascade_id":"cascade-1","root_cascade_id":"root-1","trajectory_id":"traj-1","request_id":"req-1"},"sessionId":"sess-1"}}`)
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse&foo=bar", payload, map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
		"Authorization":     "Bearer local-cli-token",
		"X-Agy-CLI-Version": "1.6.6",
		"X-Agy-CLI-Cl":      "1054886655",
		"Connection":        "close",
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Upstream-Header") != "preserved" || resp.Header.Get("X-Agy-Account-Id") != "auth-unified" {
		t.Fatalf("response headers = %v", resp.Header)
	}
	if !strings.Contains(resp.Header.Get("X-Agy-Profile"), "agp-") {
		t.Fatalf("profile header = %q", resp.Header.Get("X-Agy-Profile"))
	}
	got := <-captured
	if got.method != http.MethodPost || got.path != "/v1internal:streamGenerateContent" || got.rawQuery != "alt=sse&foo=bar" {
		t.Fatalf("forwarded %s %s?%s", got.method, got.path, got.rawQuery)
	}
	if !bytes.Equal(got.body, payload) {
		t.Fatalf("body changed:\n got %s\nwant %s", got.body, payload)
	}
	wantUA := antigravity.ClientProfile{CLIVersion: antigravity.ApprovedCLIVersion, CL: antigravity.ApprovedCLIChangelist, OSType: antigravity.ApprovedCLIOS, Arch: antigravity.ApprovedCLIArch, AuthMethod: antigravity.ApprovedCLIAuthMethod}.UserAgent()
	if gotUA := got.headers.Get("User-Agent"); gotUA != wantUA {
		t.Fatalf("User-Agent=%q want %q", gotUA, wantUA)
	}
	if got.headers.Get("Authorization") != "Bearer token-unified" {
		t.Fatalf("Authorization=%q", got.headers.Get("Authorization"))
	}
	if got.headers.Get("X-Aicode-Account-Track") != "consumer" {
		t.Fatalf("Account-Track=%q", got.headers.Get("X-Aicode-Account-Track"))
	}
	if got.headers.Get("X-Goog-User-Project") != "" {
		t.Fatalf("X-Goog-User-Project leaked: %q", got.headers.Get("X-Goog-User-Project"))
	}
	if got.headers.Get("Accept-Encoding") != "gzip" {
		t.Fatalf("Accept-Encoding=%q", got.headers.Get("Accept-Encoding"))
	}
	if got.headers.Get("Connection") != "" {
		t.Fatalf("Connection leaked: %q", got.headers.Get("Connection"))
	}
}

func TestNativeIngressLegacyAccountOmitsAccountTrackAndGzipsLargeStream(t *testing.T) {
	captured := make(chan *http.Request, 1)
	capturedBody := make(chan []byte, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		captured <- r.Clone(context.Background())
		capturedBody <- raw
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	gzipMinBytes := 4096
	cfg.Antigravity.GzipRequestMinBytes = &gzipMinBytes
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-legacy", "token-legacy", antigravity.OAuthClientConsumer))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	large := bytes.Repeat([]byte("a"), 8192)
	payload := []byte(fmt.Sprintf(`{"model":"gemini-4-neon-high","request":{"contents":[{"role":"user","parts":[{"text":"%s"}]}],"sessionId":"s-legacy"}}`, string(large)))
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", payload, map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, respBody)
	}
	req := <-captured
	raw := <-capturedBody
	if req.Header.Get("X-Aicode-Account-Track") != "" {
		t.Fatalf("legacy account sent Account-Track: %q", req.Header.Get("X-Aicode-Account-Track"))
	}
	if req.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("large stream Content-Encoding=%q want gzip", req.Header.Get("Content-Encoding"))
	}
	reader, errGzip := gzip.NewReader(bytes.NewReader(raw))
	if errGzip != nil {
		t.Fatalf("gzip reader: %v", errGzip)
	}
	decoded, _ := io.ReadAll(reader)
	_ = reader.Close()
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("gzip body mismatch: got %d bytes want %d", len(decoded), len(payload))
	}
	if req.Header.Get("User-Agent") != (&antigravity.ClientProfile{CLIVersion: antigravity.ApprovedCLIVersion, CL: antigravity.ApprovedCLIChangelist, OSType: antigravity.ApprovedCLIOS, Arch: antigravity.ApprovedCLIArch, AuthMethod: antigravity.ApprovedCLIAuthMethod}).UserAgent() {
		t.Fatalf("legacy UA=%q", req.Header.Get("User-Agent"))
	}
}

func TestNativeIngressDefaultKeepsLargeStreamUncompressed(t *testing.T) {
	capturedBody := make(chan []byte, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if enc := r.Header.Get("Content-Encoding"); enc != "" {
			t.Errorf("default request unexpectedly compressed: Content-Encoding=%q", enc)
		}
		capturedBody <- raw
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-default-gzip", "token-default-gzip", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	large := bytes.Repeat([]byte("a"), 8192)
	payload := []byte(fmt.Sprintf(`{"model":"gemini-4-neon-high","request":{"contents":[{"role":"user","parts":[{"text":"%s"}]}],"sessionId":"s-default-gzip"}}`, string(large)))
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", payload, map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, respBody)
	}
	if raw := <-capturedBody; !bytes.Equal(raw, payload) {
		t.Fatalf("default body changed: got %d bytes want %d", len(raw), len(payload))
	}
}

func TestNativeIngressDecodesGzipRequestAndPassesSSE(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			// small stream body should arrive decoded
			t.Errorf("small request unexpectedly gzipped")
		}
		if !strings.Contains(string(raw), `"cascade_id":"c-1"`) {
			t.Errorf("decoded body missing cascade: %s", raw)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"po\"}]}}]}}\n\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ng\"}]}}]}}\n\n")
		w.(http.Flusher).Flush()
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-sse", "token-sse", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	payload := []byte(`{"request":{"labels":{"cascade_id":"c-1"},"sessionId":"s-1"}}`)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", compressed.Bytes(), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
		"Content-Encoding":  "gzip",
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), `"text":"po"`) || !strings.Contains(string(body), `"text":"ng"`) {
		t.Fatalf("SSE body changed: %s", body)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("content-type=%q", resp.Header.Get("Content-Type"))
	}
}

func TestNativeIngressStreamsFirstSSEChunkBeforeCompletion(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
		w.(http.Flusher).Flush()
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-stream", "token-stream", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", []byte(`{"request":{"labels":{"cascade_id":"stream-c"},"sessionId":"stream-s"}}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	defer resp.Body.Close()
	buf := make([]byte, len("data: first\n\n"))
	if _, errRead := io.ReadFull(resp.Body, buf); errRead != nil {
		t.Fatalf("read first chunk before completion: %v", errRead)
	}
	if string(buf) != "data: first\n\n" {
		t.Fatalf("first chunk=%q", buf)
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(rest), "data: second") {
		t.Fatalf("second chunk missing: %q", rest)
	}
}

func TestNativeIngressSessionAffinityAndQuotaFailover(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		tokens = append(tokens, token)
		mu.Unlock()
		if token == "token-a" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "auth-a", "token-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-b", "token-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	headers := map[string]string{"X-Agy-Ingress-Key": "ingress-secret", "Content-Type": "application/json"}
	payload := []byte(`{"model":"gemini-4-neon-high","request":{"labels":{"cascade_id":"failover-c"},"sessionId":"sess-f"}}`)
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", payload, headers)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("failover status=%d body=%s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Agy-Account-Id") != "auth-b" {
		t.Fatalf("failover account=%q", resp.Header.Get("X-Agy-Account-Id"))
	}
	mu.Lock()
	gotTokens := append([]string(nil), tokens...)
	mu.Unlock()
	if len(gotTokens) != 2 || gotTokens[0] != "token-a" || gotTokens[1] != "token-b" {
		t.Fatalf("attempt tokens=%v want [token-a token-b]", gotTokens)
	}

	// A second request with the same cascade must stay on auth-b.
	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", payload, headers)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Agy-Account-Id") != "auth-b" {
		t.Fatalf("affinity status=%d account=%q body=%s", resp.StatusCode, resp.Header.Get("X-Agy-Account-Id"), body)
	}
}

func TestNativeIngress401RefreshesOnceWithUnifiedClientAndRetries(t *testing.T) {
	var mu sync.Mutex
	var authHeaders []string
	var tokenForms []url.Values
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		authHeaders = append(authHeaders, token)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if token == "token-old" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"code":401,"status":"UNAUTHENTICATED","message":"stale"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	auth := ingressTestAuth(t, "auth-refresh", "token-old", antigravity.OAuthClientUnified)
	manager := newIngressTestManager(t, cfg, auth)
	decorator := func(next http.RoundTripper) http.RoundTripper {
		return roundTripperFuncIngress(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == "oauth2.googleapis.com" {
				formBytes, _ := io.ReadAll(req.Body)
				form, _ := url.ParseQuery(string(formBytes))
				mu.Lock()
				tokenForms = append(tokenForms, form)
				mu.Unlock()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"token-new","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email"}`)),
					Request:    req,
				}, nil
			}
			return next.RoundTrip(req)
		})
	}
	router := newIngressTestServer(t, cfg, manager, upstream.URL, decorator)
	defer router.Close()

	payload := []byte(`{"request":{"labels":{"cascade_id":"refresh-c"},"sessionId":"sess-r"}}`)
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", payload, map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh retry status=%d body=%s", resp.StatusCode, body)
	}
	mu.Lock()
	seen := append([]string(nil), authHeaders...)
	forms := append([]url.Values(nil), tokenForms...)
	mu.Unlock()
	if len(seen) != 2 || seen[0] != "token-old" || seen[1] != "token-new" {
		t.Fatalf("upstream tokens=%v want [token-old token-new]", seen)
	}
	if len(forms) != 1 {
		t.Fatalf("token form count=%d", len(forms))
	}
	if forms[0].Get("client_id") != antigravity.UnifiedClientID {
		t.Fatalf("refresh client_id=%q want unified %q", forms[0].Get("client_id"), antigravity.UnifiedClientID)
	}
	if forms[0].Get("grant_type") != "refresh_token" || forms[0].Get("refresh_token") != "refresh-auth-refresh" {
		t.Fatalf("refresh form=%v", forms[0])
	}
}

func TestNativeIngressGenericPathAndControlSessionStickiness(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		counts[token]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "auth-a", "token-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-b", "token-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	headers := map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
		"X-Agy-Client-Id":   "local-cli-1",
	}
	for i := 0; i < 2; i++ {
		resp := doIngressRequest(t, router.URL, http.MethodGet, "/v1internal:unknownRpc?x=1", nil, headers)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("generic path status=%d body=%s", resp.StatusCode, body)
		}
	}
	mu.Lock()
	gotCounts := map[string]int{"token-a": counts["token-a"], "token-b": counts["token-b"]}
	mu.Unlock()
	if gotCounts["token-a"]+gotCounts["token-b"] != 2 {
		t.Fatalf("requests=%v", gotCounts)
	}
	if gotCounts["token-a"] != 2 && gotCounts["token-b"] != 2 {
		t.Fatalf("control-plane calls did not stick to one account: %v", gotCounts)
	}
}

type roundTripperFuncIngress func(*http.Request) (*http.Response, error)

func (f roundTripperFuncIngress) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestNativeBaseURLForAuthRejectsUntrustedDestinations(t *testing.T) {
	for _, raw := range []string{
		"http://daily-cloudcode-pa.googleapis.com",
		"https://evil.example",
		"https://daily-cloudcode-pa.googleapis.com/path",
		"https://daily-cloudcode-pa.googleapis.com?x=1",
		"https://daily-cloudcode-pa.googleapis.com#frag",
		"https://user:pass@daily-cloudcode-pa.googleapis.com",
		"https://127.0.0.1",
		"https://localhost:8443",
		"https://daily-cloudcode-pa.googleapis.com:8443",
	} {
		auth := &coreauth.Auth{ID: "auth-bad", Metadata: map[string]any{"base_url": raw}}
		if got, errBase := nativeBaseURLForAuth(auth, "/v1internal:loadCodeAssist"); errBase == nil {
			t.Fatalf("nativeBaseURLForAuth(%q) accepted as %q", raw, got)
		}
	}
	auth := &coreauth.Auth{ID: "auth-good", Metadata: map[string]any{"base_url": "https://daily-cloudcode-pa.googleapis.com/"}}
	if got, errBase := nativeBaseURLForAuth(auth, "/v1internal:loadCodeAssist"); errBase != nil || got != antigravity.DailyAPIEndpoint {
		t.Fatalf("trusted base_url = %q, %v", got, errBase)
	}
	if got, errBase := nativeBaseURLForAuth(&coreauth.Auth{}, "/v1alpha:fetchConfig"); errBase != nil || got != antigravity.AICodeAPIEndpoint {
		t.Fatalf("v1alpha default = %q, %v", got, errBase)
	}
}

func TestNativeIngressRejectsUntrustedBaseURLAndMissingProfile(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	t.Run("untrusted base_url", func(t *testing.T) {
		cfg := ingressConfig(upstream.URL)
		auth := ingressTestAuth(t, "auth-bad-url", "token-bad", antigravity.OAuthClientUnified)
		auth.Metadata["base_url"] = "http://127.0.0.1:9999"
		manager := newIngressTestManager(t, cfg, auth)
		router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
		defer router.Close()
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{"X-Agy-Ingress-Key": "ingress-secret"})
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "invalid_base_url") {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
	})

	t.Run("missing client profile", func(t *testing.T) {
		cfg := ingressConfig(upstream.URL)
		auth := ingressTestAuth(t, "auth-no-profile", "token-no-profile", antigravity.OAuthClientUnified)
		delete(auth.Metadata, "client_profile")
		manager := newIngressTestManager(t, cfg, auth)
		router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
		defer router.Close()
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"X-Agy-CLI-Version": antigravity.ApprovedCLIVersion,
			"X-Agy-CLI-Cl":      antigravity.ApprovedCLIChangelist,
			"X-Agy-Pin-SHA256":  antigravity.ApprovedReleaseSHA256,
		})
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "client_profile") {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
	})
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream called %d times for ineligible accounts", upstreamHits.Load())
	}
}

func TestNativeIngressPinValidationMismatchSkipsToMatchingAccount(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)

	t.Run("hash mismatch rejected", func(t *testing.T) {
		manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-pin", "token-pin", antigravity.OAuthClientUnified))
		router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
		defer router.Close()
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"X-Agy-CLI-Version": antigravity.ApprovedCLIVersion,
			"X-Agy-CLI-Cl":      antigravity.ApprovedCLIChangelist,
			"X-Agy-Pin-SHA256":  strings.Repeat("0", 64),
		})
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "pin mismatch") {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
	})
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream called %d times on pin mismatch", upstreamHits.Load())
	}

	t.Run("mismatched account filtered from mixed pool", func(t *testing.T) {
		mismatch := ingressTestAuth(t, "auth-legacy-profile", "token-legacy-profile", antigravity.OAuthClientUnified)
		legacyProfile, errProfile := antigravity.NewClientProfile("auth-legacy-profile", "legacy@example.com", true, time.Now())
		if errProfile != nil {
			t.Fatal(errProfile)
		}
		legacyProfile.CLIVersion = antigravity.LegacyApprovedCLIVersion
		legacyProfile.CL = antigravity.LegacyApprovedCLIChangelist
		legacyProfile.PinnedReleaseSHA256 = antigravity.ApprovedReleaseSHA256
		if errValidate := legacyProfile.Validate(); errValidate != nil {
			t.Fatalf("legacy test profile invalid: %v", errValidate)
		}
		encoded, errMarshal := json.Marshal(legacyProfile)
		if errMarshal != nil {
			t.Fatal(errMarshal)
		}
		var profileMap map[string]any
		if errUnmarshal := json.Unmarshal(encoded, &profileMap); errUnmarshal != nil {
			t.Fatal(errUnmarshal)
		}
		mismatch.Metadata["client_profile"] = profileMap
		match := ingressTestAuth(t, "auth-current-profile", "token-current-profile", antigravity.OAuthClientUnified)
		manager := newIngressTestManager(t, cfg, mismatch, match)
		router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
		defer router.Close()
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"X-Agy-CLI-Version": antigravity.ApprovedCLIVersion,
			"X-Agy-CLI-Cl":      antigravity.ApprovedCLIChangelist,
			"X-Agy-Pin-SHA256":  antigravity.ApprovedReleaseSHA256,
		})
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Agy-Account-Id") != "auth-current-profile" {
			t.Fatalf("account=%q", resp.Header.Get("X-Agy-Account-Id"))
		}
	})
}

func TestNativeIngressTransportErrorReturns502AndDoesNotCoolAccount(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-transport", "token-transport", antigravity.OAuthClientUnified))
	transportFailure := func(http.RoundTripper) http.RoundTripper {
		return roundTripperFuncIngress(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial failed")
		})
	}
	router := newIngressTestServer(t, cfg, manager, upstream.URL, transportFailure)
	defer router.Close()
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{"X-Agy-Ingress-Key": "ingress-secret"})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), `"error"`) {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	auth, ok := manager.GetByID("auth-transport")
	if !ok || auth == nil {
		t.Fatal("auth missing")
	}
	if auth.Unavailable || !auth.NextRetryAfter.IsZero() {
		t.Fatalf("transport error cooled account: unavailable=%v next=%v last=%+v", auth.Unavailable, auth.NextRetryAfter, auth.LastError)
	}
}

func TestNativeIngressClientCancelDoesNotCoolAccount(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-cancel", "token-cancel", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	ctx, cancel := context.WithCancel(context.Background())
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, router.URL+"/v1internal:streamGenerateContent?alt=sse", strings.NewReader(`{}`))
	if errReq != nil {
		t.Fatal(errReq)
	}
	req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
	done := make(chan struct{})
	go func() {
		resp, errDo := http.DefaultClient.Do(req)
		if errDo == nil && resp != nil {
			_ = resp.Body.Close()
		}
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream request did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("client request did not return after cancel")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		auth, ok := manager.GetByID("auth-cancel")
		if ok && auth != nil && auth.LastError == nil && !auth.Unavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cancel cooled or failed account: %+v", auth)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNativeIngressTerminalPolicyDenialStopsFailover(t *testing.T) {
	var hits atomic.Int32
	const tosBody = `{"error":{"code":403,"message":"disabled for violation of Terms of Service","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION","domain":"cloudcode-pa.googleapis.com","metadata":{}}]}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, tosBody)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "auth-tos-a", "token-tos-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-tos-b", "token-tos-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", []byte(`{}`), map[string]string{"X-Agy-Ingress-Key": "ingress-secret"})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "TOS_VIOLATION") {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("terminal policy denial retried across accounts: hits=%d", hits.Load())
	}
}

func TestNativeIngressClientErrorIsNeutral(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"code":400,"message":"bad request"}}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-400", "token-400", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{"X-Agy-Ingress-Key": "ingress-secret"})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "bad request") {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	auth, ok := manager.GetByID("auth-400")
	if !ok || auth == nil {
		t.Fatal("auth missing")
	}
	if auth.LastError != nil || auth.Unavailable {
		t.Fatalf("400 client error recorded as account failure: %+v", auth.LastError)
	}
	if hits.Load() != 1 {
		t.Fatalf("400 retried: hits=%d", hits.Load())
	}
}

func TestNativeIngressTruncatedStreamAbortsConnection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("upstream response writer does not support hijacking")
			return
		}
		conn, buf, errHijack := hijacker.Hijack()
		if errHijack != nil {
			t.Error(errHijack)
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
		_, _ = buf.WriteString("c\r\ndata: first\n\r\n")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-trunc", "token-trunc", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	req, errReq := http.NewRequest(http.MethodPost, router.URL+"/v1internal:streamGenerateContent?alt=sse", strings.NewReader(`{}`))
	if errReq != nil {
		t.Fatal(errReq)
	}
	req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatalf("Do: %v", errDo)
	}
	body, errRead := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if errRead == nil {
		t.Fatalf("truncated upstream stream ended cleanly with %q", body)
	}
	if !strings.Contains(string(body), "data: first") {
		t.Fatalf("first chunk missing before abort: %q", body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		auth, ok := manager.GetByID("auth-trunc")
		if ok && auth != nil && auth.Failed > 0 && !auth.Unavailable && auth.NextRetryAfter.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream truncation not recorded without cooldown: %+v", auth)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNativeIngressOptionsRequiresKeyThroughCORS(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("OPTIONS reached upstream")
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-options", "token-options", antigravity.OAuthClientUnified))
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(corsMiddleware())
	server := &Server{
		engine:   engine,
		cfg:      cfg,
		handlers: handlers.NewBaseAPIHandlers(effectiveSDKConfig(cfg), manager),
	}
	engine.NoRoute(server.pluginManagementNoRoute)
	router := httptest.NewServer(engine)
	defer router.Close()
	req, _ := http.NewRequest(http.MethodOptions, router.URL+"/v1internal:loadCodeAssist", nil)
	req.Header.Set("X-Agy-Ingress-Key", "wrong")
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatal(errDo)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("OPTIONS with wrong key status=%d, want 401", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodOptions, router.URL+"/v1internal:loadCodeAssist", nil)
	req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
	resp, errDo = http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatal(errDo)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS with valid key status=%d, want 204", resp.StatusCode)
	}
}

func TestNativeIngressResponseEncodingHonorsCallerAcceptEncoding(t *testing.T) {
	const upstreamPayload = `{"response":{"candidates":[{"content":{"parts":[{"text":"pong"}]}}]}}`
	var upstreamAccept atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAccept.Store(r.Header.Get("Accept-Encoding"))
		var compressed bytes.Buffer
		zw := gzip.NewWriter(&compressed)
		_, _ = zw.Write([]byte(upstreamPayload))
		_ = zw.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", compressed.Len()))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(compressed.Bytes())
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-gzip", "token-gzip", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	doRequest := func(acceptEncoding string) (*http.Response, []byte) {
		t.Helper()
		req, errReq := http.NewRequest(http.MethodPost, router.URL+"/v1internal:generateContent", strings.NewReader(`{}`))
		if errReq != nil {
			t.Fatal(errReq)
		}
		req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
		req.Header.Set("Content-Type", "application/json")
		if acceptEncoding != "" {
			req.Header.Set("Accept-Encoding", acceptEncoding)
		}
		resp, errDo := client.Do(req)
		if errDo != nil {
			t.Fatalf("Do: %v", errDo)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if got := upstreamAccept.Load(); got != "gzip" {
			t.Fatalf("upstream Accept-Encoding=%q, want gzip", got)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		return resp, body
	}

	for _, accept := range []string{"", "identity"} {
		resp, body := doRequest(accept)
		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Fatalf("accept=%q Content-Encoding=%q, want empty", accept, got)
		}
		if string(body) != upstreamPayload {
			t.Fatalf("accept=%q body=%q, want decoded payload", accept, body)
		}
	}
	resp, body := doRequest("gzip")
	if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("accept=gzip Content-Encoding=%q, want gzip", got)
	}
	reader, errGzip := gzip.NewReader(bytes.NewReader(body))
	if errGzip != nil {
		t.Fatalf("response is not valid gzip: %v", errGzip)
	}
	decoded, _ := io.ReadAll(reader)
	_ = reader.Close()
	if string(decoded) != upstreamPayload {
		t.Fatalf("accept=gzip decoded body=%q", decoded)
	}
}

func TestNativeIngressConcurrencyCapReturns503(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrent = 1
	cfg.Ingress.QueueWaitSeconds = -1
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-cap", "token-cap", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	firstDone := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		firstDone <- resp.StatusCode
	}()
	<-started
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second request status=%d body=%s, want 503", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("capacity rejection missing Retry-After")
	}
	close(release)
	if status := <-firstDone; status != http.StatusOK {
		t.Fatalf("first request status=%d", status)
	}
	// Once the in-flight request finishes, capacity is released for a new call.
	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-release status=%d, want 200", resp.StatusCode)
	}
}

func TestNativeIngressQueuesGenerationAndIsolatesTelemetry(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isNativeGenerationPath(r.URL.Path) {
			started <- struct{}{}
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrent = 1
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-queue", "token-queue", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()
	call := func(method string) int {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:"+method, []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	statuses := make(chan int, 2)
	for range 2 {
		go func() { statuses <- call("generateContent") }()
	}
	<-started
	// Generation is saturated, yet telemetry still gets through.
	if status := call("recordTrajectoryAnalytics"); status != http.StatusOK {
		t.Fatalf("telemetry status=%d while generation is saturated, want 200", status)
	}
	if len(started) != 0 {
		t.Fatal("second generation request reached upstream above the cap")
	}
	close(release)
	for range 2 {
		if status := <-statuses; status != http.StatusOK {
			t.Fatalf("generation status=%d, want 200 after queueing", status)
		}
	}
}

func TestNativeIngressConcurrencyGateQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var gate nativeIngressConcurrencyGate
		ctx := context.Background()
		if !gate.acquire(ctx, 1, 0) {
			t.Fatal("first acquire must succeed")
		}
		if gate.acquire(ctx, 1, 0) {
			t.Fatal("acquire without wait must fail at capacity")
		}
		start := time.Now()
		if gate.acquire(ctx, 1, 5*time.Second) {
			t.Fatal("acquire must fail once the wait expires")
		}
		if waited := time.Since(start); waited != 5*time.Second {
			t.Fatalf("waited %s, want 5s", waited)
		}

		cancelled, cancel := context.WithCancel(ctx)
		cancelledResult := make(chan bool, 1)
		go func() { cancelledResult <- gate.acquire(cancelled, 1, time.Hour) }()
		synctest.Wait()

		order := make(chan int, 2)
		for id := range 2 {
			go func() {
				if gate.acquire(ctx, 1, time.Hour) {
					order <- id
				}
			}()
			synctest.Wait()
		}
		cancel()
		if <-cancelledResult {
			t.Fatal("cancelled waiter must not acquire")
		}
		for want := range 2 {
			gate.release()
			if got := <-order; got != want {
				t.Fatalf("slot granted to waiter %d, want %d", got, want)
			}
		}
		gate.release()
		if gate.active != 0 || len(gate.waiters) != 0 {
			t.Fatalf("gate leaked: active=%d waiters=%d", gate.active, len(gate.waiters))
		}
	})
}

func TestNativeIngressConcurrencyGateRaisedLimitAdmitsWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var gate nativeIngressConcurrencyGate
		ctx := context.Background()
		gate.acquire(ctx, 1, 0)
		waiter := make(chan bool, 1)
		go func() { waiter <- gate.acquire(ctx, 1, time.Hour) }()
		synctest.Wait()
		if !gate.acquire(ctx, 3, 0) {
			t.Fatal("acquire must succeed under the raised limit")
		}
		if !<-waiter {
			t.Fatal("queued waiter must be admitted under the raised limit")
		}
	})
}

func TestNativeIngressMapsMiddlewareMaxBytesErrorTo413(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("oversized request reached upstream")
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.MaxRequestBodyBytes = 8
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-413", "token-413", antigravity.OAuthClientUnified))
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	server := &Server{
		engine:   engine,
		cfg:      cfg,
		handlers: handlers.NewBaseAPIHandlers(effectiveSDKConfig(cfg), manager),
	}
	engine.Use(server.maxRequestBodyBytesMiddleware())
	engine.NoRoute(server.pluginManagementNoRoute)
	router := httptest.NewServer(engine)
	defer router.Close()

	// Unknown Content-Length forces the middleware's MaxBytesReader rather than
	// its early Content-Length rejection, exercising the handler's error mapping.
	req, errReq := http.NewRequest(http.MethodPost, router.URL+"/v1internal:generateContent", io.NopCloser(strings.NewReader(strings.Repeat("a", 32))))
	if errReq != nil {
		t.Fatal(errReq)
	}
	req.ContentLength = -1
	req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
	req.Header.Set("Content-Type", "application/json")
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatal(errDo)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s, want 413", resp.StatusCode, body)
	}
}

func TestNativeIngressFallbackSkipsVerifiedCatalogWithoutRequestedModel(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		tokens = append(tokens, token)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "auth-catalog-a", "token-catalog-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-catalog-b", "token-catalog-b", antigravity.OAuthClientUnified),
	)
	registry.GetGlobalRegistry().UnregisterClient("auth-catalog-a")
	registry.GetGlobalRegistry().RegisterClient("auth-catalog-a", "antigravity", []*registry.ModelInfo{{ID: "gemini-4-carbon-high"}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient("auth-catalog-a") })
	authA, okAuth := manager.GetByID("auth-catalog-a")
	if !okAuth || authA == nil {
		t.Fatal("auth-catalog-a missing")
	}
	if !manager.StoreAntigravityModelCatalog(context.Background(), authA, map[string]string{"gemini-4-carbon-high": "MODEL_M660"}, nil, nil) {
		t.Fatal("StoreAntigravityModelCatalog(auth-catalog-a) = false")
	}
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	headers := map[string]string{"X-Agy-Ingress-Key": "ingress-secret", "Content-Type": "application/json"}
	payload := []byte(`{"model":"gemini-4-argon-high","request":{"labels":{"cascade_id":"catalog-c"},"sessionId":"sess-c"}}`)
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", payload, headers)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mixed pool status=%d body=%s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Agy-Account-Id") != "auth-catalog-b" {
		t.Fatalf("selected account=%q, want auth-catalog-b with unknown catalog", resp.Header.Get("X-Agy-Account-Id"))
	}
	mu.Lock()
	seen := append([]string(nil), tokens...)
	mu.Unlock()
	if len(seen) != 1 || seen[0] != "token-catalog-b" {
		t.Fatalf("upstream tokens=%v, want [token-catalog-b]", seen)
	}

	// When the only account has a verified catalog excluding the model, fail
	// locally instead of sending an avoidable upstream request.
	managerOnlyA := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-catalog-only", "token-only", antigravity.OAuthClientUnified))
	onlyA, _ := managerOnlyA.GetByID("auth-catalog-only")
	if !managerOnlyA.StoreAntigravityModelCatalog(context.Background(), onlyA, map[string]string{"gemini-4-carbon-high": "MODEL_M660"}, nil, nil) {
		t.Fatal("StoreAntigravityModelCatalog(auth-catalog-only) = false")
	}
	registry.GetGlobalRegistry().UnregisterClient("auth-catalog-only")
	registry.GetGlobalRegistry().RegisterClient("auth-catalog-only", "antigravity", []*registry.ModelInfo{{ID: "gemini-4-carbon-high"}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient("auth-catalog-only") })
	routerOnlyA := newIngressTestServer(t, cfg, managerOnlyA, upstream.URL, nil)
	defer routerOnlyA.Close()
	resp = doIngressRequest(t, routerOnlyA.URL, http.MethodPost, "/v1internal:generateContent", payload, headers)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("only incapable verified account status=%d body=%s, want 404", resp.StatusCode, body)
	}
	mu.Lock()
	seenAfter := len(tokens)
	mu.Unlock()
	if seenAfter != 1 {
		t.Fatalf("incapable account reached upstream: tokens=%v", tokens)
	}
}

func TestNativeIngressRoutesEachReleaseToItsOwnAccounts(t *testing.T) {
	agents := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agents <- r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	accounts := []struct{ id, version, osType, arch string }{
		{"auth-previous", antigravity.PreviousApprovedCLIVersion, "linux", "amd64"},
		{"auth-retained", antigravity.RetainedApprovedCLIVersion, "linux", "amd64"},
		{"auth-current", antigravity.ApprovedCLIVersion, "linux", "amd64"},
		// These share version and changelist with auth-current; only the release
		// digest tells the platforms apart.
		{"auth-darwin", antigravity.ApprovedCLIDarwinARM64Version, "darwin", "arm64"},
		{"auth-windows", antigravity.ApprovedCLIWindowsAMD64Version, "windows", "amd64"},
	}
	auths := make([]*coreauth.Auth, 0, len(accounts))
	profiles := make([]antigravity.ClientProfile, 0, len(accounts))
	for _, account := range accounts {
		profile, errProfile := antigravity.NewClientProfileForPlatform(account.id, account.id+"@example.com", true, account.version, account.osType, account.arch, time.Now())
		if errProfile != nil {
			t.Fatal(errProfile)
		}
		auth := ingressTestAuth(t, account.id, "token-"+account.id, antigravity.OAuthClientUnified)
		auth.Metadata["client_profile"] = profile
		auths = append(auths, auth)
		profiles = append(profiles, profile)
	}
	router := newIngressTestServer(t, cfg, newIngressTestManager(t, cfg, auths...), upstream.URL, nil)
	defer router.Close()
	for index, profile := range profiles {
		id := accounts[index].id
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"X-Agy-CLI-Version": profile.CLIVersion,
			"X-Agy-CLI-Cl":      profile.CL,
			"X-Agy-Pin-SHA256":  profile.PinnedReleaseSHA256,
		})
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Agy-Account-Id") != id {
			t.Fatalf("%s: status=%d account=%q body=%s", id, resp.StatusCode, resp.Header.Get("X-Agy-Account-Id"), body)
		}
		if got := <-agents; got != profile.UserAgent() {
			t.Fatalf("%s: upstream User-Agent=%q want %q", id, got, profile.UserAgent())
		}
	}
}

func ingressOKUpstream(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func postIngress(t *testing.T, router *httptest.Server, path, clientID, body string) (int, string) {
	t.Helper()
	resp := doIngressRequest(t, router.URL, http.MethodPost, path, []byte(body), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
		"X-Agy-Client-Id":   clientID,
	})
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("X-Agy-Account-Id")
}

func TestNativeIngressKeepsClientSessionRPCsOnOneAccount(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(ingressOKUpstream))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "session-a", "token-session-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "session-b", "token-session-b", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "session-c", "token-session-c", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	const clientID = "client-session-continuity"
	_, owner := postIngress(t, router, "/v1internal:loadCodeAssist", clientID, `{"metadata":{"ideType":"ANTIGRAVITY"}}`)
	if owner == "" {
		t.Fatal("first control-plane call did not select an account")
	}
	steps := []struct {
		path string
		body string
	}{
		{"/v1internal:fetchAvailableModels", `{"project":"aicode-consumers"}`},
		{"/v1internal:retrieveUserQuotaSummary", `{"project":"aicode-consumers"}`},
		{"/v1internal:fetchUserInfo", `{"project":"aicode-consumers"}`},
		{"/v1internal:streamGenerateContent", `{"model":"gemini-helium-high","request":{"sessionId":"sess-1","labels":{"cascade_id":"cascade-1","trajectory_id":"traj-1"}}}`},
		{"/v1internal:writeTrajectoryAcls", `{"trajectoryId":"traj-1"}`},
		{"/v1internal:recordTrajectoryAnalytics", `{"trajectory":{"trajectoryId":"traj-1"},"metadata":{}}`},
		{"/v1internal:generateVideo", `{"model":"veo-3","prompt":"test"}`},
		{"/v1internal:getVideoOperation", `{"operation":"operations/1"}`},
	}
	for _, step := range steps {
		status, account := postIngress(t, router, step.path, clientID, step.body)
		if status != http.StatusOK {
			t.Fatalf("%s status=%d, want 200", step.path, status)
		}
		if account != owner {
			t.Fatalf("%s used account %q, want session owner %q", step.path, account, owner)
		}
	}
}

func TestNativeIngressTrajectoryRPCsFollowGeneratorAccount(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(ingressOKUpstream))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "traj-a", "token-traj-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "traj-b", "token-traj-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	const clientID = "client-trajectory-first"
	status, owner := postIngress(t, router, "/v1internal:streamGenerateContent", clientID,
		`{"model":"gemini-helium-high","request":{"sessionId":"traj-sess","labels":{"cascade_id":"traj-cascade","trajectory_id":"traj-first"}}}`)
	if status != http.StatusOK || owner == "" {
		t.Fatalf("generation status=%d owner=%q", status, owner)
	}
	for _, step := range []struct {
		path string
		body string
	}{
		{"/v1internal:writeTrajectoryAcls", `{"trajectoryId":"traj-first"}`},
		{"/v1internal:recordTrajectoryAnalytics", `{"trajectory":{"trajectoryId":"traj-first"},"metadata":{}}`},
		{"/v1internal:loadCodeAssist", `{"metadata":{"ideType":"ANTIGRAVITY"}}`},
	} {
		status, account := postIngress(t, router, step.path, clientID, step.body)
		if status != http.StatusOK || account != owner {
			t.Fatalf("%s status=%d account=%q, want %q", step.path, status, account, owner)
		}
	}
}

func TestNativeIngressTOSViolationArmsPoolPause(t *testing.T) {
	var hits atomic.Int32
	const tosBody = `{"error":{"code":403,"message":"This service has been disabled in this account for violation of Terms of Service.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION","domain":"cloudcode-pa.googleapis.com","metadata":{}}]}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, tosBody)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Antigravity.TOSPauseWindow = "1h"
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "tos-a", "token-tos-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "tos-b", "token-tos-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	first := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse",
		[]byte(`{"model":"gemini-helium-high","request":{"sessionId":"tos-sess","labels":{"cascade_id":"tos-cascade"}}}`),
		map[string]string{"X-Agy-Ingress-Key": "ingress-secret", "Content-Type": "application/json", "X-Agy-Client-Id": "tos-client"})
	firstBody, _ := io.ReadAll(first.Body)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusForbidden || !strings.Contains(string(firstBody), "TOS_VIOLATION") {
		t.Fatalf("first status=%d body=%s", first.StatusCode, firstBody)
	}
	second := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:loadCodeAssist",
		[]byte(`{"metadata":{"ideType":"ANTIGRAVITY"}}`),
		map[string]string{"X-Agy-Ingress-Key": "ingress-secret", "Content-Type": "application/json", "X-Agy-Client-Id": "tos-client-2"})
	secondBody, _ := io.ReadAll(second.Body)
	_ = second.Body.Close()
	if second.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(secondBody), "pool paused after TOS_VIOLATION") {
		t.Fatalf("second status=%d body=%s, want pool pause 503", second.StatusCode, secondBody)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits=%d, want 1 (pool pause must stop sibling accounts)", hits.Load())
	}
}
