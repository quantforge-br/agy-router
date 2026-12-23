package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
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

func ingressTestAuth(t *testing.T, id, token, upstreamURL, oauthClient string) *coreauth.Auth {
	t.Helper()
	metadata := map[string]any{
		"type":           "antigravity",
		"email":          id + "@example.com",
		"access_token":   token,
		"refresh_token":  "refresh-" + id,
		"expired":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"project_id":     "aicode-consumers",
		"base_url":       upstreamURL,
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

func newIngressTestServer(t *testing.T, cfg *config.Config, manager *coreauth.Manager, decorator httptransport.Decorator) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	if decorator != nil {
		engine.Use(func(c *gin.Context) {
			ctx := httptransport.WithDecorator(c.Request.Context(), decorator)
			c.Request = c.Request.WithContext(ctx)
			c.Next()
		})
	}
	server := &Server{
		engine:   engine,
		cfg:      cfg,
		handlers: handlers.NewBaseAPIHandlers(effectiveSDKConfig(cfg), manager),
		mgmtV8:   nil,
	}
	engine.NoRoute(server.pluginManagementNoRoute)
	return httptest.NewServer(engine)
}

func ingressConfig(upstreamURL string) *config.Config {
	cfg := &config.Config{}
	cfg.Ingress.Key = "ingress-secret"
	cfg.Ingress.Header = "X-Agy-Ingress-Key"
	cfg.Ingress.KeyFile = ""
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
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-a", "token-a", upstream.URL, antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, nil)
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
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-unified", "token-unified", upstream.URL, antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, nil)
	defer router.Close()

	payload := []byte(`{"project":"aicode-consumers","requestId":"agent/cascade-1/123/traj-1/1","request":{"contents":[],"labels":{"cascade_id":"cascade-1","root_cascade_id":"root-1","trajectory_id":"traj-1","request_id":"req-1"},"sessionId":"sess-1"}}`)
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse&foo=bar", payload, map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
		"Authorization":     "Bearer local-cli-token",
		"X-Agy-CLI-Version": "1.6.3",
		"X-Agy-CLI-Cl":      "1050865876",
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
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-legacy", "token-legacy", upstream.URL, antigravity.OAuthClientConsumer))
	router := newIngressTestServer(t, cfg, manager, nil)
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
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-sse", "token-sse", upstream.URL, antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, nil)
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
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-stream", "token-stream", upstream.URL, antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, nil)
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
		ingressTestAuth(t, "auth-a", "token-a", upstream.URL, antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-b", "token-b", upstream.URL, antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, nil)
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
	auth := ingressTestAuth(t, "auth-refresh", "token-old", upstream.URL, antigravity.OAuthClientUnified)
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
	router := newIngressTestServer(t, cfg, manager, decorator)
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
		ingressTestAuth(t, "auth-a", "token-a", upstream.URL, antigravity.OAuthClientUnified),
		ingressTestAuth(t, "auth-b", "token-b", upstream.URL, antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, nil)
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
