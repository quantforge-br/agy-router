package management

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type stubAntigravityUnifiedOAuthService struct {
	stubAntigravityPKCEOAuthService
	muUnified       sync.Mutex
	redirectURI     string
	unifiedCode     string
	licensesCalls   int
	modelsCalls     int
	modelsProjectID string
}

func (s *stubAntigravityUnifiedOAuthService) BuildUnifiedAuthURLWithPKCE(state, redirectURI, codeChallenge string) string {
	s.mu.Lock()
	s.state = state
	s.codeChallenge = codeChallenge
	s.mu.Unlock()
	s.muUnified.Lock()
	s.redirectURI = redirectURI
	s.muUnified.Unlock()
	return antigravity.NewAntigravityAuth(nil, nil).BuildUnifiedAuthURLWithPKCE(state, redirectURI, codeChallenge)
}

func (s *stubAntigravityUnifiedOAuthService) FetchLoginLicenses(_ context.Context, accessToken string) error {
	s.muUnified.Lock()
	s.licensesCalls++
	s.muUnified.Unlock()
	return nil
}

func (s *stubAntigravityUnifiedOAuthService) FetchLoginAvailableModels(_ context.Context, accessToken, projectID string) error {
	s.muUnified.Lock()
	s.modelsCalls++
	s.modelsProjectID = projectID
	s.muUnified.Unlock()
	return nil
}

func (s *stubAntigravityUnifiedOAuthService) ExchangeUnifiedCodeForTokensWithPKCE(_ context.Context, code, redirectURI, codeVerifier string) (*antigravity.TokenResponse, error) {
	s.mu.Lock()
	s.codeVerifier = codeVerifier
	s.mu.Unlock()
	s.muUnified.Lock()
	s.redirectURI = redirectURI
	s.unifiedCode = code
	s.muUnified.Unlock()
	return &antigravity.TokenResponse{
		AccessToken:  "ag-unified-access-" + code,
		RefreshToken: "ag-unified-refresh-" + code,
		ExpiresIn:    3600,
		TokenType:    "Bearer",
		Scope:        "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/aicode",
		OAuthClient:  antigravity.OAuthClientUnified,
	}, nil
}

func TestStartOAuthV8AntigravityUnifiedNativeRedirectFlow(t *testing.T) {
	gin.SetMode(gin.TestMode)

	stub := &stubAntigravityUnifiedOAuthService{
		stubAntigravityPKCEOAuthService: stubAntigravityPKCEOAuthService{
			stubAntigravityProjectOAuthService: stubAntigravityProjectOAuthService{
				email:     "user@example.com",
				projectID: "aicode-consumers",
			},
		},
	}
	origFactory := newAntigravityOAuthService
	newAntigravityOAuthService = func(*config.Config) antigravityOAuthService { return stub }
	t.Cleanup(func() { newAntigravityOAuthService = origFactory })

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)

	router := gin.New()
	router.POST("/v8/management/oauth/auth-url", h.StartOAuthV8)
	router.POST("/v8/management/oauth/callback", h.PostOAuthCallbackV8)
	router.GET("/status", h.GetAuthStatus)

	startRec := httptest.NewRecorder()
	startReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/auth-url", strings.NewReader(`{"provider":"antigravity"}`))
	startReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("StartOAuthV8 status = %d, body = %s", startRec.Code, startRec.Body.String())
	}

	var startResp struct {
		State string `json:"state"`
		URL   string `json:"url"`
	}
	if errUnmarshal := json.Unmarshal(startRec.Body.Bytes(), &startResp); errUnmarshal != nil {
		t.Fatalf("unmarshal start response: %v", errUnmarshal)
	}
	t.Cleanup(func() { CancelOAuthSession(startResp.State) })

	wantRedirect := antigravity.NativeCallbackURI
	parsedURL, errParse := url.Parse(startResp.URL)
	if errParse != nil {
		t.Fatalf("parse auth URL: %v", errParse)
	}
	q := parsedURL.Query()
	if q.Get("client_id") != antigravity.UnifiedClientID {
		t.Fatalf("client_id = %q, want %q", q.Get("client_id"), antigravity.UnifiedClientID)
	}
	if q.Get("redirect_uri") != wantRedirect {
		t.Fatalf("redirect_uri = %q, want %q", q.Get("redirect_uri"), wantRedirect)
	}
	if q.Get("scope") != antigravity.FlexibleAPIScope {
		t.Fatalf("scope = %q, want %q", q.Get("scope"), antigravity.FlexibleAPIScope)
	}

	// Standard WebUI payload: only {provider, redirect_url} without top-level state.
	cbURL := wantRedirect + "?state=" + url.QueryEscape(startResp.State) + "&code=4/0LoopbackUnifiedCode"
	cbBody := `{"provider":"antigravity","redirect_url":"` + cbURL + `"}`
	cbRec := httptest.NewRecorder()
	cbReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/callback", strings.NewReader(cbBody))
	cbReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("PostOAuthCallbackV8 status = %d, body = %s", cbRec.Code, cbRec.Body.String())
	}

	statusResp := waitForOAuthStatus(t, router, startResp.State)
	if statusResp.Status != "ok" {
		t.Fatalf("status = %#v, want ok", statusResp)
	}

	stub.mu.Lock()
	challenge := stub.codeChallenge
	verifier := stub.codeVerifier
	stub.mu.Unlock()
	digest := sha256.Sum256([]byte(verifier))
	if want := base64.RawURLEncoding.EncodeToString(digest[:]); challenge != want {
		t.Fatalf("PKCE challenge %q != SHA256(verifier) %q", challenge, want)
	}

	stub.muUnified.Lock()
	gotRedirect := stub.redirectURI
	gotCode := stub.unifiedCode
	gotLicenses := stub.licensesCalls
	gotModels := stub.modelsCalls
	gotModelsProject := stub.modelsProjectID
	stub.muUnified.Unlock()
	if gotRedirect != wantRedirect || gotCode != "4/0LoopbackUnifiedCode" {
		t.Fatalf("unified exchange got (redirect=%q, code=%q)", gotRedirect, gotCode)
	}
	if gotLicenses != 1 || gotModels != 1 || gotModelsProject != "aicode-consumers" {
		t.Fatalf("login onboarding calls = licenses %d, models %d project %q; want 1, 1, aicode-consumers", gotLicenses, gotModels, gotModelsProject)
	}

	expectedFile := filepath.Join(authDir, "antigravity-"+antigravity.LoginAccountBinding("10001")+".json")
	rawSaved, errRead := os.ReadFile(expectedFile)
	if errRead != nil {
		t.Fatalf("read saved credential: %v", errRead)
	}
	var saved map[string]any
	if errUnmarshal := json.Unmarshal(rawSaved, &saved); errUnmarshal != nil {
		t.Fatalf("unmarshal saved credential: %v", errUnmarshal)
	}
	if saved[antigravity.OAuthClientMetadataKey] != antigravity.OAuthClientUnified {
		t.Fatalf("saved oauth_client = %v, want %q", saved[antigravity.OAuthClientMetadataKey], antigravity.OAuthClientUnified)
	}
}

func TestStartOAuthV8AntigravityTargetedUnifiedRecoveryPreservesDeviceIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		email    = "recovery-parity@example.com"
		subject  = "10001"
		fileName = "antigravity-recovery-parity@example.com.json"
	)
	stub := &stubAntigravityUnifiedOAuthService{
		stubAntigravityPKCEOAuthService: stubAntigravityPKCEOAuthService{
			stubAntigravityProjectOAuthService: stubAntigravityProjectOAuthService{
				email:     email,
				projectID: "aicode-consumers",
			},
		},
	}
	origFactory := newAntigravityOAuthService
	newAntigravityOAuthService = func(*config.Config) antigravityOAuthService { return stub }
	t.Cleanup(func() { newAntigravityOAuthService = origFactory })

	authDir := t.TempDir()
	filePath := filepath.Join(authDir, fileName)
	seedTime := time.Now().Add(-48 * time.Hour).UTC()
	seedProfile, errProfile := antigravity.NewClientProfile(fileName, email, false, seedTime)
	if errProfile != nil {
		t.Fatalf("seed profile: %v", errProfile)
	}
	seedProfile, errProfile = seedProfile.WithRelease(antigravity.PreviousApprovedCLIVersion, seedTime)
	if errProfile != nil {
		t.Fatalf("seed profile previous release: %v", errProfile)
	}
	seedProfileRaw, errMarshalProfile := json.Marshal(seedProfile)
	if errMarshalProfile != nil {
		t.Fatalf("marshal seed profile: %v", errMarshalProfile)
	}
	var seedProfileMap map[string]any
	if errUnmarshal := json.Unmarshal(seedProfileRaw, &seedProfileMap); errUnmarshal != nil {
		t.Fatalf("unmarshal seed profile: %v", errUnmarshal)
	}
	initialDoc := map[string]any{
		"type":           "antigravity",
		"email":          email,
		"access_token":   "legacy-access",
		"refresh_token":  "legacy-refresh",
		"proxy_url":      "http://127.0.0.1:8888",
		"priority":       4,
		"client_profile": seedProfileMap,
	}
	initialRaw, errMarshalInitial := json.Marshal(initialDoc)
	if errMarshalInitial != nil {
		t.Fatalf("marshal initial auth file: %v", errMarshalInitial)
	}
	if errWrite := os.WriteFile(filePath, initialRaw, 0o600); errWrite != nil {
		t.Fatalf("write initial auth file: %v", errWrite)
	}

	manager := coreauth.NewManager(nil, nil, nil)
	if _, errRegister := manager.Register(context.Background(), &coreauth.Auth{
		ID:       fileName,
		FileName: fileName,
		Provider: "antigravity",
		Metadata: initialDoc,
		Attributes: map[string]string{
			coreauth.AttributePath: filePath,
		},
	}); errRegister != nil {
		t.Fatalf("register initial auth: %v", errRegister)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)

	router := gin.New()
	router.POST("/v8/management/oauth/auth-url", h.StartOAuthV8)
	router.POST("/v8/management/oauth/callback", h.PostOAuthCallbackV8)
	router.GET("/v8/management/oauth/status", h.GetAuthStatus)

	startRec := httptest.NewRecorder()
	startReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/auth-url",
		strings.NewReader(`{"provider":"antigravity","name":"`+fileName+`"}`))
	startReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("StartOAuthV8 status = %d, body = %s", startRec.Code, startRec.Body.String())
	}
	var startResp struct {
		State        string `json:"state"`
		TargetAuthID string `json:"target_auth_id"`
		URL          string `json:"url"`
	}
	if errUnmarshal := json.Unmarshal(startRec.Body.Bytes(), &startResp); errUnmarshal != nil {
		t.Fatalf("unmarshal start response: %v", errUnmarshal)
	}
	t.Cleanup(func() { CancelOAuthSession(startResp.State) })
	if startResp.TargetAuthID != fileName {
		t.Fatalf("target_auth_id = %q, want %q", startResp.TargetAuthID, fileName)
	}
	parsedURL, errParse := url.Parse(startResp.URL)
	if errParse != nil {
		t.Fatalf("parse auth URL: %v", errParse)
	}
	if q := parsedURL.Query(); q.Get("client_id") != antigravity.UnifiedClientID || q.Get("scope") != antigravity.FlexibleAPIScope {
		t.Fatalf("targeted unified auth params = %v", q)
	}

	callbackRec := httptest.NewRecorder()
	callbackReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/callback",
		strings.NewReader(`{"provider":"antigravity","state":"`+startResp.State+`","code":"unified-recovery-code"}`))
	callbackReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(callbackRec, callbackReq)
	if callbackRec.Code != http.StatusOK {
		t.Fatalf("PostOAuthCallbackV8 status = %d, body = %s", callbackRec.Code, callbackRec.Body.String())
	}
	statusResp := pollOAuthStatusUntilDone(t, router, startResp.State)
	if statusResp["status"] != "ok" || statusResp["saved"] != true || statusResp["adopted"] != true {
		t.Fatalf("targeted recovery status = %#v, want ok/saved/adopted", statusResp)
	}

	entries, errReadDir := os.ReadDir(authDir)
	if errReadDir != nil {
		t.Fatalf("read auth dir: %v", errReadDir)
	}
	jsonFiles := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			jsonFiles++
		}
	}
	if jsonFiles != 1 {
		t.Fatalf("auth dir has %d json files, want only the recovered target", jsonFiles)
	}
	rawSaved, errRead := os.ReadFile(filePath)
	if errRead != nil {
		t.Fatalf("read recovered file: %v", errRead)
	}
	var saved map[string]any
	if errUnmarshal := json.Unmarshal(rawSaved, &saved); errUnmarshal != nil {
		t.Fatalf("unmarshal recovered file: %v", errUnmarshal)
	}
	if saved[antigravity.OAuthClientMetadataKey] != antigravity.OAuthClientUnified ||
		saved["access_token"] != "ag-unified-access-unified-recovery-code" {
		t.Fatalf("targeted unified recovery metadata mismatch: %#v", saved)
	}
	if saved["proxy_url"] != "http://127.0.0.1:8888" || saved["priority"] != float64(4) {
		t.Fatalf("targeted recovery lost operator fields: %#v", saved)
	}
	recoveredProfile, okRecovered := antigravity.ProfileForMetadata(saved)
	if !okRecovered {
		t.Fatalf("targeted recovery lost client_profile: %#v", saved["client_profile"])
	}
	if recoveredProfile.ProfileID != seedProfile.ProfileID ||
		recoveredProfile.InstallationID != seedProfile.InstallationID ||
		recoveredProfile.InstallationUUID != seedProfile.InstallationUUID ||
		recoveredProfile.GeneratedAt != seedProfile.GeneratedAt {
		t.Fatalf("targeted recovery changed device identity: got %+v, seed %+v", recoveredProfile, seedProfile)
	}
	if recoveredProfile.OAuthClient != antigravity.OAuthClientUnified ||
		recoveredProfile.CLIVersion != antigravity.ApprovedCLIVersion ||
		recoveredProfile.CL != antigravity.ApprovedCLIChangelist ||
		recoveredProfile.PinnedReleaseSHA256 != antigravity.ApprovedReleaseSHA256 {
		t.Fatalf("targeted recovery did not refresh release/oauth profile: %+v", recoveredProfile)
	}
	registered, okRegistered := manager.GetByID(fileName)
	if !okRegistered || registered == nil {
		t.Fatal("recovered credential was not adopted into the runtime manager")
	}
	if registered.Metadata[antigravity.OAuthClientMetadataKey] != antigravity.OAuthClientUnified {
		t.Fatalf("runtime oauth_client = %v, want unified", registered.Metadata[antigravity.OAuthClientMetadataKey])
	}
}

func TestRefreshAntigravityOAuthAccessTokenV0VsV8Isolation(t *testing.T) {
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotForm, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-at","expires_in":3600,"token_type":"Bearer"}`))
	}))
	defer srv.Close()

	prevURL := antigravityOAuthTokenURL
	antigravityOAuthTokenURL = srv.URL
	defer func() { antigravityOAuthTokenURL = prevURL }()

	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	auth := &coreauth.Auth{
		ID:       "ag-unified.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"type":          "antigravity",
			"refresh_token": "unified-rt",
			"oauth_client":  "unified",
			"expired":       time.Now().Add(-time.Hour).Format(time.RFC3339),
		},
	}

	// Legacy v0 path (allowUnified=false) must retain original Consumer client behavior.
	tokV0, errV0 := h.refreshAntigravityOAuthAccessToken(context.Background(), auth, "")
	if errV0 != nil || tokV0 != "new-at" {
		t.Fatalf("v0 refreshAntigravityOAuthAccessToken() = (%q, %v), want (new-at, nil)", tokV0, errV0)
	}
	if gotForm.Get("client_id") != antigravity.ClientID || gotForm.Get("client_secret") != antigravity.ClientSecret {
		t.Fatalf("v0 refresh used client (%q, %q), want legacy consumer", gotForm.Get("client_id"), gotForm.Get("client_secret"))
	}

	// V8 path (allowUnified=true) selects Unified client for unified credentials.
	tokV8, errV8 := h.refreshAntigravityOAuthAccessTokenWithOptions(context.Background(), auth, "", true)
	if errV8 != nil || tokV8 != "new-at" {
		t.Fatalf("v8 refreshAntigravityOAuthAccessTokenWithOptions() = (%q, %v), want (new-at, nil)", tokV8, errV8)
	}
	if gotForm.Get("client_id") != antigravity.UnifiedClientID || gotForm.Get("client_secret") != antigravity.UnifiedClientSecret {
		t.Fatalf("v8 refresh used client (%q, %q), want unified", gotForm.Get("client_id"), gotForm.Get("client_secret"))
	}

	// Verify trusted Cloud Code APICall target gating.
	uGood, _ := url.Parse("https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels")
	uBadHost, _ := url.Parse("https://evil.example.com/v1internal:fetchAvailableModels")
	uAICode, _ := url.Parse("https://aicode.googleapis.com/v1alpha:fetchQuotaStatus")
	if !isTrustedAntigravityCloudCodeAPICallTarget(uGood, "") {
		t.Fatal("expected daily-cloudcode-pa /v1internal target to be trusted")
	}
	if isTrustedAntigravityCloudCodeAPICallTarget(uGood, "evil.example.com") {
		t.Fatal("untrusted Host override must be rejected")
	}
	if isTrustedAntigravityCloudCodeAPICallTarget(uBadHost, "") || isTrustedAntigravityCloudCodeAPICallTarget(uAICode, "") {
		t.Fatal("non-cloudcode or v1alpha targets must not receive automatic Account-Track")
	}
}
