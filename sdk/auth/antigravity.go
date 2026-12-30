package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/browser"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// AntigravityAuthenticator implements OAuth login for the antigravity provider.
type AntigravityAuthenticator struct{}

// NewAntigravityAuthenticator constructs a new authenticator instance.
func NewAntigravityAuthenticator() Authenticator { return &AntigravityAuthenticator{} }

// Provider returns the provider key for antigravity.
func (AntigravityAuthenticator) Provider() string { return "antigravity" }

// RefreshLead instructs the manager to refresh 30 minutes before expiry.
func (AntigravityAuthenticator) RefreshLead() *time.Duration {
	return new(30 * time.Minute)
}

// Login launches the Unified OAuth flow with the native hosted redirect and
// collects the authorization code or callback URL from LoginOptions.Prompt.
func (AntigravityAuthenticator) Login(ctx context.Context, cfg *config.Config, opts *LoginOptions) (*coreauth.Auth, error) {
	if cfg == nil {
		return nil, fmt.Errorf("cliproxy auth: configuration is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts == nil {
		opts = &LoginOptions{}
	}
	if opts.Prompt == nil {
		return nil, fmt.Errorf("antigravity: native OAuth callback requires LoginOptions.Prompt to submit the authorization code or callback URL")
	}
	if errCtx := ctx.Err(); errCtx != nil {
		return nil, errCtx
	}

	authSvc := antigravity.NewAntigravityAuth(cfg, nil)
	authSvc.SetUserAgent(antigravity.DefaultCLIShortUserAgent())

	state, err := misc.GenerateRandomState()
	if err != nil {
		return nil, fmt.Errorf("antigravity: failed to generate state: %w", err)
	}

	pkceCodes, errPKCE := antigravity.GeneratePKCECodes()
	if errPKCE != nil {
		return nil, fmt.Errorf("antigravity: failed to generate PKCE codes: %w", errPKCE)
	}

	redirectURI := antigravity.NativeCallbackURI
	authURL := authSvc.BuildUnifiedAuthURLWithPKCE(state, redirectURI, pkceCodes.CodeChallenge)

	if !opts.NoBrowser {
		fmt.Println("Opening browser for antigravity authentication")
		if !browser.IsAvailable() {
			log.Warn("No browser available; please open the URL manually")
			fmt.Printf("Visit the following URL to continue authentication:\n%s\n", authURL)
		} else if errOpen := browser.OpenURL(authURL); errOpen != nil {
			log.Warnf("Failed to open browser automatically: %v", errOpen)
			fmt.Printf("Visit the following URL to continue authentication:\n%s\n", authURL)
		}
	} else {
		fmt.Printf("Visit the following URL to continue authentication:\n%s\n", authURL)
	}

	if errCtx := ctx.Err(); errCtx != nil {
		return nil, errCtx
	}
	fmt.Println("Waiting for antigravity authentication callback...")
	timeoutTimer := time.NewTimer(5 * time.Minute)
	defer timeoutTimer.Stop()

	const promptText = "Paste the authorization code or callback URL: "
	manualInputCh, manualInputErrCh := misc.AsyncPrompt(opts.Prompt, promptText)
	var cbRes callbackResult
waitForCallback:
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case input := <-manualInputCh:
			manualInputCh = nil
			manualInputErrCh = nil
			parsed, errParse := parseAntigravityPromptInput(input)
			if errParse != nil {
				return nil, errParse
			}
			cbRes = callbackResult{Code: parsed.Code, State: parsed.State, Error: parsed.Error}
			break waitForCallback
		case errManual := <-manualInputErrCh:
			return nil, errManual
		case <-timeoutTimer.C:
			return nil, fmt.Errorf("antigravity: authentication timed out")
		}
	}

	if cbRes.Error != "" {
		return nil, fmt.Errorf("antigravity: authentication denied")
	}
	if cbRes.State != "" && cbRes.State != state {
		return nil, fmt.Errorf("antigravity: invalid state")
	}
	if cbRes.Code == "" {
		return nil, fmt.Errorf("antigravity: missing authorization code")
	}

	return completeAntigravityUnifiedLogin(ctx, authSvc, cbRes.Code, redirectURI, pkceCodes.CodeVerifier)
}

// parseAntigravityPromptInput accepts either a full callback URL or a bare
// Google authorization code (for example 4/0A...). Hostname/path-like strings
// without a scheme are rejected instead of being mistaken for a code.
func parseAntigravityPromptInput(input string) (*misc.OAuthCallback, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, fmt.Errorf("antigravity: missing authorization code")
	}
	parsed, errParse := misc.ParseOAuthCallback(trimmed)
	if errParse == nil {
		return parsed, nil
	}
	if looksLikeBareAuthorizationCode(trimmed) {
		return &misc.OAuthCallback{Code: trimmed}, nil
	}
	return nil, errParse
}

func looksLikeBareAuthorizationCode(value string) bool {
	if strings.ContainsAny(value, " \t\r\n=?#:") {
		return false
	}
	slash := strings.IndexByte(value, '/')
	if slash < 0 {
		return true
	}
	if slash == 0 || slash == len(value)-1 {
		return false
	}
	for _, r := range value[:slash] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func closeAntigravityCallbackServer(srv *http.Server) {
	if errClose := srv.Close(); errClose != nil && !errors.Is(errClose, http.ErrServerClosed) {
		log.Warnf("antigravity callback server close error: %v", errClose)
	}
}

type callbackResult struct {
	Code  string
	Error string
	State string
}

func startAntigravityCallbackServer(port int, expectedState string) (*http.Server, int, <-chan callbackResult, error) {
	if port <= 0 {
		port = antigravity.CallbackPort
	}
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	listener, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, 0, nil, err
	}
	port = listener.Addr().(*net.TCPAddr).Port
	resultCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc(antigravity.CallbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		res := callbackResult{
			Code:  strings.TrimSpace(q.Get("code")),
			Error: strings.TrimSpace(q.Get("error")),
			State: strings.TrimSpace(q.Get("state")),
		}
		if r.Method != http.MethodGet || res.State != expectedState {
			http.Error(w, "Invalid OAuth callback", http.StatusBadRequest)
			return
		}
		body := "<h1>Login failed</h1><p>Please check the CLI output.</p>"
		if res.Code != "" && res.Error == "" {
			body = "<h1>Login successful</h1><p>You can close this window.</p>"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write([]byte(body))
		_ = http.NewResponseController(w).Flush()
		select {
		case resultCh <- res:
		default:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		if errServe := srv.Serve(listener); errServe != nil && !errors.Is(errServe, http.ErrServerClosed) {
			log.Warnf("antigravity callback server error: %v", errServe)
		}
	}()

	return srv, port, resultCh, nil
}

// FetchAntigravityProjectID exposes project discovery for external callers.
func FetchAntigravityProjectID(ctx context.Context, accessToken string, httpClient *http.Client) (string, error) {
	projectID, _, errFetch := FetchAntigravityProjectIDWithTier(ctx, accessToken, httpClient)
	return projectID, errFetch
}

// FetchAntigravityProjectIDWithTier exposes project and paidTier discovery for external callers.
func FetchAntigravityProjectIDWithTier(ctx context.Context, accessToken string, httpClient *http.Client) (string, string, error) {
	cfg := &config.Config{}
	authSvc := antigravity.NewAntigravityAuth(cfg, httpClient)
	return authSvc.FetchProjectIDWithTier(ctx, accessToken)
}

// AntigravityDefaultCallbackPort is the default local port used for Antigravity OAuth loopback callbacks.
const AntigravityDefaultCallbackPort = antigravity.CallbackPort

// AntigravityTokenResponse captures the tokens returned by Antigravity OAuth exchange.
type AntigravityTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	OAuthClient  string `json:"oauth_client,omitempty"`
}

// AntigravityDefaultCallbackURI returns the native redirect URI registered for
// the Antigravity Unified OAuth client.
func AntigravityDefaultCallbackURI() string {
	return antigravity.NativeCallbackURI
}

// antigravityLegacyCallbackURI returns the loopback redirect used by legacy
// Consumer OAuth helpers, whose callers expect a local callback listener.
func antigravityLegacyCallbackURI() string {
	return fmt.Sprintf("http://localhost:%d%s", AntigravityDefaultCallbackPort, antigravity.CallbackPath)
}

// AntigravityAccountTrack returns the X-Aicode-Account-Track header value required
// on Cloud Code v1internal requests for Unified OAuth credentials, or empty string
// for legacy Consumer credentials.
func AntigravityAccountTrack(metadata map[string]any) string {
	return antigravity.AccountTrackForMetadata(metadata)
}

// AntigravityUserAgent returns the canonical User-Agent string used by the Antigravity Hub family.
func AntigravityUserAgent() string {
	return misc.AntigravityUserAgent()
}

// StartAntigravityVersionUpdater starts background refresh for the Antigravity Hub version
// using the inherited process environment proxy settings. If an updater is already active,
// this call is a no-op and preserves the active updater and its proxy configuration.
func StartAntigravityVersionUpdater(ctx context.Context) {
	misc.StartAntigravityVersionUpdater(ctx)
}

// StartAntigravityVersionUpdaterWithProxy starts background refresh for the Antigravity Hub
// version using the configured proxyURL. An empty proxyURL inherits process environment proxies,
// while "direct" or "none" bypasses them. A later call cancels any previous updater goroutine
// and binds the new context and proxy URL.
func StartAntigravityVersionUpdaterWithProxy(ctx context.Context, proxyURL string) {
	misc.StartAntigravityVersionUpdaterWithProxy(ctx, proxyURL)
}

// StartAntigravityVersionUpdaterWithProxyProvider starts background refresh for the Antigravity Hub
// version using proxyProvider to resolve the active proxy setting on each fetch. A later call
// cancels any previous updater goroutine and binds the new context and proxy provider.
func StartAntigravityVersionUpdaterWithProxyProvider(ctx context.Context, proxyProvider func() string) {
	misc.StartAntigravityVersionUpdaterWithProxyProvider(ctx, proxyProvider)
}

// AntigravityRequestUserAgent returns the User-Agent for Antigravity runtime requests,
// falling back to AntigravityUserAgent when userAgent is empty.
func AntigravityRequestUserAgent(userAgent string) string {
	return misc.AntigravityRequestUserAgent(userAgent)
}

// AntigravityPKCECodes exposes PKCE S256 verifier and challenge values for Antigravity OAuth.
type AntigravityPKCECodes = antigravity.PKCECodes

// GenerateAntigravityPKCECodes generates a PKCE S256 verifier and challenge pair.
func GenerateAntigravityPKCECodes() (*AntigravityPKCECodes, error) {
	return antigravity.GeneratePKCECodes()
}

// BuildAntigravityAuthURL generates the OAuth authorization URL for Antigravity.
// If redirectURI is empty, the default loopback callback URI is used.
func BuildAntigravityAuthURL(state, redirectURI string) string {
	return BuildAntigravityAuthURLWithPKCE(state, redirectURI, "")
}

// BuildAntigravityAuthURLWithPKCE generates the OAuth authorization URL for Antigravity
// with optional PKCE S256 parameters when codeChallenge is non-empty.
func BuildAntigravityAuthURLWithPKCE(state, redirectURI, codeChallenge string) string {
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = antigravityLegacyCallbackURI()
	}
	authSvc := antigravity.NewAntigravityAuth(nil, nil)
	return authSvc.BuildAuthURLWithPKCE(state, redirectURI, codeChallenge)
}

// BuildAntigravityUnifiedAuthURLWithPKCE generates the Unified OAuth authorization URL
// for Antigravity (884354919052 client + flexible-api scope + PKCE S256).
// If redirectURI is empty, AntigravityDefaultCallbackURI() is used.
func BuildAntigravityUnifiedAuthURLWithPKCE(state, redirectURI, codeChallenge string) string {
	authSvc := antigravity.NewAntigravityAuth(nil, nil)
	return authSvc.BuildUnifiedAuthURLWithPKCE(state, redirectURI, codeChallenge)
}

// ExchangeAntigravityCode exchanges an authorization code for access and refresh tokens.
func ExchangeAntigravityCode(ctx context.Context, code, redirectURI string, httpClient *http.Client) (*AntigravityTokenResponse, error) {
	return ExchangeAntigravityCodeWithPKCE(ctx, code, redirectURI, "", httpClient)
}

// ExchangeAntigravityCodeWithPKCE exchanges an authorization code for access and refresh tokens,
// attaching code_verifier when non-empty.
func ExchangeAntigravityCodeWithPKCE(ctx context.Context, code, redirectURI, codeVerifier string, httpClient *http.Client) (*AntigravityTokenResponse, error) {
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = antigravityLegacyCallbackURI()
	}
	authSvc := antigravity.NewAntigravityAuth(nil, httpClient)
	tokenResp, errExchange := authSvc.ExchangeCodeForTokensWithPKCE(ctx, code, redirectURI, codeVerifier)
	if errExchange != nil {
		return nil, errExchange
	}
	if tokenResp == nil {
		return nil, fmt.Errorf("antigravity: empty token response")
	}
	return &AntigravityTokenResponse{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		ExpiresIn:    tokenResp.ExpiresIn,
		TokenType:    tokenResp.TokenType,
		Scope:        tokenResp.Scope,
		OAuthClient:  tokenResp.OAuthClient,
	}, nil
}

// ExchangeAntigravityUnifiedCodeWithPKCE exchanges an authorization code using the Unified
// Antigravity OAuth client (defaulting redirectURI to AntigravityDefaultCallbackURI()).
func ExchangeAntigravityUnifiedCodeWithPKCE(ctx context.Context, code, redirectURI, codeVerifier string, httpClient *http.Client) (*AntigravityTokenResponse, error) {
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = AntigravityDefaultCallbackURI()
	}
	authSvc := antigravity.NewAntigravityAuth(nil, httpClient)
	tokenResp, errExchange := authSvc.ExchangeUnifiedCodeForTokensWithPKCE(ctx, code, redirectURI, codeVerifier)
	if errExchange != nil {
		return nil, errExchange
	}
	if tokenResp == nil {
		return nil, fmt.Errorf("antigravity: empty token response")
	}
	return &AntigravityTokenResponse{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		ExpiresIn:    tokenResp.ExpiresIn,
		TokenType:    tokenResp.TokenType,
		Scope:        tokenResp.Scope,
		OAuthClient:  tokenResp.OAuthClient,
	}, nil
}

// FetchAntigravityUserInfo retrieves the user email address using the given access token.
func FetchAntigravityUserInfo(ctx context.Context, accessToken string, httpClient *http.Client) (string, error) {
	authSvc := antigravity.NewAntigravityAuth(nil, httpClient)
	return authSvc.FetchUserInfo(ctx, accessToken)
}

// BuildAntigravityAuth constructs an in-memory *coreauth.Auth object from token credentials and metadata.
func BuildAntigravityAuth(tokenResp *AntigravityTokenResponse, email, projectID string) *coreauth.Auth {
	return BuildAntigravityAuthWithTier(tokenResp, email, projectID, "")
}

// BuildAntigravityAuthWithTier constructs an in-memory *coreauth.Auth object from token
// credentials, email, projectID, and optional resolved paidTierID persisted under metadata["paid_tier"].
func BuildAntigravityAuthWithTier(tokenResp *AntigravityTokenResponse, email, projectID, paidTierID string) *coreauth.Auth {
	if tokenResp == nil || antigravity.CredentialFileName(email) == "" {
		return nil
	}
	now := time.Now()
	metadata := map[string]any{
		"type":          "antigravity",
		"access_token":  tokenResp.AccessToken,
		"refresh_token": tokenResp.RefreshToken,
		"expires_in":    tokenResp.ExpiresIn,
		"timestamp":     now.UnixMilli(),
		"expired":       now.Add(time.Duration(tokenResp.ExpiresIn) * time.Second).Format(time.RFC3339),
	}
	email = strings.TrimSpace(email)
	if email != "" {
		metadata["email"] = email
	}
	projectID = strings.TrimSpace(projectID)
	if projectID != "" {
		metadata["project_id"] = projectID
	}
	if scope := strings.TrimSpace(tokenResp.Scope); scope != "" {
		metadata["scope"] = scope
		metadata["aicode_scope_granted"] = antigravity.HasAICodeScope(scope)
	}
	if oauthClient := strings.TrimSpace(tokenResp.OAuthClient); oauthClient != "" {
		metadata[antigravity.OAuthClientMetadataKey] = oauthClient
	}
	paidTierID = strings.TrimSpace(paidTierID)
	if paidTierID != "" && !strings.EqualFold(paidTierID, "free-tier") {
		metadata["paid_tier"] = paidTierID
	}

	fileName := antigravity.CredentialFileName(email)
	label := email
	if label == "" {
		label = "antigravity"
	}

	return &coreauth.Auth{
		ID:       fileName,
		Provider: "antigravity",
		FileName: fileName,
		Label:    label,
		Metadata: metadata,
	}
}

// CompleteAntigravityOAuth performs code exchange, user identity retrieval, and GCP project discovery
// using an injected HTTP client, returning an assembled *coreauth.Auth without touching the filesystem.
func CompleteAntigravityOAuth(ctx context.Context, code, redirectURI string, httpClient *http.Client) (*coreauth.Auth, error) {
	return CompleteAntigravityOAuthWithPKCE(ctx, code, redirectURI, "", httpClient)
}

// CompleteAntigravityOAuthWithPKCE performs PKCE-authenticated code exchange, user identity retrieval,
// and GCP project discovery using an injected HTTP client.
func CompleteAntigravityOAuthWithPKCE(ctx context.Context, code, redirectURI, codeVerifier string, httpClient *http.Client) (*coreauth.Auth, error) {
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = antigravityLegacyCallbackURI()
	}
	return completeAntigravityLogin(ctx, antigravity.NewAntigravityAuth(nil, httpClient), code, redirectURI, codeVerifier, false)
}

// CompleteAntigravityUnifiedOAuthWithPKCE performs Unified PKCE-authenticated code exchange,
// user identity retrieval, and GCP project discovery using an injected HTTP client.
func CompleteAntigravityUnifiedOAuthWithPKCE(ctx context.Context, code, redirectURI, codeVerifier string, httpClient *http.Client) (*coreauth.Auth, error) {
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = AntigravityDefaultCallbackURI()
	}
	return completeAntigravityLogin(ctx, antigravity.NewAntigravityAuth(nil, httpClient), code, redirectURI, codeVerifier, true)
}

func completeAntigravityUnifiedLogin(ctx context.Context, authSvc *antigravity.AntigravityAuth, code, redirectURI, codeVerifier string) (*coreauth.Auth, error) {
	return completeAntigravityLogin(ctx, authSvc, code, redirectURI, codeVerifier, true)
}

func completeAntigravityLogin(ctx context.Context, authSvc *antigravity.AntigravityAuth, code, redirectURI, codeVerifier string, unified bool) (*coreauth.Auth, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, antigravity.OAuthLoginTimeout)
	defer cancel()

	var (
		token       *antigravity.TokenResponse
		errExchange error
	)
	if unified {
		token, errExchange = authSvc.ExchangeUnifiedCodeForTokensWithPKCE(ctx, code, redirectURI, codeVerifier)
	} else {
		token, errExchange = authSvc.ExchangeCodeForTokensWithPKCE(ctx, code, redirectURI, codeVerifier)
	}
	if errExchange != nil {
		return nil, fmt.Errorf("antigravity: token exchange failed: %w", errExchange)
	}
	if token == nil || strings.TrimSpace(token.AccessToken) == "" {
		return nil, fmt.Errorf("antigravity: token exchange returned empty access token")
	}
	if unified {
		if optCtx, cancel, ok := antigravity.LoginOptionalContext(ctx); ok {
			errLicenses := authSvc.FetchLoginLicenses(optCtx, token.AccessToken)
			cancel()
			if errLicenses != nil {
				log.Warnf("antigravity login: license lookup failed: %v", errLicenses)
			}
		}
	}
	email, subject, errUserInfo := authSvc.FetchLoginIdentity(ctx, token.AccessToken)
	if errUserInfo != nil {
		return nil, fmt.Errorf("antigravity: fetch user info failed: %w", errUserInfo)
	}
	project, errProject := authSvc.FetchLoginProject(ctx, strings.TrimSpace(token.AccessToken))
	if errProject != nil {
		if errCtx := ctx.Err(); errCtx != nil {
			return nil, errCtx
		}
		return nil, fmt.Errorf("antigravity: project or account eligibility verification failed")
	}
	if unified {
		if optCtx, cancel, ok := antigravity.LoginOptionalContext(ctx); ok {
			errModels := authSvc.FetchLoginAvailableModels(optCtx, strings.TrimSpace(token.AccessToken), project.ID)
			cancel()
			if errModels != nil {
				log.Warnf("antigravity login: model catalog lookup failed: %v", errModels)
			}
		}
	}
	if errCtx := ctx.Err(); errCtx != nil {
		return nil, errCtx
	}
	record := BuildAntigravityLoginAuth(token, email, subject, project)
	if record == nil {
		return nil, fmt.Errorf("antigravity: incomplete login credential")
	}
	return record, nil
}

// BuildAntigravityLoginAuth builds a credential using an already verified Google account.
func BuildAntigravityLoginAuth(token *antigravity.TokenResponse, email, subject string, project antigravity.LoginProject) *coreauth.Auth {
	binding := antigravity.LoginAccountBinding(subject)
	if binding == "" || !antigravity.ValidLoginProjectID(project.ID) || token == nil ||
		strings.TrimSpace(token.AccessToken) == "" || strings.TrimSpace(token.RefreshToken) == "" || token.ExpiresIn <= 0 || token.ExpiresIn > 24*60*60 {
		return nil
	}
	record := BuildAntigravityAuthWithTier((*AntigravityTokenResponse)(token), email, project.ID, project.PaidTier)
	if record == nil {
		return nil
	}
	record.FileName = "antigravity-" + binding + ".json"
	record.ID = record.FileName
	record.Label = "antigravity"
	record.Metadata[antigravity.LoginAccountBindingKey] = binding
	record.Metadata["scope"] = token.Scope
	record.Metadata["aicode_scope_granted"] = antigravity.HasAICodeScope(token.Scope)
	// Empty values clear stale discovery metadata on re-login.
	if paidTier := strings.TrimSpace(project.PaidTier); strings.EqualFold(paidTier, "free-tier") {
		record.Metadata["paid_tier"] = ""
	} else {
		record.Metadata["paid_tier"] = paidTier
	}
	record.Metadata["current_tier"] = project.CurrentTier
	record.Metadata["region"] = project.Region
	unified := strings.EqualFold(strings.TrimSpace(token.OAuthClient), antigravity.OAuthClientUnified) ||
		antigravity.IsUnifiedOAuthMetadata(record.Metadata)
	if _, _, errProfile := antigravity.EnsureClientProfileMetadata(record.Metadata, record.ID, email, unified, time.Now()); errProfile != nil {
		return nil
	}
	return record
}
