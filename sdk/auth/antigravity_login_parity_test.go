package auth

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func antigravityProfileMapForParityTest(t *testing.T, profile antigravity.ClientProfile) map[string]any {
	t.Helper()
	encoded, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		t.Fatalf("marshal profile: %v", errMarshal)
	}
	var out map[string]any
	if errUnmarshal := json.Unmarshal(encoded, &out); errUnmarshal != nil {
		t.Fatalf("unmarshal profile: %v", errUnmarshal)
	}
	return out
}

func TestAntigravityLoginFlowParityMockTokenEndpoint(t *testing.T) {
	const (
		redirectURI = antigravity.NativeCallbackURI
		email       = "parity@example.com"
		subject     = "10001"
		projectID   = "parity-project-123"
	)
	legacyScope := strings.Join(antigravity.Scopes, " ")
	fullScope := strings.Join(antigravity.Scopes, " ")
	seedTime := time.Date(2026, 12, 28, 1, 2, 3, 0, time.UTC)

	cases := []struct {
		name             string
		unified          bool
		clientID         string
		clientSecret     string
		authorizeScope   string
		tokenCalls       int
		accessToken      string
		refreshToken     string
		oauthClient      string
		accountTrack     string
		buildAuthURL     func(*antigravity.AntigravityAuth, string, string, string) string
		completeLogin    func(context.Context, string, string, string, *http.Client) (*coreauth.Auth, error)
		newTokenResponse func() *http.Response
	}{
		{
			name:           "legacy_consumer",
			unified:        false,
			clientID:       antigravity.ClientID,
			clientSecret:   antigravity.ClientSecret,
			authorizeScope: legacyScope,
			tokenCalls:     1,
			accessToken:    "legacy-access",
			refreshToken:   "legacy-refresh",
			oauthClient:    "",
			accountTrack:   "",
			buildAuthURL: func(authSvc *antigravity.AntigravityAuth, state, redirect, challenge string) string {
				return authSvc.BuildAuthURLWithPKCE(state, redirect, challenge)
			},
			completeLogin: func(ctx context.Context, code, redirect, verifier string, client *http.Client) (*coreauth.Auth, error) {
				return CompleteAntigravityOAuthWithPKCE(ctx, code, redirect, verifier, client)
			},
			newTokenResponse: func() *http.Response {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"legacy-access","refresh_token":"legacy-refresh","expires_in":3599,"token_type":"Bearer","scope":"` + legacyScope + `"}`)),
				}
			},
		},
		{
			name:           "unified_oauth",
			unified:        true,
			clientID:       antigravity.UnifiedClientID,
			clientSecret:   antigravity.UnifiedClientSecret,
			authorizeScope: antigravity.FlexibleAPIScope,
			tokenCalls:     3,
			accessToken:    "unified-broad-access",
			refreshToken:   "unified-refresh",
			oauthClient:    antigravity.OAuthClientUnified,
			accountTrack:   antigravity.AccountTrackConsumer,
			buildAuthURL: func(authSvc *antigravity.AntigravityAuth, state, redirect, challenge string) string {
				return authSvc.BuildUnifiedAuthURLWithPKCE(state, redirect, challenge)
			},
			completeLogin: func(ctx context.Context, code, redirect, verifier string, client *http.Client) (*coreauth.Auth, error) {
				return CompleteAntigravityUnifiedOAuthWithPKCE(ctx, code, redirect, verifier, client)
			},
			newTokenResponse: func() *http.Response {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"unified-narrow-access","refresh_token":"unified-refresh","expires_in":3599,"token_type":"Bearer","scope":"` + antigravity.FlexibleAPIScope + `"}`)),
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkce, errPKCE := antigravity.GeneratePKCECodes()
			if errPKCE != nil {
				t.Fatalf("GeneratePKCECodes() error: %v", errPKCE)
			}
			authSvc := antigravity.NewAntigravityAuth(nil, nil)
			rawURL := tc.buildAuthURL(authSvc, "parity-state", redirectURI, pkce.CodeChallenge)
			parsedURL, errParse := url.Parse(rawURL)
			if errParse != nil {
				t.Fatalf("parse authorize URL: %v", errParse)
			}
			if parsedURL.Scheme != "https" || parsedURL.Host != "accounts.google.com" || parsedURL.Path != "/o/oauth2/auth" {
				t.Fatalf("authorize endpoint = %s, want https://accounts.google.com/o/oauth2/auth", rawURL)
			}
			q := parsedURL.Query()
			if q.Get("client_id") != tc.clientID || q.Get("redirect_uri") != redirectURI || q.Get("scope") != tc.authorizeScope {
				t.Fatalf("authorize params = client_id=%q redirect_uri=%q scope=%q", q.Get("client_id"), q.Get("redirect_uri"), q.Get("scope"))
			}
			if q.Get("code_challenge") != pkce.CodeChallenge || q.Get("code_challenge_method") != "S256" {
				t.Fatalf("PKCE params = (%q, %q), want S256 challenge", q.Get("code_challenge"), q.Get("code_challenge_method"))
			}
			if q.Get("state") != "parity-state" || q.Get("response_type") != "code" || q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
				t.Fatalf("OAuth params = %v", q)
			}

			var tokenForms []url.Values
			var events []string
			userInfoCalls := 0
			loadAssistCalls := 0
			loginLicensesCalls := 0
			loginModelsCalls := 0
			client := &http.Client{
				Transport: browserGrantTransport(func(req *http.Request) (*http.Response, error) {
					switch {
					case req.URL.String() == antigravity.TokenEndpoint:
						if req.Method != http.MethodPost {
							t.Fatalf("token method = %s, want POST", req.Method)
						}
						if got := req.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
							t.Fatalf("token Content-Type = %q", got)
						}
						if req.Header.Get("Authorization") != "" || req.Header.Get("User-Agent") != "" {
							t.Fatalf("token request set unexpected Authorization/User-Agent headers: %v", req.Header)
						}
						bodyBytes, errRead := io.ReadAll(req.Body)
						if errRead != nil {
							t.Fatalf("read token form: %v", errRead)
						}
						form, errForm := url.ParseQuery(string(bodyBytes))
						if errForm != nil {
							t.Fatalf("parse token form: %v", errForm)
						}
						tokenForms = append(tokenForms, form)
						events = append(events, "token")
						wantExchangeScope := ""
						if tc.unified {
							wantExchangeScope = antigravity.UnifiedCodeExchangeScope
						}
						if len(tokenForms) == 1 {
							if form.Get("grant_type") != "authorization_code" ||
								form.Get("client_id") != tc.clientID || form.Get("client_secret") != tc.clientSecret ||
								form.Get("code") != "parity-code" || form.Get("redirect_uri") != redirectURI ||
								form.Get("code_verifier") != pkce.CodeVerifier ||
								form.Get("scope") != wantExchangeScope {
								t.Fatalf("authorization_code form = %v", form)
							}
							return tc.newTokenResponse(), nil
						}
						if len(tokenForms) == 2 || len(tokenForms) == 3 {
							if !tc.unified {
								t.Fatalf("legacy flow issued unexpected extra token call: %v", form)
							}
							wantScope := antigravity.UnifiedRefreshScope
							if len(tokenForms) == 3 {
								wantScope = antigravity.UnifiedAICodeRefreshScope
							}
							if form.Get("grant_type") != "refresh_token" ||
								form.Get("client_id") != antigravity.UnifiedClientID ||
								form.Get("client_secret") != antigravity.UnifiedClientSecret ||
								form.Get("refresh_token") != tc.refreshToken ||
								form.Get("scope") != wantScope {
								t.Fatalf("unified refresh form %d = %v, want scope %q", len(tokenForms), form, wantScope)
							}
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     make(http.Header),
								Body:       io.NopCloser(strings.NewReader(`{"access_token":"` + tc.accessToken + `","expires_in":3599,"token_type":"Bearer","scope":"` + fullScope + `"}`)),
							}, nil
						}
						t.Fatalf("unexpected extra token call: %v", form)
					case req.URL.String() == antigravity.BusinessAICodeAPIEndpoint+antigravity.BusinessFetchLicensesPath:
						if !tc.unified {
							t.Fatalf("legacy flow issued unexpected login license call: %s", req.URL)
						}
						if req.Method != http.MethodGet {
							t.Fatalf("login fetchLicenses method = %s, want GET", req.Method)
						}
						if got := req.Header.Get("User-Agent"); got != antigravity.DefaultCLIShortUserAgent() {
							t.Fatalf("login fetchLicenses User-Agent = %q, want %q", got, antigravity.DefaultCLIShortUserAgent())
						}
						if got := req.Header.Get(antigravity.AccountTrackHeader); got != "business" {
							t.Fatalf("login fetchLicenses %s = %q, want business", antigravity.AccountTrackHeader, got)
						}
						if got := req.Header.Get("Authorization"); got != "Bearer "+tc.accessToken {
							t.Fatalf("login fetchLicenses Authorization = %q", got)
						}
						if req.Body != nil {
							body, _ := io.ReadAll(req.Body)
							if len(body) != 0 {
								t.Fatalf("login fetchLicenses body = %q, want empty", body)
							}
						}
						events = append(events, "fetchLicenses")
						loginLicensesCalls++
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(`{}`)),
						}, nil
					case req.URL.String() == "https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels":
						if !tc.unified {
							t.Fatalf("legacy flow issued unexpected login model call: %s", req.URL)
						}
						if req.Method != http.MethodPost {
							t.Fatalf("login fetchAvailableModels method = %s, want POST", req.Method)
						}
						if got := req.Header.Get("User-Agent"); got != antigravity.DefaultCLIShortUserAgent() {
							t.Fatalf("login fetchAvailableModels User-Agent = %q, want %q", got, antigravity.DefaultCLIShortUserAgent())
						}
						if got := req.Header.Get(antigravity.AccountTrackHeader); got != "consumer" {
							t.Fatalf("login fetchAvailableModels %s = %q, want consumer", antigravity.AccountTrackHeader, got)
						}
						if got := req.Header.Get("Authorization"); got != "Bearer "+tc.accessToken {
							t.Fatalf("login fetchAvailableModels Authorization = %q", got)
						}
						bodyBytes, errRead := io.ReadAll(req.Body)
						if errRead != nil {
							t.Fatalf("read login fetchAvailableModels body: %v", errRead)
						}
						if string(bodyBytes) != `{"project":"`+projectID+`"}` {
							t.Fatalf("login fetchAvailableModels body = %s", bodyBytes)
						}
						events = append(events, "fetchAvailableModels")
						loginModelsCalls++
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(`{}`)),
						}, nil
					case req.URL.String() == antigravity.UserInfoEndpoint:
						if req.Method != http.MethodGet {
							t.Fatalf("userinfo method = %s, want GET", req.Method)
						}
						if got := req.Header.Get("Authorization"); got != "Bearer "+tc.accessToken {
							t.Fatalf("userinfo Authorization = %q, want %q", got, "Bearer "+tc.accessToken)
						}
						if req.Header.Get("User-Agent") != "" {
							t.Fatalf("userinfo set unexpected User-Agent %q", req.Header.Get("User-Agent"))
						}
						events = append(events, "userinfo")
						userInfoCalls++
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(`{"email":"` + email + `","id":"` + subject + `","verified_email":true}`)),
						}, nil
					case req.URL.String() == "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist":
						if got := req.Header.Get("Authorization"); got != "Bearer "+tc.accessToken {
							t.Fatalf("loadCodeAssist Authorization = %q, want %q", got, "Bearer "+tc.accessToken)
						}
						if got := req.Header.Get(antigravity.AccountTrackHeader); got != tc.accountTrack {
							t.Fatalf("loadCodeAssist %s = %q, want %q", antigravity.AccountTrackHeader, got, tc.accountTrack)
						}
						if got := req.Header.Get("User-Agent"); got != antigravity.DefaultCLIShortUserAgent() {
							t.Fatalf("loadCodeAssist User-Agent = %q, want %q", got, antigravity.DefaultCLIShortUserAgent())
						}
						events = append(events, "loadCodeAssist")
						bodyBytes, errRead := io.ReadAll(req.Body)
						if errRead != nil {
							t.Fatalf("read loadCodeAssist body: %v", errRead)
						}
						if string(bodyBytes) != `{"metadata":{"ideType":"ANTIGRAVITY"}}` {
							t.Fatalf("loadCodeAssist body = %s", bodyBytes)
						}
						loadAssistCalls++
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(`{"cloudaicompanionProject":"` + projectID + `","currentTier":{"id":"free-tier"},"paidTier":{"id":"g1-pro-tier"},"region":"BR"}`)),
						}, nil
					default:
						t.Fatalf("unexpected request: %s %s", req.Method, req.URL.String())
						return nil, nil
					}
					return nil, nil
				}),
			}

			record, errComplete := tc.completeLogin(context.Background(), "parity-code", redirectURI, pkce.CodeVerifier, client)
			if errComplete != nil {
				t.Fatalf("complete login error: %v", errComplete)
			}
			if record == nil {
				t.Fatal("complete login returned nil record")
			}
			if len(tokenForms) != tc.tokenCalls || userInfoCalls != 1 || loadAssistCalls != 1 {
				t.Fatalf("call counts = token %d (want %d), userinfo %d, loadCodeAssist %d", len(tokenForms), tc.tokenCalls, userInfoCalls, loadAssistCalls)
			}
			wantEvents := []string{"token", "userinfo", "loadCodeAssist"}
			if tc.unified {
				wantEvents = []string{"token", "token", "token", "fetchLicenses", "userinfo", "loadCodeAssist", "fetchAvailableModels"}
			}
			if loginLicensesCalls != btoi(tc.unified) || loginModelsCalls != btoi(tc.unified) {
				t.Fatalf("login onboarding calls = licenses %d, models %d, want unified only", loginLicensesCalls, loginModelsCalls)
			}
			if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
				t.Fatalf("login request sequence = %v, want %v", events, wantEvents)
			}
			if record.Provider != "antigravity" || record.Label != "antigravity" ||
				record.ID != "antigravity-"+antigravity.LoginAccountBinding(subject)+".json" ||
				record.ID != record.FileName {
				t.Fatalf("unexpected login record identity: provider=%q label=%q id=%q file=%q", record.Provider, record.Label, record.ID, record.FileName)
			}
			gotOAuthClient, _ := record.Metadata[antigravity.OAuthClientMetadataKey].(string)
			if gotOAuthClient != tc.oauthClient {
				t.Fatalf("metadata oauth_client = %q, want %q", gotOAuthClient, tc.oauthClient)
			}
			if record.Metadata["project_id"] != projectID || record.Metadata["aicode_scope_granted"] != true ||
				record.Metadata["paid_tier"] != "g1-pro-tier" || record.Metadata["current_tier"] != "free-tier" || record.Metadata["region"] != "BR" {
				t.Fatalf("unexpected login metadata: %#v", record.Metadata)
			}
			if got := antigravity.AccountTrackForMetadata(record.Metadata); got != tc.accountTrack {
				t.Fatalf("AccountTrackForMetadata = %q, want %q", got, tc.accountTrack)
			}
			profile, okProfile := antigravity.ProfileForMetadata(record.Metadata)
			if !okProfile {
				t.Fatalf("login did not create a valid client_profile: %#v", record.Metadata["client_profile"])
			}
			wantProfileOAuthClient := antigravity.OAuthClientConsumer
			if tc.unified {
				wantProfileOAuthClient = antigravity.OAuthClientUnified
			}
			if profile.OAuthClient != wantProfileOAuthClient || profile.UserAgent() != antigravity.DefaultCLIUserAgent() {
				t.Fatalf("profile parity mismatch: %+v", profile)
			}

			// Re-login merge keeps the installation/device identity while refreshing
			// the release and OAuth client variant from the fresh login.
			existingProfile, errExisting := antigravity.NewClientProfile("prior-account.json", email, !tc.unified, seedTime)
			if errExisting != nil {
				t.Fatalf("NewClientProfile(existing): %v", errExisting)
			}
			coreauth.MergeExistingAuthMetadata(record, map[string]any{
				"client_profile": antigravityProfileMapForParityTest(t, existingProfile),
			})
			mergedProfile, okMerged := antigravity.ProfileForMetadata(record.Metadata)
			if !okMerged {
				t.Fatalf("merge lost client_profile: %#v", record.Metadata["client_profile"])
			}
			if mergedProfile.ProfileID != existingProfile.ProfileID ||
				mergedProfile.InstallationID != existingProfile.InstallationID ||
				mergedProfile.InstallationUUID != existingProfile.InstallationUUID ||
				mergedProfile.GeneratedAt != existingProfile.GeneratedAt {
				t.Fatalf("re-login merge changed device identity: got %+v, seed %+v", mergedProfile, existingProfile)
			}
			if mergedProfile.OAuthClient != wantProfileOAuthClient || mergedProfile.CLIVersion != antigravity.ApprovedCLIVersion {
				t.Fatalf("re-login merge did not refresh release/oauth: %+v", mergedProfile)
			}
			if got, _ := record.Metadata[antigravity.OAuthClientMetadataKey].(string); got != tc.oauthClient {
				t.Fatalf("re-login merge changed oauth_client metadata to %q, want %q", got, tc.oauthClient)
			}

			// Subsequent refresh forms must use the OAuth client that matches metadata.
			var refreshForm url.Values
			refreshClient := &http.Client{
				Transport: browserGrantTransport(func(req *http.Request) (*http.Response, error) {
					if req.URL.String() != antigravity.TokenEndpoint || req.Method != http.MethodPost {
						t.Fatalf("unexpected refresh request: %s %s", req.Method, req.URL.String())
					}
					if req.Header.Get("Authorization") != "" || req.Header.Get("User-Agent") != "" {
						t.Fatalf("refresh request set unexpected headers: %v", req.Header)
					}
					bodyBytes, errRead := io.ReadAll(req.Body)
					if errRead != nil {
						t.Fatalf("read refresh form: %v", errRead)
					}
					form, errForm := url.ParseQuery(string(bodyBytes))
					if errForm != nil {
						t.Fatalf("parse refresh form: %v", errForm)
					}
					refreshForm = form
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(`{"access_token":"refreshed-access","expires_in":3599,"token_type":"Bearer"}`)),
					}, nil
				}),
			}
			grant, errGrant := ExchangeAntigravityGrantForMetadata(context.Background(), refreshClient, tc.refreshToken, record.Metadata, time.Now)
			if errGrant != nil || grant == nil || grant.AccessToken != "refreshed-access" {
				t.Fatalf("ExchangeAntigravityGrantForMetadata() = (%+v, %v)", grant, errGrant)
			}
			if refreshForm.Get("grant_type") != "refresh_token" ||
				refreshForm.Get("refresh_token") != tc.refreshToken ||
				refreshForm.Get("client_id") != tc.clientID ||
				refreshForm.Get("client_secret") != tc.clientSecret {
				t.Fatalf("refresh form = %v, want client %q", refreshForm, tc.clientID)
			}
			wantRefreshScope := ""
			if tc.unified {
				wantRefreshScope = antigravity.UnifiedAICodeRefreshScope
			}
			if got := refreshForm.Get("scope"); got != wantRefreshScope {
				t.Fatalf("refresh form scope = %q, want %q", got, wantRefreshScope)
			}
		})
	}
}

func btoi(v bool) int {
	if v {
		return 1
	}
	return 0
}
