package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func newSandboxTestAuth(t *testing.T, id, token string, disabled bool) *coreauth.Auth {
	t.Helper()
	profile, errProfile := antigravity.NewClientProfile(id, "", true, time.Now().UTC())
	if errProfile != nil {
		t.Fatalf("NewClientProfile: %v", errProfile)
	}
	profileRaw, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		t.Fatalf("marshal profile: %v", errMarshal)
	}
	var profileMap map[string]any
	if errUnmarshal := json.Unmarshal(profileRaw, &profileMap); errUnmarshal != nil {
		t.Fatalf("unmarshal profile: %v", errUnmarshal)
	}
	expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	return &coreauth.Auth{
		ID:       id,
		FileName: id,
		Provider: "antigravity",
		Disabled: disabled,
		ProxyURL: "socks5://127.0.0.1:1080",
		Metadata: map[string]any{
			"type":               "antigravity",
			"access_token":       token,
			"refresh_token":      "refresh-" + token,
			"expired":            expiry,
			"project_id":         "aicode-consumers",
			"oauth_client":       "unified",
			"inference_verified": !disabled,
			"client_profile":     profileMap,
		},
		InferenceVerified: !disabled,
	}
}

func TestAntigravitySandboxProfilesExportAndSync(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	inPool := newSandboxTestAuth(t, "sandbox-a.json", "access-a", false)
	outPool := newSandboxTestAuth(t, "sandbox-b.json", "access-b", false)
	disabled := newSandboxTestAuth(t, "sandbox-c.json", "access-c", true)
	if _, errRegister := manager.Register(context.Background(), inPool); errRegister != nil {
		t.Fatalf("register in-pool: %v", errRegister)
	}
	if _, errRegister := manager.Register(context.Background(), outPool); errRegister != nil {
		t.Fatalf("register out-pool: %v", errRegister)
	}
	if _, errRegister := manager.Register(context.Background(), disabled); errRegister != nil {
		t.Fatalf("register disabled: %v", errRegister)
	}
	cfg := &config.Config{
		AuthDir: t.TempDir(),
		Ingress: config.IngressConfig{Pool: []string{"sandbox-a.json"}},
	}
	h := NewHandlerWithoutConfigFilePath(cfg, manager)
	router := gin.New()
	router.GET("/sandboxes", h.ListAntigravitySandboxProfiles)
	router.POST("/sandboxes/credentials", h.SyncAntigravitySandboxCredential)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sandboxes", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var listed antigravitySandboxProfilesResponse
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &listed); errUnmarshal != nil {
		t.Fatalf("unmarshal profiles: %v", errUnmarshal)
	}
	if len(listed.Profiles) != 1 {
		t.Fatalf("profiles = %d, want 1 (pool only)", len(listed.Profiles))
	}
	wantRef := antigravity.SandboxAccountRef("sandbox-a.json")
	got := listed.Profiles[0]
	if got.AccountRef != wantRef || got.AccessToken != "access-a" || got.RefreshToken != "refresh-access-a" || got.ProxyURL == "" || got.ProjectID != "aicode-consumers" || got.ClientProfile == nil || !got.InferenceVerified {
		t.Fatalf("unexpected profile: %+v", got)
	}
	if got.ClientProfile.InstallationID == "" || got.ClientProfile.ProfileID == "" {
		t.Fatalf("profile lost installation identity: %+v", got.ClientProfile)
	}

	newExpiry := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339Nano)
	body := `{"account_ref":"` + wantRef + `","access_token":"access-a-new","refresh_token":"refresh-a-new","expires_at":"` + newExpiry + `"}`
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sandboxes/credentials", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync status = %d body = %s", rec.Code, rec.Body.String())
	}
	updated, ok := manager.GetByID("sandbox-a.json")
	if !ok || updated == nil {
		t.Fatal("synced credential missing")
	}
	if updated.Metadata["access_token"] != "access-a-new" || updated.Metadata["refresh_token"] != "refresh-a-new" {
		t.Fatalf("tokens were not synced: %+v", updated.Metadata)
	}

	// A delayed older token must never overwrite the newer router token.
	staleExpiry := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339Nano)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sandboxes/credentials", strings.NewReader(`{"account_ref":"`+wantRef+`","access_token":"access-stale","expires_at":"`+staleExpiry+`"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stale sync status = %d body = %s", rec.Code, rec.Body.String())
	}
	updated, _ = manager.GetByID("sandbox-a.json")
	if updated.Metadata["access_token"] != "access-a-new" {
		t.Fatalf("stale sync replaced newer token: %+v", updated.Metadata)
	}

	// Syncing an account outside the configured ingress pool is rejected.
	outRef := antigravity.SandboxAccountRef("sandbox-b.json")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sandboxes/credentials", strings.NewReader(`{"account_ref":"`+outRef+`","access_token":"access-b2","expires_at":"`+newExpiry+`"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("out-of-pool sync status = %d, want 409", rec.Code)
	}
	outUpdated, _ := manager.GetByID("sandbox-b.json")
	if outUpdated.Metadata["access_token"] != "access-b" {
		t.Fatalf("out-of-pool account was updated: %+v", outUpdated.Metadata)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sandboxes/credentials", strings.NewReader(`{"account_ref":"000000000000","access_token":"x","expires_at":"`+newExpiry+`"}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown account sync status = %d, want 404", rec.Code)
	}
}
