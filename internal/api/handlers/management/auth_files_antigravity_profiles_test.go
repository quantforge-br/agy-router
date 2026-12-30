package management

import (
	"context"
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

func TestMigrateAntigravityProfilesV8PlatformTuple(t *testing.T) {
	gin.SetMode(gin.TestMode)
	profile, errProfile := antigravity.NewClientProfile("ag-migrate-v8", "migrate@example.com", true, time.Now())
	if errProfile != nil {
		t.Fatalf("NewClientProfile: %v", errProfile)
	}
	manager := coreauth.NewManager(nil, nil, nil)
	if _, errRegister := manager.Register(context.Background(), &coreauth.Auth{
		ID:       "ag-migrate-v8",
		Provider: "antigravity",
		FileName: "ag-migrate-v8.json",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{
			"type": "antigravity", "email": "migrate@example.com",
			"oauth_client": antigravity.OAuthClientUnified, "client_profile": profile,
		},
		Attributes: map[string]string{coreauth.AttributePath: "/tmp/ag-migrate-v8.json"},
	}); errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)
	router := gin.New()
	router.POST("/v8/management/credentials/migrate-profiles", h.MigrateAntigravityProfilesV8)

	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v8/management/credentials/migrate-profiles", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}

	rec := post(`{"ids":["ag-migrate-v8"],"cli_version":"1.6.6","os_type":"darwin","arch":"arm64"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ag-migrate-v8"`) {
		t.Fatalf("migrate to darwin status=%d body=%s", rec.Code, rec.Body.String())
	}
	auth, okAuth := manager.GetByID("ag-migrate-v8")
	if !okAuth || auth == nil {
		t.Fatal("migrated auth missing")
	}
	migrated, okProfile := antigravity.ProfileForMetadata(auth.Metadata)
	if !okProfile || migrated.OSType != "darwin" || migrated.Arch != "arm64" ||
		migrated.CLIVersion != antigravity.ApprovedCLIDarwinARM64Version ||
		migrated.InstallationID != profile.InstallationID || migrated.ProfileID != profile.ProfileID {
		t.Fatalf("unexpected darwin profile after handler migration: %+v", migrated)
	}

	if rec = post(`{"ids":["ag-migrate-v8"],"cli_version":"1.6.6","os_type":"darwin"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("partial platform status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if rec = post(`{"ids":["ag-migrate-v8"],"cli_version":"1.6.6","os_type":"linux","arch":"arm64"}`); rec.Code != http.StatusConflict {
		t.Fatalf("unapproved platform status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
}
