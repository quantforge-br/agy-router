package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestPatchAuthFileStatusBlocksTOSReenableUnlessForcedAndClearsVerification(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	fileName := "antigravity-tos-guard@example.com.json"
	filePath := filepath.Join(authDir, fileName)
	expired := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	verifiedAt := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	doc := map[string]any{
		"type":                       "antigravity",
		"email":                      "tos-guard@example.com",
		"access_token":               "token",
		"refresh_token":              "refresh",
		"expired":                    expired,
		"disabled":                   true,
		"disabled_reason":            "TOS_VIOLATION",
		"tos_violation":              true,
		"inference_verified":         true,
		"last_inference_verified_at": verifiedAt,
	}
	raw, errMarshal := json.Marshal(doc)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	if errWrite := os.WriteFile(filePath, raw, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	store := sdkauth.NewFileTokenStore()
	store.SetBaseDir(authDir)
	manager := coreauth.NewManager(store, &coreauth.RoundRobinSelector{}, nil)
	registered, errRegister := manager.Register(context.Background(), &coreauth.Auth{
		ID:       fileName,
		FileName: fileName,
		Provider: "antigravity",
		Status:   coreauth.StatusDisabled,
		Disabled: true,
		Metadata: map[string]any{
			"type":                       "antigravity",
			"email":                      "tos-guard@example.com",
			"access_token":               "token",
			"refresh_token":              "refresh",
			"expired":                    expired,
			"disabled":                   true,
			"disabled_reason":            "TOS_VIOLATION",
			"tos_violation":              true,
			"inference_verified":         true,
			"last_inference_verified_at": verifiedAt,
		},
		Attributes: map[string]string{coreauth.AttributePath: filePath},
	})
	if errRegister != nil {
		t.Fatalf("register auth: %v", errRegister)
	}
	if !registered.InferenceVerified {
		t.Fatal("test setup: registered credential should start inference_verified=true")
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)

	callStatus := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		req := httptest.NewRequest(http.MethodPatch, "/v8/management/credentials/status", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		h.PatchAuthFileStatus(c)
		return rec
	}
	callFields := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		req := httptest.NewRequest(http.MethodPatch, "/v8/management/credentials/fields", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		h.PatchAuthFileFields(c)
		return rec
	}

	rec := callStatus(`{"name":"` + fileName + `","disabled":false}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("TOS re-enable without force status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	blocked, _ := manager.GetByID(fileName)
	if blocked == nil || !blocked.Disabled || blocked.Status != coreauth.StatusDisabled {
		t.Fatalf("blocked TOS credential changed state: %+v", blocked)
	}
	if !blocked.InferenceVerified {
		t.Fatal("blocked request unexpectedly cleared inference verification")
	}

	rec = callFields(`{"name":"` + fileName + `","disabled":false}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("TOS re-enable via fields patch status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	rec = callFields(`{"name":"` + fileName + `","disabled_reason":"","tos_violation":false}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("TOS metadata edit via fields patch status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	stillProtected, _ := manager.GetByID(fileName)
	if stillProtected == nil || stillProtected.Metadata["disabled_reason"] != "TOS_VIOLATION" || stillProtected.Metadata["tos_violation"] != true {
		t.Fatalf("blocked fields patch mutated TOS metadata: %+v", stillProtected)
	}

	rec = callStatus(`{"name":"` + fileName + `","disabled":false,"force":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("TOS re-enable with force status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	reEnabled, _ := manager.GetByID(fileName)
	if reEnabled == nil || reEnabled.Disabled {
		t.Fatalf("forced TOS re-enable did not enable credential: %+v", reEnabled)
	}
	if reEnabled.InferenceVerified || !reEnabled.LastInferenceVerifiedAt.IsZero() {
		t.Fatalf("forced re-enable preserved verification: (%v, %v), want cleared", reEnabled.InferenceVerified, reEnabled.LastInferenceVerifiedAt)
	}
	if _, exists := reEnabled.Metadata[coreauth.InferenceVerifiedMetadataKey]; exists {
		t.Fatal("forced re-enable kept inference_verified metadata")
	}
	if _, exists := reEnabled.Metadata[coreauth.LastInferenceVerifiedAtMetadataKey]; exists {
		t.Fatal("forced re-enable kept last_inference_verified_at metadata")
	}
	diskRaw, errRead := os.ReadFile(filePath)
	if errRead != nil {
		t.Fatal(errRead)
	}
	var disk map[string]any
	if errUnmarshal := json.Unmarshal(diskRaw, &disk); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if disk["disabled"] != false {
		t.Fatalf("persisted disabled = %#v, want false", disk["disabled"])
	}
	if _, exists := disk["inference_verified"]; exists {
		t.Fatalf("persisted file kept inference_verified: %#v", disk)
	}
}

func TestPatchPluginVirtualSourceStatusBlocksTOSChildUnlessForced(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	fileName := "antigravity-plugin-source.json"
	filePath := filepath.Join(authDir, fileName)
	if errWrite := os.WriteFile(filePath, []byte(`{"type":"antigravity","disabled":true}`), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	manager := coreauth.NewManager(nil, &coreauth.RoundRobinSelector{}, nil)
	for _, id := range []string{fileName, "virtual-project-a"} {
		auth := pluginVirtualAuthForTest(authDir, fileName, id)
		auth.Provider = "antigravity"
		auth.Status = coreauth.StatusDisabled
		auth.Disabled = true
		auth.Metadata["type"] = "antigravity"
		auth.Metadata["disabled"] = true
		if id == "virtual-project-a" {
			auth.Metadata["disabled_reason"] = "TOS_VIOLATION"
			auth.Metadata["tos_violation"] = true
			auth.Metadata[coreauth.InferenceVerifiedMetadataKey] = true
		}
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register %s: %v", id, errRegister)
		}
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	callStatus := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		req := httptest.NewRequest(http.MethodPatch, "/v8/management/credentials/status", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		h.PatchAuthFileStatus(c)
		return rec
	}

	rec := callStatus(`{"name":"` + fileName + `","disabled":false}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("plugin source TOS re-enable without force status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if raw, errRead := os.ReadFile(filePath); errRead != nil || !strings.Contains(string(raw), `"disabled":true`) {
		t.Fatalf("blocked plugin source re-enable changed file: %q err=%v", raw, errRead)
	}
	if child, _ := manager.GetByID("virtual-project-a"); child == nil || !child.Disabled {
		t.Fatalf("blocked plugin source re-enable changed TOS child: %+v", child)
	}

	rec = callStatus(`{"name":"` + fileName + `","disabled":false,"force":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("plugin source TOS re-enable with force status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	child, _ := manager.GetByID("virtual-project-a")
	if child == nil || child.Disabled || child.InferenceVerified {
		t.Fatalf("forced plugin re-enable did not clear TOS child state: %+v", child)
	}
	if raw, errRead := os.ReadFile(filePath); errRead != nil || strings.Contains(string(raw), "inference_verified") {
		t.Fatalf("plugin source file kept verification marker: %q err=%v", raw, errRead)
	}
}
