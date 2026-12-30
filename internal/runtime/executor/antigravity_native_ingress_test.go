package executor

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func nativeIngressUserAgentTestAuth(t *testing.T) (*cliproxyauth.Auth, antigravity.ClientProfile) {
	t.Helper()
	profile, errProfile := antigravity.NewClientProfile("ua-ingress.json", "ua@example.com", true, time.Now())
	if errProfile != nil {
		t.Fatalf("NewClientProfile() error = %v", errProfile)
	}
	encoded, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	var profileMap map[string]any
	if errUnmarshal := json.Unmarshal(encoded, &profileMap); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	return &cliproxyauth.Auth{
		ID:       "ua-ingress.json",
		Provider: "antigravity",
		Attributes: map[string]string{
			"user_agent": "custom-override/1.0",
		},
		Metadata: map[string]any{
			"email":          "ua@example.com",
			"user_agent":     "custom-metadata/2.0",
			"client_profile": profileMap,
		},
	}, profile
}

func TestResolveUserAgentNativeIngressIgnoresOverride(t *testing.T) {
	auth, profile := nativeIngressUserAgentTestAuth(t)
	cfg := &config.Config{}

	direct := resolveUserAgentForContext(context.Background(), auth, cfg)
	if direct != "custom-override/1.0" {
		t.Fatalf("direct resolveUserAgentForContext() = %q, want configured override", direct)
	}
	ingress := resolveUserAgentForContext(WithAntigravityNativeIngress(context.Background()), auth, cfg)
	want := misc.AntigravityRequestUserAgent(profile.UserAgent())
	if ingress != want {
		t.Fatalf("native ingress UA = %q, want profile UA %q", ingress, want)
	}
	if strings.Contains(ingress, "custom") {
		t.Fatalf("native ingress UA leaked override: %q", ingress)
	}
	loadCodeAssist := resolveLoadCodeAssistUserAgentForContext(WithAntigravityNativeIngress(context.Background()), auth, cfg)
	if loadCodeAssist != misc.AntigravityLoadCodeAssistUserAgent(profile.UserAgent()) {
		t.Fatalf("native ingress loadCodeAssist UA = %q, want profile UA", loadCodeAssist)
	}
	parsedURL, errParse := url.Parse("https://cloudcode-pa.googleapis.com/v1internal:generateContent")
	if errParse != nil {
		t.Fatal(errParse)
	}
	req := &http.Request{Method: http.MethodPost, URL: parsedURL, Header: make(http.Header)}
	req.Header.Set("User-Agent", profile.UserAgent())
	auth.Attributes["header:User-Agent"] = "custom-header-override/3.0"
	util.ApplyCustomHeadersFromAttrs(req, auth.Attributes)
	if req.Header.Get("User-Agent") != "custom-header-override/3.0" {
		t.Fatalf("generic custom header should keep overriding UA, got %q", req.Header.Get("User-Agent"))
	}
	applyNativeIngressUserAgent(WithAntigravityNativeIngress(context.Background()), auth, req)
	if req.Header.Get("User-Agent") != want {
		t.Fatalf("native ingress custom header UA = %q, want profile UA %q", req.Header.Get("User-Agent"), want)
	}
}
