package antigravity

import (
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestNewAntigravityAuthHTTPClientInstallsOrderedTLS(t *testing.T) {
	client := newAntigravityAuthHTTPClient(&config.Config{})
	if client == nil {
		t.Fatal("newAntigravityAuthHTTPClient() returned nil")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("transport = %T, want *http.Transport", client.Transport)
	}
	if transport.DialTLSContext == nil {
		t.Fatal("login transport did not install the ordered uTLS dialer")
	}
}

func TestDefaultCLIShortUserAgentOmitsAuthMethod(t *testing.T) {
	const want = "antigravity/cli/" + ApprovedCLIVersion + " (aidev_client; os_type=" + ApprovedCLIOS + "; arch=" + ApprovedCLIArch + "; cl=" + ApprovedCLIChangelist + ")"
	if got := DefaultCLIShortUserAgent(); got != want {
		t.Fatalf("DefaultCLIShortUserAgent() = %q, want %q", got, want)
	}
	wantFull := "antigravity/cli/" + ApprovedCLIVersion + " (aidev_client; os_type=" + ApprovedCLIOS + "; arch=" + ApprovedCLIArch + "; cl=" + ApprovedCLIChangelist + "; auth_method=" + ApprovedCLIAuthMethod + ")"
	if got := DefaultCLIUserAgent(); got != wantFull {
		t.Fatalf("DefaultCLIUserAgent() = %q, want %q", got, wantFull)
	}
}
