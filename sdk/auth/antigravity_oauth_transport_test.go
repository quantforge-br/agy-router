package auth

import (
	"net/http"
	"testing"
)

func TestAntigravityOAuthClientInstallsOrderedTLS(t *testing.T) {
	isolated, cleanup := AntigravityOAuthClient(&http.Client{})
	defer cleanup()
	transport, ok := isolated.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("transport = %T, want *http.Transport", isolated.Transport)
	}
	if transport.DialTLSContext == nil {
		t.Fatal("OAuth refresh transport did not install the ordered uTLS dialer")
	}
}

func TestAntigravityProbeTransportInstallsOrderedTLS(t *testing.T) {
	transport, errTransport := newAntigravityProbeTransport("")
	if errTransport != nil {
		t.Fatalf("newAntigravityProbeTransport() error: %v", errTransport)
	}
	if transport == nil || transport.DialTLSContext == nil {
		t.Fatal("probe transport did not install the ordered uTLS dialer")
	}
}
