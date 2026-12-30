package antigravitytls

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestInstallOrderedTLSInstallsDialer(t *testing.T) {
	transport := &http.Transport{}
	if !InstallOrderedTLS(transport) {
		t.Fatal("InstallOrderedTLS() = false, want installed")
	}
	if transport.DialTLSContext == nil {
		t.Fatal("InstallOrderedTLS() did not install DialTLSContext")
	}
}

func TestInstallOrderedTLSPreservesCustomDialer(t *testing.T) {
	transport := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, nil
		},
	}
	if InstallOrderedTLS(transport) {
		t.Fatal("InstallOrderedTLS() overwrote a custom DialTLSContext")
	}
	if transport.DialTLSContext == nil || transport.DialTLS != nil {
		t.Fatal("InstallOrderedTLS() changed a custom TLS dialer")
	}
}

func TestTLSClientHelloSpecMatchesNativeShape(t *testing.T) {
	spec := TLSClientHelloSpec()
	if len(spec.CipherSuites) != 13 {
		t.Fatalf("cipher suite count = %d, want 13", len(spec.CipherSuites))
	}
	if spec.CipherSuites[0] != utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ||
		spec.CipherSuites[12] != utls.TLS_CHACHA20_POLY1305_SHA256 {
		t.Fatalf("cipher suite order changed: %v", spec.CipherSuites)
	}
	if len(spec.Extensions) != 12 {
		t.Fatalf("extension count = %d, want 12", len(spec.Extensions))
	}
	if _, ok := spec.Extensions[5].(*utls.GREASEEncryptedClientHelloExtension); !ok {
		t.Fatalf("extension 5 = %T, want GREASEEncryptedClientHelloExtension", spec.Extensions[5])
	}
	if _, ok := spec.Extensions[4].(*utls.SCTExtension); !ok {
		t.Fatalf("extension 4 = %T, want SCTExtension", spec.Extensions[4])
	}
	alpn, ok := spec.Extensions[9].(*utls.ALPNExtension)
	if !ok || len(alpn.AlpnProtocols) != 1 || alpn.AlpnProtocols[0] != "http/1.1" {
		t.Fatalf("extension 9 = %#v, want ALPN http/1.1", spec.Extensions[9])
	}
}

func TestUTLSConfigRejectsUnsupportedFields(t *testing.T) {
	if _, ok := UTLSConfig(&tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(1)}); ok {
		t.Fatal("UTLSConfig accepted an unsupported client session cache")
	}
	if _, ok := UTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}); ok {
		t.Fatal("UTLSConfig accepted an explicit version constraint")
	}
	if _, ok := UTLSConfig(&tls.Config{CipherSuites: []uint16{}}); ok {
		t.Fatal("UTLSConfig accepted a non-nil empty cipher suite list")
	}
	if _, ok := UTLSConfig(&tls.Config{VerifyConnection: func(tls.ConnectionState) error { return nil }}); ok {
		t.Fatal("UTLSConfig accepted a VerifyConnection callback")
	}
	cfg, ok := UTLSConfig(&tls.Config{ServerName: "daily-cloudcode-pa.googleapis.com"})
	if !ok || cfg.ServerName != "daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("UTLSConfig() = (%v, %v), want converted config", cfg, ok)
	}
}

func TestInstallOrderedTLSHonorsLegacyDial(t *testing.T) {
	var dialed bool
	transport := &http.Transport{
		Dial: func(string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("legacy dial called")
		},
	}
	if !InstallOrderedTLS(transport) {
		t.Fatal("InstallOrderedTLS() = false, want installed")
	}
	_, errDial := transport.DialTLSContext(context.Background(), "tcp", "example.com:443")
	if !dialed || errDial == nil {
		t.Fatalf("DialTLSContext() = %v, legacy dialed=%v; want legacy Dial error", errDial, dialed)
	}
}
