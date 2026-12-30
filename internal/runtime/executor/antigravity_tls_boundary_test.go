package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestAntigravityClientRejectsCustomTLSDialers(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*http.Transport, func(context.Context, string, string) (net.Conn, error))
	}{
		{
			name: "DialTLSContext",
			set: func(transport *http.Transport, dial func(context.Context, string, string) (net.Conn, error)) {
				transport.DialTLSContext = dial
			},
		},
		{
			name: "DialTLS",
			set: func(transport *http.Transport, dial func(context.Context, string, string) (net.Conn, error)) {
				transport.DialTLS = func(network, addr string) (net.Conn, error) {
					return dial(context.Background(), network, addr)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			base := http.DefaultTransport.(*http.Transport).Clone()
			tc.set(base, func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, errors.New("custom TLS dialer must not be called")
			})
			ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
			client := newAntigravityHTTPClient(ctx, &config.Config{}, antigravityAuthWithIDAndProxy("custom-tls-"+tc.name, ""), 0)
			req, errReq := http.NewRequest(http.MethodPost, "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", strings.NewReader("{}"))
			if errReq != nil {
				t.Fatal(errReq)
			}
			resp, errDo := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
				t.Fatal("rejected custom TLS dialer transport unexpectedly returned a response")
			}
			if errDo == nil || !strings.Contains(errDo.Error(), "custom TLS dialer") {
				t.Fatalf("client.Do error = %v, want custom TLS dialer parity rejection", errDo)
			}
			if calls.Load() != 0 {
				t.Fatalf("custom TLS dialer calls = %d, want 0 (must reject before dialing)", calls.Load())
			}
		})
	}
}

func TestAntigravityClientRejectsHTTPAndHTTPSProxies(t *testing.T) {
	for index, proxyURL := range []string{
		"https://127.0.0.1:1",
		"http://127.0.0.1:1",
		"https:/127.0.0.1:1",
		"http:/127.0.0.1:1",
		"https://proxy.example:bad",
		"http://proxy.example:bad",
	} {
		t.Run(fmt.Sprintf("%s-%d", proxyURL[:strings.Index(proxyURL, ":")], index), func(t *testing.T) {
			client := newAntigravityHTTPClient(context.Background(), &config.Config{},
				antigravityAuthWithIDAndProxy("proxy-parity-"+proxyURL[:5], proxyURL), 0)
			req, errReq := http.NewRequest(http.MethodPost, "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", strings.NewReader("{}"))
			if errReq != nil {
				t.Fatal(errReq)
			}
			start := time.Now()
			resp, errDo := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
				t.Fatal("unsupported proxy unexpectedly returned a response")
			}
			if errDo == nil || !strings.Contains(errDo.Error(), "antigravity transport parity unsupported") {
				t.Fatalf("proxy error = %v, want fail-closed parity rejection", errDo)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("proxy rejection attempted network dialing (took %s)", elapsed)
			}
		})
	}
}

func TestAntigravityTransportRejectsProxySelectionCallback(t *testing.T) {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = func(req *http.Request) (*url.URL, error) {
		if strings.Contains(req.URL.Host, "proxied.example") {
			return url.Parse("http://127.0.0.1:1")
		}
		return nil, nil
	}
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(base))
	client := newAntigravityHTTPClient(ctx, &config.Config{}, antigravityAuthWithIDAndProxy("proxy-callback-parity", ""), 0)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	proxiedReq, errReq := http.NewRequest(http.MethodPost, "https://proxied.example/v1internal:generateContent", strings.NewReader("{}"))
	if errReq != nil {
		t.Fatal(errReq)
	}
	if proxyURL, errProxy := transport.Proxy(proxiedReq); errProxy == nil || !strings.Contains(errProxy.Error(), "parity unsupported") || proxyURL != nil {
		t.Fatalf("proxied selection = (%v, %v), want parity rejection", proxyURL, errProxy)
	}
	directReq, errReq := http.NewRequest(http.MethodPost, "https://direct.example/v1internal:generateContent", strings.NewReader("{}"))
	if errReq != nil {
		t.Fatal(errReq)
	}
	if proxyURL, errProxy := transport.Proxy(directReq); errProxy != nil || proxyURL != nil {
		t.Fatalf("direct selection = (%v, %v), want (nil, nil)", proxyURL, errProxy)
	}
}

type trackingRequestBody struct {
	closed bool
}

func (b *trackingRequestBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *trackingRequestBody) Close() error {
	b.closed = true
	return nil
}

func TestAntigravityRejectedTLSDialerClosesRequestBody(t *testing.T) {
	body := &trackingRequestBody{}
	req, errReq := http.NewRequest(http.MethodPost, "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", body)
	if errReq != nil {
		t.Fatal(errReq)
	}
	resp, errDo := (antigravityRejectedTLSDialerTransport{}).RoundTrip(req)
	if resp != nil || errDo == nil {
		t.Fatalf("RoundTrip() = (%v, %v), want error without response", resp, errDo)
	}
	if !body.closed {
		t.Fatal("rejected transport did not close the request body")
	}
}

func TestAntigravityClientWrapsCompatibleCustomDialContext(t *testing.T) {
	var dials atomic.Int32
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
	}
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", base)
	client := newAntigravityHTTPClient(ctx, &config.Config{}, antigravityAuthWithIDAndProxy("compatible-dial-context", ""), 0)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("expected *http.Transport for compatible custom DialContext, got %T", client.Transport)
	}
	if transport.DialTLSContext == nil {
		t.Fatal("compatible custom DialContext was not wrapped by installAntigravityOrderedTLS")
	}
	if transport.DialTLS != nil {
		t.Fatal("compatible custom DialContext unexpectedly set legacy DialTLS")
	}
	if dials.Load() != 0 {
		t.Fatalf("dials during client construction = %d, want 0", dials.Load())
	}
}

func TestInstallAntigravityOrderedTLSLeavesCustomDialerUntouched(t *testing.T) {
	sentinel := errors.New("custom dialer sentinel")
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, sentinel
	}
	installAntigravityOrderedTLS(base)
	if base.DialTLSContext == nil {
		t.Fatal("installAntigravityOrderedTLS cleared custom DialTLSContext")
	}
	if _, errDial := base.DialTLSContext(context.Background(), "tcp", "example.com:443"); !errors.Is(errDial, sentinel) {
		t.Fatalf("custom DialTLSContext was replaced: %v", errDial)
	}
}

func TestAntigravityRejectCustomTLSDialerUsesEffectiveTransport(t *testing.T) {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("custom TLS dialer must not be called")
	}
	var typedNil *http.Transport
	client := &http.Client{Transport: typedNil}
	rejected := antigravityRejectCustomTLSDialer(client, base)
	if rejected == client {
		t.Fatal("typed-nil client with custom base transport was accepted")
	}
	if _, ok := rejected.Transport.(antigravityRejectedTLSDialerTransport); !ok {
		t.Fatalf("rejected transport = %T, want fail-closed parity rejection", rejected.Transport)
	}
	req, errReq := http.NewRequest(http.MethodPost, "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent", strings.NewReader("{}"))
	if errReq != nil {
		t.Fatal(errReq)
	}
	resp, errDo := rejected.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
		t.Fatal("rejected transport unexpectedly returned a response")
	}
	if errDo == nil || !strings.Contains(errDo.Error(), "custom TLS dialer") {
		t.Fatalf("rejected transport error = %v, want custom TLS dialer parity rejection", errDo)
	}
}
