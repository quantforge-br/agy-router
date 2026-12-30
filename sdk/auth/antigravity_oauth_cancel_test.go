package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func allocateFreeCallbackPort(t *testing.T) int {
	t.Helper()
	ln, errListen := net.Listen("tcp", ":0")
	if errListen != nil {
		t.Fatalf("failed to allocate free port: %v", errListen)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if errClose := ln.Close(); errClose != nil {
		t.Fatalf("failed to release temporary port %d: %v", port, errClose)
	}
	return port
}

func TestAntigravityCallbackServerDuplicateRequestDoesNotBlock(t *testing.T) {
	freePort := allocateFreeCallbackPort(t)
	srv, port, cbChan, errServer := startAntigravityCallbackServer(freePort, "state-1")
	if errServer != nil {
		t.Fatalf("failed to start callback server: %v", errServer)
	}
	defer func() {
		if errClose := srv.Close(); errClose != nil {
			t.Logf("callback server close error: %v", errClose)
		}
	}()

	client := &http.Client{Timeout: 500 * time.Millisecond}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", port)

	wrongState, errWrongState := client.Get(baseURL + "?code=unused-code&state=other-state")
	if errWrongState != nil {
		t.Fatal(errWrongState)
	}
	if errClose := wrongState.Body.Close(); errClose != nil {
		t.Fatal(errClose)
	}
	if wrongState.StatusCode != http.StatusBadRequest {
		t.Fatal("callback did not reject different state")
	}

	// First callback fills the buffered channel (capacity 1) without being drained yet.
	resp1, errGet1 := client.Get(baseURL + "?code=code-1&state=state-1")
	if errGet1 != nil {
		t.Fatalf("first callback request failed: %v", errGet1)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	if errClose1 := resp1.Body.Close(); errClose1 != nil {
		t.Fatalf("failed to close first response body: %v", errClose1)
	}
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 for first callback, got %d", resp1.StatusCode)
	}

	// Second duplicate callback must return promptly instead of blocking on resultCh.
	resp2, errGet2 := client.Get(baseURL + "?code=code-2&state=state-1")
	if errGet2 != nil {
		t.Fatalf("duplicate callback request blocked or failed: %v", errGet2)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	if errClose2 := resp2.Body.Close(); errClose2 != nil {
		t.Fatalf("failed to close second response body: %v", errClose2)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 for duplicate callback, got %d", resp2.StatusCode)
	}

	// The first callback result must be preserved.
	select {
	case got := <-cbChan:
		if got.Code != "code-1" || got.State != "state-1" || got.Error != "" {
			t.Fatalf("unexpected callback result: %+v", got)
		}
	default:
		t.Fatalf("expected first callback result to be buffered in cbChan")
	}

	// Graceful shutdown must complete promptly without stalling on a blocked handler.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if errShutdown := srv.Shutdown(shutdownCtx); errShutdown != nil {
		t.Fatalf("callback server shutdown stalled or failed: %v", errShutdown)
	}
}

type staticRoundTripper func(*http.Request) (*http.Response, error)

func (f staticRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type doneSignalingContext struct {
	context.Context
	once    sync.Once
	entered chan struct{}
}

func (c *doneSignalingContext) Done() <-chan struct{} {
	c.once.Do(func() {
		close(c.entered)
	})
	return c.Context.Done()
}

func TestAntigravityLoginRespectsContextCancel(t *testing.T) {
	origTransport := http.DefaultTransport
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
	})
	http.DefaultTransport = staticRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("127.0.0.1")),
			Request:    req,
		}, nil
	})

	baseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	waitCtx := &doneSignalingContext{
		Context: baseCtx,
		entered: make(chan struct{}),
	}

	type loginResult struct {
		auth *coreauth.Auth
		err  error
	}
	doneCh := make(chan loginResult, 1)

	go func() {
		record, errLogin := AntigravityAuthenticator{}.Login(waitCtx, &config.Config{}, &LoginOptions{
			NoBrowser: true,
			Prompt: func(string) (string, error) {
				<-waitCtx.Done()
				return "", waitCtx.Err()
			},
		})
		doneCh <- loginResult{auth: record, err: errLogin}
	}()

	select {
	case <-waitCtx.entered:
	case <-time.After(2 * time.Second):
		t.Fatalf("AntigravityAuthenticator.Login did not enter callback wait loop")
	}

	cancel()

	select {
	case res := <-doneCh:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got auth=%v err=%v", res.auth, res.err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("AntigravityAuthenticator.Login did not return after context cancellation")
	}
}

func TestParseAntigravityPromptInput(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantCode  string
		wantState string
		wantErr   bool
	}{
		{name: "bare google code", input: "4/0A-deadbeef_123", wantCode: "4/0A-deadbeef_123"},
		{name: "bare token", input: "code-123", wantCode: "code-123"},
		{name: "native callback URL", input: "https://antigravity.google/oauth-callback?state=s1&code=4/0A-token", wantCode: "4/0A-token", wantState: "s1"},
		{name: "query string", input: "?state=s1&code=4/0A-token", wantCode: "4/0A-token", wantState: "s1"},
		{name: "blank", input: "   ", wantErr: true},
		{name: "malformed host path", input: "antigravity.google/oauth-callback", wantErr: true},
		{name: "callback URL without code", input: "https://antigravity.google/oauth-callback?state=s1", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, errParse := parseAntigravityPromptInput(tc.input)
			if tc.wantErr {
				if errParse == nil {
					t.Fatalf("parseAntigravityPromptInput(%q) = %+v, want error", tc.input, parsed)
				}
				return
			}
			if errParse != nil {
				t.Fatalf("parseAntigravityPromptInput(%q) error: %v", tc.input, errParse)
			}
			if parsed.Code != tc.wantCode || parsed.State != tc.wantState {
				t.Fatalf("parseAntigravityPromptInput(%q) = code %q state %q, want %q/%q", tc.input, parsed.Code, parsed.State, tc.wantCode, tc.wantState)
			}
		})
	}
}

func TestAntigravityLoginRejectsNilPromptBeforeBrowserFlow(t *testing.T) {
	_, errLogin := AntigravityAuthenticator{}.Login(context.Background(), &config.Config{}, &LoginOptions{NoBrowser: true})
	if errLogin == nil || !strings.Contains(errLogin.Error(), "LoginOptions.Prompt") {
		t.Fatalf("Login(nil prompt) error = %v, want early prompt validation error", errLogin)
	}
}
