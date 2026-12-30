package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func newTOSPauseTestAuth() *cliproxyauth.Auth {
	return &cliproxyauth.Auth{
		ID:       "tos-pause-failclosed-auth",
		Provider: "antigravity",
		Status:   cliproxyauth.StatusActive,
		Metadata: map[string]any{
			"access_token": "token",
			"project_id":   "project-1",
			"expired":      time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
}

func assertAntigravityTOSPauseStateError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want fail-closed 503 pause state error")
	}
	var statusErrVal cliproxyexecutor.StatusError
	if !errors.As(err, &statusErrVal) || statusErrVal.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("status error = %v, want 503", err)
	}
	if !strings.Contains(err.Error(), "antigravity TOS pause state unavailable") {
		t.Fatalf("error = %q, want pause state unavailable message", err.Error())
	}
	var requestErr cliproxyexecutor.RequestScopedError
	if !errors.As(err, &requestErr) || !requestErr.IsRequestScoped() {
		t.Fatalf("error %T is not request scoped: %v", err, err)
	}
}

func TestAntigravityTOSPauseFailClosedOnStateErrors(t *testing.T) {
	resetAntigravityCreditsRetryState()
	t.Cleanup(resetAntigravityCreditsRetryState)

	cfg := &config.Config{AuthDir: t.TempDir()}
	cfg.Antigravity.TOSPauseWindow = "1h"
	auth := newTOSPauseTestAuth()
	path := filepath.Join(cfg.AuthDir, antigravityTOSPauseFileName)

	// A missing file is the normal "never armed" state.
	if antigravityInTOSPause(cfg, auth) {
		t.Fatal("missing pause file reported paused")
	}
	if errGuard := antigravityTOSPauseGuard(cfg, auth); errGuard != nil {
		t.Fatalf("guard on missing pause file = %v, want nil", errGuard)
	}

	// Malformed content must fail closed instead of silently unpausing.
	for _, raw := range []string{
		"not-a-deadline\n",
		"",
		"0\n",
		"-1\n",
		"999999999999999999999999999999\n",
	} {
		antigravityTOSPauseUntil.Delete("pool")
		if errWrite := os.WriteFile(path, []byte(raw), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		if !antigravityInTOSPause(cfg, auth) {
			t.Fatalf("malformed pause file %q did not fail closed in antigravityInTOSPause", raw)
		}
		assertAntigravityTOSPauseStateError(t, antigravityTOSPauseGuard(cfg, auth))
	}

	// Persistence must refuse to overwrite unreadable/corrupt durable state so a
	// transient read failure cannot shorten a previously armed deadline.
	corruptRaw := "not-a-deadline\n"
	if errWrite := os.WriteFile(path, []byte(corruptRaw), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if errPersist := persistAntigravityTOSPause(cfg, time.Now().Add(2*time.Hour)); errPersist == nil {
		t.Fatal("persistAntigravityTOSPause overwrote corrupt pause state, want error")
	}
	afterRaw, errReadAfter := os.ReadFile(path)
	if errReadAfter != nil || string(afterRaw) != corruptRaw {
		t.Fatalf("corrupt pause file changed after refused persist: %q (err=%v)", afterRaw, errReadAfter)
	}

	// An unreadable path (a directory here, which fails even when tests run as
	// root) must also fail closed.
	if errRemove := os.Remove(path); errRemove != nil {
		t.Fatal(errRemove)
	}
	if errMkdir := os.Mkdir(path, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	if !antigravityInTOSPause(cfg, auth) {
		t.Fatal("unreadable pause file did not fail closed in antigravityInTOSPause")
	}
	assertAntigravityTOSPauseStateError(t, antigravityTOSPauseGuard(cfg, auth))

	// Persisting into an invalid directory returns an error instead of
	// pretending the deadline is durable.
	blocker := filepath.Join(t.TempDir(), "file-blocker")
	if errWrite := os.WriteFile(blocker, []byte("x"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	badCfg := &config.Config{AuthDir: blocker}
	badCfg.Antigravity.TOSPauseWindow = "1h"
	if errPersist := persistAntigravityTOSPause(badCfg, time.Now().Add(time.Hour)); errPersist == nil {
		t.Fatal("persistAntigravityTOSPause with file-as-auth-dir succeeded, want error")
	}
}

func TestAntigravityTOSPauseStateErrorStopsAllEntrypoints(t *testing.T) {
	resetAntigravityCreditsRetryState()
	t.Cleanup(resetAntigravityCreditsRetryState)

	cfg := &config.Config{AuthDir: t.TempDir()}
	cfg.Antigravity.TOSPauseWindow = "1h"
	path := filepath.Join(cfg.AuthDir, antigravityTOSPauseFileName)
	if errWrite := os.WriteFile(path, []byte("corrupt"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	exec := NewAntigravityExecutor(cfg)
	auth := newTOSPauseTestAuth()
	payload := []byte(`{"request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)
	opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatAntigravity}

	upstreamDialed := false
	cases := []struct {
		name string
		call func() error
	}{
		{
			name: "Execute",
			call: func() error {
				_, errExec := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
					Model:   "gemini-2.5-pro",
					Payload: payload,
				}, opts)
				return errExec
			},
		},
		{
			name: "executeClaudeNonStream",
			call: func() error {
				_, errExec := exec.executeClaudeNonStream(context.Background(), auth, cliproxyexecutor.Request{
					Model:   "claude-sonnet-4-6",
					Payload: payload,
				}, opts)
				return errExec
			},
		},
		{
			name: "ExecuteStream",
			call: func() error {
				_, errStream := exec.ExecuteStream(context.Background(), auth, cliproxyexecutor.Request{
					Model:   "claude-sonnet-4-6",
					Payload: payload,
				}, opts)
				return errStream
			},
		},
		{
			name: "CountTokens",
			call: func() error {
				_, errCount := exec.CountTokens(context.Background(), auth, cliproxyexecutor.Request{
					Model:   "gemini-2.5-pro",
					Payload: payload,
				}, opts)
				return errCount
			},
		},
		{
			name: "HttpRequest",
			call: func() error {
				httpReq, errReq := http.NewRequest(http.MethodPost, antigravityBaseURLDaily+"/v1internal:fetchUserInfo", nil)
				if errReq != nil {
					return errReq
				}
				callCtx := context.WithValue(context.Background(), "cliproxy.roundtripper", roundTripperFunc(func(*http.Request) (*http.Response, error) {
					upstreamDialed = true
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
				}))
				resp, errDo := exec.HttpRequest(callCtx, auth, httpReq)
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				return errDo
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertAntigravityTOSPauseStateError(t, tc.call())
		})
	}
	if upstreamDialed {
		t.Fatal("pause-state failure reached upstream")
	}
}

func TestAntigravityTOSPauseFailClosedOnHomeKVError(t *testing.T) {
	resetAntigravityCreditsRetryState()
	t.Cleanup(resetAntigravityCreditsRetryState)

	prevKV := currentAntigravityKVClient
	t.Cleanup(func() { currentAntigravityKVClient = prevKV })
	client := newFakeAntigravityKVClient()
	client.getErr = errors.New("home kv unavailable")
	currentAntigravityKVClient = func() (antigravityKVClient, bool, error) {
		return client, true, nil
	}

	cfg := &config.Config{AuthDir: t.TempDir()}
	cfg.Antigravity.TOSPauseWindow = "1h"
	auth := newTOSPauseTestAuth()
	if !antigravityInTOSPause(cfg, auth) {
		t.Fatal("Home KV read error did not fail closed in antigravityInTOSPause")
	}
	assertAntigravityTOSPauseStateError(t, antigravityTOSPauseGuard(cfg, auth))

	// A missing KV entry is still the normal "never armed" state.
	client.getErr = nil
	if antigravityInTOSPause(cfg, auth) {
		t.Fatal("missing Home KV pause entry reported paused")
	}
	if errGuard := antigravityTOSPauseGuard(cfg, auth); errGuard != nil {
		t.Fatalf("guard on missing Home KV entry = %v, want nil", errGuard)
	}

	// A valid active Home KV deadline reports the usual pool-pause error.
	client.values[antigravityTOSPauseKVKey] = []byte(strconv.FormatInt(time.Now().Add(time.Hour).UnixNano(), 10))
	errActive := antigravityTOSPauseGuard(cfg, auth)
	if errActive == nil || !strings.Contains(errActive.Error(), "antigravity pool paused after TOS_VIOLATION") {
		t.Fatalf("active Home KV pause guard = %v, want pool pause error", errActive)
	}
}
