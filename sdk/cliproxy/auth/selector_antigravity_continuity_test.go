package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestSessionAffinityAntigravityEstablishedConversationRefusesCrossAccountMigration(t *testing.T) {
	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &RoundRobinSelector{},
		TTL:      time.Minute,
		RebindOn: SessionAffinityRebindOnQuota,
	})
	defer selector.Stop()

	auth1 := &Auth{ID: "auth-ag-lock-1", Provider: "antigravity", Status: StatusActive}
	auth2 := &Auth{ID: "auth-ag-lock-2", Provider: "antigravity", Status: StatusActive}
	auths := []*Auth{auth1, auth2}
	payload := []byte(`{"model":"gemini-helium-high","requestType":"agent","request":{"sessionId":"sess-lock","labels":{"cascade_id":"cascade-lock","trajectory_id":"traj-lock"},"contents":[{"role":"user","parts":[{"text":"turn 1"}]}]}}`)
	newOpts := func() cliproxyexecutor.Options {
		return cliproxyexecutor.Options{
			SourceFormat:    sdktranslator.FormatAntigravity,
			OriginalRequest: payload,
			Metadata:        map[string]any{},
		}
	}

	opts1 := newOpts()
	picked1, err1 := selector.Pick(context.Background(), "antigravity", "gemini-helium-high", opts1, auths)
	if err1 != nil || picked1 == nil || picked1.ID != auth1.ID {
		t.Fatalf("turn 1 Pick() = (%v, %v), want %q", picked1, err1, auth1.ID)
	}
	selector.OnResult(Result{
		AuthID:     auth1.ID,
		Provider:   "antigravity",
		Model:      "gemini-helium-high",
		RouteModel: "gemini-helium-high",
		Success:    true,
		Options:    newOpts(),
	})

	now := time.Now()
	auth1.Unavailable = true
	auth1.NextRetryAfter = now.Add(time.Hour)
	auth1.Quota = QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: now.Add(time.Hour)}

	picked2, err2 := selector.Pick(context.Background(), "antigravity", "gemini-helium-high", newOpts(), auths)
	var authErr *Error
	if picked2 != nil || !errors.As(err2, &authErr) || authErr.Code != "session_auth_unavailable" || authErr.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("established conversation failover = (%v, %v), want 429 session_auth_unavailable", picked2, err2)
	}

	// A failed turn on the bound credential must keep the established binding.
	quotaErr := &Error{Code: "quota", Message: "quota", HTTPStatus: http.StatusTooManyRequests}
	selector.OnResult(Result{
		AuthID:     auth1.ID,
		Provider:   "antigravity",
		Model:      "gemini-helium-high",
		RouteModel: "gemini-helium-high",
		Success:    false,
		Error:      quotaErr,
		Options:    newOpts(),
	})
	auth1.Unavailable = false
	auth1.NextRetryAfter = time.Time{}
	auth1.Quota = QuotaState{}
	opts3 := newOpts()
	picked3, err3 := selector.Pick(context.Background(), "antigravity", "gemini-helium-high", opts3, auths)
	if err3 != nil || picked3 == nil || picked3.ID != auth1.ID {
		t.Fatalf("recovered established conversation Pick() = (%v, %v), want %q", picked3, err3, auth1.ID)
	}
	if flag, _ := opts3.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); flag {
		t.Fatal("established conversation unexpectedly set cross-account failover metadata")
	}
}

func TestSessionAffinityAntigravityStatelessControlMayRebind(t *testing.T) {
	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &RoundRobinSelector{},
		TTL:      time.Minute,
		RebindOn: SessionAffinityRebindOnQuota,
	})
	defer selector.Stop()

	auth1 := &Auth{ID: "auth-ag-ctl-1", Provider: "antigravity", Status: StatusActive}
	auth2 := &Auth{ID: "auth-ag-ctl-2", Provider: "antigravity", Status: StatusActive}
	auths := []*Auth{auth1, auth2}
	newOpts := func() cliproxyexecutor.Options {
		headers := http.Header{"X-Session-Id": {"client:control-1"}}
		return cliproxyexecutor.Options{
			Headers:  headers,
			Metadata: map[string]any{cliproxyexecutor.AntigravityStatelessControlMetadataKey: true},
		}
	}

	picked1, err1 := selector.Pick(context.Background(), "antigravity", "gemini-helium-high", newOpts(), auths)
	if err1 != nil || picked1 == nil || picked1.ID != auth1.ID {
		t.Fatalf("control turn 1 Pick() = (%v, %v), want %q", picked1, err1, auth1.ID)
	}
	selector.OnResult(Result{
		AuthID:     auth1.ID,
		Provider:   "antigravity",
		Model:      "gemini-helium-high",
		RouteModel: "gemini-helium-high",
		Success:    true,
		Options:    newOpts(),
	})
	now := time.Now()
	auth1.Unavailable = true
	auth1.NextRetryAfter = now.Add(time.Hour)
	auth1.Quota = QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: now.Add(time.Hour)}

	opts2 := newOpts()
	picked2, err2 := selector.Pick(context.Background(), "antigravity", "gemini-helium-high", opts2, auths)
	if err2 != nil || picked2 == nil || picked2.ID != auth2.ID {
		t.Fatalf("stateless control rebind Pick() = (%v, %v), want %q", picked2, err2, auth2.ID)
	}
	if flag, _ := opts2.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); !flag {
		t.Fatal("stateless control rebind did not mark cross-account failover")
	}
}
