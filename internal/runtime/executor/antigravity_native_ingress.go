package executor

import (
	"context"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type antigravityNativeIngressContextKey struct{}

// WithAntigravityNativeIngress marks requests that originated from the native
// Antigravity ingress so executor helpers can enforce ingress-specific policy
// such as always using the account's client_profile User-Agent.
func WithAntigravityNativeIngress(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, antigravityNativeIngressContextKey{}, true)
}

func isAntigravityNativeIngressContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	marked, _ := ctx.Value(antigravityNativeIngressContextKey{}).(bool)
	return marked
}

// applyNativeIngressUserAgent re-applies the client_profile User-Agent after
// custom headers so an explicit header:User-Agent override cannot replace it on
// the native ingress path.
func applyNativeIngressUserAgent(ctx context.Context, auth *cliproxyauth.Auth, req *http.Request) {
	if req == nil || !isAntigravityNativeIngressContext(ctx) {
		return
	}
	userAgent := misc.AntigravityRequestUserAgent("")
	if auth != nil {
		if profileUA, okProfile := antigravity.ClientProfileUserAgent(auth.Metadata); okProfile {
			userAgent = misc.AntigravityRequestUserAgent(profileUA)
		}
	}
	req.Header.Set("User-Agent", userAgent)
}
