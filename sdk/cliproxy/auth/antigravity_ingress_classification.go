package auth

// IsAntigravityTerminalPolicyStopError reports whether an Antigravity upstream
// error is a terminal policy stop (TOS, AI policy, unsupported client, pool
// pause) that must not fail over to sibling credentials.
func IsAntigravityTerminalPolicyStopError(provider string, err error) bool {
	return isAntigravityTerminalPolicyStopError(provider, err)
}

// IsCredentialScopedError reports whether an upstream error applies to the
// whole credential rather than a single model or request.
func IsCredentialScopedError(err error) bool {
	return isCredentialScopedError(err)
}
