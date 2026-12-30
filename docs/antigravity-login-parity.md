# Antigravity login parity checklist

Status: verified 2026-12-30 against the measured official CLI behaviour in
`~/dev/antigravity/docs/agy-shim/01-official-client.md` (§1.2–1.4) and
`04-contracts.md`. No live Google accounts or network calls are used by the
unit tests; token, userinfo and `loadCodeAssist` endpoints are mocked.

## Flow parity

| Item | Official contract | Router implementation | Coverage |
| --- | --- | --- | --- |
| Authorize endpoint | `https://accounts.google.com/o/oauth2/auth` | `AuthEndpoint` in `internal/auth/antigravity/constants.go` | `TestAntigravityLoginFlowParityMockTokenEndpoint` |
| Callback | Hosted `https://antigravity.google/oauth-callback` for Unified login (paste-code / prompt); legacy helpers keep `http://localhost:<port>/auth/callback` | Unified `NativeCallbackURI` / `AntigravityDefaultCallbackURI()`; legacy SDK helpers use loopback | `TestAntigravityLoginFlowParityMockTokenEndpoint`, `TestStartOAuthV8AntigravityUnifiedNativeRedirectFlow`, `TestAntigravityLoginRejectsNilPromptBeforeBrowserFlow` |
| PKCE | S256 challenge in authorize URL, `code_verifier` in `/token` form | `GeneratePKCECodes`, `Build*AuthURLWithPKCE`, exchange helpers | `TestAntigravityAuthURLAndExchangePKCES256`, `TestAntigravityUnifiedAuthURLAndExchangePKCES256`, `TestAntigravityLoginFlowParityMockTokenEndpoint` |
| Legacy client | `1071006060591-...` with cloud-platform, userinfo.email/profile, cclog, experimentsandconfigs, aicode, openid (in that order) | `ClientID` + `Scopes` | `TestAntigravityLoginFlowParityMockTokenEndpoint/legacy_consumer` |
| Unified client | `884354919052-...` with `flexible-api`; code exchange sends `scope=openid https://www.googleapis.com/auth/userinfo.email`, then base and AICode-inclusive refreshes under the same client | `UnifiedClientID`, `FlexibleAPIScope`, `UnifiedCodeExchangeScope`, `UnifiedRefreshScope`, `UnifiedAICodeRefreshScope`, `ExchangeUnifiedCodeForTokensWithPKCE` | `TestAntigravityLoginFlowParityMockTokenEndpoint/unified_oauth`, `TestAntigravityUnifiedAuthURLAndExchangePKCES256`, `TestAntigravityUnifiedExchangeUsesRotatedRefreshTokenAndDefaultScope` |
| Token refresh scope | Legacy consumer refresh omits `scope`; Unified refresh sends the full native scope set | `antigravityRefreshFormForMetadata` | `TestAntigravityDualClientGrantAndRefresh`, `TestAntigravityLoginFlowParityMockTokenEndpoint` |
| Userinfo | `GET https://www.googleapis.com/oauth2/v2/userinfo` without a query string, default Go UA | `UserInfoEndpoint` | `TestAntigravityLoginFlowParityMockTokenEndpoint` |
| Login User-Agent | Short `antigravity/cli/1.6.6 (aidev_client; os_type=…; arch=…; cl=1054886655)` on login, license and project calls; full UA with `auth_method=consumer` on runtime requests | `ClientProfile.ShortUserAgent`, `DefaultCLIShortUserAgent` | `TestAntigravityLoginFlowParityMockTokenEndpoint`, `TestDefaultCLIShortUserAgentOmitsAuthMethod` |
| Login onboarding | `GET businessaicode.googleapis.com/v1beta:fetchLicenses` (`X-Aicode-Account-Track: business`) and `POST daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels` after project discovery | `FetchLoginLicenses`, `FetchLoginAvailableModels`, `LoginOptionalContext` | `TestAntigravityLoginFlowParityMockTokenEndpoint`, `TestBrowserLoginAntigravityUsesUnifiedClientWithDefaultCallback`, `TestStartOAuthV8AntigravityUnifiedNativeRedirectFlow` |
| Login/refresh TLS | Ordered uTLS ClientHello and trailing `Accept-Encoding` shared by inference, login, refresh, and probes | `internal/antigravitytls`, `InstallOrderedTLS` | `TestInstallOrderedTLS*`, `TestAntigravityOAuthClientInstallsOrderedTLS`, `TestAntigravityProbeTransportInstallsOrderedTLS` |
| Refresh client selection | `oauth_client=unified` refreshes with 8843; legacy credentials refresh with 1071 | `OAuthClientCredentials` / `ExchangeAntigravityGrantForMetadata` | `TestAntigravityDualClientGrantAndRefresh`, `TestAntigravityLoginFlowParityMockTokenEndpoint` |
| Account track metadata | `X-Aicode-Account-Track: consumer` only for unified credentials on `/v1internal` Cloud Code calls | `OAuthClientMetadataKey`, `AccountTrackForMetadata`, `ApplyAccountTrackHeader` | `TestAntigravityLoginFlowParityMockTokenEndpoint`, `TestAntigravityUnifiedAuthURLAndExchangePKCES256` |
| Client profile creation | New login persists a validated profile with unique installation UUIDs | `BuildAntigravityLoginAuth` → `EnsureClientProfileMetadata` | `TestAntigravityLoginFlowParityMockTokenEndpoint`, `TestAntigravityLoginFileDoesNotOverwriteOtherCredential` |
| Profile backfill | Missing/invalid profiles assigned; existing installation identity preserved; `oauth_client` reconciled both directions | `BackfillAntigravityProfiles` | `TestBackfillAntigravityProfilesCreatesUniqueStableProfiles`, `TestBackfillAntigravityProfilesReconcilesBothOAuthDirections` |
| Device-identity merge | Re-login/targeted recovery preserves `profile_id`, `installation_id`, `installation_uuid`, `machine_id`, `generated_at` and operator policy | `mergeExistingAntigravityClientProfile` / `MergeExistingAuthMetadata` | `TestMergeExistingAuthMetadataPreservesAntigravityClientProfileIdentity`, `TestStartOAuthV8AntigravityTargetedUnifiedRecoveryPreservesDeviceIdentity` |

## Production onboarding path

`scripts/antigravity-unified-migrate.py` performs targeted recovery through the
v8 management API (`/v8/management/oauth/auth-url` with `name`/`auth_index`,
then callback and status polling). The router rejects a callback that belongs
to a different account, updates the targeted file in place, switches it to
`oauth_client=unified`, and preserves proxy, priority, disabled/TOS policy and
the `client_profile` installation identity.

The script additionally verifies after completion that `oauth_client` is
`unified`, a valid `profile_id` exists and matches the pre-login profile when
one was present, `profile_missing` is false, and the disabled state did not
change unexpectedly. The matching router path is covered by
`TestStartOAuthV8AntigravityTargetedUnifiedRecoveryPreservesDeviceIdentity`
and `TestAntigravityV8TargetedRecoveryThenUntargetedRelogin`.
