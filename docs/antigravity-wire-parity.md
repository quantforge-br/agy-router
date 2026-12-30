# Antigravity native ingress wire parity

Status: verified 2026-12-30 with offline fixtures and mock upstreams. No live
Google requests are used by these tests.

## Differential coverage

The differential tests live in
`internal/api/antigravity_ingress_differential_test.go` and use the captured
`streamGenerateContent` body from the official offline harness
(`antigravity/.fr/agy-shim-20261229-v1.6.5/evidence/offline-new-valid.jsonl`),
stored as `internal/api/testdata/antigravity_stream_generate_fixture.json`.

| Invariant | Test |
| --- | --- |
| Raw body bytes preserved when no field needs rewriting (labels, signatures, `systemInstruction`, `sessionId`, tools, generation config) | `TestNativeIngressDifferentialBodyProjectAndHeaders` |
| Top-level `project` rewritten only when the selected account project differs; all other JSON fields preserved | `TestNativeIngressDifferentialBodyProjectAndHeaders` |
| Request gzip follows `antigravity.gzip-request-min-bytes`; `Content-Length` matches the transmitted bytes; default `-1` stays uncompressed | `TestNativeIngressDifferentialGzipAndResponseEncoding`, `TestNativeIngressDefaultKeepsLargeStreamUncompressed` |
| Upstream always receives `Accept-Encoding: gzip`; caller receives gzip only when it advertised gzip, otherwise a transparently decoded identity body | `TestNativeIngressDifferentialGzipAndResponseEncoding`, `TestNativeIngressResponseEncodingHonorsCallerAcceptEncoding` |
| Pin assertion headers and `X-Agy-Ingress-Key` are never forwarded; `Authorization` is replaced with the selected account token; native header allow-list is exact (`X-Goog-Request-Reason`, `X-Vertex-AI-LLM-Shared-Request-Type`) | `TestNativeIngressDifferentialBodyProjectAndHeaders` |
| `X-Goog-User-Project` is omitted for consumer Cloud Code; unified credentials send `X-Aicode-Account-Track: consumer`, legacy credentials omit it | `TestNativeIngressDifferentialBodyProjectAndHeaders`, `TestNativeIngressDifferentialLegacyAccountOmitsAccountTrack` |
| HTTP/1.1 request header order keeps `Accept-Encoding` last, including `X-Aicode-Account-Track` before it | `TestAntigravityTransportMatchesNativeHeaderOrder` |
| Native TLS ClientHello/JA3 with HTTP/1.1 ALPN and no h2 | `TestAntigravityClientHelloMatchesNativeJA3`, `TestAntigravityTransportMatchesNativeTLSProfile` |

## Custom TLS dialer boundary

`cloneTransportWithHTTP11` installs the native ordered TLS/uTLS path through
`installAntigravityOrderedTLS`, which supports the default transport, SOCKS5 /
SOCKS5H proxies, and custom `DialContext` dialers. Two boundaries cannot be
wrapped losslessly with the native ordered TLS and uTLS ClientHello, so
`newAntigravityHTTPClient` (and shared probe clients) reject them fail-closed:

- `http://` and `https://` Antigravity proxy URLs: net/http's HTTP proxy tunnel
  uses standard crypto/tls instead of `DialTLSContext`, and the built-in HTTPS
  proxy path installs its own `DialTLSContext`; and
- any transport that supplies `DialTLS` or `DialTLSContext` (context-provided
  embedder mTLS transports, or a modified `http.DefaultTransport` inherited by
  a proxy transport builder); and
- any non-nil selection returned by a transport `Proxy` callback (including
  `http.ProxyFromEnvironment`, so `HTTP_PROXY`/`HTTPS_PROXY` cannot silently
  bypass ordered TLS for non-`NO_PROXY` hosts; direct selections still pass).

The warning is logged once, and requests fail with
`antigravity transport parity unsupported: custom TLS dialer or HTTP/HTTPS proxy bypasses native ordered TLS/ClientHello`.
Use the default transport or a SOCKS5/SOCKS5H proxy instead. Production
credential proxies are SOCKS5. Tests:
`TestAntigravityClientRejectsCustomTLSDialers`,
`TestAntigravityClientRejectsHTTPAndHTTPSProxies`,
`TestAntigravityClientWrapsCompatibleCustomDialContext`,
`TestInstallAntigravityOrderedTLSLeavesCustomDialerUntouched`, and
`TestAntigravityRejectedTLSDialerClosesRequestBody`.

## Gzip threshold mirroring

`agy-shim` does not propagate `AGY_GZIP_REQUEST_MIN_BYTES` automatically. If
the shim launches `agy` with `AGY_GZIP_REQUEST_MIN_BYTES=N`, set
`oauth.providers.antigravity.gzip-request-min-bytes: N` in the router;
otherwise leave the router default `-1` (see `config.example.yaml` and
`agy-shim/docs/configuration.md`).

## Profile platform tuple

Approved platform tuples and the deterministic distribution/migration plan are
documented in `docs/antigravity-profile-diversity.md`. A profile's
`cli_version`/`os_type`/`arch`/`cl`/`auth_method` fields render the UA; any
future telemetry rewrite must read the same `ClientProfile` fields.

## Login, refresh, and probe parity (agy 1.6.6)

The native Unified login sequence measured from the official offline capture is:

1. `accounts.google.com/o/oauth2/auth` with `client_id` `884354919052-…`,
   `scope=https://www.googleapis.com/auth/flexible-api`, PKCE S256, and
   `redirect_uri=https://antigravity.google/oauth-callback`.
2. `POST oauth2.googleapis.com/token` (`authorization_code`) with the native
   `redirect_uri` and `scope=openid https://www.googleapis.com/auth/userinfo.email`.
3. Two Unified refreshes (`grant_type=refresh_token`): first with the base scope
   set (`cloud-platform`, `userinfo.email`, `userinfo.profile`, `cclog`,
   `experimentsandconfigs`), then with the AICode-inclusive set. Legacy consumer
   refreshes omit `scope` entirely, matching the native consumer client.
4. `GET businessaicode.googleapis.com/v1beta:fetchLicenses` with
   `X-Aicode-Account-Track: business` and the short login UA.
5. `GET www.googleapis.com/oauth2/v2/userinfo` (no query string).
6. `POST daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` with the
   short login UA and `X-Aicode-Account-Track: consumer` for Unified.
7. `POST daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels`.
8. Login-time requests use the short UA (`antigravity/cli/1.6.6 (aidev_client;
   os_type=…; arch=…; cl=1054886655)`); runtime inference and runtime probes use
   the full UA with `auth_method=consumer`.

The router implements this sequence in `internal/auth/antigravity` and
`sdk/auth`; tests:
`TestAntigravityLoginFlowParityMockTokenEndpoint`,
`TestBrowserLoginAntigravityUsesUnifiedClientWithDefaultCallback`,
`TestAntigravityUnifiedAuthURLAndExchangePKCES256`, and
`TestStartOAuthV8AntigravityUnifiedNativeRedirectFlow`.

`internal/antigravitytls` owns the ordered uTLS ClientHello and trailing
`Accept-Encoding` connection wrapper. Inference, OAuth login, refresh, AICode
probes, and model discovery install it on their HTTP/1.1 transports so a
credential does not present one ClientHello on generation and another on
refresh/probes. Transports with TLS callbacks that uTLS cannot represent
faithfully (`VerifyConnection`), or with HTTP(S) proxy tunnels, fall back to
standard crypto/tls; the data plane rejects HTTP(S) proxies fail-closed and
production credential proxies are SOCKS5.

The interactive SDK login (`AntigravityAuthenticator.Login`) keeps the native
hosted redirect and requires `LoginOptions.Prompt` to accept the authorization
code or callback URL; it fails early when no prompt is available. Legacy
Consumer SDK helpers keep loopback redirect defaults so existing callback
listeners continue to work, while Unified management/browser flows use the
native redirect.

## Remaining known gaps

- Local `agy` telemetry (`play.googleapis.com/log`) in legacy mode still leaves
  the host directly with the local CLI account while generation exits through
  pool accounts. Per-account sandbox mode (see
  `docs/antigravity-telemetry-isolation-design.md`) now pins each session to
  one account with its own file-backed token/HOME and `X-Agy-Account-Ref`, so
  generation and telemetry share the same account; live validation remains
  pending after the TOS pause.
- AICode `/v1alpha` probe paths and `X-Goog-Api-Client` remain dormant while
  `aicode-endpoint-mode` stays `v1internal` (production default).
- darwin/arm64 and windows/amd64 tuples are approved statically but have no
  runtime wire/telemetry capture yet and are not assigned to production profiles.
