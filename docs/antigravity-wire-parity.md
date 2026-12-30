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
