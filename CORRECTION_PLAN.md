# Antigravity Ban-Prevention Remediation Plan

- **Date:** 2026-12-30
- **Primary codebase:** `agy-router` (`/home/diogo/dev/agy-router`)
- **Related codebases:** `agy-shim` (`/home/diogo/dev/agy-shim`), investigation docs in `antigravity`
- **Source review:** independent Codex audit (prompt framed as an internal compliance/reliability audit; read-only; exit 0) cross-checked against source and production state
- **Audit verdict:** insufficient for unrestricted traffic resumption
- **Constraints:**
  - Keep the current WebShare proxies unchanged; proxy replacement is out of scope.
  - Do not resume Antigravity inference traffic before the persisted TOS pause expires.
  - Never log or commit credentials, tokens, ingress keys, management passwords, or full proxy URLs.
  - Follow `AGENTS.md`: `gofmt`, English code/comments/docs, `moego/json` for JSON, compile check with `go build -o test-output ./cmd/server && rm test-output`.

## 1. Verified state and gaps

Production at audit time:

- 23 credentials total, 20 enabled, 3 disabled, **2 enabled credentials verified**, **18 enabled credentials without `inference_verified`**.
- TOS pause persisted in `/root/.cli-proxy-api/.antigravity-tos-pause-until` with deadline `2026-12-30 22:10:43 -03:00`.
- Production config has `tos-pause-window: 24h`, `skip-refresh-on-tos-violation: true`, and `session-affinity: true`.

| ID | Severity | Area | Evidence | Status |
| --- | --- | --- | --- | --- |
| H1 | High | Trajectory ownership durability | `internal/api/server.go:66`; `internal/api/antigravity_ingress.go:49-58, 592-653` | Trajectory pins live only in the in-memory `nativeIngressAffinity` map and are lost on restart/deploy. |
| H2 | High | First-owner race | `internal/api/antigravity_ingress.go:256-345` | Ownership is recorded only after upstream success; concurrent first requests and initial retries can reach different accounts for the same trajectory. |
| H3 | Medium | Session affinity defaults | `config.example.yaml:257-259`; `sdk/cliproxy/service_config.go:95-145` | `session-affinity` defaults to `false` and TTL defaults to `1h`. Production already enables it, but the deployment is sensitive to config omission and the TTL is shorter than the trajectory TTL. |
| H4 | High (operational) | Pool readiness | Production inspection; report §8.8 | Only 2 of 20 enabled credentials are verified; 18 remain unverified. |
| H5 | High | TOS pause read failures | `internal/runtime/executor/antigravity_executor_credits.go:3157-3203, 3225-3244` | Read/parse errors and Home KV errors are treated as "not paused". A missing file is normal before any pause; an existing-but-unreadable/corrupt file or KV outage must fail closed. |
| M1 | Medium | Pause write durability | `internal/runtime/executor/antigravity_executor_credits.go:3115-3154` | Atomic rename without file/directory `fsync`; process-local mutex only. |
| M2 | Medium | Verification restore semantics | `sdk/cliproxy/auth/verification_state.go:22-39` | Restore only upgrades `false -> true`; a reused object could retain runtime verification after the persisted marker was removed. |
| M3 | Medium | Profile flow test coverage | `sdk/cliproxy/auth/metadata_merge.go:96-135`; `sdk/auth/antigravity.go:510-540`; targeted recovery tests | Merge path is covered, but targeted OAuth persistence does not assert all stable profile fields end to end. |
| M4 | Medium | Shim client-id override | `agy-shim/internal/shim/client_id.go:9-18`; `agy-shim/internal/shim/config.go:138-145` | Default IDs are per-process, but explicit `client_id` / `AGY_SHIM_CLIENT_ID` can recreate stable cross-run linkage. |
| M5 | Medium | TOS refresh config default | `internal/config/config_types.go:363` | `skip-refresh-on-tos-violation` defaults to `false`; production sets `true`, but a config reload/omission can regress it. |
| M6 | Medium | TLS live parity | `internal/runtime/executor/antigravity_executor.go:477-547`; `internal/runtime/executor/antigravity_wire_order_test.go:284-291` | Native JA3/key-share parity is proven by static/mock tests only, not live traffic. |
| R1 | Residual | Account provenance | Investigation report | Bulk-origin accounts remain the strongest uncontrollable risk factor. |
| R2 | Residual | Proxy reputation | Investigation report | Shared WebShare provider/ASN reputation remains; proxies are retained by user decision. |

Already implemented and considered sound:

- Default verification gate across selection paths, with persisted `inference_verified` and re-login reset.
- Stable `client_profile` preservation and preservation of `disabled`/TOS state on re-login.
- Native TLS ClientHello (`X25519MLKEM768` + `P-384`, JA3 `ad78022f52a81838af561896e55fa384`) with pinned uTLS and Go 1.27.
- Per-process shim client ID by default.
- Persistent pool-wide TOS pause restored after restart/deploy.

## 2. Goals and success criteria

### Goals

1. Keep an established conversation/trajectory on one account across concurrent first requests, retries, restarts, and deploys, or reject the request explicitly.
2. Never allow Antigravity inference traffic while a configured TOS pause is active or its durable state cannot be read safely.
3. Ensure verification and profile identity semantics are strict, testable, and end-to-end covered.
4. Add guardrails so configuration omissions cannot silently disable the protections that are already enabled in production.
5. Keep the current proxies and prepare a safe post-pause pool verification rollout.

### Global acceptance criteria

- All new regression tests fail before the fix and pass after it.
- `go test ./...` passes in `agy-router`; `go test ./...` passes in `agy-shim`.
- `go build -o test-output ./cmd/server && rm test-output` succeeds.
- Targeted race tests pass for concurrent trajectory ownership and pause state.
- No Antigravity selection path admits an unverified credential while the gate is enabled.
- No trajectory request is ever sent to a second account after an upstream attempt for that trajectory, including after restart.
- Any pause-state I/O, parse, permission, or Home KV error returns an explicit fail-closed error instead of proceeding.
- Production config explicitly documents and validates the safety flags before the next traffic rollout.
- A review of the final diff finds no credential/token logging and no proxy changes.

## 3. Workstreams

### WS1 (P0) — Durable trajectory ownership and atomic first-owner reservation

**Addresses:** H1, H2

**Problem**

`nativeIngressAffinity.trajectories` is an in-memory map on `Server`. Ownership is written only after a successful upstream response. A restart drops all pins, and concurrent first requests (or early retries) can be sent to different Antigravity accounts before the pin exists.

**Implementation tasks**

1. Introduce a typed trajectory-affinity store abstraction with:
   - lookup and expiry (`24h` sliding TTL),
   - first-owner-wins enforcement,
   - bounded capacity (`4096` entries),
   - atomic reservation of a new owner,
   - explicit states: `unowned`, `reserved`, `owned`, `unavailable`.
2. Choose the durable backend:
   - Prefer the existing session-binding persistence/plugin store if it can be shared by the native ingress and restored on startup; otherwise use an atomic file under the effective auth directory with `0600` permissions and a file lock.
   - Document behavior for single-replica and multi-replica deployments. If multi-replica is unsupported, document that constraint and fail closed on missing shared state.
3. Persist `trajectoryID -> authID`, creation/expiry timestamps, and reservation state. Load it during server startup. Use atomic write + rename; add file/directory sync and a lock as part of WS2's durability helper.
4. **Reserve before sending the first upstream request.** A concurrent request for the same trajectory must observe the same owner or wait for reservation resolution. No two first requests may select different Antigravity accounts.
5. Keep the owner through retries and failover loops:
   - Once an upstream attempt has been made for a trajectory, do not route the same trajectory to another Antigravity account.
   - Retry the same owner if it remains available; otherwise return an explicit `trajectory_auth_unavailable` (or `session_auth_unavailable`) error.
   - Release a reservation only if the request definitely failed before any upstream contact (for example local preparation or validation failure) or was cancelled before sending.
6. On restart, restore persisted ownership. If ownership storage is missing/corrupt/unavailable for a request that carries an established trajectory, reject it instead of selecting a new owner. If no ownership was ever recorded, normal first-owner selection may proceed.
7. Ensure `clearSessionAffinity` and other session cleanup paths do not release trajectory ownership.
8. Keep non-Antigravity provider transitions working when the selected alternative is not Antigravity, per the existing continuity rules.
9. Add redacted structured logs/metrics for trajectory pin hit, miss, reservation conflict, rejection, expiry, and persistence error.

**Files of interest**

- `internal/api/antigravity_ingress.go`
- `internal/api/server.go`
- New/compatible persistence helper under `internal/api/` or `sdk/cliproxy/session/`
- `internal/pluginhost/session_binding_restore.go` if the existing binding store is reused

**Acceptance tests**

- Two concurrent first requests with the same trajectory select exactly one account and both send to that account.
- A restart with a persisted trajectory selects the original owner, or returns an explicit rejection if the owner is unavailable.
- A trajectory whose first attempt fails after reaching upstream does not retry on another Antigravity account.
- Expiry after 24h, capacity eviction, malformed persistence, and persistence I/O errors are handled deterministically.
- Trajectory control RPCs (`writeTrajectoryAcls`, `recordTrajectoryAnalytics`) keep the same hard pin.
- Clearing session affinity does not release the trajectory pin.
- Run targeted tests with `-race`.

### WS2 (P0) — Harden TOS pause persistence and fail-closed reads

**Addresses:** H5, M1

**Problem**

`loadAntigravityTOSPause` collapses missing, unreadable, corrupt, and unavailable storage into "not paused". Pause persistence lacks `fsync` and uses a process-local mutex.

**Implementation tasks**

1. Replace the boolean pause lookup with an explicit result state, for example:
   - `pauseActive(until)`
   - `pauseNotArmed` (file absent before any pause was ever recorded)
   - `pauseExpired`
   - `pauseStateUnreadable` (permission/IO error, corrupt content)
   - `pauseKVUnavailable` (Home KV mode error)
2. Treat `errors.Is(err, fs.ErrNotExist)` as `pauseNotArmed`, not as an error. Treat permission errors, other read errors, and parse errors as fail-closed when `tos-pause-window` is configured.
3. In Home KV mode, API/client errors and malformed stored values must fail closed; missing KV entry remains "not armed".
4. Propagate the error to executor entry points so all Antigravity inference paths return an explicit 503 request-scoped pause-state error and never proceed to selection or upstream.
5. Harden `persistAntigravityTOSPause`:
   - `fsync` the temp file before close and `fsync` the parent directory after rename where supported.
   - Use a cross-process lock/file lock (or shared store transaction) so concurrent processes cannot regress a newer deadline.
   - Preserve the monotonic deadline rule.
   - Log persistence failures with redacted context and expose a startup/health warning when the pause file path is not writable.
6. Confirm every Antigravity inference path is covered: unary, streaming, token count, compaction, image, Home dispatch, retry/continuation, and native ingress.

**Files of interest**

- `internal/runtime/executor/antigravity_executor_credits.go`
- `internal/runtime/executor/antigravity_executor.go` and related Antigravity paths
- Management/health surfaces if a pause-store warning is exported

**Acceptance tests**

- Missing file -> not paused; expired file -> not paused; active file -> paused on all inference paths.
- Unreadable, permission-denied, directory-instead-of-file, truncated, non-numeric, or out-of-range file -> fail closed with 503.
- Home KV error -> fail closed; missing KV entry -> not armed.
- Restart reads the persisted deadline; a concurrent older write cannot replace a newer deadline.
- Write/rename/sync failure is logged and does not advertise a successful durable pause.
- Pause disabled via explicit disable value bypasses pause checks without errors.

### WS3 (P1) — Strict verification state restoration

**Addresses:** M2

**Implementation tasks**

1. Make restoration strict for fresh loads/registrations: if persisted `inference_verified` is absent or false, set `InferenceVerified = false` and clear `LastInferenceVerifiedAt`.
2. Keep `SyncVerificationMetadata` as the single source of truth before every save; verify all manager/store save paths call it.
3. Distinguish fresh load/registration from in-memory runtime merges so ordinary refresh/result handling does not drop a genuine runtime verification.
4. Add tests for:
   - legacy file without markers -> unverified,
   - persisted `true` -> verified with timestamp restored,
   - persisted `false`/removed marker on a reused object -> unverified,
   - re-login/targeted recovery -> verification reset,
   - normal refresh and MarkResult -> verification preserved and persisted.

**Files of interest**

- `sdk/cliproxy/auth/verification_state.go`
- `sdk/cliproxy/auth/conductor_lifecycle.go`
- `sdk/cliproxy/auth/metadata_merge.go`
- `sdk/auth/filestore.go`
- `sdk/auth/file_metadata.go`

**Acceptance tests**

- Disk round-trip, manager `Load`, and `MarkResult` tests cover both `true` and `false` restoration.
- Re-login cannot inherit an old verification marker.

### WS4 (P1) — End-to-end profile preservation coverage and malformed profile handling

**Addresses:** M3

**Implementation tasks**

1. Add an end-to-end targeted OAuth recovery test that asserts `profile_id`, `installation_id`, `installation_uuid`, `machine_id`, and `generated_at` are unchanged after recovery and after a subsequent untargeted re-login.
2. Assert fresh CLI release fields (`CLIVersion`, `CL`, `PinnedReleaseSHA256`, `UpdatedAt`, OAuth client variant) are updated as intended.
3. Assert `disabled` and TOS metadata are preserved across re-login/recovery.
4. Make the malformed fresh-profile branch deterministic: either reject the fresh login or preserve the existing profile explicitly; test both valid and malformed fresh profiles.
5. Verify persistence through both file-based and non-file stores used by the targeted recovery flow.

**Files of interest**

- `sdk/cliproxy/auth/metadata_merge.go`
- `sdk/auth/antigravity.go`
- `internal/api/handlers/management/auth_files_antigravity_oauth_test.go`
- `sdk/cliproxy/auth/antigravity_profile_merge_test.go`

**Acceptance tests**

- Full targeted recovery + untargeted re-login test passes with field-by-field assertions.
- Malformed profile cases do not silently erase identity.

### WS5 (P1) — Configuration guardrails for Antigravity safety settings

**Addresses:** H3, M5 (and reduces operational drift)

**Implementation tasks**

1. Decide between safer defaults and startup validation. At minimum, add validation/health warnings so an Antigravity deployment cannot silently run with protections disabled.
2. Production required values to assert/check:
   - `oauth.providers.antigravity.require-inference-verification: true` (explicit)
   - `oauth.providers.antigravity.tos-pause-window: 24h`
   - `oauth.providers.antigravity.skip-refresh-on-tos-violation: true`
   - `routing.session-affinity: true`
   - `routing.session-affinity-ttl` aligned with the intended 24h continuity (for example `24h`, or explicitly document the 1h sliding/default behavior)
3. Document in `config.example.yaml` and deployment docs which combinations are unsafe. Avoid breaking unrelated upstream deployments by making new checks scoped to Antigravity or configurable.
4. Add config tests covering missing, false, and valid values; test the production config template.
5. Apply the explicit production config values during the next deploy (while paused). Do not change proxy settings.

**Files of interest**

- `internal/config/config_types.go`
- `internal/config/config_normalization.go`
- `internal/cmd/check_config.go`
- `config.example.yaml`
- Deployment configuration outside the repository (Dokploy compose/env), changed only with operator approval.

**Acceptance tests**

- Config validation reports unsafe Antigravity combinations with actionable messages.
- Production-like config with the recommended values passes.
- Existing tests for unrelated providers remain green.

### WS6 (P1) — Shim client-id override guardrails

**Addresses:** M4

**Implementation tasks**

1. Keep the per-process default behavior and confirm no persisted client-id state file is created.
2. For explicit `client_id` or `AGY_SHIM_CLIENT_ID` overrides:
   - validate format consistently with generated IDs (or document the accepted override formats),
   - log a warning that the override is stable across processes,
   - surface the same warning in `agy-shim doctor`,
   - document it as a reviewed exception/unsupported for anonymous pool use.
3. Add tests:
   - two processes without override produce different IDs,
   - one process reuses its ID across RPCs,
   - override wins and emits a warning,
   - no state file is written.

**Files of interest**

- `agy-shim/internal/shim/client_id.go`
- `agy-shim/internal/shim/config.go`
- `agy-shim/internal/shim/doctor.go`
- `agy-shim/docs/` or README documentation

**Acceptance tests**

- `go test ./...` in `agy-shim` passes.
- `agy-shim doctor --probe-ingress` still succeeds with the current config and reports an override warning if configured.

### WS7 (P2) — TLS parity live validation after the pause

**Addresses:** M6

**Implementation tasks**

1. Keep the existing static JA3/key-share and uTLS pin tests.
2. After the TOS pause expires and credentials are verified, perform a controlled approved validation through the router using one verified low-risk account; capture the router's outbound ClientHello/ALPN/User-Agent behavior through the retained proxies.
3. Compare against the native agy capture: JA3 `ad78022f52a81838af561896e55fa384`, key shares `X25519MLKEM768 (1216B)` + `P-384 (97B)`, cipher/extension order, ALPN, UA.
4. Do not send direct Google requests outside the router or use unverified accounts for this check.
5. Record the evidence and residual limitation (server-side enforcement heuristics are opaque).

**Acceptance criteria**

- Validation is reproducible and documented without exposing credentials or proxy URLs.
- If the wire capture diverges, stop traffic and roll back to the pinned native profile before expanding.

### WS8 (P0 operational) — Pool verification and controlled rollout

**Addresses:** H4

**Implementation tasks**

1. Keep the TOS pause active until `2026-12-30 22:10:43 -03:00`; deploy code fixes during the pause without sending inference traffic.
2. After pause expiry, keep normal traffic paused and verify **one enabled unverified credential at a time** using `POST /v8/management/credentials/verify` with the credential name (and optional model).
3. On any 403/TOS response:
   - keep the credential disabled,
   - stop the batch and reassess,
   - do not re-enable previously disabled/TOS-banned credentials.
4. Record only hashed identifiers and status/result per credential; never log tokens, emails, or proxy URLs.
5. Admit only credentials with persisted `inference_verified=true`. The verification gate must remain enabled during rollout.
6. Canary: after all intended accounts are verified (or explicitly disabled), send a minimal synthetic test request through the shim/router and monitor logs for 403/TOS/pool-paused events.
7. Rollback criteria: any new TOS signal, unexpected 403, verification gate bypass, or pause failure -> stop traffic, re-arm pause, keep affected credentials disabled, reopen investigation.

**Acceptance criteria**

- Enabled pool contains only `inference_verified=true` credentials or deliberately disabled ones.
- No new TOS/403 event during staged rollout.
- Operators can reproduce the pause/verification state from the stored file and management API.

## 4. Delivery sequence

| Milestone | Scope | Exit criteria |
| --- | --- | --- |
| M0 | Add failing regression tests for H1, H2, H5; capture baseline | Tests demonstrate restart loss, concurrency race, and fail-open pause error |
| M1 | WS1 + WS2 (P0 code) | Durable trajectory reservations and fail-closed pause pass targeted + race tests; full router tests/build pass |
| M2 | WS3 + WS4 | Strict verification restore and end-to-end profile tests pass |
| M3 | WS5 + WS6 | Config validation and shim guardrails documented and tested |
| M4 | Deploy while paused (M1-M3) | New image healthy, pause file and verification state intact, zero inference traffic |
| M5 | WS8 verification rollout after pause expiry | Per-credential verification completed safely; only verified accounts enabled |
| M6 | WS7 TLS live validation | Controlled wire capture documented or rollout halted |

Each milestone should be committed atomically with its tests and build verification. Do not combine proxy or credential-seeding changes with code commits.

## 5. Validation checklist

Router:

```bash
cd /home/diogo/dev/agy-router
gofmt -w .
go test ./...
go test -race ./internal/api ./internal/runtime/executor ./sdk/cliproxy/auth
go build -o test-output ./cmd/server && rm test-output
```

Shim:

```bash
cd /home/diogo/dev/agy-shim
gofmt -w .
go test ./...
go build -o /tmp/agy-shim-check ./cmd/agy-shim && rm -f /tmp/agy-shim-check
```

Operations:

```bash
# Verify the router stays healthy while paused; do not send inference requests.
curl -fsS https://agy.quantforge.com.br/healthz
# Inspect the persisted pause file and pool state through approved management/SSH access.
# Never print MANAGEMENT_PASSWORD or tokens.
```

Final review gate:

- Run an OCR/second-opinion review of the diff before deployment.
- Confirm `git status` contains only intended files.
- Confirm no secrets, credential files, or proxy URLs were added.
- Confirm the existing WebShare proxy assignments were untouched.

## 6. Open decisions

1. **Trajectory storage backend:** reuse the session-binding/plugin store or add an auth-dir persistence file? Reusing existing durable binding infrastructure reduces duplicate state, but must preserve 24h trajectory ownership independently from session clearing.
2. **Multi-replica support:** if more than one router replica can share the auth volume, a process-local lock is insufficient; a shared store or inter-process lock is required.
3. **Config default changes:** change `session-affinity`/`skip-refresh-on-tos-violation` defaults globally or enforce them only for Antigravity production validation? Prefer scoped validation plus explicit production config to avoid unrelated breakage.
4. **Shim explicit override policy:** allow with warning or require an explicit unsafe/acknowledgment flag? The default per-process behavior must remain unchanged.
5. **Live TLS validation scope:** confirm acceptable account and traffic window for a controlled post-pause capture.
6. **Pause file missing semantics:** absence before first pause is normal; decide whether any additional marker is needed to distinguish "never armed" from "previously armed file lost".

## 7. Residual risks and constraints

These are not fully solvable in router code and must remain visible to operators:

- Bulk account provenance/history remains the strongest risk factor; consider replacing accounts with cleaner provenance only as a separate, explicit decision.
- The current WebShare proxies are retained by user decision; shared provider/ASN reputation, rotation, and correlation risk remain.
- In-flight requests already admitted before a pause can finish until their upstream operation ends.
- Google's enforcement heuristics are opaque; static TLS parity and local tests cannot prove server-side acceptance.
- A read-only audit cannot independently verify production deploy state beyond the management/SSH evidence collected on 2026-12-30.

## 8. References

- Codex audit result (ephemeral): `/tmp/delegate-codex.eMzRnL/result.md`
- Investigation report: `/home/diogo/dev/antigravity/artifacts/reports/agy-shim-ban-investigation-2026-12-29.md` (§8)
- Router commits: `b8f9a9aee`, `729e7d867`, `aafbf874b`, `fb102fe9b`, `cb8092248`, `2c169e792`
- Shim commit: `eeff7d6`
- Progress log: `/home/diogo/dev/antigravity/docs/PROGRESS.md`
