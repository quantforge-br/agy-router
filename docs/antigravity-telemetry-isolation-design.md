# Antigravity telemetry isolation design (P0)

Status: design proposal, not implemented. Date: 2026-12-30. No live Google
requests were made while preparing this design (production TOS pause active
until 2026-12-30 22:10:43 -03:00).

## Problem

The parity audit of `agy` 1.6.6 against `agy-router` found that inference and
control-plane `/v1internal:*` calls preserve native headers, body, ordered
uTLS, and account authorization, but telemetry is outside the router:

- `agy-shim` forwards only `/v1internal:*` and `/v1alpha:*` from
  `CLOUD_CODE_URL` to the router.
- The local `agy` process still posts Clearcut telemetry directly to
  `play.googleapis.com/log` with the local CLI account.
- The captured authenticated `/log` bodies contain `installation_id` and the
  same `cascade_id` / `trajectory_id` / `root_cascade_id` / `sessionId` values
  carried by the generation body forwarded to a pool account.
- `sessionId` is deterministically derived from `cascade_id`
  (`int64(FNV-1a64(cascade_id))` in 20/20 captured generation bodies).
- Pool accounts do not emit `/log` telemetry at all.

Consequence: for the same conversation, Google can observe telemetry from the
local account and generation from a different pool account, linked by the
shared identifiers, while the pool account has no matching telemetry. This is
the highest-priority parity gap for multi-account use.

## Goals

1. Every generation is accompanied by telemetry emitted with the same Google
   account, installation identity, proxy egress and client platform tuple.
2. No request links telemetry of one account to generation of another.
3. Behavior remains as close as possible to the native `agy` 1.6.6 client.

## Options

### A. Per-account `agy` sandbox (recommended for fidelity)

Run each pool account through its own `agy` profile: isolated HOME/XDG state
(`~/.gemini/antigravity-cli/installation_id`, session/keyring material),
per-account proxy, per-account Unified credentials and a profile tuple matching
the account. Generation and telemetry then leave the same `agy` sandbox, so
installation ID, session/cascade IDs, account token, egress IP and UA all match
natively.

Tradeoffs:

- The interactive session must bind to one account/profile at launch (or the
  shim must select a runtime profile before starting `agy`). Router failover
  across accounts inside one session is no longer transparent.
- The router must trust the `agy` account token or keep synchronizing the
  profile's token/refresh material with the account pool; otherwise the shim
  still replaces the Authorization header and reintroduces the split.
- More local state and keyring entries to manage; login rotation and cleanup
  must stay account-scoped.
- Existing shim pin/UA assertion must validate the launched sandbox profile
  instead of one global Linux profile.

### B. Intercept and rewrite `/log` in shim/router (not recommended)

Route `play.googleapis.com/log` through the router, then rewrite the
Authorization header and telemetry payload to the selected pool account and
installation identity.

Why it is problematic:

- `agy` verifies Google TLS; intercepting `play.googleapis.com` requires
  terminating TLS with a trusted local CA or an undocumented endpoint override
  (none found in the static analysis).
- The `/log` schema is only partially decoded from one capture (protobuf field
  layout, event cadence, authenticated vs anonymous third call, and opt-out
  behavior remain unresolved).
- Generation body IDs would still need to match the telemetry payload; any
  mismatch is itself a fingerprint. Synthesizing telemetry for 20 accounts
  faithfully is fragile compared with letting each account's own `agy` emit it.

### C. Disable local telemetry (interim risk reduction only)

Find the effective opt-out (`telemetryEnabled` / `disableTelemetry` literals
exist in the binary) and disable `/log` for the local process, eliminating the
cross-account link. Pool accounts would still have no telemetry, so the client
population would differ from native defaults. This is acceptable only as a
short-term mitigation while option A is built, and only after the opt-out
mechanism is verified offline.

### D. Bind the local account into the pool (fallback)

Include the local `agy` account in the pool and pin this host's traffic to it.
Telemetry and generation then agree, but the host stops using the other pool
accounts for generation; this is a single-account fallback rather than a
multi-account solution.

## Recommended plan

1. Finish offline evidence: confirm `installation_id` persistence per HOME,
   keyring/session storage, telemetry opt-out origin, `/log` cadence and
   whether `/log` carries the access token account identity.
2. Implement option A incrementally:
   - add shim support for selecting a named local `agy` profile at launch,
   - keep a per-profile `HOME`/XDG directory, proxy and platform tuple,
   - ensure the router routes that profile's requests only to the matching
     account (or trusts the profile's token), and
   - write a startup check that profile tuple, proxy and telemetry identity
     belong to the same account.
3. Add deterministic tests with the offline mock upstream:
   - all requests (including `/log`) from a profile use one account token and
     installation ID,
   - generation IDs equal telemetry IDs,
   - two profiles never share installation ID, keyring entry or proxy.
4. Only after the production TOS pause expires, run the 3-account canary from
   `docs/agy-shim/05-test-plan.md`, capturing telemetry and generation IDs and
   stopping on any 403/TOS signal.

## Open questions

- Exact `/log` event schema and cadence, including why the third captured call
  had no Authorization header.
- Effective opt-out configuration surface and sanitization rules.
- Whether `installation_id` is per OS user, per HOME, or per keyring entry, and
  how `machineId` is derived.
- Whether the router can validate a profile's bearer token instead of
  overriding Authorization, preserving native account binding.
