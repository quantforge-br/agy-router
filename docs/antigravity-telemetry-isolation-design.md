# Antigravity telemetry isolation design (P0)

Status: **Option A implemented** (2026-12-30) in `agy-router` and `agy-shim`;
live Google validation remains gated by the production TOS pause until
2026-12-30 22:10:43 -03:00. No live Google requests were made while preparing
or implementing this design.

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

## Implemented Option A (2026-12-30)

### Router side

- `GET /v8/management/antigravity/sandboxes[?account_ref=<12hex>]` returns
  eligible enabled ingress-pool account bundles: `account_ref`, access/refresh
  tokens, expiry, OAuth client, project, per-account proxy, verification flag and
  the account `client_profile`. Response is `Cache-Control: no-store`; errors do
  not include response bodies.
- `POST /v8/management/antigravity/sandboxes/credentials` accepts
  `{account_ref, access_token, refresh_token, expires_at}` and updates the
  matching enabled in-pool credential under the manager's mutation gate.
  A newer router expiry is never overwritten by a delayed stale token; a
  non-empty refresh token is adopted; ineligible/out-of-pool accounts are
  rejected with `409`.
- Native ingress honors the authenticated `X-Agy-Account-Ref` header. It
  validates the 12-hex ref against an enabled in-pool Antigravity credential,
  uses the selector's pinned-auth metadata, rejects selection drift, prohibits
  failover to another account (including pacing) and rejects a trajectory owned
  by a different account with `409`. A missing/unknown ref fails closed.
- `internal/auth/antigravity.SandboxAccountRef(id)` derives the non-secret ref
  from the credential ID (`sha256(id)[:6]` hex) so the sandbox never needs the
  account filename/email.

### Shim side

- `agy-shim sandbox sync [--account REF]` fetches profiles from the management
  API and writes `<profiles_dir>/<ref>/profile.json` plus the isolated
  `home/.gemini/antigravity-cli/antigravity-oauth-token-unified` token file and
  empty `-session` marker (files `0600`, directories `0700`). A newer local
  token is kept and pushed back to the router; a failed push is reported as a
  non-zero sync error while preserving the local credential.
- `agy-shim sandbox list` shows local refs, `verified=` and token expiry only.
- `agy-shim run --account REF` (or `sandbox.enabled`/`AGY_SHIM_ACCOUNT`) selects
  an explicit profile or the least-recently-used locally verified profile,
  refreshes it from the router when a management key is configured, and launches
  `agy` with:
  - `HOME`/`XDG_CONFIG_HOME`/`XDG_DATA_HOME`/`XDG_STATE_HOME`/`XDG_CACHE_HOME`/
    `XDG_RUNTIME_DIR` inside the sandbox;
  - `DBUS_SESSION_BUS_ADDRESS` removed so Linux agy bypasses the host Secret
    Service keyring and uses the per-HOME token file (tested offline: the file
    token is loaded, refreshed on expiry, written back, and used for both
    `/v1internal` requests and `play.googleapis.com/log`);
  - per-account `HTTP(S)_PROXY`/`ALL_PROXY` with loopback `NO_PROXY`;
  - inherited ingress/management secrets and proxy/DBus variables stripped
    (including values injected through `extra_env`).
- The proxy sends `X-Agy-Account-Ref: <ref>` on every forwarded request,
  stripping client-supplied values. After `agy` exits, shim syncs changed
  tokens back to the router management API.
- `installation_id` is seeded from the router `client_profile` when absent; agy
  keeps it for the HOME.
- Offline tests cover sync/filter validation, file permissions, token refresh
  sync back, proxy/env isolation and the real `cmdRun` path (child HOME, DBus
  strip, proxy, router account-ref header).

### Operational state (2026-12-30)

- Local shim config: `~/.config/agy-shim/config.json` has `sandbox.enabled=true`,
  `profiles_dir=~/.local/share/agy-shim/sandboxes`,
  `management_key_file=~/.config/agy-shim/management.key` (`0600`). Previous
  config saved as `config.pre-sandbox.json`.
- `agy-shim sandbox sync` fetched 20 eligible pool profiles; all 20 token files
  are `0600` in `0700` directories; 2 profiles (`6802a418d6e1`,
  `c05f7c682c45`) are `verified=yes` matching the router's
  `inference_verified` state. No sandboxed inference was launched during the
  TOS pause.

### Still open

- Live validation: after the TOS pause expires, run the 3-account canary from
  `docs/agy-shim/05-test-plan.md` with one sandbox per account and confirm in
  the offline-style capture that `/v1internal` generation and `/log` telemetry
  carry the same account token/installation ID and expected proxy egress. Stop
  on any 403/TOS signal.
- Account choice is per `agy` process/session; router failover across accounts
  inside one session is intentionally disabled in sandbox mode. Users choose
  `--account`, set `sandbox.account`, or rely on least-recently-used verified
  selection.
- Legacy Consumer token sandboxes are unsupported (all production pool accounts
  are unified); the shim rejects non-unified profiles during sync.
- The telemetry opt-out origin and full `/log` schema remain unresolved; they
  are no longer needed for cross-account correlation once each sandbox uses its
  own account, but they remain useful for future parity work.

## Open questions

- Exact `/log` event schema and cadence, including why the third captured call
  had no Authorization header.
- Effective opt-out configuration surface and sanitization rules.
- Whether `installation_id` is per OS user, per HOME, or per keyring entry, and
  how `machineId` is derived.
- Whether the router can validate a profile's bearer token instead of
  overriding Authorization, preserving native account binding.
