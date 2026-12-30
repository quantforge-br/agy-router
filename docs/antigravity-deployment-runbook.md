# Antigravity router deployment runbook

Target: Dokploy compose `pSC0IowDB2UpYMZ3pXqoz` (`agy-router-kgooeb`,
`https://agy.quantforge.com.br`). Runtime config is stored base64-encoded in
`APP_CONFIG_B64`; the container decodes it to `/CLIProxyAPI/config.yaml` at
startup. Never print `APP_CONFIG_B64`, `AGY_INGRESS_KEY`, management passwords,
auth file contents, tokens, emails or proxy URLs in logs, docs or evidence.

## Safety baseline (2026-12-30)

Config values that must stay explicit or fail-safe:

```yaml
oauth:
  providers:
    antigravity:
      require-inference-verification: true
      tos-pause-window: "24h"
      skip-refresh-on-tos-violation: true
routing:
  session-affinity: true
  session-affinity-rebind-on: quota
  session-affinity-ttl: 24h
ingress:
  enabled: true
  pool: [<explicit enabled pool auth file names>]
  max-concurrent-account: 2
  min-interval: "1s"
```

`tos-pause-window` and `skip-refresh-on-tos-violation` now have fail-safe code
defaults in addition to the explicit deployment values. `ingress.pool` is an
allow-list: only listed IDs/files may serve native ingress.

Applied in the Dokploy `APP_CONFIG_B64` on 2026-12-30 12:52 -03:00 (deployment
`ypzpqnyQTT9oZRTzvp2Yx`, commit `a31974199`): explicit 20-account
`ingress.pool`, `routing.session-affinity-ttl: "24h"`,
`antigravity.require-inference-verification: true`,
`ingress.max-concurrent-account: 2`, `ingress.min-interval: "1s"`. Management
`GET /v8/management/config` confirmed the 20 pool entries with the excluded
hashes absent, the TTL and the safety flags; the startup warnings for
`ingress.pool` and short `session-affinity-ttl` no longer appear.

## CLI 1.6.6 runtime state (updated 2026-12-30 13:18 -03:00)

The router approves `linux/amd64` 1.6.6 as the current profile tuple (plus
`darwin/arm64` and `windows/amd64` 1.6.6); 1.6.5, 1.6.4 and 1.6.3 stay approved
for rollback. The update was performed while the TOS pool pause remained active;
no inference request or account verification was sent.

- Installed the official 1.6.6 `linux/amd64` binary at
  `~/.local/bin/agy-1.6.6` and switched `~/.local/bin/agy` to it
  (sha256 `3684c5b1a287ba1e859959dfc8b3e5a395464a5f9e90e18ebcae9c130d75a770`,
  378,069,992 bytes). `~/.local/bin/agy-1.6.5` is kept for rollback.
- Updated `~/.config/agy-shim/agy-pin.json` to the 1.6.6 manifest (mode `0600`)
  and `~/.config/agy-shim/config.json` `agy_bin` to
  `~/.local/bin/agy-1.6.6`; reinstalled `agy-shim` from source master `2b2f279`.
  Backups: `agy-pin.prev.json`/`agy-pin-1.6.5.json` (1.6.5),
  `agy-pin-1.6.4.json` (1.6.4), `config.prev.json`/`config-1.6.5.json` and
  `config-1.6.4.json`.
- Migrated all 23 stored profiles to `linux/amd64` 1.6.6 with
  `POST /v8/management/credentials/migrate-profiles` (23 updated, 0 failed).
  `profile_id`, `installation_id`, `installation_uuid`, `machine_id`,
  `generated_at`, `oauth_client`, `disabled` and `inference_verified` were
  unchanged; the 20-entry ingress pool is unchanged and `profile_missing` is 0.
- Offline validation: `agy-shim doctor --offline` reports hash/version/pin match
  (exit 0); a tampered binary copy is rejected with exit 3 before execution;
  `agy-shim doctor --probe-ingress` succeeds (OPTIONS only, no inference);
  router `/healthz` is 200 and the TOS pause file is unchanged.

Remaining operational gate: the persisted TOS pause expires at
`2026-12-30 22:10:43 -03:00`. Do not send inference before then. After expiry,
verify enabled credentials individually with
`POST /v8/management/credentials/verify` (2 of 20 are currently
`inference_verified`; stop on any 403/TOS), then run the approved 3-account live
canary per `docs/agy-shim/05-test-plan.md` and restore the original enabled set.

Rollback: restore `agy-pin.prev.json` and `config.prev.json` (or the 1.6.5
versions), switch `~/.local/bin/agy` back to `agy-1.6.5`, and migrate the
profiles back to `{"cli_version":"1.6.5","os_type":"linux","arch":"amd64"}`
(installation identity is preserved in both directions).

## Ingress pool policy (P0.3)

- Keep the pool list explicit in `APP_CONFIG_B64`. It excludes the local `agy`
  CLI login account (matched by current keyring email) and every disabled/TOS
  credential.
- Pool contents are private deployment state. For audit/runbook tracking,
  identify entries by `sha256(auth_id_or_filename)[:12]` only (no emails):
  - 20 enabled pool accounts (at 2026-12-30 12:00 -03:00):
    `6802a418d6e1`, `c05f7c682c45`, `14953713265b`, `13cf207883ea`,
    `5dce542cf402`, `95d005d9919d`, `c40e1757198b`, `33120cd0da59`,
    `9cc06639c118`, `98dafc2aa3bc`, `b144216c899b`, `9be9651e2d40`,
    `42454fe200f4`, `b643a312c68f`, `c957bf49fab4`, `3d92fe1f2f14`,
    `bf0978f15abc`, `649caa0e5936`, `1f262ca0363f`, `56fc02d60470`.
  - Excluded/disabled: `808388b52000` (local CLI login account),
    `b4f2c12a680b` (previously TOS-reenabled; keep disabled unless appealed),
    `923ead549a75` (TOS_VIOLATION with appeal metadata).
- At that snapshot, 2 of 20 enabled accounts had `inference_verified=true`; the
  other 18 require individual `POST /v8/management/credentials/verify` checks
  **only after** the persisted TOS pause expires
  (`2026-12-30 22:10:43 -03:00`, file
  `/root/.cli-proxy-api/.antigravity-tos-pause-until`). Stop immediately on any
  403/TOS response and keep that credential disabled.
- When adding or re-enabling an account, verify it first, then add its file name
  to `ingress.pool` and redeploy/reload. When disabling an account, remove it
  from the pool or rely on disabled filtering; keeping the pool explicit avoids
  accidental local-account exposure.

Management config (`GET /v8/management/config`) exposes the resolved pool; the
router startup warning `antigravity_ingress_pool_unset` must not appear when
the explicit pool is configured.

## Telemetry / aicode decision (P2.1)

Initial decision (2026-12-30): the local CLI keeps its direct local-account
traffic (`play.googleapis.com/log` with the local keyring account), while the
local CLI account is excluded from `ingress.pool` and the router sends no
telemetry.

Parity-audit update (2026-12-30, agy 1.6.6): this split left a **critical**
correlation gap: authenticated `/log` payloads contain `installation_id` and
the same `cascade_id` / `trajectory_id` / `root_cascade_id` / `sessionId`
carried by the generation body forwarded to a pool account, while pool accounts
emitted no telemetry.

**P0 Option A implemented (2026-12-30):** each `agy` process can now run in an
isolated per-account sandbox under `~/.local/share/agy-shim/sandboxes/<ref>/`
with its own HOME, file-backed token (`0600`, DBus/keyring bypassed), account
proxy and `X-Agy-Account-Ref` pin. The router exposes
`GET/POST /v8/management/antigravity/sandboxes*` to sync profiles/tokens and
pins native ingress selection to the referenced enabled in-pool account. See
`docs/antigravity-telemetry-isolation-design.md` for details and operations.
Live Google validation remains pending after the TOS pause.

## P1 OAuth/TLS parity rollout (2026-12-30)

- Router commits: `2f93ce3b6` (shared ordered uTLS for probes/OAuth),
  `d3e12cc60` (native Unified redirect, token scopes, login UA/userinfo,
  login-time `fetchLicenses` and `fetchAvailableModels`), `976a90feb`
  (parity docs + telemetry isolation design), `a9e544b36`, `b15bd7b99` and
  `b4a9a4281` (OCR fixes: login optional-timeout budget, refresh-token rotation,
  final-scope fallback, `Dial`/`VerifyConnection`/empty-cipher TLS guards,
  legacy loopback defaults, prompt validation and bare `4/…` code parsing).
- Deployed commit `b4a9a4281039b7f96948c88157bf5165cb2fd255` in deployment
  `UPQMoumcgFcq7wnVFIllC` (status done, container healthy, `/healthz` 200).
  Production was unchanged: 23 profiles 1.6.6 linux/amd64, 20 enabled pool
  accounts, 2 `inference_verified`, TOS pause file still
  `1798679443000000000`.
- OCR reviews: commit-range review found 9 findings, followed by commit
  reviews finding 1 and 4 findings; all fixed, and the final commit review
  returned 0 findings.
- Still open: P0 telemetry isolation (design only), live verification/canary
  after the TOS pause, and runtime capture for darwin/windows tuples.

## P0 per-account sandbox rollout (2026-12-30)

- Router commits: `ea32476d1` (sandbox account pin + management profile/credential
  sync API) and `28d778f65` (OCR hardening: pinned metadata, selection-drift
  rejection, trajectory owner recheck, stale-token freshness and pool check on
  sync). Deployed `28d778f65` in deployment `O4ye81i3M0TFze0Z1pmeV` (done).
- Shim commits: `58e2939` (sandbox profiles/token sync/env isolation),
  `2880569` (cmdRun wiring, strict flag/URL/filter/size validation), `3233a49`
  (OCR hardening and sync failure aggregation). Local binary installed from
  `3233a49`.
- Local state: `~/.config/agy-shim/config.json` enables sandbox with
  `~/.config/agy-shim/management.key` (`0600`; previous config preserved as
  `config.pre-sandbox.json` / `config.prev.json`). `agy-shim sandbox sync`
  fetched 20 eligible pool profiles; 20 token files are `0600` under `0700`
  dirs; 2 profiles report `verified=yes` (matching the 2 router
  `inference_verified` accounts); 18 remain unverified until the post-pause
  verification step.
- OCR: router `ea32476d1` 4 findings and `28d778f65` 0 findings; shim `58e2939`
  7 findings, `2880569` 5 findings, `3233a49` 0 findings. All fixed with tests;
  full `go test ./...`/vet/build passed for both repos.
- Not performed during the pause: no sandboxed inference/verification run; the
  20 local sandbox profiles hold the current router tokens and will refresh via
  the sandbox file and sync back on use.

## P3 account/proxy hygiene

- Keep the existing per-account WebShare proxies (explicit operator decision).
  Do not replace them without a separate decision.
- Do not re-enable disabled TOS credentials; `b4f2c12a680b` and `923ead549a75`
  stay disabled unless explicitly appealed/reviewed.
- Keep onboarding gradual and spaced; avoid bulk account batches.
- Credential-shaped audit (2026-12-30): `/home/diogo/dev/antigravity/.fr` is gitignored
  and not part of any tracked repository; a targeted scan found no real
  credential-shaped values in tracked repository files. One ignored capture
  record (`\.fr/agy-auth-api-20261214/evidence/records/6b4068d45d4b1bbb-capture-process-scenario.json`)
  contained an environment-injected keyring token from 2026-12-14. It was
  redacted in place (`<redacted>`); the leaked refresh-token hash differs from
  the current keyring credential. Remaining matches are synthetic/mock fixtures
  or the official binary-embedded installed-app OAuth client secret.
