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

## CLI 1.6.6 profile migration state

The router approves `linux/amd64` 1.6.6 as the default profile tuple (plus
`darwin/arm64` and `windows/amd64` 1.6.6); 1.6.5, 1.6.4 and 1.6.3 stay approved
for existing accounts and rollback. The source shim pin
(`agy-shim/config/agy-pin.json`) names 1.6.6. Production runtime is still 1.6.5:
`~/.local/bin/agy` and the installed shim/user pin
(`~/.config/agy-shim/agy-pin.json`) remain 1.6.5, and all 23 stored profiles are
`linux/amd64` 1.6.5. Because pin assertion headers require the selected account
profile to match the shim pin, update the runtime pin and migrate account
profiles together:

1. after the TOS pause, migrate selected accounts with
   `POST /v8/management/credentials/migrate-profiles` (installation IDs
   preserved; see `antigravity-profile-diversity.md`), verifying each account;
2. install and pin the official 1.6.6 `linux/amd64` binary
   (sha256 `3684c5b1a287ba1e859959dfc8b3e5a395464a5f9e90e18ebcae9c130d75a770`)
   and update the user pin;
3. run `agy-shim doctor --probe-ingress` before serving traffic.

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

Decision: **Option A** is the current design. The local CLI keeps its direct
local-account traffic (`aicode.googleapis.com/v1alpha:fetchConfig`,
`play.googleapis.com/log` with the local keyring account), while the local CLI
account is excluded from `ingress.pool` and the router sends no telemetry.
Option B (loopback interception and Clearcut/client-metadata rewriting) remains
deferred until the full Clearcut schema and field semantics are established;
it must preserve unknown protobuf fields and use the selected account's
`client_profile` (the same tuple used for the UA).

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
