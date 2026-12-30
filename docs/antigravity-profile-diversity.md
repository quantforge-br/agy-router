# Antigravity client profile platform diversity

Status: verified 2026-12-30 from official public updater artifacts and offline
binary inspection (no live Google requests).

## Approved platform tuples

| Tuple | Release | Binary SHA-256 | Artifact |
| --- | --- | --- | --- |
| `linux/amd64` (default) | 1.6.6 / cl `1054886655` | `3684c5b1a287ba1e859959dfc8b3e5a395464a5f9e90e18ebcae9c130d75a770` | official updater manifest `linux_amd64`, `cli_linux_x64.tar.gz` (SHA-512 `c094bc26f28e5fe1808ad9dc68362cb1e3d3baa02ddbc7431da85aee76a240887556cb34f412810cc953851b32e5cb9667013795d574b1bcfbb637c89f49c96a`; extracted binary 378,069,992 bytes) |
| `darwin/arm64` (new) | 1.6.6 / cl `1054886655` | `af5cb9c6a6a336a42dbaa3333a123dafc7f2bfc2403c030a88a95295007057fc` | official updater manifest `darwin_arm64`, `cli_mac_arm64.tar.gz` (SHA-512 `664171a394974cad3fe068cc7bb3b3885afe2e4faf3bb65f1f3c296b9d2d764a984d763c5d7920ad107ebd30a49f9fe58761222b8d0d5bc9c38315f2eb69af4c`, 114,308,573 bytes; extracted binary 315,706,672 bytes) |
| `windows/amd64` (new) | 1.6.6 / cl `1054886655` | `a50ed4b793977dce58c97bd744b6834be3ca6be5512140d44f5a1113c4fbbb20` | official updater manifest `windows_amd64`, `cli_windows_x64.exe` (SHA-512 `d523075eb4d32d77123586ede7f22d1d806977f969ce946b13233463a182ac24a8530e1c5e320192fb5db1845870a292454eca1788b095656fd32d7af5026f1b`, 335,930,880 bytes) |

All three share the version and `cl`; only the binary SHA-256 tells the platforms
apart. `linux/amd64` 1.6.5, 1.6.4 and 1.6.3 stay approved for accounts not yet
migrated and for rollback.

All tuples use `auth_method=consumer`. The Linux comparison with 1.6.5 is in
`~/dev/antigravity/artifacts/reports/agy-1.6.6-linux-wire-2026-12-30.md`. Offline
inspection evidence for darwin and windows is under
`~/dev/antigravity/.fr/agy-platform-diversity-20261230/evidence/` (hashes,
manifests, Wine `--version` for Windows returning `1.6.6`; Mach-O/darwin
inspection via `file`, `rea inspect-go-binary`, Go build info and version/cl
string literals). Both binaries contain the Unified (`884354919052`) and legacy
(`1071006060591`) OAuth client IDs, the `X-Aicode-Account-Track` literal,
`aidev_client`, and the `os_type=%s` / `auth_method=%s` UA templates.

## Distribution and migration plan

`antigravity.PlanClientProfileDistribution(ids)` deterministically assigns each
account ID with `sha256("agy-client-profile-distribution-v1\x00" + id)` bucket
mod 100:

- 60% `linux/amd64` 1.6.6 (default);
- 25% `darwin/arm64` 1.6.6;
- 15% `windows/amd64` 1.6.6.

Apply a chosen batch through the v8 management API with the optional platform
pair (installation IDs, `profile_id`, `machine_id` and `generated_at` stay
unchanged, as does `oauth_client`):

```http
POST /v8/management/credentials/migrate-profiles
Authorization: Bearer <management-key>
Content-Type: application/json

{"ids":["<auth-id>"],"cli_version":"1.6.6","os_type":"darwin","arch":"arm64"}
```

Rollback uses the original tuple, for example
`{"ids":["<auth-id>"],"cli_version":"1.6.5","os_type":"linux","arch":"amd64"}`.

Compatibility constraint: the router validates shim pin assertion headers
(`X-Agy-CLI-Version`, `X-Agy-CLI-Cl`, `X-Agy-Pin-SHA256`) against the selected
account's profile. A Linux 1.6.6 shim therefore selects only matching
`linux/amd64` 1.6.6 profiles. Do not assign darwin/windows tuples to accounts
served by that shim; assign them only to accounts served by matching pinned
clients, or after the client pin/assertion deployment is aligned. Current
production remains on `linux/amd64` 1.6.5.

## Consistency rule

The profile tuple is the single source for the official CLI User-Agent and any
future telemetry rewrite: `ClientProfile.UserAgent()` renders
`antigravity/cli/<version> (aidev_client; os_type=<os_type>; arch=<arch>; cl=<cl>; auth_method=<auth_method>)`.
Re-login preserves an existing platform tuple (see
`TestMergeExistingAuthMetadataPreservesPlatformTupleAcrossRelogin`); changing
platform/release requires an explicit `migrate-profiles` operation.
