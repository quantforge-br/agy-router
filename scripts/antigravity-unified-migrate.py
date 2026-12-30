#!/usr/bin/env python3
"""Assisted migration of Antigravity credentials to official unified OAuth.

This script only talks to the router management API. It lists legacy
(non-unified) Antigravity credentials, starts a targeted OAuth login for one
file at a time, helps submit the Google callback URL, polls the login status,
and verifies that the targeted credential now uses oauth_client=unified while
retaining its proxy/profile metadata and installation identity (profile_id
preserved, profile_missing false, disabled state unchanged).

Google sign-in itself is interactive and must be completed by the operator
with the exact account that owns the targeted credential; the router rejects a
callback from a different account. The management password is read from the
MANAGEMENT_PASSWORD environment variable, and the management base URL defaults
to http://127.0.0.1:8317 or AGY_ROUTER_MANAGEMENT_URL.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from typing import Any


DEFAULT_BASE_URL = "http://127.0.0.1:8317"
PROVIDER = "antigravity"
MAX_RESPONSE_BYTES = 1 << 20


class APIError(RuntimeError):
    pass


class RouterClient:
    def __init__(self, base_url: str, password: str, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.password = password
        self.timeout = timeout

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = self.base_url + path
        data = None
        headers = {
            "Authorization": "Bearer " + self.password,
            "Accept": "application/json",
        }
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES)
        except urllib.error.HTTPError as exc:
            raw = exc.read(MAX_RESPONSE_BYTES)
            message = _error_message(raw)
            raise APIError(f"{method} {path}: HTTP {exc.code}: {message}") from None
        except urllib.error.URLError as exc:
            raise APIError(f"{method} {path}: {exc.reason}") from None
        except OSError as exc:
            raise APIError(f"{method} {path}: {exc}") from None
        if not raw:
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise APIError(f"{method} {path}: invalid JSON response: {exc}") from None
        if not isinstance(payload, dict):
            raise APIError(f"{method} {path}: unexpected response shape")
        return payload


def _error_message(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace").strip()
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        for key in ("error", "message", "detail"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:300]
        return json.dumps(payload, ensure_ascii=True)[:300]
    return text[:300] or "empty response"


def _oauth_client(credential: dict[str, Any]) -> str:
    profile = credential.get("client_profile")
    if isinstance(profile, dict):
        value = profile.get("oauth_client")
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    value = credential.get("oauth_client")
    if isinstance(value, str) and value.strip():
        return value.strip().lower()
    return "unknown"


def _credential_name(credential: dict[str, Any]) -> str:
    for key in ("name", "id"):
        value = credential.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "<unnamed>"


def _credential_email(credential: dict[str, Any]) -> str:
    for key in ("email", "label", "account"):
        value = credential.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _credential_profile_id(credential: dict[str, Any]) -> str:
    profile = credential.get("client_profile")
    if isinstance(profile, dict):
        value = profile.get("profile_id")
        if isinstance(value, str):
            return value
    return ""


def _credential_profile_field(credential: dict[str, Any], key: str) -> str:
    profile = credential.get("client_profile")
    if isinstance(profile, dict):
        value = profile.get(key)
        if isinstance(value, str):
            return value
    return ""


def fetch_antigravity_credentials(client: RouterClient) -> list[dict[str, Any]]:
    payload = client.request("GET", "/v8/management/credentials")
    files = payload.get("files")
    if not isinstance(files, list):
        raise APIError("management credentials response missing files list")
    result: list[dict[str, Any]] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        provider = str(item.get("provider") or item.get("type") or "").strip().lower()
        if provider == PROVIDER or _credential_name(item).lower().startswith("antigravity-"):
            result.append(item)
    result.sort(key=_credential_name)
    return result


def is_legacy_active(credential: dict[str, Any]) -> bool:
    return not bool(credential.get("disabled")) and _oauth_client(credential) != "unified"


def print_credentials(credentials: list[dict[str, Any]], include_disabled: bool) -> None:
    rows = [c for c in credentials if include_disabled or not c.get("disabled")]
    if not rows:
        print("No matching Antigravity credentials.")
        return
    print(f"{'NAME':<62} {'OAUTH':<8} {'STATE':<8} {'EMAIL':<30} PROFILE")
    for cred in rows:
        state = "disabled" if cred.get("disabled") else "active"
        print(
            f"{_credential_name(cred):<62} {_oauth_client(cred):<8} {state:<8} "
            f"{_credential_email(cred):<30} {_credential_profile_id(cred)}"
        )


def find_target(
    credentials: list[dict[str, Any]],
    name: str | None,
    auth_index: str | None,
    allow_disabled: bool,
) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    if name:
        matches = [c for c in credentials if name in (_credential_name(c), str(c.get("id") or ""))]
    elif auth_index:
        matches = [c for c in credentials if str(c.get("auth_index") or "").strip() == auth_index]
    if not matches:
        target = name or auth_index or "<unknown>"
        raise APIError(f"credential {target!r} not found")
    if len(matches) > 1:
        raise APIError("credential selector matched more than one file")
    target = matches[0]
    if target.get("disabled") and not allow_disabled:
        raise APIError(
            f"credential {_credential_name(target)!r} is disabled; pass --allow-disabled to migrate it anyway"
        )
    return target


def start_targeted_login(
    client: RouterClient,
    target: dict[str, Any],
    proxy_url: str | None,
) -> dict[str, Any]:
    body: dict[str, Any] = {"provider": PROVIDER, "name": _credential_name(target)}
    if proxy_url:
        body["proxy_url"] = proxy_url
    response = client.request("POST", "/v8/management/oauth/auth-url", body)
    state = str(response.get("state") or "").strip()
    url = str(response.get("url") or "").strip()
    if not state or not url:
        raise APIError("oauth/auth-url returned no state or url")
    return response


def cancel_session(client: RouterClient, state: str) -> None:
    if not state:
        return
    try:
        client.request("DELETE", "/v8/management/oauth/session?state=" + urllib.parse.quote(state, safe=""))
    except APIError:
        pass


def submit_callback(client: RouterClient, expected_state: str, raw_callback: str) -> None:
    raw = raw_callback.strip()
    if not raw:
        raise APIError("empty callback URL")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise APIError("callback must be the full http(s) URL from the browser address bar")
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    state = (query.get("state") or [""])[0].strip()
    if not state:
        raise APIError("callback URL is missing state")
    if state != expected_state:
        raise APIError("callback state does not match the active login state")
    error = (query.get("error") or [""])[0].strip()
    if error:
        error_description = (query.get("error_description") or [""])[0].strip()
        raise APIError(f"Google authorization returned error={error} {error_description}".strip())
    code = (query.get("code") or [""])[0].strip()
    if not code:
        raise APIError("callback URL is missing code")
    response = client.request(
        "POST",
        "/v8/management/oauth/callback",
        {"provider": PROVIDER, "state": expected_state, "code": code},
    )
    if response.get("status") not in (None, "ok"):
        raise APIError("oauth/callback was rejected: " + str(response.get("error") or response))


def poll_status(client: RouterClient, state: str, timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_status = "wait"
    while True:
        response = client.request(
            "GET", "/v8/management/oauth/status?state=" + urllib.parse.quote(state, safe="")
        )
        status = str(response.get("status") or "").strip()
        if status == "ok":
            return response
        if status == "error":
            raise APIError("OAuth login failed: " + str(response.get("error") or response))
        last_status = status or last_status
        if time.monotonic() >= deadline:
            raise APIError(f"timed out waiting for OAuth completion (last status: {last_status})")
        time.sleep(2)


def verify_migrated(
    client: RouterClient,
    target: dict[str, Any],
    previous_proxy_note: str,
) -> bool:
    credentials = fetch_antigravity_credentials(client)
    target_name = _credential_name(target)
    current = next(
        (c for c in credentials if _credential_name(c) == target_name or str(c.get("id") or "") == target_name),
        None,
    )
    if current is None:
        print(f"WARNING: credential {target_name!r} disappeared after login", file=sys.stderr)
        return False
    oauth = _oauth_client(current)
    profile_id = _credential_profile_id(current)
    target_profile_id = _credential_profile_id(target)
    target_disabled = bool(target.get("disabled"))
    current_disabled = bool(current.get("disabled"))
    print(f"  verified file: {target_name}")
    print(f"  email: {_credential_email(current)}")
    print(f"  oauth_client: {oauth}")
    print(f"  profile_id: {profile_id}")
    print(f"  disabled: {current_disabled}")
    if previous_proxy_note:
        print(f"  proxy note: {previous_proxy_note}")
    verified = True
    if oauth != "unified":
        print(
            f"WARNING: {target_name!r} still reports oauth_client={oauth!r}; "
            "check the login callback/status before using this account.",
            file=sys.stderr,
        )
        verified = False
    if not profile_id or bool(current.get("profile_missing")):
        print(
            f"WARNING: {target_name!r} has no valid client_profile after login; "
            "device identity/profile metadata is missing.",
            file=sys.stderr,
        )
        verified = False
    elif target_profile_id and profile_id != target_profile_id:
        print(
            f"WARNING: {target_name!r} changed client_profile id from {target_profile_id!r} "
            f"to {profile_id!r}; installation identity may have been replaced.",
            file=sys.stderr,
        )
        verified = False
    if profile_id and not bool(current.get("profile_missing")):
        for field_name in ("installation_id", "installation_uuid", "machine_id", "generated_at"):
            expected_value = _credential_profile_field(target, field_name)
            actual_value = _credential_profile_field(current, field_name)
            if target_profile_id and actual_value != expected_value:
                print(
                    f"WARNING: {target_name!r} changed client_profile.{field_name} "
                    f"from {expected_value!r} to {actual_value!r}; installation identity "
                    "may have been replaced.",
                    file=sys.stderr,
                )
                verified = False
    if current_disabled != target_disabled:
        print(
            f"WARNING: {target_name!r} disabled state changed from {target_disabled} "
            f"to {current_disabled} during recovery.",
            file=sys.stderr,
        )
        verified = False
    return verified


def migrate_one(
    client: RouterClient,
    target: dict[str, Any],
    args: argparse.Namespace,
) -> bool:
    name = _credential_name(target)
    if _oauth_client(target) == "unified":
        print(f"{name}: already unified; nothing to do.")
        return True
    print(f"\n=== Migrating {name} ===")
    email = _credential_email(target)
    if email:
        print(f"Target account: {email}")
    print("Use EXACTLY this Google account for consent; the router rejects a different account.")
    response = start_targeted_login(client, target, args.proxy_url)
    state = str(response["state"])
    url = str(response["url"])
    print("\nOpen this URL in a browser on the machine where you will sign in:")
    print(url)
    if args.proxy_url:
        print(f"OAuth session proxy_url: {args.proxy_url}")
    print(
        "\nAfter Google consent, the browser redirects to "
        "http://localhost:51121/auth/callback?...\n"
        "Even if the page fails to load, copy the full URL from the address bar."
    )
    if args.open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        if args.callback_url:
            callback_url = args.callback_url
        else:
            if not sys.stdin.isatty():
                raise APIError("stdin is not a TTY; pass --callback-url")
            try:
                callback_url = input("\nPaste callback URL: ").strip()
            except EOFError as exc:
                raise APIError("no callback URL provided") from exc
        if callback_url:
            submit_callback(client, state, callback_url)
            print("Callback submitted; waiting for token exchange and persistence...")
        else:
            print("No callback URL entered; polling status (Ctrl-C to abort)...")
        status = poll_status(client, state, args.timeout)
    except KeyboardInterrupt:
        cancel_session(client, state)
        print("\nCancelled OAuth session.", file=sys.stderr)
        return False
    except APIError:
        cancel_session(client, state)
        raise

    print("Login accepted by router.")
    for key in ("auth_id", "saved", "adopted", "disabled", "requires_sign_in"):
        if key in status:
            print(f"  status.{key}: {status[key]}")
    note = ""
    if args.proxy_url:
        note = f"new proxy_url requested: {args.proxy_url}"
    else:
        note = "existing proxy_url/profile fields are preserved by targeted recovery"
    return verify_migrated(client, target, note)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Assisted targeted OAuth migration of Antigravity credentials to "
            "the official unified client."
        )
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("AGY_ROUTER_MANAGEMENT_URL", DEFAULT_BASE_URL),
        help="router management API base URL (default: env AGY_ROUTER_MANAGEMENT_URL or %(default)s)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="list Antigravity credentials and oauth_client type, then exit",
    )
    parser.add_argument("--include-disabled", action="store_true", help="include disabled credentials in --list")
    parser.add_argument("--name", help="target an existing credential file name")
    parser.add_argument("--auth-index", help="target an existing credential auth_index")
    parser.add_argument("--next", action="store_true", help="select the first active legacy credential")
    parser.add_argument("--all", action="store_true", help="migrate all active legacy credentials sequentially")
    parser.add_argument("--allow-disabled", action="store_true", help="allow targeting a disabled credential")
    parser.add_argument(
        "--proxy-url",
        help="optional egress proxy URL to assign while completing the targeted login (router validates it)",
    )
    parser.add_argument(
        "--callback-url",
        help="full localhost callback URL to submit without interactive prompt (single target only)",
    )
    parser.add_argument("--open-browser", action="store_true", help="open the authorization URL with webbrowser")
    parser.add_argument("--timeout", type=float, default=280.0, help="seconds to wait for OAuth completion (default: %(default)s)")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    password = os.environ.get("MANAGEMENT_PASSWORD", "").strip()
    if not password:
        print("error: MANAGEMENT_PASSWORD is not set", file=sys.stderr)
        return 2
    client = RouterClient(args.base_url, password)
    try:
        credentials = fetch_antigravity_credentials(client)
        if args.list:
            print_credentials(credentials, args.include_disabled)
            return 0

        selected: dict[str, Any] | None = None
        queue: list[dict[str, Any]] = []
        if args.name or args.auth_index:
            if args.all or args.next:
                raise APIError("choose one of --name/--auth-index, --next or --all")
            selected = find_target(credentials, args.name, args.auth_index, args.allow_disabled)
        elif args.next:
            if args.all:
                raise APIError("choose either --next or --all")
            legacy = [c for c in credentials if is_legacy_active(c)]
            if not legacy:
                print("No active legacy Antigravity credentials remain.")
                return 0
            selected = legacy[0]
        elif args.all:
            queue = [c for c in credentials if is_legacy_active(c)]
            if not queue:
                print("No active legacy Antigravity credentials remain.")
                return 0
        else:
            raise APIError("choose --list, --name, --auth-index, --next or --all")

        if selected is not None:
            queue = [selected]
        if args.callback_url and len(queue) > 1:
            raise APIError("--callback-url supports only a single target")

        completed = 0
        failed = 0
        for index, target in enumerate(queue, start=1):
            print(f"\n[{index}/{len(queue)}] {_credential_name(target)}")
            try:
                if migrate_one(client, target, args):
                    completed += 1
                else:
                    failed += 1
            except APIError as exc:
                failed += 1
                print(f"ERROR: {exc}", file=sys.stderr)
                if not args.all:
                    return 1
        print(f"\nDone: {completed} migrated/verified, {failed} pending/failed.")
        return 0 if failed == 0 else 1
    except APIError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
