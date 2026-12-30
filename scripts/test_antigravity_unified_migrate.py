import contextlib
import importlib.util
import io
import pathlib
import unittest


SCRIPT = pathlib.Path(__file__).with_name("antigravity-unified-migrate.py")
SPEC = importlib.util.spec_from_file_location("antigravity_unified_migrate", SCRIPT)
MIGRATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATE)


class FakeClient:
    def __init__(self, credential):
        self.credential = credential

    def request(self, method, path, payload=None):
        if method != "GET" or path != "/v8/management/credentials":
            raise AssertionError(f"unexpected request: {method} {path}")
        return {"files": [self.credential]}


def make_credential():
    profile = {
        "profile_id": "profile-1",
        "installation_id": "install-1",
        "installation_uuid": "uuid-1",
        "machine_id": "machine-1",
        "generated_at": "2026-12-30T12:00:00Z",
    }
    return {
        "name": "antigravity-demo.json",
        "id": "antigravity-demo.json",
        "email": "demo@example.com",
        "oauth_client": "unified",
        "disabled": False,
        "profile_missing": False,
        "client_profile": profile,
    }


class VerifyMigratedTest(unittest.TestCase):
    def run_verify(self, target, current):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            ok = MIGRATE.verify_migrated(FakeClient(current), target, "")
        return ok, out.getvalue(), err.getvalue()

    def test_matching_identity_succeeds(self):
        target = make_credential()
        current = make_credential()
        ok, _, err = self.run_verify(target, current)
        self.assertTrue(ok)
        self.assertEqual(err, "")

    def test_changed_installation_fields_fail(self):
        for field_name in ("installation_id", "installation_uuid", "machine_id", "generated_at"):
            with self.subTest(field_name=field_name):
                target = make_credential()
                current = make_credential()
                current["client_profile"][field_name] = "changed"
                ok, _, err = self.run_verify(target, current)
                self.assertFalse(ok)
                self.assertIn(f"client_profile.{field_name}", err)

    def test_populated_field_replaces_empty_one_fails(self):
        target = make_credential()
        current = make_credential()
        target["client_profile"]["machine_id"] = ""
        ok, _, err = self.run_verify(target, current)
        self.assertFalse(ok)
        self.assertIn("client_profile.machine_id", err)

    def test_changed_profile_id_or_missing_profile_fails(self):
        target = make_credential()
        current = make_credential()
        current["client_profile"]["profile_id"] = "profile-2"
        ok, _, err = self.run_verify(target, current)
        self.assertFalse(ok)
        self.assertIn("changed client_profile id", err)

        current = make_credential()
        current["profile_missing"] = True
        ok, _, err = self.run_verify(target, current)
        self.assertFalse(ok)
        self.assertIn("no valid client_profile", err)

    def test_oauth_and_disabled_state_changes_fail(self):
        target = make_credential()
        current = make_credential()
        current["oauth_client"] = "consumer"
        ok, _, err = self.run_verify(target, current)
        self.assertFalse(ok)
        self.assertIn("still reports oauth_client", err)

        current = make_credential()
        current["disabled"] = True
        ok, _, err = self.run_verify(target, current)
        self.assertFalse(ok)
        self.assertIn("disabled state changed", err)


if __name__ == "__main__":
    unittest.main()
