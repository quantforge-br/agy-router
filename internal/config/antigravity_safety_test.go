package config

import (
	"os"
	"path/filepath"
	"testing"
)

func warningCodes(warnings []AntigravitySafetyWarning) map[string]bool {
	codes := make(map[string]bool, len(warnings))
	for _, warning := range warnings {
		codes[warning.Code] = true
	}
	return codes
}

func TestAntigravitySafetyWarnings(t *testing.T) {
	t.Run("defaults are fail-safe", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte("config-version: 8\noauth:\n  providers:\n    antigravity: {}\n"))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		if cfg.Antigravity.TOSPauseWindow != "24h" {
			t.Fatalf("default TOSPauseWindow = %q, want 24h", cfg.Antigravity.TOSPauseWindow)
		}
		if !cfg.AntigravitySkipRefreshOnTOSViolationEnabled() {
			t.Fatal("default skip-refresh-on-tos-violation = false, want true")
		}
		if cfg.Antigravity.RequireInferenceVerification == nil || !*cfg.Antigravity.RequireInferenceVerification {
			t.Fatal("default require-inference-verification is not enabled")
		}
		if cfg.Antigravity.GzipRequestMinBytes != nil {
			t.Fatalf("default gzip-request-min-bytes = %v, want nil (-1 disabled)", *cfg.Antigravity.GzipRequestMinBytes)
		}
		cloned := cfg.CloneForRuntime()
		if cloned.Antigravity.GzipRequestMinBytes != nil {
			t.Fatalf("cloned default gzip-request-min-bytes = %v, want nil (-1 disabled)", *cloned.Antigravity.GzipRequestMinBytes)
		}
	})

	t.Run("safe baseline emits no warnings", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte(`config-version: 8
oauth:
  providers:
    antigravity:
      require-inference-verification: true
      tos-pause-window: "24h"
      skip-refresh-on-tos-violation: true
routing:
  session-affinity: true
  session-affinity-ttl: "24h"
`))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		warnings := AntigravitySafetyWarnings(cfg, t.TempDir())
		if len(warnings) != 0 {
			t.Fatalf("safe config warnings = %+v, want none", warnings)
		}
	})

	t.Run("unsafe settings emit actionable warnings", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte(`config-version: 8
oauth:
  providers:
    antigravity:
      require-inference-verification: false
      tos-pause-window: "0"
      skip-refresh-on-tos-violation: false
routing:
  session-affinity: false
`))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		codes := warningCodes(AntigravitySafetyWarnings(cfg, t.TempDir()))
		for _, want := range []string{
			"antigravity_verification_gate_disabled",
			"antigravity_tos_pause_disabled",
			"antigravity_tos_refresh_suppression_disabled",
			"antigravity_session_affinity_disabled",
		} {
			if !codes[want] {
				t.Fatalf("missing warning %q in %+v", want, codes)
			}
		}
	})

	t.Run("short session affinity ttl is reported", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte(`config-version: 8
oauth:
  providers:
    antigravity:
      tos-pause-window: "24h"
      skip-refresh-on-tos-violation: true
routing:
  session-affinity: true
`))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		authDir := t.TempDir()
		if errWrite := os.WriteFile(filepath.Join(authDir, "antigravity-demo.json"), []byte(`{"type":"antigravity"}`), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		codes := warningCodes(AntigravitySafetyWarnings(cfg, authDir))
		if !codes["antigravity_session_affinity_ttl_short"] {
			t.Fatalf("missing short session-affinity-ttl warning in %+v", codes)
		}
	})

	t.Run("auth files activate warnings without explicit provider config", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte("config-version: 8\n"))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		authDir := t.TempDir()
		if errWrite := os.WriteFile(filepath.Join(authDir, "antigravity-demo.json"), []byte(`{}`), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		codes := warningCodes(AntigravitySafetyWarnings(cfg, authDir))
		if len(codes) == 0 || !codes["antigravity_session_affinity_disabled"] {
			t.Fatalf("expected warnings for auth dir with antigravity credential, got %+v", codes)
		}

		// An empty auth dir with no Antigravity config stays quiet.
		if quiet := AntigravitySafetyWarnings(cfg, t.TempDir()); len(quiet) != 0 {
			t.Fatalf("unrelated config warnings = %+v, want none", quiet)
		}
	})

	t.Run("custom filename with Antigravity content activates warnings", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte("config-version: 8\n"))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		authDir := t.TempDir()
		if errWrite := os.WriteFile(filepath.Join(authDir, "account-one.json"), []byte(`{"type":"antigravity","email":"demo@example.com"}`), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		if !HasAntigravityCredentials(authDir) {
			t.Fatal("HasAntigravityCredentials() missed custom filename with Antigravity content")
		}
		codes := warningCodes(AntigravitySafetyWarnings(cfg, authDir))
		if !codes["antigravity_session_affinity_disabled"] {
			t.Fatalf("missing warnings for custom-named Antigravity credential: %+v", codes)
		}
	})

	t.Run("unwritable auth dir reports pause storage warning", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte(`config-version: 8
oauth:
  providers:
    antigravity:
      tos-pause-window: "24h"
      skip-refresh-on-tos-violation: true
routing:
  session-affinity: true
  session-affinity-ttl: "24h"
`))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		authDir := t.TempDir()
		if errWrite := os.WriteFile(filepath.Join(authDir, "antigravity-demo.json"), []byte(`{"type":"antigravity"}`), 0o600); errWrite != nil {
			t.Fatal(errWrite)
		}
		if errChmod := os.Chmod(authDir, 0o500); errChmod != nil {
			t.Fatal(errChmod)
		}
		t.Cleanup(func() { _ = os.Chmod(authDir, 0o700) })
		codes := warningCodes(AntigravitySafetyWarnings(cfg, authDir))
		if !codes["antigravity_tos_pause_storage_unavailable"] {
			t.Fatalf("missing pause storage warning: %+v", codes)
		}
	})

	t.Run("empty ingress pool warns only with multiple credentials", func(t *testing.T) {
		cfg, errParse := ParseConfigBytes([]byte("config-version: 8\n"))
		if errParse != nil {
			t.Fatalf("ParseConfigBytes() error = %v", errParse)
		}
		authDir := t.TempDir()
		for _, name := range []string{"antigravity-a.json", "antigravity-b.json"} {
			if errWrite := os.WriteFile(filepath.Join(authDir, name), []byte(`{"type":"antigravity"}`), 0o600); errWrite != nil {
				t.Fatal(errWrite)
			}
		}
		codes := warningCodes(AntigravitySafetyWarnings(cfg, authDir))
		if !codes["antigravity_ingress_pool_unset"] {
			t.Fatalf("missing ingress.pool warning: %+v", codes)
		}
		cfg.Ingress.Pool = []string{"antigravity-a.json"}
		if codes := warningCodes(AntigravitySafetyWarnings(cfg, authDir)); codes["antigravity_ingress_pool_unset"] {
			t.Fatalf("unexpected ingress.pool warning with explicit pool: %+v", codes)
		}
	})
}
