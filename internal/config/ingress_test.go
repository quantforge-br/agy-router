package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIngressConfigParseAndEnvironmentResolution(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "ingress.key")
	if errWrite := os.WriteFile(keyFile, []byte("file-key\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	input := `ingress:
  enabled: true
  header: X-Custom-Ingress
  key-file: ` + keyFile + `
  pool:
    - auth-a
    - auth-b
  max-concurrent-account: 3
  min-interval: 250ms
`
	cfg, errParse := ParseConfigBytes([]byte(input))
	if errParse != nil {
		t.Fatal(errParse)
	}
	if !cfg.Ingress.IsEnabled() || cfg.Ingress.Header != "X-Custom-Ingress" || cfg.Ingress.KeyFile != keyFile {
		t.Fatalf("unexpected ingress config: %+v", cfg.Ingress)
	}
	if pool := cfg.IngressPool(); len(pool) != 2 || pool[0] != "auth-a" || pool[1] != "auth-b" {
		t.Fatalf("IngressPool = %v", pool)
	}
	if cfg.Ingress.MaxConcurrentAccount != 3 || cfg.Ingress.MinInterval != "250ms" {
		t.Fatalf("ingress pacing config = %+v", cfg.Ingress)
	}
	if got := cfg.EffectiveIngressMaxConcurrentAccount(); got != 3 {
		t.Fatalf("EffectiveIngressMaxConcurrentAccount = %d, want 3", got)
	}
	if got := cfg.EffectiveIngressMinInterval(); got != 250*time.Millisecond {
		t.Fatalf("EffectiveIngressMinInterval = %s, want 250ms", got)
	}
	cloned := cfg.CloneForRuntime()
	if cloned.Ingress.Header != cfg.Ingress.Header || len(cloned.Ingress.Pool) != 2 {
		t.Fatalf("clone lost ingress config: %+v", cloned.Ingress)
	}
	if cloned.Ingress.MaxConcurrentAccount != 3 || cloned.Ingress.MinInterval != "250ms" {
		t.Fatalf("clone lost ingress pacing config: %+v", cloned.Ingress)
	}
	cfg.Ingress.KeyFile = keyFile
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "file-key" {
		t.Fatalf("EffectiveIngressKey = %q, %v", got, errGet)
	}
	t.Setenv(IngressKeyEnv, "env-key")
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "env-key" {
		t.Fatalf("EffectiveIngressKey env = %q, %v", got, errGet)
	}
	t.Setenv(IngressKeyEnv, "")
	t.Setenv(IngressKeyFileEnv, keyFile)
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "file-key" {
		t.Fatalf("EffectiveIngressKey key-file env = %q, %v", got, errGet)
	}
	if got := cfg.EffectiveIngressHeader(); got != "X-Custom-Ingress" {
		t.Fatalf("EffectiveIngressHeader = %q", got)
	}
}

func TestEffectiveIngressKeyFailsClosedOnUnreadableOrEmptyKeyFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.key")
	empty := filepath.Join(t.TempDir(), "empty.key")
	if errWrite := os.WriteFile(empty, []byte(" \n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	cfg := &Config{}
	cfg.Ingress.KeyFile = missing
	if _, errGet := cfg.EffectiveIngressKey(); errGet == nil {
		t.Fatal("missing key-file must not fall back to configured key")
	}
	cfg.Ingress.KeyFile = empty
	if _, errGet := cfg.EffectiveIngressKey(); errGet == nil {
		t.Fatal("empty key-file must error")
	}
	cfg.Ingress.KeyFile = ""
	cfg.Ingress.Key = "stale-key"
	t.Setenv(IngressKeyFileEnv, missing)
	if _, errGet := cfg.EffectiveIngressKey(); errGet == nil {
		t.Fatal("missing env key-file must not fall back to configured key")
	}
	t.Setenv(IngressKeyFileEnv, "")
	if _, errGet := cfg.EffectiveIngressKey(); errGet == nil {
		t.Fatal("empty env key-file must error")
	}
}

func TestIngressSectionSurvivesV8MigrationAndValidation(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "ingress.key")
	if errWrite := os.WriteFile(keyFile, []byte("file-key\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	raw := []byte("config-version: 8\nserver: {port: 8317}\ningress:\n  enabled: true\n  header: X-Custom-Ingress\n  key-file: " + keyFile + "\n  pool: [auth-a]\n  max-body-bytes: 1048576\n  max-concurrent: 2\n  max-concurrent-account: 3\n  min-interval: 250ms\n  queue-wait-seconds: 7\n")
	if errValidate := ValidateV8Config(raw); errValidate != nil {
		t.Fatalf("ValidateV8Config: %v", errValidate)
	}
	projected, _, errProject := ProjectV8ConfigLayout(raw)
	if errProject != nil {
		t.Fatalf("ProjectV8ConfigLayout: %v", errProject)
	}
	if !strings.Contains(string(projected), "ingress:") || !strings.Contains(string(projected), "X-Custom-Ingress") {
		t.Fatalf("projection lost ingress section:\n%s", projected)
	}
	cfg, errParse := ParseConfigBytes(raw)
	if errParse != nil {
		t.Fatalf("ParseConfigBytes: %v", errParse)
	}
	if !cfg.Ingress.IsEnabled() || cfg.Ingress.Header != "X-Custom-Ingress" || cfg.Ingress.KeyFile != keyFile {
		t.Fatalf("ingress lost after parse: %+v", cfg.Ingress)
	}
	if cfg.Ingress.MaxBodyBytes != 1048576 || cfg.Ingress.MaxConcurrent != 2 || cfg.Ingress.QueueWaitSeconds != 7 ||
		cfg.Ingress.MaxConcurrentAccount != 3 || cfg.Ingress.MinInterval != "250ms" {
		t.Fatalf("ingress limits lost after parse: %+v", cfg.Ingress)
	}
	invalid := []byte("config-version: 8\nserver: {port: 8317}\ningress:\n  unknown-field: true\n")
	if errValidate := ValidateV8Config(invalid); errValidate == nil {
		t.Fatal("ValidateV8Config accepted unknown ingress field")
	}
}

func TestEffectiveIngressAccountPacingAndValidation(t *testing.T) {
	cfg := &Config{}
	if got := cfg.EffectiveIngressMaxConcurrentAccount(); got != DefaultIngressMaxConcurrentAccount {
		t.Fatalf("default EffectiveIngressMaxConcurrentAccount = %d, want %d", got, DefaultIngressMaxConcurrentAccount)
	}
	if got := cfg.EffectiveIngressMinInterval(); got != DefaultIngressMinInterval {
		t.Fatalf("default EffectiveIngressMinInterval = %s, want %s", got, DefaultIngressMinInterval)
	}

	cfg.Ingress.MaxConcurrentAccount = 5
	cfg.Ingress.MinInterval = "150ms"
	if got := cfg.EffectiveIngressMaxConcurrentAccount(); got != 5 {
		t.Fatalf("EffectiveIngressMaxConcurrentAccount = %d, want 5", got)
	}
	if got := cfg.EffectiveIngressMinInterval(); got != 150*time.Millisecond {
		t.Fatalf("EffectiveIngressMinInterval = %s, want 150ms", got)
	}
	if errValidate := cfg.Ingress.Validate(); errValidate != nil {
		t.Fatalf("Validate() error = %v", errValidate)
	}

	cfg.Ingress.MaxConcurrentAccount = -1
	cfg.Ingress.MinInterval = "0"
	if got := cfg.EffectiveIngressMaxConcurrentAccount(); got != 0 {
		t.Fatalf("disabled EffectiveIngressMaxConcurrentAccount = %d, want 0", got)
	}
	if got := cfg.EffectiveIngressMinInterval(); got != 0 {
		t.Fatalf("disabled EffectiveIngressMinInterval = %s, want 0", got)
	}
	if errValidate := cfg.Ingress.Validate(); errValidate != nil {
		t.Fatalf("Validate(0) error = %v", errValidate)
	}

	for _, invalid := range []string{"soon", "-1s"} {
		raw := []byte("config-version: 8\nserver: {port: 8317}\ningress:\n  min-interval: " + invalid + "\n")
		if errParse, errParseErr := ParseConfigBytes(raw); errParseErr == nil || errParse != nil {
			t.Fatalf("ParseConfigBytes(min-interval=%q) = (%v, %v), want validation error", invalid, errParse, errParseErr)
		}
		if errValidate := ValidateV8Config(raw); errValidate == nil {
			t.Fatalf("ValidateV8Config(min-interval=%q) succeeded, want error", invalid)
		}
	}
}

func TestEffectiveIngressKeyCachesAndReloadsChangedKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ingress.key")
	if errWrite := os.WriteFile(path, []byte("first-key\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	cfg := &Config{}
	cfg.Ingress.KeyFile = path
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "first-key" {
		t.Fatalf("EffectiveIngressKey = %q, %v", got, errGet)
	}
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "first-key" {
		t.Fatalf("cached EffectiveIngressKey = %q, %v", got, errGet)
	}

	if errWrite := os.WriteFile(path, []byte("rotated-key-two\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "rotated-key-two" {
		t.Fatalf("reloaded EffectiveIngressKey = %q, %v", got, errGet)
	}

	// Same size with a newer mtime must also reload.
	if errWrite := os.WriteFile(path, []byte("rotated-key-3!!\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	future := time.Now().Add(5 * time.Second)
	if errChtimes := os.Chtimes(path, future, future); errChtimes != nil {
		t.Fatal(errChtimes)
	}
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "rotated-key-3!!" {
		t.Fatalf("mtime reload EffectiveIngressKey = %q, %v", got, errGet)
	}

	if errRemove := os.Remove(path); errRemove != nil {
		t.Fatal(errRemove)
	}
	if _, errGet := cfg.EffectiveIngressKey(); errGet == nil {
		t.Fatal("removed key-file must fail closed instead of serving cached key")
	}
	if errWrite := os.WriteFile(path, []byte("after-failure\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if got, errGet := cfg.EffectiveIngressKey(); errGet != nil || got != "after-failure" {
		t.Fatalf("post-failure EffectiveIngressKey = %q, %v", got, errGet)
	}
}

func TestEffectiveIngressQueueWait(t *testing.T) {
	for _, tc := range []struct {
		seconds int
		want    time.Duration
	}{
		{seconds: 0, want: DefaultIngressQueueWaitSeconds * time.Second},
		{seconds: 7, want: 7 * time.Second},
		{seconds: -1, want: 0},
	} {
		cfg := &Config{}
		cfg.Ingress.QueueWaitSeconds = tc.seconds
		if got := cfg.EffectiveIngressQueueWait(); got != tc.want {
			t.Errorf("EffectiveIngressQueueWait(%d) = %s, want %s", tc.seconds, got, tc.want)
		}
	}
}
