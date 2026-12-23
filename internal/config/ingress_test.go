package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	cloned := cfg.CloneForRuntime()
	if cloned.Ingress.Header != cfg.Ingress.Header || len(cloned.Ingress.Pool) != 2 {
		t.Fatalf("clone lost ingress config: %+v", cloned.Ingress)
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
	raw := []byte("config-version: 8\nserver: {port: 8317}\ningress:\n  enabled: true\n  header: X-Custom-Ingress\n  key-file: " + keyFile + "\n  pool: [auth-a]\n")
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
	invalid := []byte("config-version: 8\nserver: {port: 8317}\ningress:\n  unknown-field: true\n")
	if errValidate := ValidateV8Config(invalid); errValidate == nil {
		t.Fatal("ValidateV8Config accepted unknown ingress field")
	}
}
