package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIngressConfigParseAndEnvironmentResolution(t *testing.T) {
	input := `ingress:
  enabled: true
  header: X-Custom-Ingress
  key-file: /tmp/ingress.key
  pool:
    - auth-a
    - auth-b
`
	cfg, errParse := ParseConfigBytes([]byte(input))
	if errParse != nil {
		t.Fatal(errParse)
	}
	if !cfg.Ingress.IsEnabled() || cfg.Ingress.Header != "X-Custom-Ingress" || cfg.Ingress.KeyFile != "/tmp/ingress.key" {
		t.Fatalf("unexpected ingress config: %+v", cfg.Ingress)
	}
	if pool := cfg.IngressPool(); len(pool) != 2 || pool[0] != "auth-a" || pool[1] != "auth-b" {
		t.Fatalf("IngressPool = %v", pool)
	}
	cloned := cfg.CloneForRuntime()
	if cloned.Ingress.Header != cfg.Ingress.Header || len(cloned.Ingress.Pool) != 2 {
		t.Fatalf("clone lost ingress config: %+v", cloned.Ingress)
	}
	keyFile := filepath.Join(t.TempDir(), "ingress.key")
	if errWrite := os.WriteFile(keyFile, []byte("file-key\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	cfg.Ingress.KeyFile = keyFile
	if got := cfg.EffectiveIngressKey(); got != "file-key" {
		t.Fatalf("EffectiveIngressKey = %q", got)
	}
	t.Setenv(IngressKeyEnv, "env-key")
	if got := cfg.EffectiveIngressKey(); got != "env-key" {
		t.Fatalf("EffectiveIngressKey env = %q", got)
	}
	t.Setenv(IngressKeyEnv, "")
	t.Setenv(IngressKeyFileEnv, keyFile)
	if got := cfg.EffectiveIngressKey(); got != "file-key" {
		t.Fatalf("EffectiveIngressKey key-file env = %q", got)
	}
	if got := cfg.EffectiveIngressHeader(); got != "X-Custom-Ingress" {
		t.Fatalf("EffectiveIngressHeader = %q", got)
	}
}
