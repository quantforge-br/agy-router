package config

import (
	"os"
	"strings"
)

const (
	// DefaultIngressHeader is the default ingress authentication header.
	DefaultIngressHeader = "X-Agy-Ingress-Key"
	// IngressKeyEnv and IngressKeyFileEnv override the configured ingress key.
	IngressKeyEnv     = "AGY_INGRESS_KEY"
	IngressKeyFileEnv = "AGY_INGRESS_KEY_FILE"
	IngressHeaderEnv  = "AGY_INGRESS_HEADER"
)

// IngressConfig configures the native Antigravity CLI ingress.
type IngressConfig struct {
	// Enabled toggles the native ingress. Nil defaults to enabled.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Header is the ingress authentication header name.
	Header string `yaml:"header,omitempty" json:"header,omitempty"`
	// Key is the shared ingress secret. Prefer AGY_INGRESS_KEY in deployments.
	Key string `yaml:"key,omitempty" json:"key,omitempty"`
	// KeyFile reads the ingress secret from a file when Key and env are empty.
	KeyFile string `yaml:"key-file,omitempty" json:"key-file,omitempty"`
	// Pool optionally restricts ingress selection to these auth IDs or file names.
	Pool []string `yaml:"pool,omitempty" json:"pool,omitempty"`
}

// IsEnabled reports whether the native ingress is enabled (default true).
func (c IngressConfig) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// EffectiveHeader returns the configured or default ingress header name.
func (c *Config) EffectiveIngressHeader() string {
	if c != nil {
		if env := strings.TrimSpace(os.Getenv(IngressHeaderEnv)); env != "" {
			return env
		}
		if header := strings.TrimSpace(c.Ingress.Header); header != "" {
			return header
		}
	}
	return DefaultIngressHeader
}

// EffectiveIngressKey resolves the ingress secret from env, config, or key file.
func (c *Config) EffectiveIngressKey() string {
	if env := strings.TrimSpace(os.Getenv(IngressKeyEnv)); env != "" {
		return env
	}
	if keyFile := strings.TrimSpace(os.Getenv(IngressKeyFileEnv)); keyFile != "" {
		if raw, errRead := os.ReadFile(keyFile); errRead == nil {
			if key := strings.TrimSpace(string(raw)); key != "" {
				return key
			}
		}
	}
	if c == nil {
		return ""
	}
	if key := strings.TrimSpace(c.Ingress.Key); key != "" {
		return key
	}
	if keyFile := strings.TrimSpace(c.Ingress.KeyFile); keyFile != "" {
		if raw, errRead := os.ReadFile(keyFile); errRead == nil {
			return strings.TrimSpace(string(raw))
		}
	}
	return ""
}

// IngressPool returns the trimmed configured pool entries.
func (c *Config) IngressPool() []string {
	if c == nil || len(c.Ingress.Pool) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.Ingress.Pool))
	for _, entry := range c.Ingress.Pool {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
