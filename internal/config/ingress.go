package config

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultIngressHeader is the default ingress authentication header.
	DefaultIngressHeader = "X-Agy-Ingress-Key"
	// DefaultIngressMaxBodyBytes is the default decoded/raw request body cap.
	DefaultIngressMaxBodyBytes int64 = 64 << 20
	// DefaultIngressMaxConcurrent caps in-flight native ingress requests. Each
	// request can transiently hold raw, decoded and recompressed bodies, so the
	// cap keeps the worst-case memory footprint bounded (4 * ~192 MiB).
	DefaultIngressMaxConcurrent = 4
	// DefaultIngressQueueWaitSeconds bounds how long a request waits for a free
	// slot before it is rejected. Queued requests have not read their body yet.
	DefaultIngressQueueWaitSeconds = 30
	// DefaultIngressMaxConcurrentAccount caps simultaneous native ingress
	// requests per selected credential.
	DefaultIngressMaxConcurrentAccount = 2
	// DefaultIngressMinInterval is the default minimum spacing between request
	// admissions on the same credential.
	DefaultIngressMinInterval = time.Second
	// IngressTelemetryMaxConcurrent caps in-flight telemetry requests. They can
	// take many seconds, so they use their own slots and never displace generation.
	IngressTelemetryMaxConcurrent = 2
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
	// MaxBodyBytes caps raw and decoded request bodies (default 64 MiB).
	MaxBodyBytes int64 `yaml:"max-body-bytes,omitempty" json:"max-body-bytes,omitempty"`
	// MaxConcurrent caps simultaneous native ingress requests other than
	// telemetry (default 4).
	MaxConcurrent int `yaml:"max-concurrent,omitempty" json:"max-concurrent,omitempty"`
	// QueueWaitSeconds bounds the wait for a free slot (default 30). Negative
	// values reject excess requests immediately.
	QueueWaitSeconds int `yaml:"queue-wait-seconds,omitempty" json:"queue-wait-seconds,omitempty"`
	// MaxConcurrentAccount caps simultaneous native ingress requests per
	// selected credential (default 2). Negative values disable the per-account
	// cap.
	MaxConcurrentAccount int `yaml:"max-concurrent-account,omitempty" json:"max-concurrent-account,omitempty"`
	// MinInterval is the minimum spacing between request admissions on the same
	// credential (default "1s"). Set "0" to disable per-account pacing.
	MinInterval string `yaml:"min-interval,omitempty" json:"min-interval,omitempty"`
}

// IsEnabled reports whether the native ingress is enabled (default true).
func (c IngressConfig) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// Validate checks ingress settings before they are applied.
func (c IngressConfig) Validate() error {
	raw := strings.TrimSpace(c.MinInterval)
	if raw == "" {
		return nil
	}
	if d, errParse := time.ParseDuration(raw); errParse != nil || d < 0 {
		return fmt.Errorf("invalid ingress.min-interval %q: expected a non-negative Go duration", c.MinInterval)
	}
	return nil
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
// An explicitly configured key file that cannot be read or is empty is an error
// rather than silently falling back to an older secret.
func (c *Config) EffectiveIngressKey() (string, error) {
	if env := strings.TrimSpace(os.Getenv(IngressKeyEnv)); env != "" {
		return env, nil
	}
	if rawFile, ok := os.LookupEnv(IngressKeyFileEnv); ok {
		keyFile := strings.TrimSpace(rawFile)
		if keyFile == "" {
			return "", fmt.Errorf("%s is set but empty", IngressKeyFileEnv)
		}
		key, err := readIngressKeyFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("%s: %w", IngressKeyFileEnv, err)
		}
		return key, nil
	}
	if c == nil {
		return "", nil
	}
	if key := strings.TrimSpace(c.Ingress.Key); key != "" {
		return key, nil
	}
	if keyFile := strings.TrimSpace(c.Ingress.KeyFile); keyFile != "" {
		key, err := readIngressKeyFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("ingress key-file: %w", err)
		}
		return key, nil
	}
	return "", nil
}

func readIngressKeyFile(path string) (string, error) {
	info, errStat := os.Stat(path)
	if errStat != nil {
		ingressKeyFileCache.delete(path)
		return "", fmt.Errorf("read %s: %w", path, errStat)
	}
	ingressKeyFileCache.mu.Lock()
	defer ingressKeyFileCache.mu.Unlock()
	if entry, ok := ingressKeyFileCache.entries[path]; ok && entry.info != nil &&
		os.SameFile(entry.info, info) && entry.info.ModTime().Equal(info.ModTime()) && entry.info.Size() == info.Size() {
		return entry.key, nil
	}
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		delete(ingressKeyFileCache.entries, path)
		return "", fmt.Errorf("read %s: %w", path, errRead)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		delete(ingressKeyFileCache.entries, path)
		return "", fmt.Errorf("key file %s is empty", path)
	}
	if ingressKeyFileCache.entries == nil {
		ingressKeyFileCache.entries = make(map[string]ingressKeyFileCacheEntry)
	}
	ingressKeyFileCache.entries[path] = ingressKeyFileCacheEntry{info: info, key: key}
	return key, nil
}

type ingressKeyFileCacheEntry struct {
	info os.FileInfo
	key  string
}

type ingressKeyFileCacheStore struct {
	mu      sync.Mutex
	entries map[string]ingressKeyFileCacheEntry
}

var ingressKeyFileCache ingressKeyFileCacheStore

func (c *ingressKeyFileCacheStore) delete(path string) {
	c.mu.Lock()
	delete(c.entries, path)
	c.mu.Unlock()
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

// EffectiveIngressMaxBodyBytes returns the configured native ingress body cap.
func (c *Config) EffectiveIngressMaxBodyBytes() int64 {
	if c != nil && c.Ingress.MaxBodyBytes > 0 {
		return c.Ingress.MaxBodyBytes
	}
	return DefaultIngressMaxBodyBytes
}

// EffectiveIngressMaxConcurrent returns the configured native ingress concurrency cap.
func (c *Config) EffectiveIngressMaxConcurrent() int {
	if c != nil && c.Ingress.MaxConcurrent > 0 {
		return c.Ingress.MaxConcurrent
	}
	return DefaultIngressMaxConcurrent
}

// EffectiveIngressMaxConcurrentAccount returns the configured per-credential
// native ingress concurrency cap. Zero selects the default; negative disables
// the per-account cap.
func (c *Config) EffectiveIngressMaxConcurrentAccount() int {
	if c == nil || c.Ingress.MaxConcurrentAccount == 0 {
		return DefaultIngressMaxConcurrentAccount
	}
	if c.Ingress.MaxConcurrentAccount < 0 {
		return 0
	}
	return c.Ingress.MaxConcurrentAccount
}

// EffectiveIngressMinInterval returns the minimum spacing between request
// admissions on one credential. Zero disables per-account pacing.
func (c *Config) EffectiveIngressMinInterval() time.Duration {
	if c == nil || strings.TrimSpace(c.Ingress.MinInterval) == "" {
		return DefaultIngressMinInterval
	}
	if d, errParse := time.ParseDuration(strings.TrimSpace(c.Ingress.MinInterval)); errParse == nil && d >= 0 {
		return d
	}
	return DefaultIngressMinInterval
}

// EffectiveIngressQueueWait returns how long a request may wait for a free slot.
// Zero means excess requests are rejected immediately.
func (c *Config) EffectiveIngressQueueWait() time.Duration {
	if c == nil || c.Ingress.QueueWaitSeconds == 0 {
		return DefaultIngressQueueWaitSeconds * time.Second
	}
	return time.Duration(max(c.Ingress.QueueWaitSeconds, 0)) * time.Second
}
