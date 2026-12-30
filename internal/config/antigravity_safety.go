package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
)

// AntigravitySafetyWarning describes a configuration setting that weakens the
// ban-prevention baseline for Antigravity credentials.
type AntigravitySafetyWarning struct {
	Code    string
	Field   string
	Message string
}

// BoolPtr returns a pointer to v for tri-state configuration fields.
func BoolPtr(v bool) *bool {
	return &v
}

// HasAntigravityCredentials reports whether authDir contains Antigravity auth
// files. Filenames containing "antigravity" match immediately; other .json
// files are inspected for a top-level type=antigravity field.
func HasAntigravityCredentials(authDir string) bool {
	return countAntigravityCredentials(authDir) > 0
}

func countAntigravityCredentials(authDir string) int {
	authDir = strings.TrimSpace(authDir)
	if authDir == "" {
		return 0
	}
	count := 0
	_ = filepath.WalkDir(authDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		name := strings.ToLower(strings.TrimSpace(entry.Name()))
		if filepath.Ext(name) != ".json" {
			return nil
		}
		if strings.Contains(name, "antigravity") {
			count++
			return nil
		}
		raw, errRead := os.ReadFile(path)
		if errRead != nil {
			return nil
		}
		var doc struct {
			Type string `json:"type"`
		}
		if errUnmarshal := json.Unmarshal(raw, &doc); errUnmarshal == nil && strings.EqualFold(strings.TrimSpace(doc.Type), "antigravity") {
			count++
		}
		return nil
	})
	return count
}

func antigravityConfiguredInConfig(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.QuotaExceeded.AntigravityCredits {
		return true
	}
	if cfg.Antigravity.RequireInferenceVerification != nil && !*cfg.Antigravity.RequireInferenceVerification {
		return true
	}
	antigravity := cfg.Antigravity
	antigravity.RequireInferenceVerification = nil
	if strings.TrimSpace(antigravity.TOSPauseWindow) == "24h" {
		antigravity.TOSPauseWindow = ""
	}
	if antigravity.SkipRefreshOnTOSViolation != nil && *antigravity.SkipRefreshOnTOSViolation {
		antigravity.SkipRefreshOnTOSViolation = nil
	}
	return !reflect.DeepEqual(antigravity, AntigravityConfig{})
}

func antigravityTOSPauseHasPositiveWindow(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	switch strings.ToLower(raw) {
	case "0", "off", "false", "none", "disabled":
		return false
	}
	window, errParse := time.ParseDuration(raw)
	return errParse == nil && window > 0
}

// AntigravitySafetyWarnings returns advisory diagnostics for an Antigravity
// deployment that is missing the recommended safety settings. Warnings are
// scoped to configs with Antigravity settings or Antigravity auth files so
// unrelated deployments remain quiet.
func AntigravitySafetyWarnings(cfg *Config, authDir string) []AntigravitySafetyWarning {
	if cfg == nil {
		return nil
	}
	credentialCount := countAntigravityCredentials(authDir)
	if !antigravityConfiguredInConfig(cfg) && credentialCount == 0 {
		return nil
	}
	warnings := make([]AntigravitySafetyWarning, 0, 6)
	if cfg.Antigravity.RequireInferenceVerification != nil && !*cfg.Antigravity.RequireInferenceVerification {
		warnings = append(warnings, AntigravitySafetyWarning{
			Code:    "antigravity_verification_gate_disabled",
			Field:   "oauth.providers.antigravity.require-inference-verification",
			Message: "require-inference-verification is explicitly disabled; Antigravity credentials may serve traffic before completing a real inference response",
		})
	}
	if !antigravityTOSPauseHasPositiveWindow(cfg.Antigravity.TOSPauseWindow) {
		warnings = append(warnings, AntigravitySafetyWarning{
			Code:    "antigravity_tos_pause_disabled",
			Field:   "oauth.providers.antigravity.tos-pause-window",
			Message: "tos-pause-window is not a positive duration; a TOS_VIOLATION will not pause the Antigravity pool",
		})
	} else {
		authDir = strings.TrimSpace(authDir)
		if authDir != "" {
			info, errStat := os.Stat(authDir)
			switch {
			case errStat == nil && !info.IsDir():
				warnings = append(warnings, AntigravitySafetyWarning{
					Code:    "antigravity_tos_pause_storage_unavailable",
					Field:   "oauth.auth-dir",
					Message: "tos-pause-window is enabled but the auth directory is not a directory; the TOS pause state cannot be persisted",
				})
			case errStat == nil && info.Mode().Perm()&0o200 == 0:
				warnings = append(warnings, AntigravitySafetyWarning{
					Code:    "antigravity_tos_pause_storage_unavailable",
					Field:   "oauth.auth-dir",
					Message: "tos-pause-window is enabled but the auth directory is not owner-writable; the TOS pause state cannot be persisted",
				})
			}
		}
	}
	if !cfg.AntigravitySkipRefreshOnTOSViolationEnabled() {
		warnings = append(warnings, AntigravitySafetyWarning{
			Code:    "antigravity_tos_refresh_suppression_disabled",
			Field:   "oauth.providers.antigravity.skip-refresh-on-tos-violation",
			Message: "skip-refresh-on-tos-violation is explicitly false; suspended Antigravity credentials may keep refreshing OAuth tokens",
		})
	}
	if cfg.Ingress.IsEnabled() && len(cfg.IngressPool()) == 0 && credentialCount > 1 {
		warnings = append(warnings, AntigravitySafetyWarning{
			Code:    "antigravity_ingress_pool_unset",
			Field:   "ingress.pool",
			Message: "ingress.pool is empty while multiple Antigravity credentials exist; restrict ingress.pool to pool accounts and exclude the local CLI login account",
		})
	}
	if !cfg.Routing.SessionAffinity {
		warnings = append(warnings, AntigravitySafetyWarning{
			Code:    "antigravity_session_affinity_disabled",
			Field:   "routing.session-affinity",
			Message: "routing.session-affinity is false; conversations without a trajectory identifier may not stay pinned to one account",
		})
	} else {
		ttl := time.Hour
		if rawTTL := strings.TrimSpace(cfg.Routing.SessionAffinityTTL); rawTTL != "" {
			if parsed, errParse := time.ParseDuration(rawTTL); errParse == nil && parsed > 0 {
				ttl = parsed
			}
		}
		if ttl < 24*time.Hour {
			warnings = append(warnings, AntigravitySafetyWarning{
				Code:    "antigravity_session_affinity_ttl_short",
				Field:   "routing.session-affinity-ttl",
				Message: "routing.session-affinity-ttl is shorter than the 24h trajectory ownership TTL; set 24h for consistent conversation continuity",
			})
		}
	}
	return warnings
}
