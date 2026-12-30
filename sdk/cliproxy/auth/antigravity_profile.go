package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

var errAntigravityProfileUnchanged = errors.New("antigravity profile unchanged")

// BackfillAntigravityProfiles assigns a stable unique client_profile to every
// file-backed Antigravity account that lacks a valid profile. Existing profiles
// are preserved; only a mismatched oauth_client variant is reconciled.
// It returns the number of updated accounts and their IDs.
func (m *Manager) BackfillAntigravityProfiles(ctx context.Context) (int, []string, error) {
	if m == nil {
		return 0, nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	auths := m.List()
	updatedIDs := make([]string, 0)
	var firstErr error
	for _, candidate := range auths {
		if candidate == nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(candidate.Provider), "antigravity") {
			continue
		}
		path := ""
		if candidate.Attributes != nil {
			path = strings.TrimSpace(candidate.Attributes[AttributePath])
		}
		if candidate.FileName == "" && path == "" {
			continue
		}
		updated, committed, errModify := m.Modify(ctx, candidate.ID, candidate.RegistrationEpoch, func(current *Auth) error {
			if current == nil {
				return errAntigravityProfileUnchanged
			}
			unified := antigravity.IsUnifiedOAuthMetadata(current.Metadata)
			if profile, ok := antigravity.ParseClientProfile(current.Metadata); ok && profile.Validate() == nil {
				if profileOAuthClientMatches(profile, unified) {
					return errAntigravityProfileUnchanged
				}
				if unified {
					profile.OAuthClient = antigravity.OAuthClientUnified
				} else {
					profile.OAuthClient = antigravity.OAuthClientConsumer
				}
				profile.UpdatedAt = now.Format(time.RFC3339)
				return setClientProfileMetadata(current, profile)
			}
			email, _ := current.Metadata["email"].(string)
			profile, errProfile := antigravity.NewClientProfile(current.ID, email, unified, now)
			if errProfile != nil {
				return errProfile
			}
			return setClientProfileMetadata(current, profile)
		})
		if errors.Is(errModify, errAntigravityProfileUnchanged) {
			continue
		}
		if errModify != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("reconcile antigravity profile %s: %w", candidate.ID, errModify)
			}
			continue
		}
		if committed && updated != nil {
			updatedIDs = append(updatedIDs, candidate.ID)
		}
	}
	return len(updatedIDs), updatedIDs, firstErr
}

// AntigravityProfileMigration reports the outcome of a profile release migration.
type AntigravityProfileMigration struct {
	Updated   []string          `json:"updated"`
	Unchanged []string          `json:"unchanged"`
	Failed    map[string]string `json:"failed"`
}

// MigrateAntigravityProfiles moves the client_profile of the given accounts to
// another approved CLI release, preserving each account's device identity. Only
// the listed accounts are touched, so a release can be rolled out gradually and
// rolled back by migrating to the previous version.
func (m *Manager) MigrateAntigravityProfiles(ctx context.Context, ids []string, version string) AntigravityProfileMigration {
	return m.MigrateAntigravityProfilesToPlatform(ctx, ids, version, "", "")
}

// MigrateAntigravityProfilesToPlatform moves the listed accounts to an
// approved release/platform tuple while preserving each account's installation
// identity. Empty osType/arch keep each profile's current platform.
func (m *Manager) MigrateAntigravityProfilesToPlatform(ctx context.Context, ids []string, version, osType, arch string) AntigravityProfileMigration {
	result := AntigravityProfileMigration{Updated: []string{}, Unchanged: []string{}, Failed: map[string]string{}}
	if m == nil {
		return result
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()
	version = strings.TrimSpace(version)
	osType = strings.TrimSpace(osType)
	arch = strings.TrimSpace(arch)
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		candidate, okAuth := m.GetByID(id)
		if !okAuth || candidate == nil || !strings.EqualFold(strings.TrimSpace(candidate.Provider), "antigravity") {
			result.Failed[id] = "antigravity account not found"
			continue
		}
		_, committed, errModify := m.Modify(ctx, candidate.ID, candidate.RegistrationEpoch, func(current *Auth) error {
			if current == nil {
				return errors.New("account no longer exists")
			}
			profile, okProfile := antigravity.ProfileForMetadata(current.Metadata)
			if !okProfile {
				return errors.New("account has no valid client_profile")
			}
			if profile.CLIVersion == version &&
				(osType == "" || strings.EqualFold(profile.OSType, osType)) &&
				(arch == "" || strings.EqualFold(profile.Arch, arch)) {
				return errAntigravityProfileUnchanged
			}
			migrated, errRelease := profile.WithPlatformRelease(version, osType, arch, now)
			if errRelease != nil {
				return errRelease
			}
			return setClientProfileMetadata(current, migrated)
		})
		switch {
		case errors.Is(errModify, errAntigravityProfileUnchanged):
			result.Unchanged = append(result.Unchanged, id)
		case errModify != nil:
			result.Failed[id] = errModify.Error()
		case !committed:
			result.Failed[id] = "account changed concurrently"
		default:
			result.Updated = append(result.Updated, id)
		}
	}
	return result
}

func profileOAuthClientMatches(profile antigravity.ClientProfile, unified bool) bool {
	if unified {
		return profile.OAuthClient == antigravity.OAuthClientUnified
	}
	return profile.OAuthClient == antigravity.OAuthClientConsumer || profile.OAuthClient == "legacy"
}

func setClientProfileMetadata(auth *Auth, profile antigravity.ClientProfile) error {
	if auth == nil {
		return fmt.Errorf("nil auth")
	}
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	encoded, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		return errMarshal
	}
	var asMap map[string]any
	if errUnmarshal := json.Unmarshal(encoded, &asMap); errUnmarshal != nil {
		return errUnmarshal
	}
	auth.Metadata["client_profile"] = asMap
	auth.UpdatedAt = time.Now().UTC()
	return nil
}

// EnsureControlPlaneSessionMetadata provides a stable per-client session key
// for control-plane ingress calls that carry no cascade/session identity.
func EnsureControlPlaneSessionMetadata(headers http.Header, metadata map[string]any) {
	if metadata == nil || headers == nil {
		return
	}
	if _, hasCanonical := metadata[cliproxyexecutor.CanonicalSessionIDMetadataKey]; hasCanonical {
		return
	}
	clientID := strings.TrimSpace(headers.Get("X-Agy-Client-Id"))
	if clientID != "" {
		metadata[cliproxyexecutor.CanonicalSessionIDMetadataKey] = "client:" + clientID
	}
}
