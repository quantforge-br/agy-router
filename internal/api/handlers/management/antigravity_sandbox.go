package management

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type antigravitySandboxProfile struct {
	AccountRef        string                     `json:"account_ref"`
	AccessToken       string                     `json:"access_token"`
	RefreshToken      string                     `json:"refresh_token,omitempty"`
	ExpiresAt         string                     `json:"expires_at,omitempty"`
	OAuthClient       string                     `json:"oauth_client"`
	ProjectID         string                     `json:"project_id,omitempty"`
	ProxyURL          string                     `json:"proxy_url,omitempty"`
	InferenceVerified bool                       `json:"inference_verified"`
	ClientProfile     *antigravity.ClientProfile `json:"client_profile,omitempty"`
}

type antigravitySandboxProfilesResponse struct {
	GeneratedAt string                      `json:"generated_at"`
	Profiles    []antigravitySandboxProfile `json:"profiles"`
}

var errAntigravitySandboxCredentialIneligible = errors.New("sandbox credential is not eligible")

type antigravitySandboxCredentialSyncRequest struct {
	AccountRef   string `json:"account_ref"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresAt    string `json:"expires_at"`
}

// ListAntigravitySandboxProfiles returns the eligible ingress-pool credential
// bundles used to seed isolated per-account agy sandboxes. The response is
// secret-bearing and must only be served over the authenticated management
// API with no caching.
func (h *Handler) ListAntigravitySandboxProfiles(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	pool := []string(nil)
	if h.cfg != nil {
		pool = h.cfg.IngressPool()
	}
	filterRef := strings.ToLower(strings.TrimSpace(c.Query("account_ref")))
	if filterRef != "" && !antigravity.ValidSandboxAccountRef(filterRef) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid account_ref"})
		return
	}
	profiles := make([]antigravitySandboxProfile, 0)
	for _, auth := range h.authManager.List() {
		if !antigravitySandboxEligible(auth, pool) {
			continue
		}
		profile, okProfile := antigravity.ProfileForMetadata(auth.Metadata)
		if !okProfile || profile.Validate() != nil {
			continue
		}
		accessToken := coreauth.AntigravityAccessToken(auth)
		if accessToken == "" {
			continue
		}
		accountRef := antigravity.SandboxAccountRef(auth.ID)
		if filterRef != "" && accountRef != filterRef {
			continue
		}
		entry := antigravitySandboxProfile{
			AccountRef:        accountRef,
			AccessToken:       accessToken,
			RefreshToken:      coreauth.AntigravityRefreshGrant(auth),
			ExpiresAt:         antigravitySandboxTokenExpiry(auth),
			OAuthClient:       strings.TrimSpace(profile.OAuthClient),
			ProjectID:         coreauth.AntigravityProjectID(auth),
			ProxyURL:          strings.TrimSpace(auth.ProxyURL),
			InferenceVerified: auth.InferenceVerified,
			ClientProfile:     &profile,
		}
		profiles = append(profiles, entry)
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, antigravitySandboxProfilesResponse{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Profiles:    profiles,
	})
}

// SyncAntigravitySandboxCredential persists refreshed sandbox tokens back to
// the matching router credential. Access-token updates never replace a newer
// router token; a non-empty refresh token is always adopted.
func (h *Handler) SyncAntigravitySandboxCredential(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	var req antigravitySandboxCredentialSyncRequest
	if errBind := c.ShouldBindJSON(&req); errBind != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	req.AccountRef = strings.ToLower(strings.TrimSpace(req.AccountRef))
	req.AccessToken = strings.TrimSpace(req.AccessToken)
	req.RefreshToken = strings.TrimSpace(req.RefreshToken)
	req.ExpiresAt = strings.TrimSpace(req.ExpiresAt)
	if !antigravity.ValidSandboxAccountRef(req.AccountRef) || req.AccessToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "account_ref and access_token are required"})
		return
	}
	expiry, errExpiry := parseAntigravitySandboxExpiry(req.ExpiresAt)
	if errExpiry != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "expires_at must be RFC3339"})
		return
	}
	var target *coreauth.Auth
	for _, auth := range h.authManager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		if antigravity.SandboxAccountRef(auth.ID) == req.AccountRef {
			target = auth
			break
		}
	}
	if target == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "sandbox credential not found"})
		return
	}
	if target.Disabled || coreauth.HasAntigravityTOSViolation(target) {
		c.JSON(http.StatusConflict, gin.H{"error": "sandbox credential is disabled"})
		return
	}
	pool := []string(nil)
	if h.cfg != nil {
		pool = h.cfg.IngressPool()
	}
	now := time.Now().UTC()
	updated, committed, errModify := h.authManager.Modify(c.Request.Context(), target.ID, target.RegistrationEpoch, func(current *coreauth.Auth) error {
		if current == nil {
			return fmt.Errorf("credential unavailable")
		}
		if !antigravitySandboxEligible(current, pool) {
			return errAntigravitySandboxCredentialIneligible
		}
		if current.Metadata == nil {
			current.Metadata = make(map[string]any)
		}
		if req.RefreshToken != "" {
			current.Metadata["refresh_token"] = req.RefreshToken
		}
		currentExpiry, hasCurrentExpiry := current.AccessTokenExpirationTime()
		if !hasCurrentExpiry || !currentExpiry.After(expiry) {
			current.Metadata["access_token"] = req.AccessToken
			current.Metadata["expired"] = expiry.UTC().Format(time.RFC3339)
			current.Metadata["timestamp"] = now.UnixMilli()
			remaining := int64(time.Until(expiry).Seconds())
			if remaining < 0 {
				remaining = 0
			}
			current.Metadata["expires_in"] = remaining
		}
		current.Metadata["type"] = "antigravity"
		current.UpdatedAt = now
		return nil
	})
	if errModify != nil {
		if errors.Is(errModify, errAntigravitySandboxCredentialIneligible) {
			c.JSON(http.StatusConflict, gin.H{"error": "sandbox credential is not eligible"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update sandbox credential"})
		return
	}
	if !committed || updated == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "sandbox credential not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "account_ref": req.AccountRef})
}

func antigravitySandboxEligible(auth *coreauth.Auth, pool []string) bool {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
		return false
	}
	if auth.Disabled || coreauth.HasAntigravityTOSViolation(auth) {
		return false
	}
	if len(pool) == 0 {
		return true
	}
	candidates := []string{auth.ID, auth.FileName}
	if auth.Attributes != nil {
		candidates = append(candidates, auth.Attributes["path"], auth.Attributes["email"])
	}
	for _, raw := range pool {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		for _, candidate := range candidates {
			if strings.ToLower(strings.TrimSpace(candidate)) == entry {
				return true
			}
		}
	}
	return false
}

func antigravitySandboxTokenExpiry(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if expiry, ok := auth.AccessTokenExpirationTime(); ok && !expiry.IsZero() {
		return expiry.UTC().Format(time.RFC3339Nano)
	}
	if auth.Metadata != nil {
		if raw, ok := auth.Metadata["expired"].(string); ok {
			if expiry, errParse := time.Parse(time.RFC3339, strings.TrimSpace(raw)); errParse == nil && !expiry.IsZero() {
				return expiry.UTC().Format(time.RFC3339Nano)
			}
		}
	}
	return ""
}

func parseAntigravitySandboxExpiry(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, fmt.Errorf("missing expiry")
	}
	expiry, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		expiry, err = time.Parse(time.RFC3339, raw)
	}
	if err != nil || expiry.IsZero() {
		return time.Time{}, fmt.Errorf("invalid expiry")
	}
	return expiry, nil
}
