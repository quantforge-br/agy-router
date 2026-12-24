package management

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/clienterror"
)

// BackfillAntigravityProfilesV8 assigns client_profile metadata to Antigravity
// accounts that lack it and returns the updated auth IDs.
func (h *Handler) BackfillAntigravityProfilesV8(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	count, ids, errBackfill := h.authManager.BackfillAntigravityProfiles(c.Request.Context())
	if errBackfill != nil && count == 0 {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errBackfill.Error()})
		return
	}
	response := gin.H{"status": "ok", "updated": count, "ids": ids}
	if errBackfill != nil {
		response["warning"] = errBackfill.Error()
	}
	c.JSON(http.StatusOK, response)
}

// MigrateAntigravityProfilesV8 moves the client_profile of the listed accounts
// to another approved CLI release while preserving their device identity.
func (h *Handler) MigrateAntigravityProfilesV8(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	var req struct {
		IDs        []string `json:"ids"`
		CLIVersion string   `json:"cli_version"`
	}
	if errBind := c.ShouldBindJSON(&req); errBind != nil {
		c.JSON(clienterror.HTTPStatusFromErrorOr(errBind, http.StatusBadRequest), gin.H{"error": "invalid request body"})
		return
	}
	if len(req.IDs) == 0 || strings.TrimSpace(req.CLIVersion) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ids and cli_version are required"})
		return
	}
	result := h.authManager.MigrateAntigravityProfiles(c.Request.Context(), req.IDs, req.CLIVersion)
	status := http.StatusOK
	if len(result.Failed) > 0 {
		status = http.StatusConflict
	}
	c.JSON(status, result)
}
