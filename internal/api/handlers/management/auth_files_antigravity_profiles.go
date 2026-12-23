package management

import (
	"net/http"

	"github.com/gin-gonic/gin"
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
