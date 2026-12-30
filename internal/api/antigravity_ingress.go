package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
	log "github.com/sirupsen/logrus"
)

const (
	nativeIngressMaxErrorBytes = 8 << 20
	// Official agy print and TUI modes do not gzip requests by default; runtime
	// env/config (router: antigravity.gzip-request-min-bytes) opts in. -1 keeps
	// the default wire behavior uncompressed until configured otherwise.
	nativeIngressDefaultGzipBytes      = -1
	nativeIngressAffinityTTL           = 2 * time.Hour
	nativeIngressTrajectoryAffinityTTL = 24 * time.Hour
	nativeIngressAffinityMaxEntries    = 4096
)

type nativeIngressAffinityEntry struct {
	authID    string
	expiresAt time.Time
}

// nativeIngressAffinityState carries short-lived routing continuity between
// auxiliary ingress RPCs (catalog/quota/ACL/analytics) and the account that
// served the related generation session. The authoritative session binding
// remains in the session-affinity selector; this map only supplies the
// preferred account when a request has no session identifier.
type nativeIngressAffinityState struct {
	mu      sync.Mutex
	clients map[string]nativeIngressAffinityEntry
}

// nativeIngressConcurrencyGate bounds simultaneous native ingress requests so
// raw, decoded and recompressed request bodies cannot exhaust the container.
// Excess requests wait in arrival order for a free slot.
type nativeIngressConcurrencyGate struct {
	mu      sync.Mutex
	limit   int
	active  int
	waiters []chan struct{}
}

// acquire takes a slot, waiting up to wait for one to become free. It reports
// whether the caller holds a slot and must release it.
func (g *nativeIngressConcurrencyGate) acquire(ctx context.Context, limit int, wait time.Duration) bool {
	ready := make(chan struct{})
	g.mu.Lock()
	g.limit = limit
	g.waiters = append(g.waiters, ready)
	g.grantLocked()
	g.mu.Unlock()

	select {
	case <-ready:
		return true
	default:
	}
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ready:
			return true
		case <-timer.C:
		case <-ctx.Done():
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if index := slices.Index(g.waiters, ready); index >= 0 {
		g.waiters = slices.Delete(g.waiters, index, index+1)
		return false
	}
	// A slot was granted while the wait was ending; the caller owns it.
	return true
}

func (g *nativeIngressConcurrencyGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	g.grantLocked()
}

// grantLocked hands free slots to the oldest waiters. The caller must hold mu.
func (g *nativeIngressConcurrencyGate) grantLocked() {
	for len(g.waiters) > 0 && g.active < g.limit {
		close(g.waiters[0])
		g.waiters = slices.Delete(g.waiters, 0, 1)
		g.active++
	}
}

func isAntigravityNativeIngressPath(path string) bool {
	return strings.HasPrefix(path, "/v1internal:") || strings.HasPrefix(path, "/v1alpha:")
}

func writeNativeError(c *gin.Context, status int, message string) {
	if c == nil {
		return
	}
	statusText := http.StatusText(status)
	switch status {
	case http.StatusUnauthorized:
		statusText = "UNAUTHENTICATED"
	case http.StatusForbidden:
		statusText = "PERMISSION_DENIED"
	case http.StatusTooManyRequests:
		statusText = "RESOURCE_EXHAUSTED"
	}
	c.Header("Content-Type", "application/json")
	c.JSON(status, gin.H{"error": gin.H{"code": status, "message": message, "status": statusText}})
}

func writeNativePacingError(c *gin.Context, message string, retryAfter time.Duration) {
	seconds := 1
	if retryAfter > 0 {
		seconds = int((retryAfter + time.Second - 1) / time.Second)
		if seconds < 1 {
			seconds = 1
		}
	}
	c.Header("Retry-After", fmt.Sprintf("%d", seconds))
	writeNativeError(c, http.StatusTooManyRequests, message)
}

func (s *Server) handleAntigravityNativeIngress(c *gin.Context) {
	if s == nil || c == nil || c.Request == nil || c.Request.URL == nil {
		return
	}
	c.Request = c.Request.WithContext(executor.WithAntigravityNativeIngress(c.Request.Context()))
	cfg := s.getConfig()
	if cfg == nil || !cfg.Ingress.IsEnabled() {
		writeNativeError(c, http.StatusNotFound, "native ingress disabled")
		return
	}
	authorized, errAuth := authorizeNativeIngress(c, cfg)
	if errAuth != nil {
		writeNativeError(c, http.StatusServiceUnavailable, "ingress credential configuration error")
		return
	}
	if !authorized {
		c.Header("WWW-Authenticate", "Bearer")
		writeNativeError(c, http.StatusUnauthorized, "invalid ingress credential")
		return
	}
	if c.Request.Method == http.MethodOptions {
		c.Status(http.StatusNoContent)
		return
	}
	if s.handlers == nil || s.handlers.AuthManager == nil {
		writeNativeError(c, http.StatusServiceUnavailable, "auth manager unavailable")
		return
	}
	if s.handlers.AuthManager.HomeEnabled() {
		writeNativeError(c, http.StatusServiceUnavailable, "native ingress unavailable while Home mode is enabled")
		return
	}
	if errPause := executor.AntigravityTOSPauseGuard(cfg); errPause != nil {
		status := nativeStatusFromError(errPause)
		if status == 0 {
			status = http.StatusServiceUnavailable
		}
		writeNativeError(c, status, errPause.Error())
		return
	}
	path := c.Request.URL.Path
	gate, limit := &s.nativeIngressGate, cfg.EffectiveIngressMaxConcurrent()
	if isNativeTelemetryPath(path) {
		gate, limit = &s.nativeIngressTelemetryGate, config.IngressTelemetryMaxConcurrent
	}
	queueWait := cfg.EffectiveIngressQueueWait()
	var admissionDeadline time.Time
	if queueWait > 0 {
		admissionDeadline = time.Now().Add(queueWait)
	}
	remainingWait := func() time.Duration {
		if queueWait <= 0 {
			return 0
		}
		remaining := time.Until(admissionDeadline)
		if remaining < 0 {
			return 0
		}
		return remaining
	}
	if !gate.acquire(c.Request.Context(), limit, remainingWait()) {
		if c.Request.Context().Err() != nil {
			return
		}
		log.Warnf("antigravity ingress: at capacity path=%s limit=%d", path, limit)
		c.Header("Retry-After", "1")
		writeNativeError(c, http.StatusServiceUnavailable, "native ingress at capacity")
		return
	}
	gateHeld := true
	releaseGate := func() {
		if gateHeld {
			gate.release()
			gateHeld = false
		}
	}
	acquireGate := func(wait time.Duration) bool {
		if gateHeld {
			return true
		}
		if !gate.acquire(c.Request.Context(), limit, wait) {
			return false
		}
		gateHeld = true
		return true
	}
	defer releaseGate()
	var releaseAccountSlot func()
	defer func() {
		if releaseAccountSlot != nil {
			releaseAccountSlot()
			releaseAccountSlot = nil
		}
	}()
	acquireAccountSlot := func(accountID string, allowGateRelease bool) (func(), time.Duration, error, func()) {
		maxConcurrentAccount := cfg.EffectiveIngressMaxConcurrentAccount()
		minInterval := cfg.EffectiveIngressMinInterval()
		release, retryAfter, errPace := s.nativeIngressAccountLimiter.acquire(
			c.Request.Context(), accountID, maxConcurrentAccount, minInterval, 0)
		if !errors.Is(errPace, errNativeIngressAccountPaced) {
			return release, retryAfter, errPace, nil
		}
		if !allowGateRelease {
			// A held first-owner claim must not wait for pacing: keeping the
			// gate would block unrelated accounts and releasing it can invert
			// lock order against ordinary pacing waiters. Let the caller
			// release the claim and fail over or surface 429 immediately.
			return release, retryAfter, errPace, nil
		}
		wait := remainingWait()
		if wait <= 0 {
			return release, retryAfter, errPace, nil
		}
		if !s.nativeIngressPacingWaitGate.acquire(c.Request.Context(), nativeIngressPacingWaitLimit, 0) {
			return release, retryAfter, errPace, nil
		}
		releaseGate()
		release, retryAfter, errPace = s.nativeIngressAccountLimiter.acquire(
			c.Request.Context(), accountID, maxConcurrentAccount, minInterval, remainingWait())
		if errPace != nil {
			return nil, retryAfter, errPace, s.nativeIngressPacingWaitGate.release
		}
		if !acquireGate(remainingWait()) {
			if release != nil {
				release()
			}
			s.nativeIngressPacingWaitGate.release()
			return nil, 0, errNativeIngressGateSaturated, nil
		}
		s.nativeIngressPacingWaitGate.release()
		return release, retryAfter, nil, nil
	}

	start := time.Now()
	body, errBody := readNativeIngressBody(c.Request, cfg.EffectiveIngressMaxBodyBytes())
	if errBody != nil {
		status := http.StatusBadRequest
		if errors.Is(errBody, errTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeNativeError(c, status, errBody.Error())
		return
	}
	model := extractNativeIngressModel(body)
	trajectoryID := extractNativeIngressTrajectoryID(body)
	pinAssertion := extractNativePinAssertion(c.Request.Header)
	clientID := strings.TrimSpace(c.GetHeader("X-Agy-Client-Id"))
	bodyHasSession := hasAntigravitySessionIdentity(body)
	headerHasSession := strings.TrimSpace(c.GetHeader("X-Session-ID")) != ""
	statelessControl := !bodyHasSession && !headerHasSession && strings.TrimSpace(trajectoryID) == ""
	selectionHeaders := c.Request.Header.Clone()
	if selectionHeaders == nil {
		selectionHeaders = make(http.Header)
	}
	manager := s.handlers.AuthManager
	pool := cfg.IngressPool()
	accountRef := strings.TrimSpace(c.GetHeader(antigravity.SandboxAccountRefHeader))
	pinnedAuth, errPinned := resolveNativeIngressPinnedAuth(manager, accountRef, pool)
	if errPinned != nil {
		status := nativeStatusFromError(errPinned)
		if status == 0 {
			status = http.StatusForbidden
		}
		writeNativeError(c, status, errPinned.Error())
		return
	}
	pinnedAuthID := ""
	if pinnedAuth != nil {
		pinnedAuthID = pinnedAuth.ID
	}
	clientBindingBound := clientID != "" && nativeIngressClientBindingBound(manager, clientID)
	if clientID != "" && strings.TrimSpace(selectionHeaders.Get("X-Session-ID")) == "" && statelessControl {
		selectionHeaders.Set("X-Session-ID", "client:"+clientID)
	}
	bodySessionBound := bodyHasSession && s.nativeIngressBodySessionBound(manager, selectionHeaders, body, model)
	var trajectoryOwnerAuthID string
	if strings.TrimSpace(trajectoryID) != "" {
		owner, errOwner := s.trajectoryStore().lookup(trajectoryID)
		if errOwner != nil {
			writeNativeError(c, http.StatusServiceUnavailable, errOwner.Error())
			return
		}
		trajectoryOwnerAuthID = owner
	}
	if pinnedAuthID != "" && trajectoryOwnerAuthID != "" && trajectoryOwnerAuthID != pinnedAuthID {
		writeNativeError(c, http.StatusConflict, "trajectory is pinned to a different Antigravity account than the selected sandbox")
		return
	}
	preferredAuthID := ""
	if trajectoryOwnerAuthID == "" {
		switch {
		case statelessControl:
			preferredAuthID = s.preferredNativeIngressClientAuth(clientID, clientBindingBound)
		case bodyHasSession:
			if !bodySessionBound {
				preferredAuthID = s.latestNativeIngressClientAuth(clientID)
			}
		case trajectoryID != "":
			preferredAuthID = s.latestNativeIngressClientAuth(clientID)
		}
	}
	affinityBound := trajectoryOwnerAuthID != "" || pinnedAuthID != "" || clientBindingBound || bodySessionBound || headerHasSession
	executor, okExec := manager.Executor("antigravity")
	if !okExec || executor == nil {
		writeNativeError(c, http.StatusServiceUnavailable, "antigravity executor unavailable")
		return
	}
	preparer, _ := executor.(coreauth.RequestAuthPreparer)

	selectionMetadata := map[string]any{}
	if statelessControl {
		selectionMetadata[cliproxyexecutor.AntigravityStatelessControlMetadataKey] = true
	}
	if pinnedAuthID != "" {
		selectionMetadata[cliproxyexecutor.PinnedAuthMetadataKey] = pinnedAuthID
	}
	opts := cliproxyexecutor.Options{
		Stream:          strings.HasSuffix(c.Request.URL.Path, ":streamGenerateContent") || c.Request.URL.Query().Get("alt") == "sse",
		Alt:             c.Request.URL.Query().Get("alt"),
		Headers:         selectionHeaders,
		OriginalRequest: body,
		SourceFormat:    sdktranslator.FormatAntigravity,
		Metadata:        selectionMetadata,
	}
	maxRetry := manager.MaxRetryCredentials()
	maxAttempts := maxRetry
	if strings.TrimSpace(trajectoryID) != "" && maxAttempts <= 0 {
		// Same-owner retries are bounded even when cross-credential retries are
		// unlimited; a trajectory never falls back to another account.
		maxAttempts = 2
	}
	tried := make(map[string]struct{})
	var lastResponse *nativeIngressAttempt
	var lastErr error
	var lastRetryAfter time.Duration
	type encodedNativeIngressBody struct {
		decoded  []byte
		encoded  []byte
		encoding string
	}
	var cachedProject string
	var cachedBody encodedNativeIngressBody
	hasCachedBody := false
	outboundBodyFor := func(selected *coreauth.Auth) ([]byte, []byte, string) {
		accountProject := nativeIngressAccountProject(manager, selected)
		if hasCachedBody && cachedProject == accountProject {
			return cachedBody.decoded, cachedBody.encoded, cachedBody.encoding
		}
		decoded := nativeIngressBodyForProject(path, body, accountProject)
		encoded, encoding := encodeNativeIngressBody(cfg, path, decoded)
		cachedProject = accountProject
		cachedBody = encodedNativeIngressBody{decoded: decoded, encoded: encoded, encoding: encoding}
		hasCachedBody = true
		return decoded, encoded, encoding
	}

selectionLoop:
	for attempt := 0; ; attempt++ {
		if maxAttempts > 0 && attempt >= maxAttempts {
			break
		}
		var selected *coreauth.Auth
		var pendingClaimRelease func()
		for {
			if strings.TrimSpace(trajectoryID) != "" && trajectoryOwnerAuthID == "" && pendingClaimRelease == nil {
				releaseClaim, errClaim := s.trajectoryStore().claimFirstOwner(c.Request.Context(), trajectoryID)
				if errClaim != nil {
					if c.Request.Context().Err() != nil {
						writeNativeError(c, http.StatusGatewayTimeout, "client disconnected")
					} else {
						writeNativeError(c, http.StatusServiceUnavailable, errClaim.Error())
					}
					return
				}
				pendingClaimRelease = releaseClaim
				owner, errOwner := s.trajectoryStore().lookup(trajectoryID)
				if errOwner != nil {
					pendingClaimRelease()
					pendingClaimRelease = nil
					writeNativeError(c, http.StatusServiceUnavailable, errOwner.Error())
					return
				}
				if owner != "" {
					if pinnedAuthID != "" && owner != pinnedAuthID {
						pendingClaimRelease()
						pendingClaimRelease = nil
						writeNativeError(c, http.StatusConflict, "trajectory is pinned to a different Antigravity account than the selected sandbox")
						return
					}
					trajectoryOwnerAuthID = owner
					pendingClaimRelease()
					pendingClaimRelease = nil
				}
			}
			var errSelect error
			requiredAuthID := trajectoryOwnerAuthID
			if requiredAuthID == "" {
				requiredAuthID = pinnedAuthID
			}
			selected, errSelect = s.selectNativeIngressAuth(c.Request.Context(), manager, model, opts, tried, pool, path, pinAssertion, preferredAuthID, requiredAuthID)
			if errSelect != nil {
				if pendingClaimRelease != nil {
					pendingClaimRelease()
					pendingClaimRelease = nil
				}
				if lastResponse != nil {
					writeNativeIngressAttempt(c, lastResponse)
					return
				}
				if lastErr != nil {
					status := nativeStatusFromError(lastErr)
					if status == 0 {
						status = http.StatusBadGateway
					}
					if status == http.StatusTooManyRequests && lastRetryAfter > 0 {
						writeNativePacingError(c, lastErr.Error(), lastRetryAfter)
					} else {
						writeNativeError(c, status, lastErr.Error())
					}
					return
				}
				status := http.StatusServiceUnavailable
				if authErr, ok := errSelect.(*coreauth.Error); ok && authErr.HTTPStatus >= 400 {
					status = authErr.HTTPStatus
				}
				writeNativeError(c, status, errSelect.Error())
				return
			}
			if selected == nil {
				if pendingClaimRelease != nil {
					pendingClaimRelease()
					pendingClaimRelease = nil
				}
				break selectionLoop
			}
			if pinnedAuthID != "" && selected.ID != pinnedAuthID {
				if pendingClaimRelease != nil {
					pendingClaimRelease()
					pendingClaimRelease = nil
				}
				writeNativeError(c, http.StatusConflict, "sandbox account selection did not match the pinned account")
				return
			}
			// Prepare authentication before reserving a new trajectory so a
			// pre-upstream preparation failure or cancellation does not pin the
			// trajectory to a candidate that never sent an upstream request.
			if preparer != nil && preparer.ShouldPrepareRequestAuth(selected) {
				authBeforePrepare := selected.Clone()
				prepared, errPrep := manager.PrepareRequestAuth(c.Request.Context(), preparer, selected)
				if errPrep != nil {
					if pendingClaimRelease != nil {
						pendingClaimRelease()
						pendingClaimRelease = nil
					}
					if c.Request.Context().Err() != nil {
						return
					}
					status := nativeStatusFromError(errPrep)
					if status == 0 {
						status = http.StatusBadGateway
					}
					prepErr := &coreauth.Error{HTTPStatus: status, Message: errPrep.Error()}
					if status == http.StatusBadGateway {
						prepErr.Code = coreauth.ErrorCodeTransientTransport
					}
					recordNativeIngressFailure(c.Request.Context(), manager, authBeforePrepare, model, opts, 0, prepErr)
					if strings.TrimSpace(trajectoryID) != "" {
						writeNativeError(c, status, errPrep.Error())
						return
					}
					tried[selected.ID] = struct{}{}
					lastErr = errPrep
					continue selectionLoop
				}
				if prepared != nil {
					if strings.TrimSpace(trajectoryID) != "" && prepared.ID != selected.ID {
						if pendingClaimRelease != nil {
							pendingClaimRelease()
							pendingClaimRelease = nil
						}
						writeNativeError(c, http.StatusConflict, nativeIngressTrajectoryUnavailableError(nil).Error())
						return
					}
					selected = prepared
				}
			}
			// Per-account admission pacing runs after selection and preparation
			// and before reserving a trajectory or contacting upstream.
			releaseSlot, retryAfter, errPace, releaseWait := acquireAccountSlot(selected.ID, pendingClaimRelease == nil)
			if errPace != nil {
				if pendingClaimRelease != nil {
					pendingClaimRelease()
					pendingClaimRelease = nil
				}
				if c.Request.Context().Err() != nil {
					if releaseWait != nil {
						releaseWait()
					}
					return
				}
				if errors.Is(errPace, errNativeIngressGateSaturated) {
					log.Warnf("antigravity ingress: at capacity while reacquiring global slot for pacing account path=%s limit=%d", path, limit)
					c.Header("Retry-After", "1")
					writeNativeError(c, http.StatusServiceUnavailable, "native ingress at capacity")
					return
				}
				pacedMessage := "antigravity account is rate-limited by ingress admission pacing"
				pacedErr := &coreauth.Error{
					Code:       "account_pacing",
					Message:    pacedMessage,
					HTTPStatus: http.StatusTooManyRequests,
				}
				if affinityBound {
					if releaseWait != nil {
						releaseWait()
					}
					writeNativePacingError(c, pacedMessage, retryAfter)
					return
				}
				// Unbound traffic may try another eligible account without
				// disturbing established conversation/client bindings.
				if !acquireGate(remainingWait()) {
					if releaseWait != nil {
						releaseWait()
					}
					if c.Request.Context().Err() != nil {
						return
					}
					log.Warnf("antigravity ingress: at capacity while reacquiring global slot before failover path=%s limit=%d", path, limit)
					c.Header("Retry-After", "1")
					writeNativeError(c, http.StatusServiceUnavailable, "native ingress at capacity")
					return
				}
				if releaseWait != nil {
					releaseWait()
				}
				tried[selected.ID] = struct{}{}
				lastErr = pacedErr
				lastRetryAfter = retryAfter
				continue selectionLoop
			}
			releaseAccountSlot = releaseSlot
			if strings.TrimSpace(trajectoryID) == "" {
				break
			}
			if c.Request.Context().Err() != nil {
				if pendingClaimRelease != nil {
					pendingClaimRelease()
					pendingClaimRelease = nil
				}
				writeNativeError(c, http.StatusGatewayTimeout, "client disconnected")
				return
			}
			owner, errReserve := s.trajectoryStore().reserve(trajectoryID, selected.ID)
			if pendingClaimRelease != nil {
				pendingClaimRelease()
				pendingClaimRelease = nil
			}
			if errReserve != nil {
				writeNativeError(c, http.StatusServiceUnavailable, errReserve.Error())
				return
			}
			trajectoryOwnerAuthID = owner
			if pinnedAuthID != "" && owner != pinnedAuthID {
				writeNativeError(c, http.StatusConflict, "trajectory is pinned to a different Antigravity account than the selected sandbox")
				return
			}
			if owner == selected.ID {
				break
			}
			// Another request or process won the first-owner race. Discard
			// this candidate and select the actual owner before any upstream
			// contact for this trajectory.
			if releaseAccountSlot != nil {
				releaseAccountSlot()
				releaseAccountSlot = nil
			}
			tried[selected.ID] = struct{}{}
			if _, alreadyTried := tried[owner]; alreadyTried {
				writeNativeError(c, http.StatusConflict, nativeIngressTrajectoryUnavailableError(nil).Error())
				return
			}
		}
		tried[selected.ID] = struct{}{}
		s.rememberNativeIngressClientAffinity(clientID, selected.ID)

		alreadyRefreshed := false
		for {
			attemptDecodedBody, attemptOutboundBody, attemptContentEncoding := outboundBodyFor(selected)
			attemptResp, retryAuth, errAttempt := s.executeNativeIngressAttempt(c, cfg, manager, executor, selected, model, opts, attemptDecodedBody, attemptOutboundBody, attemptContentEncoding, alreadyRefreshed)
			if errAttempt != nil {
				if c.Request.Context().Err() != nil {
					writeNativeError(c, http.StatusGatewayTimeout, "client disconnected")
					return
				}
				if releaseAccountSlot != nil {
					releaseAccountSlot()
					releaseAccountSlot = nil
				}
				lastErr = errAttempt
				if strings.TrimSpace(trajectoryID) != "" && trajectoryOwnerAuthID != "" {
					delete(tried, trajectoryOwnerAuthID)
				}
				break
			}
			if retryAuth != nil {
				if strings.TrimSpace(trajectoryID) != "" && retryAuth.ID != trajectoryOwnerAuthID {
					writeNativeError(c, http.StatusConflict, nativeIngressTrajectoryUnavailableError(nil).Error())
					return
				}
				if pinnedAuthID != "" && retryAuth.ID != pinnedAuthID {
					writeNativeError(c, http.StatusConflict, "sandbox account cannot fail over to another Antigravity account")
					return
				}
				if retryAuth.ID != selected.ID {
					if releaseAccountSlot != nil {
						releaseAccountSlot()
						releaseAccountSlot = nil
					}
					newRelease, retryAfter, errPace, releaseWait := acquireAccountSlot(retryAuth.ID, true)
					if errPace != nil {
						if releaseWait != nil {
							releaseWait()
						}
						if c.Request.Context().Err() != nil {
							return
						}
						if errors.Is(errPace, errNativeIngressGateSaturated) {
							log.Warnf("antigravity ingress: at capacity while reacquiring global slot for retry account path=%s limit=%d", path, limit)
							c.Header("Retry-After", "1")
							writeNativeError(c, http.StatusServiceUnavailable, "native ingress at capacity")
							return
						}
						writeNativePacingError(c, "antigravity account is rate-limited by ingress admission pacing", retryAfter)
						return
					}
					releaseAccountSlot = newRelease
				}
				selected = retryAuth
				s.rememberNativeIngressClientAffinity(clientID, selected.ID)
				alreadyRefreshed = true
				continue
			}
			if attemptResp.retry {
				attemptResp.accountID = selected.ID
				if profile, okProfile := antigravity.ProfileForMetadata(latestAuthSnapshot(manager, selected).Metadata); okProfile {
					attemptResp.profileID = profile.ProfileID
				}
				if attemptResp.status > 0 {
					lastResponse = attemptResp
				}
				lastErr = attemptResp.err
				if strings.TrimSpace(trajectoryID) != "" && trajectoryOwnerAuthID != "" {
					delete(tried, trajectoryOwnerAuthID)
				}
				if releaseAccountSlot != nil {
					releaseAccountSlot()
					releaseAccountSlot = nil
				}
				break
			}
			attemptResp.accountID = selected.ID
			if profile, okProfile := antigravity.ProfileForMetadata(latestAuthSnapshot(manager, selected).Metadata); okProfile {
				attemptResp.profileID = profile.ProfileID
			}
			if trajectoryID != "" && attemptResp.status >= http.StatusOK && attemptResp.status < http.StatusMultipleChoices {
				if errTouch := s.trajectoryStore().touch(trajectoryID, selected.ID); errTouch != nil {
					log.Warnf("antigravity ingress: refresh trajectory ownership error: %v", errTouch)
				}
			}
			if attemptResp.stream != nil {
				defer func() { _ = attemptResp.stream.Close() }()
			}
			outcome := writeNativeIngressAttempt(c, attemptResp)
			if outcome.upstreamErr != nil {
				if attemptResp.resultAuth != nil && c.Request.Context().Err() == nil {
					recordNativeIngressFailure(c.Request.Context(), manager, attemptResp.resultAuth, model, opts, attemptResp.executionSeq, &coreauth.Error{
						Code:       coreauth.ErrorCodeStreamTruncated,
						HTTPStatus: http.StatusBadGateway,
						Message:    "antigravity ingress: response stream interrupted",
					})
				}
				log.Debugf("antigravity ingress: response stream interrupted path=%s model=%s auth=%s err=%v", path, model, selected.ID, outcome.upstreamErr)
				panic(http.ErrAbortHandler)
			}
			if outcome.clientErr != nil {
				log.Debugf("antigravity ingress: client write failed path=%s model=%s auth=%s err=%v", path, model, selected.ID, outcome.clientErr)
				return
			}
			if attemptResp.recordSuccess && attemptResp.resultAuth != nil && c.Request.Context().Err() == nil {
				recordNativeIngressSuccess(c.Request.Context(), manager, attemptResp.resultAuth, model, opts, attemptResp.startedAt, attemptResp.executionSeq, isNativeGenerationPath(path))
			}
			log.Debugf("antigravity ingress: path=%s model=%s auth=%s status=%d duration_ms=%d bytes=%d sse=%v",
				c.Request.URL.Path, model, selected.ID, attemptResp.status, time.Since(start).Milliseconds(), attemptResp.written, attemptResp.sse)
			return
		}
	}

	if lastResponse != nil {
		writeNativeIngressAttempt(c, lastResponse)
		return
	}
	if lastErr != nil {
		status := nativeStatusFromError(lastErr)
		if status == 0 {
			status = http.StatusBadGateway
		}
		if status == http.StatusTooManyRequests && lastRetryAfter > 0 {
			writeNativePacingError(c, lastErr.Error(), lastRetryAfter)
		} else {
			writeNativeError(c, status, lastErr.Error())
		}
		return
	}
	writeNativeError(c, http.StatusServiceUnavailable, "no eligible antigravity account")
}

func authorizeNativeIngress(c *gin.Context, cfg *config.Config) (bool, error) {
	headerName := cfg.EffectiveIngressHeader()
	util.RegisterSensitiveHeaderName(headerName)
	key, err := cfg.EffectiveIngressKey()
	if err != nil {
		return false, err
	}
	if key == "" {
		return false, nil
	}
	provided := strings.TrimSpace(c.GetHeader(headerName))
	if strings.EqualFold(headerName, "Authorization") {
		if token, ok := strings.CutPrefix(provided, "Bearer "); ok {
			provided = strings.TrimSpace(token)
		} else if token, ok := strings.CutPrefix(provided, "bearer "); ok {
			provided = strings.TrimSpace(token)
		}
	}
	if provided == "" {
		return false, nil
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(key)) == 1, nil
}

var errTooLarge = errors.New("request body exceeds native ingress limit")

func readNativeIngressBody(req *http.Request, maxBytes int64) ([]byte, error) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = config.DefaultIngressMaxBodyBytes
	}
	raw, errRead := io.ReadAll(io.LimitReader(req.Body, maxBytes+1))
	if errRead != nil {
		var maxErr *http.MaxBytesError
		if errors.As(errRead, &maxErr) || errors.Is(errRead, errTooLarge) {
			return nil, errTooLarge
		}
		return nil, fmt.Errorf("read request body: %w", errRead)
	}
	if int64(len(raw)) > maxBytes {
		return nil, errTooLarge
	}
	encoding := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Encoding")))
	switch encoding {
	case "", "identity":
		return raw, nil
	case "gzip":
		reader, errGzip := gzip.NewReader(bytes.NewReader(raw))
		if errGzip != nil {
			return nil, fmt.Errorf("decode gzip request: %w", errGzip)
		}
		defer func() { _ = reader.Close() }()
		decoded, errDecode := io.ReadAll(io.LimitReader(reader, maxBytes+1))
		if errDecode != nil {
			return nil, fmt.Errorf("decode gzip request: %w", errDecode)
		}
		if int64(len(decoded)) > maxBytes {
			return nil, errTooLarge
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q", encoding)
	}
}

func extractNativeIngressModel(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	root := util.ParseGJSONBytesNoCopy(body)
	if !root.IsObject() {
		return ""
	}
	if model := strings.TrimSpace(root.Get("model").String()); model != "" {
		return model
	}
	if model := strings.TrimSpace(root.Get("request.model").String()); model != "" {
		return model
	}
	return ""
}

func extractNativeIngressTrajectoryID(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	root := util.ParseGJSONBytesNoCopy(body)
	if !root.IsObject() {
		return ""
	}
	for _, path := range []string{
		"request.labels.trajectory_id",
		"labels.trajectory_id",
		"trajectoryId",
		"trajectory_id",
		"request.trajectoryId",
		"request.trajectory_id",
		"trajectory.trajectoryId",
		"trajectory.trajectory_id",
		"trajectory.id",
		"metadata.trajectoryId",
		"metadata.trajectory_id",
	} {
		if value := strings.TrimSpace(root.Get(path).String()); value != "" {
			return value
		}
	}
	return ""
}

func nativeIngressAccountProject(manager *coreauth.Manager, auth *coreauth.Auth) string {
	latest := latestAuthSnapshot(manager, auth)
	if latest == nil || latest.Metadata == nil {
		return ""
	}
	project, _ := latest.Metadata["project_id"].(string)
	project = strings.TrimSpace(project)
	if project == "" || antigravity.IsLocalAntigravityProjectID(project) {
		return ""
	}
	return project
}

// nativeIngressBodyForProject rewrites only the top-level project string when
// the selected account's project differs. Every other byte is preserved; when
// no rewrite is needed the original body slice is returned unchanged.
func nativeIngressBodyForProject(path string, body []byte, accountProject string) []byte {
	accountProject = strings.TrimSpace(accountProject)
	if accountProject == "" || len(body) == 0 || !strings.HasPrefix(path, "/v1internal:") || !ojson.ValidBytes(body) {
		return body
	}
	current := ojson.GetBytesNoCopy(body, "project")
	if !current.Exists() || current.Type != ojson.String {
		return body
	}
	if strings.TrimSpace(current.String()) == accountProject {
		return body
	}
	doc := ojson.NewDoc(body)
	if errSet := doc.Set("project", accountProject); errSet != nil {
		return body
	}
	return doc.Bytes()
}

func hasAntigravitySessionIdentity(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	root := util.ParseGJSONBytesNoCopy(body)
	if !root.IsObject() {
		return false
	}
	for _, path := range []string{
		"request.labels.cascade_id", "labels.cascade_id",
		"request.labels.root_cascade_id", "labels.root_cascade_id",
		"request.sessionId", "sessionId", "session_id",
	} {
		if strings.TrimSpace(root.Get(path).String()) != "" {
			return true
		}
	}
	return false
}

type nativePinAssertion struct {
	Version string
	CL      string
	SHA256  string
	Present bool
}

func extractNativePinAssertion(headers http.Header) nativePinAssertion {
	if headers == nil {
		return nativePinAssertion{}
	}
	assertion := nativePinAssertion{
		Version: strings.TrimSpace(headers.Get("X-Agy-CLI-Version")),
		CL:      strings.TrimSpace(headers.Get("X-Agy-CLI-Cl")),
		SHA256:  strings.TrimSpace(headers.Get("X-Agy-Pin-SHA256")),
	}
	assertion.Present = assertion.Version != "" || assertion.CL != "" || assertion.SHA256 != ""
	return assertion
}

func nativeIngressClientBindingBound(manager *coreauth.Manager, clientID string) bool {
	clientID = strings.TrimSpace(clientID)
	if manager == nil || clientID == "" {
		return false
	}
	headers := make(http.Header, 1)
	headers.Set("X-Session-ID", "client:"+clientID)
	sessionID := coreauth.CanonicalSessionID(headers, nil, nil)
	if sessionID == "" {
		return false
	}
	_, status := manager.LookupSessionAffinity("antigravity", "client-binding-probe", sessionID)
	return status == "bound"
}

func (s *Server) rememberNativeIngressClientAffinity(clientID, authID string) {
	clientID = strings.TrimSpace(clientID)
	authID = strings.TrimSpace(authID)
	if s == nil || authID == "" || clientID == "" {
		return
	}
	now := time.Now()
	entry := nativeIngressAffinityEntry{authID: authID, expiresAt: now.Add(nativeIngressAffinityTTL)}
	s.nativeIngressAffinity.mu.Lock()
	defer s.nativeIngressAffinity.mu.Unlock()
	store := func(entries *map[string]nativeIngressAffinityEntry, key string) {
		if key == "" {
			return
		}
		if *entries == nil {
			*entries = make(map[string]nativeIngressAffinityEntry)
		}
		for existingKey, existing := range *entries {
			if !now.Before(existing.expiresAt) {
				delete(*entries, existingKey)
			}
		}
		for len(*entries) >= nativeIngressAffinityMaxEntries {
			for existingKey := range *entries {
				delete(*entries, existingKey)
				break
			}
		}
		(*entries)[key] = entry
	}
	store(&s.nativeIngressAffinity.clients, clientID)
}

func (s *Server) lookupNativeIngressAffinity(entries map[string]nativeIngressAffinityEntry, key string) string {
	if len(entries) == 0 {
		return ""
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	entry, ok := entries[key]
	if !ok {
		return ""
	}
	if !time.Now().Before(entry.expiresAt) {
		delete(entries, key)
		return ""
	}
	return entry.authID
}

func (s *Server) preferredNativeIngressClientAuth(clientID string, clientBindingBound bool) string {
	if s == nil || clientBindingBound || strings.TrimSpace(clientID) == "" {
		return ""
	}
	return s.latestNativeIngressClientAuth(clientID)
}

func (s *Server) latestNativeIngressClientAuth(clientID string) string {
	if s == nil || strings.TrimSpace(clientID) == "" {
		return ""
	}
	s.nativeIngressAffinity.mu.Lock()
	defer s.nativeIngressAffinity.mu.Unlock()
	return s.lookupNativeIngressAffinity(s.nativeIngressAffinity.clients, clientID)
}

// nativeIngressBodySessionBound reports whether any session identity carried by
// the request body (cascade/session IDs and their aliases) already has an
// affinity binding. New conversations may prefer the client's last account,
// while established conversations must resolve through their own binding.
func (s *Server) nativeIngressBodySessionBound(manager *coreauth.Manager, headers http.Header, body []byte, model string) bool {
	if manager == nil || len(body) == 0 {
		return false
	}
	info, ok := cliproxysession.ExtractSessionInfo(headers, body, nil)
	if !ok {
		return false
	}
	probeModel := strings.TrimSpace(model)
	if probeModel == "" {
		probeModel = "session-binding-probe"
	}
	candidates := make([]string, 0, 2+len(info.AliasSessionIDs))
	candidates = append(candidates, info.SessionID, info.ParentSessionID)
	candidates = append(candidates, info.AliasSessionIDs...)
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		if _, status := manager.LookupSessionAffinity("antigravity", probeModel, candidate); status == "bound" {
			return true
		}
	}
	return false
}

func nativeIngressPreferAuthTried(manager *coreauth.Manager, tried map[string]struct{}, preferredAuthID string) map[string]struct{} {
	preferredAuthID = strings.TrimSpace(preferredAuthID)
	if manager == nil || preferredAuthID == "" {
		return nil
	}
	if _, alreadyTried := tried[preferredAuthID]; alreadyTried {
		return nil
	}
	preferTried := make(map[string]struct{}, len(tried)+16)
	for authID := range tried {
		preferTried[authID] = struct{}{}
	}
	found := false
	for _, auth := range manager.List() {
		if auth == nil {
			continue
		}
		if auth.ID == preferredAuthID {
			found = true
			continue
		}
		preferTried[auth.ID] = struct{}{}
	}
	if !found {
		return nil
	}
	return preferTried
}

func nativeIngressTrajectoryUnavailableError(cause error) *coreauth.Error {
	message := "trajectory is pinned to an Antigravity credential that is unavailable; start a new conversation"
	if cause != nil && strings.TrimSpace(cause.Error()) != "" {
		message += ": " + cause.Error()
	}
	return &coreauth.Error{
		Code:       "trajectory_auth_unavailable",
		Message:    message,
		HTTPStatus: http.StatusConflict,
	}
}

func nativeIngressRequiredAuthTried(manager *coreauth.Manager, tried map[string]struct{}, requiredAuthID string) (map[string]struct{}, bool) {
	requiredAuthID = strings.TrimSpace(requiredAuthID)
	if manager == nil || requiredAuthID == "" {
		return nil, false
	}
	if _, alreadyTried := tried[requiredAuthID]; alreadyTried {
		return nil, false
	}
	requiredTried := make(map[string]struct{}, len(tried)+16)
	for authID := range tried {
		requiredTried[authID] = struct{}{}
	}
	found := false
	for _, auth := range manager.List() {
		if auth == nil {
			continue
		}
		if auth.ID == requiredAuthID {
			found = true
			continue
		}
		requiredTried[auth.ID] = struct{}{}
	}
	if !found {
		return nil, false
	}
	return requiredTried, true
}

func resolveNativeIngressPinnedAuth(manager *coreauth.Manager, accountRef string, pool []string) (*coreauth.Auth, error) {
	accountRef = strings.ToLower(strings.TrimSpace(accountRef))
	if accountRef == "" {
		return nil, nil
	}
	if !antigravity.ValidSandboxAccountRef(accountRef) {
		return nil, &coreauth.Error{
			Code:       "invalid_sandbox_account_ref",
			Message:    "invalid " + antigravity.SandboxAccountRefHeader,
			HTTPStatus: http.StatusBadRequest,
		}
	}
	if manager == nil {
		return nil, &coreauth.Error{Code: "auth_not_found", Message: "sandbox account not found in ingress pool", HTTPStatus: http.StatusForbidden}
	}
	var allowed map[string]struct{}
	if len(pool) > 0 {
		allowed = make(map[string]struct{}, len(pool))
		for _, entry := range pool {
			if trimmed := strings.ToLower(strings.TrimSpace(entry)); trimmed != "" {
				allowed[trimmed] = struct{}{}
			}
		}
	}
	for _, auth := range manager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		if antigravity.SandboxAccountRef(auth.ID) != accountRef {
			continue
		}
		if auth.Disabled || coreauth.HasAntigravityTOSViolation(auth) {
			return nil, &coreauth.Error{Code: "auth_not_found", Message: "sandbox account is disabled", HTTPStatus: http.StatusForbidden}
		}
		if len(allowed) > 0 && !nativeAuthInPool(auth, allowed) {
			return nil, &coreauth.Error{Code: "auth_not_found", Message: "sandbox account is not in the ingress pool", HTTPStatus: http.StatusForbidden}
		}
		return auth, nil
	}
	return nil, &coreauth.Error{Code: "auth_not_found", Message: "sandbox account not found in ingress pool", HTTPStatus: http.StatusForbidden}
}

func (s *Server) selectNativeIngressAuth(ctx context.Context, manager *coreauth.Manager, model string, opts cliproxyexecutor.Options, tried map[string]struct{}, pool []string, path string, assertion nativePinAssertion, preferredAuthID string, requiredAuthID string) (*coreauth.Auth, error) {
	if requiredAuthID = strings.TrimSpace(requiredAuthID); requiredAuthID != "" {
		requiredTried, ok := nativeIngressRequiredAuthTried(manager, tried, requiredAuthID)
		if !ok {
			return nil, nativeIngressTrajectoryUnavailableError(nil)
		}
		selected, errSelect := s.pickNativeIngressAuth(ctx, manager, model, opts, requiredTried, pool, path, assertion)
		if errSelect != nil {
			return nil, nativeIngressTrajectoryUnavailableError(errSelect)
		}
		if selected == nil {
			return nil, nativeIngressTrajectoryUnavailableError(nil)
		}
		return selected, nil
	}
	if preferTried := nativeIngressPreferAuthTried(manager, tried, preferredAuthID); preferTried != nil {
		if selected, errSelect := s.pickNativeIngressAuth(ctx, manager, model, opts, preferTried, pool, path, assertion); errSelect == nil && selected != nil {
			return selected, nil
		}
	}
	return s.pickNativeIngressAuth(ctx, manager, model, opts, tried, pool, path, assertion)
}

func (s *Server) pickNativeIngressAuth(ctx context.Context, manager *coreauth.Manager, model string, opts cliproxyexecutor.Options, tried map[string]struct{}, pool []string, path string, assertion nativePinAssertion) (*coreauth.Auth, error) {
	var allowed map[string]struct{}
	if len(pool) > 0 {
		allowed = make(map[string]struct{}, len(pool))
		for _, entry := range pool {
			allowed[strings.ToLower(strings.TrimSpace(entry))] = struct{}{}
		}
	}
	var lastErr error
	fallbackMode := false
	for {
		selectionModel := model
		if fallbackMode {
			selectionModel = ""
		}
		selected, errSelect := manager.SelectAuthExcluding(ctx, "antigravity", selectionModel, opts, tried)
		if errSelect != nil && model != "" && isNativeAuthNotFound(errSelect) && !fallbackMode {
			// The native ingress must not depend on local model-catalog
			// registration; when the requested model is not yet published for
			// any account, fall back to ordinary credential selection once and
			// let the upstream model check/failover decide.
			fallbackMode = true
			continue
		}
		if errSelect != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errSelect
		}
		if selected == nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, nil
		}
		if len(allowed) > 0 && !nativeAuthInPool(selected, allowed) {
			tried[selected.ID] = struct{}{}
			lastErr = &coreauth.Error{Code: "auth_not_found", Message: "no eligible credential in ingress pool", HTTPStatus: http.StatusServiceUnavailable}
			continue
		}
		if errEligible := nativeIngressEligibility(manager, selected, path, assertion); errEligible != nil {
			tried[selected.ID] = struct{}{}
			lastErr = errEligible
			continue
		}
		if fallbackMode && !nativeIngressAccountCatalogAllows(ctx, manager, selected, model) {
			tried[selected.ID] = struct{}{}
			lastErr = &coreauth.Error{
				Code:       "model_not_available",
				Message:    fmt.Sprintf("model %s is not available in antigravity account %s catalog", model, selected.ID),
				HTTPStatus: http.StatusNotFound,
			}
			continue
		}
		return selected, nil
	}
}

// nativeIngressAccountCatalogAllows enforces per-account catalog isolation when
// selection falls back to model-less credential choice. Accounts with a
// verified catalog snapshot must actually advertise the requested model; accounts
// whose catalog has not been verified yet remain eligible so the upstream model
// check can decide.
func nativeIngressAccountCatalogAllows(ctx context.Context, manager *coreauth.Manager, selected *coreauth.Auth, model string) bool {
	model = strings.TrimSpace(model)
	if manager == nil || selected == nil || model == "" {
		return true
	}
	if _, verified := manager.LookupAntigravityModelCapabilities(ctx, selected); !verified {
		return true
	}
	target := nativeIngressCanonicalModelID(model)
	if target == "" {
		return true
	}
	published := registry.GetGlobalRegistry().GetModelsForClient(selected.ID)
	if len(published) == 0 {
		return false
	}
	for _, info := range published {
		if info == nil {
			continue
		}
		id := strings.TrimSpace(info.ID)
		if selected.Prefix != "" {
			if trimmed, ok := strings.CutPrefix(id, selected.Prefix+"/"); ok {
				id = trimmed
			}
		}
		if nativeIngressCanonicalModelID(id) == target {
			return true
		}
	}
	return false
}

func nativeIngressCanonicalModelID(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	if parsed := thinking.ParseSuffix(model); parsed.HasSuffix && strings.TrimSpace(parsed.ModelName) != "" {
		model = parsed.ModelName
	}
	return strings.ToLower(strings.TrimSpace(model))
}

func nativeIngressEligibility(manager *coreauth.Manager, selected *coreauth.Auth, path string, assertion nativePinAssertion) error {
	if selected == nil {
		return &coreauth.Error{Code: "auth_not_found", Message: "no eligible antigravity account", HTTPStatus: http.StatusServiceUnavailable}
	}
	latest := latestAuthSnapshot(manager, selected)
	if latest == nil {
		latest = selected
	}
	profile, okProfile := antigravity.ProfileForMetadata(latest.Metadata)
	if !okProfile {
		return &coreauth.Error{
			Code:       "invalid_client_profile",
			Message:    fmt.Sprintf("antigravity account %s has no valid client_profile", latest.ID),
			HTTPStatus: http.StatusConflict,
		}
	}
	if assertion.Present {
		if assertion.Version != "" && profile.CLIVersion != assertion.Version {
			return nativePinMismatchError(profile, assertion)
		}
		if assertion.CL != "" && profile.CL != assertion.CL {
			return nativePinMismatchError(profile, assertion)
		}
		if assertion.SHA256 != "" && !strings.EqualFold(profile.PinnedReleaseSHA256, assertion.SHA256) {
			return nativePinMismatchError(profile, assertion)
		}
	}
	if _, errBase := nativeBaseURLForAuth(latest, path); errBase != nil {
		return &coreauth.Error{
			Code:       "invalid_base_url",
			Message:    fmt.Sprintf("antigravity account %s: %v", latest.ID, errBase),
			HTTPStatus: http.StatusBadGateway,
		}
	}
	return nil
}

func nativePinMismatchError(profile antigravity.ClientProfile, assertion nativePinAssertion) error {
	return &coreauth.Error{
		Code: "pin_mismatch",
		Message: fmt.Sprintf("ingress pin mismatch: router profile %s/%s/%s does not match shim %s/%s/%s",
			profile.CLIVersion, profile.CL, profile.PinnedReleaseSHA256,
			assertion.Version, assertion.CL, assertion.SHA256),
		HTTPStatus: http.StatusConflict,
	}
}

func isNativeAuthNotFound(err error) bool {
	if err == nil {
		return false
	}
	var authErr *coreauth.Error
	if errors.As(err, &authErr) && authErr != nil {
		return authErr.Code == "auth_not_found"
	}
	return strings.Contains(strings.ToLower(err.Error()), "auth_not_found")
}

func nativeAuthInPool(auth *coreauth.Auth, allowed map[string]struct{}) bool {
	if auth == nil {
		return false
	}
	candidates := []string{auth.ID, auth.FileName}
	if auth.Attributes != nil {
		candidates = append(candidates, auth.Attributes["path"], auth.Attributes["email"])
	}
	for _, candidate := range candidates {
		trimmed := strings.ToLower(strings.TrimSpace(candidate))
		if trimmed == "" {
			continue
		}
		if _, ok := allowed[trimmed]; ok {
			return true
		}
		if base := strings.ToLower(strings.TrimSpace(auth.FileName)); base != "" {
			if _, ok := allowed[base]; ok {
				return true
			}
		}
	}
	return false
}

type nativeIngressAttempt struct {
	status        int
	headers       http.Header
	body          []byte
	stream        io.ReadCloser
	retry         bool
	err           error
	accountID     string
	profileID     string
	sse           bool
	written       int64
	resultAuth    *coreauth.Auth
	startedAt     time.Time
	executionSeq  uint64
	recordSuccess bool
}

type nativeIngressStatusError struct {
	status int
	err    error
}

func (e *nativeIngressStatusError) Error() string {
	if e == nil || e.err == nil {
		return "antigravity ingress transport error"
	}
	return e.err.Error()
}

func (e *nativeIngressStatusError) StatusCode() int {
	if e == nil {
		return 0
	}
	return e.status
}

func (e *nativeIngressStatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

type nativeWriteOutcome struct {
	written     int64
	completed   bool
	upstreamErr error
	clientErr   error
}

// isNativeTelemetryPath matches reporting methods such as recordTrajectoryAnalytics.
func isNativeTelemetryPath(path string) bool {
	return strings.Contains(path, ":record")
}

func isNativeGenerationPath(path string) bool {
	return strings.HasSuffix(path, ":generateContent") || strings.HasSuffix(path, ":streamGenerateContent")
}

func nativeStatusFromError(err error) int {
	if err == nil {
		return 0
	}
	type statusCoder interface{ StatusCode() int }
	var coder statusCoder
	if errors.As(err, &coder) && coder != nil {
		return coder.StatusCode()
	}
	var authErr *coreauth.Error
	if errors.As(err, &authErr) && authErr != nil {
		return authErr.HTTPStatus
	}
	return 0
}

func latestAuthSnapshot(manager *coreauth.Manager, current *coreauth.Auth) *coreauth.Auth {
	if manager != nil && current != nil {
		if latest, ok := manager.GetByID(current.ID); ok && latest != nil {
			return latest
		}
	}
	return current
}

func nativeBaseURLForAuth(a *coreauth.Auth, path string) (string, error) {
	base := ""
	if a != nil {
		if a.Attributes != nil {
			base = strings.TrimSpace(a.Attributes["base_url"])
			if base == "" {
				base = strings.TrimSpace(a.Attributes["baseUrl"])
			}
		}
		if base == "" && a.Metadata != nil {
			for _, key := range []string{"base_url", "baseUrl", "api_base_url"} {
				if value, ok := a.Metadata[key].(string); ok && strings.TrimSpace(value) != "" {
					base = strings.TrimSpace(value)
					break
				}
			}
		}
	}
	if base == "" {
		if strings.HasPrefix(path, "/v1alpha:") {
			return antigravity.AICodeAPIEndpoint, nil
		}
		return antigravity.DailyAPIEndpoint, nil
	}
	normalized, ok := antigravity.ValidateAntigravityDynamicEndpointURL(base)
	if !ok {
		return "", fmt.Errorf("untrusted base_url (must be https://*.googleapis.com without path, query, or userinfo)")
	}
	return normalized, nil
}

func encodeNativeIngressBody(cfg *config.Config, path string, decoded []byte) ([]byte, string) {
	if len(decoded) == 0 || !(strings.HasSuffix(path, ":generateContent") || strings.HasSuffix(path, ":streamGenerateContent")) {
		return decoded, ""
	}
	minBytes := nativeIngressDefaultGzipBytes
	if cfg != nil && cfg.Antigravity.GzipRequestMinBytes != nil {
		minBytes = *cfg.Antigravity.GzipRequestMinBytes
	}
	if minBytes < 0 || len(decoded) < minBytes {
		return decoded, ""
	}
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, errWrite := writer.Write(decoded); errWrite != nil {
		return decoded, ""
	}
	if errClose := writer.Close(); errClose != nil {
		return decoded, ""
	}
	if buf.Len() >= len(decoded) {
		return decoded, ""
	}
	return buf.Bytes(), "gzip"
}

func (s *Server) executeNativeIngressAttempt(
	c *gin.Context,
	cfg *config.Config,
	manager *coreauth.Manager,
	providerExecutor coreauth.ProviderExecutor,
	selected *coreauth.Auth,
	model string,
	opts cliproxyexecutor.Options,
	decodedBody []byte,
	outboundBody []byte,
	outboundContentEncoding string,
	alreadyRefreshed bool,
) (*nativeIngressAttempt, *coreauth.Auth, error) {
	ctx := c.Request.Context()
	path := c.Request.URL.Path
	baseURL, errBase := nativeBaseURLForAuth(selected, path)
	if errBase != nil {
		return nil, nil, &coreauth.Error{Code: "invalid_base_url", Message: errBase.Error(), HTTPStatus: http.StatusBadGateway}
	}
	escapedPath := c.Request.URL.EscapedPath()
	if escapedPath == "" {
		escapedPath = path
	}
	upstreamURL := baseURL + escapedPath
	if rawQuery := c.Request.URL.RawQuery; rawQuery != "" {
		upstreamURL += "?" + rawQuery
	}
	upstreamReq, errReq := http.NewRequestWithContext(ctx, c.Request.Method, upstreamURL, bytes.NewReader(outboundBody))
	if errReq != nil {
		return nil, nil, errReq
	}
	contentType := strings.TrimSpace(c.GetHeader("Content-Type"))
	if contentType == "" {
		contentType = "application/json"
	}
	upstreamReq.Header.Set("Content-Type", contentType)
	if outboundContentEncoding != "" {
		upstreamReq.Header.Set("Content-Encoding", outboundContentEncoding)
	}
	// Carry the caller's response-encoding preference into HttpRequest so it
	// can decompress upstream gzip whenever the caller did not accept it.
	if acceptEncoding := strings.TrimSpace(c.GetHeader("Accept-Encoding")); acceptEncoding != "" {
		upstreamReq.Header.Set("Accept-Encoding", acceptEncoding)
	}
	// Copy the allow-listed native headers that HttpRequest forwards.
	for _, name := range []string{"X-Goog-Request-Reason", "X-Vertex-AI-LLM-Shared-Request-Type"} {
		if value := strings.TrimSpace(c.GetHeader(name)); value != "" {
			upstreamReq.Header.Set(name, value)
		}
	}
	authType, authValue := selected.AccountInfo()
	helps.RecordAPIRequest(ctx, cfg, helps.UpstreamRequestLog{
		URL:       upstreamURL,
		Method:    c.Request.Method,
		Headers:   upstreamReq.Header.Clone(),
		Body:      decodedBody,
		Provider:  "antigravity",
		AuthID:    selected.ID,
		AuthLabel: selected.Label,
		AuthType:  authType,
		AuthValue: authValue,
	})

	attemptAuth := selected.Clone()
	executionSeq := manager.NextExecutionSeq()
	startedAt := time.Now()
	_ = providerExecutor
	resp, errDo := manager.HttpRequest(ctx, selected, upstreamReq)
	if errDo != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if coreauth.IsAntigravityTOSPoolPauseError(errDo) {
			return nil, nil, errDo
		}
		status := http.StatusBadGateway
		if errors.Is(errDo, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		} else {
			var netErr net.Error
			if errors.As(errDo, &netErr) && netErr != nil && netErr.Timeout() {
				status = http.StatusGatewayTimeout
			}
		}
		recordNativeIngressFailure(ctx, manager, attemptAuth, model, opts, executionSeq, &coreauth.Error{
			Code:    coreauth.ErrorCodeTransientTransport,
			Message: errDo.Error(),
		})
		return &nativeIngressAttempt{retry: true, err: &nativeIngressStatusError{status: status, err: errDo}}, nil, nil
	}
	respHeaders := resp.Header.Clone()

	if resp.StatusCode == http.StatusUnauthorized && !alreadyRefreshed {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, nativeIngressMaxErrorBytes))
		_ = resp.Body.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		message := decodeNativeErrorBody(respHeaders, bodyBytes)
		unauthErr := &coreauth.Error{HTTPStatus: resp.StatusCode, Message: message}
		if refreshed, okRefresh := manager.RefreshAfterUnauthorized(ctx, selected, unauthErr, false, c.Request.Header); okRefresh && refreshed != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return &nativeIngressAttempt{retry: true}, refreshed, nil
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		classified := executor.NewAntigravityStatusError(resp.StatusCode, respHeaders, bodyBytes)
		recordNativeIngressFailure(ctx, manager, attemptAuth, model, opts, executionSeq, classified)
		terminal := coreauth.IsAntigravityTerminalPolicyStopError("antigravity", classified) || coreauth.IsRequestStopError(classified)
		return &nativeIngressAttempt{
			status:  resp.StatusCode,
			headers: respHeaders,
			body:    bodyBytes,
			retry:   !terminal,
			err:     classified,
		}, nil, nil
	}

	if shouldFailoverNativeStatus(resp.StatusCode) {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, nativeIngressMaxErrorBytes))
		_ = resp.Body.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if resp.StatusCode == http.StatusForbidden {
			if applier, ok := providerExecutor.(interface {
				ApplyForbiddenResponseState(*coreauth.Auth, []byte)
			}); ok && applier != nil {
				applier.ApplyForbiddenResponseState(attemptAuth, bodyBytes)
			}
		}
		classified := executor.NewAntigravityStatusError(resp.StatusCode, respHeaders, bodyBytes)
		recordNativeIngressFailure(ctx, manager, attemptAuth, model, opts, executionSeq, classified)
		terminal := coreauth.IsAntigravityTerminalPolicyStopError("antigravity", classified) || coreauth.IsRequestStopError(classified)
		return &nativeIngressAttempt{
			status:  resp.StatusCode,
			headers: respHeaders,
			body:    bodyBytes,
			retry:   !terminal,
			err:     classified,
		}, nil, nil
	}

	helps.RecordAPIResponseMetadata(ctx, cfg, resp.StatusCode, respHeaders)
	return &nativeIngressAttempt{
		status:        resp.StatusCode,
		headers:       respHeaders,
		stream:        resp.Body,
		sse:           strings.Contains(strings.ToLower(respHeaders.Get("Content-Type")), "text/event-stream") || strings.HasSuffix(path, ":streamGenerateContent"),
		resultAuth:    attemptAuth,
		startedAt:     startedAt,
		executionSeq:  executionSeq,
		recordSuccess: resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices,
	}, nil, nil
}

func shouldFailoverNativeStatus(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return true
	default:
		return status >= 500 && status <= 599
	}
}

func decodeNativeErrorBody(headers http.Header, raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(headers.Get("Content-Encoding")), "gzip") {
		if reader, errGzip := gzip.NewReader(bytes.NewReader(raw)); errGzip == nil {
			decompressed, _ := io.ReadAll(io.LimitReader(reader, nativeIngressMaxErrorBytes))
			_ = reader.Close()
			if len(decompressed) > 0 {
				return string(decompressed)
			}
		}
	}
	return string(raw)
}

func recordNativeIngressSuccess(ctx context.Context, manager *coreauth.Manager, current *coreauth.Auth, model string, opts cliproxyexecutor.Options, startedAt time.Time, executionSeq uint64, completedResponse bool) {
	if manager == nil || current == nil {
		return
	}
	manager.MarkResult(ctx, coreauth.Result{
		AuthID:            current.ID,
		Provider:          "antigravity",
		Model:             model,
		RouteModel:        model,
		Success:           true,
		CompletedResponse: completedResponse,
		AccessToken:       coreauth.AntigravityAccessToken(current),
		CredentialVersion: current.CredentialVersion,
		RegistrationEpoch: current.RegistrationEpoch,
		ExecutionSeq:      executionSeq,
		StartedAt:         startedAt,
		Options:           opts,
	})
}

func recordNativeIngressFailure(ctx context.Context, manager *coreauth.Manager, current *coreauth.Auth, model string, opts cliproxyexecutor.Options, executionSeq uint64, err error) {
	if manager == nil || current == nil || err == nil {
		return
	}
	resultErr := coreauth.ResultErrorFromError(err)
	if resultErr == nil {
		return
	}
	if resultErr.HTTPStatus == 0 {
		resultErr.HTTPStatus = nativeStatusFromError(err)
	}
	if len(resultErr.Message) > 4096 {
		resultErr.Message = resultErr.Message[:4096]
	}
	var retryAfter *time.Duration
	type retryAfterProvider interface {
		RetryAfter() *time.Duration
	}
	var rap retryAfterProvider
	if errors.As(err, &rap) && rap != nil {
		retryAfter = rap.RetryAfter()
	}
	result := coreauth.Result{
		AuthID:            current.ID,
		Provider:          "antigravity",
		Model:             model,
		RouteModel:        model,
		Success:           false,
		CredentialScope:   coreauth.IsCredentialScopedError(err),
		AccessToken:       coreauth.AntigravityAccessToken(current),
		RetryAfter:        retryAfter,
		Error:             resultErr,
		CredentialVersion: current.CredentialVersion,
		RegistrationEpoch: current.RegistrationEpoch,
		ExecutionSeq:      executionSeq,
		Options:           opts,
	}
	manager.MarkResult(ctx, result)
}

func writeNativeIngressAttempt(c *gin.Context, attempt *nativeIngressAttempt) nativeWriteOutcome {
	var outcome nativeWriteOutcome
	if c == nil || attempt == nil {
		return outcome
	}
	status := attempt.status
	if status <= 0 {
		status = http.StatusBadGateway
	}
	headers := attempt.headers
	if headers == nil {
		headers = make(http.Header)
	}
	dst := c.Writer.Header()
	connectionTokens := make(map[string]struct{})
	for _, raw := range headers.Values("Connection") {
		for _, token := range strings.Split(raw, ",") {
			if trimmed := strings.ToLower(strings.TrimSpace(token)); trimmed != "" {
				connectionTokens[trimmed] = struct{}{}
			}
		}
	}
	for key, values := range headers {
		canonical := http.CanonicalHeaderKey(key)
		lower := strings.ToLower(canonical)
		switch lower {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		if _, nominated := connectionTokens[lower]; nominated {
			continue
		}
		dst.Del(canonical)
		for _, value := range values {
			dst.Add(canonical, value)
		}
	}
	if attempt.accountID != "" {
		dst.Set("X-Agy-Account-Id", attempt.accountID)
	}
	if attempt.profileID != "" {
		dst.Set("X-Agy-Profile", attempt.profileID)
	}
	c.Status(status)
	if flusher, ok := c.Writer.(http.Flusher); ok {
		flusher.Flush()
	}
	if attempt.stream != nil {
		buffer := make([]byte, 32*1024)
		for {
			n, errRead := attempt.stream.Read(buffer)
			if n > 0 {
				if _, errWrite := c.Writer.Write(buffer[:n]); errWrite != nil {
					outcome.clientErr = errWrite
					return outcome
				}
				if flusher, ok := c.Writer.(http.Flusher); ok {
					flusher.Flush()
				}
				attempt.written += int64(n)
				outcome.written += int64(n)
			}
			if errRead != nil {
				if errors.Is(errRead, io.EOF) {
					outcome.completed = true
				} else if c.Request.Context().Err() != nil {
					outcome.clientErr = c.Request.Context().Err()
				} else {
					outcome.upstreamErr = errRead
				}
				return outcome
			}
		}
	}
	if len(attempt.body) > 0 {
		n, errWrite := c.Writer.Write(attempt.body)
		attempt.written += int64(n)
		outcome.written += int64(n)
		if errWrite != nil {
			outcome.clientErr = errWrite
			return outcome
		}
		if flusher, ok := c.Writer.(http.Flusher); ok {
			flusher.Flush()
		}
	}
	outcome.completed = true
	return outcome
}
