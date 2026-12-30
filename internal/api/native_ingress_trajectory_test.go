package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestNativeIngressTrajectoryOwnerSurvivesRestart(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokens = append(tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		mu.Unlock()
		ingressOKUpstream(w, r)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.AuthDir = t.TempDir()
	body := `{"model":"gemini-helium-high","request":{"sessionId":"restart-sess","labels":{"cascade_id":"restart-cascade","trajectory_id":"traj-restart"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`

	manager1 := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "restart-a", "token-restart-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "restart-b", "token-restart-b", antigravity.OAuthClientUnified),
	)
	router1 := newIngressTestServer(t, cfg, manager1, upstream.URL, nil)
	status, owner := postIngress(t, router1, "/v1internal:streamGenerateContent", "client-restart", body)
	router1.Close()
	if status != http.StatusOK || owner != "restart-a" {
		t.Fatalf("initial request status=%d owner=%q, want 200 restart-a", status, owner)
	}

	// Simulate a restart/deploy with a new process and a fresh manager where
	// registration order would pick restart-b without persisted ownership.
	manager2 := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "restart-b", "token-restart-b", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "restart-a", "token-restart-a", antigravity.OAuthClientUnified),
	)
	router2 := newIngressTestServer(t, cfg, manager2, upstream.URL, nil)
	status, owner = postIngress(t, router2, "/v1internal:streamGenerateContent", "client-restart", body)
	router2.Close()
	if status != http.StatusOK || owner != "restart-a" {
		t.Fatalf("request after restart status=%d owner=%q, want 200 restart-a", status, owner)
	}

	// If the persisted owner is not available after a restart, the request
	// must fail closed rather than fail over to another Antigravity account.
	manager3 := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "restart-b", "token-restart-b", antigravity.OAuthClientUnified),
	)
	router3 := newIngressTestServer(t, cfg, manager3, upstream.URL, nil)
	status, owner = postIngress(t, router3, "/v1internal:streamGenerateContent", "client-restart", body)
	router3.Close()
	if status != http.StatusConflict || owner != "" {
		t.Fatalf("request with unavailable owner status=%d owner=%q, want 409 without failover", status, owner)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(tokens) != 2 || tokens[0] != "token-restart-a" || tokens[1] != "token-restart-a" {
		t.Fatalf("upstream tokens = %v, want only token-restart-a", tokens)
	}
}

func TestNativeIngressTrajectoryConcurrentFirstRequestsUseOneOwner(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokens = append(tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		ingressOKUpstream(w, r)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.AuthDir = t.TempDir()
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "race-a", "token-race-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "race-b", "token-race-b", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "race-c", "token-race-c", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	const workers = 18
	body := `{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"traj-race"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`
	start := make(chan struct{})
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	var wg sync.WaitGroup
	var resultMu sync.Mutex
	owners := make(map[string]int)
	statuses := make(map[int]int)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, errReq := http.NewRequest(http.MethodPost, router.URL+"/v1internal:streamGenerateContent", strings.NewReader(body))
			if errReq != nil {
				t.Errorf("new request: %v", errReq)
				return
			}
			resp.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
			resp.Header.Set("Content-Type", "application/json")
			httpResp, errDo := client.Do(resp)
			if errDo != nil {
				t.Errorf("send request: %v", errDo)
				return
			}
			_, _ = io.Copy(io.Discard, httpResp.Body)
			_ = httpResp.Body.Close()
			resultMu.Lock()
			statuses[httpResp.StatusCode]++
			owners[httpResp.Header.Get("X-Agy-Account-Id")]++
			resultMu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if statuses[http.StatusOK] != workers {
		t.Fatalf("statuses = %v, want %d responses with 200", statuses, workers)
	}
	if len(owners) != 1 {
		t.Fatalf("owners = %v, want exactly one owner for concurrent first requests", owners)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokens) != workers {
		t.Fatalf("upstream calls = %d, want %d", len(tokens), workers)
	}
	wantToken := tokens[0]
	for i, token := range tokens {
		if token != wantToken {
			t.Fatalf("upstream token %d = %q, want all requests on %q (tokens=%v)", i, token, wantToken, tokens)
		}
	}
}

func TestNativeIngressTrajectoryStoreCorruptFailsClosed(t *testing.T) {
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		ingressOKUpstream(w, r)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.AuthDir = t.TempDir()
	corruptPath := filepath.Join(cfg.AuthDir, nativeIngressTrajectoryStoreFileName)
	if errWrite := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "corrupt-a", "token-corrupt-a", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	status, owner := postIngress(t, router, "/v1internal:streamGenerateContent", "client-corrupt",
		`{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"traj-corrupt"},"contents":[]}}`)
	if status != http.StatusServiceUnavailable || owner != "" {
		t.Fatalf("corrupt trajectory store status=%d owner=%q, want 503", status, owner)
	}
	if hits != 0 {
		t.Fatalf("corrupt trajectory store reached upstream %d times, want 0", hits)
	}

	// A stateless control RPC without a trajectory must remain usable.
	status, _ = postIngress(t, router, "/v1internal:loadCodeAssist", "client-corrupt",
		`{"metadata":{"ideType":"ANTIGRAVITY"}}`)
	if status != http.StatusOK || hits != 1 {
		t.Fatalf("stateless request status=%d hits=%d, want 200/1", status, hits)
	}
}

func TestNativeIngressTrajectoryStoreUnit(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	store := newNativeIngressTrajectoryStore(cfg)
	if store.loadErr != nil {
		t.Fatalf("loadErr = %v", store.loadErr)
	}
	store.now = func() time.Time { return base }

	owner, errReserve := store.reserve("traj-unit", "auth-a")
	if errReserve != nil || owner != "auth-a" {
		t.Fatalf("reserve() = (%q, %v), want auth-a", owner, errReserve)
	}
	owner, errReserve = store.reserve("traj-unit", "auth-b")
	if errReserve != nil || owner != "auth-a" {
		t.Fatalf("second reserve() = (%q, %v), want auth-a", owner, errReserve)
	}

	// Persisted ownership is loaded by a fresh store instance.
	reloaded := newNativeIngressTrajectoryStore(cfg)
	if reloaded.loadErr != nil {
		t.Fatalf("reloaded loadErr = %v", reloaded.loadErr)
	}
	owner, errLookup := reloaded.lookup("traj-unit")
	if errLookup != nil || owner != "auth-a" {
		t.Fatalf("reloaded lookup() = (%q, %v), want auth-a", owner, errLookup)
	}

	// Sliding TTL: after 23h the owner is still pinned and touching refreshes
	// the persisted expiry beyond the original 24h window.
	store.now = func() time.Time { return base.Add(23 * time.Hour) }
	owner, errReserve = store.reserve("traj-unit", "auth-a")
	if errReserve != nil || owner != "auth-a" {
		t.Fatalf("reserve at 23h = (%q, %v), want auth-a", owner, errReserve)
	}
	reloaded2 := newNativeIngressTrajectoryStore(cfg)
	owner, errLookup = reloaded2.lookup("traj-unit")
	if errLookup != nil || owner != "auth-a" {
		t.Fatalf("reloaded after touch lookup() = (%q, %v), want auth-a", owner, errLookup)
	}
	if entries := reloaded2.entries; entries["traj-unit"].ExpiresAtUnixNano != base.Add(23*time.Hour).Add(nativeIngressTrajectoryAffinityTTL).UnixNano() {
		t.Fatalf("persisted expiry = %d, want refreshed expiry", entries["traj-unit"].ExpiresAtUnixNano)
	}

	// After the refreshed TTL expires, a new owner can claim the trajectory.
	store.now = func() time.Time { return base.Add(48 * time.Hour) }
	owner, errReserve = store.reserve("traj-unit", "auth-b")
	if errReserve != nil || owner != "auth-b" {
		t.Fatalf("reserve after ttl = (%q, %v), want auth-b", owner, errReserve)
	}

	// Persistence failure must fail closed instead of silently creating a
	// memory-only ownership.
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if errWrite := os.WriteFile(blocker, []byte("x"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	broken := &nativeIngressTrajectoryStore{
		path:     filepath.Join(blocker, nativeIngressTrajectoryStoreFileName),
		lockPath: filepath.Join(blocker, nativeIngressTrajectoryStoreFileName+nativeIngressTrajectoryLockSuffix),
		entries:  make(map[string]nativeIngressTrajectoryRecord),
		now:      time.Now,
	}
	if _, errBroken := broken.reserve("traj-broken", "auth-a"); errBroken == nil {
		t.Fatal("reserve with unwritable persistence succeeded, want error")
	}
}

func TestNativeIngressTrajectoryStoreBoundsEntries(t *testing.T) {
	store := newNativeIngressTrajectoryMemoryStore()
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return base }
	for i := 0; i < nativeIngressAffinityMaxEntries; i++ {
		store.entries["traj-"+strconv.Itoa(i)] = nativeIngressTrajectoryRecord{
			AuthID:            "auth",
			ExpiresAtUnixNano: base.Add(24 * time.Hour).UnixNano(),
		}
	}
	owner, errReserve := store.reserve("new-trajectory", "auth-new")
	if errReserve == nil || owner != "" {
		t.Fatalf("reserve at capacity = (%q, %v), want capacity error", owner, errReserve)
	}
	if len(store.entries) != nativeIngressAffinityMaxEntries {
		t.Fatalf("entry count = %d, want %d", len(store.entries), nativeIngressAffinityMaxEntries)
	}
	// Expired entries can be reclaimed once their TTL passes.
	store.now = func() time.Time { return base.Add(25 * time.Hour) }
	owner, errReserve = store.reserve("new-trajectory", "auth-new")
	if errReserve != nil || owner != "auth-new" {
		t.Fatalf("reserve after expiry = (%q, %v), want auth-new", owner, errReserve)
	}
	if len(store.entries) != 1 {
		t.Fatalf("entry count after expiry reclaim = %d, want 1", len(store.entries))
	}
}

func TestNativeIngressTrajectoryFileIgnoredByAuthDiscovery(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	store := newNativeIngressTrajectoryStore(cfg)
	if _, errReserve := store.reserve("traj-hidden", "auth-a"); errReserve != nil {
		t.Fatalf("reserve() error = %v", errReserve)
	}
	statePath := filepath.Join(dir, nativeIngressTrajectoryStoreFileName)
	if strings.HasSuffix(strings.ToLower(statePath), ".json") {
		t.Fatalf("trajectory state file %q must not use a .json auth-discovery extension", statePath)
	}
	fileStore := sdkauth.NewFileTokenStore()
	fileStore.SetBaseDir(dir)
	auths, errList := fileStore.List(t.Context())
	if errList != nil {
		t.Fatalf("FileTokenStore.List() error = %v", errList)
	}
	if len(auths) != 0 {
		t.Fatalf("FileTokenStore.List() ingested %d phantom credential(s) from trajectory state: %+v", len(auths), auths)
	}
}

func TestNativeIngressTrajectoryStoreDetectsDeletedOrCorruptState(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	store := newNativeIngressTrajectoryStore(cfg)
	if _, errReserve := store.reserve("traj-durable", "auth-a"); errReserve != nil {
		t.Fatalf("reserve() error = %v", errReserve)
	}
	statePath := filepath.Join(dir, nativeIngressTrajectoryStoreFileName)
	if errRemove := os.Remove(statePath); errRemove != nil {
		t.Fatal(errRemove)
	}
	if _, errLookup := store.lookup("traj-durable"); errLookup == nil {
		t.Fatal("lookup after persisted state deletion succeeded, want fail-closed error")
	}

	dir2 := t.TempDir()
	cfg2 := &config.Config{AuthDir: dir2}
	store2 := newNativeIngressTrajectoryStore(cfg2)
	if _, errReserve := store2.reserve("traj-durable", "auth-a"); errReserve != nil {
		t.Fatalf("reserve() error = %v", errReserve)
	}
	statePath2 := filepath.Join(dir2, nativeIngressTrajectoryStoreFileName)
	if errWrite := os.WriteFile(statePath2, []byte("corrupt-state"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if _, errLookup := store2.lookup("traj-durable"); errLookup == nil {
		t.Fatal("lookup after persisted state corruption succeeded, want fail-closed error")
	}
}

func TestNativeIngressTrajectoryRetriesSameOwner(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	call := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		tokens = append(tokens, token)
		call++
		current := call
		mu.Unlock()
		if current == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":503,"message":"transient"}}`)
			return
		}
		ingressOKUpstream(w, r)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.AuthDir = t.TempDir()
	cfg.DisableCooling = true
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "retry-a", "token-retry-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "retry-b", "token-retry-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	status, owner := postIngress(t, router, "/v1internal:streamGenerateContent", "client-retry",
		`{"model":"gemini-helium-high","request":{"sessionId":"retry-sess","labels":{"cascade_id":"retry-cascade","trajectory_id":"traj-retry"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`)
	if status != http.StatusOK || owner != "retry-a" {
		t.Fatalf("trajectory retry status=%d owner=%q, want 200 retry-a", status, owner)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokens) != 2 || tokens[0] != "token-retry-a" || tokens[1] != "token-retry-a" {
		t.Fatalf("upstream tokens = %v, want two attempts on token-retry-a only", tokens)
	}
}

type trajectoryPrepareFailingExecutor struct {
	*executor.AntigravityExecutor
}

func (e *trajectoryPrepareFailingExecutor) ShouldPrepareRequestAuth(*coreauth.Auth) bool {
	return true
}

func (e *trajectoryPrepareFailingExecutor) PrepareRequestAuth(context.Context, *coreauth.Auth) (*coreauth.Auth, error) {
	return nil, errors.New("simulated pre-upstream prepare failure")
}

func TestNativeIngressTrajectoryPrepareFailureDoesNotReserveOwner(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("prepare failure must not reach upstream")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.AuthDir = t.TempDir()
	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.RoundRobinSelector{},
		TTL:      time.Hour,
		RebindOn: coreauth.SessionAffinityRebindOnQuota,
	})
	manager := coreauth.NewManager(nil, selector, nil)
	manager.SetConfig(cfg)
	manager.RegisterExecutor(&trajectoryPrepareFailingExecutor{
		AntigravityExecutor: executor.NewAntigravityExecutor(cfg),
	})
	if _, errRegister := manager.Register(t.Context(), ingressTestAuth(t, "prep-a", "token-prep-a", antigravity.OAuthClientUnified)); errRegister != nil {
		t.Fatalf("register auth: %v", errRegister)
	}
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	status, owner := postIngress(t, router, "/v1internal:streamGenerateContent", "client-prep",
		`{"model":"gemini-helium-high","request":{"sessionId":"prep-sess","labels":{"cascade_id":"prep-cascade","trajectory_id":"traj-prep"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`)
	if status == http.StatusOK || owner != "" {
		t.Fatalf("prepare failure status=%d owner=%q, want non-200 without account", status, owner)
	}
	statePath := filepath.Join(cfg.AuthDir, nativeIngressTrajectoryStoreFileName)
	if _, errStat := os.Stat(statePath); !os.IsNotExist(errStat) {
		t.Fatalf("pre-upstream prepare failure persisted trajectory ownership: err=%v", errStat)
	}
	reloaded := newNativeIngressTrajectoryStore(cfg)
	if owner, errLookup := reloaded.lookup("traj-prep"); errLookup != nil || owner != "" {
		t.Fatalf("reloaded lookup after prepare failure = (%q, %v), want empty", owner, errLookup)
	}
}

func TestNativeIngressPauseStateCheckedBeforeTrajectorySelection(t *testing.T) {
	var hits sync.Mutex
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Lock()
		upstreamCalls++
		hits.Unlock()
		ingressOKUpstream(w, r)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.AuthDir = t.TempDir()
	cfg.Antigravity.TOSPauseWindow = "1h"
	pausePath := filepath.Join(cfg.AuthDir, ".antigravity-tos-pause-until")
	if errWrite := os.WriteFile(pausePath, []byte("corrupt"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "pause-a", "token-pause-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "pause-b", "token-pause-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	status, owner := postIngress(t, router, "/v1internal:streamGenerateContent", "client-pause",
		`{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"traj-paused"},"contents":[{"role":"user","parts":[{"text":"hello"}]}]}}`)
	if status != http.StatusServiceUnavailable || owner != "" {
		t.Fatalf("corrupt pause state status=%d owner=%q, want 503 without selection", status, owner)
	}
	hits.Lock()
	calls := upstreamCalls
	hits.Unlock()
	if calls != 0 {
		t.Fatalf("corrupt pause state reached upstream %d times, want 0", calls)
	}
	if _, errStat := os.Stat(filepath.Join(cfg.AuthDir, nativeIngressTrajectoryStoreFileName)); !os.IsNotExist(errStat) {
		t.Fatalf("corrupt pause state reserved trajectory ownership: err=%v", errStat)
	}
}

func TestNativeIngressTrajectorySyncFailureRollsBackAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	store := newNativeIngressTrajectoryStore(cfg)
	syncCalls := 0
	store.syncDir = func(string) error {
		syncCalls++
		if syncCalls == 1 {
			return errors.New("simulated directory sync failure")
		}
		return nil
	}
	if _, errReserve := store.reserve("traj-sync-fail", "auth-a"); errReserve == nil {
		t.Fatal("reserve with failing directory sync succeeded, want error")
	}
	if _, errStat := os.Stat(filepath.Join(dir, nativeIngressTrajectoryStoreFileName)); !os.IsNotExist(errStat) {
		t.Fatalf("failed reservation left durable file behind: err=%v", errStat)
	}
	if len(store.entries) != 0 {
		t.Fatalf("failed reservation left in-memory entries: %+v", store.entries)
	}
	if owner, errLookup := store.lookup("traj-sync-fail"); errLookup != nil || owner != "" {
		t.Fatalf("lookup after rolled-back reservation = (%q, %v), want empty", owner, errLookup)
	}
	store.syncDir = nil
	if owner, errReserve := store.reserve("traj-sync-fail", "auth-a"); errReserve != nil || owner != "auth-a" {
		t.Fatalf("reserve after sync recovery = (%q, %v), want auth-a", owner, errReserve)
	}
}

func TestNativeIngressTrajectoryRollbackSyncFailureFailsClosed(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{AuthDir: dir}
	store := newNativeIngressTrajectoryStore(cfg)
	store.syncDir = func(string) error { return errors.New("persistent directory sync failure") }
	if _, errReserve := store.reserve("traj-rollback-fail", "auth-a"); errReserve == nil {
		t.Fatal("reserve with failing rollback sync succeeded, want error")
	}
	if store.loadErr == nil {
		t.Fatal("rollback sync failure did not mark store fail-closed")
	}
	if _, errLookup := store.lookup("traj-rollback-fail"); errLookup == nil {
		t.Fatal("lookup after rollback sync failure succeeded, want fail-closed error")
	}
}

func TestNativeIngressTrajectoryClaimHonorsCancellation(t *testing.T) {
	store := newNativeIngressTrajectoryMemoryStore()
	releaseFirst, errFirst := store.claimFirstOwner(context.Background(), "traj-claim")
	if errFirst != nil {
		t.Fatalf("first claim error = %v", errFirst)
	}
	defer releaseFirst()

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, errClaim := store.claimFirstOwner(ctx, "traj-claim")
		done <- errClaim
	}()
	<-started
	cancel()
	select {
	case errClaim := <-done:
		if !errors.Is(errClaim, context.Canceled) {
			t.Fatalf("second claim error = %v, want context.Canceled", errClaim)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting claim did not honor context cancellation")
	}
}
