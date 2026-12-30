package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
)

func TestNativeIngressAccountLimiterQueueTimeoutAndIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var limiter nativeIngressAccountLimiter
		ctx := context.Background()
		releaseA, _, errAcquireA := limiter.acquire(ctx, "auth-a", 1, 0, time.Second)
		if errAcquireA != nil {
			t.Fatalf("acquire auth-a: %v", errAcquireA)
		}
		// A different account remains independent.
		releaseB, _, errAcquireB := limiter.acquire(ctx, "auth-b", 1, 0, 0)
		if errAcquireB != nil {
			t.Fatalf("acquire auth-b: %v", errAcquireB)
		}
		releaseB()

		type acquireResult struct {
			release func()
			retry   time.Duration
			err     error
		}
		queued := make(chan acquireResult, 1)
		go func() {
			release, retryAfter, err := limiter.acquire(ctx, "auth-a", 1, 0, 500*time.Millisecond)
			queued <- acquireResult{release: release, retry: retryAfter, err: err}
		}()
		synctest.Wait()
		select {
		case <-queued:
			t.Fatal("queued request acquired while the account slot was held")
		default:
		}

		// The bounded wait expires and returns a pacing error with Retry-After.
		result := <-queued
		if !errors.Is(result.err, errNativeIngressAccountPaced) {
			t.Fatalf("queued acquire error = %v, want pacing error", result.err)
		}
		if result.release != nil {
			t.Fatal("paced request received a release callback")
		}
		if result.retry < time.Second {
			t.Fatalf("Retry-After hint = %s, want at least 1s", result.retry)
		}

		releaseA()
		thirdRelease, _, errThird := limiter.acquire(ctx, "auth-a", 1, 0, 0)
		if errThird != nil {
			t.Fatalf("acquire after release: %v", errThird)
		}
		thirdRelease()
	})
}

func TestNativeIngressAccountLimiterMinIntervalAndFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var limiter nativeIngressAccountLimiter
		ctx := context.Background()
		firstRelease, _, errFirst := limiter.acquire(ctx, "auth-a", 2, 100*time.Millisecond, time.Second)
		if errFirst != nil {
			t.Fatalf("first acquire: %v", errFirst)
		}
		firstRelease()
		start := time.Now()
		secondRelease, _, errSecond := limiter.acquire(ctx, "auth-a", 2, 100*time.Millisecond, time.Second)
		if errSecond != nil {
			t.Fatalf("second acquire: %v", errSecond)
		}
		if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
			t.Fatalf("second admission after %s, want at least min interval 100ms", elapsed)
		}
		secondRelease()

		// Cancellation removes the waiter and returns the request context error.
		hold, _, errHold := limiter.acquire(ctx, "auth-cancel", 1, 0, 0)
		if errHold != nil {
			t.Fatalf("hold acquire: %v", errHold)
		}
		cancelCtx, cancel := context.WithCancel(ctx)
		cancelled := make(chan error, 1)
		go func() {
			_, _, err := limiter.acquire(cancelCtx, "auth-cancel", 1, 0, time.Hour)
			cancelled <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-cancelled; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled acquire error = %v, want context.Canceled", err)
		}
		hold()
		limiter.mu.Lock()
		bucket := limiter.entries["auth-cancel"]
		waiters := 0
		if bucket != nil {
			waiters = len(bucket.waiters)
		}
		limiter.mu.Unlock()
		if waiters != 0 {
			t.Fatalf("cancelled waiter leaked: %d", waiters)
		}
	})
}

func TestNativeIngressAccountLimiterEvictsIdleEntries(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	limiter := &nativeIngressAccountLimiter{now: func() time.Time { return now }}
	release, _, errAcquire := limiter.acquire(context.Background(), "auth-old", 1, time.Second, 0)
	if errAcquire != nil {
		t.Fatalf("acquire auth-old: %v", errAcquire)
	}
	release()
	now = now.Add(nativeIngressAccountIdleTTL + time.Second)
	releaseNew, _, errNew := limiter.acquire(context.Background(), "auth-new", 1, time.Second, 0)
	if errNew != nil {
		t.Fatalf("acquire auth-new: %v", errNew)
	}
	releaseNew()
	limiter.mu.Lock()
	_, oldPresent := limiter.entries["auth-old"]
	_, newPresent := limiter.entries["auth-new"]
	limiter.mu.Unlock()
	if oldPresent || !newPresent {
		t.Fatalf("idle eviction entries: old=%v new=%v", oldPresent, newPresent)
	}
}

func TestNativeIngressAccountLimiterEvictionHonorsNextAllowed(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	limiter := &nativeIngressAccountLimiter{now: func() time.Time { return now }}
	ctx := context.Background()
	release, _, errAcquire := limiter.acquire(ctx, "auth-spaced", 1, time.Hour, 0)
	if errAcquire != nil {
		t.Fatalf("acquire auth-spaced: %v", errAcquire)
	}
	release()
	now = now.Add(nativeIngressAccountIdleTTL + time.Second)
	releaseOther, _, errOther := limiter.acquire(ctx, "auth-other", 1, 0, 0)
	if errOther != nil {
		t.Fatalf("acquire auth-other: %v", errOther)
	}
	releaseOther()
	limiter.mu.Lock()
	_, spacedPresent := limiter.entries["auth-spaced"]
	limiter.mu.Unlock()
	if !spacedPresent {
		t.Fatal("idle eviction discarded a bucket whose min-interval window was still active")
	}
	if _, _, errPaced := limiter.acquire(ctx, "auth-spaced", 1, time.Hour, 0); !errors.Is(errPaced, errNativeIngressAccountPaced) {
		t.Fatalf("acquire inside spacing window error = %v, want pacing error", errPaced)
	}
	now = now.Add(time.Hour)
	releaseLater, _, errLater := limiter.acquire(ctx, "auth-spaced", 1, time.Hour, 0)
	if errLater != nil {
		t.Fatalf("acquire after spacing window: %v", errLater)
	}
	releaseLater()
}

func TestNativeIngressAccountLimiterCapacityEvictionPreservesSpacedBucket(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	limiter := &nativeIngressAccountLimiter{now: func() time.Time { return now }}
	ctx := context.Background()
	releaseSpaced, _, errSpaced := limiter.acquire(ctx, "auth-sticky", 1, time.Hour, 0)
	if errSpaced != nil {
		t.Fatalf("acquire auth-sticky: %v", errSpaced)
	}
	releaseSpaced()
	for i := 0; i < nativeIngressAccountMaxEntries+10; i++ {
		id := fmt.Sprintf("auth-fill-%04d", i)
		release, _, errAcquire := limiter.acquire(ctx, id, 1, 0, 0)
		if errAcquire != nil {
			t.Fatalf("acquire %s: %v", id, errAcquire)
		}
		release()
	}
	limiter.mu.Lock()
	_, stickyPresent := limiter.entries["auth-sticky"]
	entryCount := len(limiter.entries)
	limiter.mu.Unlock()
	if !stickyPresent {
		t.Fatal("capacity eviction discarded a bucket whose min-interval window was still active")
	}
	if entryCount > nativeIngressAccountMaxEntries {
		t.Fatalf("limiter entries = %d, want <= %d", entryCount, nativeIngressAccountMaxEntries)
	}
	if _, _, errPaced := limiter.acquire(ctx, "auth-sticky", 1, time.Hour, 0); !errors.Is(errPaced, errNativeIngressAccountPaced) {
		t.Fatalf("sticky acquire error = %v, want pacing error", errPaced)
	}
}

func TestNativeIngressAccountLimiterCapacityRejectsWhenNoBucketIsEvictable(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	limiter := &nativeIngressAccountLimiter{now: func() time.Time { return now }}
	ctx := context.Background()
	for i := 0; i < nativeIngressAccountMaxEntries; i++ {
		id := fmt.Sprintf("spaced-%04d", i)
		release, _, errAcquire := limiter.acquire(ctx, id, 1, time.Hour, 0)
		if errAcquire != nil {
			t.Fatalf("acquire %s: %v", id, errAcquire)
		}
		release()
	}
	if _, _, errPaced := limiter.acquire(ctx, "spaced-new", 1, time.Hour, 0); !errors.Is(errPaced, errNativeIngressAccountPaced) {
		t.Fatalf("acquire over capacity error = %v, want pacing error", errPaced)
	}
	limiter.mu.Lock()
	entryCount := len(limiter.entries)
	limiter.mu.Unlock()
	if entryCount != nativeIngressAccountMaxEntries {
		t.Fatalf("limiter entries = %d, want cap %d", entryCount, nativeIngressAccountMaxEntries)
	}
	now = now.Add(time.Hour)
	release, _, errAcquire := limiter.acquire(ctx, "spaced-new", 1, time.Hour, 0)
	if errAcquire != nil {
		t.Fatalf("acquire after spacing windows expired: %v", errAcquire)
	}
	release()
}

func TestNativeIngressAccountLimiterFIFOAndIdempotentRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var limiter nativeIngressAccountLimiter
		ctx := context.Background()
		hold, _, errHold := limiter.acquire(ctx, "auth-fifo", 1, 0, 0)
		if errHold != nil {
			t.Fatalf("acquire hold: %v", errHold)
		}
		type admission struct {
			index   int
			release func()
			err     error
		}
		admitted := make(chan admission, 2)
		startWaiter := func(index int) {
			go func() {
				release, _, errAcquire := limiter.acquire(ctx, "auth-fifo", 1, 0, time.Second)
				admitted <- admission{index: index, release: release, err: errAcquire}
			}()
		}
		startWaiter(1)
		synctest.Wait()
		startWaiter(2)
		synctest.Wait()
		hold()
		first := <-admitted
		if first.err != nil || first.index != 1 {
			t.Fatalf("first admission = %+v, want waiter 1", first)
		}
		select {
		case second := <-admitted:
			t.Fatalf("waiter %d admitted while waiter 1 still held the slot", second.index)
		default:
		}
		first.release()
		first.release() // idempotent release must not free another slot or underflow
		second := <-admitted
		if second.err != nil || second.index != 2 {
			t.Fatalf("second admission = %+v, want waiter 2", second)
		}
		second.release()
		limiter.mu.Lock()
		bucket := limiter.entries["auth-fifo"]
		active := 0
		if bucket != nil {
			active = bucket.active
		}
		limiter.mu.Unlock()
		if active != 0 {
			t.Fatalf("active slots after releases = %d, want 0", active)
		}
	})
}

func TestNativeIngressPerAccountConcurrencyReturns429(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = -1
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-paced", "token-paced", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	firstDone := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		firstDone <- resp.StatusCode
	}()
	<-started

	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request status=%d body=%s, want 429", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("per-account rejection missing Retry-After")
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits=%d, want 1 while account paced", hits.Load())
	}

	close(release)
	if status := <-firstDone; status != http.StatusOK {
		t.Fatalf("first request status=%d, want 200", status)
	}
	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-release status=%d, want 200", resp.StatusCode)
	}
}

func TestNativeIngressPacingStreamHoldsSlotAndMinIntervalRejects(t *testing.T) {
	release := make(chan struct{})
	firstChunk := make(chan struct{})
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: first\n\n")
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			close(firstChunk)
			<-release
			_, _ = io.WriteString(w, "data: second\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = -1
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-stream-pace", "token-stream-pace", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	type streamResult struct {
		resp *http.Response
		err  error
	}
	first := make(chan streamResult, 1)
	go func() {
		req, errReq := http.NewRequest(http.MethodPost, router.URL+"/v1internal:streamGenerateContent?alt=sse", strings.NewReader(`{}`))
		if errReq != nil {
			first <- streamResult{err: errReq}
			return
		}
		req.Header.Set("X-Agy-Ingress-Key", "ingress-secret")
		req.Header.Set("Content-Type", "application/json")
		resp, errDo := http.DefaultClient.Do(req)
		first <- streamResult{resp: resp, err: errDo}
	}()
	<-firstChunk
	stream := <-first
	if stream.err != nil {
		t.Fatalf("first stream request: %v", stream.err)
	}
	chunk := make([]byte, len("data: first\n\n"))
	if _, errRead := io.ReadFull(stream.resp.Body, chunk); errRead != nil {
		t.Fatalf("read first stream chunk: %v", errRead)
	}

	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("stream-overlap status=%d body=%s, want 429", resp.StatusCode, body)
	}

	close(release)
	rest, _ := io.ReadAll(stream.resp.Body)
	_ = stream.resp.Body.Close()
	if stream.resp.StatusCode != http.StatusOK || !strings.Contains(string(rest), "data: second") {
		t.Fatalf("first stream status=%d rest=%q", stream.resp.StatusCode, rest)
	}

	resp = doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-stream status=%d, want 200", resp.StatusCode)
	}

	// Re-run a separate config with a long min interval to assert 429 + Retry-After.
	cfgInterval := ingressConfig(upstream.URL)
	cfgInterval.Ingress.MaxConcurrentAccount = 1
	cfgInterval.Ingress.MinInterval = "1h"
	cfgInterval.Ingress.QueueWaitSeconds = -1
	managerInterval := newIngressTestManager(t, cfgInterval, ingressTestAuth(t, "auth-interval", "token-interval", antigravity.OAuthClientUnified))
	routerInterval := newIngressTestServer(t, cfgInterval, managerInterval, upstream.URL, nil)
	defer routerInterval.Close()
	resp = doIngressRequest(t, routerInterval.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("interval baseline status=%d, want 200", resp.StatusCode)
	}
	resp = doIngressRequest(t, routerInterval.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("min-interval status=%d, want 429", resp.StatusCode)
	}
	retrySeconds, errAtoi := strconv.Atoi(resp.Header.Get("Retry-After"))
	if errAtoi != nil || retrySeconds < 1 {
		t.Fatalf("min-interval Retry-After = %q, want positive integer", resp.Header.Get("Retry-After"))
	}
}

func TestNativeIngressPacingFailsOverUnboundButNotPinnedTrajectory(t *testing.T) {
	releaseA := make(chan struct{})
	startedA := make(chan struct{})
	var hitsA, hitsB atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer token-pace-a" {
			if hitsA.Add(1) == 2 {
				close(startedA)
				<-releaseA
			}
		} else {
			hitsB.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = -1
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "pace-a", "token-pace-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "pace-b", "token-pace-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	trajectoryBody := `{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"pacing-traj","cascade_id":"pacing-cascade"}}}`
	// Establish the trajectory on pace-a (the first sorted account).
	statusInit, accountInit := postIngressNoClient(t, router, "/v1internal:generateContent", trajectoryBody)
	if statusInit != http.StatusOK || accountInit != "pace-a" {
		t.Fatalf("trajectory setup status=%d account=%q, want 200 pace-a", statusInit, accountInit)
	}

	// A second request on the same trajectory holds pace-a's per-account slot.
	heldDone := make(chan string, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(trajectoryBody), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		heldDone <- resp.Header.Get("X-Agy-Account-Id")
	}()
	<-startedA

	// An unbound request on the next round-robin turn uses the independent account.
	statusB, accountB := postIngressNoClient(t, router, "/v1internal:generateContent", `{}`)
	if statusB != http.StatusOK || accountB != "pace-b" {
		t.Fatalf("independent account request status=%d account=%q, want 200 pace-b", statusB, accountB)
	}
	// Round-robin picks the paced pace-a next; unbound requests fail over to pace-b.
	statusFailover, accountFailover := postIngressNoClient(t, router, "/v1internal:generateContent", `{}`)
	if statusFailover != http.StatusOK || accountFailover != "pace-b" {
		t.Fatalf("unbound pacing failover status=%d account=%q, want 200 pace-b", statusFailover, accountFailover)
	}
	if hitsA.Load() != 2 {
		t.Fatalf("pace-a upstream hits=%d, want 2 (paced requests must not reach upstream)", hitsA.Load())
	}

	// An established trajectory pinned to pace-a must get 429 instead of failing over.
	pinnedResp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(trajectoryBody), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, pinnedResp.Body)
	_ = pinnedResp.Body.Close()
	if pinnedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("pinned trajectory pacing status=%d, want 429", pinnedResp.StatusCode)
	}
	if pinnedResp.Header.Get("Retry-After") == "" {
		t.Fatal("pinned trajectory pacing response missing Retry-After")
	}
	if hitsB.Load() != 2 {
		t.Fatalf("pace-b upstream hits=%d, want 2 before releasing pace-a", hitsB.Load())
	}
	close(releaseA)
	if account := <-heldDone; account != "pace-a" {
		t.Fatalf("held trajectory request account=%q, want pace-a", account)
	}
}

func postIngressNoClient(t *testing.T, router *httptest.Server, path, body string) (int, string) {
	t.Helper()
	resp := doIngressRequest(t, router.URL, http.MethodPost, path, []byte(body), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("X-Agy-Account-Id")
}

func TestNativeIngressPacingWaiterReleasesGlobalGateForOtherAccounts(t *testing.T) {
	startedA := make(chan struct{})
	releaseA := make(chan struct{})
	var hitsA atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer token-ho-a" {
			if hitsA.Add(1) == 2 {
				close(startedA)
				<-releaseA
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrent = 2
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = 3
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "ho-a", "token-ho-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "ho-b", "token-ho-b", antigravity.OAuthClientUnified),
	)
	router, server := newIngressTestServerWithState(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	const bodyA = `{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"pacing-ho-a","cascade_id":"pacing-ho-cascade-a"}}}`
	const bodyB = `{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"pacing-ho-b","cascade_id":"pacing-ho-cascade-b"}}}`
	if status, account := postIngressNoClient(t, router, "/v1internal:generateContent", bodyA); status != http.StatusOK || account != "ho-a" {
		t.Fatalf("trajectory A setup status=%d account=%q, want 200 ho-a", status, account)
	}
	if status, account := postIngressNoClient(t, router, "/v1internal:generateContent", bodyB); status != http.StatusOK || account != "ho-b" {
		t.Fatalf("trajectory B setup status=%d account=%q, want 200 ho-b", status, account)
	}

	heldStatus := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(bodyA), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		heldStatus <- resp.StatusCode
	}()
	<-startedA

	waiterStatus := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(bodyA), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		waiterStatus <- resp.StatusCode
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		server.nativeIngressPacingWaitGate.mu.Lock()
		waiting := server.nativeIngressPacingWaitGate.active
		server.nativeIngressPacingWaitGate.mu.Unlock()
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pacing waiter never released the global gate")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(bodyB), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("other-account request status=%d, want 200 while pacing waiter parks", resp.StatusCode)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("other-account request blocked %s behind pacing waiter", elapsed)
	}
	select {
	case status := <-waiterStatus:
		t.Fatalf("paced waiter finished early with status=%d while held account was still busy", status)
	default:
	}

	close(releaseA)
	if status := <-heldStatus; status != http.StatusOK {
		t.Fatalf("held request status=%d, want 200", status)
	}
	if status := <-waiterStatus; status != http.StatusOK {
		t.Fatalf("pacing waiter status=%d, want 200 after account slot released", status)
	}
}

func TestNativeIngressTelemetrySharesPerAccountBucketWithGeneration(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = -1
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-shared-bucket", "token-shared-bucket", antigravity.OAuthClientUnified))
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	firstDone := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		firstDone <- resp.StatusCode
	}()
	<-started

	telemetry := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:recordTelemetry", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	body, _ := io.ReadAll(telemetry.Body)
	_ = telemetry.Body.Close()
	if telemetry.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("telemetry status=%d body=%s, want 429 while generation holds the account slot", telemetry.StatusCode, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits=%d, want 1 while telemetry shares the generation bucket", hits.Load())
	}
	close(release)
	if status := <-firstDone; status != http.StatusOK {
		t.Fatalf("generation status=%d, want 200", status)
	}
}

func TestNativeIngressPacingSharedWaitBudgetAcrossAccounts(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		started <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrent = 4
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = 1
	manager := newIngressTestManager(t, cfg,
		ingressTestAuth(t, "budget-a", "token-budget-a", antigravity.OAuthClientUnified),
		ingressTestAuth(t, "budget-b", "token-budget-b", antigravity.OAuthClientUnified),
	)
	router := newIngressTestServer(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	held := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() {
			resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
				"X-Agy-Ingress-Key": "ingress-secret",
				"Content-Type":      "application/json",
			})
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			held <- resp.StatusCode
		}()
		<-started
	}

	start := time.Now()
	resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
		"X-Agy-Ingress-Key": "ingress-secret",
		"Content-Type":      "application/json",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("paced request status=%d, want 429 after shared budget exhaustion", resp.StatusCode)
	}
	if elapsed > 1600*time.Millisecond {
		t.Fatalf("paced request took %s, want <= one shared queue-wait budget (1s)", elapsed)
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits=%d, want 2 while both accounts are saturated", hits.Load())
	}
	close(release)
	for i := 0; i < 2; i++ {
		if status := <-held; status != http.StatusOK {
			t.Fatalf("held request status=%d, want 200", status)
		}
	}
}

func TestNativeIngressPacingClaimHolderDoesNotWaitOrInvertGateOrder(t *testing.T) {
	startedRecord := make(chan struct{})
	releaseRecord := make(chan struct{})
	var recordHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":recordTelemetry") {
			if recordHits.Add(1) == 1 {
				close(startedRecord)
				<-releaseRecord
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	cfg := ingressConfig(upstream.URL)
	cfg.Ingress.MaxConcurrent = 1
	cfg.Ingress.MaxConcurrentAccount = 1
	cfg.Ingress.MinInterval = "0"
	cfg.Ingress.QueueWaitSeconds = 2
	manager := newIngressTestManager(t, cfg, ingressTestAuth(t, "auth-claim", "token-claim", antigravity.OAuthClientUnified))
	router, server := newIngressTestServerWithState(t, cfg, manager, upstream.URL, nil)
	defer router.Close()

	recordDone := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:recordTelemetry", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		recordDone <- resp.StatusCode
	}()
	<-startedRecord

	ordinaryDone := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(`{}`), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		ordinaryDone <- resp.StatusCode
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		server.nativeIngressPacingWaitGate.mu.Lock()
		waiting := server.nativeIngressPacingWaitGate.active > 0
		server.nativeIngressPacingWaitGate.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ordinary request never entered pacing wait")
		}
		time.Sleep(5 * time.Millisecond)
	}

	const body = `{"model":"gemini-helium-high","request":{"labels":{"trajectory_id":"claim-gate-traj","cascade_id":"claim-gate-cascade"}}}`
	claimDone := make(chan int, 1)
	go func() {
		resp := doIngressRequest(t, router.URL, http.MethodPost, "/v1internal:generateContent", []byte(body), map[string]string{
			"X-Agy-Ingress-Key": "ingress-secret",
			"Content-Type":      "application/json",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		claimDone <- resp.StatusCode
	}()
	select {
	case status := <-claimDone:
		if status != http.StatusTooManyRequests {
			t.Fatalf("claim holder status=%d, want immediate 429 while pacing is saturated", status)
		}
	case <-time.After(700 * time.Millisecond):
		t.Fatal("claim holder blocked on pacing/global gate instead of returning 429")
	}

	close(releaseRecord)

	if status := <-recordDone; status != http.StatusOK {
		t.Fatalf("telemetry record status=%d, want 200", status)
	}
	if status := <-ordinaryDone; status != http.StatusOK {
		t.Fatalf("ordinary pacing waiter status=%d, want 200 after slot release", status)
	}
}
