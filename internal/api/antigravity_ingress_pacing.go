package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	nativeIngressAccountIdleTTL    = 10 * time.Minute
	nativeIngressAccountMaxEntries = 1024
	// nativeIngressPacingWaitLimit bounds requests that temporarily release the
	// global ingress gate while waiting for per-account admission. It keeps
	// buffered request bodies bounded while preventing a saturated account from
	// occupying the global gate and blocking other accounts.
	nativeIngressPacingWaitLimit = 2
)

var errNativeIngressAccountPaced = errors.New("antigravity account admission pacing limit exceeded")
var errNativeIngressGateSaturated = errors.New("native ingress at capacity")

// nativeIngressAccountLimiter bounds simultaneous requests and admission rate
// per selected Antigravity credential. It is shared by generation and telemetry
// paths while the global ingress gates continue to bound total in-flight work.
type nativeIngressAccountLimiter struct {
	mu      sync.Mutex
	entries map[string]*nativeIngressAccountBucket
	now     func() time.Time
}

type nativeIngressAccountBucket struct {
	active      int
	nextAllowed time.Time
	lastUsed    time.Time
	waiters     []*nativeIngressAccountWaiter
	notify      chan struct{}
}

// nativeIngressAccountWaiter must be non-zero-sized so pointer identity is
// unique; pointers to distinct zero-sized values may compare equal in Go.
type nativeIngressAccountWaiter struct{ _ byte }

func (l *nativeIngressAccountLimiter) currentTime() time.Time {
	if l != nil && l.now != nil {
		return l.now()
	}
	return time.Now()
}

// acquire reserves a per-account admission slot. It returns a release function
// when admitted, or errNativeIngressAccountPaced with a Retry-After hint when
// the bounded wait expires.
func (l *nativeIngressAccountLimiter) acquire(ctx context.Context, accountID string, limit int, minInterval, wait time.Duration) (func(), time.Duration, error) {
	accountID = strings.TrimSpace(accountID)
	if l == nil || accountID == "" || (limit <= 0 && minInterval <= 0) {
		return func() {}, 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := l.now
	if nowFn == nil {
		nowFn = time.Now
	}
	waiter := &nativeIngressAccountWaiter{}
	queued := false
	var bucket *nativeIngressAccountBucket
	deadline := nowFn().Add(wait)
	for {
		if errCtx := ctx.Err(); errCtx != nil {
			l.mu.Lock()
			if queued {
				l.removeWaiterLocked(bucket, waiter)
			}
			l.mu.Unlock()
			return nil, 0, errCtx
		}
		now := nowFn()
		l.mu.Lock()
		if l.entries == nil {
			l.entries = make(map[string]*nativeIngressAccountBucket)
		}
		l.evictIdleLocked(now)
		bucket = l.entries[accountID]
		if bucket == nil {
			if !l.evictForCapacityLocked(now) {
				l.mu.Unlock()
				return nil, time.Second, errNativeIngressAccountPaced
			}
			bucket = &nativeIngressAccountBucket{nextAllowed: now, notify: make(chan struct{})}
			l.entries[accountID] = bucket
		}
		bucket.lastUsed = now
		if !queued {
			bucket.waiters = append(bucket.waiters, waiter)
			queued = true
		}
		head := len(bucket.waiters) > 0 && bucket.waiters[0] == waiter
		capacityOK := limit <= 0 || bucket.active < limit
		if head && capacityOK && !now.Before(bucket.nextAllowed) {
			bucket.waiters = bucket.waiters[1:]
			bucket.active++
			if minInterval > 0 {
				bucket.nextAllowed = now.Add(minInterval)
			} else {
				bucket.nextAllowed = now
			}
			if len(bucket.waiters) > 0 {
				l.broadcastLocked(bucket)
			}
			l.mu.Unlock()
			var once sync.Once
			release := func() {
				once.Do(func() {
					l.mu.Lock()
					if bucket.active > 0 {
						bucket.active--
					}
					bucket.lastUsed = l.currentTime()
					l.broadcastLocked(bucket)
					l.mu.Unlock()
				})
			}
			return release, 0, nil
		}
		if wait <= 0 || !now.Before(deadline) {
			l.removeWaiterLocked(bucket, waiter)
			retryAfter := l.retryAfterLocked(bucket, limit, minInterval, now)
			l.mu.Unlock()
			return nil, retryAfter, errNativeIngressAccountPaced
		}
		wakeAt := deadline
		if head && capacityOK && bucket.nextAllowed.Before(wakeAt) {
			wakeAt = bucket.nextAllowed
		}
		notify := bucket.notify
		l.mu.Unlock()

		remaining := wakeAt.Sub(now)
		if remaining < 0 {
			remaining = 0
		}
		timer := time.NewTimer(remaining)
		select {
		case <-timer.C:
		case <-notify:
		case <-ctx.Done():
			timer.Stop()
			l.mu.Lock()
			l.removeWaiterLocked(bucket, waiter)
			l.mu.Unlock()
			return nil, 0, ctx.Err()
		}
		timer.Stop()
	}
}

func (l *nativeIngressAccountLimiter) removeWaiterLocked(bucket *nativeIngressAccountBucket, waiter *nativeIngressAccountWaiter) {
	if bucket == nil || waiter == nil {
		return
	}
	index := slices.Index(bucket.waiters, waiter)
	if index < 0 {
		return
	}
	bucket.waiters = slices.Delete(bucket.waiters, index, index+1)
	if index == 0 && len(bucket.waiters) > 0 {
		l.broadcastLocked(bucket)
	}
}

func (l *nativeIngressAccountLimiter) retryAfterLocked(bucket *nativeIngressAccountBucket, limit int, minInterval time.Duration, now time.Time) time.Duration {
	if bucket == nil {
		return time.Second
	}
	retryAfter := time.Second
	if limit > 0 && bucket.active >= limit {
		retryAfter = time.Second
	}
	if bucket.nextAllowed.After(now) {
		delay := bucket.nextAllowed.Sub(now)
		if delay > retryAfter {
			retryAfter = delay
		}
	}
	if len(bucket.waiters) > 0 && minInterval > 0 {
		delay := time.Duration(len(bucket.waiters)) * minInterval
		if delay > retryAfter {
			retryAfter = delay
		}
	}
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return retryAfter
}

func (l *nativeIngressAccountLimiter) broadcastLocked(bucket *nativeIngressAccountBucket) {
	if bucket == nil {
		return
	}
	if bucket.notify != nil {
		close(bucket.notify)
	}
	bucket.notify = make(chan struct{})
}

func (l *nativeIngressAccountLimiter) evictIdleLocked(now time.Time) {
	for accountID, bucket := range l.entries {
		if bucket == nil {
			delete(l.entries, accountID)
			continue
		}
		if bucket.active == 0 && len(bucket.waiters) == 0 &&
			!now.Before(bucket.nextAllowed) &&
			now.Sub(bucket.lastUsed) >= nativeIngressAccountIdleTTL {
			delete(l.entries, accountID)
		}
	}
}

func (l *nativeIngressAccountLimiter) evictForCapacityLocked(now time.Time) bool {
	for len(l.entries) >= nativeIngressAccountMaxEntries {
		oldestID := ""
		var oldest time.Time
		for accountID, bucket := range l.entries {
			if bucket == nil {
				delete(l.entries, accountID)
				continue
			}
			if bucket.active != 0 || len(bucket.waiters) != 0 || now.Before(bucket.nextAllowed) {
				continue
			}
			if oldestID == "" || bucket.lastUsed.Before(oldest) {
				oldestID = accountID
				oldest = bucket.lastUsed
			}
		}
		if oldestID == "" {
			return false
		}
		delete(l.entries, oldestID)
	}
	return true
}
