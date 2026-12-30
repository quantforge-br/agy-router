package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gofrs/flock"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
	log "github.com/sirupsen/logrus"
)

const (
	// Keep the durable state file out of the auth .json discovery paths used by
	// FileTokenStore and the watcher; the file is still JSON encoded internally.
	nativeIngressTrajectoryStoreFileName    = ".antigravity-trajectory-affinity.state"
	nativeIngressTrajectoryStoreVersion     = 1
	nativeIngressTrajectoryPersistThreshold = 5 * time.Minute
	nativeIngressTrajectoryLockSuffix       = ".lock"
)

type nativeIngressTrajectoryRecord struct {
	AuthID            string `json:"auth_id"`
	ExpiresAtUnixNano int64  `json:"expires_at_unix_nano"`
}

type nativeIngressTrajectoryFile struct {
	Version int                                      `json:"version"`
	Entries map[string]nativeIngressTrajectoryRecord `json:"entries"`
}

// nativeIngressTrajectoryStore persists first-owner-wins trajectory ownership
// so native ingress continuity survives router restarts and deploys. The
// in-memory map is the hot path; a non-.json state file under the auth
// directory is updated atomically with an inter-process file lock. Deployments
// with multiple active replicas must share the auth directory and durable
// session storage; this store serializes ownership writes across processes but
// session-affinity itself remains process-local.
type nativeIngressTrajectoryStore struct {
	mu          sync.Mutex
	path        string
	lockPath    string
	entries     map[string]nativeIngressTrajectoryRecord
	loadErr     error
	now         func() time.Time
	claims      map[string]chan struct{}
	fileExists  bool
	fileSize    int64
	fileModTime time.Time
	syncDir     func(string) error
}

func newNativeIngressTrajectoryStore(cfg *config.Config) *nativeIngressTrajectoryStore {
	store := &nativeIngressTrajectoryStore{
		entries: make(map[string]nativeIngressTrajectoryRecord),
		claims:  make(map[string]chan struct{}),
		now:     time.Now,
	}
	if cfg == nil {
		return store
	}
	authDir, errResolve := util.ResolveAuthDir(strings.TrimSpace(cfg.AuthDir))
	if errResolve != nil {
		store.loadErr = fmt.Errorf("antigravity trajectory affinity store: resolve auth dir: %w", errResolve)
		log.Warnf("%v", store.loadErr)
		return store
	}
	if strings.TrimSpace(authDir) == "" {
		store.loadErr = errors.New("antigravity trajectory affinity store: auth dir is empty")
		log.Warnf("%v", store.loadErr)
		return store
	}
	store.path = filepath.Join(authDir, nativeIngressTrajectoryStoreFileName)
	store.lockPath = store.path + nativeIngressTrajectoryLockSuffix
	info, errStat := os.Stat(store.path)
	if errStat != nil {
		if errors.Is(errStat, fs.ErrNotExist) {
			return store
		}
		store.loadErr = fmt.Errorf("antigravity trajectory affinity store: stat %s: %w", store.path, errStat)
		log.Warnf("%v", store.loadErr)
		return store
	}
	if info.IsDir() {
		store.loadErr = fmt.Errorf("antigravity trajectory affinity store: %s is a directory", store.path)
		log.Warnf("%v", store.loadErr)
		return store
	}
	entries, errLoad := readNativeIngressTrajectoryFile(store.path)
	if errLoad != nil {
		store.loadErr = errLoad
		log.Warnf("%v", errLoad)
		return store
	}
	store.entries = entries
	store.fileExists = true
	store.fileSize = info.Size()
	store.fileModTime = info.ModTime()
	return store
}

func newNativeIngressTrajectoryMemoryStore() *nativeIngressTrajectoryStore {
	return &nativeIngressTrajectoryStore{
		entries: make(map[string]nativeIngressTrajectoryRecord),
		claims:  make(map[string]chan struct{}),
		now:     time.Now,
	}
}

func (s *Server) trajectoryStore() *nativeIngressTrajectoryStore {
	if s == nil {
		return newNativeIngressTrajectoryMemoryStore()
	}
	s.nativeIngressTrajectoryMu.Lock()
	defer s.nativeIngressTrajectoryMu.Unlock()
	if s.nativeIngressTrajectories == nil {
		s.nativeIngressTrajectories = newNativeIngressTrajectoryMemoryStore()
	}
	return s.nativeIngressTrajectories
}

func readNativeIngressTrajectoryFile(path string) (map[string]nativeIngressTrajectoryRecord, error) {
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		if errors.Is(errRead, fs.ErrNotExist) {
			return make(map[string]nativeIngressTrajectoryRecord), nil
		}
		return nil, fmt.Errorf("antigravity trajectory affinity store: read %s: %w", path, errRead)
	}
	var doc nativeIngressTrajectoryFile
	if errUnmarshal := json.Unmarshal(raw, &doc); errUnmarshal != nil {
		return nil, fmt.Errorf("antigravity trajectory affinity store: parse %s: %w", path, errUnmarshal)
	}
	if doc.Version != nativeIngressTrajectoryStoreVersion {
		return nil, fmt.Errorf("antigravity trajectory affinity store: unsupported version %d", doc.Version)
	}
	if len(doc.Entries) > nativeIngressAffinityMaxEntries {
		return nil, fmt.Errorf("antigravity trajectory affinity store: %d entries exceed capacity %d", len(doc.Entries), nativeIngressAffinityMaxEntries)
	}
	entries := make(map[string]nativeIngressTrajectoryRecord, len(doc.Entries))
	for rawID, record := range doc.Entries {
		trajectoryID := strings.TrimSpace(rawID)
		if trajectoryID == "" {
			return nil, fmt.Errorf("antigravity trajectory affinity store: empty trajectory identifier in %s", path)
		}
		if strings.TrimSpace(record.AuthID) == "" || record.ExpiresAtUnixNano <= 0 {
			return nil, fmt.Errorf("antigravity trajectory affinity store: invalid record for trajectory %q in %s", trajectoryID, path)
		}
		entries[trajectoryID] = nativeIngressTrajectoryRecord{
			AuthID:            strings.TrimSpace(record.AuthID),
			ExpiresAtUnixNano: record.ExpiresAtUnixNano,
		}
	}
	return entries, nil
}

func (s *nativeIngressTrajectoryStore) acquireDiskLock() (func(), error) {
	if s == nil || s.path == "" {
		return func() {}, nil
	}
	lock := flock.New(s.lockPath, flock.SetPermissions(0o600))
	if errLock := lock.Lock(); errLock != nil {
		return nil, fmt.Errorf("antigravity trajectory affinity store: lock %s: %w", s.lockPath, errLock)
	}
	return func() {
		if errClose := lock.Close(); errClose != nil {
			log.Warnf("antigravity trajectory affinity store: release lock %s: %v", s.lockPath, errClose)
		}
	}, nil
}

func (s *nativeIngressTrajectoryStore) writeEntriesLocked(entries map[string]nativeIngressTrajectoryRecord) error {
	if s == nil || s.path == "" {
		return nil
	}
	var previousBytes []byte
	previousExists := s.fileExists
	if previousExists {
		var errRead error
		previousBytes, errRead = os.ReadFile(s.path)
		if errRead != nil {
			return fmt.Errorf("antigravity trajectory affinity store: read previous state: %w", errRead)
		}
	}
	doc := nativeIngressTrajectoryFile{
		Version: nativeIngressTrajectoryStoreVersion,
		Entries: entries,
	}
	raw, errMarshal := json.Marshal(doc)
	if errMarshal != nil {
		return fmt.Errorf("antigravity trajectory affinity store: marshal: %w", errMarshal)
	}
	raw = append(raw, '\n')
	if errWrite := misc.WriteFileAtomic(s.path, raw, 0o600); errWrite != nil {
		return fmt.Errorf("antigravity trajectory affinity store: write %s: %w", s.path, errWrite)
	}
	syncDir := s.syncDir
	if syncDir == nil {
		syncDir = misc.SyncDirectory
	}
	if errSync := syncDir(filepath.Dir(s.path)); errSync != nil {
		return s.rollbackTrajectoryWriteLocked(previousBytes, previousExists, fmt.Errorf("antigravity trajectory affinity store: sync directory: %w", errSync))
	}
	info, errStat := os.Stat(s.path)
	if errStat != nil {
		return s.rollbackTrajectoryWriteLocked(previousBytes, previousExists, fmt.Errorf("antigravity trajectory affinity store: stat %s after write: %w", s.path, errStat))
	}
	s.fileExists = true
	s.fileSize = info.Size()
	s.fileModTime = info.ModTime()
	return nil
}

func (s *nativeIngressTrajectoryStore) rollbackTrajectoryWriteLocked(previous []byte, previousExists bool, cause error) error {
	if previousExists {
		if errRestore := misc.WriteFileAtomic(s.path, previous, 0o600); errRestore != nil {
			s.loadErr = fmt.Errorf("antigravity trajectory affinity store: rollback after %v failed: %w", cause, errRestore)
			return s.loadErr
		}
		syncDir := s.syncDir
		if syncDir == nil {
			syncDir = misc.SyncDirectory
		}
		if errSync := syncDir(filepath.Dir(s.path)); errSync != nil {
			s.loadErr = fmt.Errorf("antigravity trajectory affinity store: rollback sync after %v failed: %w", cause, errSync)
			return s.loadErr
		}
		info, errStat := os.Stat(s.path)
		if errStat != nil {
			s.loadErr = fmt.Errorf("antigravity trajectory affinity store: rollback stat after %v failed: %w", cause, errStat)
			return s.loadErr
		}
		s.fileExists = true
		s.fileSize = info.Size()
		s.fileModTime = info.ModTime()
		return cause
	}
	if errRemove := os.Remove(s.path); errRemove != nil && !errors.Is(errRemove, fs.ErrNotExist) {
		s.loadErr = fmt.Errorf("antigravity trajectory affinity store: rollback remove after %v failed: %w", cause, errRemove)
		return s.loadErr
	}
	syncDir := s.syncDir
	if syncDir == nil {
		syncDir = misc.SyncDirectory
	}
	if errSync := syncDir(filepath.Dir(s.path)); errSync != nil {
		s.loadErr = fmt.Errorf("antigravity trajectory affinity store: rollback remove sync after %v failed: %w", cause, errSync)
		return s.loadErr
	}
	s.fileExists = false
	s.fileSize = 0
	s.fileModTime = time.Time{}
	return cause
}

func purgeExpiredNativeIngressTrajectories(entries map[string]nativeIngressTrajectoryRecord, now int64) {
	for trajectoryID, record := range entries {
		if record.ExpiresAtUnixNano <= now {
			delete(entries, trajectoryID)
		}
	}
}

func nativeIngressTrajectoryExpiry(now time.Time) int64 {
	return now.Add(nativeIngressTrajectoryAffinityTTL).UnixNano()
}

// refreshFromDiskLocked keeps the in-memory ownership snapshot aligned with the
// durable file and fails closed when persisted state disappears, becomes
// unreadable, exceeds capacity, or conflicts with an active in-memory owner.
func (s *nativeIngressTrajectoryStore) refreshFromDiskLocked(now int64) error {
	if s.path == "" {
		return nil
	}
	info, errStat := os.Stat(s.path)
	if errStat != nil {
		if errors.Is(errStat, fs.ErrNotExist) {
			if len(s.entries) > 0 || s.fileExists {
				return fmt.Errorf("antigravity trajectory affinity store: persisted ownership file %s is missing", s.path)
			}
			return nil
		}
		return fmt.Errorf("antigravity trajectory affinity store: stat %s: %w", s.path, errStat)
	}
	if info.IsDir() {
		return fmt.Errorf("antigravity trajectory affinity store: %s is a directory", s.path)
	}
	if s.fileExists && info.Size() == s.fileSize && info.ModTime().Equal(s.fileModTime) {
		return nil
	}
	diskEntries, errRead := readNativeIngressTrajectoryFile(s.path)
	if errRead != nil {
		return errRead
	}
	purgeExpiredNativeIngressTrajectories(diskEntries, now)
	if s.entries == nil {
		s.entries = make(map[string]nativeIngressTrajectoryRecord)
	}
	purgeExpiredNativeIngressTrajectories(s.entries, now)
	for trajectoryID, memoryRecord := range s.entries {
		diskRecord, okDisk := diskEntries[trajectoryID]
		if !okDisk {
			return fmt.Errorf("antigravity trajectory affinity store: active ownership for %q is missing from persisted state", trajectoryID)
		}
		if diskRecord.AuthID != memoryRecord.AuthID {
			return fmt.Errorf("antigravity trajectory affinity store: conflicting owners for %q", trajectoryID)
		}
	}
	for trajectoryID, diskRecord := range diskEntries {
		if memoryRecord, okMemory := s.entries[trajectoryID]; okMemory && memoryRecord.ExpiresAtUnixNano > diskRecord.ExpiresAtUnixNano {
			diskRecord.ExpiresAtUnixNano = memoryRecord.ExpiresAtUnixNano
			diskEntries[trajectoryID] = diskRecord
		}
	}
	s.entries = diskEntries
	s.fileExists = true
	s.fileSize = info.Size()
	s.fileModTime = info.ModTime()
	return nil
}

// claimFirstOwner serializes owner selection for a trajectory that has no
// persisted owner yet. This prevents concurrent first requests from letting
// session-affinity bind the same conversation to different accounts before the
// trajectory reservation wins. The returned release function must be called
// after reserve succeeds (or after selection/preparation fails).
func (s *nativeIngressTrajectoryStore) claimFirstOwner(ctx context.Context, trajectoryID string) (func(), error) {
	trajectoryID = strings.TrimSpace(trajectoryID)
	if s == nil || trajectoryID == "" {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		s.mu.Lock()
		if s.claims == nil {
			s.claims = make(map[string]chan struct{})
		}
		if waitCh, busy := s.claims[trajectoryID]; busy {
			s.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		claim := make(chan struct{})
		s.claims[trajectoryID] = claim
		s.mu.Unlock()
		return func() {
			s.mu.Lock()
			delete(s.claims, trajectoryID)
			close(claim)
			s.mu.Unlock()
		}, nil
	}
}

// lookup returns the persisted owner of trajectoryID. A missing entry is not an
// error; read, parse, lock, or consistency errors are returned so callers fail
// closed instead of falling through to a different account.
func (s *nativeIngressTrajectoryStore) lookup(trajectoryID string) (string, error) {
	if s == nil {
		return "", nil
	}
	trajectoryID = strings.TrimSpace(trajectoryID)
	if trajectoryID == "" {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return "", s.loadErr
	}
	nowFn := s.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UnixNano()
	if errRefresh := s.refreshFromDiskLocked(now); errRefresh != nil {
		return "", errRefresh
	}
	if s.entries == nil {
		s.entries = make(map[string]nativeIngressTrajectoryRecord)
	}
	purgeExpiredNativeIngressTrajectories(s.entries, now)
	if record, ok := s.entries[trajectoryID]; ok {
		return record.AuthID, nil
	}
	return "", nil
}

// reserve atomically records candidateAuthID as the first owner of
// trajectoryID and returns the actual owner. Concurrent or concurrent-process
// callers always observe one owner; persistence or capacity errors fail closed.
func (s *nativeIngressTrajectoryStore) reserve(trajectoryID, candidateAuthID string) (string, error) {
	if s == nil {
		return strings.TrimSpace(candidateAuthID), nil
	}
	trajectoryID = strings.TrimSpace(trajectoryID)
	candidateAuthID = strings.TrimSpace(candidateAuthID)
	if trajectoryID == "" {
		return candidateAuthID, nil
	}
	if candidateAuthID == "" {
		return "", errors.New("antigravity trajectory affinity store: empty candidate auth id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return "", s.loadErr
	}
	nowFn := s.now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowTime := nowFn()
	now := nowTime.UnixNano()
	if s.entries == nil {
		s.entries = make(map[string]nativeIngressTrajectoryRecord)
	}
	if errRefresh := s.refreshFromDiskLocked(now); errRefresh != nil {
		return "", errRefresh
	}
	purgeExpiredNativeIngressTrajectories(s.entries, now)

	if record, ok := s.entries[trajectoryID]; ok {
		if record.AuthID != candidateAuthID {
			return record.AuthID, nil
		}
		return s.extendOwnerLocked(trajectoryID, record, nowTime, false)
	}

	if s.path == "" {
		if len(s.entries) >= nativeIngressAffinityMaxEntries {
			return "", fmt.Errorf("antigravity trajectory affinity store: capacity %d exhausted", nativeIngressAffinityMaxEntries)
		}
		s.entries[trajectoryID] = nativeIngressTrajectoryRecord{
			AuthID:            candidateAuthID,
			ExpiresAtUnixNano: nativeIngressTrajectoryExpiry(nowTime),
		}
		return candidateAuthID, nil
	}

	release, errLock := s.acquireDiskLock()
	if errLock != nil {
		return "", errLock
	}
	defer release()

	if errRefresh := s.refreshFromDiskLocked(now); errRefresh != nil {
		return "", errRefresh
	}
	purgeExpiredNativeIngressTrajectories(s.entries, now)
	if record, ok := s.entries[trajectoryID]; ok {
		if record.AuthID != candidateAuthID {
			return record.AuthID, nil
		}
		return s.extendOwnerLocked(trajectoryID, record, nowTime, true)
	}
	if len(s.entries) >= nativeIngressAffinityMaxEntries {
		return "", fmt.Errorf("antigravity trajectory affinity store: capacity %d exhausted", nativeIngressAffinityMaxEntries)
	}
	previous := s.entries[trajectoryID]
	s.entries[trajectoryID] = nativeIngressTrajectoryRecord{
		AuthID:            candidateAuthID,
		ExpiresAtUnixNano: nativeIngressTrajectoryExpiry(nowTime),
	}
	if errWrite := s.writeEntriesLocked(s.entries); errWrite != nil {
		delete(s.entries, trajectoryID)
		if previous.AuthID != "" {
			s.entries[trajectoryID] = previous
		}
		return "", errWrite
	}
	return candidateAuthID, nil
}

func (s *nativeIngressTrajectoryStore) extendOwnerLocked(
	trajectoryID string,
	record nativeIngressTrajectoryRecord,
	nowTime time.Time,
	diskLockHeld bool,
) (string, error) {
	wantExpiry := nativeIngressTrajectoryExpiry(nowTime)
	if wantExpiry-record.ExpiresAtUnixNano < nativeIngressTrajectoryPersistThreshold.Nanoseconds() {
		return record.AuthID, nil
	}
	if s.path == "" {
		record.ExpiresAtUnixNano = wantExpiry
		s.entries[trajectoryID] = record
		return record.AuthID, nil
	}
	release := func() {}
	if !diskLockHeld {
		var errLock error
		release, errLock = s.acquireDiskLock()
		if errLock != nil {
			return "", errLock
		}
		defer release()
	}
	now := nowTime.UnixNano()
	if errRefresh := s.refreshFromDiskLocked(now); errRefresh != nil {
		return "", errRefresh
	}
	purgeExpiredNativeIngressTrajectories(s.entries, now)
	current, ok := s.entries[trajectoryID]
	if !ok {
		return "", fmt.Errorf("antigravity trajectory affinity store: ownership for %q disappeared during refresh", trajectoryID)
	}
	if current.AuthID != record.AuthID {
		return "", fmt.Errorf("antigravity trajectory affinity store: conflicting owners for %q", trajectoryID)
	}
	previous := current
	current.ExpiresAtUnixNano = wantExpiry
	s.entries[trajectoryID] = current
	if errWrite := s.writeEntriesLocked(s.entries); errWrite != nil {
		s.entries[trajectoryID] = previous
		return "", errWrite
	}
	return current.AuthID, nil
}

// touch refreshes the sliding expiry for an already established owner after a
// successful request. Failures are returned for logging; callers keep serving
// because the explicit reservation was already persisted before the upstream
// attempt.
func (s *nativeIngressTrajectoryStore) touch(trajectoryID, authID string) error {
	owner, errReserve := s.reserve(trajectoryID, authID)
	if errReserve != nil {
		return errReserve
	}
	if owner != "" && owner != strings.TrimSpace(authID) {
		return fmt.Errorf("antigravity trajectory affinity store: trajectory %q is owned by %q, not %q", trajectoryID, owner, authID)
	}
	return nil
}
