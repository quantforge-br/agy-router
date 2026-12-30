package executor

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestAntigravityTOSPausePersistsAcrossRestart(t *testing.T) {
	prev, hadPrev := antigravityTOSPauseUntil.Load("pool")
	t.Cleanup(func() {
		if hadPrev {
			antigravityTOSPauseUntil.Store("pool", prev)
		} else {
			antigravityTOSPauseUntil.Delete("pool")
		}
	})
	antigravityTOSPauseUntil.Delete("pool")

	cfg := &config.Config{AuthDir: t.TempDir()}
	cfg.Antigravity.TOSPauseWindow = "1h"
	auth := &cliproxyauth.Auth{ID: "antigravity-persist.json", Provider: "antigravity"}
	markAntigravityTOSPause(cfg, auth)

	path := filepath.Join(cfg.AuthDir, antigravityTOSPauseFileName)
	info, errStat := os.Stat(path)
	if errStat != nil {
		t.Fatalf("persisted pause file missing: %v", errStat)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("pause file mode = %04o, want 0600", perm)
	}

	// Simulate a process restart: in-memory deadline is gone.
	antigravityTOSPauseUntil.Delete("pool")
	if !antigravityInTOSPause(cfg, auth) {
		t.Fatal("antigravityInTOSPause() = false after restart, want persisted pause active")
	}
	if remaining, ok := loadAntigravityTOSPause(cfg); !ok || time.Until(remaining) <= 0 {
		t.Fatalf("loadAntigravityTOSPause() = (%v, %v), want future deadline", remaining, ok)
	}

	// Persisting an earlier deadline must not shorten the durable pause.
	longer := time.Now().Add(2 * time.Hour).UnixNano()
	if errWrite := os.WriteFile(path, []byte(strconv.FormatInt(longer, 10)+"\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	persistAntigravityTOSPause(cfg, time.Unix(0, time.Now().Add(time.Hour).UnixNano()))
	if got, ok := readAntigravityTOSPauseFile(path); !ok || got.UnixNano() != longer {
		t.Fatalf("persisted deadline = (%v, %v), want longer %d", got, ok, longer)
	}

	// Empty auth-dir resolves to the default ~/.cli-proxy-api directory.
	home := t.TempDir()
	t.Setenv("HOME", home)
	defaultDir := filepath.Join(home, ".cli-proxy-api")
	if errMkdir := os.MkdirAll(defaultDir, 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	defaultCfg := &config.Config{}
	persistAntigravityTOSPause(defaultCfg, time.Now().Add(time.Hour))
	if _, errStat := os.Stat(filepath.Join(defaultDir, antigravityTOSPauseFileName)); errStat != nil {
		t.Fatalf("default auth-dir pause file missing: %v", errStat)
	}

	// An expired persisted deadline must not keep the pool paused.
	antigravityTOSPauseUntil.Delete("pool")
	expired := strconv.FormatInt(time.Now().Add(-time.Minute).UnixNano(), 10) + "\n"
	if errWrite := os.WriteFile(path, []byte(expired), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if antigravityInTOSPause(cfg, auth) {
		t.Fatal("antigravityInTOSPause() = true for an expired persisted pause")
	}
}
