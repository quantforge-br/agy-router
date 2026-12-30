package auth

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestFileTokenStorePersistsAntigravityInferenceVerification(t *testing.T) {
	dir := t.TempDir()
	store := NewFileTokenStore()
	store.SetBaseDir(dir)
	verifiedAt := time.Date(2026, 12, 30, 1, 0, 0, 123000000, time.UTC)
	account := &cliproxyauth.Auth{
		ID:                      "antigravity-verify.json",
		Provider:                "antigravity",
		FileName:                "antigravity-verify.json",
		Status:                  cliproxyauth.StatusActive,
		InferenceVerified:       true,
		LastInferenceVerifiedAt: verifiedAt,
		Metadata: map[string]any{
			"type":          "antigravity",
			"email":         "verify@example.com",
			"access_token":  "access-token",
			"refresh_token": "refresh-token",
			"expired":       time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
	}
	path, errSave := store.Save(context.Background(), account)
	if errSave != nil {
		t.Fatalf("Save() error = %v", errSave)
	}
	raw, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatal(errRead)
	}
	var doc map[string]any
	if errUnmarshal := json.Unmarshal(raw, &doc); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if doc[cliproxyauth.InferenceVerifiedMetadataKey] != true {
		t.Fatalf("saved %s = %#v, want true", cliproxyauth.InferenceVerifiedMetadataKey, doc[cliproxyauth.InferenceVerifiedMetadataKey])
	}
	if doc[cliproxyauth.LastInferenceVerifiedAtMetadataKey] != verifiedAt.Format(time.RFC3339Nano) {
		t.Fatalf("saved %s = %#v, want %q", cliproxyauth.LastInferenceVerifiedAtMetadataKey, doc[cliproxyauth.LastInferenceVerifiedAtMetadataKey], verifiedAt.Format(time.RFC3339Nano))
	}

	findLoaded := func() *cliproxyauth.Auth {
		t.Helper()
		list, errList := store.List(context.Background())
		if errList != nil {
			t.Fatalf("List() error = %v", errList)
		}
		for _, auth := range list {
			if auth != nil && auth.Provider == "antigravity" {
				return auth
			}
		}
		t.Fatal("antigravity credential not returned by List()")
		return nil
	}
	loaded := findLoaded()
	if !loaded.InferenceVerified || !loaded.LastInferenceVerifiedAt.Equal(verifiedAt) {
		t.Fatalf("loaded verification = (%v, %v), want (true, %v)", loaded.InferenceVerified, loaded.LastInferenceVerifiedAt, verifiedAt)
	}

	cleared := loaded.Clone()
	cleared.InferenceVerified = false
	cleared.LastInferenceVerifiedAt = time.Time{}
	if _, errClear := store.Save(context.Background(), cleared); errClear != nil {
		t.Fatalf("Save(cleared) error = %v", errClear)
	}
	raw, errRead = os.ReadFile(path)
	if errRead != nil {
		t.Fatal(errRead)
	}
	doc = nil
	if errUnmarshal := json.Unmarshal(raw, &doc); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if _, exists := doc[cliproxyauth.InferenceVerifiedMetadataKey]; exists {
		t.Fatalf("cleared credential still persisted %s", cliproxyauth.InferenceVerifiedMetadataKey)
	}
	if findLoaded().InferenceVerified {
		t.Fatal("cleared credential reloaded as verified")
	}

	// A persisted marker written by a previous process is restored on load.
	doc[cliproxyauth.InferenceVerifiedMetadataKey] = true
	doc[cliproxyauth.LastInferenceVerifiedAtMetadataKey] = verifiedAt.Format(time.RFC3339Nano)
	raw, errMarshal := json.Marshal(doc)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	if errWrite := os.WriteFile(path, raw, 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	reloaded := findLoaded()
	if !reloaded.InferenceVerified || !reloaded.LastInferenceVerifiedAt.Equal(verifiedAt) {
		t.Fatalf("reloaded verification = (%v, %v), want (true, %v)", reloaded.InferenceVerified, reloaded.LastInferenceVerifiedAt, verifiedAt)
	}
}
