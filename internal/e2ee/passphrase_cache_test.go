package e2ee

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestRememberDevicePassphrase(t *testing.T) {
	keyring.MockInit()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "device.json")
	vault := NewVault(nil, "", path)
	fixture, err := randomBytes(32)
	must(t, err)
	passphrase := []byte(encoding.EncodeToString(fixture))
	must(t, vault.saveIdentity(identity{Version: 1, VaultID: "fixture"}, passphrase))

	got, err := vault.CachedPassphrase(ctx)
	must(t, err)
	if got != nil {
		t.Fatal("a new device has a cached passphrase")
	}
	must(t, vault.RememberPassphrase(ctx, passphrase))

	cachePath := path + passphraseCacheSuffix
	raw, err := os.ReadFile(cachePath)
	must(t, err)
	account, err := vault.cacheAccount()
	must(t, err)
	wrappingKey, err := keyring.Get(keyringService, account)
	must(t, err)
	if bytes.Contains(raw, passphrase) || bytes.Contains(raw, []byte(wrappingKey)) {
		t.Fatal("the passphrase cache contains a cleartext credential")
	}
	info, err := os.Stat(cachePath)
	must(t, err)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected passphrase cache permissions: %v", info.Mode().Perm())
	}

	// A new CLI invocation can use the cache without another prompt.
	next := NewVault(nil, "", path)
	got, err = next.CachedPassphrase(ctx)
	must(t, err)
	if !bytes.Equal(got, passphrase) {
		t.Fatal("could not recover the cached passphrase")
	}
	must(t, keyring.Delete(keyringService, account))
	if got, err = next.CachedPassphrase(ctx); got != nil || err == nil {
		t.Fatal("the cache was accessible without the system credential key")
	}
	must(t, keyring.Set(keyringService, account, wrappingKey))

	// Replacing the identity invalidates the cached passphrase, even at the same path.
	must(t, vault.saveIdentity(identity{Version: 1, VaultID: "replacement"}, passphrase))
	if got, err = next.CachedPassphrase(ctx); got != nil || err == nil {
		t.Fatal("a passphrase cache was reused for a replacement identity")
	}

	must(t, next.ForgetPassphrase(ctx))
	if _, err := os.Stat(cachePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the encrypted cache file was not cleared")
	}
	if _, err := keyring.Get(keyringService, account); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("the cache key was not cleared")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("forgetting the passphrase changed the device identity")
	}
}
