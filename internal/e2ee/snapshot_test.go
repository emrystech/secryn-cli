package e2ee

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secryn/secryn-cli/internal/client"
)

func TestEncryptedSnapshotAuthenticatesOwnerAndOpensOnlySelectedValues(t *testing.T) {
	owner, seed, err := newOwner()
	must(t, err)
	private, err := newDevice()
	must(t, err)
	public, err := devicePublic(private)
	must(t, err)
	key := bytes.Repeat([]byte{7}, 32)
	s := &Snapshot{Version: 1, VaultID: "vault-a", Sequence: 1, Epoch: 1, Owner: owner}
	device, err := wrapForDevice(s, public, key)
	must(t, err)
	s.Devices = []Device{device}

	first, err := encryptRecord(s, key, "", "FIRST_SECRET", []byte("First confidential value"))
	must(t, err)
	second, err := encryptRecord(s, key, "", "SECOND_SECRET", []byte("Second confidential value"))
	must(t, err)
	// Keep a correctly signed snapshot while making the unselected value undecryptable.
	second.Value = first.Value
	s.Secrets = []record{first, second}
	signed, err := signSnapshot(s, seed)
	must(t, err)
	decoded, err := decode(signed.Document, -1)
	must(t, err)
	for _, secret := range []string{"FIRST_SECRET", "SECOND_SECRET", "First confidential value", "Second confidential value", seed, private} {
		if bytes.Contains(decoded, []byte(secret)) {
			t.Fatal("snapshot contains private data in the clear")
		}
	}
	snapshot, err := verifySnapshot(&signed, s.VaultID, owner)
	must(t, err)
	valueKey, err := openDevice(snapshot, device, private)
	must(t, err)
	if !bytes.Equal(key, valueKey) {
		t.Fatal("wrong vault key")
	}
	entries, err := selectSecrets(snapshot, valueKey, []string{"FIRST_SECRET"}, true)
	must(t, err)
	if len(entries) != 1 || entries[0].Name != "FIRST_SECRET" || entries[0].Value != "First confidential value" {
		t.Fatalf("unexpected selection: %+v", entries)
	}
	if _, err := selectSecrets(snapshot, valueKey, nil, true); err == nil {
		t.Fatal("accepted a value whose associated data belongs to another record")
	}
	if _, err := verifySnapshot(&signed, "other-vault", owner); err == nil {
		t.Fatal("accepted a snapshot from another vault")
	}
	signed.Signature = encoding.EncodeToString(make([]byte, 64))
	if _, err := verifySnapshot(&signed, s.VaultID, owner); err == nil {
		t.Fatal("accepted an invalid owner signature")
	}
}

func TestPinnedDeviceRejectsRollbackAndFork(t *testing.T) {
	v := NewVault(nil, "", filepath.Join(t.TempDir(), "device"))
	owner, seed, err := newOwner()
	must(t, err)
	s := &Snapshot{Version: 1, VaultID: "vault", Sequence: 2, Epoch: 1, Owner: owner}
	latest, err := signSnapshot(s, seed)
	must(t, err)
	must(t, v.observe(s, &latest))
	must(t, v.observe(s, &latest))

	s.Epoch = 2
	fork, err := signSnapshot(s, seed)
	must(t, err)
	if err := v.observe(s, &fork); err == nil {
		t.Fatal("accepted another snapshot with the saved sequence number")
	}
	s.Sequence, s.Epoch = 1, 1
	old, err := signSnapshot(s, seed)
	must(t, err)
	if err := v.observe(s, &old); err == nil {
		t.Fatal("accepted a snapshot older than the saved checkpoint")
	}
}

func TestVaultKeyRotationKeepsRecordsReadableForRemainingDevice(t *testing.T) {
	oldKey := bytes.Repeat([]byte{1}, 32)
	newKey := bytes.Repeat([]byte{2}, 32)
	old := &Snapshot{VaultID: "vault", Epoch: 1, Sequence: 1}
	next := &Snapshot{VaultID: "vault", Epoch: 2, Sequence: 2}
	r, err := encryptRecord(old, oldKey, "", "TEST_NAME", []byte("test value"))
	must(t, err)
	must(t, rewrapRecord(old, next, &r, oldKey, newKey))
	if _, err := decryptRecord(next, oldKey, r, nil, true); err == nil {
		t.Fatal("retired key can open a secret key from the new epoch")
	}
	entry, err := decryptRecord(next, newKey, r, nil, true)
	must(t, err)
	if entry.Name != "TEST_NAME" || entry.Value != "test value" {
		t.Fatalf("rotation changed the selected record: %+v", entry)
	}
}

func TestEncryptedIdentityRecoveryRequiresItsPassphrase(t *testing.T) {
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("unexpected network request")
	}))
	defer host.Close()
	api, err := client.New(host.URL, "token", host.Client())
	must(t, err)
	path := filepath.Join(t.TempDir(), "owner.identity")
	v := NewVault(api, "test-vault", path)
	private, err := newDevice()
	must(t, err)
	owner, seed, err := newOwner()
	must(t, err)
	identity := identity{Version: 1, VaultID: "vault", Owner: owner, OwnerSeed: seed, DevicePrivate: private}
	passphrase := []byte("test recovery passphrase")
	must(t, v.saveIdentity(identity, passphrase))
	raw, err := os.ReadFile(path)
	must(t, err)
	if bytes.Contains(raw, []byte(seed)) || bytes.Contains(raw, []byte(private)) {
		t.Fatal("identity file contains a clear key")
	}
	if _, err := v.Read(context.Background(), []byte("wrong passphrase"), nil, true); err == nil ||
		!strings.Contains(err.Error(), "could not unlock") {
		t.Fatalf("wrong passphrase returned %v", err)
	}
	got, err := v.readIdentity(passphrase)
	must(t, err)
	if got != identity {
		t.Fatal("identity recovery returned the wrong key data")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
