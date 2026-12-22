package e2ee

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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

func TestReadBrowserVaultAfterSnapshotFormatChanges(t *testing.T) {
	const vaultID = "vault"
	owner, seed, err := newOwner()
	must(t, err)
	ownerDevice, err := newDevice()
	must(t, err)
	ownerPublic, err := devicePublic(ownerDevice)
	must(t, err)
	vaultKey, err := randomBytes(32)
	must(t, err)
	snapshot := &Snapshot{Version: 1, VaultID: vaultID, Sequence: 1, Epoch: 1, Owner: owner, Secrets: []record{}}
	device, err := wrapForDevice(snapshot, ownerPublic, vaultKey)
	must(t, err)
	snapshot.Devices = []Device{device}
	var current atomic.Pointer[client.E2EEEnvelope]
	publish := func() {
		signed, err := signSnapshot(snapshot, seed)
		must(t, err)
		current.Store(&signed)
	}
	publish()
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.E2EEState{VaultID: vaultID, Snapshot: current.Load()})
	}))
	defer host.Close()
	api, err := client.New(host.URL, "fixture-access-key", host.Client())
	must(t, err)
	vault := NewVault(api, snapshot.VaultID, filepath.Join(t.TempDir(), "device.json"))
	passphrase := []byte("disposable test passphrase")
	ownerFingerprint, err := identityFingerprint(owner)
	must(t, err)
	ctx := context.Background()
	request, err := vault.Request(ctx, passphrase, ownerFingerprint)
	must(t, err)
	approved, err := wrapForDevice(snapshot, request.Key, vaultKey)
	must(t, err)
	snapshot.Devices = append(snapshot.Devices, approved)
	snapshot.Version, snapshot.Sequence = 2, 2
	now := time.Now().UTC()
	for _, fixture := range []struct {
		name, metadata string
	}{
		{"ACTIVE_FIXTURE", `{"enabled":true,"not_before":null,"expires_at":null}`},
		{"DISABLED_FIXTURE", `{"enabled":false}`},
		{"SCHEDULED_FIXTURE", fmt.Sprintf(`{"enabled":true,"not_before":%q}`, now.Add(time.Hour).Format(time.RFC3339))},
		{"EXPIRED_FIXTURE", fmt.Sprintf(`{"enabled":true,"expires_at":%q}`, now.Add(-time.Hour).Format(time.RFC3339))},
	} {
		r, err := encryptRecord(snapshot, vaultKey, "", fixture.name, []byte("synthetic fixture value"))
		must(t, err)
		key, err := open(vaultKey, r.WrappedKey, r.aad(snapshot.VaultID, snapshot.Epoch, "key"))
		must(t, err)
		r.Metadata, err = seal(key, []byte(fixture.metadata), r.aad(snapshot.VaultID, 0, "metadata"))
		clear(key)
		must(t, err)
		snapshot.Secrets = append(snapshot.Secrets, r)
	}
	for _, version := range []int{2, 3} {
		snapshot.Version, snapshot.Sequence = version, int64(version)
		if version == 3 {
			// The secret reader leaves other resource types in the signed snapshot opaque.
			snapshot.Keys = []json.RawMessage{json.RawMessage(`{"id":"ignored-key-fixture"}`)}
		}
		publish()
		entries, err := vault.Read(ctx, passphrase, nil, false)
		must(t, err)
		if len(entries) != 1 || entries[0].Name != "ACTIVE_FIXTURE" || entries[0].Value != "" {
			t.Fatalf("format %d did not list exactly the active secret name", version)
		}
		entries, err = vault.Read(ctx, passphrase, []string{"ACTIVE_FIXTURE", "DISABLED_FIXTURE"}, true)
		must(t, err)
		if len(entries) != 1 || entries[0].Name != "ACTIVE_FIXTURE" || entries[0].Value != "synthetic fixture value" {
			t.Fatalf("format %d did not return exactly the active secret value", version)
		}
	}
	snapshot.Version, snapshot.Sequence = 4, 4
	publish()
	if _, err := vault.Read(ctx, passphrase, nil, false); err == nil || !strings.Contains(err.Error(), "format 4 is unsupported") {
		t.Fatalf("unrecognized format returned %v", err)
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

const MaxValue = 128 * 1024

func newOwner() (string, string, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return encoding.EncodeToString(public), encoding.EncodeToString(private.Seed()), nil
}

func wrapForDevice(s *Snapshot, recipient string, vaultKey []byte) (Device, error) {
	device := Device{Key: recipient}
	raw, err := decode(recipient, 32)
	if err != nil {
		return device, err
	}
	key, err := deviceKEM.UnmarshalBinaryPublicKey(raw)
	if err != nil {
		return device, err
	}
	sender, err := deviceSuite.NewSender(key, []byte("secryn/e2ee/device/1"))
	if err != nil {
		return device, err
	}
	encapsulated, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return device, err
	}
	wrapped, err := sealer.Seal(vaultKey, deviceAAD(s, recipient))
	device.Encapsulated = encoding.EncodeToString(encapsulated)
	device.Wrapped = encoding.EncodeToString(wrapped)
	return device, err
}

func signSnapshot(s *Snapshot, ownerSeed string) (client.E2EEEnvelope, error) {
	var envelope client.E2EEEnvelope
	if ownerSeed == "" {
		return envelope, fmt.Errorf("this operation requires the vault owner identity")
	}
	seed, err := decode(ownerSeed, ed25519.SeedSize)
	if err != nil {
		return envelope, err
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	if s.Owner != encoding.EncodeToString(key.Public().(ed25519.PublicKey)) {
		return envelope, fmt.Errorf("owner signing key does not match this vault")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return envelope, err
	}
	if encoding.EncodedLen(len(raw)) > maxDocument {
		return envelope, fmt.Errorf("encrypted vault exceeds the snapshot size limit")
	}
	envelope.Document = encoding.EncodeToString(raw)
	envelope.Signature = encoding.EncodeToString(ed25519.Sign(key, append([]byte(snapshotDomain), raw...)))
	return envelope, nil
}

func encryptRecord(s *Snapshot, vaultKey []byte, id, name string, value []byte) (record, error) {
	r := record{ID: id, Revision: s.Sequence}
	if !validName(name) || !utf8.Valid(value) || len(value) == 0 || len(value) > MaxValue {
		return r, fmt.Errorf("use a valid secret name and 1–131072 UTF-8 bytes for the value")
	}
	if r.ID == "" {
		randomID, err := randomBytes(16)
		if err != nil {
			return r, err
		}
		r.ID = encoding.EncodeToString(randomID)
	}
	key, err := randomBytes(32)
	if err != nil {
		return r, err
	}
	defer clear(key)
	r.WrappedKey, err = seal(vaultKey, key, r.aad(s.VaultID, s.Epoch, "key"))
	if err != nil {
		return r, err
	}
	r.Name, err = seal(key, []byte(name), r.aad(s.VaultID, 0, "name"))
	if err != nil {
		return r, err
	}
	r.Value, err = seal(key, value, r.aad(s.VaultID, 0, "value"))
	return r, err
}
