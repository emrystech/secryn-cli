package e2ee

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/secryn/secryn-cli/internal/client"
)

const (
	MaxValue    = 128 * 1024
	maxDocument = 900_000
	maxDevices  = 32
	maxSecrets  = 4096
)

type Snapshot struct {
	Version  int      `json:"version"`
	VaultID  string   `json:"vault_id"`
	Sequence int64    `json:"sequence"`
	Epoch    int64    `json:"epoch"`
	Owner    string   `json:"owner"`
	Devices  []Device `json:"devices"`
	Secrets  []record `json:"secrets"`
}

type Device struct {
	Key          string `json:"key"`
	Encapsulated string `json:"encapsulated"`
	Wrapped      string `json:"wrapped"`
}

type record struct {
	ID         string `json:"id"`
	Revision   int64  `json:"revision"`
	WrappedKey string `json:"wrapped_key"`
	Name       string `json:"name"`
	Value      string `json:"value"`
}

func verifySnapshot(envelope *client.E2EEEnvelope, id, pinnedOwner string) (*Snapshot, error) {
	if envelope == nil || len(envelope.Document) > maxDocument || len(envelope.Signature) != 86 {
		return nil, fmt.Errorf("missing or invalid signed vault snapshot")
	}
	raw, err := decode(envelope.Document, -1)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid vault snapshot: %w", err)
	}
	if s.Version != 1 || s.VaultID != id || s.Owner != pinnedOwner ||
		s.Sequence < 1 || s.Epoch < 1 || s.Epoch > s.Sequence ||
		len(s.Devices) < 1 || len(s.Devices) > maxDevices || len(s.Secrets) > maxSecrets {
		return nil, fmt.Errorf("vault snapshot does not match the pinned identity or protocol")
	}
	key, err := decode(pinnedOwner, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	signature, err := decode(envelope.Signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, append([]byte(snapshotDomain), raw...), signature) {
		return nil, fmt.Errorf("invalid vault snapshot signature")
	}
	return &s, nil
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

func (r record) aad(vaultID string, epoch int64, field string) string {
	return fmt.Sprintf("secryn/e2ee/secret/1\x00%s\x00%s\x00%d\x00%d\x00%s", vaultID, r.ID, r.Revision, epoch, field)
}

func validName(name string) bool {
	return utf8.ValidString(name) && name != "" && strings.TrimSpace(name) == name &&
		!strings.ContainsRune(name, 0) && utf8.RuneCountInString(name) <= 255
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

func selectSecrets(s *Snapshot, vaultKey []byte, names []string, values bool) ([]client.Secret, error) {
	entries := make([]client.Secret, 0, len(s.Secrets))
	seen := make(map[string]bool, len(s.Secrets))
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	for _, r := range s.Secrets {
		entry, err := decryptRecord(s, vaultKey, r, wanted, values)
		if err != nil {
			return nil, err
		}
		if seen[entry.Name] {
			return nil, fmt.Errorf("encrypted vault contains duplicate secret names")
		}
		seen[entry.Name] = true
		if len(wanted) == 0 || wanted[entry.Name] {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

func decryptRecord(s *Snapshot, vaultKey []byte, r record, wanted map[string]bool, values bool) (client.Secret, error) {
	var entry client.Secret
	key, err := open(vaultKey, r.WrappedKey, r.aad(s.VaultID, s.Epoch, "key"))
	if err != nil {
		return entry, fmt.Errorf("could not unlock a secret key: %w", err)
	}
	defer clear(key)
	name, err := open(key, r.Name, r.aad(s.VaultID, 0, "name"))
	if err != nil || !validName(string(name)) {
		return entry, fmt.Errorf("could not authenticate an encrypted secret name")
	}
	entry.Name = string(name)
	if values && (len(wanted) == 0 || wanted[entry.Name]) {
		value, err := open(key, r.Value, r.aad(s.VaultID, 0, "value"))
		if err != nil || !utf8.Valid(value) {
			return entry, fmt.Errorf("could not authenticate an encrypted secret value")
		}
		entry.Value = string(value)
		clear(value)
	}
	return entry, nil
}
