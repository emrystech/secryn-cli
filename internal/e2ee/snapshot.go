package e2ee

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/secryn/secryn-cli/internal/client"
)

const (
	maxDocument = 900_000
	maxDevices  = 32
	maxRecords  = 4096
)

type Snapshot struct {
	Version        int               `json:"version"`
	VaultID        string            `json:"vault_id"`
	Sequence       int64             `json:"sequence"`
	Epoch          int64             `json:"epoch"`
	Owner          string            `json:"owner"`
	Devices        []Device          `json:"devices"`
	Secrets        []record          `json:"secrets"`
	Keys           []json.RawMessage `json:"keys,omitempty"`
	Certificates   []json.RawMessage `json:"certificates,omitempty"`
	SecretVersions []json.RawMessage `json:"secret_versions,omitempty"`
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
	Metadata   string `json:"metadata,omitempty"`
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
	if s.VaultID != id || s.Owner != pinnedOwner {
		return nil, fmt.Errorf("vault snapshot does not match the pinned vault and owner identity")
	}
	key, err := decode(pinnedOwner, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	signature, err := decode(envelope.Signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, append([]byte(snapshotDomain), raw...), signature) {
		return nil, fmt.Errorf("invalid vault snapshot signature")
	}
	if s.Version < 1 || s.Version > 3 {
		return nil, fmt.Errorf("vault snapshot format %d is unsupported by this CLI", s.Version)
	}
	if s.Sequence < 1 || s.Epoch < 1 || s.Epoch > s.Sequence || len(s.Devices) < 1 || len(s.Devices) > maxDevices ||
		len(s.Secrets)+len(s.Keys)+len(s.Certificates)+len(s.SecretVersions) > maxRecords {
		return nil, fmt.Errorf("vault snapshot has invalid sequence, epoch, or record counts")
	}
	return &s, nil
}

func (r record) aad(vaultID string, epoch int64, field string) string {
	return fmt.Sprintf("secryn/e2ee/secret/1\x00%s\x00%s\x00%d\x00%d\x00%s", vaultID, r.ID, r.Revision, epoch, field)
}

func validName(name string) bool {
	return utf8.ValidString(name) && name != "" && strings.TrimSpace(name) == name &&
		!strings.ContainsRune(name, 0) && utf8.RuneCountInString(name) <= 255
}

func selectSecrets(s *Snapshot, vaultKey []byte, names []string, values bool) ([]client.Secret, error) {
	entries := make([]client.Secret, 0, len(s.Secrets))
	seen := make(map[string]bool, len(s.Secrets))
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	now := time.Now()
	for _, r := range s.Secrets {
		entry, err := decryptRecord(s, vaultKey, r, wanted, values, now)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			continue
		}
		if seen[entry.Name] {
			return nil, fmt.Errorf("encrypted vault contains duplicate secret names")
		}
		seen[entry.Name] = true
		if len(wanted) == 0 || wanted[entry.Name] {
			entries = append(entries, *entry)
		}
	}
	return entries, nil
}

func decryptRecord(s *Snapshot, vaultKey []byte, r record, wanted map[string]bool, values bool, now time.Time) (*client.Secret, error) {
	key, err := open(vaultKey, r.WrappedKey, r.aad(s.VaultID, s.Epoch, "key"))
	if err != nil {
		return nil, fmt.Errorf("could not unlock a secret key: %w", err)
	}
	defer clear(key)
	if r.Metadata != "" {
		if s.Version < 2 {
			return nil, fmt.Errorf("secret availability requires an E2EE snapshot of format 2 or later")
		}
		available, err := secretAvailable(s, key, r, now)
		if err != nil || !available {
			return nil, err
		}
	}
	name, err := open(key, r.Name, r.aad(s.VaultID, 0, "name"))
	defer clear(name)
	if err != nil || !validName(string(name)) {
		return nil, fmt.Errorf("could not authenticate an encrypted secret name")
	}
	entry := &client.Secret{Name: string(name)}
	if values && (len(wanted) == 0 || wanted[entry.Name]) {
		value, err := open(key, r.Value, r.aad(s.VaultID, 0, "value"))
		defer clear(value)
		if err != nil || !utf8.Valid(value) {
			return nil, fmt.Errorf("could not authenticate an encrypted secret value")
		}
		entry.Value = string(value)
	}
	return entry, nil
}

func secretAvailable(s *Snapshot, key []byte, r record, now time.Time) (bool, error) {
	raw, err := open(key, r.Metadata, r.aad(s.VaultID, 0, "metadata"))
	if err != nil {
		return false, fmt.Errorf("could not authenticate encrypted secret settings: %w", err)
	}
	defer clear(raw)
	var settings struct {
		Enabled   *bool      `json:"enabled"`
		NotBefore *time.Time `json:"not_before"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &settings); err != nil || settings.Enabled == nil {
		return false, fmt.Errorf("invalid encrypted secret settings")
	}
	return *settings.Enabled && (settings.NotBefore == nil || !now.Before(*settings.NotBefore)) &&
		(settings.ExpiresAt == nil || now.Before(*settings.ExpiresAt)), nil
}
