package e2ee

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/gofrs/flock"
	"github.com/secryn/secryn-cli/internal/client"
	"golang.org/x/crypto/scrypt"
)

type identity struct {
	Version       int    `json:"version"`
	VaultID       string `json:"vault_id"`
	Owner         string `json:"owner"`
	OwnerSeed     string `json:"owner_seed,omitempty"`
	DevicePrivate string `json:"device_private"`
}

type identityFile struct {
	Version    int    `json:"version"`
	Salt       string `json:"salt"`
	Ciphertext string `json:"ciphertext"`
}

type checkpoint struct {
	VaultID  string `json:"vault_id"`
	Owner    string `json:"owner"`
	Sequence int64  `json:"sequence"`
	Digest   string `json:"digest"`
}

type Vault struct {
	client *client.Client
	alias  string
	path   string
}

func NewVault(api *client.Client, alias, identityPath string) *Vault {
	return &Vault{client: api, alias: alias, path: identityPath}
}

func (v *Vault) lock(ctx context.Context) (func() error, error) {
	lock := flock.New(v.path + ".lock")
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	acquired, err := lock.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("lock E2EE identity: %w", err)
	}
	if !acquired {
		return nil, fmt.Errorf("E2EE identity is busy")
	}
	return lock.Close, nil
}

func (v *Vault) readIdentity(passphrase []byte) (identity, error) {
	var id identity
	raw, err := readPrivateFile(v.path, 4096)
	if err != nil {
		return id, err
	}
	var file identityFile
	if err := json.Unmarshal(raw, &file); err != nil || file.Version != 1 {
		return id, fmt.Errorf("unsupported E2EE identity file")
	}
	salt, err := decode(file.Salt, 16)
	if err != nil {
		return id, err
	}
	key, err := scrypt.Key(passphrase, salt, 1<<16, 8, 2, 32)
	if err != nil {
		return id, err
	}
	defer clear(key)
	plaintext, err := open(key, file.Ciphertext, identityAAD)
	if err != nil {
		return id, fmt.Errorf("could not unlock the E2EE identity")
	}
	defer clear(plaintext)
	if err := json.Unmarshal(plaintext, &id); err != nil || id.Version != 1 || id.VaultID == "" {
		return id, fmt.Errorf("invalid E2EE identity")
	}
	return id, nil
}

func (v *Vault) saveIdentity(id identity, passphrase []byte) error {
	if len(passphrase) < 12 {
		return fmt.Errorf("use an identity passphrase of at least 12 bytes")
	}
	salt, err := randomBytes(16)
	if err != nil {
		return err
	}
	key, err := scrypt.Key(passphrase, salt, 1<<16, 8, 2, 32)
	if err != nil {
		return err
	}
	defer clear(key)
	raw, err := json.Marshal(id)
	if err != nil {
		return err
	}
	defer clear(raw)
	ciphertext, err := seal(key, raw, identityAAD)
	if err != nil {
		return err
	}
	file := identityFile{Version: 1, Salt: encoding.EncodeToString(salt), Ciphertext: ciphertext}
	return writePrivateFile(v.path, file)
}

func (v *Vault) observe(s *Snapshot, signed *client.E2EEEnvelope) error {
	latest := checkpoint{VaultID: s.VaultID, Owner: s.Owner, Sequence: s.Sequence, Digest: fingerprint([]byte(signed.Document))}
	path := v.path + ".checkpoint"
	raw, err := readPrivateFile(path, 4096)
	if err == nil {
		var saved checkpoint
		if err := json.Unmarshal(raw, &saved); err != nil || saved.Sequence < 1 || len(saved.Digest) != 64 {
			return fmt.Errorf("invalid E2EE checkpoint")
		}
		if saved.VaultID != latest.VaultID || saved.Owner != latest.Owner {
			return fmt.Errorf("checkpoint belongs to a different E2EE vault or owner identity")
		}
		if latest.Sequence < saved.Sequence || (latest.Sequence == saved.Sequence && latest.Digest != saved.Digest) {
			return fmt.Errorf("vault snapshot is older than or conflicts with this device's E2EE checkpoint")
		}
		if latest == saved {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return writePrivateFile(path, latest)
}

func readPrivateFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("use a regular owner-only file for E2EE identity or passphrase data")
	}
	return readLimited(f, limit)
}

func ReadPassphrase(path string) ([]byte, error) {
	return readPrivateFile(path, 4096)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	buf, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(buf)) > limit {
		return nil, fmt.Errorf("E2EE file exceeds its size limit")
	}
	return buf, err
}

func writePrivateFile(path string, value any) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secryn-e2ee-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = json.NewEncoder(tmp).Encode(value); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
