package e2ee

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zalando/go-keyring"
)

const (
	passphraseCacheSuffix = ".passphrase-cache"
	keyringService        = "io.secryn.cli.e2ee"
	cacheAADPrefix        = "secryn/e2ee/passphrase-cache/1\x00"
	maxCachedPassphrase   = 4096
)

type passphraseCacheFile struct {
	Version    int    `json:"version"`
	Ciphertext string `json:"ciphertext"`
}

// CachedPassphrase returns nil when there is no cache for this identity.
func (v *Vault) CachedPassphrase(ctx context.Context) ([]byte, error) {
	path := v.path + passphraseCacheSuffix
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	raw, err := readPrivateFile(path, 8192)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file passphraseCacheFile
	if err := json.Unmarshal(raw, &file); err != nil || file.Version != 1 {
		return nil, fmt.Errorf("invalid E2EE passphrase cache")
	}
	account, aad, err := v.cacheBinding()
	if err != nil {
		return nil, err
	}
	encoded, err := keyring.Get(keyringService, account)
	if err != nil {
		return nil, fmt.Errorf("cannot read the E2EE cache key from the system credential store")
	}
	key, err := decode(encoded, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid E2EE cache key")
	}
	defer clear(key)
	passphrase, err := open(key, file.Ciphertext, aad)
	if err != nil || len(passphrase) == 0 || len(passphrase) > maxCachedPassphrase {
		clear(passphrase)
		return nil, fmt.Errorf("cannot open the E2EE passphrase cache for this identity")
	}
	return passphrase, nil
}

// RememberPassphrase stores the verified device passphrase in a sealed file.
func (v *Vault) RememberPassphrase(ctx context.Context, passphrase []byte) error {
	if len(passphrase) == 0 || len(passphrase) > maxCachedPassphrase {
		return fmt.Errorf("E2EE passphrase exceeds the cache limits")
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	account, aad, err := v.cacheBinding()
	if err != nil {
		return err
	}

	var key []byte
	encoded, err := keyring.Get(keyringService, account)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		key, err = randomBytes(32)
		if err != nil {
			return err
		}
		if err := keyring.Set(keyringService, account, encoding.EncodeToString(key)); err != nil {
			clear(key)
			return fmt.Errorf("cannot store the E2EE cache key in the system credential store")
		}
	case err != nil:
		return fmt.Errorf("cannot read the E2EE cache key from the system credential store")
	default:
		key, err = decode(encoded, 32)
		if err != nil {
			return fmt.Errorf("invalid E2EE cache key")
		}
	}
	defer clear(key)
	ciphertext, err := seal(key, passphrase, aad)
	if err != nil {
		return err
	}
	return writePrivateFile(v.path+passphraseCacheSuffix, passphraseCacheFile{Version: 1, Ciphertext: ciphertext})
}

// ForgetPassphrase clears local unlock data without changing the device identity.
func (v *Vault) ForgetPassphrase(ctx context.Context) error {
	account, err := v.cacheAccount()
	if err != nil {
		return err
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := os.Remove(v.path + passphraseCacheSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := keyring.Delete(keyringService, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("cannot remove the E2EE cache key from the system credential store")
	}
	return nil
}

func (v *Vault) cacheAccount() (string, error) {
	path, err := filepath.Abs(v.path)
	if err != nil {
		return "", err
	}
	return fingerprint([]byte(path)), nil
}

func (v *Vault) cacheBinding() (string, string, error) {
	account, err := v.cacheAccount()
	if err != nil {
		return "", "", err
	}
	raw, err := readPrivateFile(v.path, 4096)
	if err != nil {
		return "", "", err
	}
	return account, cacheAADPrefix + account + "\x00" + fingerprint(raw), nil
}
