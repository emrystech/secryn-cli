package e2ee

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/secryn/secryn-cli/internal/client"
)

type DeviceRequest struct {
	Version int    `json:"version"`
	VaultID string `json:"vault_id"`
	Owner   string `json:"owner"`
	Key     string `json:"key"`
}

func (r DeviceRequest) Fingerprint() (string, error) {
	return identityFingerprint(r.Key)
}

func (v *Vault) Request(ctx context.Context, passphrase []byte, ownerFingerprint string) (DeviceRequest, error) {
	var request DeviceRequest
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return request, err
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return request, err
	}
	defer unlock()

	remote, err := v.client.E2EEState(ctx, v.alias)
	if err != nil {
		return request, err
	}
	if remote.Snapshot == nil || len(remote.Snapshot.Document) > maxDocument {
		return request, fmt.Errorf("vault needs a signed E2EE snapshot before enrolling devices")
	}
	raw, err := decode(remote.Snapshot.Document, -1)
	if err != nil {
		return request, err
	}
	var advertised Snapshot
	if err := json.Unmarshal(raw, &advertised); err != nil {
		return request, err
	}
	fingerprint, err := identityFingerprint(advertised.Owner)
	if err != nil || fingerprint != ownerFingerprint {
		return request, fmt.Errorf("snapshot owner fingerprint does not match the trusted fingerprint")
	}
	s, err := verifySnapshot(remote.Snapshot, remote.VaultID, advertised.Owner)
	if err != nil {
		return request, err
	}
	id, err := v.readIdentity(passphrase)
	if os.IsNotExist(err) {
		id = identity{Version: 1, VaultID: s.VaultID, Owner: s.Owner}
		id.DevicePrivate, err = newDevice()
		if err == nil {
			err = v.saveIdentity(id, passphrase)
		}
	}
	if err != nil {
		return request, err
	}
	if id.VaultID != s.VaultID || id.Owner != s.Owner || id.OwnerSeed != "" {
		return request, fmt.Errorf("the device identity file belongs to another vault or is an owner identity")
	}
	if err := v.observe(s, remote.Snapshot); err != nil {
		return request, err
	}
	public, err := devicePublic(id.DevicePrivate)
	return DeviceRequest{Version: 1, VaultID: id.VaultID, Owner: id.Owner, Key: public}, err
}

func (v *Vault) Read(ctx context.Context, passphrase []byte, names []string, values bool) ([]client.Secret, error) {
	var entries []client.Secret
	err := v.withSnapshot(ctx, passphrase, func(s *Snapshot, key []byte) error {
		var err error
		entries, err = selectSecrets(s, key, names, values)
		return err
	})
	return entries, err
}

func (v *Vault) withSnapshot(ctx context.Context, passphrase []byte, run func(*Snapshot, []byte) error) error {
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	id, err := v.readIdentity(passphrase)
	if err != nil {
		return err
	}
	remote, err := v.client.E2EEState(ctx, v.alias)
	if err != nil {
		return err
	}
	if remote.VaultID != id.VaultID {
		return fmt.Errorf("E2EE identity belongs to a different vault")
	}
	s, err := verifySnapshot(remote.Snapshot, id.VaultID, id.Owner)
	if err != nil {
		return err
	}
	if err := v.observe(s, remote.Snapshot); err != nil {
		return err
	}
	public, err := devicePublic(id.DevicePrivate)
	if err != nil {
		return err
	}
	for _, device := range s.Devices {
		if device.Key != public {
			continue
		}
		key, err := openDevice(s, device, id.DevicePrivate)
		if err != nil {
			return fmt.Errorf("could not unlock the vault key: %w", err)
		}
		defer clear(key)
		return run(s, key)
	}
	return fmt.Errorf("this device is not enrolled in the E2EE vault")
}
