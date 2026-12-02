package e2ee

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/secryn/secryn-cli/internal/client"
)

type VaultInfo struct {
	VaultID          string `json:"vault_id"`
	OwnerFingerprint string `json:"owner_fingerprint"`
}

type DeviceRequest struct {
	Version int    `json:"version"`
	VaultID string `json:"vault_id"`
	Owner   string `json:"owner"`
	Key     string `json:"key"`
}

func (r DeviceRequest) Fingerprint() (string, error) {
	return identityFingerprint(r.Key)
}

func ReadDeviceRequest(path string) (DeviceRequest, error) {
	var request DeviceRequest
	f, err := os.Open(path)
	if err != nil {
		return request, err
	}
	defer f.Close()
	raw, err := readLimited(f, 4096)
	if err != nil {
		return request, err
	}
	if err := json.Unmarshal(raw, &request); err != nil || request.Version != 1 {
		return request, fmt.Errorf("invalid E2EE device request")
	}
	return request, nil
}

func (v *Vault) Init(ctx context.Context, passphrase []byte) (VaultInfo, error) {
	var info VaultInfo
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return info, err
	}
	unlock, err := v.lock(ctx)
	if err != nil {
		return info, err
	}
	defer unlock()

	remote, err := v.client.E2EEState(ctx, v.alias)
	if err != nil {
		return info, err
	}
	if remote.VaultID == "" {
		return info, fmt.Errorf("server did not return an E2EE vault ID")
	}
	id, err := v.readIdentity(passphrase)
	if os.IsNotExist(err) && remote.Snapshot == nil {
		id = identity{Version: 1, VaultID: remote.VaultID}
		id.Owner, id.OwnerSeed, err = newOwner()
		if err != nil {
			return info, err
		}
		id.DevicePrivate, err = newDevice()
		if err != nil {
			return info, err
		}
		err = v.saveIdentity(id, passphrase)
	} else if os.IsNotExist(err) {
		return info, fmt.Errorf("this vault is initialized already; use the owner identity or request enrollment")
	}
	if err != nil {
		return info, err
	}
	if id.VaultID != remote.VaultID || id.OwnerSeed == "" {
		return info, fmt.Errorf("identity does not own this vault")
	}
	fp, err := identityFingerprint(id.Owner)
	if err != nil {
		return info, err
	}
	info = VaultInfo{VaultID: id.VaultID, OwnerFingerprint: fp}
	if remote.Snapshot != nil {
		s, err := verifySnapshot(remote.Snapshot, id.VaultID, id.Owner)
		if err != nil {
			return info, err
		}
		return info, v.observe(s, remote.Snapshot)
	}
	if _, err := os.Lstat(v.path + ".checkpoint"); !os.IsNotExist(err) {
		return info, fmt.Errorf("server omitted an initialized E2EE vault snapshot")
	}

	s := &Snapshot{Version: 1, VaultID: id.VaultID, Sequence: 1, Epoch: 1, Owner: id.Owner, Secrets: []record{}}
	key, err := randomBytes(32)
	if err != nil {
		return info, err
	}
	defer clear(key)
	public, err := devicePublic(id.DevicePrivate)
	if err != nil {
		return info, err
	}
	device, err := wrapForDevice(s, public, key)
	if err != nil {
		return info, err
	}
	s.Devices = []Device{device}
	return info, v.saveSnapshot(ctx, s, id.OwnerSeed)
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

func (v *Vault) Grant(ctx context.Context, passphrase []byte, request DeviceRequest, trustedFingerprint string) error {
	fp, err := request.Fingerprint()
	if err != nil || fp != trustedFingerprint {
		return fmt.Errorf("device request does not match the trusted device fingerprint")
	}
	return v.withSnapshot(ctx, passphrase, true, func(id identity, s *Snapshot, key []byte) error {
		if request.Version != 1 || request.VaultID != s.VaultID || request.Owner != s.Owner {
			return fmt.Errorf("device request belongs to another vault")
		}
		for _, enrolled := range s.Devices {
			if enrolled.Key == request.Key {
				return nil
			}
		}
		if len(s.Devices) >= maxDevices {
			return fmt.Errorf("the vault has reached its 32-device limit")
		}
		device, err := wrapForDevice(s, request.Key, key)
		if err != nil {
			return err
		}
		s.Devices = append(s.Devices, device)
		s.Sequence++
		return v.saveSnapshot(ctx, s, id.OwnerSeed)
	})
}

type EnrolledDevice struct {
	Fingerprint string `json:"fingerprint"`
	Current     bool   `json:"current"`
}

func (v *Vault) Devices(ctx context.Context, passphrase []byte) ([]EnrolledDevice, error) {
	var devices []EnrolledDevice
	err := v.withSnapshot(ctx, passphrase, false, func(id identity, s *Snapshot, _ []byte) error {
		public, err := devicePublic(id.DevicePrivate)
		if err != nil {
			return err
		}
		for _, device := range s.Devices {
			fp, err := identityFingerprint(device.Key)
			if err != nil {
				return err
			}
			devices = append(devices, EnrolledDevice{Fingerprint: fp, Current: device.Key == public})
		}
		return nil
	})
	return devices, err
}

func (v *Vault) Rotate(ctx context.Context, passphrase []byte) error {
	return v.rotate(ctx, passphrase, "")
}

func (v *Vault) Revoke(ctx context.Context, passphrase []byte, target string) error {
	if len(target) != 64 {
		return fmt.Errorf("provide the enrolled device's full fingerprint")
	}
	return v.rotate(ctx, passphrase, target)
}

func (v *Vault) rotate(ctx context.Context, passphrase []byte, target string) error {
	return v.withSnapshot(ctx, passphrase, true, func(id identity, s *Snapshot, key []byte) error {
		ownerDevice, err := devicePublic(id.DevicePrivate)
		if err != nil {
			return err
		}
		nextKey, err := randomBytes(32)
		if err != nil {
			return err
		}
		defer clear(nextKey)
		next := *s
		next.Sequence++
		next.Epoch++
		next.Devices = make([]Device, 0, len(s.Devices))
		for _, enrolled := range s.Devices {
			fp, err := identityFingerprint(enrolled.Key)
			if err != nil {
				return err
			}
			if target != "" && fp == target {
				if enrolled.Key == ownerDevice {
					return fmt.Errorf("the vault owner's device cannot be revoked")
				}
				continue
			}
			wrapped, err := wrapForDevice(&next, enrolled.Key, nextKey)
			if err != nil {
				return err
			}
			next.Devices = append(next.Devices, wrapped)
		}
		if target != "" && len(next.Devices) == len(s.Devices) {
			return fmt.Errorf("device fingerprint is not enrolled")
		}
		for i := range next.Secrets {
			r := &next.Secrets[i]
			if err := rewrapRecord(s, &next, r, key, nextKey); err != nil {
				return err
			}
		}
		return v.saveSnapshot(ctx, &next, id.OwnerSeed)
	})
}

func rewrapRecord(old, next *Snapshot, r *record, oldKey, newKey []byte) error {
	key, err := open(oldKey, r.WrappedKey, r.aad(old.VaultID, old.Epoch, "key"))
	if err != nil {
		return err
	}
	defer clear(key)
	r.WrappedKey, err = seal(newKey, key, r.aad(next.VaultID, next.Epoch, "key"))
	return err
}

func (v *Vault) Read(ctx context.Context, passphrase []byte, names []string, values bool) ([]client.Secret, error) {
	var entries []client.Secret
	err := v.withSnapshot(ctx, passphrase, false, func(_ identity, s *Snapshot, key []byte) error {
		var err error
		entries, err = selectSecrets(s, key, names, values)
		return err
	})
	return entries, err
}

func (v *Vault) Set(ctx context.Context, passphrase []byte, name string, value []byte) error {
	return v.editSecret(ctx, passphrase, name, value, false)
}

func (v *Vault) Delete(ctx context.Context, passphrase []byte, name string) error {
	return v.editSecret(ctx, passphrase, name, nil, true)
}

func (v *Vault) editSecret(ctx context.Context, passphrase []byte, name string, value []byte, remove bool) error {
	if !validName(name) {
		return fmt.Errorf("invalid secret name")
	}
	return v.withSnapshot(ctx, passphrase, true, func(id identity, s *Snapshot, key []byte) error {
		entries, err := selectSecrets(s, key, nil, false)
		if err != nil {
			return err
		}
		idx := len(entries)
		recordID := ""
		for i, entry := range entries {
			if entry.Name == name {
				idx = i
				recordID = s.Secrets[i].ID
				break
			}
		}
		s.Sequence++
		if remove {
			if idx == len(entries) {
				return fmt.Errorf("secret not found: %s", name)
			}
			s.Secrets = append(s.Secrets[:idx], s.Secrets[idx+1:]...)
		} else {
			r, err := encryptRecord(s, key, recordID, name, value)
			if err != nil {
				return err
			}
			if idx < len(entries) {
				s.Secrets[idx] = r
			} else if len(entries) >= maxSecrets {
				return fmt.Errorf("the vault has reached its secret limit")
			} else {
				s.Secrets = append(s.Secrets, r)
			}
		}
		return v.saveSnapshot(ctx, s, id.OwnerSeed)
	})
}

func (v *Vault) withSnapshot(ctx context.Context, passphrase []byte, write bool, run func(identity, *Snapshot, []byte) error) error {
	unlock, err := v.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	id, err := v.readIdentity(passphrase)
	if err != nil {
		return err
	}
	if write && id.OwnerSeed == "" {
		return fmt.Errorf("this operation requires the vault owner identity")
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
	if write && s.Sequence == math.MaxInt64 {
		return fmt.Errorf("vault sequence is exhausted")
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
		return run(id, s, key)
	}
	return fmt.Errorf("this device is not enrolled in the E2EE vault")
}

func (v *Vault) saveSnapshot(ctx context.Context, s *Snapshot, ownerSeed string) error {
	signed, err := signSnapshot(s, ownerSeed)
	if err != nil {
		return err
	}
	if err := v.client.PutE2EEState(ctx, s.VaultID, signed); err != nil {
		return err
	}
	if err := v.observe(s, &signed); err != nil {
		return fmt.Errorf("server accepted the vault update but the local checkpoint could not be saved: %w", err)
	}
	return nil
}
