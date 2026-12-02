package e2ee

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/cloudflare/circl/hpke"
)

const (
	snapshotDomain = "secryn/e2ee/snapshot/1\x00"
	identityAAD    = "secryn/e2ee/identity/1"
)

var (
	encoding    = base64.RawURLEncoding.Strict()
	deviceKEM   = hpke.KEM_X25519_HKDF_SHA256.Scheme()
	deviceSuite = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_ChaCha20Poly1305)
)

func randomBytes(size int) ([]byte, error) {
	b := make([]byte, size)
	_, err := rand.Read(b)
	return b, err
}

func decode(text string, size int) ([]byte, error) {
	value, err := encoding.DecodeString(text)
	// DecodeString also ignores newlines, so compare the canonical representation.
	if err != nil || (size >= 0 && len(value) != size) || encoding.EncodeToString(value) != text {
		return nil, fmt.Errorf("invalid E2EE data encoding")
	}
	return value, nil
}

func fingerprint(key []byte) string {
	digest := sha256.Sum256(key)
	return hex.EncodeToString(digest[:])
}

func identityFingerprint(encoded string) (string, error) {
	raw, err := decode(encoded, 32)
	if err != nil {
		return "", err
	}
	return fingerprint(raw), nil
}

func newOwner() (string, string, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return encoding.EncodeToString(public), encoding.EncodeToString(private.Seed()), nil
}

func newDevice() (string, error) {
	_, private, err := deviceKEM.GenerateKeyPair()
	if err != nil {
		return "", err
	}
	raw, err := private.MarshalBinary()
	return encoding.EncodeToString(raw), err
}

func devicePublic(private string) (string, error) {
	raw, err := decode(private, 32)
	if err != nil {
		return "", err
	}
	key, err := deviceKEM.UnmarshalBinaryPrivateKey(raw)
	if err != nil {
		return "", err
	}
	public, err := key.Public().MarshalBinary()
	return encoding.EncodeToString(public), err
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

func openDevice(s *Snapshot, device Device, private string) ([]byte, error) {
	raw, err := decode(private, 32)
	if err != nil {
		return nil, err
	}
	key, err := deviceKEM.UnmarshalBinaryPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	receiver, err := deviceSuite.NewReceiver(key, []byte("secryn/e2ee/device/1"))
	if err != nil {
		return nil, err
	}
	encapsulated, err := decode(device.Encapsulated, 32)
	if err != nil {
		return nil, err
	}
	opener, err := receiver.Setup(encapsulated)
	if err != nil {
		return nil, err
	}
	wrapped, err := decode(device.Wrapped, 48)
	if err != nil {
		return nil, err
	}
	return opener.Open(wrapped, deviceAAD(s, device.Key))
}

func deviceAAD(s *Snapshot, recipient string) []byte {
	return []byte(fmt.Sprintf("secryn/e2ee/device/1\x00%s\x00%s\x00%d\x00%s", s.VaultID, s.Owner, s.Epoch, recipient))
}

func seal(key, plaintext []byte, aad string) (string, error) {
	aead, err := gcm(key)
	if err != nil {
		return "", err
	}
	nonce, err := randomBytes(aead.NonceSize())
	if err != nil {
		return "", err
	}
	return encoding.EncodeToString(aead.Seal(nonce, nonce, plaintext, []byte(aad))), nil
}

func open(key []byte, encoded, aad string) ([]byte, error) {
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	data, err := decode(encoded, -1)
	if err != nil || len(data) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("invalid encrypted data")
	}
	nonce := data[:aead.NonceSize()]
	return aead.Open(nil, nonce, data[aead.NonceSize():], []byte(aad))
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
