package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secryn/secryn-cli/internal/e2ee"
	"github.com/zalando/go-keyring"
)

func TestRetiredVaultWritesDirectUsersToWebApp(t *testing.T) {
	for _, args := range [][]string{
		{"secret", "set", "EXAMPLE"},
		{"secret", "delete", "EXAMPLE"},
		{"e2ee", "init"},
		{"e2ee", "grant"},
		{"e2ee", "revoke"},
		{"e2ee", "rotate"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			app := NewApp(&bytes.Buffer{}, &stderr)
			if code := app.ExecuteArgs(args); code != exitUsage {
				t.Fatalf("exit code = %d, want %d", code, exitUsage)
			}
			if !strings.Contains(stderr.String(), "Secryn web app") {
				t.Fatalf("missing web app instruction: %s", stderr.String())
			}
		})
	}
}

func TestOpenE2EEUsesCachedPassphraseWithoutPrompt(t *testing.T) {
	keyring.MockInit()
	ctx := context.Background()
	identityPath := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(identityPath, []byte("encrypted identity fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := make([]byte, 32)
	if _, err := rand.Read(fixture); err != nil {
		t.Fatal(err)
	}
	passphrase := []byte(hex.EncodeToString(fixture))
	vault := e2ee.NewVault(nil, "", identityPath)
	if err := vault.RememberPassphrase(ctx, passphrase); err != nil {
		t.Fatal(err)
	}

	app := NewApp(&bytes.Buffer{}, &bytes.Buffer{})
	app.flags.Identity = identityPath
	app.envLookup = func(string) string { return "" }
	_, got, remember, err := app.openE2EE(ctx, nil, false)
	if err != nil || remember || !bytes.Equal(got, passphrase) {
		t.Fatal("CLI did not reuse the remembered passphrase")
	}

	file := filepath.Join(t.TempDir(), "automation.passphrase")
	if _, err := rand.Read(fixture); err != nil {
		t.Fatal(err)
	}
	automationFixture := hex.EncodeToString(fixture)
	if err := os.WriteFile(file, []byte(automationFixture+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.envLookup = func(name string) string {
		if name == passphraseFileEnv {
			return file
		}
		return ""
	}
	_, got, remember, err = app.openE2EE(ctx, nil, false)
	if err != nil || remember || string(got) != automationFixture {
		t.Fatal("explicit passphrase file did not override the remembered passphrase")
	}
}
