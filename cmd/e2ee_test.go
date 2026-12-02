package cmd

import (
	"bytes"
	"strings"
	"testing"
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
