package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/secryn/secryn-cli/internal/client"
	"github.com/secryn/secryn-cli/internal/e2ee"
	"github.com/secryn/secryn-cli/internal/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	identityEnv       = "SECRYN_E2EE_IDENTITY"
	passphraseFileEnv = "SECRYN_E2EE_PASSPHRASE_FILE"
)

func (a *App) identityPath() string {
	if a.flags.Identity != "" {
		return a.flags.Identity
	}
	return a.envLookup(identityEnv)
}

func (a *App) openE2EE(cli *client.Client, creating bool) (*e2ee.Vault, []byte, error) {
	path := a.identityPath()
	if path == "" {
		return nil, nil, usageError("set --identity or " + identityEnv + " for E2EE operations")
	}
	var passphrase []byte
	var err error
	if file := a.envLookup(passphraseFileEnv); file != "" {
		passphrase, err = e2ee.ReadPassphrase(file)
		passphrase = bytes.TrimSuffix(bytes.TrimSuffix(passphrase, []byte("\n")), []byte("\r"))
	} else {
		terminal := "/dev/tty"
		if runtime.GOOS == "windows" {
			terminal = "CONIN$"
		}
		tty, openErr := os.OpenFile(terminal, os.O_RDWR, 0)
		if openErr != nil {
			return nil, nil, usageError("unlock the E2EE identity in a terminal or set " + passphraseFileEnv)
		}
		defer tty.Close()
		_, _ = fmt.Fprint(a.stderr, "E2EE identity passphrase: ")
		passphrase, err = term.ReadPassword(int(tty.Fd()))
		_, _ = fmt.Fprintln(a.stderr)
		if err == nil && creating {
			if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
				_, _ = fmt.Fprint(a.stderr, "Confirm new E2EE identity passphrase: ")
				confirmation, confirmErr := term.ReadPassword(int(tty.Fd()))
				_, _ = fmt.Fprintln(a.stderr)
				if confirmErr != nil {
					err = confirmErr
				} else if !bytes.Equal(passphrase, confirmation) {
					err = fmt.Errorf("passphrases do not match")
				}
				clear(confirmation)
			}
		}
	}
	if err != nil || len(passphrase) == 0 {
		clear(passphrase)
		if err == nil {
			err = fmt.Errorf("empty passphrase")
		}
		return nil, nil, e2eeError(fmt.Errorf("read E2EE identity passphrase: %w", err))
	}
	return e2ee.NewVault(cli, a.runtimeCfg.VaultID, path), passphrase, nil
}

func (a *App) withE2EE(creating bool, run func(*e2ee.Vault, []byte) error) error {
	cli, err := a.apiClient()
	if err != nil {
		return err
	}
	vault, passphrase, err := a.openE2EE(cli, creating)
	if err != nil {
		return err
	}
	defer clear(passphrase)
	return e2eeError(run(vault, passphrase))
}

func (a *App) encryptedSecrets(ctx context.Context, cli *client.Client, names []string, values bool) ([]client.Secret, error) {
	vault, passphrase, err := a.openE2EE(cli, false)
	if err != nil {
		return nil, err
	}
	defer clear(passphrase)
	entries, err := vault.Read(ctx, passphrase, names, values)
	return entries, e2eeError(err)
}

func e2eeError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return mapAPIError(err)
	}
	return &CLIError{Code: exitGeneric, ErrorCode: "e2ee_error", Message: err.Error(), Cause: err}
}

func readOnlyVaultHelp(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError(fmt.Sprintf("unknown command %q. Manage vaults, secrets, and device access in the Secryn web app.", args[0]))
	}
	return cmd.Help()
}

func (a *App) newE2EECommand() *cobra.Command {
	group := &cobra.Command{
		Use: "e2ee", Short: "Request read access to an encrypted vault",
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE:        readOnlyVaultHelp,
	}
	group.AddCommand(
		&cobra.Command{
			Use: "request <owner-fingerprint>", Short: "Create a local enrollment request for approval in the web app", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return a.withE2EE(true, func(v *e2ee.Vault, pass []byte) error {
					request, err := v.Request(cmd.Context(), pass, strings.ToLower(args[0]))
					if err != nil {
						return err
					}
					fp, err := request.Fingerprint()
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(a.stderr, "Device fingerprint "+fp)
					return output.JSON(a.stdout, request)
				})
			},
		},
	)
	return group
}
