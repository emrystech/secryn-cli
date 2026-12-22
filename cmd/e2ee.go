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
	identityEnv          = "SECRYN_E2EE_IDENTITY"
	passphraseFileEnv    = "SECRYN_E2EE_PASSPHRASE_FILE"
	noPassphraseCacheEnv = "SECRYN_E2EE_NO_PASSPHRASE_CACHE"
)

func (a *App) identityPath() string {
	if a.flags.Identity != "" {
		return a.flags.Identity
	}
	return a.envLookup(identityEnv)
}

func (a *App) openE2EE(ctx context.Context, cli *client.Client, creating bool) (*e2ee.Vault, []byte, bool, error) {
	path := a.identityPath()
	if path == "" {
		return nil, nil, false, usageError("set --identity or " + identityEnv + " for E2EE operations")
	}
	vault := e2ee.NewVault(cli, a.runtimeCfg.VaultID, path)
	var passphrase []byte
	var err error
	remember := false
	if file := a.envLookup(passphraseFileEnv); file != "" {
		passphrase, err = e2ee.ReadPassphrase(file)
		passphrase = bytes.TrimSuffix(bytes.TrimSuffix(passphrase, []byte("\n")), []byte("\r"))
	} else {
		remember = a.envLookup(noPassphraseCacheEnv) != "1"
		if remember {
			cached, cacheErr := vault.CachedPassphrase(ctx)
			if cacheErr == nil && len(cached) > 0 {
				return vault, cached, false, nil
			}
		}
		passphrase, err = a.promptE2EEPassphrase(path, creating)
	}
	if err != nil || len(passphrase) == 0 {
		clear(passphrase)
		if err == nil {
			err = fmt.Errorf("empty passphrase")
		}
		var cliErr *CLIError
		if errors.As(err, &cliErr) {
			return nil, nil, false, err
		}
		return nil, nil, false, e2eeError(fmt.Errorf("read E2EE identity passphrase: %w", err))
	}
	return vault, passphrase, remember, nil
}

func (a *App) promptE2EEPassphrase(path string, creating bool) ([]byte, error) {
	terminal := "/dev/tty"
	if runtime.GOOS == "windows" {
		terminal = "CONIN$"
	}
	tty, err := os.OpenFile(terminal, os.O_RDWR, 0)
	if err != nil {
		return nil, usageError("unlock the E2EE identity in a terminal or set " + passphraseFileEnv)
	}
	defer tty.Close()
	_, _ = fmt.Fprint(a.stderr, "E2EE identity passphrase: ")
	passphrase, err := term.ReadPassword(int(tty.Fd()))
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
	return passphrase, err
}

func (a *App) withE2EE(ctx context.Context, creating bool, run func(*e2ee.Vault, []byte) error) error {
	cli, err := a.apiClient()
	if err != nil {
		return err
	}
	return a.useE2EE(ctx, cli, creating, run)
}

func (a *App) useE2EE(ctx context.Context, cli *client.Client, creating bool, run func(*e2ee.Vault, []byte) error) error {
	vault, passphrase, remember, err := a.openE2EE(ctx, cli, creating)
	if err != nil {
		return err
	}
	defer clear(passphrase)
	if err := run(vault, passphrase); err != nil {
		return e2eeError(err)
	}
	if remember {
		if err := vault.RememberPassphrase(ctx, passphrase); err != nil {
			_, _ = fmt.Fprintln(a.stderr, "Could not remember the E2EE passphrase. The system credential store and a writable identity directory are required.")
		}
	}
	return nil
}

func (a *App) encryptedSecrets(ctx context.Context, cli *client.Client, names []string, values bool) ([]client.Secret, error) {
	var entries []client.Secret
	err := a.useE2EE(ctx, cli, false, func(vault *e2ee.Vault, passphrase []byte) error {
		var readErr error
		entries, readErr = vault.Read(ctx, passphrase, names, values)
		return readErr
	})
	return entries, err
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
				return a.withE2EE(cmd.Context(), true, func(v *e2ee.Vault, pass []byte) error {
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
		&cobra.Command{
			Use: "forget-passphrase", Short: "Remove the locally remembered E2EE passphrase", Args: cobra.NoArgs,
			Annotations: map[string]string{skipConfigAnnotation: "true"},
			RunE: func(cmd *cobra.Command, _ []string) error {
				path := a.identityPath()
				if path == "" {
					return usageError("set --identity or " + identityEnv + " to forget the passphrase")
				}
				if err := e2ee.NewVault(nil, "", path).ForgetPassphrase(cmd.Context()); err != nil {
					return e2eeError(err)
				}
				if a.flags.JSON {
					return output.JSON(a.stdout, map[string]bool{"ok": true})
				}
				_, err := fmt.Fprintln(a.stdout, "Forgot the locally remembered E2EE passphrase.")
				return err
			},
		},
	)
	return group
}
