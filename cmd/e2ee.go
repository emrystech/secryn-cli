package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

func (a *App) newE2EECommand() *cobra.Command {
	group := &cobra.Command{Use: "e2ee", Short: "Initialize and manage an end-to-end encrypted vault"}
	group.AddCommand(
		&cobra.Command{
			Use: "init", Short: "Create the owner identity and initialize the vault", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return a.withE2EE(true, func(v *e2ee.Vault, pass []byte) error {
					info, err := v.Init(cmd.Context(), pass)
					if err != nil {
						return err
					}
					return output.JSON(a.stdout, info)
				})
			},
		},
		&cobra.Command{
			Use: "request <owner-fingerprint>", Short: "Generate a public device enrollment request", Args: cobra.ExactArgs(1),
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
		&cobra.Command{
			Use: "grant <request-file> <device-fingerprint>", Short: "Give a verified device read access", Args: cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				request, err := e2ee.ReadDeviceRequest(args[0])
				if err != nil {
					return e2eeError(err)
				}
				return a.withE2EE(false, func(v *e2ee.Vault, pass []byte) error {
					return v.Grant(cmd.Context(), pass, request, strings.ToLower(args[1]))
				})
			},
		},
		&cobra.Command{
			Use: "devices", Short: "List enrolled device fingerprints", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return a.withE2EE(false, func(v *e2ee.Vault, pass []byte) error {
					devices, err := v.Devices(cmd.Context(), pass)
					if err != nil {
						return err
					}
					if a.flags.JSON {
						return output.JSON(a.stdout, devices)
					}
					for _, device := range devices {
						label := ""
						if device.Current {
							label = " (current device)"
						}
						if _, err := fmt.Fprintln(a.stdout, device.Fingerprint+label); err != nil {
							return err
						}
					}
					return nil
				})
			},
		},
		&cobra.Command{
			Use: "rotate", Short: "Rotate the vault key for enrolled devices", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return a.withE2EE(false, func(v *e2ee.Vault, pass []byte) error {
					return v.Rotate(cmd.Context(), pass)
				})
			},
		},
		&cobra.Command{
			Use: "revoke <device-fingerprint>", Short: "Revoke a device and rotate the vault key", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return a.withE2EE(false, func(v *e2ee.Vault, pass []byte) error {
					return v.Revoke(cmd.Context(), pass, strings.ToLower(args[0]))
				})
			},
		},
	)
	return group
}

func (a *App) newEncryptedSecretCommands() []*cobra.Command {
	return []*cobra.Command{
		{
			Use: "set <name>", Short: "Write an encrypted secret from standard input", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return a.withE2EE(false, func(v *e2ee.Vault, pass []byte) error {
					value, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), e2ee.MaxValue+1))
					if err != nil {
						return err
					}
					defer clear(value)
					return v.Set(cmd.Context(), pass, args[0], value)
				})
			},
		},
		{
			Use: "delete <name>", Short: "Delete a secret from an end-to-end encrypted vault", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return a.withE2EE(false, func(v *e2ee.Vault, pass []byte) error {
					return v.Delete(cmd.Context(), pass, args[0])
				})
			},
		},
	}
}
