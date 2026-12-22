package cmd

import (
	"fmt"

	"github.com/secryn/secryn-cli/internal/output"
	"github.com/spf13/cobra"
)

func (a *App) newEnvCommand() *cobra.Command {
	envCmd := &cobra.Command{
		Use:   "env",
		Short: "Work with .env exports",
	}

	pullCmd := &cobra.Command{
		Use:   "pull",
		Short: "Export secrets as .env format",
		RunE: func(_ *cobra.Command, _ []string) error {
			cli, err := a.apiClient()
			if err != nil {
				return err
			}

			values, err := a.loadSecretValues(a.context(), cli, nil)
			if err != nil {
				return err
			}

			if a.flags.JSON {
				return output.JSON(a.stdout, values)
			}

			_, _ = fmt.Fprint(a.stdout, output.FormatEnv(values))
			return nil
		},
	}

	envCmd.AddCommand(pullCmd)
	return envCmd
}
