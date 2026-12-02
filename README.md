# secryn-cli

Official command-line interface for Secryn, a self-hosted platform for managing secrets, keys, and certificates.

## Installation

### Install Script (primary)

Linux and macOS only:

```bash
curl -fsSL https://cli.secryn.io | bash
```

Pinned version:

```bash
curl -fsSL https://cli.secryn.io | bash -s -- --version v1.0.3
```

Notes:
- The install script downloads prebuilt binaries from GitHub Releases.
- Go is **not** required on the target machine.
- The script verifies checksums when `sha256sum`, `shasum`, or `openssl` is available.

### GitHub Releases (manual fallback)

Download the correct archive for your OS/architecture from:

- [GitHub Releases](https://github.com/emrystech/secryn-cli/releases)

Then extract and place `secryn` on your `PATH`.

## Verify installation

```bash
secryn --version
```

## Configuration

```bash
secryn config set \
  --base-url https://demo.secryn.io/api \
  --vault-id VAULT_ID \
  --access-key TOKEN

secryn config show
```

Environment variable overrides:
- `SECRYN_BASE_URL`
- `SECRYN_VAULT_ID`
- `SECRYN_ACCESS_KEY`
- `SECRYN_CONFIG`

## Commands

```bash
secryn config set --base-url https://demo.secryn.io/api --vault-id VAULT_ID --access-key TOKEN
secryn config show

secryn secret list
secryn secret list --names-only
secryn secret get DB_PASSWORD
secryn secret get DB_PASSWORD --json

secryn env pull > .env

secryn run -- npm run deploy

secryn key list
secryn key download KEY_ID --output key.pem

secryn cert list
secryn cert download CERT_ID --output cert.pem

secryn auth test
secryn doctor
secryn update --check
secryn update
```

`secryn update` installs the latest GitHub release in place after verifying its
published SHA-256 checksum. Use `secryn update --version v1.0.1` to install a
specific release, or add `--json` for machine-readable output.

## Run a command with secrets

```text
secryn run [flags] -- <command> [args...]
```

```bash
secryn run -- npm run deploy
```

`secryn run` fetches secrets from the configured vault and runs the command with those values in its environment. Values are handed only to that process and are never printed. Put `--` before the command when the command has its own flags. The command is not started if the vault cannot be read or authentication fails.

- `--only` injects only these secrets (comma-separated or repeated). The command is not started if the list is empty, a named secret is missing, or a name is not a valid environment variable. Without `--only`, names that are not valid environment variables (for example `my-secret`) are skipped with a warning.
- `--preserve-env` keeps variables that are already set, even when empty, and uses the vault only for names that are missing. Without it, a vault secret replaces an existing variable of the same name, including `PATH`.
- `--inherit-access-key` passes `SECRYN_ACCESS_KEY` through to the command. Without it, `SECRYN_ACCESS_KEY` is removed from the child environment.

See [docs.secryn.io](https://docs.secryn.io) for detail.

## End-to-end encrypted vaults

Use the Rust server to provision a fresh vault with `vault:create --e2ee`. Configure the CLI's base URL, vault URI or ID, and bearer token as usual. The Go CLI uses an encrypted identity file to unlock these vaults.

```bash
export SECRYN_E2EE_IDENTITY="$HOME/.config/secryn/deployment-owner.identity"
secryn e2ee init
secryn secret set DB_PASSWORD < /path/to/password-file
secryn secret list --names-only
secryn run --only DB_PASSWORD -- ./deploy.sh
```

The CLI prompts for the identity passphrase. For noninteractive use, set `SECRYN_E2EE_PASSPHRASE_FILE` to an owner-only file supplied by your secret manager. Keep this file separate from the identity and place the identity in a private, writable directory for its lock and checkpoint. `--identity` overrides `SECRYN_E2EE_IDENTITY`. `secret get` and `env pull` print decrypted secrets to standard output. `run --only` opens only the selected values and removes the E2EE identity settings from the child's environment.

### Enroll and revoke a device

1. The owner shares the full owner fingerprint printed by `e2ee init` over a trusted channel.
2. On the new device, configure the same vault and bearer token, set `SECRYN_E2EE_IDENTITY` to a new local file, and run `secryn e2ee request OWNER_FINGERPRINT > request.json`. Send the public request file to the owner and verify the printed device fingerprint over a trusted channel.
3. Using the owner identity, run `secryn e2ee grant request.json DEVICE_FINGERPRINT`. The new device can then read the vault. Writing or deleting secrets and managing access require the owner identity.

Use `secryn e2ee devices` to list fingerprints. `secryn e2ee revoke DEVICE_FINGERPRINT` removes a device and rotates the vault key. `secryn e2ee rotate` rotates the key for all enrolled devices. Rotate the underlying service credentials when revoking a device that could have copied them. Every enrolled device can read all vault secrets. `run --only` limits which values the command receives.

### Back up the owner identity

Keep offline copies of the owner identity and its adjacent `.checkpoint` file. Store the passphrase separately. To recover, restore those files locally and use them with the corresponding Rust backup and vault bearer token. The CLI refuses snapshots older than the device's last saved checkpoint. An identity backup without its checkpoint can verify the owner's signature but cannot establish how recent the first restored snapshot is. Losing the owner identity and its backups prevents adding devices or changing the vault. The server cannot recover the identity passphrase or decrypt secrets.

## CI/CD usage

```yaml
steps:
  - name: Install secryn
    run: curl -fsSL https://raw.githubusercontent.com/emrystech/secryn-cli/main/scripts/install.sh | bash

  - name: Verify auth
    env:
      SECRYN_BASE_URL: ${{ secrets.SECRYN_BASE_URL }}
      SECRYN_VAULT_ID: ${{ secrets.SECRYN_VAULT_ID }}
      SECRYN_ACCESS_KEY: ${{ secrets.SECRYN_ACCESS_KEY }}
    run: secryn auth test --json
```

## Release Process (maintainers)

Creating and pushing a tag triggers the GitHub Actions release workflow.

```bash
git tag v0.1.0
git push origin v0.1.0
```

The release workflow runs GoReleaser to build archives, generate `checksums.txt`, and publish artifacts to GitHub Releases.

For a pinned, auditable manual install, download the versioned archive and its
published checksum, then verify the archive before extracting it:

```bash
curl -fsSLo secryn_linux_amd64.tar.gz https://github.com/emrystech/secryn-cli/releases/download/v1.0.3/secryn_linux_amd64.tar.gz
curl -fsSLo checksums.txt https://github.com/emrystech/secryn-cli/releases/download/v1.0.3/checksums.txt
grep 'secryn_linux_amd64.tar.gz' checksums.txt | sha256sum -c -
tar --no-same-owner -xzf secryn_linux_amd64.tar.gz
sudo install -m 0755 secryn /usr/local/bin/secryn
```

## Exit codes

- `0`: success
- `1`: generic runtime/API error
- `2`: usage/config error
- `3`: authentication/authorization failure (`401/403`)
- `4`: not found/gone (`404/410`)

`secryn run` uses those codes when the command never starts. After the command starts, secryn exits with that command's status.

## Development

```bash
make tidy
make fmt
make test
make lint
make release-check
make snapshot
```

## License

MIT. See [LICENSE](LICENSE).
