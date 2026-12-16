# Releasing

A release is a version tag. `.github/workflows/release.yml` builds every
platform (the same `build.yml` as every push: tests, then the platform's
`gui/<os>/build.sh`), signs the Windows executables and attaches the files
to a **draft** GitHub Release. Publishing the draft is done by hand.

## Steps

1. Set the version in `Cargo.toml` and `gui/ipc.go` (`var version`); the
   build scripts refuse to build when the two differ.
2. Commit, push `main`, wait for CI to go green.
3. Tag and push the tag:

   ```sh
   git tag v0.1.0 && git push origin v0.1.0
   ```

   The tag has to name the version (`v<version>`, or `v<version>-rc1` for a
   pre-release); otherwise the run stops at once.
4. If Windows signing is switched on (below), approve the `release`
   environment when the run waits for it.
5. Read the draft release over and publish it.

## What the release carries

Twelve files and `SHA256SUMS`:

| File | Platforms |
|---|---|
| `hem-ssh-agent-<version>-<os>-<arch>.zip` / `.tar.gz` | agent + window + installer |
| `hem-ssh-agent_<version>_<arch>.deb` | the same for Debian / Ubuntu (`sudo apt install ./hem-ssh-agent_*.deb`) |
| `hem-ssh-agent-cli-<version>-<os>-<arch>.zip` / `.tar.gz` | the command line alone |

for Linux and Windows on amd64 and arm64, and macOS on Apple silicon (arm64).
Linux bundles are
`.tar.gz` with `install.sh`; Windows bundles are `.zip` with `install.ps1`;
macOS bundles are unsigned for now.

## Windows signing (Azure Artifact Signing)

As encedo-wg-hsm and encedo-chat: no key or password in the repository. The
`sign` job gets an OIDC token from GitHub and Azure exchanges it for the use
of the certificate. Without the variables below the job is skipped and the
Windows zips are attached marked `-unsigned`.

Needed once:

- **Azure**: in the app registration used for signing, a federated credential
  with the subject `repo:encedo/hem-ssh-agent:environment:release`; the app
  needs the *Artifact Signing Certificate Profile Signer* role on the signing
  account.
- **GitHub, repository**: an environment named `release`, with a required
  reviewer.
- **GitHub, repository variables** (variables, not secrets):
  `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`,
  `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT`,
  `TRUSTED_SIGNING_PROFILE` - the same values as encedo-wg-hsm's.

The job signs every `.exe` inside the Windows zips (agent, its background
twin, the window), checks each with `signtool verify /pa` and a timestamp,
and zips them again.

## macOS (later)

A DMG signed with the Developer ID and notarized, as encedo-chat's
`desktop.yml` does; it needs an App Store Connect API key of its own for this
app. Until then the macOS bundles go out unsigned.
