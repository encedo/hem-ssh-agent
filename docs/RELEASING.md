# Releasing

A release is a version tag. `.github/workflows/release.yml` builds every
platform (the same `build.yml` as every push: tests, then the platform's
`gui/<os>/build.sh`), signs the Windows executables, signs and notarizes
the macOS app and attaches the files to a **draft** GitHub Release. Publishing the draft is done by hand.

## Steps

1. Set the version in `Cargo.toml`, `gui/ipc.go` (`var version`) and
   `gui/FyneApp.toml`; the
   build scripts refuse to build when the first two differ.
2. Commit, push `main`, wait for CI to go green.
3. Tag and push the tag:

   ```sh
   git tag v0.3.0 && git push origin v0.3.0
   ```

   The tag has to name the version (`v<version>`, or `v<version>-rc1` for a
   pre-release); otherwise the run stops at once.
4. If signing is switched on (below), approve the `release` environment
   when the run waits for it (once per signing job: Windows, macOS).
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
macOS bundles are `.zip` with `install.sh`, the command line `.tar.gz`.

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

## macOS signing and notarization

As encedo-chat's `desktop.yml`, with the same values. Without
`APPLE_SIGNING_IDENTITY` the `sign-macos` job is skipped and the macOS files
go out as built: ad hoc signed, so a downloaded copy needs
`xattr -dr com.apple.quarantine` before it runs.

Needed once (on the repository, or on the organization and shared with this
repository):

- **Variables:** `APPLE_SIGNING_IDENTITY` (`Developer ID Application:
  <company> (<TEAMID>)`), `APPLE_API_KEY` (the App Store Connect API key id),
  `APPLE_API_ISSUER` (its issuer id).
- **Secrets:** `APPLE_CERTIFICATE` (the Developer ID Application `.p12`,
  base64 on one line), `APPLE_CERTIFICATE_PASSWORD`, `APPLE_API_KEY_P8` (the
  `.p8` file's text).

The job puts the certificate into a throwaway keychain, signs the agent and
the window inside `HEM SSH agent.app`, then the app, and the command line
binary - each with the Hardened Runtime and a timestamp - notarizes the app
and the binary with `notarytool`, staples the app, checks the signatures and
`spctl`, and packs the zip and the tar.gz again under the same names. A bare
binary cannot be stapled: Gatekeeper fetches its ticket on the first run.
