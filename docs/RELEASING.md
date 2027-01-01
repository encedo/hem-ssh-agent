# Releasing

A release is a version tag. `.github/workflows/release.yml` builds every
platform (the same `build.yml` as every push: tests, then the platform's
`gui/<os>/build.sh`), installs and tries each package on its own
system, signs the Windows programs and installers, signs and notarizes the
macOS app and disk image, and attaches the files to a **draft** GitHub
Release. Publishing the draft is done by hand.

## Steps

1. Set the version in `Cargo.toml`, `gui/ipc.go` (`var version`) and
   `gui/FyneApp.toml`; the
   build scripts refuse to build when the first two differ.
2. Commit, push `main`, wait for CI to go green.
3. Tag and push the tag:

   ```sh
   git tag v0.5.1 && git push origin v0.5.1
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
| `hem-ssh-agent-<version>-macos-arm64.dmg` | macOS 15 or later, Apple silicon |
| `hem-ssh-agent-<version>-windows-<arch>-setup.exe` | Windows, amd64 and arm64 |
| `hem-ssh-agent-<version>-linux-<arch>.deb`, `.rpm` | Linux, amd64 and arm64 (built on Ubuntu 22.04) |
| `hem-ssh-agent-cli-<version>-<os>-<arch>.zip` / `.tar.gz` | the command line alone, all of the above (`.zip`: Windows) |

The same kinds of packages as Encedo Bridge.

## Windows signing (Azure Artifact Signing)

As encedo-wg-hsm and encedo-chat: no key or password in the repository. The
`sign` job gets an OIDC token from GitHub and Azure exchanges it for the use
of the certificate. Without the variables below the job is skipped and the
Windows files are attached marked `-unsigned`.

Needed once:

- **Azure**: in the app registration used for signing, a federated credential
  with the subject
  `repo:encedo@7176084/hem-ssh-agent@1466467712:environment:release`
  (issuer `https://token.actions.githubusercontent.com`, audience
  `api://AzureADTokenExchange`). The numbers are the ids of the owner and the
  repository: GitHub sends them for this repository, not for the older
  encedo-wg-hsm. `https://api.github.com/repos/encedo/hem-ssh-agent/actions/oidc/customization/sub`
  shows the prefix in use. The app needs the *Artifact Signing Certificate Profile Signer* role on the signing
  account.
- **GitHub, repository**: an environment named `release`, with a required
  reviewer.
- **GitHub, repository variables** (variables, not secrets):
  `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`,
  `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT`,
  `TRUSTED_SIGNING_PROFILE` - the same values as encedo-wg-hsm's.

The job signs the programs (agent, its background twin, the window), makes the
installers and the command line zips around the signed copies, signs the
installers, and checks every `.exe` with `signtool verify /pa` and a timestamp.
The uninstaller, written on the person's machine, is not signed.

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
`spctl`, and packs the disk image and the tar.gz again under the same names;
the disk image is signed, notarized and stapled as well. A bare
binary cannot be stapled: Gatekeeper fetches its ticket on the first run.
