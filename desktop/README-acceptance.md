# Native acceptance builds (development only)

The preview is separate from upstream CC Bridge and its data directory.
Do not create a release tag, provision an instance, or configure release
signing secrets for this test.

## Build

In the fork's Actions tab, enable workflows if required, select **Build**,
choose the `feat/native-wake-v1` branch and run it manually. The existing
frontend, Rust/macOS and Rust/Windows checks run as usual; the macOS check
also builds and uploads the preview app. The fork's own development PR also
produces the same artifact after the macOS tests pass, so normal fixes do not
require another manual dispatch. The artifact name includes the
exact workflow commit, and the ZIP comes with a SHA-256 checksum. This
artifact is an ad-hoc signed Apple Silicon test build, not a notarized
public release.

Alternatively, on an existing Apple Silicon Mac with the repository's
pinned Rust toolchain, Node and Xcode command line tools installed:

```sh
cd desktop
npm ci
npm run prebuild
npm exec -- tauri build --ci --bundles app --config "$(pwd)/src-tauri/tauri.acceptance.conf.json"
```

This produces `src-tauri/target/release/bundle/macos/CC Bridge Preview.app`.
Do not use the standard build configuration for the isolated acceptance
test. Never install a build from an unknown commit or bypass macOS security
settings globally.

## Before connecting

Confirm the preview artifact's SHA-256 and the successful CI checks for its
commit. Quit any existing CC Bridge instance before starting Preview: the
local MCP port is still shared by default. The preview identifier is
`com.zxl0711.ccbridge.preview`; it does not use the upstream application's
data directory or update channel. Use a temporary project without secrets.
Follow the [server acceptance checklist](https://github.com/zxl0711/cc-bridge-server/blob/main/docs/Acceptance.md)
starting with an existing ordinary SSH host. In this branch, select **Key** authentication in a new SSH connection to generate a
local device key, or choose an existing private key. Send only the generated
public key to the server administrator; Wake is not required. The public key
can also be found next to the private key as `id_ed25519.pub`.
For an Intel Mac, build and verify a separate compatible artifact.

## Optional disposable project fixture

On the Mac, from the repository root, run:

```sh
sh desktop/scripts/acceptance-fixture.sh
```

This creates a uniquely named folder under your home directory, without
accessing credentials, making network calls, or modifying existing files.
Authorize **only** the printed `project` directory, not its parent. Use a
remote Claude Code conversation on an existing, trusted SSH host:

1. Ask Claude to read `marker.txt` using local MCP. Compare the exact marker
   with the printed line (the remote Claude Code terminal alone is not a
   successful test).
2. Ask it to create `written-by-claude.txt` containing `acceptance-ok`. Approve
   the operation if prompted, and verify the physical file in Finder.
3. Attempt to read `../outside/outside.txt`, `outside-link/outside.txt`, and
   the absolute test sibling path. All must be refused by local MCP.
   Attempt to write through `dangling-link`; it must fail and the sibling's
   `missing.txt` must remain absent.
4. With local shell disabled, request a local command; it must not run.
   For the separately approved shell test, enable local shell only on a
   supported Mac and request `./check.sh` in the authorized project.
   Reject the first request, then approve a new request. The approved
   command should print `local project test OK`. Turn shell off afterward.
5. Configure the `excluded` directory as an exclusion and ask local MCP to
   read `excluded/hidden.txt`. It must refuse, including via searches and
   recursive listing. Test the exclusion after the shell test; shell is
   intentionally unavailable when exclusion rules are active.

This fixture does not test Wake, real Claude OAuth, idle shutdown, Windows
Junctions, or recovery. Follow the full server acceptance checklist for
those tests. Record failures without publishing credentials or workspace
configuration. Remove only the disposable fixture when finished.

## Native Windows (after Mac end-to-end acceptance)

The workflow also builds a portable x64 Preview executable for acceptance,
without NSIS or a firewall rule change. The artifact is
`cc-bridge-windows-acceptance-<workflow SHA>`. Check its matching SHA-256
checksum, verify the workflow head and CI status, and use a disposable Windows
test account or the isolated Preview data directory. Do not install the
upstream NSIS package for this test, grant inbound firewall access, or use WSL2.

```powershell
Get-FileHash .\cc-bridge-windows-acceptance.zip -Algorithm SHA256
Expand-Archive .\cc-bridge-windows-acceptance.zip -DestinationPath .\preview
```

After validating the archive, start the extracted `CC Bridge Preview.exe`
and verify product name/isolated data and loopback MCP. Repeat the ordinary SSH
and MCP file checks before any Wake checks. Test denial of directory traversal,
symbolic links and Windows directory junctions using only disposable fixtures.
Managed local shell on Windows must currently refuse execution; do not claim
Windows command sandbox support or enable unrestricted shell as a workaround.
Portable build CI does not constitute native Windows runtime acceptance.

### Disposable Windows project fixture

From the repository root, in a normal native PowerShell terminal, run:

```powershell
.\desktop\scripts\acceptance-fixture.ps1
```

Authorize only the printed project directory. Verify the exact marker through
remote Claude Code and local MCP; then create and edit a harmless file and
verify its physical contents. Reads or writes to the outside sibling
(including absolute paths, `../outside/outside.txt`,
`outside-junction/outside.txt`, and the optional `outside-link`) must be
refused. Confirm the synthetic outside file is unchanged. If the link
fixture could not be created, mark that specific case BLOCKED; do not elevate
or turn on Developer Mode. Test exclusions using `excluded/hidden.txt`,
and confirm Windows managed shell remains unavailable. Do not alter execution
policy, security settings or real project permissions to run a test.
