# Mac acceptance build (development only)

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
after its documentation PR merges, starting with an existing ordinary SSH
host. Select **Key** authentication in a new SSH connection to generate a
local device key, or choose an existing private key. Send only the generated
public key to the server administrator; Wake is not required. The public key
can also be found next to the private key as `id_ed25519.pub`.
For an Intel Mac, build and verify a separate compatible artifact.
