# awzars

<p align="center">
  <img src="assets/logo.jpeg" alt="awzars logo" width="200"/>
</p>

awzars signs you in to Entra ID (Azure AD) through a browser, exchanges the
SAML assertion for temporary AWS credentials with `AssumeRoleWithSAML`, and
hands them to the AWS CLI and SDKs through `credential_process`. It does the
job of [aws-azure-login](https://github.com/aws-azure-login/aws-azure-login)
as a single Rust binary: no Node.js, no bundled Chromium, and credentials in
the OS keyring instead of `~/.aws/credentials`.

- [Why switch](#why-switch) and [honest tradeoffs](#honest-tradeoffs)
- [Install](#install), [quickstart](#quickstart),
  [migrating from aws-azure-login](#migrating-from-aws-azure-login)
- Guides: [AWS CLI integration](docs/credential-process.md),
  [configuration reference](docs/configuration.md),
  [remote Chrome](docs/remote-chrome.md),
  [restricted sessions](docs/restricted-sessions.md),
  [headless keyring unlock](docs/headless-keyring.md)

## Why switch

<!-- COMPARISON: filled from sourced research -->

| | awzars | aws-azure-login | az2aws | saml2aws |
|---|---|---|---|---|
| Distribution | One binary. v1.0.6: 14.8 MB static musl (Linux x86_64), 11.2 MB (macOS arm64) | TODO | TODO | TODO |
| Runtime dependencies | A local Chrome, Chromium or Edge, or a remote Chrome | TODO | TODO | TODO |
| Sign-in | Real browser window; awzars does not fill in the form, so any MFA method Entra ID offers works | TODO | TODO | TODO |
| AWS CLI integration | `credential_process`; the AWS CLI refreshes on demand | TODO | TODO | TODO |
| Credential storage | OS keyring (macOS Keychain, Linux Secret Service); nothing written to `~/.aws/credentials` | TODO | TODO | TODO |
| Unattended refresh | Headless Chrome with the saved, encrypted browser session (ChaCha20-Poly1305, key in the OS keyring) | TODO | TODO | TODO |
| Remote browser | `CHROME_REMOTE_URL` (DevTools); `ws://` only, by flag or loopback-only profile setting | TODO | TODO | TODO |
| Role selection | Saved role per profile; terminal picker with search when it is missing | TODO | TODO | TODO |
| Profile lock | Optional per-profile password and AI-agent consent gate | TODO | TODO | TODO |
| Restricted sessions | Session policy on login; fixed read-only capabilities for MCP consumers | TODO | TODO | TODO |
| Config editor | `awzars tui` for awzars profiles and `~/.aws/config` | TODO | TODO | TODO |
| Platforms | macOS (Apple Silicon), Linux; no Windows | TODO | TODO | TODO |
| AWS partitions | `aws` only | TODO | TODO | TODO |
| License | MIT | TODO | TODO | TODO |

<!-- /COMPARISON -->

## Honest tradeoffs

- **Younger codebase.** aws-azure-login has years of use across many tenant
  configurations. awzars handles common federation setups, but you may hit
  edge cases (Conditional Access policies, unusual MFA providers, unusual SAML
  claim shapes) that the older tool already handles. If awzars fails on your
  tenant, aws-azure-login is the fallback.
- **No terminal-only sign-in.** The first sign-in, and any sign-in after the
  Entra ID session expires, needs a browser window you can use, local or
  remote. Headless refresh only works with a saved session.
- **No client-side XML-DSIG verification** of the SAML assertion. Integrity
  rests on TLS to Entra ID and on AWS STS verifying the assertion in
  `AssumeRoleWithSAML`. aws-azure-login does the same, but a client-side check
  would add defense in depth; no vetted Rust XML-DSIG implementation exists yet.
- **System Chrome required.** awzars does not bundle Chromium. You need
  Chrome, Chromium or Edge on the host, or a remote Chrome.
- **Remote Chrome is unencrypted.** `wss://` cannot connect in this build, so
  remote Chrome runs over `ws://`, which should only go through a loopback port
  such as an SSH tunnel.
- **The OS keyring must be unlocked.** Over SSH, or after a reboot, the keyring
  is often locked and credentials cannot be read or saved until you unlock it
  ([Linux](docs/headless-keyring.md), [macOS](docs/credential-process.md#os-keyring-locked-ssh-sessions-after-a-reboot)).
- **Linux-first start-time binding.** Terminal-session unlock tokens record
  the session leader's start time on Linux. On macOS this usually cannot be
  read, so tokens rely on the session id, the boot binding and the TTL (`L-2`
  in `SECURITY_AUDIT.md`).
- **macOS on Apple Silicon and Linux only.** Windows is not supported. Pre-built
  binaries exist for Linux x86_64 and macOS arm64; other Linux architectures
  build from source.
- **Commercial AWS partition only.** Sign-in goes through
  `signin.aws.amazon.com`. Role ARNs in `aws-cn` or `aws-us-gov` are rejected,
  and such roles in the SAML assertion are not offered.
- **No Node.js plugin ecosystem.** If you wrap aws-azure-login in Node.js code,
  you will have to rebuild that integration around the awzars CLI.

## Origin

awzars was built by reading the
[aws-azure-login](https://github.com/aws-azure-login/aws-azure-login) source
(Node.js, Puppeteer) end to end with Claude Opus 4.6–4.7 and re-expressing the
same SAML federation flow in Rust. The AuthnRequest construction, the role
parsing and the shape of the login pipeline follow the original. Storage,
cryptography, browser automation and the terminal UI are new code.

awzars is a separate project, not a fork or a drop-in replacement;
aws-azure-login remains the mature, widely deployed option.

## Install

### Pre-built binary

Pick the target and install the newest release that ships it:

```bash
TARGET=x86_64-unknown-linux-musl   # Linux x86_64, static; or aarch64-apple-darwin (macOS, Apple Silicon)
URL=$(curl -fsSL https://api.github.com/repos/moyataka/awzars/releases \
  | grep "\"browser_download_url\".*$TARGET" | head -1 | cut -d'"' -f4)
[ -n "$URL" ] || { echo "no $TARGET asset in recent releases"; exit 1; }
curl -fsSL "$URL" | tar -xz
sudo install -m 0755 awzars /usr/local/bin/awzars
```

The Linux binary has no glibc dependency and runs on Alpine, distroless and
any glibc host.

### Verify a download

Download the archive and `SHA256SUMS` from the release, check the checksum,
and check the build provenance with the [GitHub CLI](https://cli.github.com/):

```bash
TAG=vX.Y.Z
ASSET=awzars-$TAG-x86_64-unknown-linux-musl.tar.gz   # or awzars-$TAG-aarch64-apple-darwin.tar.gz
curl -fsSLO "https://github.com/moyataka/awzars/releases/download/$TAG/$ASSET"
curl -fsSLO "https://github.com/moyataka/awzars/releases/download/$TAG/SHA256SUMS"
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify "$ASSET" --repo moyataka/awzars \
  --signer-workflow moyataka/awzars/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"
```

`gh attestation verify` with these flags checks that this archive was attested
by the `release.yml` workflow of `moyataka/awzars`, in a run started by the
`$TAG` tag. It shows where and from which tag the archive was built, not that
the code is correct. Releases up to v1.0.4 were built by hand and have no
attestation (only v1.0.4 ships a `SHA256SUMS`).

### How releases are built

Pushing a `vX.Y.Z` tag on `main` runs
[`.github/workflows/release.yml`](.github/workflows/release.yml): it checks the
tag against `Cargo.toml`, runs `cargo deny check` and the tests, builds both
binaries, writes `SHA256SUMS`, records a
[build provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
per archive and creates a draft release that a maintainer publishes. The macOS
binary is not signed or notarized.

### From source

Rust 1.94.1 or newer. On macOS you need the Xcode Command Line Tools; on Linux,
`gcc` or `clang` (the Secret Service library is built from source, so
`libdbus-1-dev` is not needed).

```bash
git clone https://github.com/moyataka/awzars
cd awzars
cargo build --release
mkdir -p ~/.local/bin && install -m 0755 target/release/awzars ~/.local/bin/awzars
```

Static Linux build, as used for releases:

```bash
pip install ziglang cargo-zigbuild
rustup target add x86_64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

The checks CI runs are listed in [CONTRIBUTING.md](CONTRIBUTING.md).

## Quickstart

You need the Entra ID tenant ID, the App ID URI of the AWS Enterprise
Application (often `https://signin.aws.amazon.com/saml`), and optionally the
role ARN you want.

```bash
awzars --profile work configure            # answer Yes to "Stay logged in?"
awzars --profile work login --remember-me  # browser sign-in, MFA; saves the session
```

Add the AWS profile to `~/.aws/config`:

```ini
[profile work]
credential_process = /usr/local/bin/awzars credential-process --profile work
region = eu-west-1
```

```bash
aws sts get-caller-identity --profile work
```

From now on the AWS CLI runs awzars whenever it needs credentials. awzars
returns the stored ones while they are valid and otherwise signs in again with
headless Chrome and the saved session. When that session expires, run the
`login --remember-me` line again. More in
[AWS CLI integration](docs/credential-process.md), including a second role
through `source_profile`.

## Login

`awzars login` signs in, stores the credentials in the OS keyring and prints
them (secrets masked unless `--show-secrets`). You rarely need it after the
first time, except to sign in again.

```bash
awzars login --role-arn arn:aws:iam::123456789012:role/MyRole  # this role, this time only
awzars login --force-refresh                                   # ignore stored credentials
awzars login --headless --remember-me                          # re-auth with the saved session
awzars login --output json                                     # text (default), json or table
```

- Stored credentials are reused until 15 minutes before expiry, or half the
  session for sessions under 30 minutes. `--session-duration` overrides the
  profile's `session_duration` (default 3600 s) and forces a fresh sign-in.
- `--role-arn`, `--azure-tenant` and `--azure-app` always sign in afresh; their
  credentials are returned for that call only and not stored.
- With no saved role, login shows a role picker and saves your choice. If the
  saved role is gone from the assertion, it asks before saving a new one;
  without a terminal it fails with exit code 3 and lists the closest roles.
- If the keyring refuses to save, login still prints the credentials and warns.
- Ctrl-C or SIGTERM closes a Chrome that awzars started and removes its
  temporary profile. A remote Chrome stays open.

> **`--show-secrets`** prints live access keys to the terminal, where they end
> up in scrollback and terminal logs. Use it only for debugging.

## Migrating from aws-azure-login

The two tools keep separate state and can run side by side, so you can switch
one AWS profile at a time and roll back by editing `~/.aws/config`. The
[migration guide](docs/migrating-from-aws-azure-login.md) maps the `azure_*`
keys to awzars settings and walks through each step. When you switch a
profile, remove its section from `~/.aws/credentials`, because the AWS CLI
prefers static keys there over `credential_process`.

## TUI config manager

```bash
awzars tui
```

A full-screen editor with two tabs: awzars profiles (`config.toml`) and AWS
profiles (`~/.aws/config`, or `aws_config_path`). AWS profiles linked to awzars
can be added, edited and deleted; others (SSO, static keys) can be edited but
not deleted. Assume-role profiles (`source_profile` + `role_arn`) get their own
form with `role_session_name`. Key bindings are shown on screen (`?` for
help); `q` quits, `Esc` does not. `/` filters the current tab's list by
profile name (case-insensitive); `Enter` keeps the filter while you work on
the filtered list, and `Esc` clears it.

awzars profile names cannot be changed, because the browser session, password
lock and AWS links belong to the name. To rename one, clone it, update the AWS
links, then delete the old profile. The profile form also has the toggles described in the
[configuration reference](docs/configuration.md#profile-settings).

## Profile lock and AI-consent gate

An optional gate in front of `login`, `credential-process`, `list-roles` and
`read-only` (without an MCP client). It is meant to stop AI coding agents from
using your AWS access without a human checkpoint.

```bash
awzars --profile work set-password                # require a password for this profile
awzars --profile work unlock                      # unlock for this terminal session (8 h)
awzars --profile work unlock --allow-ai           # also let AI agents in this session use it
awzars --profile work unlock --ttl-hours 24       # up to 24 h
awzars --profile work unlock --ttl-hours 72 --allow-long-ttl  # up to 720 h
awzars --profile work unlock --no-expire          # until reboot or the session ends
awzars --profile work lock                        # drop this session's unlock
awzars --profile work set-password --remove       # remove the lock (asks for the old password)
```

- **Password lock.** A locked profile needs an unlock in the current session.
  `login` and `credential-process` ask for the password inline when a terminal
  is attached; otherwise they fail with exit code 7.
- **AI consent.** When the environment shows an AI agent (`CLAUDECODE`,
  `AI_AGENT`, or a variable known to the
  [`is-ai-agent`](https://crates.io/crates/is-ai-agent) crate: Codex, Cursor,
  Gemini CLI, Copilot and others), even an unlocked profile refuses until you
  consent. `login` and `list-roles` ask y/N on each call (`--session-remember`
  keeps the answer for the session). `credential-process` cannot ask; run
  `unlock --allow-ai` first. For a profile without a password,
  `allow_ai = true` (TUI toggle) consents in every session.

An unlock is a token file valid in one scope: `AWZARS_SESSION_ID` if set,
else the Claude Code conversation (`CLAUDE_CODE_SESSION_ID`), else the terminal
session. It is bound to the current boot (exit code 11 if the boot cannot be
identified) and to the current password; changing or removing the password, or
`delete-profile`, removes the profile's tokens everywhere. Tokens are kept in
`$XDG_RUNTIME_DIR/awzars/sessions/`, or in the user cache directory when that
variable is unset.

### Hardening against AI agents in the same shell

The AI-consent gate stops casual use, for example an agent started in a shell
you unlocked earlier. It does not stop an agent that runs `unset CLAUDECODE`
before calling `awzars`. Against that, use the agent's own permission system.
For Claude Code, in `~/.claude/settings.json`:

```json
{
  "permissions": {
    "deny": ["Bash(awzars credential-process *)"]
  }
}
```

Or require approval on every call with `"ask"` instead of `"deny"`. If you use
restricted sessions for an MCP server, also deny `Bash(awzars read-only *)`,
`Bash(awzars enroll-mcp *)` and `Bash(awzars set-mcp-access *)`; the MCP server
calls `read-only --client` itself.

## Restricted read-only sessions

awzars can issue sessions with fewer permissions than the role:

- `login --session-policy FILE` adds your own inline session policy to the
  SAML exchange and returns credentials for that call only.
- `read-only --target T --capability C` issues a 15-minute session on an
  existing downstream role, with a policy built by awzars from fixed
  capabilities (`s3-list-buckets`, `ec2-describe-instances`,
  `eks-describe-cluster`) or from a pinned catalog of AWS read operations
  (`aws-read`, browse it with `read-catalog`).
- An enrolled local MCP client can obtain those sessions while normal access
  stays locked (`set-mcp-access`, `enroll-mcp`, `revoke-mcp`).

Session policies do not make Kubernetes access on EKS read-only. Read
[restricted sessions](docs/restricted-sessions.md) and the
[catalog contract](docs/aws-read-catalog.md) before relying on any of this.

## Remote Chrome

For a host without a browser, set `CHROME_REMOTE_URL` to the DevTools
WebSocket URL of a Chrome elsewhere, usually through an SSH tunnel:

```bash
ssh -N -L 9222:localhost:9222 user@chrome-host &
export CHROME_REMOTE_URL="ws://localhost:9222/devtools/browser/<id>"   # from /json/version
awzars --profile work login --remember-me --allow-insecure-remote-chrome
```

`wss://` cannot connect in this build. `ws://` needs
`--allow-insecure-remote-chrome`, or for `credential-process` the profile
setting `allow_insecure_remote_chrome = true`, which only accepts `localhost`,
`127.0.0.0/8` and `::1`. `list-roles` cannot use a remote Chrome. After one
remote login with `--remember-me`, unset `CHROME_REMOTE_URL` and refreshes run
in local headless Chrome with the saved cookies. Details:
[docs/remote-chrome.md](docs/remote-chrome.md).

## Configuration

Settings live in `<config-dir>/config.toml` (mode `0600`, directory `0700`):

| Platform | Default `<config-dir>` |
|---|---|
| Linux | `$XDG_CONFIG_HOME/awzars` when that is an absolute path, otherwise `~/.config/awzars` |
| macOS | `~/Library/Application Support/com.awzars.awzars` |

`--config-dir <absolute-path>` overrides `AWZARS_CONFIG_DIR`, which overrides
the default. Use the same override in the `credential_process` line. Every key,
its default and the commands that set it are in the
[configuration reference](docs/configuration.md).

## Commands

```text
awzars configure          create or update a profile
awzars login              sign in and store credentials
awzars credential-process print credentials for the AWS CLI (see docs/credential-process.md)
awzars list-roles         list the roles in your SAML assertion
awzars tui                edit awzars and AWS profiles
awzars clear-cache        drop stored credentials, keep the browser session (--yes to skip the prompt)
awzars delete-profile     remove a profile and everything awzars stores for it; ~/.aws/config is not changed
awzars set-password | unlock | lock               profile lock
awzars read-only | read-catalog                   restricted sessions
awzars set-mcp-access | enroll-mcp | revoke-mcp   MCP clients
awzars completions <shell>                        shell completion script
```

Global options work on every command:

| Option | Effect |
|---|---|
| `-p`, `--profile <name>` | awzars profile (default: `default`) |
| `-v`, `-vv`, `-vvv` | Log level `info`, `debug`, `trace` (to stderr) |
| `-q`, `--quiet` | Hide status text, text/table results and logs below error; overrides `-v` and `RUST_LOG`. JSON output, required prompts and the TUI still work. |
| `--config-dir <path>` | Absolute configuration directory; overrides `AWZARS_CONFIG_DIR` |

### Shell completion

`awzars completions <shell>` prints a completion script for commands and
options (not profile names) for `bash`, `zsh`, `fish`, `powershell` or
`elvish`. Create the target directory first, and run it again after upgrading.

| Shell | Install |
|---|---|
| fish | `awzars completions fish > ~/.config/fish/completions/awzars.fish` |
| bash with bash-completion | `awzars completions bash > ~/.local/share/bash-completion/completions/awzars` |
| bash without it | Add `eval "$(awzars completions bash)"` to `~/.bashrc` |
| zsh | `awzars completions zsh > ~/.zfunc/_awzars`; in `~/.zshrc`, put `fpath=(~/.zfunc $fpath)` before `autoload -Uz compinit && compinit` |
| PowerShell | Add `awzars completions powershell \| Out-String \| Invoke-Expression` to the file named by `$PROFILE` |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, or you quit a selector or the TUI |
| `1` | I/O or JSON error |
| `2` | Configuration error (missing profile, invalid or unparseable `config.toml`) |
| `3` | Entra ID or SAML failure, or the requested role is not in the assertion |
| `4` | Browser or network failure |
| `5` | STS, keyring or cache failure, or the refresh-lock wait timed out |
| `6` | TUI or prompt failure |
| `7` | Profile is password-locked and not unlocked in this session |
| `8` | AI agent detected without consent |
| `9` | Wrong password |
| `10` | A lock command needed a terminal on stdin |
| `11` | Session unlock unavailable: the current boot cannot be identified |
| `12` | MCP client authentication or authorization failed |
| `128 + N` | Stopped by signal N (for example `130` for Ctrl-C) |

## Troubleshooting

**The AWS CLI still uses old credentials after switching.** Remove the
profile's section from `~/.aws/credentials`; static keys there take precedence
over `credential_process`. `aws configure list --profile work` should show
`custom-process`.

**"No persistent browser session found for profile".** `credential-process`
and `login --headless` need a saved session. Run
`awzars --profile work login --remember-me` once in a terminal.

**"role_arn is not set for profile".** `credential-process` cannot pick a
role. Run `awzars --profile work login` and pick one, or set it with
`awzars --profile work configure --role-arn ...`.

**"Cannot load stored AWS credentials: OS keyring access failed" or
"Secret Service: unlock prompt was dismissed".** The OS keyring is locked,
typically over SSH or after a reboot. See
[keyring locked](docs/credential-process.md#os-keyring-locked-ssh-sessions-after-a-reboot)
and, for GNOME Keyring, [headless keyring unlock](docs/headless-keyring.md).

**"another Chrome instance is using the session data".** Another Chrome holds
the profile's persistent browser directory. If a saved cookie store exists,
awzars uses a temporary directory with those cookies instead; otherwise close
the other Chrome window and retry.

**`CHROME_REMOTE_URL` is rejected or does not connect.** See
[remote Chrome errors](docs/remote-chrome.md#errors).

## Security

- SAML assertions stay in memory that is wiped on drop and are never written
  to disk. The SAML response is only taken from a document navigation to the
  AWS sign-in URL.
- AWS credentials, the cookie encryption key and the MCP enrollment key are in
  the OS keyring. A keyring read error is reported, never treated as a missing
  entry, so existing keys are not regenerated over it.
- The saved browser session (`cookies.enc`, Microsoft and AWS sign-in domains
  only) is encrypted with ChaCha20-Poly1305. Keys rotate every 30 days and are
  deleted after 90.
- Secrets are zeroized on drop. Release builds abort on panic, so a panic hook
  restores the terminal and wipes the cookie-key cache first.
- The password lock uses Argon2id (`m = 64 MiB`, `t = 3`, `p = 4`, pinned by a
  test), waits 2 s after a wrong password, doubling up to 60 s, and binds
  unlock tokens to the session scope, the boot and the current password hash.
- `config.toml`, `cookies.enc`, unlock tokens and `~/.aws/config` are written
  through a new temporary file (`O_CREAT | O_EXCL`) and renamed into place.
- SAML assertions over 256 KB are rejected before decoding; `config.toml` and
  `~/.aws/config` are read up to 1 MiB. TLS goes through rustls; no OpenSSL.
- CI runs fmt, clippy (`-D warnings`), tests on Linux and macOS, a static musl
  build, `cargo deny check` and the pre-commit hooks (including Betterleaks) on
  every push and pull request to `dev` and `main`, and weekly.

The threat model and accepted residual risks are in
[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). To report a vulnerability, follow
[`SECURITY.md`](SECURITY.md).

### AI security review

Besides human review, the code was reviewed by Anthropic Claude Opus 4.7 (the
primary code author), across the credential, cookie, config, browser, SAML,
lock and AWS-config write paths, and by OpenAI GPT-5.5 through the Codex CLI as
an independent second pass. Both checked the documented threat model and found
no critical, high, medium or low exploitable issues. The accepted residual
risks (M-2, L-2, L-8, L-9, L-10) and the reasons for accepting them are in
[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). Chromium, the rustls, ring and
aws-lc-rs primitives and the OS keyrings are out of scope. Model review
complements human review and formal audit; it does not replace them.

## Requirements

- macOS on Apple Silicon, or Linux
- Chrome, Chromium or Edge, or a remote Chrome through `CHROME_REMOTE_URL`
  (set `CHROME=/path/to/binary` if awzars does not find it)
- An Entra ID Enterprise Application federated with AWS, and the matching IAM
  identity provider and roles
- For source builds: Rust 1.94.1 or newer

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

- [aws-azure-login](https://github.com/aws-azure-login/aws-azure-login), the
  Node.js project that worked out this flow and informed the Rust
  implementation. Thanks to its maintainers for years of edge-case handling
  that this project benefits from.
- [chromiumoxide](https://github.com/mattsse/chromiumoxide),
  [rustls](https://github.com/rustls/rustls),
  [ratatui](https://github.com/ratatui-org/ratatui) and
  [keyring-rs](https://github.com/hwchen/keyring-rs), which awzars depends on.
