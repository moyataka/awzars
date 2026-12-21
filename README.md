# awzars

<p align="center">
  <img src="assets/logo.jpeg" alt="awzars logo" width="200"/>
</p>

A Rust alternative to [aws-azure-login](https://github.com/aws-azure-login/aws-azure-login) for the same job: Azure AD / Entra ID single sign-on into AWS.

Automates Azure AD authentication and exchanges SAML assertions for AWS
temporary credentials via the AWS CLI `credential_process` protocol — as a
single ~15 MB static musl-linked binary with no Node.js, no `node_modules`,
and no GLIBC dependency. Runs unmodified on Alpine, distroless, and any
glibc host.

## Origin

awzars was built by reading the original
[aws-azure-login](https://github.com/aws-azure-login/aws-azure-login) (Node.js,
Puppeteer-based) source tree end to end with Claude Opus 4.6–4.7 (Anthropic's
coding model) and re-expressing the same SAML federation flow in idiomatic Rust.

The Azure SAML AuthnRequest construction, the role-extraction parsing, and the
overall login pipeline shape follow the original's behavior. The storage,
cryptography, browser-automation, and terminal-UI layers are written from
scratch in Rust.

awzars is a sibling project, not a fork or a drop-in swap — aws-azure-login
remains the mature, widely-deployed option.

## Why you might pick awzars

| Dimension | aws-azure-login | awzars |
|---|---|---|
| Runtime | Node.js + `node_modules` (~100 MB) | Single static binary (~15 MB, musl) |
| Browser | Puppeteer (bundles its own Chromium) | chromiumoxide (uses system Chrome) |
| TLS | OpenSSL (system) | rustls + aws-lc-rs (vendored) |
| AWS SDK | `aws-sdk` v2 (JS) | official `aws-sdk-sts` (Rust) |
| Credential storage | Plaintext file (`~/.aws/credentials`) | OS keyring (macOS Keychain / Linux Secret Service) |
| Cold-start latency | ~2 s (Node.js + V8 warm-up) | ~50 ms |
| Installation | `npm install -g` | `cp` one binary |
| Memory zeroing | Best-effort GC | `zeroize` (Drop-based) on every secret |
| Cookie persistence | n/a (or plaintext) | ChaCha20-Poly1305 with rotating keyring-backed keys |
| AI-agent fence | n/a | Opt-in per-profile password lock + AI-agent consent gate (`CLAUDECODE`, `AI_AGENT` and the agents known to `is-ai-agent`) |
| TUI config manager | n/a | `awzars tui` (full CRUD on `<config-dir>/config.toml` and `~/.aws/config`) |
| Headless re-auth | Manual flag plumbing | Automatic in `credential-process` via saved cookies |
| Remote Chrome | Limited | `CHROME_REMOTE_URL`; `ws://` only behind an explicit flag (`wss://` not usable yet, see [Remote Chrome](#remote-chrome)) |

## Honest tradeoffs

- **Younger codebase.** aws-azure-login has years of production miles across
  many Azure tenant configurations. awzars handles the common federation
  setups but you may hit edge cases (custom Conditional Access policies,
  unusual MFA providers, exotic SAML claim shapes) that the original has
  already absorbed. If awzars trips on your tenant, aws-azure-login is the
  pragmatic fallback.
- **No client-side XML-DSIG verification** of the SAML assertion. Integrity is
  delegated to TLS-to-Azure plus AWS STS re-verification inside
  `AssumeRoleWithSAML`. This matches aws-azure-login's behavior, but a
  client-side check would still be additional defense in depth, and a vetted
  Rust XML-DSIG implementation is not yet available.
- **System Chrome required.** awzars does not bundle Chromium (deliberately —
  bundling would defeat the static-binary value proposition). You need a
  Chrome, Chromium, or Edge install on the host, or a remote Chrome via
  `CHROME_REMOTE_URL`.
- **Linux-first start-time binding.** A terminal-session unlock token records
  the session leader's start time from `/proc/<sid>/stat` on Linux. On macOS
  it is read with `proc_pidinfo`, which usually cannot read the root-owned
  `login` session leader, so there the token relies on the session id, the
  boot binding and the TTL (documented in `SECURITY_AUDIT.md` as `L-2`).
- **macOS (Apple Silicon) and Linux only.** Windows is not supported yet.
- **Commercial AWS partition only.** Sign-in goes through
  `signin.aws.amazon.com`, so roles must be in the `aws` partition. Role ARNs
  in `aws-cn` (China) or `aws-us-gov` (GovCloud) are rejected when you enter
  them (`configure`, `--role-arn`, the TUI) and when `login` or
  `credential-process` reads one from `config.toml`. Roles in those
  partitions in the SAML assertion are not offered, and an assertion that has
  only such roles is rejected.
- **No Node.js plugin ecosystem.** If your workflow extends aws-azure-login
  via a Node.js wrapper, you'll need to re-shape that integration around the
  CLI surface.

## Migrating from aws-azure-login

awzars and aws-azure-login can coexist on the same machine pointing at the
same `~/.aws/config` — the two never share state, so you can flip one
profile at a time and roll back by editing the `credential_process` line.

| aws-azure-login | awzars equivalent |
|---|---|
| `aws-azure-login --configure --profile work` | `awzars configure --profile work` |
| `aws-azure-login --profile work` | `awzars login --profile work` |
| `aws-azure-login --no-prompt --profile work` | `awzars login --headless --remember-me --profile work` |
| `credential_process = aws-azure-login --no-prompt --profile work` (in `~/.aws/config`) | `credential_process = /usr/local/bin/awzars credential-process --profile work` |
| Stored credentials in `~/.aws/credentials` | Stored in OS keyring (`awzars clear-cache` to drop, `awzars delete-profile` for a full wipe) |

## AI security review

This codebase was reviewed by two LLMs as a defense-in-depth complement to the
human review:

- **Anthropic Claude Opus 4.7** — primary code author; ran a full read-through
  of credential, cookie, config, browser, SAML, lock, and AWS-config write
  paths.
- **OpenAI GPT-5.5** — independent security check (second pass alongside Opus
  4.7) via the Codex CLI.

Both checked the documented threat model — see
[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) for the full scope and current
findings:

- **No** critical, high, medium, or low exploitable issues identified.
- Accepted residual risks (M-2: failure-counter is same-UID resettable;
  L-2: start-time binding is Linux-first; L-8: `config.toml` follows symlinks
  inside the `0o700` config dir; L-9: unlock scope under AI agents) — each
  documented with the threat-model reasoning for accepting them.

The audit covers the Rust source. Chromium runtime exploitation,
rustls/ring/aws-lc-rs primitives, and OS-keyring implementations are out of
scope and delegated to their upstreams.

LLM review complements but does not replace human review or formal audit.

## Build from source

awzars is a single Cargo workspace with no `build.rs` magic and no system
package dependencies on the static-build path. The default release target
is a static musl-linked Linux binary; native builds on macOS and glibc Linux
work too and are convenient for development.

**Supported platforms:** macOS on Apple Silicon (arm64; Intel macOS is not
supported) and Linux (glibc, or
the static musl build). Windows is not supported yet: the session-lock code
uses Unix-only APIs (`nix` termios and `getsid`), so the crate does not build
for Windows, and CI does not build it.

### 1. Get the source

```bash
git clone https://github.com/moyataka/awzars
cd awzars
```

### 2. Install the Rust toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup toolchain install stable      # 1.91.1 or newer (required by the AWS SDK crates in Cargo.lock)
```

### 3a. Static musl build (recommended for distribution)

`cargo-zigbuild` + `zig` is the lightest path — no Docker, no cross-libc
toolchain. The output is the same ~15 MB statically-linked binary that
runs on Alpine, distroless, and any glibc host without modification.

```bash
# One-time tooling install
pip install ziglang cargo-zigbuild
rustup target add x86_64-unknown-linux-musl

# Build
cargo zigbuild --release --target x86_64-unknown-linux-musl

# Test
cargo zigbuild --test '*' --target x86_64-unknown-linux-musl

# Output
ls -lh target/x86_64-unknown-linux-musl/release/awzars
file   target/x86_64-unknown-linux-musl/release/awzars   # → "statically linked"
```

For aarch64 hosts (Apple Silicon, ARM servers), substitute
`aarch64-unknown-linux-musl` everywhere above.

### 3b. Native development build

For day-to-day development on macOS or glibc Linux, a plain
`cargo build` is fastest — it picks up your host's linker and skips the
musl toolchain entirely.

```bash
cargo build              # debug build
cargo build --release    # optimized
cargo run -- login       # build + run in one step
cargo test               # run the test suite
```

**Native build prerequisites by host:**

- **macOS** — Xcode Command Line Tools (`xcode-select --install`). No
  Homebrew packages needed; `keyring-rs` uses the `Security.framework`
  bindings shipped with the OS.
- **Linux (glibc)** — `gcc` or `clang`. The vendored `libdbus` (pulled in
  for the Secret Service keyring backend) compiles from source as part
  of the cargo build, so you do **not** need `libdbus-1-dev` installed.

### 4. Verify the build

```bash
./target/release/awzars --version
./target/release/awzars --help

# For the musl build, confirm the static-linkage promise:
ldd target/x86_64-unknown-linux-musl/release/awzars
# → "not a dynamic executable"
```

### 5. Quality gates run in CI

CI runs these for every push and pull request to `dev` and `main` (and
weekly): `cargo fmt` on Linux, clippy and tests on Linux and macOS, plus a
static musl build and `cargo deny`. Windows is not built in CI yet.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo deny check          # advisories, licences, bans (openssl, native-tls), sources
```

Before opening an issue or pull request, read [CONTRIBUTING.md](CONTRIBUTING.md).

## Install

### Pre-built binary

Each snippet resolves to the latest release that actually ships that
platform's asset, so a release containing only one of the two binaries is
handled correctly.

**macOS (Apple Silicon M1/M2/M3)**

```bash
URL=$(curl -fsSL https://api.github.com/repos/moyataka/awzars/releases \
  | grep '"browser_download_url".*aarch64-apple-darwin' \
  | head -1 | cut -d'"' -f4)
[ -n "$URL" ] || { echo "no macOS Apple Silicon asset in recent releases"; exit 1; }
curl -fsSL "$URL" | tar -xz
sudo install -m 0755 awzars /usr/local/bin/awzars
```

**Linux x86\_64 (static, no GLIBC dependency)**

```bash
URL=$(curl -fsSL https://api.github.com/repos/moyataka/awzars/releases \
  | grep '"browser_download_url".*x86_64-unknown-linux-musl' \
  | head -1 | cut -d'"' -f4)
[ -n "$URL" ] || { echo "no Linux x86_64 musl asset in recent releases"; exit 1; }
curl -fsSL "$URL" | tar -xz
sudo install -m 0755 awzars /usr/local/bin/awzars
```

The Linux musl binary runs unmodified on Alpine, distroless, and any glibc host.

### How releases are built

Releases are built by GitHub Actions, not on a maintainer's machine. Pushing
a `vX.Y.Z` tag on `main` runs
[`.github/workflows/release.yml`](.github/workflows/release.yml), which:

1. checks that the tag matches the version in `Cargo.toml` and runs the tests;
2. builds the macOS (Apple Silicon) binary natively and the static Linux
   binary with `cargo zigbuild`;
3. packages each as `awzars-vX.Y.Z-<target>.tar.gz` (just the `awzars`
   binary), writes `SHA256SUMS` and records a
   [build provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
   for each archive;
4. creates a **draft** release with the notes from `CHANGELOG.md`. A
   maintainer reviews it and publishes it.

The macOS binary is not signed or notarized.

### Verify a download

Download the archive and `SHA256SUMS` from the release page, then check the
checksum and, with the [GitHub CLI](https://cli.github.com/), the provenance:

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

With these flags, `gh attestation verify` checks that this exact archive was
attested by the `release.yml` workflow of `moyataka/awzars`, in a run started
by the `$TAG` tag. It shows where and from which tag the archive was built,
not that the code is correct.

Releases up to v1.0.4 were built by hand and have no attestation (only v1.0.4
ships a `SHA256SUMS`).

### From source

After building (see **Build from source** above):

```bash
# System-wide
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/awzars /usr/local/bin/awzars

# Per-user, no sudo
install -m 0755 -D target/x86_64-unknown-linux-musl/release/awzars ~/.local/bin/awzars
```

### Verify

```bash
awzars --version
awzars --help
```

## Use

Choose the credential flow that fits your caller:

| Need | Entry point |
|---|---|
| Normal AWS CLI access with automatic refresh | [Quickstart](#quickstart) |
| A one-off session constrained by your own IAM policy | [Restricted sessions](#restricted-sessions-with-an-existing-role) |
| Approved reads through a separate MCP consumer | [Approved read sessions](#approved-read-sessions-for-a-consumer) |
| Discover supported AWS reads without signing in | [Read catalog](#discover-supported-aws-reads) |

### Quickstart

```bash
awzars --profile work configure           # 1. set tenant ID, app ID URI, role ARN
awzars --profile work login --remember-me # 2. log in via browser, persist the session
printf '[profile work]\ncredential_process = /usr/local/bin/awzars credential-process --profile work\n' >> ~/.aws/config
aws s3 ls --profile work                  # 3. AWS CLI now refreshes credentials silently
```

### 1. Configure a profile

```bash
awzars configure
```

Prompts for Azure AD tenant ID, app ID URI, optional default role ARN, and session duration; writes `<config-dir>/config.toml` (mode `0o600` on Unix). See [Configuration](#configuration) for your platform's directory.

### 2. Login

```bash
awzars login
```

Opens a browser, performs Azure AD login (MFA supported), extracts the SAML
assertion, calls `AssumeRoleWithSAML`, and caches the resulting AWS
credentials in the OS keyring + in-memory cache.

If saving newly issued credentials to the keyring fails, login still returns
them and warns on stderr. A later process may need to sign in again.
SIGINT (Ctrl-C) and SIGTERM stop an owned Chrome and remove its temporary
profile; remote Chrome stays open. SIGKILL, a crash or power loss cannot run
cleanup and may leave temporary browser data behind.

Cached credentials refresh when 15 minutes or less remain, matching the AWS
SDK's advisory refresh window. Sessions shorter than 30 minutes use half the
session duration instead, so a 15-minute session is reused from the cache
until 7.5 minutes remain. Session duration defaults to the profile's setting
(one hour if unset); `--session-duration` overrides it and forces a fresh
login. Cached credentials are always judged by the profile's session duration,
even when they came from a login with a different `--session-duration`.

`AWZARS_AZURE_TENANT_ID` and `AWZARS_AZURE_APP_ID_URI` supply defaults for
`--azure-tenant` and `--azure-app` in login and configure. Explicit flags take
precedence. The common Azure SDK variables `AZURE_TENANT_ID` and
`AZURE_APP_ID_URI` are ignored.

Login overrides (`--role-arn`, `--azure-tenant`, or `--azure-app`) always
authenticate afresh. Their credentials are returned for that invocation only;
the profile's cached credentials and saved role remain unchanged.

If the profile's saved `role_arn` is no longer in the SAML assertion (for
example, the role was renamed), an interactive `login` warns and opens the
role picker; when only one role remains it asks y/N before using it. It then
asks whether to save the chosen role to the profile (default No). If you
decline, the credentials serve that login only and nothing is stored. A role
passed with `--role-arn` is never replaced. Without a terminal
(`credential-process`, `login --credential-process`, or piped stdin/stdout)
the command fails with exit code `3`, lists up to five of the closest
available roles, and says how to fix the profile. `awzars list-roles` shows
every role and notes when the configured one is missing.

When a saved session expires during an interactive `list-roles`, it retries
once in a visible browser. Remote Chrome and non-interactive calls do not
switch to a local visible browser.

Useful flags:

```bash
awzars login --role-arn arn:aws:iam::123456789012:role/MyRole   # skip role selector
awzars login --force-refresh                                    # bypass cache
awzars login --remember-me                                      # persist browser session
awzars login --headless --remember-me                           # silent re-auth using saved session
awzars login --output json                                      # machine-readable output
awzars login --session-remember                                 # persist AI consent for this shell (default: ask each call)
awzars login --show-secrets                                     # debug only — see warning below
```

> **`--show-secrets` warning.** Prints live access keys to stdout (shell scrollback, paste buffer, `tmux`/`screen` logs). Use only for hand-debugging — wire AWS CLI through `credential-process` for normal use.

### Restricted sessions with an existing role

`login --session-policy FILE` passes an inline JSON session policy to the
existing `AssumeRoleWithSAML` exchange. It requires no new role and no second
`AssumeRole` call for a role accessed directly through SAML. The profile's
password lock and AI consent gate still apply.

```text
Azure sign-in --> SAML assertion + session policy --> AWS STS
                                                       |
                                                       v
                                            request-only credentials
```

These logins always authenticate afresh, may reuse remembered browser cookies,
and never read or replace the profile's stored AWS credentials. The selected
role is not saved. The policy file is read once before authentication; missing,
malformed or oversized files fail instead of falling back to normal access.
The limit is 2,048 characters, including whitespace. AWS validates IAM policy
semantics; awzars checks JSON structure and STS input limits, and does not
certify that an arbitrary policy is read-only.

The included [S3 bucket-listing policy](examples/session-policies/s3-list-buckets.json)
allows `s3:ListAllMyBuckets` and explicitly denies all other actions. The
existing role must already permit that read. Explicit denies also cover grants
that resource policies could otherwise give directly to a session. See
[AWS session policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session).
An [EC2 inspection policy](examples/session-policies/ec2-describe-instances.json)
is also available for roles that permit `ec2:DescribeInstances`.

From the repository root, request a 15-minute session with masked output:

```bash
awzars --profile work login \
  --session-policy examples/session-policies/s3-list-buckets.json \
  --session-duration 900
```

To verify AWS enforcement, use the [Fish verification script](examples/verify-restricted-session.fish).
It requires Fish, `aws` and `jq`, and takes the new awzars binary, an existing
awzars profile, and a region. For example, if the new binary is on your PATH:

```fish
fish examples/verify-restricted-session.fish (command -s awzars) work ap-southeast-1
```

If your working AWS CLI profile uses `source_profile` and `role_arn`, it assumes
another role after signing in through awzars. Supply that final role ARN as the
fourth argument, with the source awzars profile as the second argument:

```fish
fish examples/verify-restricted-session.fish (command -s awzars) work ap-southeast-1 \
  arn:aws:iam::123456789012:role/ExistingWorkloadRole
```

```text
awzars source profile --> source credentials --> AssumeRole + session policy
                                                       |
                                                       v
                                            final role --> S3 check
```

In this mode, the script obtains normal source credentials through the existing
lock and applies each policy to the final `AssumeRole` request. The source role
must already be allowed to assume that role, as in the working AWS CLI profile.
Applying the S3-only policy to the source role would prevent `AssumeRole`, and
testing that source role directly may fail even when the final role can list
buckets. This mode verifies session policies on the final role; it does not
exercise the new SAML policy option. It supports one additional role hop with
no extra MFA, external ID or session-tag parameters.

The script signs in headlessly with the profile's remembered browser session,
so it can run from a terminal without a display server. A missing or expired
session requires a fresh interactive sign-in in an environment with a browser;
headless mode does not bypass Azure authentication or MFA.

The script creates two restricted sessions, keeping their credentials separate
in its process. In the additional-role mode, normal source credentials may be
reused from awzars' cache. First, it runs `aws s3 ls` with the S3 bucket-listing
policy. Then it runs the same command with the
[deny-all policy](examples/session-policies/deny-all.json).
Success means the first request succeeded and the second returned `AccessDenied`
for `ListBuckets`. An empty bucket list also counts as a successful read. Login
failures, expired credentials and other errors fail the check instead of being
counted as an expected denial. The script prints neither credentials nor bucket
names, and makes no write requests. This demonstrates session-policy enforcement
for bucket listing; it does not verify write rejection or every AWS service.
If the existing role cannot list buckets, the first check fails; a session
policy cannot add permissions missing from the role.

`login --session-policy FILE --credential-process` also emits the standard
credential JSON for a consumer that captures stdout. The standalone
`credential-process` command retains its normal behavior. There is no lock
exception in this feature, and the generic session-policy option must not be
treated as proof of read-only access.

Use the credentials returned by that invocation for restricted requests.
Running `aws --profile work ...` afterward still uses the normal credentials
configured for that AWS profile.

#### Approved read sessions for a consumer

`read-only` constructs a policy from fixed capabilities or a pinned AWS operation catalog.
The caller supplies a target alias, capability and (for `aws-read`) an approved
`service/ApiOperation` identifier; it cannot supply policy
JSON, a role ARN, a region or a session duration. Configure the allowed targets
in the source profile's `config.toml`, using an existing workload role that the
source role can already assume:

```toml
[profiles.work.read_only.targets.workload]
role_arn = "arn:aws:iam::123456789012:role/ExistingWorkloadRole"
region = "ap-southeast-1"
capabilities = ["s3-list-buckets", "ec2-describe-instances", "eks-describe-cluster"]
```

The consumer captures the output of:

```bash
awzars --profile work read-only --target workload --capability s3-list-buckets
```

Stdout contains standard AWS credential-process JSON with live temporary keys;
capture it privately rather than logging or returning it to an agent. When
stdout is a terminal, `read-only` refuses unless `--show-secrets` is given.
Sessions are named `awzars-read-only.<target>` (`.<client>` added for MCP
clients), so CloudTrail shows which target and client each one served. The
profile's password and AI gates apply when `--client` is omitted. An explicitly
enrolled MCP client can authenticate through stdin and obtain only approved
sessions while normal access stays locked; see below.

```text
consumer -- target + capability --> awzars configuration check
                                         |
                              profile lock or MCP grant
                                         |
                               source credentials (internal)
                                         |
                            final AssumeRole + approved policy
                                         |
consumer <-- 15-minute restricted session-+
```

Each request issues a fresh final session. Source credentials may use the
existing source cache and refresh flow; final credentials never enter that
cache. Failure returns an error, with no fallback to unrestricted credentials.
The final STS client uses explicit source credentials and the configured region,
without loading AWS profile, credential or endpoint overrides.

| Capability | AWS permission and scope |
|---|---|
| `s3-list-buckets` | `s3:ListAllMyBuckets`; account-wide bucket metadata, no object reads |
| `ec2-describe-instances` | `ec2:DescribeInstances`; all instances in the configured region |
| `eks-describe-cluster` | `eks:DescribeCluster`; clusters in the final role's account and configured region |
| `aws-read` | Exact IAM actions mapped to one approved `--aws-operation` that the target lists in `aws_read_operations`; optional `aws_read_resources`; requires explicit target and client opt-in |

The pinned catalog currently covers 7,774 operations in 400 AWS SDK service
interfaces, including DynamoDB data reads and Personalize recommendations.
This count describes generated coverage, not a live test or individual security
audit of every API. `aws-read` never issues one session with every catalog action.
Unknown capabilities and operations fail closed; editing configuration cannot
introduce arbitrary IAM actions. See [catalog and consumer contract](docs/aws-read-catalog.md)
for exclusions, policy granularity, supported CLI behavior and setup.
Policies explicitly deny other actions, out-of-scope resources where supported,
and other regions for regional capabilities. They must fit the STS 2,048-character
limit. The existing role must already allow the requested read.

This interface supports one existing role hop in the commercial `aws` partition,
without extra MFA, external ID or session-tag arguments. It does not make a
source role able to assume itself. Removing a configured capability prevents
new issuance; already issued credentials remain usable until their AWS expiry.
`GetCallerIdentity` and Kubernetes authentication remain the exception described
below; even a deny-all IAM policy does not block them.

#### Discover supported AWS reads

Inspect the pinned catalog without signing in, reading profile secrets or
contacting AWS:

```bash
awzars read-catalog
awzars read-catalog --service dynamodb
awzars read-catalog --aws-operation dynamodb/Query
```

Service results are paginated; use the returned `next_offset` with `--offset`
to read the next page. Operation details include the AWS CLI command and mapped
IAM actions.

To authorize catalog reads, explicitly add `"aws-read"` to the target's
`capabilities`, list the allowed operations in `aws_read_operations` (and
optionally the allowed resource ARNs in `aws_read_resources`; see the
[catalog contract](docs/aws-read-catalog.md)), and enroll the client with
`--capability aws-read`. Existing
registrations do not gain this capability automatically; changing target
settings requires re-enrollment. Each private credential request then includes
`--capability aws-read --aws-operation dynamodb/Query`.

The resulting session is bounded by IAM actions, which can cover multiple API
operations. The consumer must enforce the exact requested operation and any
stricter account or resource restrictions. See the
[catalog contract](docs/aws-read-catalog.md#policy-and-account-limits) for limits
and the conditioned KMS permission used for encrypted S3 object reads.

#### Register a local MCP client through its keyring

MCP runs separately on the same machine and OS account. Awzars runs only for
registration and credential requests; there is no console or service to keep open.

Profiles are **ineligible by default**, including existing file enrollments.
After configuring the target, enable eligibility from your own terminal:

```sh
awzars --config-dir /absolute/awzars-config --profile work \
  set-mcp-access --enabled true
```

This saves `mcp_readonly_accessible = true` under `[profiles.work]`. Missing or
false denies MCP registration and issuance. Enabling it does not register any
client. The command verifies the current password or requires explicit `yes`
confirmation if no password is configured; it never creates a normal unlock.

Run the separate MCP's one-off registration setup in your terminal. Its implemented
awzars subprocess contract is shown below; MCP must capture the secret output,
so **do not run this command with stdout connected to your terminal**:

```text
awzars --config-dir /absolute/awzars-config --profile work enroll-mcp
       --client incident-agent --target workload
       --capability s3-list-buckets --capability eks-describe-cluster
       --secret-stdout
```

MCP inherits terminal stdin and captures stdout privately. Awzars prompts through
`/dev/tty`, saves only the verifier and scoped grant, then returns a 43-character
secret plus newline. MCP saves it in its own OS keyring entry. The profile password
never passes through MCP. If keyring storage or output delivery fails, setup is
incomplete: explicitly revoke and register again. There is no secret export,
automatic replacement, or secret-file fallback. The legacy `--secret-file` option
remains available explicitly and is mutually exclusive with `--secret-stdout`.

```text
Human setup -> awzars: save grant -> private secret -> MCP keyring
Each read   -> MCP: fetch secret -> awzars: check flag + grant
                                      | final 15-minute AWS session
Agent       <- read results     <- MCP: use session, then discard
```

For each read, MCP retrieves the secret, invokes `read-only --client incident-agent
--target workload --capability eks-describe-cluster`, writes private stdin then
EOF, and captures standard credential-process JSON. It keeps no secret or final
session cache across requests. The same keyring registration works across MCP
restarts and terminals. There are no per-read password or approval prompts.
Awzars retains its existing internal source-credential cache/refresh behavior.

Awzars checks eligibility and scope before source access, and rechecks saved
authorization immediately before delivering credentials. Invalid authorization
exits 12 without credential output or unrestricted fallback. Private output is
limited to 16 KiB; tracing and core dumps are disabled on these subprocesses.

To pause issuance without deleting registrations:

```sh
awzars --profile work set-mcp-access --enabled false
```

To revoke a registration permanently:

```sh
awzars --profile work revoke-mcp --client incident-agent
```

Use the same `--config-dir` for every command when using a custom directory.
Disabling the flag retains grants; re-enabling can restore valid ones. Revocation
removes the grant, and MCP removes its keyring entry during deregistration.
Registrations remain valid until revoked or a bound source/password/target setting
changes. `awzars lock` affects only normal access. Changes observed at the final
authorization check stop delivery, but already-issued AWS sessions retain their
15-minute expiry.

Any process that obtains the secret can act as that client. Same-account keyring
storage does not establish application isolation; actual OS/keyring policy and
agent tool restrictions still matter. The awzars implementation is tested offline;
MCP integration and deployment verification belong to the separate consumer project.

#### Integration boundary: a separate read-only MCP project

The agent-facing MCP is a separate project. Awzars provides
authentication and session-policy support; this repository does not implement
the MCP. Awzars owns the AWS operation-to-policy catalog; MCP owns its tools and
Kubernetes operation allowlist. The MCP must expose only approved read
operations for incident inspection and logs, validate their parameters and
targets, and reject writes, execution, unreviewed operations and credential
export. It must not offer an unrestricted shell or arbitrary AWS/kubectl
command tool.

```text
agent --> separate MCP: approved read tools --> AWS / Kubernetes APIs
                 ^                              ^
                 | private credentials          | AWS policy enforcement
              awzars --> final role session + restrictive AWS policy
```

For chained AWS profiles, the policy belongs on the final `AssumeRole` call.
The `read-only` command owns that hop and returns only the final session.
The generic `login --session-policy` option applies to its SAML exchange.
No new AWS IAM role is required when the existing role chain already permits
the assumption. The separate MCP project documents its own checks and keyring contract.

**EKS limitation:** AWS session policies restrict AWS EKS management APIs,
but do not make Kubernetes access read-only. In the live verification,
`DescribeCluster` was allowed under its allow policy and denied under
deny-all, while both sessions authenticated to Kubernetes and were authorized
to list pods, create pods, patch deployments, delete pods and execute in pods.
Only authorization reviews were performed; no workload writes were attempted.
S3 bucket listing also demonstrated the expected allow-versus-deny behavior.

The separate MCP must therefore enforce approved Kubernetes reads itself.
The underlying Kubernetes identity may remain write-capable. Credentials,
authentication tokens and alternate direct access must stay inaccessible to
the agent; an agent with the same unrestricted OS access can bypass a local
MCP command filter. This is a requirement for the separate project's execution
boundary, not a guarantee provided by an AWS session policy.

Normal awzars password and AI gates remain enforced. Only an authenticated,
authorized MCP grant qualifies for the approved read-session exception. The
generic `--session-policy` option never qualifies. The MCP's complete
AWS/Kubernetes coverage and enforcement remain work for that separate project.

#### Verify EKS management and Kubernetes permissions separately

The [EKS verifier](examples/verify-eks-session.fish) uses the same source profile
and existing target role, plus an explicit cluster and optional namespace:

```fish
fish examples/verify-eks-session.fish (command -s awzars) work ap-southeast-1 \
  arn:aws:iam::123456789012:role/ExistingWorkloadRole example-cluster default
```

It requires Fish, AWS CLI, `jq`, and `kubectl` with `create --raw` and AWS exec
credential support. Identity checks call the `SelfSubjectReview` API directly,
so older clients without `auth whoami` can run the verifier. The selected
cluster must be reachable and expose `authentication.k8s.io/v1` identity
reviews; an unavailable API is inconclusive. The namespace defaults to
`default`. The existing awzars password and AI gates still apply; run from an
authorized terminal.

```text
source credentials --> AssumeRole --> EKS-describe session / deny-all session
                                          |                   |
                                          +---- AWS EKS ------+
                                          | DescribeCluster   |
                                          | allow vs deny     |
                                          +---- Kubernetes ---+
                                            identity and
                                            permission checks
```

The script first verifies that `DescribeCluster` succeeds with the
[EKS description policy](examples/session-policies/eks-describe-cluster.json)
and fails with the deny-all policy. It then checks Kubernetes authentication
with each session and asks whether it may list pods, read pod logs, create
pods, patch deployments, delete pods, or execute in pods in the selected namespace.
Permission checks submit non-persistent `SelfSubjectAccessReview` requests,
the same API used by `kubectl auth can-i`. They do not perform the operations
being checked, read pod contents or logs, or change cluster resources.

AWS credentials remain in the verifier's process and children. Tokens are
generated by the AWS CLI for `kubectl` and never printed by the verifier. The
script uses a private temporary kubeconfig containing the cluster endpoint,
certificate and token-generation command; it removes that directory on exit
and does not change the normal kubeconfig.

- Exit `3`: Kubernetes reported write or execution permission under at least
  one restricted AWS session. These credentials do not enforce Kubernetes
  read-only access. No workload write was attempted.
- Exit `0`: both sessions authenticated, and the sampled Kubernetes write
  permissions were denied. This does not establish that every Kubernetes
  resource, namespace or operation is read-only.
- Exit `1`: a check failed or was inconclusive, including authentication,
  connectivity, policy issuance or authorization-evaluation errors.
- Exit `2`: invalid usage or missing dependencies.

IAM session policies and Kubernetes authorization are separate. The deny-all
session may still authenticate through STS `GetCallerIdentity`, and EKS applies
the role's existing cluster permissions. See [EKS authentication](https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html)
and [GetCallerIdentity permissions](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

For an incident-observation agent, the intended result is pod listing and log
access allowed, with the sampled write and execution permissions denied.
The verifier reports existing permissions; it does not change them. If writes
remain allowed, do not expose those credentials to the agent as read-only.
Kubernetes must authorize a separate read-only identity, or an isolated
executor must keep the credentials private and execute only approved reads.
Adding a read-only grant to an identity that already has write access does not
remove the existing permissions.

Run the verifier's offline regression tests with
`python3 tests/verify_eks_session.py`. They use mock executables and temporary
configuration, without accessing AWS, a cluster or the real credential store.

### 3. Wire up the AWS CLI

Add to `~/.aws/config`:

```ini
[profile work]
credential_process = /usr/local/bin/awzars credential-process --profile work
region = us-east-1
```

Then use the AWS CLI normally — awzars is invoked transparently and refreshes silently using saved session cookies:

```bash
aws s3 ls --profile work
aws ec2 describe-instances --profile work
```

Requires `awzars login --remember-me` once first to establish the persistent browser session.

Local headless refresh requires `remember_me = true` (the default for
`credential-process`) or a saved cookie store (`cookies.enc`, for example from a
remote Chrome sign-in). With an explicit `remember_me = false` and no cookie
store it fails before Chrome starts; enable remembering or set
`headless = false` to sign in visibly. With a cookie store, the saved cookies
are injected into a temporary profile and are not saved again afterwards.
Remote Chrome manages its own session and is exempt from this check.

### TUI config manager

```bash
awzars tui
```

Full-screen terminal UI (ratatui) with two tabs:

- **awzars profiles** (`<config-dir>/config.toml`) — full CRUD
- **AWS config** (`~/.aws/config`) — full CRUD for awzars-linked profiles,
  edit-only for others (SSO / static / assume-role)

Key bindings: `↑/↓/j/k` navigate, `a` add, `e`/`Enter` edit, `d` delete,
`Tab`/`Shift+Tab` switch tabs, `Ctrl+S` save, `Ctrl+D` clear focused field,
`Esc` cancel, `q` quit.

Search: `/` filters the current tab's list to profiles whose name contains
the typed text (case-insensitive). `Enter` keeps the filter while you edit,
delete, clone or link from the filtered list; `Esc` clears it.

Adding or renaming to an existing name is rejected. Existing awzars profile
names are read-only because browser sessions, password locks, and AWS links
belong to that name. To change one, clone the profile under a new name, set
its password lock if needed, update the AWS links, and then delete the old
profile to clean up its saved state.

Assume-role profiles (`source_profile` + `role_arn`) get a dedicated form
that exposes `role_session_name` alongside the source-profile autocomplete,
so the entry written into `~/.aws/config` is complete without a follow-up
hand-edit.

In the awzars profile editor, enable **Allow AI by default** and save to
allow AI access across all sessions for that profile (`allow_ai = true` in
`config.toml`). This defaults to off and is shown in the profile preview. It is available
only for profiles without a password lock. Password-protected profiles hide
the setting and always require explicit session consent with `unlock --allow-ai`,
even if `allow_ai = true` was previously saved. Turn the setting off to
restore AI consent checks; existing explicit `unlock --allow-ai` grants remain
valid until expired or removed with `lock` in their session.

### Profile lock (optional, opt-in)

```bash
awzars --profile work set-password                  # require a password for credential ops on profile "work"
awzars --profile work unlock                        # unlock for the current terminal session (default 8h TTL)
awzars --profile work unlock --allow-ai             # also allow AI agents in this session to use it
awzars --profile work unlock --ttl-hours 24         # raise the TTL (soft cap 24h)
awzars --profile work unlock --ttl-hours 72 --allow-long-ttl  # opt-in beyond 24h, hard cap 720h (30 days)
awzars --profile work unlock --no-expire            # no time limit (see below)
awzars --profile work lock                          # drop this session's unlock token
awzars --profile work set-password --remove         # disable the lock (still needs old password)
```

The lock fences `login`, `credential-process`, `list-roles`, and `read-only`
without an authenticated MCP client behind a
session-scoped checkpoint. Designed to stop AI agents (Claude Code, Cursor,
etc.) from autonomously invoking AWS commands without an explicit human
checkpoint. See **Hardening against AI agents** below for the threat model
and limits.

An unlock is a small token file. It lives in `$XDG_RUNTIME_DIR/awzars/sessions/`
when that variable is set (cleared at logout where it is a tmpfs), otherwise
in the user cache directory: `~/Library/Caches/com.awzars.awzars/awzars/sessions/`
on macOS and `${XDG_CACHE_HOME:-~/.cache}/awzars/awzars/sessions/` on Linux.
A token counts only:

- in the session scope that created it: `AWZARS_SESSION_ID` if set, else the
  Claude Code conversation (`CLAUDE_CODE_SESSION_ID`), else the terminal
  session, found by walking up to the nearest ancestor process that owns a
  terminal (`/proc` on Linux, `proc_pidinfo` on macOS);
- in the boot it was created in. If the current boot cannot be identified,
  session unlock is unavailable and gated commands exit with code `11`;
- while the profile keeps the password lock it was created under. Setting,
  changing or removing the password, and `delete-profile`, remove the
  profile's tokens in every session.

Tokens written before 1.0.4 are not honoured; run `unlock` again after
upgrading. `--no-expire` removes only the time limit: the token still ends at
reboot, a terminal-session token ends with that terminal session, and tokens
under `$XDG_RUNTIME_DIR` go at logout.

### Other commands

```
awzars list-roles         # list available AWS roles (interactive role browser)
awzars clear-cache        # drop the profile's stored credentials; keeps the remembered browser session (prompts; --yes to skip)
awzars delete-profile     # drop awzars profile + keyring entries + cookies (does NOT touch ~/.aws/config)
awzars completions fish   # print a shell completion script (bash, zsh, fish, powershell)
```

### Shell completion

`awzars completions <shell>` prints a completion script for subcommands and
flags. It does not complete profile names. Install it once per shell, and
again after upgrading awzars so new flags show up.

fish:

```fish
awzars completions fish > ~/.config/fish/completions/awzars.fish
```

bash, with the bash-completion package:

```bash
mkdir -p ~/.local/share/bash-completion/completions
awzars completions bash > ~/.local/share/bash-completion/completions/awzars
```

Without bash-completion, add `eval "$(awzars completions bash)"` to `~/.bashrc`.

zsh:

```zsh
mkdir -p ~/.zfunc
awzars completions zsh > ~/.zfunc/_awzars
```

Then make sure `~/.zshrc` has these lines, with the `fpath` line before
`compinit`:

```zsh
fpath=(~/.zfunc $fpath)
autoload -Uz compinit && compinit
```

PowerShell (`pwsh`): add this line to the file named by `$PROFILE`:

```powershell
awzars completions powershell | Out-String | Invoke-Expression
```

### Global flags

These work on every subcommand:

| Flag | Effect |
|---|---|
| `--profile <name>` | Pick an awzars profile (default: `default`) |
| `-v` / `-vv` / `-vvv` | Tracing verbosity: `info` / `debug` / `trace` |
| `--quiet` | Suppresses status text, text/table results, and logs below error; overrides `-v` and `RUST_LOG`. JSON output, required prompts, and the requested TUI remain available. |
| `--config-dir <path>` | Use an absolute configuration directory; takes precedence over `AWZARS_CONFIG_DIR` |
| `--output text\|json\|table` | Output shape for `login` and `list-roles` |

### Exit codes

For wrappers and shell scripts:

| Code | Meaning |
|---|---|
| `0` | Success, or user quit (e.g. `q` in the role selector / TUI) |
| `1` | Generic IO / serialization failure |
| `2` | Config error (missing profile, malformed `config.toml`) |
| `3` | Azure / SAML auth failure, or the requested role is not in the SAML assertion |
| `4` | Browser or network failure |
| `5` | AWS STS / keyring / cache failure, or the refresh-lock wait timed out |
| `6` | TUI / dialog failure |
| `7` | Profile is password-locked and not unlocked in this session |
| `8` | AI agent context detected without consent |
| `9` | Password verification failed |
| `10` | Lock operation needed a TTY but stdin isn't one |
| `11` | Session unlock unavailable: the current boot session cannot be identified |
| `12` | MCP client authentication or authorization failed |

## Remote Chrome

For CI, headless servers, or when you want Chrome on a different machine than
awzars, set `CHROME_REMOTE_URL` to a Chrome DevTools Protocol WebSocket URL.
`wss://` is required by default; `ws://` needs `--allow-insecure-remote-chrome`
and prints a warning.

> **Current limitation:** the WebSocket client in this build has no TLS
> support, so a `wss://` URL passes the check above but the connection fails.
> Remote Chrome works only over `ws://` with `--allow-insecure-remote-chrome`
> (for `credential-process`, the flag or the profile's
> `allow_insecure_remote_chrome = true`, which accepts `ws://` only to
> `localhost`, `127.0.0.0/8` or `::1`). The sign-in traffic is then
> unencrypted, so keep the connection on loopback, for example through an
> SSH tunnel. `list-roles` has no such flag and cannot use a remote Chrome.

On macOS, start Chrome with a separate profile:

```bash
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --remote-debugging-port=9222 \
  --user-data-dir="/tmp/chrome_dev_session" \
  --no-first-run \
  --no-default-browser-check \
  "about:blank"
```

This opens a visible Chrome window. Its launch command controls whether remote
Chrome is headless; awzars's `--headless` only affects locally launched Chrome.
Keep the profile directory to retain the remote session; `/tmp` may be cleaned.
After restarting Chrome, fetch `/json/version` again and update
`CHROME_REMOTE_URL` with its new `webSocketDebuggerUrl`.

On a Linux Chrome host:

```bash
chromium --remote-debugging-port=9222 --user-data-dir="/tmp/chrome_dev_session"
```

On the awzars host, tunnel the port and read the `webSocketDebuggerUrl`:

```bash
ssh -N -L 9222:localhost:9222 user@chrome-host &
curl http://localhost:9222/json/version
export CHROME_REMOTE_URL="ws://localhost:9222/devtools/browser/<id>"
awzars login --remember-me --allow-insecure-remote-chrome
```

After a successful `--remember-me` login via local or remote Chrome, session
cookies are saved locally (encrypted). Local headed and headless logins reuse
this store; a remembered login refreshes it, including after expired cookies
require an interactive sign-in. Unset `CHROME_REMOTE_URL` to make subsequent
`awzars credential-process` refreshes use **local** headless Chrome with those
cookies. While the variable remains set, refreshes continue using remote
Chrome and require their own `--allow-insecure-remote-chrome` flag or the
profile's `allow_insecure_remote_chrome = true` setting for `ws://` (the
profile setting covers loopback hosts only).

See `CLAUDE.md` for full SSH-port-forward variants (Chrome on macOS, awzars on
Linux, etc.).

## Configuration

`<config-dir>` means the resolved awzars configuration directory:

| Platform | Default configuration directory |
|---|---|
| Linux | `$XDG_CONFIG_HOME/awzars` when the variable is an absolute path; otherwise `~/.config/awzars` |
| macOS | `~/Library/Application Support/com.awzars.awzars` |
| Windows (not supported yet) | `%APPDATA%\awzars\awzars\config` would apply once Windows is supported |

These paths come from `ProjectDirs::from("com", "awzars", "awzars")`.
`--config-dir <absolute-path>` takes precedence over `AWZARS_CONFIG_DIR`,
which takes precedence over the platform default. `~/.awzars` is only used
if selected explicitly through an override. The AWS configuration file is
separate: `aws_config_path` overrides `AWS_CONFIG_FILE`, which overrides
its usual `~/.aws/config` location.
In both, a leading `~/` is expanded to the home directory, and a relative
path resolves against the current working directory.

```text
<config-dir>/                     awzars settings and browser state
|-- config.toml                   profiles and preferences
|-- refresh-<profile>.lock        coordinates credential refreshes
`-- chromium/<profile>/          remembered browser data
    `-- cookies.enc              encrypted session cookies
```

`refresh-<profile>.lock` makes concurrent `login` and `credential-process`
calls for the same profile refresh one at a time, so only one of them opens a
browser. Calls with valid cached credentials return without waiting for it,
and `login` prompts (remember-me, role selection) run outside it. A call that
must wait gives up after 60 seconds with a message saying another login or
refresh is in progress; set `AWZARS_REFRESH_LOCK_TIMEOUT_SECS` to a positive
whole number of seconds to change that limit. The lock file is never deleted.

The directory has mode `0o700` and `config.toml` has mode `0o600` on Unix.
Unknown settings are preserved when saving the configuration, including
settings inside a profile's Azure table.
Example `<config-dir>/config.toml`:

```toml
aws_config_path = "~/.aws/config"   # optional; overrides AWS_CONFIG_FILE for AWS profile editing and orphan checks

[profiles.default.azure]
tenant_id = "00000000-0000-0000-0000-000000000000"
app_id_uri = "https://signin.aws.amazon.com/saml"

[profiles.work]
role_arn = "arn:aws:iam::123456789012:role/MyRole"
[profiles.work.azure]
tenant_id = "11111111-1111-1111-1111-111111111111"
app_id_uri = "https://signin.aws.amazon.com/saml"
session_duration = 3600
```

Use the same override on each invocation, including the command saved in
AWS `credential_process`, when using a custom awzars configuration directory.

## Troubleshooting

**Login fails with "Secret Service: unlock prompt was dismissed".**
The OS keyring could not be unlocked, so the AWS credentials could not be
saved. Unlock it in the session running awzars, then retry the login. See
[Headless / SSH keyring unlock](docs/headless-keyring.md) for Fish commands
and guidance on the separate remote Chrome permission used by AWS refreshes.

**`--headless` fails with "no persistent browser session found".**
Headless mode reuses cookies from a prior interactive `--remember-me`
login or from a remote Chrome session. Run `awzars login --remember-me`
once interactively first, then headless re-auth works for the lifetime
of the cookies.

**SingletonLock / "another Chrome is using this profile".** If a Chrome
instance is already holding the persistent user-data-dir, awzars falls
back to a temp directory and injects the saved cookie store
(`cookies.enc`) into it. If that fallback also fails, quit the other
Chrome (or run it under a different `--user-data-dir`) and retry.

**`CHROME_REMOTE_URL` is rejected or does not connect.** A `ws://` URL is
rejected unless `--allow-insecure-remote-chrome` is passed. A `wss://` URL
passes that check but cannot connect in the current build (the WebSocket
client has no TLS support). Use `ws://` with the flag over a loopback or
SSH-tunnelled connection; see [Remote Chrome](#remote-chrome).

**`credential-process` errors out with "No persistent browser session
found for profile".** Same root cause as the first item — run
`awzars login --remember-me` once before wiring the AWS CLI integration,
so a persistent session exists for silent refreshes.

## Security

- **No SAML on disk.** Assertions live in `Zeroizing<String>` and are dropped
  before any persistence.
- **OS keyring at rest.** AWS credentials and the cookie encryption key are
  stored in Keychain (macOS) or Secret Service (Linux) via `keyring-rs`. A
  keychain read error (locked keychain, denied access) is reported as an
  error rather than treated as a missing entry, so existing keys are not
  regenerated.
- **Memory zeroing.** Every sensitive type implements `Zeroize` and is wiped
  on drop. A panic hook restores raw mode / alternate screen / cursor /
  mouse capture and wipes the cookie-key cache before the default handler
  runs — necessary because release builds use `panic = "abort"`, which
  skips Drop impls.
- **Pinned password-hash parameters.** The optional profile lock uses
  Argon2id with `m = 64 MiB`, `t = 3`, `p = 4` (well above the crate's
  defaults). A regression test pins the PHC string prefix so a silent
  downgrade fails CI.
- **Lock failure backoff.** Wrong-password attempts hit an on-disk
  per-(session, profile) counter and sleep `2 / 4 / 8 / 16 / 32 / 60 / 60 s`
  capped. Counters age out after an hour of quiet so a typo last week
  doesn't penalize today's first attempt.
- **Unlock-token binding.** Session unlock tokens are bound to their
  session scope, to the current boot (`/proc/sys/kernel/random/boot_id` on
  Linux, `kern.bootsessionuuid` on macOS; without a boot id session unlock
  is refused), and to a fingerprint of the profile's current lock verifier.
  Terminal-session tokens also record the session leader's start time
  (always on Linux, best-effort on macOS), so a recycled session id does not
  inherit a stale token. A token that fails any check is refused.
- **TLS 1.2+ via rustls.** No OpenSSL anywhere on the credential path.
- **Atomic writes through an exclusive temp file.** Every persisted secret
  (`config.toml`, `cookies.enc`, unlock tokens, `~/.aws/config`) goes through
  `util::atomic_write`: a uniquely named temp file created with
  `O_CREAT | O_EXCL` (the `tempfile` crate), synced, then renamed over the
  target, which defeats same-UID symlink-planting.
- **Size caps on parsed input.** SAML assertions are rejected before decode
  past 256 KB, `config.toml` reads cap at 1 MiB, and the unlock-token GC
  reads each candidate file with an 8 KiB limit so a planted
  multi-gigabyte file in the session dir cannot OOM the GC pass.
- **Cookie key rotation.** ChaCha20-Poly1305 keys rotate every 30 days, old
  keys garbage-collected after 90 days. The keystore is one keyring item per
  profile, so macOS Keychain ACL is granted once and rotation never
  re-prompts.
- **CI runs `cargo fmt --check`, `clippy -D warnings`, tests and `cargo deny check`**
  (RustSec advisories, licences, banned crates) on every PR, and weekly.

Full threat model and accepted residual risks are in
[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).

To report a vulnerability, follow [`SECURITY.md`](SECURITY.md).

### Hardening against AI agents in the same shell

awzars's built-in AI-consent gate refuses credential operations when the
environment shows an AI coding agent: `CLAUDECODE`, `AI_AGENT`, or another
agent's variable known to the [`is-ai-agent`](https://crates.io/crates/is-ai-agent)
crate (Codex, Cursor, Gemini CLI, Copilot and others). This stops *casual*
leakage (you forgot you'd unlocked, then opened Claude Code in the same
shell). It does **not** stop an adversarial AI that runs `unset CLAUDECODE`
before invoking `awzars`.

The load-bearing layer for the adversarial case is the AI tool's own
permission system. For Claude Code, drop one of these into
`~/.claude/settings.json`:

```json
{
  "permissions": {
    "deny": ["Bash(awzars credential-process *)"]
  }
}
```

Or require explicit human approval on every call:

```json
{
  "permissions": {
    "ask": ["Bash(awzars credential-process *)"]
  }
}
```

If you use restricted sessions for an MCP server, also deny the agent
`Bash(awzars read-only *)`, `Bash(awzars enroll-mcp *)` and
`Bash(awzars set-mcp-access *)`. The MCP server calls `read-only --client`
itself; the agent never needs to.

## Requirements

- macOS on Apple Silicon or Linux (Windows is not supported yet)
- Chrome, Chromium, or Edge (local) — or a remote Chrome via `CHROME_REMOTE_URL`
- Azure AD / Entra ID with AWS federation configured
- AWS IAM Identity Provider for the Azure AD app

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

- [aws-azure-login](https://github.com/aws-azure-login/aws-azure-login) — the
  Node.js project that pioneered this flow and informed the Rust
  implementation. Thanks to its maintainers for years of edge-case handling
  that this project benefits from indirectly.
- [chromiumoxide](https://github.com/mattsse/chromiumoxide), [rustls](https://github.com/rustls/rustls), [ratatui](https://github.com/ratatui-org/ratatui), [keyring-rs](https://github.com/hwchen/keyring-rs) — load-bearing dependencies.
