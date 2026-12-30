# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Profile settings `sts_endpoint`, `sts_use_fips` and `sts_use_dual_stack` choose the STS endpoint for the SAML exchange, for example an interface VPC endpoint name when the regional hostname does not resolve privately. `sts_endpoint` must be an HTTPS AWS STS host for the profile's `region`; endpoint settings in the environment and the AWS config file are still ignored (#216).

### Changed
- Read-only sessions, including `--client`, honor the profile's STS settings. FIPS and dual-stack follow the target region. An explicit endpoint uses the profile region for issuance and CloudTrail, while regional permissions stay scoped to the target (#218).
- `read-only --client` no longer starts a sign-in when the stored source credentials have expired; run `awzars login` in a terminal first.

### Security
- `-vv`, `-vvv` and `RUST_LOG` cap all dependency logs at `info` to keep browser session cookies, the SAML response and STS credentials out of verbose logs (#193, #209).
- The SAML sign-in no longer uses AWS endpoint overrides from the environment (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`) or the shared config file (`endpoint_url`, `[services]`), so the SAML assertion is only sent to AWS STS (#192). Upgrade note: the exchange also ignores the FIPS (`AWS_USE_FIPS_ENDPOINT`, `use_fips_endpoint`), dual-stack (`AWS_USE_DUALSTACK_ENDPOINT`, `use_dualstack_endpoint`) and retry (`AWS_MAX_ATTEMPTS`, `AWS_RETRY_MODE`, `max_attempts`, `retry_mode`) settings in the environment and the shared config file, and uses the SDK defaults instead.
- The `aws-read` catalog now also excludes any operation that needs the IAM action of an operation excluded for returning secrets, such as Compute Optimizer's Lambda recommendations through `lambda:ListFunctions`. It also excludes reads that return EC2 user data, CloudFormation templates, AppConfig configuration, build or task environment variables and Lambda layer code. Thirteen operations leave the catalog (#195).
- `login` now turns off persistent AI consent when it saves a different role, as `configure` and the TUI do (#196).
- `aws-read` session policies now explicitly deny the configured operation's actions on resources outside `aws_read_resources`, so a resource-based policy that grants the session directly no longer bypasses the list (#197). Upgrade note: the deny repeats the operation's actions, so a target close to the 2,048-character session policy limit may need a shorter `aws_read_resources` list; issuance fails with the existing error rather than truncating.
- The `aws-read` catalog also excludes operations that return CodeBuild and SageMaker environment variables, EC2 Spot user data and EMR bootstrap arguments. Seven operations leave the catalog, which now holds 7,754 across 399 SDK service interfaces (#201).
- The docs no longer describe `revoke-mcp` as permanent: editing `config.toml` can restore a revoked or paused grant. They now explain how to remove a profile's enrollment key so that an edit cannot restore its grants (#194).

## [1.1.0] - 2026-12-22

Feature release. It adds restricted read-only sessions (`read-only`, `aws-read`, `read-catalog`) with local MCP client grants, session policies for `login`, persistent AI consent, wider AI-agent detection, TUI profile search and shell completions, replaces `chrono` with `jiff`, and includes the remaining bug fixes from the development branch. The README is rewritten and the reference material moved into guides under `docs/`.

### Upgrade notes
- The profile setting `allow_insecure_remote_chrome = true` now allows `ws://` only to loopback hosts (`localhost`, `127.0.0.0/8`, `::1`). For a `ws://` URL to another host, pass `--allow-insecure-remote-chrome` or use `wss://`.
- `credential-process` writes `Expiration` with a `Z` suffix instead of `+00:00`. Both are RFC 3339 UTC times; check any script that compares the string literally.
- Building from source needs Rust 1.94.1 or later.
- If you go back to 1.0.6, any `config.toml` save it makes drops the settings it does not know, such as `read_only` targets, MCP grants and `allow_ai`. Keep a copy of `config.toml` before downgrading.
- If you used a development build of the restricted-session features: enroll MCP clients again (grants from earlier builds use an older binding and are refused), list the allowed operations of each `aws-read` target in `aws_read_operations`, and expect session names of the form `awzars-read-only.<target>[.<client>]` in CloudTrail.

### Added

- `read-only --target NAME --capability NAME` issues fresh 15-minute sessions on an existing final role, using configured targets and typed, reviewed S3 bucket-listing, EC2 instance-description or EKS cluster-description policies with explicit denials. Source credentials stay internal and final sessions are not cached as normal credentials. It refuses to print keys to a terminal unless `--show-secrets` is given, disables core dumps, and names sessions `awzars-read-only.<target>[.<client>]` for CloudTrail attribution.
- `enroll-mcp` and `revoke-mcp` manage local client grants from an operator terminal. `read-only --client NAME` authenticates an enrolled secret on stdin to issue approved sessions while normal access stays locked. Grants are bound to source identity, lock and target settings, and to their own client name, capabilities and secret verifier, by an HMAC whose key stays in the OS keychain and records the config file it was created for, so a grant cannot be written, copied or widened in `config.toml` by hand. A grant whose stored verifier is malformed or uses out-of-bounds Argon2 parameters refuses only that client instead of failing the whole config load; other bounded parameters are accepted (#162). `revoke-mcp` fails when no grant matches the name. Invalid authentication fails with exit 12. The README documents the separate MCP contract, same-account deployment tradeoff and Kubernetes session-policy limitation.
- `aws-read` issues operation-scoped sessions from a pinned AWS authorization catalog, covering 7,774 approved operations across 400 SDK service interfaces. Each target lists the operations it allows in `aws_read_operations`, and `aws_read_resources` can limit sessions to resource ARNs in the target's account. `read-catalog` provides credential-free discovery. Unknown operations, writes and known credential-, secret- or data-returning and stateful reads are excluded by a reviewed best-effort filter; optional permissions such as `logs:Unmask` are never granted, and API Gateway key paths are denied. S3 object reads support tightly conditioned, S3-mediated KMS decryption. The catalog is stored one entry per line, its SHA-256 is pinned in a test, and CI checks it against the generator's rules.
- Keyring registration handoff: `enroll-mcp --secret-stdout` sends a secret only to a pipe or socket on stdout after saving its grant; terminals and redirected files are refused. `set-mcp-access --enabled true|false` controls the default-off `mcp_readonly_accessible` profile flag, including legacy enrollments. Restricted credential delivery rechecks current authorization after issuance, bounds output, suppresses sensitive diagnostics/tracing and disables subprocess core dumps. The separate MCP owns keyring storage with no secret-file or session-cache fallback.
- `login --session-policy FILE` requests a fresh SAML session with an inline policy while keeping the password and AI gates. Its credentials are returned only for that invocation and never reuse or replace the profile's credential cache. Includes example policies and a headless Fish verification script comparing S3 bucket listing under an allow policy and a deny-all policy, without write requests. The verifier can also apply the policies to an existing downstream role through `AssumeRole`.
- An EKS verification example compares AWS `DescribeCluster` enforcement with Kubernetes authentication and permission reviews under restricted sessions, including pod listing and log access for incident observation. It uses direct API reviews for compatibility with older clients without `kubectl auth whoami`, reports remaining Kubernetes write permissions without performing workload writes, and includes offline regression tests.
- `awzars completions <shell>` prints a completion script for bash, zsh, fish or PowerShell. The README shows how to install it for each shell (#120).
- The AI-consent gate also recognises Codex, Cursor, Gemini CLI, Copilot and other coding agents, from the environment variables listed by the [`is-ai-agent`](https://crates.io/crates/is-ai-agent) crate (pinned at 0.10.0). Only the environment is read, and refusals name the variable, never its value. A profile with its own `lock_ai_markers` list still checks only that list.
- The profile setting `allow_ai` (a TUI toggle) gives persistent AI consent across terminal sessions to profiles without a password lock, and is ignored while one is set. The TUI will not switch it on while it runs under an AI agent. It is turned off when a password lock is set or removed, when the TUI clones the profile, and when `configure` or the TUI changes its tenant, app or role. `login --azure-tenant`, `--azure-app` or `--role-arn` asks for consent again instead of using it.
- The TUI config manager can search profiles: `/` filters the current tab's list to names containing the typed text, case-insensitively. `Enter` keeps the filter while you edit, delete, clone or link from the filtered list, and `Esc` clears it. The list title shows the filter and how many profiles match.

### Changed
- The README is reorganized as a shorter landing page, and the detailed guides moved to `docs/`: `configuration.md` (every `config.toml` setting), `credential-process.md` (AWS CLI integration), `migrating-from-aws-azure-login.md`, `remote-chrome.md`, `restricted-sessions.md` (session policies, `read-only`, MCP clients and the EKS verification), `cli.md` (commands, shell completion, exit codes) and `comparison.md` (aws-azure-login, az2aws, saml2aws and Leapp, with sources). The README's Origin and security review sections are rewritten; the security review describes what `SECURITY_AUDIT.md` covers.
- `Cargo.toml` declares `rust-version = "1.94.1"`, the lowest toolchain that builds the locked dependency set (#165).
- The AWS read catalog is split: the binary embeds only `catalog.json` (approved operations, services and metadata, 1.5 MB instead of 2.6 MB), and the exclusions with their reasons live in `catalog-excluded.json` for review. The generator's `--output`, `--refilter` and `--check` handle both files (#166).
- `config.toml` no longer gets `mcp_readonly_accessible = false` written into every profile (#167).
- `config.toml` no longer gets `allow_ai = false` written into every profile. A stored `allow_ai = false` still loads and is dropped on the next save.
- The pre-commit hooks, including Betterleaks, also run in CI on pushes to `dev` and `main`, checking the pushed range; before, only pull requests were checked. CI also runs the Python tests and the catalog `--check`.
- The release workflow runs `cargo deny check` before building, and `cargo deny` fails on yanked crates instead of warning. CI and release install a pinned Rust toolchain (1.99.1) instead of the latest stable. The `pre-commit-hooks` revision is pinned by commit SHA.
- Lockfile refresh: `aws-lc-rs` 1.20.0, `aws-lc-sys` 0.48.0, `arc-swap` 1.9.5, `openssl` 0.10.83, `quinn-proto` 0.11.19, `quinn-udp` 0.5.16, `rustix` 1.1.6, `anyhow` 1.0.105, `event-listener` 5.4.2.
- The profile setting `allow_insecure_remote_chrome = true` now permits `ws://` only to loopback hosts (`localhost`, `127.0.0.0/8`, `::1`), as used by SSH tunnels. The `--allow-insecure-remote-chrome` flag still permits any host, with its warning.
- Secret scanning in the pre-commit hooks, and so in CI, uses [Betterleaks](https://github.com/betterleaks/betterleaks) 2.0.3 instead of gitleaks 8.30.1. Betterleaks is the successor to gitleaks, by the same author.
- `ratatui` is now 0.30 and `crossterm` 0.29. They are updated together so the build has only one `crossterm` version, the one `ratatui` draws with. `ratatui` 0.30 no longer uses `paste`, so `deny.toml` drops its ignore for RUSTSEC-2024-0436 (#81).
- `getrandom` is now 0.4, the version `tempfile` and `uuid` already use. The cookie key and nonce come from `getrandom::fill`, its new name for the same call (#82).
- Dates and times use `jiff` 1 instead of `chrono`, which is unmaintained (RUSTSEC-2026-0543), so `deny.toml` no longer ignores that advisory. `credential-process` writes `Expiration` with a `Z` suffix instead of `+00:00`. Both are RFC 3339 UTC times, and expirations saved by earlier versions still load.

### Fixed
- TUI forms no longer type a letter for Ctrl or Alt chords while a field is being edited. Ctrl+S now saves and Ctrl+D clears the field while editing, as the help says; before, they typed "s" and "d".
- In TUI autocomplete (region, credential process, source profile), letters always type and `↑`/`↓` move the highlighted suggestion; before, `j`, `k` and `Tab` moved it. `Tab` now accepts the highlighted suggestion, as the hint says, and `Enter` keeps the text as typed instead of replacing it with the first suggestion.
- Opening the Source Profile field in the TUI no longer clears it, so pressing Enter twice no longer replaced it with the first profile in the list. The field keeps its value and lists every profile with the current one highlighted.
- TUI form fields draw the text cursor where `←`/`→`/`Home`/`End` put it, instead of always at the end of the value.
- Choosing save at the TUI's "Unsaved changes" prompt when the form doesn't validate now returns to the form with the error shown, instead of leaving the prompt stuck on screen.
- `Esc` in the TUI's profile lists no longer quits, so pressing it once more after leaving a form keeps the TUI open; the status line says to press `q`. `q` and `Ctrl+C` still quit.
- `enroll-mcp --secret-file` refuses a directory that is a symlink or writable by group or others. The config update lock refuses anything but a regular file, never follows a symlink and is tightened to 0600; the TUI profile save takes it too (#164).
- `~/.aws/config` is read only up to 1 MiB, like `config.toml`. A larger file shows no AWS profiles and a save refuses instead of rewriting it.
- A decrypt that misses the cookie keystore cache reads the keychain in turn with encrypt, and a cached keystore without the needed key is refreshed (#158).
- The cookie store JSON is serialized into a buffer allocated once at its final size, so no copy of the cookie values is left in a freed allocation (#159).
- The warning after the OS keyring refuses to save issued credentials names the keyring error, for example "User interaction is not allowed" (#160).
- `configure` re-reads `config.toml` under the config update lock right before saving and changes only its own fields, so changes made while its prompts were open are kept.
- `set-password`, `delete-profile` (CLI and TUI) and the `remember_me` and picked-role saves in `login` also write `config.toml` under the config update lock, re-reading it first and changing only their own fields. `set-password` re-reads after its prompts and refuses, changing nothing, if the profile's password lock was changed by something else while they were open. `delete-profile` holds the lock for the whole deletion, so a busy lock refuses before anything is removed.
- An MCP grant whose stored `binding` is malformed (not 64 hex digits) refuses only that client instead of failing the whole config load, as a malformed secret verifier already does. The value is kept unchanged on save; revoke and enroll the client again.
- `enroll-mcp` explains an unusable MCP enrollment key in the OS keychain instead of failing with the generic authentication error: an unreadable item, or one with a format version this awzars cannot use (pointing to the newer awzars that created it first). Every such message, including the one for a key from another config file, says that `awzars delete-profile` resets the key and also deletes the profile, its saved credentials and browser session, and every MCP grant. `read-only --client` still gives only the generic error.
- SIGHUP and SIGQUIT are handled like SIGINT and SIGTERM during browser and terminal cleanup, so a terminal hangup still closes Chrome and removes its temporary profile. `login` and `list-roles` stop before the STS exchange when a signal arrived during browser shutdown.
- SAML capture accepts the SAMLResponse only from a document navigation to the AWS sign-in URL, not from script-issued requests.
- The password prompt allocates its buffer once at the maximum accepted length, so a long password is never left in a freed, unwiped allocation.
- Interrupted local sign-ins close Chrome and remove its temporary profile on SIGINT/SIGTERM, clearing temporary-session cookies before shutdown. Remote Chrome remains open (#114).
- Password entry through `/dev/tty` restores terminal echo on interruption and keeps its input in memory buffers that are wiped on drop. Waiting for input also works on macOS terminals, and restoring echo does not wait for pending terminal output to drain (#101).
- Cookie encryption keys and serialized/decrypted cookie JSON stay in buffers that are wiped on drop (#103).
- A delayed cookie read no longer replaces a newer cached keystore after concurrent key rotation (#153).
- macOS keychain deletion is verified by reading the item back, so a silently failed platform deletion is reported (#154).
- Successful sign-in still returns its credentials when the keychain refuses to save them, with a warning that later processes may need to sign in again (#93).
- Configuration saves preserve unknown settings at the top level, in profiles and in Azure settings, including edits through `configure` and the TUI (#99).
- Local headless `credential-process` refresh with `remember_me = false` is rejected before Chrome starts when no saved cookie store exists, explaining how to enable a saved session or a visible browser (#98). With a cookie store (`cookies.enc`) it still works: the cookies are injected into a temporary profile and are not saved again (#157).
- A cancelled non-SAML browser request no longer aborts capture of the sign-in assertion (#110).
- AWS CLI credential-process errors identify OS keyring access failures, explain that credential expiration could not be checked, and point to unlocking the keyring after a reboot before retrying the original command.
- Headless login skips the local browser-session warning when remote Chrome or saved cookies provide the session. Remote Chrome documentation includes the macOS launch command and separate permissions needed by AWS CLI refreshes.
- With `CHROME_REMOTE_URL` set, `login` and `credential-process` close only the tab they opened and disconnect, instead of quitting the remote Chrome (#109).
- With `remember_me` set and a saved cookie store, `list-roles` starts Chrome with a temporary profile and the saved cookies, as `login` does, instead of the persistent profile that another Chrome window may be holding (#141).

## [1.0.6] - 2026-12-20

Patch release for the 1.0.x line. It carries the bug fixes from the development branch that apply to 1.0.5, plus dependency updates for RustSec advisories.

### Upgrade notes
- A `config.toml` that can't be parsed now exits with code 2 instead of 1 (#97).
- `configure --non-interactive` needs `--azure-tenant` and `--azure-app` (or their `AWZARS_*` environment variables) to create a new profile (#121). For an existing profile, flags that are not passed keep the stored values instead of clearing them; a missing `--role-arn` still clears the role (#54).
- `clear-cache` and `delete-profile` exit with code 5 when a keychain item could not be removed (#94).
- Role ARNs outside the `aws` partition (`aws-cn`, `aws-us-gov`) are rejected (#112).
- App ID URIs containing whitespace or control characters are rejected (#104).

### Changed
- The declared licence is now `MIT`, matching the `LICENSE` file. Earlier metadata also listed Apache-2.0, but no Apache-2.0 text was included (#61).
- Security reports now go through GitHub private vulnerability reporting, described in the new `SECURITY.md`. The issue forms and `CONTRIBUTING.md` link to it (#86).
- The licence allow list in `deny.toml` no longer has `OpenSSL` and `Unicode-DFS-2016`. No dependency uses them, and `cargo deny check` warned about both.
- Bug reports now ask for the affected area and whether the bug is a regression, feature requests ask for acceptance criteria, and new forms cover documentation problems and questions. Every form adds the `needs-triage` label (#90).
- CI and release builds run on fixed runner images (`ubuntu-26.04`, `macos-26`) instead of `ubuntu-latest` and `macos-latest`, so a new runner image no longer changes a build without a commit (#105).
- The repository has a `.pre-commit-config.yaml` (whitespace, merge conflict markers, YAML and TOML syntax, private keys, large files, gitleaks, `cargo fmt`), and CI runs it on the files each pull request changes (#106).

### Fixed
- Login no longer logs `Browser was not closed manually` after a local Chrome sign-in: shutdown now waits up to 3 s for Chrome to exit and kills it if it has not (#175).
- A SAML assertion whose `NotBefore` or `NotOnOrAfter` time can't be read is now rejected, instead of being accepted as if that time limit were not set (#102).
- Clippy `needless_bool` lint in the TUI profile form, which failed CI with newer toolchains.
- Interactive `list-roles` retries an expired headless session once in a visible browser and saves the renewed session when remembering is enabled (#96).
- A `config.toml` that can't be parsed now makes every command exit with code 2 (config error), as the README documents, instead of 1 (#97).
- Unit tests always use an in-memory keychain, so `cargo test` never creates, reads or deletes entries in the developer's OS keychain, whatever the test order (#68).
- `configure`, `login --azure-app` and the TUI accept `urn:` app ID URIs such as `urn:amazon:webservices`, and `&` and `'` in the URI. Whitespace and control characters are now rejected (#104).
- `awzars tui` exits with the load error when `config.toml` exists but can't be loaded, instead of opening with no profiles and replacing the file on the first save (#91).
- When the TUI can't reload `config.toml` after setting a password or deleting a profile, it shows the error instead of carrying on with its old copy. A later profile save no longer writes that copy back, which could drop the new password lock or bring back the deleted profile (#108).
- A profile save in `awzars tui` reads `config.toml` again just before writing and changes only that profile, so changes made outside the TUI while it is open (another profile, a password lock, a hand edit) are kept. If the file doesn't load, the save is refused with the load error and nothing is written (#142).
- `list-roles` uses the profile's `no_sandbox` setting instead of always running Chrome with its sandbox. When its headless sign-in with a saved session times out, the error now says the session may have expired and to run `awzars login --profile <name>` (#96).
- `login`, `list-roles` and `credential-process` check the profile's `app_id_uri` from `config.toml` before signing in, and report an invalid value as a configuration error that names the profile and field (#115).
- `login` uses the profile's `no_sandbox` setting as `credential-process` does, so `--no-sandbox` is no longer needed on every login for such a profile (#140).
- `configure` keeps a profile's tenant ID, app ID URI, session duration and "stay logged in" setting when the matching flag isn't passed, so `--non-interactive` no longer blanks them or clears stored credentials, and pressing Enter at the session duration prompt keeps the current value. A missing `--role-arn` still clears the role (#54, #92).
- Reading a saved browser session no longer creates a cookie key in the OS keychain when none exists; the session is reported as unreadable instead, as before (#50).
- A TUI save reads the AWS config file again right before replacing it. If another program changed it after the save read it, the TUI's change is applied again to the new contents (up to three tries) instead of overwriting the outside edit. If the file keeps changing, nothing is written (#53).
- A sign-in with a visible browser now warns when the saved browser session can't be used, for example because a plaintext `cookies.json` from an older version is still on disk, and shows how to remove it. Before, this was logged only with `-vv` (#58).
- When no region is configured, sign-in waits at most 500 ms for the EC2 instance metadata service before falling back to `us-east-1`, instead of about a second (#113).
- The "AI context detected" and "password-locked" errors, and the AI consent prompts, now name the session the unlock applies to. Inside Claude Code they explain how to unlock for that session, including a password-locked profile, instead of pointing to the terminal session (#111).
- `login` asks "Stay logged in?" only when someone can answer: not with `--credential-process`, and not when stdin or stderr isn't a terminal. In those cases a profile without `remember_me` signs in without remembering the session and no answer is saved; `--remember-me` and a stored value still apply (#52).
- A crash while awzars is encrypting or decrypting the saved browser session no longer leaves the process hanging. The crash handler skips wiping the in-memory cookie keys when they are in use, instead of waiting for them (#100).
- `configure --non-interactive` no longer creates a profile with an empty tenant ID and app ID URI. Creating a profile now needs `--azure-tenant` and `--azure-app` (or their `AWZARS_*` environment variables); without them it exits with code 2, names the missing flags and writes nothing. Updating an existing profile still keeps stored values for flags that are not passed (#121).
- When saving the browser session's cookies fails, for example because the keychain refuses to store a rotated cookie key, awzars keeps the saved keys in memory instead of dropping them, so the next cookie read or write in the same run does not read them from the keychain again. A new key that could not be saved is not used (#95).
- Role ARNs in the `aws-cn` and `aws-us-gov` partitions are now rejected with a message that only the `aws` partition is supported, instead of being accepted and then failing at sign-in, which always uses the commercial AWS endpoint. This applies to `configure`, `--role-arn`, the TUI and a `role_arn` in `config.toml` used by `login` or `credential-process`. Such roles in the SAML assertion are not offered, and an assertion with only such roles is rejected (#112).
- `clear-cache` and `delete-profile` report keychain items they could not remove (for example when the keychain is locked) and exit with code 5, instead of reporting success. A missing item still counts as removed. When that happens, `delete-profile` and the TUI delete keep the profile in `config.toml`, so the delete can be run again. When the profile does not exist, both exit with code 2 before asking anything, and they suggest `--yes` when stdin is not a terminal (#94).
- Saving the browser session's cookies no longer blocks other cookie reads while it reads the cookie key from the keychain, which on macOS can wait for a prompt. Two saves at the same time now read or create the key once, instead of each reading it and possibly creating different keys (#139).

### Security
- Dependencies updated for RustSec advisories: `url` 2.5.9 (RUSTSEC-2026-0592), `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659) and `aws-smithy-json` 0.65.0 (RUSTSEC-2026-0661), with the AWS SDK crates updated to match. The unmaintained `pin-utils` (RUSTSEC-2026-0441) is no longer a dependency, and the yanked `pin-project-lite` 0.2.17 is replaced by 0.2.19.
- `chrono` is unmaintained (RUSTSEC-2026-0543) with no patched release. It is ignored in `deny.toml` on the 1.0.x line; awzars uses it only for UTC timestamps and RFC 3339 strings.

### Changed
- The declared licence is now `MIT`, matching the `LICENSE` file. Earlier metadata also listed Apache-2.0, but no Apache-2.0 text was included (#61).
- Security reports now go through GitHub private vulnerability reporting, described in the new `SECURITY.md`. The issue forms and `CONTRIBUTING.md` link to it (#86).
- The licence allow list in `deny.toml` no longer has `OpenSSL` and `Unicode-DFS-2016`. No dependency uses them, and `cargo deny check` warned about both.
- Bug reports now ask for the affected area and whether the bug is a regression, feature requests ask for acceptance criteria, and new forms cover documentation problems and questions. Every form adds the `needs-triage` label (#90).
- CI and release builds run on fixed runner images (`ubuntu-26.04`, `macos-26`) instead of `ubuntu-latest` and `macos-latest`, so a new runner image no longer changes a build without a commit (#105).
- The repository has a `.pre-commit-config.yaml` (whitespace, merge conflict markers, YAML and TOML syntax, private keys, large files, gitleaks, `cargo fmt`), and CI runs it on the files each pull request changes (#106).

### Fixed
- Unit tests always use an in-memory keychain, so `cargo test` never creates, reads or deletes entries in the developer's OS keychain, whatever the test order (#68).
- `configure`, `login --azure-app` and the TUI accept `urn:` app ID URIs such as `urn:amazon:webservices`, and `&` and `'` in the URI. Whitespace and control characters are now rejected (#104).
- `awzars tui` exits with the load error when `config.toml` exists but can't be loaded, instead of opening with no profiles and replacing the file on the first save (#91).

## [1.0.5] - 2026-10-26

### Upgrade notes
- Each profile signs in once after upgrading. Stored credentials from earlier versions don't record which role and tenant they were issued for, so they are no longer reused (#41). With a remembered browser session this happens silently.
- If `AWS_CONFIG_FILE` is set, `awzars tui` and the `delete-profile` orphan check now use that file, as the AWS CLI does. `aws_config_path` in awzars' `config.toml` still takes precedence (#47).
- `awzars clear-cache` keeps the remembered browser session. Use `awzars delete-profile` to remove it (#43).
- Each TUI save that changes the AWS config file first writes `<config>.bak.<UTC timestamp>` next to it, with the newest 10 kept (#40).
- An existing AWS config directory's permissions are no longer changed when the TUI saves (#45).
- `awzars login --credential-process` with no role configured and several roles available now exits with an error instead of opening the role picker. Set the role with `--role-arn` or `awzars configure` (#44).

### Added
- Login: when the profile's role is missing from the SAML assertion, warn and offer the role picker, then optionally save the choice (#33).
- Continuous integration: formatting on Linux, lints and tests on Linux and macOS, a static Linux build, and dependency checks (cargo-deny) (#36).
- Tag-driven release workflow: pushing a `v*` tag builds macOS and static Linux binaries with checksums and build provenance, as a draft release (#37).
- Contributor guide, `CONTRIBUTING.md` (#56).
- Issue forms and a pull request template (#57).

### Changed
- A missing role now reports the closest available roles and how to fix the profile, instead of `Principal not found` (#33).
- Dependencies refreshed and an unused browser-download feature removed (#35).
- Documentation updated to match current behaviour (platform support, session unlock tokens, refresh lock, role fallback, remote Chrome) (#38).
- `clear-cache` now keeps the remembered browser session; use `delete-profile` to remove it (#43).

### Fixed
- `configure` now keeps a profile's other settings when updating an existing profile.
- Headless sign-in with a saved browser session that cannot be decrypted now fails at once and says to run `awzars login --remember-me`, instead of waiting for the timeout (#46).
- TUI: saving an AWS profile now first copies the previous AWS config to `<config>.bak.<UTC timestamp>` (mode 0600, newest 10 kept) and aborts the save if that copy fails (#40).
- TUI: saving no longer changes the permissions of an existing AWS config directory (only a directory it creates is set to 0700), and an `aws_config_path` that is a bare file name now saves instead of failing (#45, #51).
- The TUI and the profile-deletion orphan check now honour `AWS_CONFIG_FILE` when `aws_config_path` is not set, like the AWS CLI (#47).
- `aws_config_path` and `AWS_CONFIG_FILE` expand a leading `~/` (#60).
- Stored credentials are reused only for the tenant, app and role they were issued for; a profile whose identity changed re-authenticates (#41).
- `login --credential-process` with no configured role and several roles available now fails with guidance instead of opening the role picker on stdout (#44).
- STS failures that never reached the service (DNS, TLS, proxy, timeout) now show their cause instead of `AssumeRoleWithSAML failed: Unknown` (#42).
- Login output no longer shows repeated `WS Invalid message` warnings from the browser connection (#48).

### Security
- The debug log of a failed STS call no longer includes the raw response (#66).
- Dependencies updated for RustSec advisories RUSTSEC-2026-0381, -0382, -0385 and -0386 (#39).

## [1.0.4] - 2026-10-20

### Upgrade notes
- Run `awzars unlock` once per profile after upgrading. Session unlock tokens from earlier versions are no longer honoured.
- Azure overrides moved from the generic `AZURE_TENANT_ID` / `AZURE_APP_ID_URI` to `AWZARS_AZURE_TENANT_ID` / `AWZARS_AZURE_APP_ID_URI` (#10).

### Added
- `AWZARS_REFRESH_LOCK_TIMEOUT_SECS` sets how long a call waits for another awzars refresh of the same profile (default 60 s) (#23).
- Exit code `11`: session unlock is unavailable because the current boot session cannot be identified.

### Changed
- Azure overrides use `AWZARS_AZURE_TENANT_ID` / `AWZARS_AZURE_APP_ID_URI` (#10).
- Roles are listed in a stable order, by account and then by name (#18).
- Session unlock tokens are tied to the profile's current password lock and to the current boot, and are cleared in every session when the lock changes or the profile is deleted.

### Fixed
- `~/.aws/config` handling: commented section headers, preservation of non-profile sections, comments and unexposed keys, and rejection of name collisions (#1, #2, #3, #15, #16).
- TUI: saving an AWS profile applies only that change to the current `~/.aws/config`, keeping profiles and settings edited elsewhere while the TUI is open (#24); no panic when editing non-ASCII text (#7).
- Login: identity overrides no longer reuse cached credentials (#5); SAML role/provider pairs are accepted in either order (#6); the profile's `session_duration` is honoured (#9).
- Browser: SAML is captured before console submission (#8); remembered sessions are reused and renewed on local logins (#13).
- Credentials:
  - Refreshes are serialized across processes (#11) and happen before the SDK's advisory window (#12).
  - Short sessions (under 30 minutes) are reused from the cache (#22).
  - Concurrent calls no longer hang on the refresh lock, and prompts run outside it (#23).
- Keychain read errors are reported instead of being treated as a missing entry, so existing keys are kept.
- Unlock on macOS resolves the terminal's session like Linux does, so commands run in their own `setsid` session (e.g. by agent harnesses) match the terminal's unlock (#25).
- CLI: `-q/--quiet` is honoured (#17); inline AI consent requires an interactive stderr (#14).
- Docs: per-platform configuration paths (#19).

## [1.0.3] - 2026-06-17

### Added
- Unlock can be scoped to the Claude Code conversation (`CLAUDE_CODE_SESSION_ID`); `unlock --no-expire`.

### Fixed
- STS `AssumeRoleWithSAML` uses the profile region (#4).
- Chrome detection on macOS with a broken Homebrew Cask install.

[Unreleased]: https://github.com/moyataka/awzars/compare/v1.1.0...dev
[1.1.0]: https://github.com/moyataka/awzars/compare/v1.0.6...v1.1.0
[1.0.6]: https://github.com/moyataka/awzars/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/moyataka/awzars/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/moyataka/awzars/compare/v1.0.2...v1.0.4
