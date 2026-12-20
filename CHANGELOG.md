# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/moyataka/awzars/compare/v1.0.6...dev
[1.0.6]: https://github.com/moyataka/awzars/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/moyataka/awzars/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/moyataka/awzars/compare/v1.0.2...v1.0.4
