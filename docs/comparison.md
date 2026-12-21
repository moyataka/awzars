# Comparison with other tools

Facts about other tools come from each project's README, source and release
pages, as of 2026-12-21. "Not stated" means the primary source does not say.
The awzars column is checked against this repository's code. The summary table
is in the [README](../README.md#why-switch).

## aws-azure-login

<https://github.com/aws-azure-login/aws-azure-login>

- TypeScript on Node.js (README: Node v12+). Installed with `npm -g`, Docker or
  Snap. MIT. Repository created 2016-11-27; the older `sportradar/` and
  `dtjohnson/` paths redirect to it.
- Latest GitHub release v3.6.3 (2023-12-14); npm 3.6.4 (2024-08-30); last
  commit 2025-09-10. [Releases](https://github.com/aws-azure-login/aws-azure-login/releases),
  [npm](https://www.npmjs.com/package/aws-azure-login).
- Sign-in: Puppeteer (`^13.7.0`) drives a Chromium it downloads itself, fills
  in username, password and MFA, and parses the SAML response. Modes `cli`,
  `gui` and `debug`. The README calls this automation "a bit brittle".
- MFA: code or mobile approval; number-match display and the passwordless phone
  flow are handled in `src/login.ts`. Open issues:
  [#266 number matching](https://github.com/aws-azure-login/aws-azure-login/issues/266),
  [#231 Conditional Access](https://github.com/aws-azure-login/aws-azure-login/issues/231),
  [#354 passkeys](https://github.com/aws-azure-login/aws-azure-login/issues/354).
- Storage: writes `~/.aws/credentials` (or `$AWS_SHARED_CREDENTIALS_FILE`). The
  password is not stored; an optional `AZURE_DEFAULT_PASSWORD` variable exists.
  "Stay logged in" reuses cookies in a persistent Chromium profile in
  `~/.aws/chromium`.
- `credential_process`: no option; a workaround is discussed in open issue
  [#185](https://github.com/aws-azure-login/aws-azure-login/issues/185).
- Refresh: `--all-profiles --no-prompt` for cron, refreshing credentials that
  expire within 11 minutes. Role from a prompt or `azure_default_role_arn`.
  Role chaining: not stated. GovCloud and China are documented.
- The README says `--no-sandbox` is likely needed on Linux; there is a
  `--no-verify-ssl` option. No OSV advisories for the package.

## az2aws

<https://github.com/kuma0128/az2aws>

- README: "forked from aws-azure-login" (not a GitHub fork). Repository created
  2025-11-06. TypeScript, MIT. Installed with npm (Node 24.22.1+ or 26.12.1+),
  as standalone binaries that bundle Node (Linux and macOS x64/arm64, Windows
  x64, with `.sha256` files), with mise, or with Docker.
- Latest release v2.2.4 (2026-12-14), last commit 2026-12-14.
  [Releases](https://github.com/kuma0128/az2aws/releases).
- Sign-in: `puppeteer-core` drives an installed Chrome, Edge or Chromium (no
  bundled browser) over pipes, with no debugging port, and intercepts the SAML
  response at the network layer. Windows uses the built-in Edge.
- MFA: the same page-state approach (number-match display, passwordless phone,
  one-time code) in `src/loginStates.ts`. README troubleshooting: passkey
  prompts are not supported in `cli` mode (use `gui`); device compliance needs
  `gui` with an MDM-managed browser; Entra ID may refuse "Stay logged in" reuse
  from automation-only browser builds.
- Storage: `~/.aws/credentials` normally. In `credential_process` mode it
  caches in `~/.aws/az2aws/cache/` (mode 0600) and writes no static keys. The
  password is not stored; optional `AZURE_DEFAULT_PASSWORD`.
- `credential_process`: yes (`--credential-process`; `--configure` sets it up).
  It never prompts, serves the cache while more than 11 minutes are left, and
  serializes refreshes with file locks.
- Also: `--all-profiles`; reads aws-azure-login and azaws profile keys;
  GovCloud and China; authenticated proxy support. Role chaining: not stated.
- `--no-sandbox` "needed on Linux"; `--no-verify-ssl`; opt-in
  screenshot-on-error (0600); proxy credentials are kept out of Chrome's
  arguments. No OSV advisories.

## saml2aws (AzureAD provider)

<https://github.com/Versent/saml2aws>

- Go, MIT. Homebrew, Chocolatey and release binaries.
- Latest release v2.36.19 (2025-03-13), last commit 2025-05-13.
  [Releases](https://github.com/Versent/saml2aws/releases). Open issue
  [#1545 "Still maintained?"](https://github.com/Versent/saml2aws/issues/1545)
  (2026-10-28) has no replies; the last maintainer comment found is from
  2025-03 in [#1397](https://github.com/Versent/saml2aws/issues/1397).
- Sign-in: the AzureAD provider scrapes the login pages over plain HTTP, with no
  browser (`pkg/provider/aad/aad.go`). A separate generic Browser provider uses
  playwright-go.
- MFA (AzureAD): PhoneAppOTP, PhoneAppNotification and OneWaySMS
  (`doc/provider/aad/README.md`). Open:
  [#1075 compliant-device Conditional Access](https://github.com/Versent/saml2aws/issues/1075),
  #1068, #1540 (2026-09).
- Storage: the AWS credentials file (`--credential-file` to change it). The IdP
  password is stored in the OS keychain by default (`--disable-keychain` turns
  this off). Configuration in `~/.saml2aws`.
- `credential_process`: yes (`login --credential-process`); its README warns
  that `~/.aws/credentials` takes precedence. `--cache-saml` keeps the SAML
  response for 5 minutes. `exec --exec-profile` assumes a secondary role.
- Many IdPs: ADFS, Okta, Ping, Keycloak, Google, Shibboleth, OneLogin,
  JumpCloud and others (about 13). No OSV advisories.

## Leapp

<https://github.com/Noovolari/leapp>

- An Electron desktop app with a CLI, not a CLI-only tool. TypeScript,
  MPL-2.0, Electron 22.3.25.
- Latest release v0.26.1 (2024-06-06), last commit 2025-09-02.
- Azure AD is one of its supported SAML IdPs (7 in total) for "AWS IAM Role
  Federated" sessions:
  [docs](https://github.com/Noovolari/leapp/blob/master/docs/configuring-session/configure-aws-iam-role-federated.md).
- Optional `credential_process` method that needs the desktop app and the CLI:
  [docs](https://github.com/Noovolari/leapp/blob/master/docs/security/credential-process.md).
- Sign-in mechanism, MFA handling and headless use: not stated.

## awzars

Checked against this repository (`dev` branch, 2026-12-22).

- Rust; one binary. Release archives for Linux x86_64 (static musl) and macOS
  arm64; other platforms build from source. No Windows. MIT.
- Sign-in: connects to an installed Chrome, Chromium or Edge over the DevTools
  protocol and opens the Entra ID sign-in page. awzars does not type the
  username, password or MFA response; the user completes the sign-in in the
  window. The SAML response is read from the browser's HTTPS POST to the AWS
  sign-in endpoint.
- MFA: whatever the Entra ID sign-in page offers in that browser window. awzars
  has no MFA-specific code.
- Storage: AWS credentials in the OS keyring (macOS Keychain, Linux Secret
  Service); nothing is written to `~/.aws/credentials`. The password is never
  stored. With "remember me" on, the session is kept in a per-profile
  directory: a cookie store limited to Microsoft and AWS sign-in domains,
  encrypted with ChaCha20-Poly1305 (key in the OS keyring), and, from the first
  sign-in, a persistent Chrome profile whose own cookies are not encrypted by
  awzars.
- `credential_process`: yes (`awzars credential-process`). It prompts only
  when the profile lock needs a password (on the controlling terminal) or AI
  consent (when stdin and stderr are terminals). It reuses stored credentials
  until 15 minutes before expiry (half the session length for sessions under
  30 minutes) and serializes refreshes per profile with a lock file.
- Headless: headless Chrome with the saved session, or a remote Chrome over
  DevTools. A Chrome binary is still needed. The first sign-in, and any sign-in
  after the session expires, needs a visible browser.
- Role chaining: left to the AWS CLI (`source_profile` + `role_arn`).
  `read-only` performs one `AssumeRole` hop itself for restricted sessions.
- IdPs: Entra ID only. AWS partitions: `aws` only; roles in `aws-cn` and
  `aws-us-gov` are rejected.
- Also: optional per-profile password lock and AI-agent consent gate; session
  policies and fixed read-only capabilities; a TUI for awzars profiles and
  `~/.aws/config`.

## Where other tools are stronger

- Track record: aws-azure-login has been in use since 2016.
- Packaging: saml2aws is in Homebrew and Chocolatey.
- IdP coverage: saml2aws supports about 13 IdPs, Leapp 7. awzars supports only
  Entra ID.
- No browser: the saml2aws AzureAD provider works over plain HTTP, so it runs
  where no Chrome can be installed. The flip side is that it breaks when
  Microsoft changes its login pages.
- Platforms: az2aws ships Windows x64 binaries and uses the built-in Edge;
  aws-azure-login ships Docker and Snap packages. Both document GovCloud and
  China; awzars supports neither.
- Migration: az2aws reads existing aws-azure-login and azaws profile keys
  directly.
- Corporate networks: az2aws documents authenticated proxies, MDM-managed
  browsers and file-locked concurrent refresh.

## A different approach: IAM Identity Center

On its Azure AD federation blog post, AWS notes that "AWS IAM Identity Center
is now the recommended solution" for SAML federation with Azure AD
([AWS Security Blog](https://aws.amazon.com/blogs/security/how-to-automate-saml-federation-to-multiple-aws-accounts-from-microsoft-azure-active-directory/)).
With Identity Center, the AWS CLI signs in with `aws sso login`. Moving there
needs changes on the AWS side, which is not always an option.

## Not compared

knqyf263/azaws (last release 2019), gossamer3 (2021) and
giuliocalzo/aad-aws-login (2019) have had no release for years.
authoritydmc/aws-entra-login is new and was not checked.
