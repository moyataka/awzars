# AWS CLI integration: `credential-process`

`awzars credential-process` implements the AWS
[`credential_process`](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html)
protocol. The AWS CLI and the AWS SDKs run it when they need credentials for a
profile, read the JSON it prints on stdout, and refresh by running it again
when the credentials are close to expiry. You keep using `aws ...` as usual;
there is no separate login step until the remembered browser session expires.

## Set it up

1. Create the awzars profile and sign in once with a remembered session:

   ```bash
   awzars --profile work configure
   awzars --profile work login --remember-me
   ```

   The first login opens a browser window. Sign in, including MFA. If the
   profile has no `role_arn` yet, pick a role; it is saved to the profile.
   `credential-process` needs that saved role because it never shows a picker.

2. Point an AWS profile at awzars in `~/.aws/config`:

   ```ini
   [profile work]
   credential_process = /usr/local/bin/awzars credential-process --profile work
   region = eu-west-1
   ```

   Use the absolute path of the binary. `--profile` here is the awzars profile
   name; it does not have to match the AWS profile name.

3. Check it:

   ```bash
   aws sts get-caller-identity --profile work
   ```

You can also write the AWS profile from `awzars tui` (second tab), which fills
in the `credential_process` line for you.

## A second role through `source_profile`

Many setups sign in to one role through SAML and then assume other roles from
it. Let the AWS CLI do the second hop. Keep one awzars-backed base profile and
chain the others from it.

```ini
[profile work]
credential_process = /usr/local/bin/awzars credential-process --profile work
region = eu-west-1

[profile work-admin]
source_profile = work
role_arn = arn:aws:iam::123456789012:role/Admin
role_session_name = work-admin
region = eu-west-1
```

`aws --profile work-admin ...` runs awzars for `work`, then calls
`sts:AssumeRole` for the admin role with those credentials. The SAML role
must be allowed to assume the target role. awzars only takes part in the first
step. The TUI's AWS config tab has a form for these assume-role profiles,
including `role_session_name`.

If you need a different SAML role directly, create another awzars profile
(for example `prod`) with its own `role_arn` and a second
`credential_process` line.

## What one call does

1. **Profile gate.** The profile's password lock and AI-consent check run
   first; see [below](#password-lock-and-ai-consent).
2. **Stored credentials.** If the profile has credentials in the OS keyring
   that were issued for its current tenant, app and role, and they are not
   within the refresh window, they are printed and the call ends. The window
   is 15 minutes before expiry, or half the session length for sessions
   shorter than 30 minutes. `--refresh` skips this step.
3. **Refresh lock.** Otherwise the call takes `<config-dir>/refresh-<profile>.lock`
   and checks the keyring again, so parallel AWS commands start one browser,
   not several. A call that waits longer than 60 seconds fails with exit code 5
   and a message that another login or refresh is in progress. Set
   `AWZARS_REFRESH_LOCK_TIMEOUT_SECS` to a positive whole number of seconds to
   change the limit.
4. **Sign-in.** The profile must have a `role_arn`. awzars signs in to Entra ID
   with a browser (next section), calls `AssumeRoleWithSAML` for that role,
   stores the new credentials in the keyring and prints them.

The printed JSON has `Version` (1), `AccessKeyId`, `SecretAccessKey`,
`SessionToken` and `Expiration` (RFC 3339, UTC with a `Z` suffix).

## Headless refresh

`credential-process` never asks questions about the browser. It resolves its
browser settings like this:

| Setting | Value |
|---|---|
| headless | `--headless`, else the profile's `headless`, else `true` |
| remember me | the profile's `remember_me`, else `true` |
| no sandbox | `--no-sandbox`, else the profile's `no_sandbox`, else `false` |

With local Chrome and headless on, awzars needs a saved session. It looks for
one before starting Chrome:

- **Cookie store** (`<config-dir>/chromium/<profile>/cookies.enc`): written by
  every `login --remember-me`, including one through remote Chrome. If it
  exists, Chrome starts with a temporary profile and the decrypted cookies are
  injected into it. This avoids conflicts with another Chrome window that holds
  the persistent profile. With `remember_me = true` the cookie store is
  updated after the sign-in; with `remember_me = false` it is left as it was.
- **Persistent Chrome profile** (`<config-dir>/chromium/<profile>/`): used when
  there is no cookie store and `remember_me` is on.

If neither exists, the call fails before Chrome starts:

```text
Error: Browser automation error: No persistent browser session found for profile 'work'. Credential-process requires a prior interactive login to establish a browser session.

Fix: Run `awzars login --profile work --remember-me` first ...
```

With an explicit `remember_me = false` and no cookie store, it fails with a
configuration error (exit code 2) that suggests setting `remember_me = true`
or `headless = false`.

A headless sign-in gets 30 seconds. If the saved Entra ID session has expired,
it cannot finish, because nobody can complete the sign-in in a window that is
not shown. Run `awzars --profile work login --remember-me` in a terminal to
sign in again; the next AWS command picks up the new session.

`headless = false` in the profile makes refreshes open a visible window
instead, with 5 minutes to sign in. This only works where a browser can be
shown.

## Remote Chrome

When `CHROME_REMOTE_URL` is set in the environment of the AWS command,
`credential-process` skips the local session check and signs in through the
remote Chrome, which keeps its own session. `ws://` URLs need either
`--allow-insecure-remote-chrome` in the `credential_process` line (any host) or
`allow_insecure_remote_chrome = true` in the awzars profile (loopback hosts
only). `wss://` passes the URL check but cannot connect in this build. See
[Remote Chrome](remote-chrome.md).

After one remote sign-in with `login --remember-me`, the cookie store exists
locally. Unset `CHROME_REMOTE_URL` and refreshes use local headless Chrome with
those cookies.

## Password lock and AI consent

The [profile lock](../README.md#profile-lock-and-ai-consent-gate) applies to
`credential-process` like it does to `login`.

- **Password-locked profile, normal shell.** awzars asks for the password on
  the controlling terminal (`/dev/tty`). The AWS CLI pipes awzars's stdout and
  stderr, but a process started from a terminal still has it, so the prompt
  appears there. On success awzars writes a session unlock token, and later
  AWS commands in the same terminal session do not ask again until it expires
  (8 hours by default). Without a controlling terminal (CI, cron, services) it
  refuses with exit code 7; run `awzars --profile work unlock` in that session
  first.
- **AI agent in the environment.** While an AI-agent marker is present, awzars
  never asks for a password. On a profile without a password it asks y/N
  consent, but only when stdin and stderr are both terminals, which is not the
  case under the AWS CLI. If the agent drives that terminal itself, it can
  answer the prompt, so do not rely on it as a human checkpoint. Without
  consent the call fails with exit code 8.

The consent or unlock has to be made in the same scope the agent's commands
run in (see [Profile lock](../README.md#profile-lock-and-ai-consent-gate)):

- **Terminal session.** From the terminal the agent will run in, before
  starting it: `awzars --profile work unlock --allow-ai`, or set
  `allow_ai = true` for a profile without a password (TUI). The error reads:

  ```text
  Error: AI context detected (AI_AGENT) for profile 'work'. Run `awzars --profile work unlock --allow-ai` to grant AI access for this terminal session.
  ```

- **Claude Code.** Commands carry `CLAUDE_CODE_SESSION_ID`, so the scope is
  that conversation, and an unlock from another terminal does not apply. For a
  profile without a password, run the unlock inside the conversation with the
  `!` prefix:

  ```text
  Error: AI context detected (CLAUDECODE) for profile 'work'. Run `awzars --profile work unlock --allow-ai` inside this Claude Code session (for example with the `!` prefix) to grant AI access for this conversation. An unlock run in another terminal does not apply here.
  ```

  For a password-locked profile, get the conversation's id with
  `! echo $CLAUDE_CODE_SESSION_ID`, then in your own terminal run
  `CLAUDE_CODE_SESSION_ID=<id> awzars --profile work unlock --allow-ai`:

  ```text
  Error: AI context detected (CLAUDECODE) for profile 'work'. The profile is password-locked. A command run from Claude Code cannot prompt for the password. Run `! echo $CLAUDE_CODE_SESSION_ID` in this Claude Code session to get its id, then in a terminal run `CLAUDE_CODE_SESSION_ID=<id> awzars --profile work unlock --allow-ai`.
  ```

- **`AWZARS_SESSION_ID`.** If the agent and your terminal both export the same
  value (letters, digits and `_`, up to 64), they share one scope. Run the
  unlock in your terminal with it set.

## OS keyring locked (SSH sessions, after a reboot)

Credentials are read from and written to the OS keyring. Over SSH, or after a
reboot before you log in to the desktop, the keyring is often locked. A failed
read shows:

```text
Cannot load stored AWS credentials: OS keyring access failed.
Credential expiration could not be checked. The OS keyring may be locked after a reboot.
Unlock the OS keyring in this login session, then retry your original AWS CLI command.
```

- Linux with GNOME Keyring: see [Headless / SSH keyring unlock](headless-keyring.md).
- macOS: unlock the login keychain in the SSH session, then retry:

  ```bash
  security unlock-keychain ~/Library/Keychains/login.keychain-db
  ```

If signing in succeeds but saving to the keyring fails, awzars still returns
the credentials for that call and logs a warning. The next call reads the
keyring; while it is still locked, that read fails with the error above (exit
code 5) instead of signing in again.

## Exit codes

The AWS CLI shows awzars's stderr message when the command fails. The codes
are the same as for every awzars command:

| Code | Meaning | Typical cause here |
|---|---|---|
| `0` | Success | |
| `1` | I/O or JSON error | |
| `2` | Configuration error | Profile not found, `role_arn` not set, invalid `app_id_uri` or `role_arn` in `config.toml`, `remember_me = false` without a saved session, unparseable `config.toml` |
| `3` | Entra ID or SAML failure | The configured role is not in the SAML assertion |
| `4` | Browser or network failure | No saved browser session, Chrome not found, rejected `CHROME_REMOTE_URL`, headless sign-in timed out |
| `5` | STS, keyring or cache failure | Keyring locked, STS refused the role, refresh lock wait timed out |
| `7` | Profile is password-locked | No unlock in this session and no terminal to ask |
| `8` | AI agent detected without consent | |
| `9` | Wrong password | |
| `11` | Session unlock unavailable | The current boot cannot be identified |
| `128 + N` | Stopped by signal N, for example `130` for SIGINT | |

## Common errors

| Message starts with | Fix |
|---|---|
| `Profile 'work' not found` | Run `awzars --profile work configure`, or fix `--profile` in the `credential_process` line. If you use `--config-dir`, it must be in that line too. |
| `role_arn is not set for profile 'work'` | Run `awzars --profile work login` and pick a role, or `awzars --profile work configure --role-arn arn:aws:iam::123456789012:role/Name`. |
| `No persistent browser session found` | Run `awzars --profile work login --remember-me` once. |
| `Profile 'work' sets remember_me = false` | Set `remember_me = true` (or turn on Remember Me in the TUI) and log in with `--remember-me`, or set `headless = false`. |
| `CHROME_REMOTE_URL uses ws:// (unencrypted)` | Add `--allow-insecure-remote-chrome` to the `credential_process` line, or set `allow_insecure_remote_chrome = true` and use a loopback URL. See [Remote Chrome](remote-chrome.md). |
| `Cannot load stored AWS credentials: OS keyring access failed` | Unlock the OS keyring; see [above](#os-keyring-locked-ssh-sessions-after-a-reboot). |
| `Profile 'work' is password-locked` | Run `awzars --profile work unlock` in the same terminal session. |
