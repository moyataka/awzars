# Headless / SSH Keyring Unlock (awzars on Linux + GNOME Keyring)

Notes on why `awzars login` fails to persist credentials over SSH, and how to
fix it. Specific to Linux boxes using the GNOME Keyring (Secret Service) as the
`keyring` backend.

When AWS CLI invokes `credential-process` and the keyring cannot be read, the
error explicitly says that OS keyring access failed and credential expiration
could not be checked. A reboot may have locked the keyring even when the AWS
credentials are still valid. Unlock the OS keyring in the current login
session, then retry the original AWS CLI command. This is the operating
system's keyring, separate from the profile lock managed by `awzars unlock`.

## Symptom

```
Waiting for authentication...
WARN awzars::cli::commands::login: Failed to save cookies for local re-auth:
  Keyring error: ... Secret Service: unlock prompt was dismissed
WARN awzars::cli::commands::login: Sign-in succeeded, but the OS keyring could
  not save the credentials. Returning them for this request; the next process
  may need to sign in again. Cause: Keyring error: Failed to store AWS
  credentials in the OS keyring. ... Secret Service: unlock prompt was dismissed
```

## What actually happened

The Azure SAML auth **succeeded**: the browser flow ran and STS returned
credentials. Only the last step, saving them to the OS keyring, failed.

- `persist_credentials` (`src/cli/commands/login.rs`) writes the in-memory
  cache, then the keyring. Since #93 a keyring write failure is a warning, not
  an error: `login` still prints the credentials, and `credential-process`
  still returns them to the AWS CLI for that one call.
- The in-memory cache dies with the process, so nothing is kept for the next
  command. The session cookies were not saved either (first warning above), so
  a later headless refresh has no saved session to use.
- The next AWS command's `credential_process` call cannot read the locked
  keyring. That read error is reported, not treated as "no credentials", so it
  fails with `Cannot load stored AWS credentials: OS keyring access failed`
  instead of signing in again.

```text
awzars login -- browser sign-in --> AWS STS -- credentials --> OS keyring
                                        |                      |
                          printed for this call       locked: save fails
                                                               |
aws command -- credential_process --> keyring read fails --> error (exit 5)
```

### A second error about `CHROME_REMOTE_URL`

If the next AWS command fails with `CHROME_REMOTE_URL uses ws://
(unencrypted)`, its `credential_process` invocation has independently rejected
the connection. Passing `--allow-insecure-remote-chrome` to `awzars login`
only permits that invocation; it does not save the flag for future commands.

For a trusted remote Chrome reached over loopback or an SSH tunnel, add the
flag to the existing command in the AWS profile used by your AWS command,
preserving its executable path and awzars profile:

```ini
credential_process = /path/to/awzars credential-process --profile default --allow-insecure-remote-chrome
```

Alternatively, set `allow_insecure_remote_chrome = true` under
`[profiles.default]` in the awzars `config.toml`; this persisted setting
accepts `ws://` only to a loopback host (`localhost`, `127.0.0.0/8` or `::1`),
while the flag accepts any host. Unlock the OS keyring using
option 1 below and repeat the login so its credentials can be saved.

### Remote Chrome's window and session

`awzars login --headless` only controls a browser launched locally. When
`CHROME_REMOTE_URL` is set, awzars connects to the running browser; Chrome's
own launch command determines whether it has a visible window.

See [Remote Chrome](remote-chrome.md#set-up-a-tunnelled-remote-chrome)
for the full macOS launch command and SSH tunnel setup.

A custom `--user-data-dir` gives remote Chrome a separate session. A path
such as `/tmp/chrome_dev_session` works, but losing that directory loses
the remote browser's saved session. A newly started Chrome also has a new
DevTools browser URL; read `/json/version` again and update
`CHROME_REMOTE_URL` after restarting it. These settings do not unlock the
OS keyring on the host running awzars.

## Root cause

The GNOME login keyring collection is **locked**, and a headless session has no
graphical prompter to answer the unlock dialog, so every Secret Service write
comes back as "unlock prompt was dismissed."

Confirm:

```bash
busctl --user call org.freedesktop.secrets \
  /org/freedesktop/secrets/collection/login \
  org.freedesktop.DBus.Properties Get ss \
  org.freedesktop.Secret.Collection Locked
# v b true   → locked (the problem)
# v b false  → unlocked (good)
```

## Why it worked before (desktop) but not over SSH

- At **desktop login**, GDM's PAM stack runs `pam_gnome_keyring.so`, which
  unlocks the login keyring automatically using the password you typed at the
  login screen. awzars then writes to an already-unlocked keyring.
- That unlocked state lives **in the keyring daemon's memory**, not on disk. It
  dies on logout/reboot and is **not** shared with a fresh, dbus-activated
  daemon spawned by an SSH session.
- This box authenticates SSH with a **public key** (`Accepted publickey` in the
  journal), so PAM never sees a password → it cannot auto-unlock the keyring on
  SSH login. Hence: works right after a desktop session, broken on pure SSH.

## Fix options

### 1. Unlock per SSH session (keeps the keyring encrypted)

Run in your terminal. The `printf` **pipe** matters: with `--daemonize`, a
password typed interactively races the fork and never reaches the daemon;
piping guarantees delivery. The keyring password is your **account/login
password** (that's what the desktop set it to).

```fish
read -s -P 'login password: ' PW
printf '%s' "$PW" | gnome-keyring-daemon --replace --daemonize --components=secrets --unlock
set -e PW
busctl --user call org.freedesktop.secrets /org/freedesktop/secrets/collection/login \
  org.freedesktop.DBus.Properties Get ss org.freedesktop.Secret.Collection Locked
```

Want `v b false`, then re-run `awzars login`. This lasts as long as that daemon
lives — redo after a reboot. Can be wrapped in a fish function for convenience.

> Note: `--unlock` only *opens* the keyring if the password matches; it does
> **not** set/change the password. If this stays `v b true`, the current keyring
> password isn't your login password (e.g. the system password was changed
> later) — go to option 2.

### 2. Empty-password keyring (no manual step, ever)

Recreate the login keyring with **no** password → gnome-keyring auto-unlocks it
at every daemon start, on desktop and over SSH, with no prompt.

```fish
pkill -u $USER gnome-keyring-daemon
rm -f ~/.local/share/keyrings/login.keyring
printf '' | gnome-keyring-daemon --replace --daemonize --components=secrets --unlock
```

- ⚠️ Deleting `login.keyring` **wipes every secret in it**, not just awzars'.
  On a single-user headless box where nothing else uses it, no real loss (just
  re-login to awzars).
- Trade-off: secrets sit **unencrypted at rest** under your UID. This only
  weakens you against *offline disk/backup theft* — anyone with shell access as
  you could run `awzars` anyway. Same posture as the AWS CLI's own plaintext STS
  cache (`~/.aws/cli/cache/`, `~/.aws/sso/cache/`).

### 3. File fallback in awzars (code change — not yet implemented)

Make the keyring the preferred store, fall back to a `0600` file in `<config-dir>/`
when the keyring errors, and read from both on load. Drops the keyring
dependency for the credential path entirely; existing keyring users unaffected.
(The cookie store still encrypts with a keyring-held key, so fully keyring-free
`--remember-me` headless re-auth would need the same fallback there.) Same
security posture as option 2.

A keyring save failure is already non-fatal (#93): the credentials are printed
with a warning instead of being discarded.

## Keyring password vs. desktop UI — the rules

Two separate things, easy to conflate:

- **Account login** (desktop / sudo) uses your *account* password. Changing the
  keyring password **never** affects this — you can always log in.
- **Keyring auto-unlock** at desktop login only happens silently when the
  **keyring password == your account login password** (PAM reuses the password
  you typed at the login screen).

| Keyring password | Desktop UI | SSH |
|---|---|---|
| **= login password** (default) | logs in + auto-unlocks silently ✅ | type it to unlock each session |
| **any other password** | logs in fine, but an "unlock keyring" popup every session ⚠️ | type that other password |
| **empty** | logs in + auto-unlocks silently, no popup ✅ | auto-unlocks, no typing ✅ (no encryption at rest) |

Setting an *arbitrary third* password is the worst choice — you'd type it on
**both** the desktop popup and SSH.

## Recommendation

- Want encryption at rest, occasional typing is fine → **option 1** (unlock per
  SSH session with your login password).
- Want zero friction on a single-user headless box → **option 2** (empty
  keyring) or **option 3** (file fallback in awzars).
- Don't set an arbitrary keyring password — it gives you the worst of both.
