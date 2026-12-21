# Remote Chrome

awzars normally starts a local Chrome, Chromium or Edge. On a host without a
browser or display (a server reached over SSH, a container, CI), you can sign
in through a Chrome running somewhere else instead. Set `CHROME_REMOTE_URL` to
that Chrome's DevTools WebSocket URL; awzars connects to it, opens a tab for
the Entra ID sign-in, reads the SAML response, closes its tab and disconnects.
It does not quit the remote Chrome.

The whole sign-in, including your password and MFA, passes over this
connection. Only connect to a Chrome you control.

## URL rules

| URL | Result |
|---|---|
| `wss://...` | Passes the URL check, but cannot connect in this build: the WebSocket client is compiled without TLS support. |
| `ws://...` with `--allow-insecure-remote-chrome` | Accepted for any host, with a warning that the connection is unencrypted, plus a second warning for a non-loopback host. |
| `ws://...` with `allow_insecure_remote_chrome = true` in the awzars profile | Accepted only for `localhost`, `127.0.0.0/8` and `::1`. Used by `credential-process` only. |
| `ws://...` with neither | Rejected. |
| any other scheme | Rejected (`must use ws:// or wss://`). |
| URL with `user:password@` | Rejected. |

Host names are not resolved for the loopback check: only the literal
`localhost` and loopback IP addresses count.

Which commands take which permission:

| Command | `--allow-insecure-remote-chrome` | profile `allow_insecure_remote_chrome` |
|---|---|---|
| `login` | yes | ignored |
| `credential-process` | yes | yes (loopback only) |
| `list-roles` | no flag | ignored, so `ws://` is always rejected |

Because `wss://` cannot connect, remote Chrome runs over `ws://` on a loopback
port, with an SSH tunnel carrying the traffic to the machine that runs Chrome.
The tunnel encrypts it in transit.

## Set up a tunnelled remote Chrome

On the machine with the browser, start Chrome with remote debugging on its
loopback interface and a separate profile directory.

macOS:

```bash
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome \
  --remote-debugging-port=9222 \
  --user-data-dir="$HOME/.chrome-awzars" \
  --no-first-run \
  --no-default-browser-check \
  "about:blank"
```

Linux:

```bash
chromium --remote-debugging-port=9222 --user-data-dir="$HOME/.chrome-awzars"
```

This opens a visible window, which you need for the first interactive sign-in.
The remote Chrome's own launch command decides whether it has a window, but
awzars's headless setting still changes how it waits: 5 minutes for you to
sign in when headless is off, 30 seconds when it is on, and with headless on
and no saved session (`remember_me` off and no `cookies.enc`) it fails before
signing in. `credential-process` runs headless by default, so a refresh through
remote Chrome gets 30 seconds unless the profile sets `headless = false`. Keep the profile
directory if you want the remote browser to stay signed in; a directory under
`/tmp` may be cleaned up.

On the awzars host, forward a local port to the Chrome machine and read the
WebSocket URL:

```bash
ssh -N -L 9222:localhost:9222 user@chrome-host &
curl -s http://localhost:9222/json/version     # copy webSocketDebuggerUrl
export CHROME_REMOTE_URL="ws://localhost:9222/devtools/browser/<id>"
awzars --profile work login --remember-me --allow-insecure-remote-chrome
```

If the browser runs on your laptop and awzars on a server you SSH into, open
the tunnel from the laptop in the other direction instead:

```bash
ssh -N -R 9222:localhost:9222 user@awzars-host
```

On the server, `localhost:9222` then reaches the laptop's Chrome.

The browser id in the URL changes every time Chrome restarts. Fetch
`/json/version` again and update `CHROME_REMOTE_URL` after a restart.

Do not start Chrome with `--remote-debugging-address=0.0.0.0` on a shared
network. Anyone who can reach the port can drive the browser.

A forwarded port on `localhost` is no private channel either: every local user
on that host can connect to it, and `/json/version` hands out the browser id.
Use the tunnel only on a machine where you are the only user, or restrict who
can reach the port.

## Use the session locally afterwards

A successful `login --remember-me` through remote Chrome saves the sign-in
cookies to the awzars host, encrypted, in
`<config-dir>/chromium/<profile>/cookies.enc`. Only cookies for the Microsoft
sign-in and AWS sign-in domains are kept.

From then on you have two options:

- **Unset `CHROME_REMOTE_URL`.** `credential-process` and `login --headless`
  start a local headless Chrome and inject the saved cookies. The remote Chrome
  is no longer needed until the Entra ID session expires. The awzars host still
  needs a Chrome binary, but no display.
- **Keep `CHROME_REMOTE_URL` set.** Each refresh goes through the remote
  Chrome again, and `credential-process` needs its own permission for `ws://`:
  add `--allow-insecure-remote-chrome` to the `credential_process` line, or set
  `allow_insecure_remote_chrome = true` in the awzars profile and use a
  loopback URL.

```ini
[profile work]
credential_process = /usr/local/bin/awzars credential-process --profile work --allow-insecure-remote-chrome
```

`--allow-insecure-remote-chrome` given to `login` applies to that one command;
it is not saved.

## Errors

| Message | Cause |
|---|---|
| `CHROME_REMOTE_URL uses ws:// (unencrypted). ...` | No permission for `ws://`. Pass the flag, or use the profile setting with a loopback URL (`credential-process` only). |
| `CHROME_REMOTE_URL uses ws:// (unencrypted) to a non-loopback host. ...` | The profile setting only covers loopback hosts. Tunnel to a local port, or pass the flag. |
| `CHROME_REMOTE_URL must not contain userinfo (username/password)` | Remove `user:password@` from the URL. |
| `Failed to connect to remote Chrome: ...` | Chrome is not running, the tunnel is down, or the browser id is stale. awzars does not fall back to a local Chrome. |

All of these exit with code 4.

The OS keyring on the awzars host is separate from the remote Chrome. If
saving credentials or cookies fails there, see
[Headless / SSH keyring unlock](headless-keyring.md).
