# Run awzars on a server over SSH

The server needs no display. Entra ID SAML sign-in always needs a browser
somewhere. You enter your Entra ID password and complete MFA in the browser.
awzars never asks for that password.

| Setup | What the server needs | When the laptop and SSH tunnel are needed |
|---|---|---|
| Remote Chrome only | No browser installation | Every sign-in and credential refresh |
| Headless browser on the server | Chrome or Chromium | First sign-in and whenever Entra ID needs interaction again |

```text
AWS CLI --> awzars -- valid keys in server keyring --> return keys
               |
               +-- refresh needed
                       |
                       +-- remote only --> laptop Chrome over SSH
                       |
                       +-- headless -----> server Chrome with saved cookies
```

## First sign-in for either setup

1. On the server, [install awzars](../README.md#install) and run
   `awzars --profile work configure`. Answer yes to staying logged in.
   Linux stores `config.toml` in `$XDG_CONFIG_HOME/awzars` if that variable is
   an absolute path, otherwise in `~/.config/awzars`. If you use
   `--config-dir` or `AWZARS_CONFIG_DIR`, use the [same directory](configuration.md#configuration-directory)
   for every invocation, including the one the AWS CLI starts.
2. [Unlock the server's OS keyring](headless-keyring.md#fix-options) before
   login so awzars can save the session. Check it again after a reboot.
3. On your laptop, [start Chrome with a separate profile](remote-chrome.md#set-up-a-tunnelled-remote-chrome).
   Keep debugging on loopback. Open a reverse SSH tunnel from the laptop
   with `ssh -N -R 127.0.0.1:9222:127.0.0.1:9222 user@awzars-host`.
   Anyone who can reach that port can control the browser. Only use a
   trusted server where other users cannot access the forwarded port.
4. In a separate shell on the server, copy `webSocketDebuggerUrl` from
   the first command into the second. Use the current browser ID after
   each Chrome restart.

   ```bash
   curl -fsS http://127.0.0.1:9222/json/version
   export CHROME_REMOTE_URL="ws://127.0.0.1:9222/devtools/browser/<id>"
   awzars --profile work login --remember-me --force-refresh \
     --allow-insecure-remote-chrome
   ```

   Finish sign-in on the laptop and save the role when prompted. Check
   for warnings about saving credentials or cookies before disconnecting.

## Remote Chrome only

Keep the tunnel and browser running for refreshes. Export `CHROME_REMOTE_URL`
in the environment that runs the AWS CLI. In the server's awzars
`config.toml`, set `allow_insecure_remote_chrome = true` under the existing
`[profiles.work]` table. This permits the loopback connection for refreshes.
The flag used during login applies only to that invocation. When Entra ID
asks for interaction again, repeat step 4.

## Headless browser on the server

Install Chrome or Chromium on the server. Run `unset CHROME_REMOTE_URL` in
the AWS CLI shell and close the tunnel. Leave headless mode enabled for
refreshes. If detection fails, set `CHROME` to the browser executable, for
example `export CHROME=/usr/bin/chromium`. awzars reuses the saved cookies
until Entra ID requires interaction. Then repeat the remote sign-in and
unset `CHROME_REMOTE_URL` again.

## Connect the AWS CLI for either setup

On the server, add or update this profile in `~/.aws/config`. Use the
absolute path from `command -v awzars` and your AWS region.

```ini
[profile work]
credential_process = /usr/local/bin/awzars credential-process --profile work
region = eu-west-1
```

Run `aws sts get-caller-identity --profile work` to check the identity.
This can reuse valid keys. For refresh troubleshooting, see
[AWS CLI integration](credential-process.md) and [remote Chrome errors](remote-chrome.md#errors).
