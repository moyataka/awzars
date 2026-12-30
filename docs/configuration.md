# Configuration reference

awzars keeps its settings in one TOML file, `config.toml`, inside the awzars
configuration directory. This page lists every setting the current code reads
or writes. Most users only need `awzars configure` and never edit the file by
hand.

## Configuration directory

`<config-dir>` in these docs means the directory awzars resolved at startup:

1. `--config-dir <path>`, if given.
2. Otherwise `AWZARS_CONFIG_DIR`, if set.
3. Otherwise the platform default:

| Platform | Default configuration directory |
|---|---|
| Linux | `$XDG_CONFIG_HOME/awzars` when that variable is an absolute path, otherwise `~/.config/awzars` |
| macOS | `~/Library/Application Support/com.awzars.awzars` |

The override must be a non-empty absolute path. A relative path fails with exit
code 2:

```console
$ awzars --config-dir rel/x lock
Error: Configuration error: --config-dir must be an absolute path (got rel/x)
```

`~/.awzars` is not used unless you select it with an override.

Every command that touches the profile must see the same directory. If you use
an override, put it in the `credential_process` command in `~/.aws/config` too:

```ini
[profile work]
credential_process = /usr/local/bin/awzars --config-dir /home/me/awzars-config credential-process --profile work
```

## Files in the directory

```text
<config-dir>/                    mode 0700
|-- config.toml                  settings, mode 0600
|-- refresh-<profile>.lock       serializes credential refreshes per profile
|-- mcp-management.lock          held by every config.toml update
`-- chromium/<profile>/          remembered browser data, mode 0700
    `-- cookies.enc              encrypted session cookies, mode 0600
```

- awzars sets the directory to `0700` when it creates it and tightens it again
  before reading `config.toml`. If `config.toml` is readable by group or
  others, awzars logs a warning and sets it to `0600`.
- Writes go to a new temporary file in the same directory, which is synced and
  then renamed over `config.toml`. A crash during a save leaves the previous
  file in place.
- Every command that changes `config.toml` holds `mcp-management.lock` while
  it saves: `configure`, `login` (when it saves `remember_me` or a picked
  role), `set-password`, `delete-profile`, the TUI and the MCP commands.
  `configure`, `login`, `set-password` and `delete-profile` re-read the file
  under the lock and change only their own fields, so edits made by another
  awzars process meanwhile are kept. `set-password` refuses, changing nothing,
  if the profile's password lock changed while its prompts were open.
  `delete-profile` holds the lock for the whole deletion. The lock is not
  waited for: if another update holds it, the command fails with "Another
  awzars config update is in progress; retry" (exit code 2) and leaves
  `config.toml` unchanged. `login` only warns when it cannot save a picked
  role.
- `config.toml` larger than 1 MiB is rejected as a configuration error.
- A file that does not parse makes every command that loads it exit with code 2.
- AWS credentials, the cookie encryption key and the MCP enrollment key are
  not in this directory. They are in the OS keyring (macOS Keychain or the
  Linux Secret Service).
- Session unlock tokens are not in this directory either; see
  [Profile lock](../README.md#profile-lock-and-ai-consent-gate).

## Unknown settings

Keys awzars does not know are kept when it saves the file: at the top level,
inside a `[profiles.<name>]` table and inside its `azure` table. `configure` and
the TUI keep them too.

The `read_only` tables are the exception. They reject unknown keys, so a typo
there stops `config.toml` from loading (exit code 2) instead of being ignored.

## Example

```toml
aws_config_path = "~/.aws/config"

[profiles.work]
role_arn = "arn:aws:iam::123456789012:role/Developer"
region = "eu-west-1"
remember_me = true

[profiles.work.azure]
tenant_id = "00000000-0000-0000-0000-000000000000"
app_id_uri = "https://signin.aws.amazon.com/saml"
default_role_arn = "arn:aws:iam::123456789012:role/Developer"
session_duration = 3600
```

This is close to what `awzars configure` writes. A new profile created with
`configure --non-interactive` has no `remember_me` and no `region` line.

## Top-level settings

| Key | Type | Default | Purpose |
|---|---|---|---|
| `aws_config_path` | string | unset | AWS config file that the TUI edits and that `delete-profile` scans for AWS profiles still pointing at the deleted awzars profile. |
| `profiles` | table of profiles | empty | One `[profiles.<name>]` table per awzars profile. |

`aws_config_path` resolution: `aws_config_path`, then `AWS_CONFIG_FILE` (when
set and non-empty), then `~/.aws/config`. A leading `~` or `~/` is expanded to
the home directory; `~user` is not. Other paths, including relative ones, are
used as given, so a relative path depends on the current directory. This
setting does not change which file the AWS CLI reads. An AWS config file
larger than 1 MiB is not loaded, and the TUI refuses to save over it.

## Profile settings

A profile name may contain only letters, digits, `_` and `-`. Unset optional
keys are left out of the file, and so are `allow_ai` and
`mcp_readonly_accessible` while they are `false`. A stored `false` still loads
and is dropped on the next save.

| Key | Type | Default | Set by | Purpose |
|---|---|---|---|---|
| `azure` | table | required | `configure`, TUI | Azure sign-in settings; see [below](#azure-table). |
| `role_arn` | string | unset | `configure`, TUI, `login` | The role to request. `login` uses it unless `--role-arn` is given. `credential-process` requires it. |
| `region` | string | unset | TUI | Region for the STS call. If unset, the AWS SDK's own region sources are tried, then `us-east-1`. |
| `sts_endpoint` | string | unset | hand edit | STS endpoint for sign-in and read-only sessions, such as an interface VPC endpoint name. Requires `region`. See [STS endpoint](#sts-endpoint). |
| `sts_use_fips` | bool | unset (`false`) | hand edit | Use the FIPS STS endpoint. `true` cannot be combined with `sts_endpoint`. |
| `sts_use_dual_stack` | bool | unset (`false`) | hand edit | Use the dual-stack (IPv4 and IPv6) STS endpoint. `true` cannot be combined with `sts_endpoint`. |
| `remember_me` | bool | unset | `configure`, `login`, TUI | Keep the browser session between sign-ins. See [remember_me](#remember_me). |
| `headless` | bool | unset (`true` for `credential-process`) | TUI | Used by `credential-process` only. `false` makes refreshes open a visible browser. |
| `no_sandbox` | bool | unset (`false`) | TUI | Start Chrome with its sandbox disabled. Needed when running as root. `login --no-sandbox` and `credential-process --no-sandbox` also turn it on. |
| `allow_insecure_remote_chrome` | bool | unset (`false`) | TUI | Used by `credential-process` only: accept a `ws://` `CHROME_REMOTE_URL` to a loopback host. See [Remote Chrome](remote-chrome.md). |
| `allow_ai` | bool | `false` | TUI | Persistent AI-agent consent for a profile without a password lock. Left out of the file while `false`. See [allow_ai](#allow_ai). |
| `lock_verifier` | string | unset | `set-password` | Argon2id hash of the profile password. Present means the profile is password-locked. Do not edit by hand. |
| `lock_ttl_hours` | integer | unset (8) | hand edit | Default lifetime of an unlock token for this profile, in hours. `0` means unlocks never expire (like `unlock --no-expire`). Values above 720 are clamped to 720. `unlock --ttl-hours` overrides it. `set-password --remove` deletes it. |
| `lock_ai_markers` | list of strings | unset | hand edit | Environment variable names that mark an AI agent. Replaces the built-in detection. `[]` turns AI detection off for this profile. `set-password --remove` deletes it. |
| `mcp_readonly_accessible` | bool | `false` | `set-mcp-access` | Allows MCP client enrollment and restricted issuance for this profile. Left out of the file while `false`. |
| `read_only` | table | unset | hand edit, `enroll-mcp` | Targets and MCP client grants for restricted sessions. See [read_only](#read_only). |
| `principal_arn` | string | unset | none | Not read by this version. The SAML provider ARN is taken from the assertion. |

### `azure` table

| Key | Type | Default | Purpose |
|---|---|---|---|
| `tenant_id` | string | required | Entra ID tenant ID. Must be a UUID. |
| `app_id_uri` | string | required | The Enterprise Application's identifier (SAML audience), for example `https://signin.aws.amazon.com/saml` or `urn:amazon:webservices`. |
| `session_duration` | integer | `3600` | Requested STS session length in seconds. `configure`, the TUI and `--session-duration` accept 900 to 43200. The role's maximum session duration in IAM still applies. |
| `default_role_arn` | string | unset | Written by `configure` and the TUI as a copy of the profile's `role_arn`. Sign-in reads `role_arn`, not this key. |

`app_id_uri` must be either an `https://` URI with a host name (not
`localhost`, not an IP address) or a URN of the form `urn:<namespace>:<name>`.
Whitespace, control characters, `<`, `>` and `"` are rejected. A stored value
that breaks these rules is reported before any browser starts:

```text
profile 'work': app_id_uri in config.toml is not valid: ... Fix it with `awzars configure --profile work`.
```

`role_arn` must be an IAM role ARN in the `aws` partition. ARNs in `aws-cn` or
`aws-us-gov` are rejected by `configure`, `--role-arn`, the TUI, and by `login`
and `credential-process` when they read one from the file.

`AWZARS_AZURE_TENANT_ID` and `AWZARS_AZURE_APP_ID_URI` are read as
`--azure-tenant` and `--azure-app` for `login` and `configure`. They are not
fallbacks: while either is set, every `login` counts as overriding the profile.
It signs in fresh each time, stores no credentials, does not save a picked
role and ignores `allow_ai = true`. `credential-process` does not read them.
Use them for one-off commands, not as permanent exports. The Azure SDK
variables `AZURE_TENANT_ID` and `AZURE_APP_ID_URI` are ignored.

### `remember_me`

| Command | How the value is chosen |
|---|---|
| `login` | `--remember-me`, then the stored value, then a "Stay logged in?" prompt (default No) when stdin and stderr are terminals. The prompt's answer is saved. With no terminal and no stored value, the session is not remembered. `--remember-me` itself is not saved. |
| `credential-process` | The stored value, or `true` when unset. |
| `configure` (interactive) | Asks "Stay logged in?" and saves the answer. The default is the stored value, or No. |

With `remember_me = true`, local Chrome keeps its profile in
`<config-dir>/chromium/<profile>/` and a successful sign-in saves the session
cookies to `cookies.enc`. If you plan to use `credential-process`, answer Yes,
or leave the key unset. An explicit `remember_me = false` with no saved
`cookies.enc` makes headless refreshes fail before Chrome starts; see
[credential-process](credential-process.md#headless-refresh).

Turning `remember_me` off does not delete anything. A `cookies.enc` that
exists is still injected into every local sign-in; it is only no longer
updated.

### Forget a saved browser session

The saved session lives in `<config-dir>/chromium/<profile>/`:

- `cookies.enc`, the encrypted cookie store, limited to Microsoft and AWS
  sign-in domains.
- The rest of the directory is a Chrome profile. Chrome uses it on the first
  `--remember-me` sign-in, before a `cookies.enc` exists. Its own cookie
  database is not encrypted by awzars and not filtered by domain.

`awzars clear-cache` keeps both. To forget the session, set
`remember_me = false` and delete the directory, or run `awzars delete-profile`,
which removes the directory together with the profile, its credentials and
its keys.

### `allow_ai`

`allow_ai = true` lets AI agents use an unlocked profile in any session without
`awzars unlock --allow-ai`. It is ignored while the profile has a password lock;
a locked profile always needs `unlock --allow-ai` in the session. awzars sets
it back to `false` when a password lock is set or removed, when the TUI clones
the profile, when `configure` or the TUI changes its tenant, app or role, and
when `login` saves a role you picked from the list.
`login --azure-tenant`, `--azure-app` or `--role-arn` asks for consent again
instead of using it. The TUI will not turn it on while running under an AI
agent.

### STS endpoint

By default the SAML exchange (`AssumeRoleWithSAML`) goes to the regional STS
endpoint, `https://sts.<region>.amazonaws.com`. Read-only sessions use
the target's region for `AssumeRole` by default. Both calls ignore endpoint,
FIPS and dual-stack settings in the environment and the AWS config file.

If your network reaches STS through an interface VPC endpoint with private DNS,
you need none of these keys: the standard regional hostname already resolves
to the endpoint's private addresses. See
[Access AWS services through AWS PrivateLink](https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-access-aws-services.html).
Set `sts_endpoint` only when that name does not resolve privately and the
public endpoint is blocked:

```toml
[profiles.work]
region = "eu-west-1"
sts_endpoint = "https://vpce-0123456789abcdef0-abcd1234.sts.eu-west-1.vpce.amazonaws.com"
```

`login` and `credential-process` check the value before any browser starts and
stop with a configuration error if it breaks a rule:

- It must be an HTTPS URL with no user name, password, path, query or
  fragment. A port other than 443 is rejected.
- `region` must be set in the profile. Without it awzars cannot tell which
  hosts are valid.
- The host must be an STS endpoint for that region: `sts.<region>.amazonaws.com`,
  `sts-fips.<region>.amazonaws.com`, the dual-stack names
  `sts.<region>.api.aws` and `sts-fips.<region>.api.aws`, or an interface VPC
  endpoint name for the `sts` or `sts-fips` service, regional
  (`vpce-<id>-<suffix>.sts.<region>.vpce.amazonaws.com`) or zonal
  (`vpce-<id>-<suffix>-<zone>.sts.<region>.vpce.amazonaws.com`). For China
  regions the regional, FIPS and dual-stack names end in `amazonaws.com.cn`
  and `api.amazonwebservices.com.cn`; VPC endpoint names are not accepted
  there.
- It cannot be combined with `sts_use_fips = true` or
  `sts_use_dual_stack = true`. Put the FIPS or dual-stack host in
  `sts_endpoint` instead.

`sts_use_fips` and `sts_use_dual_stack` work without `sts_endpoint`: the AWS
SDK then picks the FIPS or dual-stack name for the region. The TUI does not
show these keys and keeps them when it saves the profile, and so does
`configure`.

For `read-only`, including `--client`, the switches follow the **target region**.
An explicit `sts_endpoint` sends and signs every `AssumeRole` request in the
**profile region**. Look there in CloudTrail for the issuance event. The target
role's account must have STS enabled in that region.
[Regional STS tokens](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_enable-regions.html)
work across regions within the partition. Read-only targets support only
the commercial `aws` partition, so an explicit China endpoint is rejected.

For example, the endpoint above issues a session in `eu-west-1` even for
the target below. Its policy still restricts regional reads to
`ap-southeast-1`. Changing these profile settings keeps existing MCP grants
valid because the target and its permissions stay the same.

## `read_only`

These tables configure [restricted read-only sessions](restricted-sessions.md).
Both reject unknown keys.

```toml
[profiles.work.read_only.targets.workload]
role_arn = "arn:aws:iam::123456789012:role/ExistingWorkloadRole"
region = "ap-southeast-1"
capabilities = ["s3-list-buckets", "eks-describe-cluster", "aws-read"]
aws_read_operations = ["dynamodb/Query"]
aws_read_resources = ["arn:aws:dynamodb:ap-southeast-1:123456789012:table/Orders"]
```

### `read_only.targets.<name>`

The target name may contain letters, digits, `_` and `-`, up to 64 characters.

| Key | Type | Default | Purpose |
|---|---|---|---|
| `role_arn` | string | required | Existing role that the source profile's role can already assume. No wildcards. |
| `region` | string | required | A concrete region in the `aws` partition. `*` is rejected. |
| `capabilities` | list | required | Any of `s3-list-buckets`, `ec2-describe-instances`, `eks-describe-cluster`, `aws-read`. Unknown names fail to load. |
| `aws_read_operations` | list of `service/ApiOperation` | empty | Catalog operations `aws-read` may use on this target. Empty allows none. No wildcards. |
| `aws_read_resources` | list of ARNs | empty | Limits `aws-read` sessions to these resources: the session policy explicitly denies the operation's actions on any resource outside this list. Empty means every resource in the target role's account. ARNs must be in that account. IAM wildcards inside the resource part are allowed; a bare `*` is not. The deny repeats the operation's actions, so a long list can push the session policy over the STS 2,048-character limit; issuance then fails rather than truncating. |

### `read_only.clients.<name>`

Written by `awzars enroll-mcp` and removed by `awzars revoke-mcp`. Each grant
holds `target`, `capabilities`, `secret_verifier` and `binding`. The binding is
an HMAC over the grant and the profile's source, lock and target settings,
keyed by a per-profile item in the OS keyring. Do not edit or copy these
entries by hand: a grant changed by hand, or copied onto another client name,
fails authentication (exit code 12) or stops `config.toml` from loading. An
unchanged copy put back under the same name verifies again; see
[Pause and revoke](restricted-sessions.md#pause-and-revoke).
A grant whose `binding` or `secret_verifier` is malformed still loads, so the
rest of the file keeps working, but that client is always refused; revoke it
and enroll it again. Changing a bound setting, such as the target's role or the
profile's password, also invalidates the grant.

## Environment variables

| Variable | Effect |
|---|---|
| `AWZARS_CONFIG_DIR` | Configuration directory, unless `--config-dir` is given. |
| `AWZARS_AZURE_TENANT_ID`, `AWZARS_AZURE_APP_ID_URI` | Read as `--azure-tenant` and `--azure-app` (`login`, `configure`); every `login` then skips stored credentials. See [`azure` table](#azure-table). |
| `AWZARS_REFRESH_LOCK_TIMEOUT_SECS` | Seconds to wait for another process's refresh of the same profile. Default 60. |
| `AWZARS_SESSION_ID` | Explicit scope for session unlock tokens, instead of the Claude Code conversation or the terminal session. |
| `CHROME` | Path to the Chrome, Chromium or Edge binary. On macOS, a path to a `.app` bundle is resolved to the binary inside it. |
| `CHROME_REMOTE_URL` | DevTools WebSocket URL of a remote Chrome. See [Remote Chrome](remote-chrome.md). |
| `AWS_CONFIG_FILE` | AWS config file for the TUI and `delete-profile` when `aws_config_path` is unset. |
| `RUST_LOG` | Log filter, used instead of `-v`. Ignored with `--quiet`. Only awzars can log at `debug` or `trace`. All dependencies are capped at `info` because verbose logs can contain cookies, SAML responses and credentials. |
| `XDG_CONFIG_HOME` | Base of the default configuration directory on Linux. |
| `XDG_RUNTIME_DIR` | Base of the unlock token directory, when set. |
