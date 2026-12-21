# Migrating from aws-azure-login

awzars does the same job as
[aws-azure-login](https://github.com/aws-azure-login/aws-azure-login): Entra ID
(Azure AD) SAML sign-in, then `AssumeRoleWithSAML`. The way credentials reach
the AWS CLI is different:

| | aws-azure-login | awzars |
|---|---|---|
| Settings | `azure_*` keys in the AWS profile in `~/.aws/config` | A profile in awzars's own `config.toml` |
| Credentials | Written to the AWS CLI credentials file after each login | Kept in the OS keyring and handed to the AWS CLI through `credential_process` |
| Refresh | Run `aws-azure-login` again (or `--no-prompt`) | The AWS CLI runs `awzars credential-process` when it needs credentials |
| Sign-in form | Filled in from the terminal, or shown with `--mode gui` | Always a real browser window; awzars does not type your username or password |

The two tools keep separate state, so you can move one AWS profile at a time
and switch back by editing two lines.

## 1. Read the old settings

aws-azure-login's `--configure` stores these keys in the AWS profile:

```bash
for key in azure_tenant_id azure_app_id_uri azure_default_role_arn \
           azure_default_duration_hours azure_default_remember_me region; do
  printf '%s = %s\n' "$key" "$(aws configure get "$key" --profile work)"
done
```

They map to awzars like this:

| aws-azure-login key | awzars setting | `configure` flag or prompt |
|---|---|---|
| `azure_tenant_id` | `azure.tenant_id` | `--azure-tenant`, "Azure AD Tenant ID" |
| `azure_app_id_uri` | `azure.app_id_uri` | `--azure-app`, "Azure AD App ID URI" |
| `azure_default_role_arn` | `role_arn` | `--role-arn`, "Default AWS Role ARN" |
| `azure_default_duration_hours` | `azure.session_duration`, in seconds (hours x 3600) | `--session-duration`, "Session duration (seconds)" |
| `azure_default_remember_me` | `remember_me` | "Stay logged in?" (interactive only) |
| `azure_default_username` | none | You type the username in the browser. |
| `region` | stays in the AWS profile | The awzars profile's own `region` (TUI) only selects the STS endpoint region. |

`credential-process` cannot show a role picker, so the awzars profile needs a
`role_arn`. If you leave it empty, the
first `awzars login` asks you to pick one and saves it.

aws-azure-login's environment variables (`AZURE_TENANT_ID`,
`AZURE_APP_ID_URI`, `AZURE_DEFAULT_*`) are not read by awzars. Put the tenant
and app in the awzars profile. `AWZARS_AZURE_TENANT_ID` and
`AWZARS_AZURE_APP_ID_URI` exist, but they act as `--azure-tenant` and
`--azure-app`: every `login` then signs in fresh and stores nothing. Do not
export them permanently.

## 2. Create the awzars profile

Interactively (answer Yes to "Stay logged in?"):

```bash
awzars --profile work configure
```

Or in one command, with the values from step 1 (12 hours shown):

```bash
awzars --profile work configure --non-interactive \
  --azure-tenant 00000000-0000-0000-0000-000000000000 \
  --azure-app https://signin.aws.amazon.com/saml \
  --role-arn arn:aws:iam::123456789012:role/Developer \
  --session-duration 43200
```

`--non-interactive` does not touch `remember_me`; the default for
`credential-process` is on, which is what you want. Running it again on an
existing profile without `--role-arn` clears the role.

## 3. Sign in once

```bash
awzars --profile work login --remember-me
```

A browser window opens. Sign in and complete MFA. awzars saves the browser
session so that later refreshes run headless.

## 4. Point the AWS profile at awzars

Edit the AWS profile in `~/.aws/config`. Add the `credential_process` line;
the `azure_*` keys can stay for now (awzars ignores them, and the awzars TUI
keeps them when it saves the file):

```ini
[profile work]
credential_process = /usr/local/bin/awzars credential-process --profile work
region = eu-west-1
azure_tenant_id = 00000000-0000-0000-0000-000000000000
azure_app_id_uri = https://signin.aws.amazon.com/saml
azure_default_role_arn = arn:aws:iam::123456789012:role/Developer
```

Then remove the `[work]` section that aws-azure-login wrote to
`~/.aws/credentials` (or move the file aside). The AWS CLI prefers static keys
in the credentials file over `credential_process`, so as long as that section
exists it keeps using the old keys and never calls awzars.

## 5. Chained roles

If you used aws-azure-login for one role and `source_profile` profiles for the
rest, nothing changes for those: they keep pointing at `work`, and the AWS CLI
now gets the source credentials from awzars.

```ini
[profile work-admin]
source_profile = work
role_arn = arn:aws:iam::123456789012:role/Admin
```

If you switched SAML roles with aws-azure-login by re-running it with a
different role, create one awzars profile per role instead (`work`, `prod`,
...), each with its own `role_arn` and its own `credential_process` line.

## 6. Check

```bash
aws configure list --profile work          # access_key TYPE should be custom-process
aws sts get-caller-identity --profile work # shows the assumed-role ARN
```

If the type still says `shared-credentials-file`, step 4's credentials-file
section is still there.

## Command equivalents

| aws-azure-login | awzars |
|---|---|
| `aws-azure-login --configure --profile work` | `awzars --profile work configure` |
| `aws-azure-login --profile work` | `awzars --profile work login` (prints credentials; nothing is written to `~/.aws/credentials`) |
| `aws-azure-login --no-prompt --profile work` | Not needed with `credential_process`; for a manual refresh, `awzars --profile work login --headless --remember-me` |
| `aws-azure-login --all-profiles` | No equivalent; each AWS profile refreshes when it is used |
| `aws-azure-login --mode gui` / `--mode debug` | Default behaviour: the sign-in always uses a browser window |
| `--no-sandbox` | `--no-sandbox` on `login` or `credential-process`, or `no_sandbox = true` in the profile |
| Delete the cached credentials | `awzars --profile work clear-cache` (keeps the browser session) or `awzars --profile work delete-profile` (removes everything awzars stores for it) |

## Roll back

1. In `~/.aws/config`, remove the `credential_process` line from the AWS
   profile. The `azure_*` keys are still there if you kept them.
2. Run `aws-azure-login --profile work` to write fresh credentials to the
   credentials file.
3. Optionally remove awzars's data for the profile:
   `awzars --profile work delete-profile`. It does not change
   `~/.aws/config`; it lists AWS profiles that still point at the deleted
   awzars profile.
