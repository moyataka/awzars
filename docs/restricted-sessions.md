# Restricted sessions

awzars can issue AWS sessions that have fewer permissions than the role they
come from. There are two mechanisms:

| Need | Command | Section |
|---|---|---|
| A one-off session limited by your own IAM policy file | `login --session-policy FILE` | [Session policy on a login](#session-policy-on-a-login) |
| Fixed, reviewed read access for a consumer such as an MCP server | `read-only --target T --capability C` | [Approved read sessions](#approved-read-sessions) |
| See which AWS reads `aws-read` supports, without signing in | `read-catalog` | [Discover supported AWS reads](#discover-supported-aws-reads) |
| Let a local MCP client get approved read sessions while normal access stays locked | `set-mcp-access`, `enroll-mcp`, `revoke-mcp` | [MCP clients](#mcp-clients) |

A session policy can only remove permissions. The existing role must already
allow whatever the restricted session is meant to do.

## Session policy on a login

`login --session-policy FILE` passes an inline JSON session policy to the
existing `AssumeRoleWithSAML` call. No new role and no second `AssumeRole` call
are needed for a role reached directly through SAML. The profile's password
lock and AI-consent gate still apply.

```text
Azure sign-in --> SAML assertion + session policy --> AWS STS
                                                       |
                                                       v
                                            request-only credentials
```

These logins always authenticate afresh. They may reuse remembered browser
cookies, and they never read or replace the profile's stored AWS credentials.
The selected role is not saved. The policy file is read once before
authentication; a missing, malformed or oversized file fails instead of
falling back to normal access. The limit is 2,048 characters, including
whitespace. AWS validates IAM policy semantics; awzars checks JSON structure and
STS input limits, and does not certify that an arbitrary policy is read-only.

Example policies in [`examples/session-policies/`](../examples/session-policies/):

- [`s3-list-buckets.json`](../examples/session-policies/s3-list-buckets.json)
  allows `s3:ListAllMyBuckets` and explicitly denies all other actions. The
  explicit denies also cover grants that resource policies could otherwise
  give directly to a session. See
  [AWS session policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session).
- [`ec2-describe-instances.json`](../examples/session-policies/ec2-describe-instances.json)
  for roles that permit `ec2:DescribeInstances`.
- [`eks-describe-cluster.json`](../examples/session-policies/eks-describe-cluster.json)
  and [`deny-all.json`](../examples/session-policies/deny-all.json), used by the
  verifiers below.

From the repository root, request a 15-minute session with masked output:

```bash
awzars --profile work login \
  --session-policy examples/session-policies/s3-list-buckets.json \
  --session-duration 900
```

`login --session-policy FILE --credential-process` prints the standard
credential JSON for a consumer that captures stdout. The standalone
`credential-process` command has no policy option and keeps its normal
behaviour. There is no lock exception in this feature, and a session policy
file must not be treated as proof of read-only access.

Use the credentials returned by that invocation for the restricted requests.
`aws --profile work ...` afterwards still uses the normal credentials of that
AWS profile.

### Verify enforcement with the S3 script

[`examples/verify-restricted-session.fish`](../examples/verify-restricted-session.fish)
needs Fish, `aws` and `jq`. It takes the awzars binary, an existing awzars
profile and a region:

```fish
fish examples/verify-restricted-session.fish (command -s awzars) work ap-southeast-1
```

If your working AWS CLI profile uses `source_profile` and `role_arn`, it
assumes another role after signing in through awzars. Pass that final role ARN
as the fourth argument, with the source awzars profile as the second:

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

In this mode the script gets normal source credentials through the existing
lock and applies each policy to the final `AssumeRole` request. The source role
must already be allowed to assume that role. Applying the S3-only policy to the
source role would prevent `AssumeRole`, and testing that source role directly
may fail even when the final role can list buckets. This mode verifies session
policies on the final role; it does not exercise the SAML policy option. It
supports one additional role hop with no extra MFA, external ID or session-tag
parameters.

The script signs in headlessly with the profile's remembered browser session,
so it runs from a terminal without a display. A missing or expired session
needs a fresh interactive sign-in where a browser is available; headless mode
does not bypass Entra ID authentication or MFA.

It creates two restricted sessions and keeps their credentials apart in its
process. In the additional-role mode, normal source credentials may come from
awzars's cache. It runs `aws s3 ls` with the S3 bucket-listing policy, then the
same command with the deny-all policy. Success means the first request
succeeded and the second returned `AccessDenied` for `ListBuckets`; an empty
bucket list counts as a successful read. Login failures, expired credentials
and other errors fail the check instead of counting as the expected denial. The
script prints neither credentials nor bucket names and makes no write requests.
It demonstrates session-policy enforcement for bucket listing; it does not
verify write rejection or every AWS service. If the role cannot list buckets,
the first check fails: a session policy cannot add permissions the role lacks.

## Approved read sessions

`read-only` builds the policy itself, from fixed capabilities or from a pinned
catalog of AWS operations. The caller supplies a target alias, a capability and,
for `aws-read`, an approved `service/ApiOperation`. It cannot supply policy
JSON, a role ARN, a region or a session duration.

Configure the allowed targets in the source profile, using an existing workload
role that the source role can already assume (field reference:
[configuration](configuration.md#read_only)):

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

Stdout is standard credential-process JSON with live temporary keys. Capture it
privately; do not log it or return it to an agent. When stdout is a terminal,
`read-only` refuses unless `--show-secrets` is given. Sessions are named
`awzars-read-only.<target>`, with `.<client>` added for MCP clients, so
CloudTrail shows which target and client each one served. Without `--client`,
the profile's password and AI gates apply.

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
existing source cache and refresh flow, except with `--client`, which uses only
the stored source credentials and never starts a sign-in. Final credentials
never enter that cache. A failure returns an error, never unrestricted
credentials. The final STS client uses the explicit source credentials and
the awzars profile's [STS settings](configuration.md#sts-endpoint). It ignores
environment and shared AWS configuration overrides. An explicit endpoint
changes where AWS issues the session and records the event in CloudTrail.
The target still determines which regional resources the session can access.

| Capability | AWS permission and scope |
|---|---|
| `s3-list-buckets` | `s3:ListAllMyBuckets`; account-wide bucket metadata, no object reads |
| `ec2-describe-instances` | `ec2:DescribeInstances`; all instances in the configured region |
| `eks-describe-cluster` | `eks:DescribeCluster`; clusters in the final role's account and configured region |
| `aws-read` | The IAM actions mapped to one approved `--aws-operation` that the target lists in `aws_read_operations`, optionally limited by `aws_read_resources`. Requires explicit target and client opt-in. |

Policies explicitly deny other actions, resources outside the EKS cluster
pattern or a target's `aws_read_resources`, and other regions for regional
capabilities. They must fit the STS 2,048-character limit; issuance fails if a
policy is longer.

Limits:

- One existing role hop in the commercial `aws` partition, without extra MFA,
  external ID or session-tag arguments. It does not make a source role able to
  assume itself.
- Removing a capability from the configuration stops new issuance; sessions
  already issued stay valid until their AWS expiry.
- `GetCallerIdentity` and Kubernetes authentication are not blocked, even by a
  deny-all IAM policy; see [EKS](#eks-and-kubernetes).

### Discover supported AWS reads

`read-catalog` inspects the pinned catalog without signing in, reading profile
secrets or contacting AWS:

```bash
awzars read-catalog
awzars read-catalog --service dynamodb
awzars read-catalog --aws-operation dynamodb/Query
```

Service results are paginated; pass the returned `next_offset` to `--offset`
for the next page. Operation details include the AWS CLI command and the mapped
IAM actions.

The catalog covers 7,754 operations in 399 AWS SDK service interfaces,
including DynamoDB data reads and Personalize recommendations. That count
describes generated coverage, not a live test or a separate security review of
every API. `aws-read` never issues one session with every catalog action.
Unknown capabilities and operations fail closed; editing the configuration
cannot add arbitrary IAM actions. See the
[catalog and consumer contract](aws-read-catalog.md) for exclusions, policy
granularity, CLI behaviour and setup.

To allow catalog reads on a target:

1. Add `"aws-read"` to its `capabilities`.
2. List the allowed operations in `aws_read_operations`, and optionally the
   allowed resource ARNs in `aws_read_resources`.
3. Enroll the client with `--capability aws-read`. Existing registrations do
   not gain the capability automatically, and changing target settings
   requires enrolling again.

Each credential request then includes
`--capability aws-read --aws-operation dynamodb/Query`.

The resulting session is bounded by IAM actions, and one action can cover
several API operations. The consumer must enforce the exact requested
operation and any stricter account or resource limits. See
[policy and account limits](aws-read-catalog.md#policy-and-account-limits),
including the conditioned KMS permission used for encrypted S3 object reads.

## MCP clients

The MCP server runs separately, on the same machine and OS account. awzars runs
only for registration and for each credential request; there is no service to
keep running.

### Enable MCP access for a profile

Profiles are not eligible by default, including profiles with existing file
enrollments. After configuring the target, enable eligibility from your own
terminal:

```sh
awzars --config-dir /absolute/awzars-config --profile work \
  set-mcp-access --enabled true
```

This saves `mcp_readonly_accessible = true` under `[profiles.work]`. Missing or
`false` denies MCP registration and issuance. Enabling it registers no client.
The command asks for the current password, or for an explicit `yes` when the
profile has no password; it never creates a normal unlock.

### Register a client

Run the MCP server's one-off registration step in your terminal. The awzars
subprocess it runs is shown below. The MCP server must capture the secret
output, so **do not run this command with stdout connected to your terminal**:

```text
awzars --config-dir /absolute/awzars-config --profile work enroll-mcp
       --client incident-agent --target workload
       --capability s3-list-buckets --capability eks-describe-cluster
       --secret-stdout
```

The MCP server passes its terminal stdin through and captures stdout privately.
awzars prompts on `/dev/tty`, saves only the verifier and the scoped grant, then
prints a 43-character secret and a newline. `--secret-stdout` refuses a
terminal or a regular file as stdout; it needs a pipe or socket. The MCP server
saves the secret in its own OS keyring entry. The profile password never passes
through the MCP server. If keyring storage or output delivery fails, setup is
incomplete: revoke and register again. There is no secret export, no automatic
replacement and no secret-file fallback. The older `--secret-file` option is
still available and cannot be combined with `--secret-stdout`.

Grants are signed with a per-profile enrollment key kept in the OS keychain.
If that key cannot be used (the item is unreadable, was written by a newer
awzars, or belongs to another config file), `enroll-mcp` says which and what
to do. `awzars delete-profile` resets the key, but it also deletes the profile,
its saved credentials and browser session, and every MCP grant.
`read-only --client` only reports the generic authentication failure.

```text
Human setup -> awzars: save grant -> private secret -> MCP keyring
Each read   -> MCP: fetch secret -> awzars: check flag + grant
                                      | final 15-minute AWS session
Agent       <- read results     <- MCP: use session, then discard
```

For each read, the MCP server reads the secret, runs
`read-only --client incident-agent --target workload --capability eks-describe-cluster`,
writes the secret to stdin followed by EOF, and captures the credential JSON. It
keeps no secret or session cache between requests. The same registration works
across MCP restarts and terminals, with no per-read password or approval
prompt. awzars uses the profile's stored source credentials and never starts a
sign-in for a client read. When they have expired, reads fail until you run
`awzars --profile work login` in a terminal.

awzars checks eligibility and scope before using source credentials, and checks
the saved authorization again right before printing credentials. Failed
authorization exits with code 12, prints no credentials and never falls back to
unrestricted access. Output is capped at 16 KiB. `read-only --client` and
`enroll-mcp` turn logging off. Every `read-only` call and `enroll-mcp` set the
core-file size limit to zero. On Linux they also mark the process
non-dumpable (`PR_SET_DUMPABLE`); on macOS only the core-file limit is set.

### Pause and revoke

Pause issuance without deleting registrations:

```sh
awzars --profile work set-mcp-access --enabled false
```

Revoke one registration:

```sh
awzars --profile work revoke-mcp --client incident-agent
```

Use the same `--config-dir` for every command if you use a custom directory.
Disabling the flag keeps grants, and re-enabling it can restore the ones still
valid. Revocation removes the grant; the MCP server removes its keyring entry
when it deregisters. A registration stays valid until it is revoked or a bound
source, password or target setting changes. A grant that was edited by hand
into a malformed state still loads, but that client is refused until it is
revoked and enrolled again. `awzars lock` affects only normal
access. Changes seen at the final authorization check stop delivery, but AWS
sessions already issued keep their 15-minute expiry.

Both commands change only `config.toml`: pausing removes
`mcp_readonly_accessible = true` from the profile, and revoking deletes the
client's grant entry. Issuance stays stopped only while the file is left that
way. The enrollment key that signs grants stays in the OS keychain, so anyone
who can edit `config.toml` as your OS user can undo either change. Adding
`mcp_readonly_accessible = true` back, or putting back a saved copy of a revoked
grant, makes that grant verify again without a new enrollment, and a client
that still has its secret can get sessions again.

To end a profile's grants so that no edit can bring them back, remove its
enrollment key. `awzars delete-profile` does this, but it also deletes the
profile, its saved credentials and browser session, and every MCP grant. To
keep the profile, delete just its enrollment key. This invalidates **all
clients on that profile**, including restored grants. It does not cancel
sessions already issued. Run the command for your OS as the user who enrolled
the clients. Replace `work` with the exact awzars profile name.

On macOS, delete the generic password by service and account.

```sh
security delete-generic-password -s awzars -a 'work:mcp_binding_key'
```

On Linux, [unlock the keyring](headless-keyring.md) first. The Secret Service
backend uses the attributes `service`, `username` and `target`. The
`secret-tool` command (from `libsecret-tools` on Debian and Ubuntu) clears
all matching unlocked items.

```sh
secret-tool clear service awzars username 'work:mcp_binding_key' target default
```

Check that deletion succeeded before relying on it. Revoke and enroll again
each client you still want. The next `enroll-mcp` creates a new key.

### Limits of the MCP model

- Any process that obtains the secret can act as that client.
- Same-account keyring storage does not isolate applications from each other;
  the OS keyring policy and the agent's tool restrictions still matter.
- awzars's side is tested offline. MCP integration and deployment
  verification belong to the separate consumer project.
- Deny the agent itself direct access to these commands; see
  [hardening against AI agents](../README.md#hardening-against-ai-agents-in-the-same-shell).

## Integration boundary: a separate read-only MCP project

The agent-facing MCP server is a separate project. awzars provides
authentication and session-policy support; this repository does not implement
the MCP server. awzars owns the mapping from AWS operation to policy; the MCP
server owns its tools and its Kubernetes operation allowlist. The MCP server
must expose only approved read operations for incident inspection and logs,
validate their parameters and targets, and reject writes, execution,
unreviewed operations and credential export. It must not offer an unrestricted
shell or an arbitrary AWS or kubectl command tool.

```text
agent --> separate MCP: approved read tools --> AWS / Kubernetes APIs
                 ^                              ^
                 | private credentials          | AWS policy enforcement
              awzars --> final role session + restrictive AWS policy
```

For chained AWS profiles the policy belongs on the final `AssumeRole` call.
`read-only` owns that hop and returns only the final session. The generic
`login --session-policy` option applies to the SAML exchange instead. No new
IAM role is needed when the existing role chain already permits the
assumption.

Normal awzars password and AI gates stay in force. Only an authenticated,
authorized MCP grant qualifies for the approved read-session exception; the
generic `--session-policy` option never does. Complete AWS and Kubernetes
coverage and enforcement remain work for the MCP project.

## EKS and Kubernetes

AWS session policies restrict the EKS management APIs. They do not make
Kubernetes access read-only. In a live check, `DescribeCluster` was allowed
under its allow policy and denied under deny-all, while both sessions
authenticated to Kubernetes and were authorized to list pods, create pods,
patch deployments, delete pods and execute in pods. Only authorization reviews
were run; no workload writes were attempted. S3 bucket listing showed the
expected allow-versus-deny behaviour.

The MCP server therefore has to enforce approved Kubernetes reads itself. The
underlying Kubernetes identity may still be able to write. Credentials,
authentication tokens and other direct access must stay out of the agent's
reach; an agent with the same unrestricted OS access can bypass a local MCP
command filter. This is a requirement on the MCP project's execution boundary,
not something an AWS session policy provides.

### Verify EKS management and Kubernetes permissions separately

[`examples/verify-eks-session.fish`](../examples/verify-eks-session.fish) uses
the same source profile and existing target role, plus a cluster and an
optional namespace:

```fish
fish examples/verify-eks-session.fish (command -s awzars) work ap-southeast-1 \
  arn:aws:iam::123456789012:role/ExistingWorkloadRole example-cluster default
```

It needs Fish, the AWS CLI, `jq`, and `kubectl` with `create --raw` and AWS exec
credential support. Identity checks call the `SelfSubjectReview` API directly,
so older clients without `auth whoami` work. The cluster must be reachable and
expose `authentication.k8s.io/v1` identity reviews; an unavailable API makes
the result inconclusive. The namespace defaults to `default`. The awzars
password and AI gates still apply; run it from an authorized terminal.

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

The script first checks that `DescribeCluster` succeeds with the EKS
description policy and fails with the deny-all policy. It then checks
Kubernetes authentication with each session and asks whether it may list pods,
read pod logs, create pods, patch deployments, delete pods or execute in pods
in the namespace. These checks submit non-persistent `SelfSubjectAccessReview`
requests, the API behind `kubectl auth can-i`. They do not perform the
operations, read pod contents or logs, or change cluster resources.

AWS credentials stay in the verifier's process and its children. The AWS CLI
generates tokens for `kubectl`; the verifier never prints them. It uses a
private temporary kubeconfig with the cluster endpoint, certificate and
token command, removes it on exit, and leaves your normal kubeconfig alone.

| Exit | Meaning |
|---|---|
| `3` | Kubernetes reported write or exec permission under at least one restricted AWS session. These credentials do not enforce Kubernetes read-only access. No workload write was attempted. |
| `0` | Both sessions authenticated, and the sampled Kubernetes write permissions were denied. This does not show that every resource, namespace or operation is read-only. |
| `1` | A check failed or was inconclusive: authentication, connectivity, policy issuance or authorization-evaluation errors. |
| `2` | Invalid usage or missing dependencies. |

IAM session policies and Kubernetes authorization are separate. The deny-all
session can still authenticate through STS `GetCallerIdentity`, and EKS applies
the role's existing cluster permissions. See
[EKS authentication](https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html)
and [GetCallerIdentity permissions](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).

For an incident-observation agent, the intended result is pod listing and log
access allowed, with the sampled write and exec permissions denied. The
verifier reports existing permissions; it does not change them. If writes are
still allowed, do not give those credentials to the agent as read-only.
Kubernetes must authorize a separate read-only identity, or an isolated
executor must keep the credentials private and run only approved reads. Adding
a read-only grant to an identity that can already write does not remove its
existing permissions.

Run the verifier's offline regression tests with
`python3 tests/verify_eks_session.py`. They use mock executables and temporary
configuration, and do not touch AWS, a cluster or the real credential store.
