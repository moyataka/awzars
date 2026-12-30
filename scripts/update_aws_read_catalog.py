#!/usr/bin/env python3
"""Generate a pinned API catalog from AWS's public authorization reference.

No AWS account or credentials are used. Missing classifications or mappings,
mutating permissions, credential retrieval and known stateful reads fail closed.

The exclusions are a reviewed best-effort filter, not a guarantee: AWS reads
whose responses can carry secrets are excluded when they are known. Each
read-only target still lists the operations it allows (`aws_read_operations`).

The catalog is written as two files. FILE (`catalog.json`) holds what the
binary embeds: the approved operations, their services and the snapshot
metadata. The sibling `FILE-excluded` (`catalog-excluded.json`) lists every
excluded operation with its reason; it is kept for review and refiltering
only and is never compiled in.

`--refilter FILE` applies the current rules to a pinned catalog without
network access and rewrites both files. `--check FILE` fails when either file
differs from that result, so CI can prove the committed catalog matches the
rules in this script.
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import pathlib
import re
import urllib.request


SOURCE = "https://servicereference.us-east-1.amazonaws.com/v1/"
PROPERTIES = ("IsWrite", "IsPermissionManagement", "IsTaggingOnly")
SENSITIVE = re.compile(
    r"credential|password|secretvalue|accesskey|token|apikey|authcode|"
    r"clientsecret|privatekey|signingcertificate|streamkey|signed.*url|sessionurl|"
    r"upload.*url|presign|unlockcode|iceserver|computeaccess|instanceaccess|"
    r"jobdetails|sampleconfiguration|parametersfor(export|import)|parameterhistory",
    re.IGNORECASE,
)
EXCLUDED_ACTIONS = {
    "sqs:ReceiveMessage",  # Changes visibility and delivery counts.
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "lightsail:GetInstanceAccessDetails",
    "cognito-identity:GetOpenIdToken",
    "cognito-identity:GetOpenIdTokenForDeveloperIdentity",
    "cognito-idp:GetTokensFromRefreshToken",
    "codeartifact:GetAuthorizationToken",
    "eks:AccessKubernetesApi",
    "ec2:DescribeVpnConnections",  # Includes VPN pre-shared keys.
    "glue:GetConnection",
    "glue:GetConnections",
    "cognito-idp:DescribeUserPoolClient",
    "gamelift:GetPlayerConnectionDetails",
    "appfabric:GetAppAuthorization",
    "s3:GetDataAccess",  # Returns temporary credentials, including write grants.
    "states:GetActivityTask",  # Assigns work and returns a task token.
    "wisdom:GetNextMessage",  # Conversational execution, not stored-data inspection.
    "cassandra:Select",  # Table-data read, also mapped to Keyspaces metadata calls.
}
# Reads whose responses are known to carry credentials, keys, plaintext
# configuration values or raw data beyond what the operation name suggests,
# each with the IAM action that grants it. Any operation that needs one of
# these actions is excluded too, because the session policy would allow the
# secret-returning API through the same action.
EXCLUDED_OPERATIONS = {
    "amplify/GetApp": "amplify:GetApp",
    "amplify/GetBranch": "amplify:GetBranch",
    "amplify/ListApps": "amplify:ListApps",
    "amplify/ListBranches": "amplify:ListBranches",
    # AppConfig reads return the plaintext configuration.
    "appconfig/GetConfiguration": "appconfig:GetConfiguration",
    "appconfig/GetHostedConfigurationVersion": "appconfig:GetHostedConfigurationVersion",
    "appconfigdata/GetLatestConfiguration": "appconfig:GetLatestConfiguration",
    "apprunner/DescribeService": "apprunner:DescribeService",
    "autoscaling/DescribeLaunchConfigurations": "autoscaling:DescribeLaunchConfigurations",  # EC2 user data.
    "batch/DescribeJobDefinitions": "batch:DescribeJobDefinitions",
    "batch/DescribeJobs": "batch:DescribeJobs",  # Container environment variables.
    "chime-sdk-meetings/GetAttendee": "chime:GetAttendee",
    "chime-sdk-meetings/ListAttendees": "chime:ListAttendees",
    "cloudformation/GetTemplate": "cloudformation:GetTemplate",  # Template bodies can hold secrets.
    "codebuild/BatchGetBuildBatches": "codebuild:BatchGetBuildBatches",  # Build environment variables.
    "codebuild/BatchGetBuilds": "codebuild:BatchGetBuilds",  # Build environment variables.
    "codebuild/BatchGetProjects": "codebuild:BatchGetProjects",
    "codepipeline/GetJobDetails": "codepipeline:GetJobDetails",
    "codepipeline/GetThirdPartyJobDetails": "codepipeline:GetThirdPartyJobDetails",
    "cognito-idp/DescribeIdentityProvider": "cognito-idp:DescribeIdentityProvider",
    "datazone/GetConnection": "datazone:GetConnection",
    "directconnect/DescribeVirtualInterfaces": "directconnect:DescribeVirtualInterfaces",
    "ebs/GetSnapshotBlock": "ebs:GetSnapshotBlock",
    "ec2/DescribeInstanceAttribute": "ec2:DescribeInstanceAttribute",
    "ec2/DescribeLaunchTemplateVersions": "ec2:DescribeLaunchTemplateVersions",  # EC2 user data.
    "ec2/DescribeSpotFleetRequests": "ec2:DescribeSpotFleetRequests",  # EC2 user data.
    "ec2/DescribeSpotInstanceRequests": "ec2:DescribeSpotInstanceRequests",  # EC2 user data.
    "ec2/GetConsoleOutput": "ec2:GetConsoleOutput",
    "ec2/GetLaunchTemplateData": "ec2:GetLaunchTemplateData",  # EC2 user data.
    "ec2/GetVpnConnectionDeviceSampleConfiguration": "ec2:GetVpnConnectionDeviceSampleConfiguration",
    "ecs/DescribeTaskDefinition": "ecs:DescribeTaskDefinition",
    "ecs/DescribeTasks": "ecs:DescribeTasks",  # Container override environment variables.
    "emr-serverless/GetDashboardForJobRun": "emr-serverless:GetDashboardForJobRun",
    "emr/ListBootstrapActions": "elasticmapreduce:ListBootstrapActions",  # Bootstrap script arguments.
    "gamelift/GetComputeAccess": "gamelift:GetComputeAccess",
    "gamelift/GetInstanceAccess": "gamelift:GetInstanceAccess",
    "kinesis-video-signaling/GetIceServerConfig": "kinesisvideo:GetIceServerConfig",
    "lambda/GetFunction": "lambda:GetFunction",
    "lambda/GetFunctionConfiguration": "lambda:GetFunctionConfiguration",
    "lambda/GetLayerVersion": "lambda:GetLayerVersion",  # Layer code download link.
    "lambda/GetLayerVersionByArn": "lambda:GetLayerVersion",  # Layer code download link.
    "lambda/ListFunctions": "lambda:ListFunctions",
    "lambda/ListVersionsByFunction": "lambda:ListVersionsByFunction",
    "location/DescribeKey": "geo:DescribeKey",
    "managedblockchain/GetAccessor": "managedblockchain:GetAccessor",
    "mediapackage/DescribeChannel": "mediapackage:DescribeChannel",
    "mediapackage/ListChannels": "mediapackage:ListChannels",
    "payment-cryptography/GetParametersForExport": "payment-cryptography:GetParametersForExport",
    "payment-cryptography/GetParametersForImport": "payment-cryptography:GetParametersForImport",
    # SageMaker job descriptions return the container environment variables.
    "sagemaker/DescribeProcessingJob": "sagemaker:DescribeProcessingJob",
    "sagemaker/DescribeTrainingJob": "sagemaker:DescribeTrainingJob",
    "sagemaker/DescribeTransformJob": "sagemaker:DescribeTransformJob",
    "snowball/GetJobManifest": "snowball:GetJobManifest",
    "snowball/GetJobUnlockCode": "snowball:GetJobUnlockCode",
    "ssm/GetCommandInvocation": "ssm:GetCommandInvocation",
    "ssm/GetParameterHistory": "ssm:GetParameterHistory",
    "ssm/ListCommandInvocations": "ssm:ListCommandInvocations",
}
# AWS lists this operation without AuthorizedActions. Deny both names and
# require review if AWS publishes a mapping or drops the operation.
UNMAPPED_SECRET_READS = {
    "elasticbeanstalk/DescribeConfigurationSettings": "elasticbeanstalk:DescribeConfigurationSettings",
}
SECRET_READ_ACTIONS = set(EXCLUDED_OPERATIONS.values()) | set(UNMAPPED_SECRET_READS.values())
# Optional permissions that AWS lists for an operation but that unlock more
# than the plain read. They are never granted.
DROPPED_ACTIONS = {
    "logs:Unmask",  # Reveals values hidden by log data protection.
}
# Names alone never grant access: these families also require every IAM mapping
# to have explicit non-mutating annotations. Other families need individual review.
READ_FAMILIES = (
    "Get", "List", "Describe", "BatchGet", "BatchDescribe", "Search", "Lookup",
    "Query", "Scan", "Head", "AdminGet", "AdminList",
)
REVIEWED_OPERATIONS = {
    "dynamodb/TransactGetItems", "logs/FilterLogEvents",
    "rds/DownloadDBLogFilePortion", "config/SelectResourceConfig",
    "config/SelectAggregateResourceConfig",
}
GLOBAL_SERVICES = {
    "account", "budgets", "ce", "cloudfront", "health", "iam", "networkmanager",
    "organizations", "route53", "route53domains", "savingsplans", "shield",
    "support", "support-app", "supportapp", "taxsettings", "waf",
}


def download(url):
    if not url.startswith(SOURCE):
        raise ValueError("Unexpected service reference URL")
    with urllib.request.urlopen(url, timeout=30) as response:
        encoded = response.read(8 * 1024 * 1024 + 1)
    if len(encoded) > 8 * 1024 * 1024:
        raise ValueError("Service reference exceeds the input limit")
    return json.loads(encoded), hashlib.sha256(encoded).hexdigest()


def exclusion(action, document):
    properties = document.get("Annotations", {}).get("Properties", {})
    if not all(properties.get(name) is False for name in PROPERTIES):
        return "mutating_or_unclassified_permission"
    if action in EXCLUDED_ACTIONS or SENSITIVE.search(action):
        return "credentials_secrets_or_stateful_read"
    return None


def operation_exclusion(identifier, permissions):
    name = identifier.split("/", 1)[1]
    if identifier in EXCLUDED_OPERATIONS or identifier in UNMAPPED_SECRET_READS or SENSITIVE.search(name) or any(
        action in EXCLUDED_ACTIONS or action in SECRET_READ_ACTIONS or SENSITIVE.search(action)
        for action in permissions
    ):
        return "credentials_secrets_or_stateful_read"
    if not name.startswith(READ_FAMILIES) and identifier not in REVIEWED_OPERATIONS:
        return "operation_family_requires_review"
    if not identifier.startswith("s3/") and any(
        action.startswith("s3-object-lambda:") for action in permissions
    ):
        return "invokes_customer_code"
    return None


def build_catalog(references, retrieved):
    missing_exclusions = set(EXCLUDED_OPERATIONS) | set(UNMAPPED_SECRET_READS)
    actions = {
        service + ":" + action["Name"]: action
        for service, document in references.items()
        for action in document.get("Actions", [])
    }
    operations = {}
    excluded = {}
    for service, document in sorted(references.items()):
        for operation in document.get("Operations", []):
            name = operation["Name"]
            authorized = operation.get("AuthorizedActions", [])
            required = sorted({item["Service"] + ":" + item["Name"] for item in authorized})
            reason = "missing_permission_mapping" if not required else None
            for permission in required:
                reason = reason or (
                    exclusion(permission, actions[permission])
                    if permission in actions else "missing_permission_classification"
                )
            for sdk in operation.get("SDK", []):
                if sdk.get("Package") != "Boto3":
                    continue
                sdk_service = sdk["Name"]
                method = sdk["Method"].replace("_", "-")
                identifier = sdk_service + "/" + name
                if identifier in EXCLUDED_OPERATIONS:
                    expected = EXCLUDED_OPERATIONS[identifier]
                    if expected not in required:
                        raise ValueError(
                            f"{identifier}: expected {expected} in AuthorizedActions, got {required}"
                        )
                if identifier in UNMAPPED_SECRET_READS and required:
                    raise ValueError(f"{identifier}: review newly published AuthorizedActions {required}")
                missing_exclusions.discard(identifier)
                operation_reason = reason or operation_exclusion(identifier, required)
                if not (re.fullmatch(r"[a-z][a-z0-9-]{0,63}", sdk_service)
                        and re.fullmatch(r"[A-Z][A-Za-z0-9]{0,127}", name)
                        and re.fullmatch(r"[a-z][a-z0-9-]{0,127}", method)
                        and all(re.fullmatch(r"[a-z0-9-]+:[A-Za-z0-9]+", value) for value in required)):
                    excluded[identifier] = "unsupported_api_identifier"
                    operations.pop(identifier, None)
                    continue
                if operation_reason:
                    excluded[identifier] = operation_reason
                    operations.pop(identifier, None)
                    continue
                if identifier in excluded:
                    continue
                entry = {
                    "service": sdk_service,
                    "operation": name,
                    "command": method,
                    # Ordinary S3 reads must never authorize Lambda-backed access points.
                    "actions": [action for action in required if not action.startswith("s3-object-lambda:")]
                    if sdk_service == "s3" else required,
                    "global": sdk_service in GLOBAL_SERVICES or service in GLOBAL_SERVICES,
                }
                if identifier in operations and operations[identifier] != entry:
                    raise ValueError("Conflicting API-to-permission mappings: " + identifier)
                operations[identifier] = entry
    if missing_exclusions:
        raise ValueError("Excluded operations missing from AWS reference: "
                         + ", ".join(sorted(missing_exclusions)))
    return refilter({
        "version": 1,
        "source": SOURCE + "service-list.json",
        "retrieved_at": retrieved,
        "reference_services": len(references),
        "services": [],
        "operations": operations,
        "excluded": excluded,
    })


def excluded_path(path):
    """The review-only exclusion list kept next to the catalog at `path`."""
    return path.with_name(path.stem + "-excluded" + path.suffix)


def load(text, excluded_text=None):
    """Read a pinned catalog and its exclusion list.

    `excluded_text` is the content of the `-excluded` file. A catalog written
    before the split carries `excluded` inline and is read without one.
    `excluded` is stored as one {"operation", "reason"} object per line, so no
    operation name sits where secret scanners expect a credential key; in
    memory it maps each operation to its reason."""
    catalog = json.loads(text)
    if excluded_text is not None:
        if "excluded" in catalog:
            raise ValueError("Exclusions are present in both the catalog and its -excluded file")
        catalog["excluded"] = json.loads(excluded_text)["excluded"]
    catalog.setdefault("excluded", {})
    if isinstance(catalog.get("excluded"), list):
        catalog["excluded"] = {item["operation"]: item["reason"] for item in catalog["excluded"]}
    return catalog


def refilter(catalog):
    """Apply the current exclusion rules to a built or pinned catalog.

    Entries only ever move from `operations` to `excluded`; nothing is added.
    """
    operations = {}
    excluded = dict(catalog["excluded"])
    for identifier, entry in catalog["operations"].items():
        actions = [action for action in entry["actions"] if action not in DROPPED_ACTIONS]
        reason = "missing_permission_mapping" if not actions else None
        reason = reason or operation_exclusion(identifier, actions)
        if reason:
            excluded[identifier] = reason
            continue
        operations[identifier] = dict(entry, actions=actions)
    return dict(
        {key: value for key, value in catalog.items() if key != "source_sha256"},
        services=sorted({value["service"] for value in operations.values()}),
        operations=dict(sorted(operations.items())),
        excluded=dict(sorted(excluded.items())),
    )


def encode(catalog):
    """Serialize a catalog as the pair (embedded catalog, exclusion list).

    Only the first is compiled into the binary; `excluded` goes to the second."""
    embedded = {key: value for key, value in catalog.items() if key != "excluded"}
    return encode_document(embedded), encode_document({"excluded": catalog.get("excluded", {})})


def encode_document(catalog):
    """Serialize with one operation or exclusion per line, so a change to any
    single entry shows up as a one-line diff."""
    compact = {"sort_keys": True, "separators": (",", ":")}
    parts = []
    for key in sorted(catalog):
        value = catalog[key]
        if key == "excluded" and value:
            body = ",\n".join(
                json.dumps({"operation": name, "reason": reason}, **compact)
                for name, reason in sorted(value.items())
            )
            parts.append(json.dumps(key) + ":[\n" + body + "\n]")
        elif key == "operations" and value:
            body = ",\n".join(
                json.dumps(name) + ":" + json.dumps(item, **compact)
                for name, item in sorted(value.items())
            )
            parts.append(json.dumps(key) + ":{\n" + body + "\n}")
        else:
            parts.append(json.dumps(key) + ":" + json.dumps(value, **compact))
    return "{\n" + ",\n".join(parts) + "\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=pathlib.Path,
                      help="download and write a new catalog and its -excluded file")
    mode.add_argument("--refilter", type=pathlib.Path,
                      help="apply current rules to a pinned catalog and its -excluded file in place")
    mode.add_argument("--check", type=pathlib.Path,
                      help="fail if a pinned catalog or its -excluded file differs from --refilter")
    arguments = parser.parse_args()
    pinned = arguments.refilter or arguments.check
    if pinned:
        excluded_file = excluded_path(pinned)
        current = (pinned.read_text(), excluded_file.read_text() if excluded_file.exists() else None)
        expected = encode(refilter(load(*current)))
        if arguments.check:
            for path, have, want in zip((pinned, excluded_file), current, expected):
                if have != want:
                    raise SystemExit(f"{path} does not match the current rules; run --refilter and review the diff")
            checked = load(*current)
            print(json.dumps({
                "checked": [str(pinned), str(excluded_file)],
                "read_operations": len(checked["operations"]),
                "excluded_operations": len(checked["excluded"]),
            }))
            return
        pinned.write_text(expected[0])
        excluded_file.write_text(expected[1])
        written = load(*expected)
        print(json.dumps({
            "read_operations": len(written["operations"]),
            "excluded_operations": len(written["excluded"]),
        }))
        return
    inventory, _ = download(SOURCE + "service-list.json")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        fetched = list(executor.map(lambda item: download(item["url"]), inventory))
    references = {item["service"]: document for item, (document, _) in zip(inventory, fetched)}
    catalog = build_catalog(references, datetime.datetime.now(datetime.timezone.utc).isoformat())
    encoded, encoded_excluded = encode(catalog)
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(encoded)
    excluded_path(arguments.output).write_text(encoded_excluded)
    print(json.dumps({
        "reference_services": len(references),
        "supported_sdk_services": len(catalog["services"]),
        "read_operations": len(catalog["operations"]),
        "excluded_operations": len(catalog["excluded"]),
        "bytes": len(encoded),
        "excluded_bytes": len(encoded_excluded),
    }))


if __name__ == "__main__":
    main()
