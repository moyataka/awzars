use crate::error::{AwzarsError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, str::FromStr, sync::LazyLock};

#[derive(Deserialize)]
struct Catalog {
    retrieved_at: String,
    reference_services: usize,
    services: Vec<String>,
    operations: BTreeMap<String, OperationDescription>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationDescription {
    service: String,
    operation: String,
    command: String,
    actions: Vec<String>,
    global: bool,
}

/// SHA-256 of `catalog.json`. A change to the catalog must change this line
/// too, so every edit to the allowlist shows up in review. Regenerate with
/// `scripts/update_aws_read_catalog.py`, check with its `--check` mode. The
/// exclusion list (`catalog-excluded.json`) is not compiled in; `--check`
/// covers it.
#[cfg(test)]
const CATALOG_SHA256: &str = "500c619e52f63e3e01b90bf1674e21feb168563e9b8c9fec7fe7597d8aa0f8dc";

static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    serde_json::from_str(include_str!("catalog.json")).expect("validated built-in AWS read catalog")
});

#[derive(Debug, Clone)]
pub struct ApprovedAwsOperation(&'static OperationDescription);

impl FromStr for ApprovedAwsOperation {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        CATALOG.operations.get(value).map(Self).ok_or_else(|| {
            "AWS operation is absent from the approved read catalog; writes, credential retrieval and unmapped operations are unavailable".into()
        })
    }
}

impl fmt::Display for ApprovedAwsOperation {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(output, "{}/{}", self.0.service, self.0.operation)
    }
}

impl ApprovedAwsOperation {
    pub(super) fn actions(&self) -> &[String] {
        &self.0.actions
    }

    pub(super) fn is_global(&self) -> bool {
        self.0.global
    }

    pub(super) fn requires_s3_decryption(&self) -> bool {
        self.0.service == "s3" && self.0.operation == "GetObject"
    }

    pub fn description(&self) -> &OperationDescription {
        self.0
    }
}

pub fn describe(
    operation: Option<&ApprovedAwsOperation>,
    service: Option<&str>,
    offset: usize,
) -> Result<serde_json::Value> {
    if let Some(operation) = operation {
        return Ok(serde_json::to_value(operation.description())?);
    }
    let catalog = &*CATALOG;
    let Some(service) = service else {
        return Ok(serde_json::json!({
            "retrieved_at": catalog.retrieved_at,
            "reference_services": catalog.reference_services,
            "supported_services": catalog.services,
            "operation_count": catalog.operations.len(),
        }));
    };
    if !catalog.services.iter().any(|known| known == service) {
        return Err(AwzarsError::Config(
            "Service has no approved operations in the pinned catalog".into(),
        ));
    }
    let available = catalog
        .operations
        .values()
        .filter(|entry| entry.service == service)
        .collect::<Vec<_>>();
    let page = available.iter().skip(offset).take(100).collect::<Vec<_>>();
    let next = (offset.saturating_add(page.len()) < available.len()).then_some(offset + page.len());
    Ok(
        serde_json::json!({"service":service, "operations":page, "next_offset":next, "total":available.len()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_reads_span_services_and_unsafe_operations_are_not_constructible() {
        for operation in [
            "s3/ListBuckets",
            "s3/GetObject",
            "dynamodb/GetItem",
            "dynamodb/Query",
            "dynamodb/Scan",
            "personalize-runtime/GetRecommendations",
            "personalize-runtime/GetPersonalizedRanking",
            "rds/DescribeDBInstances",
        ] {
            assert!(
                operation.parse::<ApprovedAwsOperation>().is_ok(),
                "{operation}"
            );
        }
        for operation in [
            "s3/PutObject",
            "s3/DeleteObject",
            "dynamodb/PutItem",
            "dynamodb/ExecuteStatement",
            "personalize/CreateCampaign",
            "secretsmanager/GetSecretValue",
            "ssm/GetParameter",
            "ecr/GetAuthorizationToken",
            "sqs/ReceiveMessage",
            "sts/AssumeRole",
            "sts/GetSessionToken",
            "s3control/GetDataAccess",
            "bedrock-agent-runtime/InvokeAgent",
            "eks-auth/AssumeRoleForPodIdentity",
            "signin/CreateOAuth2Token",
            "acm/ExportCertificate",
            "apigateway/GetApiKey",
            "glue/GetConnection",
            "ec2/DescribeVpnConnections",
            "cloudformation/DetectStackDrift",
            "logs/StartQuery",
            "s3/*",
        ] {
            assert!(
                operation.parse::<ApprovedAwsOperation>().is_err(),
                "{operation}"
            );
        }
        assert!(CATALOG.services.len() > 100);
    }

    #[test]
    fn every_advertised_operation_fits_a_bounded_sts_policy() {
        use super::super::{ApprovedSessionPolicy, ReadOnlyScope};
        let scope = ReadOnlyScope::new(
            "arn:aws:iam::123456789012:role/Example"
                .to_owned()
                .try_into()
                .unwrap(),
            "ap-southeast-1".to_owned().try_into().unwrap(),
        );
        for (name, description) in &CATALOG.operations {
            let policy = ApprovedSessionPolicy::for_operation(
                &ApprovedAwsOperation(description),
                &scope,
                &[],
            )
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(policy.as_str().len() <= 2048);
        }
    }

    #[test]
    fn every_catalog_entry_has_concrete_permissions_and_safe_cli_identifiers() {
        let service = regex::Regex::new(r"^[a-z][a-z0-9-]{0,63}$").unwrap();
        let command = regex::Regex::new(r"^[a-z][a-z0-9-]{0,127}$").unwrap();
        let action = regex::Regex::new(r"^[a-z0-9-]+:[A-Za-z0-9]+$").unwrap();
        for (identifier, entry) in &CATALOG.operations {
            assert_eq!(
                identifier,
                &format!("{}/{}", entry.service, entry.operation)
            );
            assert!(service.is_match(&entry.service));
            assert!(command.is_match(&entry.command));
            assert!(!entry.actions.is_empty());
            assert!(entry.actions.iter().all(|value| action.is_match(value)));
        }
    }

    #[test]
    fn the_compiled_catalog_is_the_reviewed_one() {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(include_str!("catalog.json").as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            digest, CATALOG_SHA256,
            "catalog.json changed: review the diff, run the generator's --check, then update CATALOG_SHA256"
        );
    }

    #[test]
    fn only_fields_the_runtime_reads_are_compiled_in() {
        // The exclusion list stays in catalog-excluded.json for review.
        let embedded: serde_json::Value =
            serde_json::from_str(include_str!("catalog.json")).unwrap();
        let mut fields = embedded
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "operations",
                "reference_services",
                "retrieved_at",
                "services",
                "source",
                "version"
            ]
        );
    }

    #[test]
    fn reads_that_return_secrets_or_raw_data_are_not_in_the_catalog() {
        for operation in [
            "gamelift/GetComputeAccess",
            "gamelift/GetInstanceAccess",
            "codepipeline/GetJobDetails",
            "ssm/GetParameterHistory",
            "ssm/GetCommandInvocation",
            "cognito-idp/DescribeIdentityProvider",
            "lambda/GetFunction",
            "lambda/GetFunctionConfiguration",
            "lambda/ListFunctions",
            "ecs/DescribeTaskDefinition",
            "codebuild/BatchGetProjects",
            "ec2/DescribeInstanceAttribute",
            "ec2/GetVpnConnectionDeviceSampleConfiguration",
            "ebs/GetSnapshotBlock",
            "amplify/GetApp",
            "snowball/GetJobUnlockCode",
            "kinesis-video-signaling/GetIceServerConfig",
            "payment-cryptography/GetParametersForExport",
            "auditmanager/GetEvidenceFileUploadUrl",
        ] {
            assert!(
                !CATALOG.operations.contains_key(operation),
                "{operation} must stay excluded"
            );
        }
        let sensitive = regex::Regex::new(
            r"(?i)credential|password|secretvalue|accesskey|token|apikey|authcode|clientsecret|privatekey|signingcertificate|streamkey|signed.*url|sessionurl|upload.*url|presign|unlockcode|iceserver|computeaccess|instanceaccess|jobdetails|sampleconfiguration|parametersfor(export|import)|parameterhistory",
        )
        .unwrap();
        for (identifier, entry) in &CATALOG.operations {
            assert!(!sensitive.is_match(&entry.operation), "{identifier}");
            for action in &entry.actions {
                assert!(!sensitive.is_match(action), "{identifier}: {action}");
                assert!(
                    !["logs:Unmask", "cassandra:Select"].contains(&action.as_str()),
                    "{identifier}: {action}"
                );
            }
        }
    }

    /// The IAM action that grants each operation excluded for returning
    /// secrets (`EXCLUDED_OPERATIONS` in the generator). The catalog keeps no
    /// actions for excluded operations, so they are listed here.
    const SECRET_READ_ACTIONS: &[&str] = &[
        "amplify:GetApp",
        "amplify:GetBranch",
        "amplify:ListApps",
        "amplify:ListBranches",
        "appconfig:GetConfiguration",
        "appconfig:GetHostedConfigurationVersion",
        "appconfig:GetLatestConfiguration",
        "apprunner:DescribeService",
        "autoscaling:DescribeLaunchConfigurations",
        "batch:DescribeJobDefinitions",
        "batch:DescribeJobs",
        "chime:GetAttendee",
        "chime:ListAttendees",
        "cloudformation:GetTemplate",
        "codebuild:BatchGetBuildBatches",
        "codebuild:BatchGetBuilds",
        "codebuild:BatchGetProjects",
        "codepipeline:GetJobDetails",
        "codepipeline:GetThirdPartyJobDetails",
        "cognito-idp:DescribeIdentityProvider",
        "datazone:GetConnection",
        "directconnect:DescribeVirtualInterfaces",
        "ebs:GetSnapshotBlock",
        "ec2:DescribeInstanceAttribute",
        "ec2:DescribeLaunchTemplateVersions",
        "ec2:DescribeSpotFleetRequests",
        "ec2:DescribeSpotInstanceRequests",
        "ec2:GetConsoleOutput",
        "ec2:GetLaunchTemplateData",
        "ec2:GetVpnConnectionDeviceSampleConfiguration",
        "ecs:DescribeTaskDefinition",
        "ecs:DescribeTasks",
        "elasticbeanstalk:DescribeConfigurationSettings",
        "elasticmapreduce:ListBootstrapActions",
        "emr-serverless:GetDashboardForJobRun",
        "gamelift:GetComputeAccess",
        "gamelift:GetInstanceAccess",
        "geo:DescribeKey",
        "kinesisvideo:GetIceServerConfig",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
        "lambda:GetLayerVersion",
        "lambda:ListFunctions",
        "lambda:ListVersionsByFunction",
        "managedblockchain:GetAccessor",
        "mediapackage:DescribeChannel",
        "mediapackage:ListChannels",
        "payment-cryptography:GetParametersForExport",
        "payment-cryptography:GetParametersForImport",
        "sagemaker:DescribeProcessingJob",
        "sagemaker:DescribeTrainingJob",
        "sagemaker:DescribeTransformJob",
        "snowball:GetJobManifest",
        "snowball:GetJobUnlockCode",
        "ssm:GetCommandInvocation",
        "ssm:GetParameterHistory",
        "ssm:ListCommandInvocations",
    ];

    #[test]
    fn no_approved_operation_grants_the_action_of_a_secret_read() {
        for (identifier, entry) in &CATALOG.operations {
            for action in &entry.actions {
                assert!(
                    !SECRET_READ_ACTIONS.contains(&action.as_str()),
                    "{identifier} grants {action}, the permission of an operation excluded for returning secrets"
                );
            }
        }
    }

    #[test]
    fn describing_an_unknown_service_is_refused() {
        for service in ["", "no-such-service", "S3", " s3", "s3/ListBuckets"] {
            for offset in [0, 100, usize::MAX] {
                let error = describe(None, Some(service), offset).unwrap_err();
                assert!(
                    matches!(&error, AwzarsError::Config(message)
                        if message.contains("no approved operations")),
                    "{service:?} at {offset}: {error:?}"
                );
            }
        }
    }

    /// The catalog's operation identifiers for `service`, in catalog order.
    fn operations_of(service: &str) -> Vec<String> {
        CATALOG
            .operations
            .iter()
            .filter(|(_, entry)| entry.service == service)
            .map(|(identifier, _)| identifier.clone())
            .collect()
    }

    fn page_identifiers(page: &serde_json::Value) -> Vec<String> {
        page["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                format!(
                    "{}/{}",
                    entry["service"].as_str().unwrap(),
                    entry["operation"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[test]
    fn service_pages_hold_at_most_100_operations_and_walk_the_whole_service_once() {
        let largest = CATALOG
            .services
            .iter()
            .max_by_key(|service| operations_of(service).len())
            .unwrap();
        let expected = operations_of(largest);
        assert!(expected.len() > 100, "{largest} needs more than one page");

        let mut walked = Vec::new();
        let mut offset = 0;
        loop {
            let page = describe(None, Some(largest), offset).unwrap();
            assert_eq!(page["service"], largest.as_str());
            assert_eq!(page["total"], expected.len());
            let identifiers = page_identifiers(&page);
            assert!(identifiers.len() <= 100, "page at {offset} is too long");
            walked.extend(identifiers.iter().cloned());
            match page["next_offset"].as_u64() {
                None => {
                    assert!(page["next_offset"].is_null());
                    break;
                }
                Some(next) => {
                    let next = usize::try_from(next).unwrap();
                    assert_eq!(identifiers.len(), 100, "only the last page is short");
                    assert_eq!(next, offset + identifiers.len());
                    assert!(next < expected.len(), "next_offset past the end: {next}");
                    offset = next;
                }
            }
        }
        assert_eq!(walked, expected);
    }

    #[test]
    fn offsets_at_or_past_the_end_return_an_empty_last_page() {
        let largest = CATALOG
            .services
            .iter()
            .max_by_key(|service| operations_of(service).len())
            .unwrap();
        let expected = operations_of(largest);
        let total = expected.len();

        let last = describe(None, Some(largest), total - 1).unwrap();
        assert_eq!(page_identifiers(&last), [expected[total - 1].clone()]);
        assert!(last["next_offset"].is_null());

        for offset in [total, total + 1, usize::MAX] {
            let page = describe(None, Some(largest), offset).unwrap();
            assert!(page_identifiers(&page).is_empty(), "offset {offset}");
            assert!(page["next_offset"].is_null(), "offset {offset}");
            assert_eq!(page["total"], total);
        }
    }

    #[test]
    fn a_small_service_fits_one_page_and_an_operation_wins_over_a_service() {
        let page = describe(None, Some("s3"), 0).unwrap();
        let expected = operations_of("s3");
        assert!(!expected.is_empty() && expected.len() <= 100);
        assert_eq!(page_identifiers(&page), expected);
        assert!(page["next_offset"].is_null());

        let summary = describe(None, None, 0).unwrap();
        assert_eq!(summary["operation_count"], CATALOG.operations.len());
        assert_eq!(
            summary["supported_services"].as_array().unwrap().len(),
            CATALOG.services.len()
        );

        let operation: ApprovedAwsOperation = "s3/ListBuckets".parse().unwrap();
        let described = describe(Some(&operation), Some("no-such-service"), usize::MAX).unwrap();
        assert_eq!(described["service"], "s3");
        assert_eq!(described["operation"], "ListBuckets");
    }
}
