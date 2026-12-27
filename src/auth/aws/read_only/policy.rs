use super::ReadOnlyScope;
use crate::auth::aws::session_policy::SessionPolicy;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum ReadOnlyCapability {
    S3ListBuckets,
    Ec2DescribeInstances,
    EksDescribeCluster,
    AwsRead,
}

impl ReadOnlyCapability {
    pub fn policy(self, scope: &ReadOnlyScope) -> Result<ApprovedSessionPolicy> {
        match self {
            Self::S3ListBuckets => ApprovedSessionPolicy::build::<S3BucketListing>(scope),
            Self::Ec2DescribeInstances => {
                ApprovedSessionPolicy::build::<Ec2InstanceInspection>(scope)
            }
            Self::EksDescribeCluster => ApprovedSessionPolicy::build::<EksClusterInspection>(scope),
            Self::AwsRead => Err(crate::error::AwzarsError::Config(
                "aws-read requires an approved --aws-operation".into(),
            )),
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// The fixed capabilities remain separate from the pinned operation catalog.
pub trait ReviewedReadPermission: sealed::Sealed {
    const ACTION: &'static str;
    const REGIONAL: bool;
    fn resource(scope: &ReadOnlyScope) -> String;
}

struct S3BucketListing;
struct Ec2InstanceInspection;
struct EksClusterInspection;

impl sealed::Sealed for S3BucketListing {}
impl sealed::Sealed for Ec2InstanceInspection {}
impl sealed::Sealed for EksClusterInspection {}

impl ReviewedReadPermission for S3BucketListing {
    const ACTION: &'static str = "s3:ListAllMyBuckets";
    const REGIONAL: bool = false;

    fn resource(_: &ReadOnlyScope) -> String {
        "*".into()
    }
}

impl ReviewedReadPermission for Ec2InstanceInspection {
    const ACTION: &'static str = "ec2:DescribeInstances";
    const REGIONAL: bool = true;

    fn resource(_: &ReadOnlyScope) -> String {
        "*".into()
    }
}

impl ReviewedReadPermission for EksClusterInspection {
    const ACTION: &'static str = "eks:DescribeCluster";
    const REGIONAL: bool = true;

    fn resource(scope: &ReadOnlyScope) -> String {
        format!(
            "arn:aws:eks:{}:{}:cluster/*",
            scope.region().as_str(),
            scope.role().account()
        )
    }
}

/// API Gateway resources whose reads return API key values.
const API_KEY_PATHS: [&str; 4] = [
    "arn:aws:apigateway:*::/apikeys",
    "arn:aws:apigateway:*::/apikeys/*",
    "arn:aws:apigateway:*::/usageplans/*/keys",
    "arn:aws:apigateway:*::/usageplans/*/keys/*",
];

#[derive(Debug)]
pub struct ApprovedSessionPolicy(SessionPolicy);

impl ApprovedSessionPolicy {
    pub(crate) fn for_operation(
        operation: &super::ApprovedAwsOperation,
        scope: &ReadOnlyScope,
        resources: &[super::ResourceArn],
    ) -> Result<Self> {
        let actions = operation.actions();
        let permitted_actions = actions
            .iter()
            .map(String::as_str)
            .chain(operation.requires_s3_decryption().then_some("kms:Decrypt"))
            .collect::<Vec<_>>();
        let mut statements = vec![
            json!({"Effect":"Allow", "Action":actions, "Resource":"*"}),
            json!({"Effect":"Deny", "NotAction":permitted_actions, "Resource":"*"}),
        ];
        // Without configured resources the session covers the target account
        // (the account statement below). With them, this deny limits it to
        // those resources, also against a resource-based policy that names
        // the session itself as principal. kms:Decrypt keeps its own
        // key-scoped statements below.
        if !resources.is_empty() {
            let resources = resources
                .iter()
                .map(super::ResourceArn::as_str)
                .collect::<Vec<_>>();
            statements.push(json!({"Effect":"Deny", "Action":actions, "NotResource":resources}));
        }
        statements.push(
            json!({"Effect":"Deny", "Action":"*", "Resource":"*", "Condition":{
                "Null":{"aws:ResourceAccount":"false"},
                "StringNotEquals":{"aws:ResourceAccount":scope.role().account()}
            }}),
        );
        if !operation.is_global() {
            statements.push(
                json!({"Effect":"Deny", "Action":permitted_actions, "Resource":"*", "Condition":{
                    "StringNotEquals":{"aws:RequestedRegion":scope.region().as_str()}
                }}),
            );
        }
        if actions.iter().any(|action| action == "apigateway:GET") {
            // One action authorizes every API Gateway read, including the
            // ones that return API key values.
            statements.push(
                json!({"Effect":"Deny", "Action":"apigateway:GET", "Resource":API_KEY_PATHS}),
            );
        }
        if operation.requires_s3_decryption() {
            let keys = format!(
                "arn:aws:kms:{}:{}:key/*",
                scope.region().as_str(),
                scope.role().account()
            );
            let service = format!("s3.{}.amazonaws.com", scope.region().as_str());
            statements.extend([
                json!({"Effect":"Allow", "Action":"kms:Decrypt", "Resource":keys,
                    "Condition":{"StringEquals":{"kms:ViaService":service},
                        "ArnLike":{"kms:EncryptionContext:aws:s3:arn":"arn:aws:s3:::*"}}}),
                json!({"Effect":"Deny", "Action":"kms:Decrypt", "NotResource":keys}),
                json!({"Effect":"Deny", "Action":"kms:Decrypt", "Resource":"*",
                    "Condition":{"StringNotEquals":{"kms:ViaService":service}}}),
                json!({"Effect":"Deny", "Action":"kms:Decrypt", "Resource":"*",
                    "Condition":{"ArnNotLike":{"kms:EncryptionContext:aws:s3:arn":"arn:aws:s3:::*"}}}),
            ]);
        }
        let document =
            serde_json::to_string(&json!({"Version":"2012-10-17", "Statement":statements}))?;
        SessionPolicy::parse(document).map(Self)
    }

    fn build<Permission: ReviewedReadPermission>(scope: &ReadOnlyScope) -> Result<Self> {
        let resource = Permission::resource(scope);
        let mut statements = vec![
            json!({"Effect":"Allow", "Action":Permission::ACTION, "Resource":resource}),
            json!({"Effect":"Deny", "NotAction":Permission::ACTION, "Resource":"*"}),
        ];
        if resource != "*" {
            statements.push(json!({
                "Effect":"Deny", "Action":Permission::ACTION, "NotResource":resource
            }));
        }
        if Permission::REGIONAL {
            statements.push(json!({
                "Effect":"Deny", "Action":Permission::ACTION, "Resource":"*",
                "Condition":{"StringNotEquals":{"aws:RequestedRegion":scope.region().as_str()}}
            }));
        }
        let document = serde_json::to_string(&json!({
            "Version":"2012-10-17", "Statement":statements
        }))?;
        SessionPolicy::parse(document).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::aws::read_only::{RegionName, RoleArn};

    #[test]
    fn approved_policies_have_explicit_action_resource_and_region_denials() {
        let scope = ReadOnlyScope::new(
            RoleArn::try_from("arn:aws:iam::123456789012:role/Example".to_owned()).unwrap(),
            RegionName::try_from("ap-southeast-1".to_owned()).unwrap(),
        );
        for (capability, action, resource, regional) in [
            (
                ReadOnlyCapability::S3ListBuckets,
                "s3:ListAllMyBuckets",
                "*",
                false,
            ),
            (
                ReadOnlyCapability::Ec2DescribeInstances,
                "ec2:DescribeInstances",
                "*",
                true,
            ),
            (
                ReadOnlyCapability::EksDescribeCluster,
                "eks:DescribeCluster",
                "arn:aws:eks:ap-southeast-1:123456789012:cluster/*",
                true,
            ),
        ] {
            let policy = capability.policy(&scope).unwrap();
            let document: serde_json::Value = serde_json::from_str(policy.as_str()).unwrap();
            let statements = document["Statement"].as_array().unwrap();
            assert!(statements
                .contains(&json!({"Effect":"Allow", "Action":action, "Resource":resource})));
            assert!(
                statements.contains(&json!({"Effect":"Deny", "NotAction":action, "Resource":"*"}))
            );
            assert_eq!(
                statements
                    .iter()
                    .filter(|statement| statement["Effect"] == "Allow")
                    .count(),
                1
            );
            if resource != "*" {
                assert!(statements
                    .contains(&json!({"Effect":"Deny", "Action":action, "NotResource":resource})));
            }
            if regional {
                assert!(statements.contains(&json!({
                    "Effect":"Deny", "Action":action, "Resource":"*",
                    "Condition":{"StringNotEquals":{"aws:RequestedRegion":"ap-southeast-1"}}
                })));
            }
            assert!(policy.as_str().len() <= 2048);
            assert!(!format!("{policy:?}").contains(action));
        }
    }

    #[test]
    fn arbitrary_actions_and_json_cannot_become_capabilities() {
        for value in ["s3:*", "s3:DeleteObject", "read-only", "{\"Statement\":[]}"] {
            assert!(serde_json::from_value::<ReadOnlyCapability>(json!(value)).is_err());
        }
    }

    #[test]
    fn operation_policy_has_only_mapped_actions_and_explicit_region_account_denials() {
        let scope = ReadOnlyScope::new(
            RoleArn::try_from("arn:aws:iam::123456789012:role/Example".to_owned()).unwrap(),
            RegionName::try_from("ap-southeast-1".to_owned()).unwrap(),
        );
        let operation = "dynamodb/Query".parse().unwrap();
        let policy = ApprovedSessionPolicy::for_operation(&operation, &scope, &[]).unwrap();
        let document: serde_json::Value = serde_json::from_str(policy.as_str()).unwrap();
        let statements = document["Statement"].as_array().unwrap();
        assert_eq!(
            statements[0],
            json!({"Effect":"Allow","Action":["dynamodb:Query"],"Resource":"*"})
        );
        assert_eq!(
            statements[1],
            json!({"Effect":"Deny","NotAction":["dynamodb:Query"],"Resource":"*"})
        );
        assert_eq!(
            statements[2]["Condition"]["StringNotEquals"]["aws:ResourceAccount"],
            "123456789012"
        );
        assert_eq!(
            statements[2]["Condition"]["Null"]["aws:ResourceAccount"],
            "false"
        );
        assert_eq!(
            statements[3]["Condition"]["StringNotEquals"]["aws:RequestedRegion"],
            "ap-southeast-1"
        );
        assert!(ReadOnlyCapability::AwsRead.policy(&scope).is_err());
        let global = "iam/ListRoles".parse().unwrap();
        let global: serde_json::Value = serde_json::from_str(
            ApprovedSessionPolicy::for_operation(&global, &scope, &[])
                .unwrap()
                .as_str(),
        )
        .unwrap();
        assert_eq!(global["Statement"].as_array().unwrap().len(), 3);
        let object: super::super::ApprovedAwsOperation = "s3/GetObject".parse().unwrap();
        assert!(object
            .actions()
            .iter()
            .all(|action| action.starts_with("s3:")));
    }

    #[test]
    fn object_downloads_allow_only_s3_mediated_decryption_in_the_target_scope() {
        let scope = ReadOnlyScope::new(
            RoleArn::try_from("arn:aws:iam::123456789012:role/Example".to_owned()).unwrap(),
            RegionName::try_from("ap-southeast-1".to_owned()).unwrap(),
        );
        let policy =
            ApprovedSessionPolicy::for_operation(&"s3/GetObject".parse().unwrap(), &scope, &[])
                .unwrap();
        let document: serde_json::Value = serde_json::from_str(policy.as_str()).unwrap();
        let statements = document["Statement"].as_array().unwrap();
        let decryption = statements
            .iter()
            .filter(|value| value["Action"] == "kms:Decrypt")
            .collect::<Vec<_>>();
        assert_eq!(decryption.len(), 4);
        assert_eq!(
            decryption[0]["Resource"],
            "arn:aws:kms:ap-southeast-1:123456789012:key/*"
        );
        assert_eq!(
            decryption[0]["Condition"]["StringEquals"]["kms:ViaService"],
            "s3.ap-southeast-1.amazonaws.com"
        );
        assert_eq!(decryption[1]["Effect"], "Deny");
        assert_eq!(decryption[1]["NotResource"], decryption[0]["Resource"]);
        assert_eq!(decryption[2]["Effect"], "Deny");
        assert_eq!(
            decryption[2]["Condition"]["StringNotEquals"]["kms:ViaService"],
            "s3.ap-southeast-1.amazonaws.com"
        );
        assert_eq!(decryption[3]["Effect"], "Deny");
        assert_eq!(
            decryption[3]["Condition"]["ArnNotLike"]["kms:EncryptionContext:aws:s3:arn"],
            "arn:aws:s3:::*"
        );
        assert!(!policy.as_str().contains("GenerateDataKey"));
        assert!(policy.as_str().len() <= 2048);
        let listing =
            ApprovedSessionPolicy::for_operation(&"s3/ListBuckets".parse().unwrap(), &scope, &[])
                .unwrap();
        assert!(!listing.as_str().contains("kms:Decrypt"));
        assert!("kms/Decrypt"
            .parse::<super::super::ApprovedAwsOperation>()
            .is_err());
    }

    #[test]
    fn api_gateway_reads_never_reach_api_key_values() {
        let scope = ReadOnlyScope::new(
            RoleArn::try_from("arn:aws:iam::123456789012:role/Example".to_owned()).unwrap(),
            RegionName::try_from("ap-southeast-1".to_owned()).unwrap(),
        );
        let statements = |operation: &str| {
            let policy =
                ApprovedSessionPolicy::for_operation(&operation.parse().unwrap(), &scope, &[])
                    .unwrap();
            serde_json::from_str::<serde_json::Value>(policy.as_str()).unwrap()["Statement"]
                .as_array()
                .unwrap()
                .clone()
        };
        let deny = json!({"Effect":"Deny", "Action":"apigateway:GET", "Resource":API_KEY_PATHS});
        assert!(statements("apigateway/GetRestApis").contains(&deny));
        assert!(!statements("dynamodb/Query").contains(&deny));
    }

    #[test]
    fn configured_resources_appear_once_behind_the_wildcard_allow() {
        let scope = ReadOnlyScope::new(
            RoleArn::try_from("arn:aws:iam::123456789012:role/Example".to_owned()).unwrap(),
            RegionName::try_from("ap-southeast-1".to_owned()).unwrap(),
        );
        let resources = [
            super::super::ResourceArn::try_from("arn:aws:s3:::example-bucket".to_owned()).unwrap(),
            super::super::ResourceArn::try_from("arn:aws:s3:::example-bucket/*".to_owned())
                .unwrap(),
        ];
        let operation: super::super::ApprovedAwsOperation = "s3/GetObject".parse().unwrap();
        let policy = ApprovedSessionPolicy::for_operation(&operation, &scope, &resources).unwrap();
        let document: serde_json::Value = serde_json::from_str(policy.as_str()).unwrap();
        assert_eq!(
            document["Statement"][0],
            json!({"Effect":"Allow", "Action":operation.actions(), "Resource":"*"})
        );
        assert_eq!(
            policy
                .as_str()
                .matches("arn:aws:s3:::example-bucket/*")
                .count(),
            1
        );
        assert!(policy.as_str().len() <= 2048);
    }

    fn example_scope() -> ReadOnlyScope {
        ReadOnlyScope::new(
            RoleArn::try_from("arn:aws:iam::123456789012:role/Example".to_owned()).unwrap(),
            RegionName::try_from("ap-southeast-1".to_owned()).unwrap(),
        )
    }

    fn resource_arns(arns: &[&str]) -> Vec<super::super::ResourceArn> {
        arns.iter()
            .map(|arn| super::super::ResourceArn::try_from((*arn).to_owned()).unwrap())
            .collect()
    }

    #[test]
    fn configured_resources_are_explicitly_denied_for_other_resources() {
        let scope = example_scope();
        let arns = [
            "arn:aws:s3:::example-bucket",
            "arn:aws:s3:::example-bucket/*",
        ];
        let resources = resource_arns(&arns);
        for name in ["s3/GetObject", "dynamodb/Query"] {
            let operation: super::super::ApprovedAwsOperation = name.parse().unwrap();
            let policy =
                ApprovedSessionPolicy::for_operation(&operation, &scope, &resources).unwrap();
            let document: serde_json::Value = serde_json::from_str(policy.as_str()).unwrap();
            let statements = document["Statement"].as_array().unwrap();
            assert_eq!(
                statements[2],
                json!({"Effect":"Deny", "Action":operation.actions(), "NotResource":arns}),
                "{name}"
            );
        }
        // kms:Decrypt is scoped to keys, not to the configured resources.
        let object = ApprovedSessionPolicy::for_operation(
            &"s3/GetObject".parse().unwrap(),
            &scope,
            &resources,
        )
        .unwrap();
        let document: serde_json::Value = serde_json::from_str(object.as_str()).unwrap();
        let statements = document["Statement"].as_array().unwrap();
        assert!(!statements[2]["Action"]
            .as_array()
            .unwrap()
            .contains(&json!("kms:Decrypt")));
        assert!(statements.contains(&json!({
            "Effect":"Deny", "Action":"kms:Decrypt",
            "NotResource":"arn:aws:kms:ap-southeast-1:123456789012:key/*"
        })));
    }

    #[test]
    fn operation_policy_without_resources_is_unchanged() {
        let policy = ApprovedSessionPolicy::for_operation(
            &"dynamodb/Query".parse().unwrap(),
            &example_scope(),
            &[],
        )
        .unwrap();
        assert_eq!(
            policy.as_str(),
            concat!(
                r#"{"Statement":["#,
                r#"{"Action":["dynamodb:Query"],"Effect":"Allow","Resource":"*"},"#,
                r#"{"Effect":"Deny","NotAction":["dynamodb:Query"],"Resource":"*"},"#,
                r#"{"Action":"*","Condition":{"Null":{"aws:ResourceAccount":"false"},"#,
                r#""StringNotEquals":{"aws:ResourceAccount":"123456789012"}},"#,
                r#""Effect":"Deny","Resource":"*"},"#,
                r#"{"Action":["dynamodb:Query"],"Condition":{"StringNotEquals":"#,
                r#"{"aws:RequestedRegion":"ap-southeast-1"}},"Effect":"Deny","Resource":"*"}"#,
                r#"],"Version":"2012-10-17"}"#
            )
        );
    }

    #[test]
    fn realistic_resource_lists_fit_the_sts_limit() {
        let arns = [
            "arn:aws:dynamodb:ap-southeast-1:123456789012:table/Orders",
            "arn:aws:s3:::example-reports-bucket",
            "arn:aws:s3:::example-reports-bucket/exports/*",
            "arn:aws:s3:::example-audit-logs-bucket/AWSLogs/123456789012/*",
            "arn:aws:logs:ap-southeast-1:123456789012:log-group:/aws/lambda/orders-api:*",
            "arn:aws:logs:ap-southeast-1:123456789012:log-group:/aws/ecs/orders-worker:*",
            "arn:aws:sqs:ap-southeast-1:123456789012:orders-events",
            "arn:aws:sns:ap-southeast-1:123456789012:orders-alerts",
        ];
        let resources = resource_arns(&arns);
        for name in ["dynamodb/Query", "s3/GetObject", "logs/GetLogEvents"] {
            let policy = ApprovedSessionPolicy::for_operation(
                &name.parse().unwrap(),
                &example_scope(),
                &resources,
            )
            .unwrap();
            assert!(policy.as_str().len() <= 2048, "{name}");
        }
        // s3/GetObject has the largest policy; listing the ARNs a second
        // time, in the allow, would push it over the limit.
        let object = ApprovedSessionPolicy::for_operation(
            &"s3/GetObject".parse().unwrap(),
            &example_scope(),
            &resources,
        )
        .unwrap();
        assert!(object.as_str().len() + serde_json::to_string(&arns).unwrap().len() > 2048);
    }

    #[test]
    fn oversized_resource_lists_fail_closed() {
        let arns = (0..30)
            .map(|index| format!("arn:aws:dynamodb:ap-southeast-1:123456789012:table/Table{index}"))
            .collect::<Vec<_>>();
        let resources = resource_arns(&arns.iter().map(String::as_str).collect::<Vec<_>>());
        let error = ApprovedSessionPolicy::for_operation(
            &"dynamodb/Query".parse().unwrap(),
            &example_scope(),
            &resources,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("exceeds the STS limit of 2048"),
            "{error}"
        );
    }
}
