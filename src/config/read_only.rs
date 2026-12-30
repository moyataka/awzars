use crate::auth::aws::read_only::{
    ApprovedSessionPolicy, AwsOperationName, ReadOnlyCapability, ReadOnlyScope, RegionName,
    ResourceArn, RoleArn, TargetName,
};
use crate::error::{AwzarsError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod clients;
use crate::auth::mcp::McpClientName;
pub use clients::{AuthenticatedMcpRequest, McpClientGrant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOnlyAccess {
    targets: BTreeMap<TargetName, ReadOnlyTarget>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    clients: BTreeMap<McpClientName, McpClientGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadOnlyTarget {
    role_arn: RoleArn,
    region: RegionName,
    capabilities: BTreeSet<ReadOnlyCapability>,
    /// Catalog operations that `aws-read` may use on this target. Required
    /// for `aws-read`: an empty list allows none.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    aws_read_operations: BTreeSet<AwsOperationName>,
    /// Resources that `aws-read` sessions are limited to. Empty means every
    /// resource in the target role's account.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    aws_read_resources: Vec<ResourceArn>,
}

/// A configured target and reviewed capability, authorized together.
#[derive(Debug)]
pub struct AuthorizedReadOnlyRequest {
    target: TargetName,
    scope: ReadOnlyScope,
    policy: ApprovedSessionPolicy,
    pub(crate) sts_endpoint: crate::auth::aws::sts::StsEndpointSettings,
}

impl super::Profile {
    pub(crate) fn authorize_read_only(
        &self,
        profile_name: &str,
        target: &TargetName,
        capability: ReadOnlyCapability,
        operation: Option<&crate::auth::aws::read_only::ApprovedAwsOperation>,
    ) -> Result<AuthorizedReadOnlyRequest> {
        let access = self.read_only.as_ref().ok_or_else(|| {
            AwzarsError::Config(
                "No approved read-only targets are configured for this profile".into(),
            )
        })?;
        let mut request = match (capability, operation) {
            (ReadOnlyCapability::AwsRead, Some(operation)) => {
                access.authorize_operation(target, operation)?
            }
            (ReadOnlyCapability::AwsRead, None) | (_, Some(_)) => {
                return Err(AwzarsError::Config(
                    "Only aws-read accepts and requires --aws-operation".into(),
                ))
            }
            (_, None) => access.authorize(target, capability)?,
        };
        let settings = self.sts_endpoint_settings(profile_name)?;
        settings.check_read_only_partition()?;
        request.sts_endpoint = settings;
        Ok(request)
    }
}

impl ReadOnlyAccess {
    pub(crate) fn require_capability(
        &self,
        target: &TargetName,
        capability: ReadOnlyCapability,
    ) -> Result<()> {
        let configured = self.targets.get(target).ok_or_else(|| {
            AwzarsError::Config(format!("Read-only target '{target}' is not configured"))
        })?;
        if !configured.capabilities.contains(&capability) {
            return Err(AwzarsError::Config(format!(
                "Requested read-only capability is not enabled for target '{target}'"
            )));
        }
        Ok(())
    }

    pub fn authorize_operation(
        &self,
        target: &TargetName,
        operation: &crate::auth::aws::read_only::ApprovedAwsOperation,
    ) -> Result<AuthorizedReadOnlyRequest> {
        self.require_capability(target, ReadOnlyCapability::AwsRead)?;
        let configured = &self.targets[target];
        let requested = operation.to_string();
        if !configured
            .aws_read_operations
            .iter()
            .any(|allowed| allowed.as_str() == requested)
        {
            return Err(AwzarsError::Config(format!(
                "AWS operation {requested} is not listed in aws_read_operations for target '{target}'"
            )));
        }
        if configured.aws_read_resources.iter().any(|resource| {
            resource
                .account()
                .is_some_and(|account| account != configured.role_arn.account())
        }) {
            return Err(AwzarsError::Config(format!(
                "aws_read_resources for target '{target}' must stay in the target role's account"
            )));
        }
        let scope = ReadOnlyScope::new(configured.role_arn.clone(), configured.region.clone());
        let policy = ApprovedSessionPolicy::for_operation(
            operation,
            &scope,
            &configured.aws_read_resources,
        )?;
        Ok(AuthorizedReadOnlyRequest {
            target: target.clone(),
            scope,
            policy,
            sts_endpoint: Default::default(),
        })
    }

    pub fn authorize(
        &self,
        target: &TargetName,
        capability: ReadOnlyCapability,
    ) -> Result<AuthorizedReadOnlyRequest> {
        let configured = self.targets.get(target).ok_or_else(|| {
            AwzarsError::Config(format!("Read-only target '{target}' is not configured"))
        })?;
        if !configured.capabilities.contains(&capability) {
            return Err(AwzarsError::Config(format!(
                "Requested read-only capability is not enabled for target '{target}'"
            )));
        }
        let scope = ReadOnlyScope::new(configured.role_arn.clone(), configured.region.clone());
        let policy = capability.policy(&scope)?;
        Ok(AuthorizedReadOnlyRequest {
            target: target.clone(),
            scope,
            policy,
            sts_endpoint: Default::default(),
        })
    }
}

impl AuthorizedReadOnlyRequest {
    /// The configured target alias this request was authorized for.
    pub fn target(&self) -> &TargetName {
        &self.target
    }

    pub fn scope(&self) -> &ReadOnlyScope {
        &self.scope
    }

    pub fn policy(&self) -> &ApprovedSessionPolicy {
        &self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
        [targets.workload]
        role_arn = "arn:aws:iam::123456789012:role/Example"
        region = "ap-southeast-1"
        capabilities = ["s3-list-buckets"]
    "#;

    #[test]
    fn authorization_requires_both_configured_target_and_capability() {
        let access: ReadOnlyAccess = toml::from_str(CONFIG).unwrap();
        let target = "workload".parse().unwrap();
        let request = access
            .authorize(&target, ReadOnlyCapability::S3ListBuckets)
            .unwrap();
        assert_eq!(
            request.scope().role().as_str(),
            "arn:aws:iam::123456789012:role/Example"
        );
        assert!(access
            .authorize(&target, ReadOnlyCapability::EksDescribeCluster)
            .is_err());
        assert!(access
            .authorize(&"other".parse().unwrap(), ReadOnlyCapability::S3ListBuckets)
            .is_err());
    }

    #[test]
    fn config_rejects_unknown_permissions_fields_and_wildcards() {
        for invalid in [
            CONFIG.replace("s3-list-buckets", "s3:DeleteObject"),
            CONFIG.replace("role/Example", "role/*"),
            CONFIG.replace("ap-southeast-1", "*"),
            format!("{CONFIG}\npolicy = '{{}}'"),
            format!("skip_lock = true\n{CONFIG}"),
        ] {
            assert!(toml::from_str::<ReadOnlyAccess>(&invalid).is_err());
        }
    }

    #[test]
    fn aws_read_allows_only_listed_operations_and_resources_in_the_account() {
        let access: ReadOnlyAccess = toml::from_str(
            r#"
            [targets.workload]
            role_arn = "arn:aws:iam::123456789012:role/Example"
            region = "ap-southeast-1"
            capabilities = ["aws-read"]
            aws_read_operations = ["dynamodb/Query"]
            aws_read_resources = ["arn:aws:dynamodb:ap-southeast-1:123456789012:table/Orders"]
        "#,
        )
        .unwrap();
        let target = "workload".parse().unwrap();
        let listed = access
            .authorize_operation(&target, &"dynamodb/Query".parse().unwrap())
            .unwrap();
        assert!(listed.policy().as_str().contains("table/Orders"));
        assert!(access
            .authorize_operation(&target, &"dynamodb/Scan".parse().unwrap())
            .is_err());

        let unlisted: ReadOnlyAccess =
            toml::from_str(&CONFIG.replace("s3-list-buckets", "aws-read")).unwrap();
        assert!(unlisted
            .authorize_operation(&target, &"dynamodb/Query".parse().unwrap())
            .is_err());

        let elsewhere: ReadOnlyAccess = toml::from_str(
            &CONFIG.replace("[\"s3-list-buckets\"]", "[\"aws-read\"]\naws_read_operations = [\"dynamodb/Query\"]\naws_read_resources = [\"arn:aws:dynamodb:ap-southeast-1:999999999999:table/T\"]"),
        )
        .unwrap();
        assert!(elsewhere
            .authorize_operation(&target, &"dynamodb/Query".parse().unwrap())
            .is_err());
        for invalid in [
            "aws_read_operations = [\"s3/*\"]",
            "aws_read_resources = [\"*\"]",
        ] {
            assert!(toml::from_str::<ReadOnlyAccess>(&format!("{CONFIG}{invalid}\n")).is_err());
        }
    }
}
