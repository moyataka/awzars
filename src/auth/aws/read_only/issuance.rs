use super::{TargetName, SESSION_DURATION_SECONDS};
use crate::auth::mcp::McpClientName;
use crate::config::AuthorizedReadOnlyRequest;
use crate::credential_process::protocol::CredentialProcessOutput;
use crate::error::{AwzarsError, Result};
use aws_sdk_sts::config::{Credentials, Region};
use aws_sdk_sts::error::ProvideErrorMetadata;
use std::time::Duration;

/// Constructed only after STS accepts the approved policy for the final role.
pub struct ReadOnlyCredentials(CredentialProcessOutput);

impl ReadOnlyCredentials {
    pub fn write_json(&self) -> Result<()> {
        self.write_json_after(std::io::stdout().lock(), || Ok(()))
    }

    pub(crate) fn write_json_after(
        &self,
        mut output: impl std::io::Write,
        authorize_delivery: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let encoded = zeroize::Zeroizing::new(serde_json::to_string(&self.0)?);
        if encoded.len() + 1 > 16 * 1024 {
            return Err(AwzarsError::AwsSts(
                "Restricted credential output exceeds 16 KiB".into(),
            ));
        }
        authorize_delivery()?;
        writeln!(output, "{}", encoded.as_str())?;
        output.flush()?;
        Ok(())
    }
}

pub async fn issue_credentials(
    request: &AuthorizedReadOnlyRequest,
    source: CredentialProcessOutput,
) -> Result<ReadOnlyCredentials> {
    issue_attributed(request, None, source).await
}

/// Like [`issue_credentials`], naming the authenticated MCP client in the
/// session so CloudTrail shows which client obtained it.
pub async fn issue_credentials_for_client(
    request: &AuthorizedReadOnlyRequest,
    client: &McpClientName,
    source: CredentialProcessOutput,
) -> Result<ReadOnlyCredentials> {
    issue_attributed(request, Some(client), source).await
}

async fn issue_attributed(
    request: &AuthorizedReadOnlyRequest,
    client: Option<&McpClientName>,
    source: CredentialProcessOutput,
) -> Result<ReadOnlyCredentials> {
    let configuration = client_configuration(request, &source)?.build();
    let sts = aws_sdk_sts::Client::from_conf(configuration);
    issue_with_client(&sts, request, &role_session_name(request.target(), client)).await
}

const SESSION_NAME_PREFIX: &str = "awzars-read-only";
/// STS limit for RoleSessionName.
const SESSION_NAME_MAX: usize = 64;

/// STS RoleSessionName (2..=64 characters of `[\w+=,.@-]`) naming the target
/// and, for MCP issuance, the client, so CloudTrail can attribute the session.
///
/// Target and client names are validated to 1..=64 ASCII letters, digits,
/// `_` or `-`, so they need no escaping and byte truncation stays on character
/// boundaries; `.` cannot occur in them and separates the parts unambiguously.
/// Over-long names are truncated so that each part keeps at least half of the
/// shared budget when both are long.
pub(crate) fn role_session_name(target: &TargetName, client: Option<&McpClientName>) -> String {
    let target = target.to_string();
    let mut name = format!("{SESSION_NAME_PREFIX}.");
    match client {
        None => {
            let budget = SESSION_NAME_MAX - name.len();
            name.push_str(&target[..target.len().min(budget)]);
        }
        Some(client) => {
            let client = client.to_string();
            let budget = SESSION_NAME_MAX - name.len() - 1;
            let target_length = target
                .len()
                .min((budget / 2).max(budget.saturating_sub(client.len())));
            let client_length = client.len().min(budget - target_length);
            name.push_str(&target[..target_length]);
            name.push('.');
            name.push_str(&client[..client_length]);
        }
    }
    name
}

fn client_configuration(
    request: &AuthorizedReadOnlyRequest,
    source: &CredentialProcessOutput,
) -> Result<aws_sdk_sts::config::Builder> {
    validate_temporary_credentials(source)?;
    // Do not load AWS profiles, endpoint overrides or ambient credentials.
    Ok(request
        .sts_endpoint
        .client_configuration(Region::new(request.scope().region().as_str().to_owned()))
        .credentials_provider(Credentials::new(
            source.access_key_id.clone(),
            source.secret_access_key.clone(),
            source.session_token.clone(),
            None,
            "awzars-source-session",
        ))
        .timeout_config(
            aws_sdk_sts::config::timeout::TimeoutConfig::builder()
                .operation_timeout(Duration::from_secs(30))
                .build(),
        ))
}

async fn issue_with_client(
    client: &aws_sdk_sts::Client,
    request: &AuthorizedReadOnlyRequest,
    session_name: &str,
) -> Result<ReadOnlyCredentials> {
    let exchange = client
        .assume_role()
        .role_arn(request.scope().role().as_str())
        .role_session_name(session_name)
        .duration_seconds(SESSION_DURATION_SECONDS)
        .policy(request.policy().as_str());
    #[cfg(test)]
    let exchange = exchange
        .customize()
        .interceptor(crate::auth::aws::test_support::CaptureStsRequest);
    let response = exchange.send().await.map_err(|error| {
        let code = error.code().map(super::super::sts::sanitize_aws_error_code);
        AwzarsError::AwsSts(format!(
            "Restricted AssumeRole failed: {}",
            code.as_deref()
                .unwrap_or("STS request failed or returned an unreadable response")
        ))
    })?;
    let credentials = response.credentials.ok_or_else(|| {
        AwzarsError::AwsSts("Restricted AssumeRole returned no credentials".into())
    })?;
    let output =
        CredentialProcessOutput::new(credentials.access_key_id, credentials.secret_access_key)
            .with_session_token(credentials.session_token)
            .with_expiration(credentials.expiration.to_string());
    validate_temporary_credentials(&output)?;
    Ok(ReadOnlyCredentials(output))
}

fn validate_temporary_credentials(credentials: &CredentialProcessOutput) -> Result<()> {
    if credentials.version != 1
        || credentials.access_key_id.is_empty()
        || credentials.secret_access_key.is_empty()
        || credentials
            .session_token
            .as_deref()
            .is_none_or(str::is_empty)
        || !credentials.is_valid(0)
    {
        return Err(AwzarsError::AwsSts(
            "Missing, invalid or expired temporary credentials".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
