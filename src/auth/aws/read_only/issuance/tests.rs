use super::*;
use crate::auth::aws::read_only::ReadOnlyCapability;
use crate::auth::aws::test_support::{capture_sts_request, future_expiration, serve_once, Request};
use crate::config::{Profile, ReadOnlyAccess};

pub(crate) async fn issue_mock(
    request: &AuthorizedReadOnlyRequest,
    source: CredentialProcessOutput,
    before_response: impl FnOnce() + Send + 'static,
) -> Result<ReadOnlyCredentials> {
    let (endpoint, server) = crate::auth::aws::test_support::serve_once_after(
        &success(&future_expiration()),
        "200 OK",
        before_response,
    )
    .await;
    let config = client_configuration(request, &source)?
        .endpoint_url(endpoint)
        .retry_config(aws_sdk_sts::config::retry::RetryConfig::disabled())
        .build();
    let session_name = role_session_name(request.target(), None);
    let result = issue_with_client(
        &aws_sdk_sts::Client::from_conf(config),
        request,
        &session_name,
    )
    .await;
    let received = server.await.unwrap();
    assert_eq!(received.parameters["RoleSessionName"], session_name);
    assert_eq!(received.parameters["Policy"], request.policy().as_str());
    assert_eq!(received.parameters["DurationSeconds"], "900");
    assert_eq!(
        received.parameters["RoleArn"],
        request.scope().role().as_str()
    );
    assert!(received
        .headers
        .contains(&format!("Credential={}/", source.access_key_id)));
    result
}

fn success(expiration: &str) -> String {
    format!(
        r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult><Credentials>
    <AccessKeyId>FINAL-RESTRICTED-KEY</AccessKeyId>
    <SecretAccessKey>final-secret</SecretAccessKey>
    <SessionToken>final-token</SessionToken>
    <Expiration>{expiration}</Expiration>
  </Credentials></AssumeRoleResult>
  <ResponseMetadata><RequestId>test-request</RequestId></ResponseMetadata>
</AssumeRoleResponse>"#
    )
}

fn authorized_request() -> AuthorizedReadOnlyRequest {
    toml::from_str::<ReadOnlyAccess>(
        r#"
        [targets.workload]
        role_arn = "arn:aws:iam::123456789012:role/Workload"
        region = "ap-southeast-1"
        capabilities = ["s3-list-buckets"]
    "#,
    )
    .unwrap()
    .authorize(
        &"workload".parse().unwrap(),
        ReadOnlyCapability::S3ListBuckets,
    )
    .unwrap()
}

fn source_credentials() -> CredentialProcessOutput {
    CredentialProcessOutput::new("SOURCE-KEY", "source-secret")
        .with_session_token("source-token")
        .with_expiration(future_expiration())
}

#[tokio::test]
async fn profile_endpoint_controls_issuance_but_the_target_controls_access() {
    let mut profile = Profile {
        region: Some("eu-west-1".into()),
        read_only: Some(
            toml::from_str(
                r#"
            [targets.workload]
            role_arn = "arn:aws:iam::123456789012:role/Workload"
            region = "us-east-1"
            capabilities = ["ec2-describe-instances"]
        "#,
            )
            .unwrap(),
        ),
        ..Default::default()
    };
    let authorize = |profile: &Profile| {
        profile.authorize_read_only(
            "work",
            &"workload".parse().unwrap(),
            ReadOnlyCapability::Ec2DescribeInstances,
            None,
        )
    };
    let original = authorize(&profile).unwrap();
    assert!(original
        .policy()
        .as_str()
        .contains(r#""aws:RequestedRegion":"us-east-1""#));
    let private = "https://vpce-099deb00b40f00e22-lj2wisx3.sts.eu-west-1.vpce.amazonaws.com";
    for (endpoint, fips, dual_stack, destination, signing_region) in [
        (
            None,
            false,
            false,
            "https://sts.us-east-1.amazonaws.com",
            "us-east-1",
        ),
        (
            None,
            true,
            false,
            "https://sts-fips.us-east-1.amazonaws.com",
            "us-east-1",
        ),
        (
            None,
            false,
            true,
            "https://sts.us-east-1.api.aws",
            "us-east-1",
        ),
        (
            None,
            true,
            true,
            "https://sts-fips.us-east-1.api.aws",
            "us-east-1",
        ),
        (Some(private), false, false, private, "eu-west-1"),
    ] {
        profile.sts_endpoint = endpoint.map(str::to_owned);
        profile.sts_use_fips = Some(fips);
        profile.sts_use_dual_stack = Some(dual_stack);
        let request = authorize(&profile).unwrap();
        assert_eq!(request.policy().as_str(), original.policy().as_str());
        let sent = capture_sts_request(issue_credentials(&request, source_credentials())).await;
        assert_eq!(sent.uri, format!("{destination}/"));
        assert_eq!(sent.signing_region.as_deref(), Some(signing_region));
    }
    profile.sts_endpoint = Some("https://sts.us-east-1.amazonaws.com".into());
    assert!(authorize(&profile).is_err());
    profile.region = Some("cn-north-1".into());
    profile.sts_endpoint = Some("https://sts.cn-north-1.amazonaws.com.cn".into());
    assert!(authorize(&profile)
        .unwrap_err()
        .to_string()
        .contains("partition"));
}

async fn exchange(body: &str, status: &str) -> (Result<ReadOnlyCredentials>, Request) {
    let request = authorized_request();
    let (endpoint, server) = serve_once(body, status).await;
    let config = client_configuration(&request, &source_credentials())
        .unwrap()
        .endpoint_url(endpoint)
        .retry_config(aws_sdk_sts::config::retry::RetryConfig::disabled())
        .build();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        issue_with_client(
            &aws_sdk_sts::Client::from_conf(config),
            &request,
            &role_session_name(request.target(), Some(&"incident-agent".parse().unwrap())),
        ),
    )
    .await
    .expect("mock STS exchange timed out");
    (result, server.await.unwrap())
}

#[tokio::test]
async fn final_role_receives_mandatory_policy_and_only_final_credentials_are_returned() {
    let (result, request) = exchange(&success(&future_expiration()), "200 OK").await;
    let credentials = result.expect("restricted session");
    let json = credentials.0.to_json().unwrap();
    assert!(json.contains("FINAL-RESTRICTED-KEY"));
    assert!(json.contains("final-token"));
    assert!(!json.contains("SOURCE"));
    assert!(!json.contains("source-"));
    assert!(request.headers.contains("Credential=SOURCE-KEY/"));
    assert!(request.headers.contains("source-token"));
    let parameters = request.parameters;
    assert_eq!(parameters["Action"], "AssumeRole");
    assert_eq!(
        parameters["RoleArn"],
        "arn:aws:iam::123456789012:role/Workload"
    );
    assert_eq!(parameters["DurationSeconds"], "900");
    assert_eq!(
        parameters["RoleSessionName"],
        "awzars-read-only.workload.incident-agent"
    );
    assert_eq!(parameters["Policy"], authorized_request().policy().as_str());
}

#[tokio::test]
async fn generic_operation_policy_is_sent_on_the_final_role_exchange() {
    let access: ReadOnlyAccess = toml::from_str(
        r#"
        [targets.workload]
        role_arn = "arn:aws:iam::123456789012:role/Workload"
        region = "ap-southeast-1"
        capabilities = ["aws-read"]
        aws_read_operations = ["dynamodb/Query"]
    "#,
    )
    .unwrap();
    let request = access
        .authorize_operation(
            &"workload".parse().unwrap(),
            &"dynamodb/Query".parse().unwrap(),
        )
        .unwrap();
    let credentials = issue_mock(&request, source_credentials(), || {})
        .await
        .unwrap();
    let output = credentials.0.to_json().unwrap();
    assert!(output.contains("FINAL-RESTRICTED-KEY"));
    assert!(!output.contains("SOURCE-KEY"));
    assert!(request.policy().as_str().contains("dynamodb:Query"));
    assert!(request.policy().as_str().contains("NotAction"));
}

#[tokio::test]
async fn rejected_or_invalid_responses_never_return_credentials_or_private_error_bodies() {
    let denied = r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
        <Error><Type>Sender</Type><Code>AccessDenied</Code><Message>PRIVATE-MARKER</Message></Error>
        <RequestId>test</RequestId></ErrorResponse>"#;
    let responses = [
        (denied.to_owned(), "403 Forbidden"),
        ("PRIVATE-MARKER".into(), "200 OK"),
        (
            success(&future_expiration()).replace("final-token", ""),
            "200 OK",
        ),
        (success("2020-01-01T00:00:00Z"), "200 OK"),
        (
            success(&future_expiration())
                .replace("<Credentials>", "<Other>")
                .replace("</Credentials>", "</Other>"),
            "200 OK",
        ),
    ];
    for (body, status) in responses {
        let (result, request) = exchange(&body, status).await;
        let error = match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("accepted invalid response"),
        };
        assert!(!error.contains("PRIVATE-MARKER"));
        assert!(!error.contains("final-secret"));
        assert!(!error.contains("source-secret"));
        assert_eq!(
            request.parameters["Policy"],
            authorized_request().policy().as_str()
        );
    }
}

#[test]
fn invalid_source_sessions_fail_before_building_a_client() {
    for source in [
        CredentialProcessOutput::new("key", "secret"),
        source_credentials().with_session_token(""),
        source_credentials().with_expiration("2020-01-01T00:00:00Z"),
        source_credentials().with_expiration("invalid"),
    ] {
        assert!(client_configuration(&authorized_request(), &source).is_err());
    }
}

#[test]
fn private_output_is_bounded_and_reauthorization_precedes_delivery() {
    let credentials = ReadOnlyCredentials(source_credentials());
    let mut output = Vec::new();
    assert!(credentials
        .write_json_after(&mut output, || Err(AwzarsError::McpAuthentication))
        .is_err());
    assert!(output.is_empty());
    let oversized =
        ReadOnlyCredentials(source_credentials().with_session_token("X".repeat(16 * 1024)));
    let error = oversized
        .write_json_after(&mut output, || Ok(()))
        .unwrap_err();
    assert!(output.is_empty());
    assert!(!error.to_string().contains("source-secret"));
    credentials
        .write_json_after(&mut output, || Ok(()))
        .unwrap();
    let decoded: CredentialProcessOutput = serde_json::from_slice(&output).unwrap();
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.session_token.as_deref(), Some("source-token"));
    assert!(output.len() <= 16 * 1024);
}

#[test]
fn session_names_attribute_target_and_client_within_sts_limits() {
    let name = |length: usize, fill: char| fill.to_string().repeat(length);
    let valid = |session: &str| {
        (2..=64).contains(&session.len())
            && session
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_+=,.@-".contains(&byte))
    };
    let target: TargetName = "workload".parse().unwrap();
    let client: McpClientName = "incident-agent".parse().unwrap();
    assert_eq!(
        role_session_name(&target, None),
        "awzars-read-only.workload"
    );
    assert_eq!(
        role_session_name(&target, Some(&client)),
        "awzars-read-only.workload.incident-agent"
    );
    for target_length in [1, 8, 23, 46, 47, 64] {
        let target: TargetName = name(target_length, 't').parse().unwrap();
        let alone = role_session_name(&target, None);
        assert!(valid(&alone), "{alone}");
        assert!(alone.starts_with("awzars-read-only.t"), "{alone}");
        for client_length in [1, 8, 23, 46, 64] {
            let client: McpClientName = format!("C{}", name(client_length - 1, 'c'))
                .parse()
                .unwrap();
            let session = role_session_name(&target, Some(&client));
            assert!(valid(&session), "{session}");
            let (_, parts) = session.split_once('.').unwrap();
            let (target_part, client_part) = parts.split_once('.').unwrap();
            assert!(!target_part.is_empty() && client_part.starts_with('C'));
            // Each part keeps at least half the budget unless it is shorter.
            assert!(target_part.len() >= target_length.min(23), "{session}");
            assert!(client_part.len() >= client_length.min(23), "{session}");
            if target_length + client_length <= 46 {
                assert_eq!(
                    target_part.len() + client_part.len(),
                    target_length + client_length
                );
            }
        }
    }
}
