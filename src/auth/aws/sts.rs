//! AWS STS AssumeRoleWithSAML integration

use crate::auth::aws::session_policy::SessionPolicy;
use crate::credential_process::protocol::CredentialProcessOutput;
use crate::error::{AwzarsError, Result};
use aws_config::environment::region::EnvironmentVariableRegionProvider;
use aws_config::imds::region::ImdsRegionProvider;
use aws_config::meta::region::RegionProviderChain;
use aws_config::profile::region::ProfileFileRegionProvider;
use aws_config::BehaviorVersion;
use aws_sdk_sts::config::http::HttpResponse;
use aws_sdk_sts::config::Region;
use aws_sdk_sts::error::SdkError;
use aws_sdk_sts::operation::assume_role_with_saml::AssumeRoleWithSAMLError;
use std::time::Duration;

/// Longest error detail shown for a request that got no answer from STS.
const ERROR_DETAIL_LIMIT: usize = 300;

/// Filter an AWS error code string down to a printable, terminal-safe subset
/// before surfacing it to the user. The SDK echoes whatever the service
/// returned, which on TLS-handshake / parse-error paths has historically been
/// arbitrary bytes; an unfiltered code could carry ANSI escape sequences and
/// rewrite the user's terminal. Restrict to ASCII alphanumerics, `_`, `-`,
/// and `.`, cap the length, and substitute a placeholder if the cleaned
/// value is empty.
pub(super) fn sanitize_aws_error_code(code: &str) -> String {
    let cleaned: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "Unknown".to_string()
    } else {
        cleaned
    }
}

/// User-facing reason for a failed `AssumeRoleWithSAML` call.
///
/// A service error shows only its sanitized code: the service message can
/// name accounts or roles. A request that got no answer (DNS, TLS, proxy,
/// timeout, invalid input) shows its cause chain, built from `Display` only,
/// because the `Debug` form (and so `DisplayErrorContext`) includes the raw
/// response. A response that could not be read gets a fixed text: its body
/// may hold credentials.
fn sts_error_message(error: &SdkError<AssumeRoleWithSAMLError, HttpResponse>) -> String {
    use aws_sdk_sts::error::ProvideErrorMetadata;
    match error {
        SdkError::ServiceError(_) => sanitize_aws_error_code(error.code().unwrap_or("Unknown")),
        SdkError::ResponseError(_) => "the STS response could not be read".to_string(),
        SdkError::ConstructionFailure(_)
        | SdkError::TimeoutError(_)
        | SdkError::DispatchFailure(_) => sanitize_error_detail(&error_chain(error)),
        _ => sanitize_error_detail(&error.to_string()),
    }
}

/// Debug-log description of a failed `AssumeRoleWithSAML` call: the error
/// variant, sanitized error code and request ID, and the HTTP status. Never
/// the error's `Debug` form or its sources: the raw response they carry can
/// hold credentials (a 200 that failed to parse).
fn describe_sdk_error(error: &SdkError<AssumeRoleWithSAMLError, HttpResponse>) -> String {
    use aws_sdk_sts::error::ProvideErrorMetadata;
    use aws_sdk_sts::operation::RequestId;
    let variant = match error {
        SdkError::ConstructionFailure(_) => "ConstructionFailure",
        SdkError::TimeoutError(_) => "TimeoutError",
        SdkError::DispatchFailure(_) => "DispatchFailure",
        SdkError::ResponseError(_) => "ResponseError",
        SdkError::ServiceError(_) => "ServiceError",
        _ => "Other",
    };
    let code = error.code().map(sanitize_aws_error_code);
    let request_id = error.request_id().map(sanitize_aws_error_code);
    let status = error.raw_response().map(|r| r.status().as_u16());
    format!(
        "variant={} code={} request_id={} status={}",
        variant,
        code.as_deref().unwrap_or("none"),
        request_id.as_deref().unwrap_or("none"),
        status.map_or_else(|| "none".to_string(), |s| s.to_string())
    )
}

/// `error` and its sources, joined with `": "`, using `Display` only.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Make an error detail safe to print: printable ASCII only (no terminal
/// escapes), URL userinfo (`://user:pass@`) removed, and at most
/// `ERROR_DETAIL_LIMIT` characters.
fn sanitize_error_detail(detail: &str) -> String {
    let printable: String = detail.chars().filter(|c| matches!(c, ' '..='~')).collect();
    let mut cleaned = String::with_capacity(printable.len());
    let mut rest = printable.as_str();
    while let Some(index) = rest.find("://") {
        let (before, after) = rest.split_at(index + 3);
        cleaned.push_str(before);
        // Characters that cannot appear unencoded in userinfo end the authority.
        let authority_end = after
            .find(|c: char| c.is_whitespace() || "/?#\"'<>`".contains(c))
            .unwrap_or(after.len());
        rest = match after[..authority_end].rfind('@') {
            Some(at) => &after[at + 1..],
            None => after,
        };
    }
    cleaned.push_str(rest);
    if cleaned.len() > ERROR_DETAIL_LIMIT {
        cleaned.truncate(ERROR_DETAIL_LIMIT);
        cleaned.push_str("...");
    }
    cleaned
}

/// Normalize a user-supplied region: trim surrounding whitespace and treat a
/// blank value as "unset" so a hand-edited `region = ""` in
/// the configured `config.toml` never becomes an empty, invalid region.
fn sanitize_region(region: Option<String>) -> Option<Region> {
    region
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .map(Region::new)
}

/// Longest wait for the instance metadata service (IMDS) when the region
/// comes from it. On EC2 it answers in milliseconds; elsewhere the SDK's
/// 1 s timeouts only delay the `us-east-1` fallback.
const IMDS_REGION_TIMEOUT: Duration = Duration::from_millis(500);

/// IMDS client for the region lookup, bounded by `IMDS_REGION_TIMEOUT`.
fn imds_region_client() -> aws_config::imds::client::Builder {
    aws_config::imds::Client::builder()
        .connect_timeout(IMDS_REGION_TIMEOUT)
        .read_timeout(IMDS_REGION_TIMEOUT)
        .operation_timeout(IMDS_REGION_TIMEOUT)
}

/// Region provider for the STS endpoint, in precedence order:
///
/// 1. the awzars profile's `region` (so a region set only in
///    the configured `config.toml` is honoured — it was previously ignored),
/// 2. the standard AWS default chain (`AWS_REGION` / `AWS_DEFAULT_REGION`,
///    `~/.aws/config`, IMDS), built here so that the IMDS lookup is bounded
///    by `IMDS_REGION_TIMEOUT`,
/// 3. a `us-east-1` fallback so `AssumeRoleWithSAML` never fails purely for
///    lack of a configured region anywhere.
fn build_region_provider(profile_region: Option<String>) -> RegionProviderChain {
    let imds = ImdsRegionProvider::builder()
        .imds_client(imds_region_client().build())
        .build();
    RegionProviderChain::first_try(sanitize_region(profile_region))
        .or_else(EnvironmentVariableRegionProvider::new())
        .or_else(ProfileFileRegionProvider::new())
        .or_else(imds)
        .or_else(Region::new("us-east-1"))
}

/// STS client for `AssumeRoleWithSAML`, built from the resolved region only.
///
/// Region honours the awzars profile first, then the AWS default chain, then
/// a us-east-1 fallback (see `build_region_provider`). Nothing else is loaded
/// from the environment or the shared config file: an endpoint override there
/// (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`, `endpoint_url`, `[services]`)
/// would send the SAML assertion to that host. The call is unsigned, so the
/// client needs no credentials.
async fn saml_sts_client(profile_region: Option<String>) -> aws_sdk_sts::Client {
    let region = build_region_provider(profile_region)
        .region()
        .await
        .unwrap_or_else(|| Region::new("us-east-1"));
    let config = aws_sdk_sts::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(region)
        .build();
    aws_sdk_sts::Client::from_conf(config)
}

/// Exchange a SAML assertion for AWS credentials
pub async fn exchange_saml_for_credentials(
    saml_assertion: &str,
    role_arn: &str,
    principal_arn: &str,
    session_duration: i32,
    profile_region: Option<String>,
    session_policy: Option<&SessionPolicy>,
) -> Result<CredentialProcessOutput> {
    let sts_client = saml_sts_client(profile_region).await;

    exchange_with_client(
        &sts_client,
        saml_assertion,
        role_arn,
        principal_arn,
        session_duration,
        session_policy,
    )
    .await
}

async fn exchange_with_client(
    sts_client: &aws_sdk_sts::Client,
    saml_assertion: &str,
    role_arn: &str,
    principal_arn: &str,
    session_duration: i32,
    session_policy: Option<&SessionPolicy>,
) -> Result<CredentialProcessOutput> {
    // Call AssumeRoleWithSAML
    // The saml_assertion should be base64-encoded
    let response = sts_client
        .assume_role_with_saml()
        .role_arn(role_arn)
        .principal_arn(principal_arn)
        .saml_assertion(saml_assertion)
        .duration_seconds(session_duration)
        .set_policy(session_policy.map(|policy| policy.as_str().to_owned()))
        .send()
        .await
        .map_err(|e| {
            // Only structured fields reach the debug log (see
            // `describe_sdk_error`); the user-facing error message is limited
            // by `sts_error_message`.
            tracing::debug!(
                "AssumeRoleWithSAML detailed error: {}",
                describe_sdk_error(&e)
            );
            AwzarsError::AwsSts(format!(
                "AssumeRoleWithSAML failed: {}",
                sts_error_message(&e)
            ))
        })?;

    // Extract credentials
    let credentials = response
        .credentials
        .ok_or_else(|| AwzarsError::AwsSts("No credentials in response".to_string()))?;

    // Extract fields - these are already Strings
    let access_key_id = credentials.access_key_id;
    let secret_access_key = credentials.secret_access_key;
    let session_token = credentials.session_token;

    // Handle expiration - convert AWS SDK DateTime to RFC3339 string
    let expiration = Some(credentials.expiration.to_string());

    Ok(CredentialProcessOutput {
        version: 1,
        access_key_id,
        secret_access_key,
        session_token: Some(session_token),
        expiration,
    })
}

#[cfg(test)]
mod session_tests;

#[cfg(test)]
mod tests {
    use super::sanitize_aws_error_code;

    #[test]
    fn passes_typical_codes_unchanged() {
        for code in [
            "InvalidIdentityToken",
            "ExpiredTokenException",
            "AccessDenied",
            "Unknown",
            "RegionDisabledException",
        ] {
            assert_eq!(sanitize_aws_error_code(code), code);
        }
    }

    #[test]
    fn strips_ansi_escape_sequences() {
        let evil = "\x1b[31mEvil\x1b[0m";
        let cleaned = sanitize_aws_error_code(evil);
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('['));
    }

    #[test]
    fn strips_control_and_non_ascii() {
        assert_eq!(
            sanitize_aws_error_code("foo\nbar\rbaz\tqux"),
            "foobarbazqux"
        );
        assert_eq!(sanitize_aws_error_code("café"), "caf");
    }

    #[test]
    fn empty_or_all_stripped_becomes_unknown() {
        assert_eq!(sanitize_aws_error_code(""), "Unknown");
        assert_eq!(sanitize_aws_error_code("\x1b[0m"), "0m"); // square brackets stripped
        assert_eq!(sanitize_aws_error_code("!!!"), "Unknown");
    }

    #[test]
    fn caps_length_to_64_chars() {
        let huge = "A".repeat(1000);
        assert_eq!(sanitize_aws_error_code(&huge).len(), 64);
    }

    #[test]
    fn sanitize_region_trims_and_drops_blank() {
        use super::sanitize_region;
        use aws_sdk_sts::config::Region;
        assert_eq!(
            sanitize_region(Some("eu-west-1".into())),
            Some(Region::new("eu-west-1"))
        );
        // Surrounding whitespace from a hand-edited config is trimmed.
        assert_eq!(
            sanitize_region(Some("  us-east-2 ".into())),
            Some(Region::new("us-east-2"))
        );
        // Blank / whitespace-only values are treated as unset, not an empty
        // (invalid) region.
        assert_eq!(sanitize_region(Some(String::new())), None);
        assert_eq!(sanitize_region(Some("   ".into())), None);
        assert_eq!(sanitize_region(None), None);
    }

    /// An IMDS endpoint that accepts connections and never answers gives up
    /// within the short bound instead of the SDK's 1 s timeouts.
    #[tokio::test]
    async fn imds_region_lookup_gives_up_quickly() {
        use aws_config::imds::region::ImdsRegionProvider;
        use std::time::{Duration, Instant};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let client = super::imds_region_client()
            .endpoint(format!("http://{}", addr))
            .unwrap()
            .build();
        let provider = ImdsRegionProvider::builder().imds_client(client).build();

        let started = Instant::now();
        assert_eq!(provider.region().await, None);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "IMDS region lookup took {:?}",
            elapsed
        );
    }

    /// Stops a request just before it is sent and records its URI.
    #[derive(Debug)]
    struct StopBeforeSending(std::sync::Arc<std::sync::Mutex<Option<String>>>);

    impl aws_sdk_sts::config::Intercept for StopBeforeSending {
        fn name(&self) -> &'static str {
            "StopBeforeSending"
        }

        fn read_before_transmit(
            &self,
            context: &aws_sdk_sts::config::interceptors::BeforeTransmitInterceptorContextRef<'_>,
            _: &aws_sdk_sts::config::RuntimeComponents,
            _: &mut aws_sdk_sts::config::ConfigBag,
        ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
            *self.0.lock().unwrap() = Some(context.request().uri().to_string());
            Err("stopped before sending".into())
        }
    }

    /// Endpoint overrides in the environment or the shared config file do not
    /// redirect the SAML exchange (#192). Runs in child processes so setting
    /// the variables cannot race with other tests. The child reads its case
    /// from `CASE`; no request leaves the process.
    #[tokio::test]
    async fn saml_exchange_ignores_configured_endpoint_overrides() {
        const CASE: &str = "AWZARS_SAML_ENDPOINT_TEST";
        const OVERRIDE: &str = "http://127.0.0.1:9";
        const VARIABLES: [&str; 4] = [
            "AWS_ENDPOINT_URL",
            "AWS_ENDPOINT_URL_STS",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
            "AWS_PROFILE",
        ];
        if std::env::var_os(CASE).is_none() {
            let directory = tempfile::tempdir().unwrap();
            let empty_file = directory.path().join("empty");
            std::fs::write(&empty_file, "").unwrap();
            let config_file = directory.path().join("config");
            std::fs::write(
                &config_file,
                format!(
                    "[default]\nendpoint_url = {OVERRIDE}\nservices = redirect\n\n\
                     [services redirect]\nsts =\n  endpoint_url = {OVERRIDE}\n"
                ),
            )
            .unwrap();
            for (case, config, endpoint) in [
                ("environment", &empty_file, Some(OVERRIDE)),
                ("config-file", &config_file, None),
            ] {
                // Re-runs this test binary itself, not an external program.
                let test_binary = std::env::current_exe().unwrap(); // nosemgrep: rust.lang.security.current-exe.current-exe
                let mut command = std::process::Command::new(test_binary);
                command
                    .args([
                        "--exact",
                        "auth::aws::sts::tests::saml_exchange_ignores_configured_endpoint_overrides",
                    ])
                    .env(CASE, case)
                    .env("AWS_CONFIG_FILE", config);
                for variable in VARIABLES {
                    command.env_remove(variable);
                }
                if let Some(endpoint) = endpoint {
                    command
                        .env("AWS_ENDPOINT_URL", endpoint)
                        .env("AWS_ENDPOINT_URL_STS", endpoint);
                }
                let output = command.output().unwrap();
                assert!(
                    output.status.success(),
                    "{case}: {} {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        }
        let uri = std::sync::Arc::new(std::sync::Mutex::new(None));
        let client = super::saml_sts_client(Some("eu-west-1".into())).await;
        let result = client
            .assume_role_with_saml()
            .role_arn("arn:aws:iam::123456789012:role/Test")
            .principal_arn("arn:aws:iam::123456789012:saml-provider/Test")
            .saml_assertion("test-saml-assertion")
            .customize()
            .interceptor(StopBeforeSending(uri.clone()))
            .send()
            .await;
        assert!(result.is_err());
        assert_eq!(
            uri.lock().unwrap().as_deref(),
            Some("https://sts.eu-west-1.amazonaws.com/")
        );
    }

    mod debug_log {
        use super::super::describe_sdk_error;
        use aws_sdk_sts::config::http::HttpResponse;
        use aws_sdk_sts::error::SdkError;
        use aws_sdk_sts::operation::assume_role_with_saml::AssumeRoleWithSAMLError;

        const BODY: &str = "<SecretAccessKey>MARKER</SecretAccessKey>";

        fn raw_response() -> HttpResponse {
            let mut response = HttpResponse::new(200u16.try_into().unwrap(), BODY.into());
            response
                .headers_mut()
                .insert("x-amzn-requestid", "request-1234");
            response
        }

        type StsError = SdkError<AssumeRoleWithSAMLError, HttpResponse>;

        /// The log line of an error that never got a response.
        fn no_response_line(variant: &str) -> String {
            format!("variant={variant} code=none request_id=none status=none")
        }

        #[test]
        fn construction_failure_logs_its_variant() {
            let error = StsError::construction_failure(std::io::Error::other("cause"));
            assert_eq!(
                describe_sdk_error(&error),
                no_response_line("ConstructionFailure")
            );
        }

        #[test]
        fn timeout_logs_its_variant() {
            let error = StsError::timeout_error(std::io::Error::other("cause"));
            assert_eq!(describe_sdk_error(&error), no_response_line("TimeoutError"));
        }

        #[test]
        fn dispatch_failure_logs_its_variant() {
            let error = StsError::dispatch_failure(aws_sdk_sts::error::ConnectorError::io(
                Box::new(std::io::Error::other("cause")),
            ));
            assert_eq!(
                describe_sdk_error(&error),
                no_response_line("DispatchFailure")
            );
        }

        #[test]
        fn unparsed_success_body_stays_out_of_the_service_error_log() {
            let error: SdkError<AssumeRoleWithSAMLError, HttpResponse> = SdkError::service_error(
                // Only the raw body holds the marker: it alone must not leak.
                AssumeRoleWithSAMLError::unhandled(std::io::Error::other("invalid XML")),
                raw_response(),
            );
            let line = describe_sdk_error(&error);
            assert!(!line.contains("MARKER"), "{line}");
            assert!(line.contains("variant=ServiceError"), "{line}");
            assert!(line.contains("request_id=request-1234"), "{line}");
            assert!(line.contains("status=200"), "{line}");
        }

        #[test]
        fn unparsed_success_body_stays_out_of_the_response_error_log() {
            let error: SdkError<AssumeRoleWithSAMLError, HttpResponse> = SdkError::response_error(
                std::io::Error::other(format!("invalid XML near {BODY}")),
                raw_response(),
            );
            let line = describe_sdk_error(&error);
            assert!(!line.contains("MARKER"), "{line}");
            assert!(line.contains("variant=ResponseError"), "{line}");
            assert!(line.contains("status=200"), "{line}");
        }
    }

    mod error_message {
        use super::super::{sanitize_error_detail, sts_error_message};
        use aws_sdk_sts::config::http::HttpResponse;
        use aws_sdk_sts::error::{ConnectorError, ErrorMetadata, SdkError};
        use aws_sdk_sts::operation::assume_role_with_saml::AssumeRoleWithSAMLError;

        type StsError = SdkError<AssumeRoleWithSAMLError, HttpResponse>;

        fn dispatch_failure(detail: &str) -> StsError {
            SdkError::dispatch_failure(ConnectorError::io(Box::new(std::io::Error::other(
                detail.to_string(),
            ))))
        }

        #[test]
        fn dispatch_failure_shows_its_cause() {
            let message = sts_error_message(&dispatch_failure(
                "dns error: failed to lookup address information",
            ));
            assert!(!message.contains("Unknown"), "{message}");
            assert!(message.contains("dispatch failure"), "{message}");
            assert!(
                message.contains("dns error: failed to lookup address information"),
                "{message}"
            );
        }

        #[test]
        fn timeout_shows_its_cause() {
            let error: StsError =
                SdkError::timeout_error(std::io::Error::other("operation timed out"));
            let message = sts_error_message(&error);
            assert!(message.contains("operation timed out"), "{message}");
        }

        #[test]
        fn cause_is_printable_capped_and_without_url_userinfo() {
            let message = sts_error_message(&dispatch_failure(
                "proxy http://someone:hunter2@proxy.example:8080/ refused \x1b[31m",
            ));
            assert!(!message.contains("someone"), "{message}");
            assert!(!message.contains("hunter2"), "{message}");
            assert!(message.contains("http://proxy.example:8080/"), "{message}");
            assert!(!message.contains('\x1b'), "{message}");

            let message = sts_error_message(&dispatch_failure(&"x".repeat(1000)));
            assert!(message.len() <= 303, "{}", message.len());
        }

        #[test]
        fn unreadable_response_hides_its_body() {
            let body = "<Credentials><SessionToken>FAKE-SESSION-TOKEN</SessionToken>";
            let error: StsError = SdkError::response_error(
                std::io::Error::other(format!("unexpected element in {body}")),
                HttpResponse::new(200u16.try_into().unwrap(), body.into()),
            );
            let message = sts_error_message(&error);
            assert!(!message.contains("FAKE-SESSION-TOKEN"), "{message}");
            assert!(!message.contains("SessionToken"), "{message}");
            assert!(!message.contains("Unknown"), "{message}");
        }

        #[test]
        fn unreadable_response_has_a_fixed_message() {
            let error: StsError = SdkError::response_error(
                std::io::Error::other("unexpected element"),
                HttpResponse::new(200u16.try_into().unwrap(), "".into()),
            );
            assert_eq!(
                sts_error_message(&error),
                "the STS response could not be read"
            );
        }

        #[test]
        fn unhandled_service_error_hides_the_body() {
            // A 200 that fails to parse surfaces as ServiceError(Unhandled).
            let error: StsError = SdkError::service_error(
                AssumeRoleWithSAMLError::unhandled(std::io::Error::other("invalid XML")),
                HttpResponse::new(
                    200u16.try_into().unwrap(),
                    "<SecretAccessKey>MARKER</SecretAccessKey>".into(),
                ),
            );
            assert_eq!(sts_error_message(&error), "Unknown");
        }

        #[test]
        fn userinfo_is_removed_only_inside_the_url_authority() {
            for (detail, expected) in [
                ("http://u:p@h/ then a@b", "http://h/ then a@b"),
                ("http://h then a@b", "http://h then a@b"),
                ("http://u:p@h then a@b", "http://h then a@b"),
                ("http://h?q then a@b", "http://h?q then a@b"),
            ] {
                assert_eq!(sanitize_error_detail(detail), expected, "{detail}");
            }
        }

        #[test]
        fn detail_is_cut_only_beyond_the_limit() {
            let exact = "x".repeat(300);
            assert_eq!(sanitize_error_detail(&exact), exact);
            let over = "x".repeat(301);
            assert_eq!(sanitize_error_detail(&over), format!("{exact}..."));
        }

        #[test]
        fn service_error_shows_only_its_code() {
            let error: StsError = SdkError::service_error(
                AssumeRoleWithSAMLError::generic(
                    ErrorMetadata::builder()
                        .code("AccessDenied")
                        .message("Not authorized for role example-role")
                        .build(),
                ),
                HttpResponse::new(403u16.try_into().unwrap(), "".into()),
            );
            let message = sts_error_message(&error);
            assert_eq!(message, "AccessDenied");
        }
    }
}
