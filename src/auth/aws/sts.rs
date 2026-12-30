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

/// Endpoint choice for `AssumeRoleWithSAML`, read only from the awzars
/// profile (`sts_endpoint`, `sts_use_fips`, `sts_use_dual_stack`). The
/// default is the SDK's regional endpoint. Built only by
/// [`SamlEndpointSettings::new`], which checks the stored values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SamlEndpointSettings {
    /// `https://<host>` of an AWS STS endpoint for the profile's region.
    endpoint: Option<String>,
    use_fips: bool,
    use_dual_stack: bool,
}

impl SamlEndpointSettings {
    /// Check the profile's STS settings. `sts_endpoint` needs the profile's
    /// own `region` and must name an AWS STS host for that region over
    /// HTTPS. It cannot be combined with the FIPS or dual-stack switches,
    /// which the SDK's endpoint rules also reject for a custom endpoint.
    pub fn new(
        region: Option<&str>,
        endpoint: Option<&str>,
        use_fips: Option<bool>,
        use_dual_stack: Option<bool>,
    ) -> std::result::Result<Self, String> {
        let use_fips = use_fips.unwrap_or(false);
        let use_dual_stack = use_dual_stack.unwrap_or(false);
        let Some(endpoint) = endpoint else {
            return Ok(Self {
                endpoint: None,
                use_fips,
                use_dual_stack,
            });
        };
        if use_fips || use_dual_stack {
            return Err("sts_endpoint cannot be combined with sts_use_fips or \
                 sts_use_dual_stack; put the FIPS or dual-stack host in sts_endpoint instead"
                .to_string());
        }
        let region = region
            .map(str::trim)
            .filter(|region| !region.is_empty())
            .ok_or_else(|| "sts_endpoint requires the profile's region to be set".to_string())?;
        Ok(Self {
            endpoint: Some(check_sts_endpoint(endpoint, region)?),
            use_fips: false,
            use_dual_stack: false,
        })
    }
}

/// DNS suffixes of a partition, as the aws-sdk-sts endpoint rules give them.
struct Partition {
    dns_suffix: &'static str,
    dual_stack_dns_suffix: &'static str,
    /// Suffix of interface VPC endpoint names, where AWS documents one.
    vpce_dns_suffix: Option<&'static str>,
}

const AWS: Partition = Partition {
    dns_suffix: "amazonaws.com",
    dual_stack_dns_suffix: "api.aws",
    vpce_dns_suffix: Some("vpce.amazonaws.com"),
};

const AWS_CN: Partition = Partition {
    dns_suffix: "amazonaws.com.cn",
    dual_stack_dns_suffix: "api.amazonwebservices.com.cn",
    vpce_dns_suffix: None,
};

/// Partition of a region named like `<area>-<name>-<number>`, following the
/// `regionRegex` of the `aws` and `aws-cn` partitions. Other partitions are
/// not accepted.
fn partition_for(region: &str) -> Option<&'static Partition> {
    let parts: Vec<&str> = region.split('-').collect();
    let [area, name, number] = parts[..] else {
        return None;
    };
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let number_ok = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    if !name_ok || !number_ok {
        return None;
    }
    match area {
        "us" | "eu" | "ap" | "sa" | "ca" | "me" | "af" | "il" | "mx" => Some(&AWS),
        "cn" => Some(&AWS_CN),
        _ => None,
    }
}

/// Check a stored `sts_endpoint` and return it as `https://<host>`.
fn check_sts_endpoint(raw: &str, region: &str) -> std::result::Result<String, String> {
    let partition = partition_for(region).ok_or_else(|| {
        format!(
            "sts_endpoint needs a region in the aws or aws-cn partition, not {:?}",
            region
        )
    })?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("sts_endpoint must be a URL without spaces or control characters".to_string());
    }
    let url = url::Url::parse(raw).map_err(|e| format!("sts_endpoint is not a valid URL: {e}"))?;
    if url.scheme() != "https" {
        return Err("sts_endpoint must start with https://".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("sts_endpoint must not contain a user name or password".to_string());
    }
    // `url` drops the default port, so `:443` is accepted.
    if url.port().is_some() {
        return Err("sts_endpoint must not name a port other than 443".to_string());
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err("sts_endpoint must not have a path, query or fragment".to_string());
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return Err("sts_endpoint must name a host, not an IP address".to_string());
    };
    if !is_sts_host(host, region, partition) {
        return Err(format!(
            "sts_endpoint host {host} is not an AWS STS endpoint for region {region}"
        ));
    }
    Ok(format!("https://{host}"))
}

/// Whether `host` is an STS endpoint for `region`: the regional, FIPS and
/// dual-stack names the SDK's endpoint rules build, or an interface VPC
/// endpoint name for the `sts` or `sts-fips` service.
fn is_sts_host(host: &str, region: &str, partition: &Partition) -> bool {
    ["sts", "sts-fips"].into_iter().any(|service| {
        let public = [partition.dns_suffix, partition.dual_stack_dns_suffix]
            .into_iter()
            .any(|suffix| host == format!("{service}.{region}.{suffix}"));
        let private = partition.vpce_dns_suffix.is_some_and(|suffix| {
            host.strip_suffix(&format!(".{service}.{region}.{suffix}"))
                .is_some_and(|label| is_vpce_label(label, region))
        });
        public || private
    })
}

/// First label of an interface VPC endpoint name: `vpce-<id>-<suffix>` for
/// the regional name, `vpce-<id>-<suffix>-<zone>` for a zonal one. `<id>` is
/// 17 hex digits, `<suffix>` 8 lowercase letters or digits, and `<zone>` the
/// region followed by one letter.
fn is_vpce_label(label: &str, region: &str) -> bool {
    let Some((id, rest)) = label
        .strip_prefix("vpce-")
        .and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    let (suffix, zone) = match rest.split_once('-') {
        Some((suffix, zone)) => (suffix, Some(zone)),
        None => (rest, None),
    };
    let id_ok = id.len() == 17
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let suffix_ok = suffix.len() == 8
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let zone_ok = zone.is_none_or(|zone| {
        zone.strip_prefix(region)
            .is_some_and(|letter| letter.len() == 1 && letter.as_bytes()[0].is_ascii_lowercase())
    });
    id_ok && suffix_ok && zone_ok
}

/// STS client for `AssumeRoleWithSAML`, built from the resolved region and
/// the profile's endpoint settings only.
///
/// Region honours the awzars profile first, then the AWS default chain, then
/// a us-east-1 fallback (see `build_region_provider`). Nothing else is loaded
/// from the environment or the shared config file: an endpoint override there
/// (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`, `endpoint_url`, `[services]`)
/// would send the SAML assertion to that host. The call is unsigned, so the
/// client needs no credentials.
async fn saml_sts_client(
    profile_region: Option<String>,
    settings: &SamlEndpointSettings,
) -> aws_sdk_sts::Client {
    let region = build_region_provider(profile_region)
        .region()
        .await
        .unwrap_or_else(|| Region::new("us-east-1"));
    let mut config = aws_sdk_sts::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(region)
        .use_fips(settings.use_fips)
        .use_dual_stack(settings.use_dual_stack);
    if let Some(endpoint) = &settings.endpoint {
        config = config.endpoint_url(endpoint);
    }
    aws_sdk_sts::Client::from_conf(config.build())
}

/// Exchange a SAML assertion for AWS credentials
pub async fn exchange_saml_for_credentials(
    saml_assertion: &str,
    role_arn: &str,
    principal_arn: &str,
    session_duration: i32,
    profile_region: Option<String>,
    endpoint_settings: &SamlEndpointSettings,
    session_policy: Option<&SessionPolicy>,
) -> Result<CredentialProcessOutput> {
    let sts_client = saml_sts_client(profile_region, endpoint_settings).await;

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

    /// URI of the `AssumeRoleWithSAML` request the SAML client would send for
    /// `region` and `settings`, stopped before it leaves the process.
    async fn saml_request_uri(
        region: &str,
        settings: &super::SamlEndpointSettings,
    ) -> Option<String> {
        let uri = std::sync::Arc::new(std::sync::Mutex::new(None));
        let client = super::saml_sts_client(Some(region.into()), settings).await;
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
        let uri = uri.lock().unwrap().clone();
        uri
    }

    const VPC_ENDPOINT: &str = "vpce-099deb00b40f00e22-lj2wisx3.sts.eu-west-1.vpce.amazonaws.com";

    /// Endpoint overrides and FIPS or dual-stack switches in the environment
    /// or the shared config file do not redirect the SAML exchange (#192),
    /// with or without a profile `sts_endpoint` (#216). Runs in child
    /// processes so setting the variables cannot race with other tests. The
    /// child reads its case from `CASE`; no request leaves the process.
    #[tokio::test]
    async fn saml_exchange_ignores_configured_endpoint_overrides() {
        const CASE: &str = "AWZARS_SAML_ENDPOINT_TEST";
        const OVERRIDE: &str = "http://127.0.0.1:9";
        const VARIABLES: [&str; 6] = [
            "AWS_ENDPOINT_URL",
            "AWS_ENDPOINT_URL_STS",
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
            "AWS_PROFILE",
            "AWS_USE_FIPS_ENDPOINT",
            "AWS_USE_DUALSTACK_ENDPOINT",
        ];
        if std::env::var_os(CASE).is_none() {
            let directory = tempfile::tempdir().unwrap();
            let empty_file = directory.path().join("empty");
            std::fs::write(&empty_file, "").unwrap();
            let config_file = directory.path().join("config");
            std::fs::write(
                &config_file,
                format!(
                    "[default]\nendpoint_url = {OVERRIDE}\nservices = redirect\n\
                     use_fips_endpoint = true\nuse_dualstack_endpoint = true\n\n\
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
                        .env("AWS_ENDPOINT_URL_STS", endpoint)
                        .env("AWS_USE_FIPS_ENDPOINT", "true")
                        .env("AWS_USE_DUALSTACK_ENDPOINT", "true");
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
        assert_eq!(
            saml_request_uri("eu-west-1", &Default::default())
                .await
                .as_deref(),
            Some("https://sts.eu-west-1.amazonaws.com/")
        );
        let settings = super::SamlEndpointSettings::new(
            Some("eu-west-1"),
            Some(&format!("https://{VPC_ENDPOINT}")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            saml_request_uri("eu-west-1", &settings).await,
            Some(format!("https://{VPC_ENDPOINT}/"))
        );
    }

    /// A profile `sts_endpoint` is where the SAML exchange is sent (#216).
    #[tokio::test]
    async fn saml_exchange_uses_the_profile_endpoint() {
        for endpoint in [
            format!("https://{VPC_ENDPOINT}"),
            format!("https://{VPC_ENDPOINT}/"),
            format!("https://{VPC_ENDPOINT}:443"),
        ] {
            let settings =
                super::SamlEndpointSettings::new(Some("eu-west-1"), Some(&endpoint), None, None)
                    .unwrap();
            assert_eq!(
                saml_request_uri("eu-west-1", &settings).await,
                Some(format!("https://{VPC_ENDPOINT}/")),
                "{endpoint}"
            );
        }
    }

    /// The profile's FIPS and dual-stack switches let the SDK pick the
    /// endpoint (#216).
    #[tokio::test]
    async fn saml_exchange_honours_profile_fips_and_dual_stack() {
        for (fips, dual_stack, expected) in [
            (None, None, "https://sts.us-east-1.amazonaws.com/"),
            (
                Some(false),
                Some(false),
                "https://sts.us-east-1.amazonaws.com/",
            ),
            (
                Some(true),
                None,
                "https://sts-fips.us-east-1.amazonaws.com/",
            ),
            (None, Some(true), "https://sts.us-east-1.api.aws/"),
            (
                Some(true),
                Some(true),
                "https://sts-fips.us-east-1.api.aws/",
            ),
        ] {
            let settings =
                super::SamlEndpointSettings::new(Some("us-east-1"), None, fips, dual_stack)
                    .unwrap();
            assert_eq!(
                saml_request_uri("us-east-1", &settings).await.as_deref(),
                Some(expected),
                "fips={fips:?} dual_stack={dual_stack:?}"
            );
        }
    }

    mod endpoint_settings {
        use super::super::SamlEndpointSettings;

        fn check(region: Option<&str>, endpoint: &str) -> Result<SamlEndpointSettings, String> {
            SamlEndpointSettings::new(region, Some(endpoint), None, None)
        }

        #[test]
        fn accepts_sts_hosts_for_the_region() {
            for (region, host) in [
                ("us-east-1", "sts.us-east-1.amazonaws.com"),
                ("us-east-1", "sts-fips.us-east-1.amazonaws.com"),
                ("us-east-1", "sts.us-east-1.api.aws"),
                ("us-east-1", "sts-fips.us-east-1.api.aws"),
                ("eu-west-1", "sts.eu-west-1.amazonaws.com"),
                (
                    "us-east-2",
                    "vpce-099deb00b40f00e22-lj2wisx3.sts.us-east-2.vpce.amazonaws.com",
                ),
                (
                    "us-east-2",
                    "vpce-099deb00b40f00e22-lj2wisx3-us-east-2c.sts.us-east-2.vpce.amazonaws.com",
                ),
                (
                    "us-east-2",
                    "vpce-099deb00b40f00e22-lj2wisx3.sts-fips.us-east-2.vpce.amazonaws.com",
                ),
                ("cn-north-1", "sts.cn-north-1.amazonaws.com.cn"),
                ("cn-north-1", "sts-fips.cn-north-1.amazonaws.com.cn"),
                ("cn-north-1", "sts.cn-north-1.api.amazonwebservices.com.cn"),
                (
                    "cn-northwest-1",
                    "sts-fips.cn-northwest-1.api.amazonwebservices.com.cn",
                ),
            ] {
                let settings = check(Some(region), &format!("https://{host}"))
                    .unwrap_or_else(|e| panic!("{host}: {e}"));
                assert_eq!(settings.endpoint, Some(format!("https://{host}")));
                // Case and a trailing slash are normalized.
                let upper = format!("HTTPS://{}/", host.to_uppercase());
                assert_eq!(check(Some(region), &upper).unwrap(), settings, "{upper}");
            }
        }

        #[test]
        fn rejects_other_hosts_and_url_forms() {
            const NOT_STS: &str = "is not an AWS STS endpoint for region us-east-1";
            const PARTS: &str = "must not have a path, query or fragment";
            const USERINFO: &str = "must not contain a user name or password";
            const CHARACTERS: &str = "without spaces or control characters";
            for (endpoint, expected) in [
                ("", CHARACTERS),
                (" https://sts.us-east-1.amazonaws.com", CHARACTERS),
                ("https://sts.us-east-1.amazonaws.com\n", CHARACTERS),
                ("sts.us-east-1.amazonaws.com", "is not a valid URL"),
                ("http://sts.us-east-1.amazonaws.com", "must start with https://"),
                ("file:///etc/passwd", "must start with https://"),
                ("https://sts.us-east-1.amazonaws.com:8443", "port other than 443"),
                ("https://sts.us-east-1.amazonaws.com:80", "port other than 443"),
                ("https://user!@sts.us-east-1.amazonaws.com", USERINFO),
                (
                    concat!("https://user", ":", "pass!@sts.us-east-1.amazonaws.com"),
                    USERINFO,
                ),
                ("https://sts.us-east-1.amazonaws.com@evil.example", USERINFO),
                ("https://sts.us-east-1.amazonaws.com/path", PARTS),
                ("https://sts.us-east-1.amazonaws.com?x=1", PARTS),
                ("https://sts.us-east-1.amazonaws.com?", PARTS),
                ("https://sts.us-east-1.amazonaws.com#top", PARTS),
                ("https://evil.example/sts.us-east-1.amazonaws.com", PARTS),
                ("https://evil.example?sts.us-east-1.amazonaws.com", PARTS),
                ("https://127.0.0.1", "not an IP address"),
                ("https://[::1]", "not an IP address"),
                ("https://sts.us-east-1.amazonaws.com.", NOT_STS),
                ("https://sts.us-east-1.amazonaws.com.evil.example", NOT_STS),
                ("https://evilsts.us-east-1.amazonaws.com", NOT_STS),
                ("https://x.sts.us-east-1.amazonaws.com", NOT_STS),
                ("https://sts.amazonaws.com", NOT_STS),
                ("https://sts.us-west-2.amazonaws.com", NOT_STS),
                ("https://sts.us-east-1.amazonaws.com.cn", NOT_STS),
                ("https://sts.us-east-1.api.amazonwebservices.com.cn", NOT_STS),
                ("https://iam.us-east-1.amazonaws.com", NOT_STS),
                ("https://sts.us-east-1.vpce.amazonaws.com", NOT_STS),
                (
                    "https://vpce-099deb00b40f00e22-lj2wisx3.sts.us-west-2.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e22-lj2wisx3-us-west-2a.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e22-lj2wisx3-us-east-1.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e22-lj2wisx3-us-east-1ab.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e2-lj2wisx3.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e2g-lj2wisx3.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e22-lj2wisx.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e22-lj2wis_3.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpc-099deb00b40f00e22-lj2wisx3.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://evil.vpce-099deb00b40f00e22-lj2wisx3.sts.us-east-1.vpce.amazonaws.com",
                    NOT_STS,
                ),
                (
                    "https://vpce-099deb00b40f00e22-lj2wisx3.sts.us-east-1.vpce.amazonaws.com.evil.example",
                    NOT_STS,
                ),
            ] {
                let error = check(Some("us-east-1"), endpoint)
                    .expect_err(&format!("accepted {endpoint:?}"));
                assert!(error.contains(expected), "{endpoint:?}: {error}");
            }
        }

        #[test]
        fn rejects_hosts_of_another_partition() {
            for (region, host) in [
                ("cn-north-1", "sts.cn-north-1.amazonaws.com"),
                ("cn-north-1", "sts.cn-north-1.api.aws"),
                (
                    "cn-north-1",
                    "vpce-099deb00b40f00e22-lj2wisx3.sts.cn-north-1.vpce.amazonaws.com",
                ),
            ] {
                let error = check(Some(region), &format!("https://{host}")).unwrap_err();
                assert!(
                    error.contains("is not an AWS STS endpoint for region cn-north-1"),
                    "{host}: {error}"
                );
            }
        }

        /// Each region is rejected for its name alone: the host is the one
        /// the SDK would build for it.
        #[test]
        fn rejects_unsupported_or_malformed_regions() {
            for (region, host) in [
                ("us-gov-west-1", "sts.us-gov-west-1.amazonaws.com"),
                ("us-iso-east-1", "sts.us-iso-east-1.c2s.ic.gov"),
                ("eusc-de-east-1", "sts.eusc-de-east-1.amazonaws.eu"),
                ("aws-global", "sts.amazonaws.com"),
                ("US-EAST-1", "sts.us-east-1.amazonaws.com"),
                ("xx-east-1", "sts.xx-east-1.amazonaws.com"),
                // Only the name is malformed.
                ("us--1", "sts.us--1.amazonaws.com"),
                ("us-ea_st-1", "sts.us-ea_st-1.amazonaws.com"),
                ("us-East-1", "sts.us-East-1.amazonaws.com"),
                // Only the number is malformed.
                ("us-east-x", "sts.us-east-x.amazonaws.com"),
                ("us-east-1a", "sts.us-east-1a.amazonaws.com"),
                ("us-east-", "sts.us-east-.amazonaws.com"),
            ] {
                let error = check(Some(region), &format!("https://{host}"))
                    .expect_err(&format!("accepted {region} {host}"));
                assert!(
                    error.contains("sts_endpoint needs a region in the aws or aws-cn partition"),
                    "{region} {host}: {error}"
                );
            }
        }

        #[test]
        fn endpoint_requires_the_profile_region() {
            for region in [None, Some(""), Some("  ")] {
                let error = check(region, "https://sts.us-east-1.amazonaws.com").unwrap_err();
                assert!(error.contains("region"), "{error}");
            }
            // Surrounding whitespace in a hand-edited region is trimmed.
            assert!(check(Some(" us-east-1 "), "https://sts.us-east-1.amazonaws.com").is_ok());
        }

        #[test]
        fn endpoint_cannot_be_combined_with_fips_or_dual_stack() {
            let endpoint = Some("https://sts.us-east-1.amazonaws.com");
            for (fips, dual_stack) in [
                (Some(true), None),
                (None, Some(true)),
                (Some(true), Some(true)),
            ] {
                let error =
                    SamlEndpointSettings::new(Some("us-east-1"), endpoint, fips, dual_stack)
                        .unwrap_err();
                assert!(error.contains("sts_use_fips"), "{error}");
                assert!(error.contains("sts_use_dual_stack"), "{error}");
            }
            assert!(SamlEndpointSettings::new(
                Some("us-east-1"),
                endpoint,
                Some(false),
                Some(false)
            )
            .is_ok());
        }

        #[test]
        fn switches_need_no_region_or_endpoint() {
            let settings = SamlEndpointSettings::new(None, None, Some(true), Some(true)).unwrap();
            assert!(settings.use_fips && settings.use_dual_stack);
            assert!(settings.endpoint.is_none());
            assert_eq!(
                SamlEndpointSettings::new(None, None, None, None).unwrap(),
                SamlEndpointSettings::default()
            );
        }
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
