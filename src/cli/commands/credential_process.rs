//! Credential process command implementation

use crate::browser::chromium::AzureLoginBrowser;
use crate::cli::args::Args;
use crate::cli::args::Command;
use crate::cli::commands::login::{perform_login, persist_credentials, LoginParams};
use crate::config::{self, Config, Profile};
use crate::credential_process::protocol::{write_credentials_json, CredentialProcessOutput};
use crate::error::{AwzarsError, Result};

/// Execute the credential-process command
pub async fn execute(args: &Args) -> Result<()> {
    let (refresh, cli_headless, cli_no_sandbox, cli_allow_insecure) = match &args.command {
        Command::CredentialProcess {
            refresh,
            headless,
            no_sandbox,
            allow_insecure_remote_chrome,
        } => (
            *refresh,
            *headless,
            *no_sandbox,
            *allow_insecure_remote_chrome,
        ),
        _ => return Err(AwzarsError::Config("Invalid command".to_string())),
    };

    // Load configuration to verify profile exists
    let config = Config::load()?;
    let profile = config.get_profile(&args.profile)?;
    let (credentials, _refresh_guard) = load_credentials(
        args,
        profile,
        refresh,
        cli_headless,
        cli_no_sandbox,
        cli_allow_insecure,
    )
    .await?;
    write_credentials_json(&credentials)
}

pub(super) async fn load_credentials(
    args: &Args,
    profile: &Profile,
    refresh: bool,
    cli_headless: bool,
    cli_no_sandbox: bool,
    cli_allow_insecure: bool,
) -> Result<(
    CredentialProcessOutput,
    Option<crate::auth::credentials::CredentialRefreshGuard>,
)> {
    // Gate: password lock and/or AI consent. AWS CLI typically inherits the
    // parent shell's stdin when invoking us as a credential_process subprocess,
    // so when stdin is a TTY we let `enforce` inline-prompt for the password
    // (`allow_inline_prompt = true`) — the unlock token is then written for the
    // session and subsequent calls in the same TTY skip the prompt. AI markers
    // still refuse the inline prompt (security: never read a password under AI
    // gaze; user must run `awzars unlock --allow-ai` explicitly).
    // AI consent requires terminal stderr too; AWS CLI pipes it, so callers
    // without consent receive the explicit `unlock --allow-ai` guidance.
    crate::auth::lock::enforce(&args.profile, profile, true, false)?;

    load_source_credentials(
        &args.profile,
        profile,
        RefreshOptions {
            refresh,
            quiet: args.quiet,
            headless: cli_headless,
            no_sandbox: cli_no_sandbox,
            allow_insecure: cli_allow_insecure,
        },
    )
    .await
}

/// The authenticated path can return only policy-restricted final credentials.
/// `client` is the name `authenticated` was verified against; it is recorded
/// in the session name.
pub(super) async fn issue_mcp_credentials(
    authenticated: &crate::config::AuthenticatedMcpRequest<'_>,
    client: &crate::auth::mcp::McpClientName,
) -> Result<crate::auth::aws::read_only::ReadOnlyCredentials> {
    issue_mcp_credentials_with(authenticated, |request, source| {
        crate::auth::aws::read_only::issue_credentials_for_client(request, client, source)
    })
    .await
}

async fn issue_mcp_credentials_with<'a, F>(
    authenticated: &'a crate::config::AuthenticatedMcpRequest<'_>,
    issue: impl FnOnce(&'a crate::config::AuthorizedReadOnlyRequest, CredentialProcessOutput) -> F,
) -> Result<crate::auth::aws::read_only::ReadOnlyCredentials>
where
    F: std::future::Future<Output = Result<crate::auth::aws::read_only::ReadOnlyCredentials>>,
{
    // This path never starts a sign-in: it uses only the stored source
    // session, which the user renews with `awzars login` in a terminal.
    let profile = authenticated.profile();
    let identity = crate::auth::credentials::credential_identity(
        &profile.azure.tenant_id,
        &profile.azure.app_id_uri,
        profile.role_arn.as_deref(),
    );
    let source = crate::auth::credentials::try_load_credentials(
        authenticated.profile_name(),
        &identity,
        profile.azure.session_duration,
        false,
    )?
    .ok_or(AwzarsError::CredentialExpired)?;
    issue(authenticated.request(), source).await
}

struct RefreshOptions {
    refresh: bool,
    quiet: bool,
    headless: bool,
    no_sandbox: bool,
    allow_insecure: bool,
}

async fn load_source_credentials(
    profile_name: &str,
    profile: &Profile,
    options: RefreshOptions,
) -> Result<(
    CredentialProcessOutput,
    Option<crate::auth::credentials::CredentialRefreshGuard>,
)> {
    // Valid stored credentials need no lock, so they are returned without
    // waiting behind another process's browser sign-in (#23).
    let session_duration = profile.azure.session_duration;
    let identity = crate::auth::credentials::credential_identity(
        &profile.azure.tenant_id,
        &profile.azure.app_id_uri,
        profile.role_arn.as_deref(),
    );
    if let Some(creds) = crate::auth::credentials::try_load_credentials(
        profile_name,
        &identity,
        session_duration,
        options.refresh,
    )? {
        return Ok((creds, None));
    }

    // On a miss, check again after taking the process lock so waiters see the
    // credentials persisted by the previous holder before considering another
    // browser. The guard is kept until the credentials are written to stdout.
    let (credentials, refresh_guard) = crate::auth::credentials::refresh_under_lock(
        profile_name,
        || {
            crate::auth::credentials::try_load_credentials(
                profile_name,
                &identity,
                session_duration,
                options.refresh,
            )
        },
        move || async move {
            refresh_credentials(
                profile_name,
                profile,
                options.quiet,
                options.headless,
                options.no_sandbox,
                options.allow_insecure,
            )
            .await
        },
    )
    .await?;
    Ok((credentials, Some(refresh_guard)))
}

/// Credentials expired or missing: re-authenticate with the browser and
/// persist the result. Runs while the caller holds the refresh lock.
async fn refresh_credentials(
    profile_name: &str,
    profile: &Profile,
    quiet: bool,
    cli_headless: bool,
    cli_no_sandbox: bool,
    cli_allow_insecure: bool,
) -> Result<CredentialProcessOutput> {
    // Credentials expired or missing — auto-login
    tracing::info!("No reusable AWS credentials found; attempting automatic re-authentication");
    profile.validate_app_id_uri(profile_name)?;
    profile.validate_role_arn(profile_name)?;
    let sts_endpoint = profile.saml_endpoint_settings(profile_name)?;

    let role_arn = profile.role_arn.clone().ok_or_else(|| {
        AwzarsError::Config(format!(
            "role_arn is not set for profile '{p}'. credential-process is \
             non-interactive and cannot prompt for one.\n\
             \n\
             Fix it one of two ways:\n  \
             1. Run an interactive login once: `awzars login --profile {p}` \
             — pick a role from the list and it will be saved to the profile.\n  \
             2. Set it manually: `awzars configure --profile {p} \
             --role-arn arn:aws:iam::<account>:role/<name>`.",
            p = profile_name,
        ))
    })?;

    // Resolve browser flags: CLI > profile config > credential-process defaults
    // Credential-process is always non-interactive, so headless and remember_me
    // default to true (unless the CLI flag or profile config explicitly overrides).
    let headless = cli_headless || profile.headless.unwrap_or(true);
    let no_sandbox = cli_no_sandbox || profile.no_sandbox.unwrap_or(false);
    // The persisted setting allows ws:// only to loopback; the flag, any host.
    let allow_insecure = crate::browser::chromium::InsecureRemoteChrome::resolve(
        cli_allow_insecure,
        profile.allow_insecure_remote_chrome.unwrap_or(false),
    );
    let remember_me = profile.remember_me.unwrap_or(true);

    // Pre-flight: when using local Chrome for re-auth, verify a session exists.
    // Skip this check when CHROME_REMOTE_URL is set (remote Chrome manages its own sessions).
    let using_remote = std::env::var("CHROME_REMOTE_URL").is_ok();
    let has_cookies = !using_remote && AzureLoginBrowser::has_cookie_store(profile_name);
    validate_headless_session_policy(
        profile_name,
        headless,
        remember_me,
        using_remote,
        has_cookies,
    )?;
    if headless && !using_remote {
        let has_session = config::chromium_data_dir(profile_name)
            .map(|d| d.exists())
            .unwrap_or(false);
        if !has_cookies && !has_session {
            return Err(AwzarsError::Browser(format!(
                "No persistent browser session found for profile '{}'. \
                 Credential-process requires a prior interactive login to establish \
                 a browser session.\n\
                 \n\
                 Fix: Run `awzars login --profile {} --remember-me` first (opens a \
                 browser window for interactive authentication), then \
                 credential-process will automatically reuse the session for \
                 headless re-authentication.",
                profile_name, profile_name
            )));
        }
    }

    let params = LoginParams {
        quiet,
        profile_name: profile_name.to_string(),
        tenant_id: profile.azure.tenant_id.clone(),
        app_id_uri: profile.azure.app_id_uri.clone(),
        role_arn: Some(role_arn),
        region: profile.region.clone(),
        sts_endpoint,
        session_duration: profile.azure.session_duration,
        session_policy: None,
        headless,
        no_sandbox,
        remember_me,
        allow_insecure_remote_chrome: allow_insecure,
    };

    let outcome = perform_login(&params).await?;
    let identity = crate::auth::credentials::credential_identity(
        &params.tenant_id,
        &params.app_id_uri,
        Some(&outcome.role_arn),
    );
    persist_credentials(&outcome.credentials, profile_name, &identity)?;
    Ok(outcome.credentials)
}

/// Refuse a local headless refresh that cannot sign in.
///
/// With `remember_me = false`, Chrome starts from a temporary profile, so the
/// only session it can use is a saved cookie store (`cookies.enc`, for example
/// from a remote Chrome sign-in), injected into that profile. Without one the
/// headless browser could only time out. Remote Chrome manages its own session.
fn validate_headless_session_policy(
    profile_name: &str,
    headless: bool,
    remember_me: bool,
    using_remote: bool,
    has_cookie_store: bool,
) -> Result<()> {
    if headless && !remember_me && !using_remote && !has_cookie_store {
        return Err(AwzarsError::Config(format!(
            "Profile '{profile_name}' sets remember_me = false and has no saved browser \
             session, so a local headless refresh cannot sign in. Set remember_me = true and run \
             `awzars login --profile {profile_name} --remember-me`, or set headless = false \
             to sign in using a visible browser."
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "credential_process_mcp_tests.rs"]
mod mcp_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_headless_refresh_requires_session_persistence() {
        let error =
            validate_headless_session_policy("work", true, false, false, false).unwrap_err();
        assert!(matches!(error, AwzarsError::Config(_)));
        assert!(error.to_string().contains("remember_me = false"));
        for (headless, remembered, remote) in [
            (true, true, false),
            (false, false, false),
            (true, false, true),
        ] {
            validate_headless_session_policy("work", headless, remembered, remote, false).unwrap();
        }
    }

    #[test]
    fn saved_cookie_store_allows_headless_refresh_without_remember_me() {
        // remember_me = false starts Chrome from a temporary profile; a saved
        // cookies.enc is injected into it, so the refresh can still sign in.
        validate_headless_session_policy("work", true, false, false, true).unwrap();
    }

    #[tokio::test]
    async fn cached_credential_process_does_not_wait_for_the_refresh_lock() {
        use crate::auth::credentials::refresh_lock::test_support;
        use clap::Parser;
        if let Ok(directory) = std::env::var(test_support::CHILD_DIRECTORY_ENV) {
            test_support::prepare_cached_default_profile(&directory);
            let arguments = ["awzars", "credential-process"];
            execute(&Args::try_parse_from(arguments).unwrap())
                .await
                .unwrap();
            return;
        }
        let output = test_support::run_child_while_lock_held(
            "cli::commands::credential_process::tests::cached_credential_process_does_not_wait_for_the_refresh_lock",
        );
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("\"Version\""), "{stdout}");
        assert!(stdout.contains("cached-output"), "{stdout}");
    }

    #[tokio::test]
    async fn refresh_rejects_invalid_stored_app_id_uri_as_config_error() {
        let mut profile = Profile::new(crate::config::AzureConfig::new(
            "11111111-2222-3333-4444-aaaaaaaaaaaa",
            "http://example.com/saml",
        ));
        profile.role_arn = Some("arn:aws:iam::123456789012:role/Example".to_string());
        let error = refresh_credentials("app-id-uri-check", &profile, true, false, false, false)
            .await
            .unwrap_err();
        let AwzarsError::Config(message) = &error else {
            panic!("expected a config error, got {error:?}");
        };
        assert!(message.contains("'app-id-uri-check'"), "{message}");
        assert!(message.contains("app_id_uri"), "{message}");
    }

    #[tokio::test]
    async fn refresh_rejects_stored_role_arn_outside_the_aws_partition() {
        for partition in ["aws-cn", "aws-us-gov"] {
            let mut profile = Profile::new(crate::config::AzureConfig::new(
                "11111111-2222-3333-4444-aaaaaaaaaaaa",
                "https://signin.aws.amazon.com/saml",
            ));
            profile.role_arn = Some(format!("arn:{partition}:iam::123456789012:role/Example"));
            let error = refresh_credentials("role-arn-check", &profile, true, false, false, false)
                .await
                .unwrap_err();
            let AwzarsError::Config(message) = &error else {
                panic!("expected a config error, got {error:?}");
            };
            assert!(message.contains("'role-arn-check'"), "{message}");
            assert!(message.contains("role_arn"), "{message}");
            assert!(message.contains("only the `aws` partition"), "{message}");
        }
    }
}
