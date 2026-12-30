//! awzars: Modern Rust-based Azure AD to AWS credential federation

use awzars::cli::{Args, Command};
use awzars::error::AwzarsError;
use clap::Parser;
use std::io::IsTerminal;
use std::process::ExitCode;
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let private_credentials = matches!(
        &args.command,
        Command::ReadOnly {
            client: Some(_),
            ..
        }
    );
    let private_output = private_credentials || matches!(&args.command, Command::EnrollMcp { .. });
    // Operator read-only sessions print the same restricted keys, so they get
    // the same core-dump protection; logging and errors stay normal for them.
    let protect_secrets = private_output || matches!(&args.command, Command::ReadOnly { .. });
    install_panic_hook(private_output);
    if protect_secrets {
        if let Err(error) = awzars::auth::mcp::protect_process_secrets() {
            eprintln!("Error: {error}");
            return ExitCode::from(2);
        }
    }

    // Apply --config-dir / AWZARS_CONFIG_DIR before anything else touches
    // config_dir(), so the override is honored consistently.
    if let Some(ref dir) = args.config_dir {
        if let Err(e) = awzars::config::set_config_dir_override(dir) {
            eprintln!("Error: {}", e);
            return ExitCode::from(2);
        }
    }

    // Setup logging
    let log_filter = if private_output {
        EnvFilter::new("off")
    } else if args.quiet {
        EnvFilter::new("error")
    } else {
        user_log_filter(args.verbose, std::env::var("RUST_LOG").ok().as_deref())
    };
    log_subscriber(log_filter).init();

    let operation = run(args);
    tokio::pin!(operation);
    let result = tokio::select! {
        result = &mut operation => result,
        error = awzars::util::interrupt::wait() => {
            // Keep the command alive long enough to close Chrome and restore the tty.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), &mut operation).await;
            Err(error)
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if private_credentials {
                eprintln!("Error: {}", match &e {
                    AwzarsError::McpAuthentication => "MCP authentication or authorization failed",
                    _ => "Restricted session unavailable; check configuration and source authentication in your own terminal",
                });
            } else {
                eprintln!("Error: {}", e);
            }
            ExitCode::from(error_to_exit_code(&e))
        }
    }
}

async fn run(args: Args) -> awzars::error::Result<()> {
    match &args.command {
        Command::Login { .. } => awzars::cli::commands::login::execute(&args).await,
        Command::Configure { .. } => awzars::cli::commands::configure::execute(&args).await,
        Command::ListRoles { .. } => awzars::cli::commands::list_roles::execute(&args).await,
        Command::CredentialProcess { .. } => {
            awzars::cli::commands::credential_process::execute(&args).await
        }
        Command::ReadOnly { .. } => awzars::cli::commands::read_only::execute(&args).await,
        Command::ReadCatalog {
            service,
            aws_operation,
            offset,
        } => {
            let catalog = awzars::auth::aws::read_only::catalog::describe(
                aws_operation.as_ref(),
                service.as_deref(),
                *offset,
            )?;
            println!("{}", serde_json::to_string(&catalog)?);
            Ok(())
        }
        Command::EnrollMcp { .. } | Command::RevokeMcp { .. } | Command::SetMcpAccess { .. } => {
            awzars::cli::commands::mcp_client::execute(&args)
        }
        Command::ClearCache { yes } => {
            awzars::config::Config::load()?.get_profile(&args.profile)?;
            if !*yes {
                if !std::io::stdin().is_terminal() {
                    return Err(AwzarsError::Dialog(
                        "can't ask for confirmation because stdin is not a terminal; \
                         pass --yes to clear without asking"
                            .into(),
                    ));
                }
                let prompt = format!(
                    "Clear cached credentials for profile '{}'? Next AWS call will sign in again (silently if the browser session is remembered).",
                    args.profile
                );
                let confirmed = dialoguer::Confirm::new()
                    .with_prompt(&prompt)
                    .default(false)
                    .interact()
                    .map_err(|e| AwzarsError::Dialog(e.to_string()))?;
                if !confirmed {
                    if !args.quiet {
                        println!("Aborted.");
                    }
                    return Ok(());
                }
            }
            awzars::config::cleanup::clear_stored_credentials(&args.profile)?;
            if !args.quiet {
                println!(
                    "Stored credentials cleared for profile '{}'; the remembered browser session is kept",
                    args.profile
                );
            }
            Ok(())
        }
        Command::DeleteProfile { yes } => {
            awzars::cli::commands::delete_profile::run(&args.profile, *yes, args.quiet)
        }
        Command::Tui => awzars::cli::commands::tui::execute(&args).await,
        Command::SetPassword { remove } => {
            awzars::cli::commands::set_password::run(&args.profile, *remove, args.quiet)
        }
        Command::Unlock {
            allow_ai,
            ttl_hours,
            allow_long_ttl,
            no_expire,
        } => awzars::cli::commands::unlock::run(
            &args.profile,
            *allow_ai,
            *ttl_hours,
            *allow_long_ttl,
            *no_expire,
            args.quiet,
        ),
        Command::Lock => awzars::cli::commands::lock::run(&args.profile, args.quiet),
        Command::Completions { shell } => awzars::cli::commands::completions::execute(*shell),
    }
}

/// Install a panic hook that restores terminal state and wipes in-process
/// key material before the default handler prints the panic and aborts.
///
/// `panic = "abort"` (release profile) skips Drop, so Zeroize impls do not
/// run during a panic. The hook wires up best-effort cleanup so a TUI panic
/// does not leave the user's shell in raw mode and does not leave cookie
/// keys in heap memory longer than necessary.
fn install_panic_hook(private_output: bool) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = crossterm::terminal::disable_raw_mode();
        awzars::browser::cookie_crypto::cleanup_keys();
        if private_output {
            eprintln!("Error: MCP operation failed unexpectedly");
            return;
        }
        let _ = crossterm::execute!(
            std::io::stdout(),
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::event::DisableMouseCapture,
            crossterm::cursor::Show,
        );
        default_hook(info);
    }));
}

/// Default log filter used when `RUST_LOG` is not set.
///
/// At the default level, chromiumoxide's handler is held to `error`: it logs a
/// `WS Invalid message` warning for every CDP message it cannot parse, which is
/// harmless during login (#48). Its only other event at warn or above is the
/// connection error, which still shows. `-v` or `RUST_LOG` shows the warnings.
///
/// `-vv` and `-vvv` raise only awzars itself; dependencies stay at `info`,
/// because several of them print request and message payloads at `debug` and
/// `trace` (see [`log_subscriber`]).
fn default_log_filter(verbose: u8) -> &'static str {
    match verbose {
        0 => "warn,chromiumoxide::handler=error",
        1 => "info",
        2 => "awzars=debug,info",
        _ => "awzars=trace,info",
    }
}

/// Log filter from `RUST_LOG` when it is set and valid, else from `-v`.
fn user_log_filter(verbose: u8, rust_log: Option<&str>) -> EnvFilter {
    rust_log
        .and_then(|directives| EnvFilter::try_new(directives).ok())
        .unwrap_or_else(|| EnvFilter::new(default_log_filter(verbose)))
}

/// Dependency debug logs can contain cookies, assertions and credentials.
/// Match module boundaries explicitly, since EnvFilter matches prefixes.
fn log_subscriber(filter: EnvFilter) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .finish()
        .with(tracing_subscriber::filter::filter_fn(|metadata| {
            *metadata.level() <= tracing::Level::INFO
                || metadata.target() == "awzars"
                || metadata.target().starts_with("awzars::")
        }))
}

fn error_to_exit_code(e: &AwzarsError) -> u8 {
    match e {
        AwzarsError::McpAuthentication => 12,
        AwzarsError::Interrupted(signal) => 128 + signal,
        AwzarsError::Config(_) => 2,
        AwzarsError::AzureAuth(_) => 3,
        AwzarsError::Saml(_) => 3,
        AwzarsError::AwsSts(_) => 5,
        AwzarsError::Browser(_) => 4,
        AwzarsError::Storage(_) => 5,
        AwzarsError::Network(_) => 4,
        AwzarsError::ProfileNotFound(_) => 2,
        AwzarsError::NoRolesAvailable => 3,
        AwzarsError::RoleNotInAssertion { .. } => 3,
        AwzarsError::CredentialExpired => 5,
        AwzarsError::Tui(_) => 6,
        AwzarsError::UserQuit => 0,
        AwzarsError::Cache(_) => 5,
        AwzarsError::Keyring(_) => 5,
        AwzarsError::Dialog(_) => 6,
        AwzarsError::Io(_) => 1,
        AwzarsError::Json(_) => 1,
        // Only config.toml is read or written as TOML, so this is a config error.
        AwzarsError::Toml(_) => 2,
        AwzarsError::Http(_) => 4,
        AwzarsError::LockedProfile { .. } => 7,
        AwzarsError::AiContextBlocked { .. } => 8,
        AwzarsError::LockVerificationFailed => 9,
        AwzarsError::LockRequiresTty => 10,
        AwzarsError::RefreshLockTimeout { .. } => 5,
        AwzarsError::SessionUnlockUnavailable => 11,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Level;

    #[test]
    fn private_panic_diagnostics_never_echo_payload_or_write_terminal_controls() {
        const CHILD: &str = "AWZARS_PRIVATE_PANIC_TEST";
        if std::env::var_os(CHILD).is_some() {
            install_panic_hook(true);
            assert!(std::panic::catch_unwind(|| panic!("PRIVATE-PANIC-PAYLOAD")).is_err());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::private_panic_diagnostics_never_echo_payload_or_write_terminal_controls",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE-PANIC-PAYLOAD"));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("MCP operation failed unexpectedly")
        );
        assert!(!output.stdout.contains(&0x1b));
    }

    /// Evaluates `check` with `filter` installed as the active subscriber.
    fn enabled_under(filter: &str, check: impl FnOnce() -> bool) -> bool {
        let subscriber = tracing_subscriber::registry().with(EnvFilter::new(filter));
        tracing::subscriber::with_default(subscriber, check)
    }

    #[test]
    fn default_filter_hides_cdp_invalid_message_warnings() {
        let filter = default_log_filter(0);
        assert!(!enabled_under(filter, || tracing::enabled!(
            target: "chromiumoxide::handler",
            Level::WARN
        )));
        // The handler's connection error and other warnings still show.
        assert!(enabled_under(filter, || tracing::enabled!(
            target: "chromiumoxide::handler",
            Level::ERROR
        )));
        assert!(enabled_under(filter, || tracing::enabled!(
            target: "chromiumoxide::browser",
            Level::WARN
        )));
        assert!(enabled_under(filter, || tracing::enabled!(
            target: "awzars",
            Level::WARN
        )));
    }

    #[test]
    fn default_filter_per_verbosity() {
        assert_eq!(default_log_filter(0), "warn,chromiumoxide::handler=error");
        assert_eq!(default_log_filter(1), "info");
        assert_eq!(default_log_filter(2), "awzars=debug,info");
        assert_eq!(default_log_filter(3), "awzars=trace,info");
        assert_eq!(default_log_filter(u8::MAX), "awzars=trace,info");
    }

    /// Evaluates `check` under the subscriber `main` installs for `filter`.
    fn enabled_in_subscriber(filter: EnvFilter, check: impl FnOnce() -> bool) -> bool {
        tracing::subscriber::with_default(log_subscriber(filter), check)
    }

    /// #193: dependencies that log cookies, the SAML response or STS
    /// credentials stay quiet at `-vv`/`-vvv` and under a verbose `RUST_LOG`.
    #[test]
    fn verbose_logging_never_enables_dependency_payload_logs() {
        let payload_logs: [fn() -> bool; 7] = [
            || tracing::enabled!(target: "new_dependency::transport", Level::DEBUG),
            || tracing::enabled!(target: "awzars_helper", Level::TRACE),
            || tracing::enabled!(target: "chromiumoxide::conn", Level::TRACE),
            || {
                tracing::enabled!(
                    target: "chromiumoxide::conn::raw_ws::parse_errors",
                    Level::DEBUG
                )
            },
            || tracing::enabled!(target: "tungstenite::protocol", Level::TRACE),
            || tracing::enabled!(target: "aws_smithy_runtime::client::orchestrator", Level::TRACE),
            || tracing::enabled!(target: "aws_sigv4::http_request::sign", Level::TRACE),
        ];
        let rust_logs = [
            "new_dependency::transport=debug,awzars_helper=trace",
            "trace",
            "debug",
            "chromiumoxide=trace,tungstenite=trace,aws_smithy_runtime=trace,aws_sigv4=trace",
            "chromiumoxide::conn=trace,aws_smithy_runtime::client::orchestrator=trace",
        ];
        for (index, payload_log) in payload_logs.iter().enumerate() {
            for verbose in 0..=3 {
                assert!(
                    !enabled_in_subscriber(user_log_filter(verbose, None), payload_log),
                    "payload log {index} enabled at verbose={verbose}"
                );
            }
            for rust_log in rust_logs {
                assert!(
                    !enabled_in_subscriber(user_log_filter(0, Some(rust_log)), payload_log),
                    "payload log {index} enabled with RUST_LOG={rust_log}"
                );
            }
        }
        // awzars's own logs and the CDP warnings keep their verbosity.
        assert!(enabled_in_subscriber(
            user_log_filter(0, Some("trace")),
            || { tracing::enabled!(target: "new_dependency::transport", Level::INFO) }
        ));
        assert!(enabled_in_subscriber(user_log_filter(3, None), || {
            tracing::enabled!(target: "awzars::browser::chromium", Level::TRACE)
        }));
        assert!(enabled_in_subscriber(user_log_filter(2, None), || {
            tracing::enabled!(target: "awzars", Level::DEBUG)
        }));
        assert!(!enabled_in_subscriber(user_log_filter(2, None), || {
            tracing::enabled!(target: "awzars", Level::TRACE)
        }));
        assert!(enabled_in_subscriber(
            user_log_filter(0, Some("trace")),
            || tracing::enabled!(target: "awzars::auth::aws::sts", Level::TRACE)
        ));
        assert!(enabled_in_subscriber(user_log_filter(1, None), || {
            tracing::enabled!(target: "chromiumoxide::handler", Level::WARN)
        }));
        // An off or invalid RUST_LOG behaves as before.
        assert!(!enabled_in_subscriber(
            user_log_filter(3, Some("off")),
            || tracing::enabled!(target: "chromiumoxide::handler", Level::ERROR)
        ));
        assert!(enabled_in_subscriber(
            user_log_filter(3, Some("awzars=notalevel")),
            || tracing::enabled!(target: "awzars", Level::TRACE)
        ));
    }

    #[test]
    fn verbose_filter_shows_cdp_invalid_message_warnings() {
        for verbose in 1..=3 {
            assert!(enabled_under(default_log_filter(verbose), || {
                tracing::enabled!(target: "chromiumoxide::handler", Level::WARN)
            }));
        }
    }
}
