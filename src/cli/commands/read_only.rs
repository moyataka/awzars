use crate::auth::aws::read_only::issue_credentials;
use crate::cli::args::{Args, Command};
use crate::config::Config;
use crate::error::{AwzarsError, Result};
use std::io::IsTerminal;

pub async fn execute(args: &Args) -> Result<()> {
    let Command::ReadOnly {
        target,
        capability,
        client,
        aws_operation,
        show_secrets,
    } = &args.command
    else {
        return Err(AwzarsError::Config("Invalid command".into()));
    };
    let config = Config::load()?;
    let profile = config.get_profile(&args.profile)?;
    if let Some(client) = client {
        refuse_mcp_terminals(
            std::io::stdout().is_terminal(),
            std::io::stdin().is_terminal(),
        )?;
        let secret = crate::auth::mcp::McpSecret::from_reader(std::io::stdin().lock())?;
        let request = profile.authenticate_mcp_operation(
            &args.profile,
            client,
            target,
            *capability,
            &secret,
            aws_operation.as_ref(),
        )?;
        drop(secret);
        let credentials =
            super::credential_process::issue_mcp_credentials(&request, client).await?;
        return deliver_mcp_credentials(&request, &credentials, std::io::stdout().lock());
    }
    let access = profile.read_only.as_ref().ok_or_else(|| {
        AwzarsError::Config("No approved read-only targets are configured for this profile".into())
    })?;
    let request = match (*capability, aws_operation.as_ref()) {
        (crate::auth::aws::read_only::ReadOnlyCapability::AwsRead, Some(operation)) => {
            access.authorize_operation(target, operation)?
        }
        (crate::auth::aws::read_only::ReadOnlyCapability::AwsRead, None) | (_, Some(_)) => {
            return Err(AwzarsError::Config(
                "Only aws-read accepts and requires --aws-operation".into(),
            ))
        }
        (_, None) => access.authorize(target, *capability)?,
    };
    // Checked before authentication so a refused call opens no browser.
    refuse_terminal_secrets(std::io::stdout().is_terminal(), *show_secrets)?;

    let (source_credentials, refresh_guard) =
        super::credential_process::load_credentials(args, profile, false, false, false, false)
            .await?;
    drop(refresh_guard);
    let credentials = issue_credentials(&request, source_credentials).await?;
    credentials.write_json()
}

/// An MCP client gets its credentials on captured stdout and sends its
/// secret on a private stdin pipe; a terminal on either side is refused
/// before the secret is read.
fn refuse_mcp_terminals(stdout_is_terminal: bool, stdin_is_terminal: bool) -> Result<()> {
    if stdout_is_terminal {
        return Err(AwzarsError::Config(
            "MCP credentials require captured stdout, never a terminal".into(),
        ));
    }
    if stdin_is_terminal {
        return Err(AwzarsError::Config(
            "Send the MCP secret through a private stdin pipe, then close the pipe".into(),
        ));
    }
    Ok(())
}

/// Unlike `login`, this output has no masked form: the JSON is the product.
/// Printing live keys to a terminal leaves them in scrollback and screen
/// shares, so a terminal needs the explicit `--show-secrets` opt-in.
fn refuse_terminal_secrets(stdout_is_terminal: bool, show_secrets: bool) -> Result<()> {
    if stdout_is_terminal && !show_secrets {
        return Err(AwzarsError::Config(
            "read-only prints live AWS secret keys; redirect or pipe stdout, or pass \
             --show-secrets to print them to this terminal"
                .into(),
        ));
    }
    Ok(())
}

pub(super) fn deliver_mcp_credentials(
    request: &crate::config::AuthenticatedMcpRequest<'_>,
    credentials: &crate::auth::aws::read_only::ReadOnlyCredentials,
    output: impl std::io::Write,
) -> Result<()> {
    credentials.write_json_after(output, || {
        let latest = Config::load().map_err(|_| AwzarsError::McpAuthentication)?;
        let current = latest
            .get_profile(request.profile_name())
            .map_err(|_| AwzarsError::McpAuthentication)?;
        request.revalidate(current)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn terminal_output_requires_show_secrets() {
        assert!(matches!(
            refuse_terminal_secrets(true, false),
            Err(AwzarsError::Config(message)) if message.contains("--show-secrets")
        ));
        assert!(refuse_terminal_secrets(true, true).is_ok());
        assert!(refuse_terminal_secrets(false, false).is_ok());
    }

    fn config_message(result: Result<()>) -> String {
        match result {
            Err(AwzarsError::Config(message)) => message,
            other => panic!("expected a Config error, got {other:?}"),
        }
    }

    #[test]
    fn mcp_reads_refuse_a_terminal_on_stdout_or_stdin() {
        let stdout = config_message(refuse_mcp_terminals(true, false));
        assert!(stdout.contains("captured stdout"), "{stdout}");
        let stdin = config_message(refuse_mcp_terminals(false, true));
        assert!(stdin.contains("private stdin pipe"), "{stdin}");
        // A terminal on both sides reports stdout, the side that would
        // print the credentials.
        assert_eq!(config_message(refuse_mcp_terminals(true, true)), stdout);
        assert!(refuse_mcp_terminals(false, false).is_ok());
    }

    #[test]
    fn show_secrets_is_an_operator_option_only() {
        let base = [
            "awzars",
            "read-only",
            "--target",
            "workload",
            "--capability",
            "s3-list-buckets",
        ];
        assert!(Args::try_parse_from(base.into_iter().chain(["--show-secrets"])).is_ok());
        assert!(Args::try_parse_from(base.into_iter().chain([
            "--show-secrets",
            "--client",
            "incident-agent"
        ]))
        .is_err());
    }
}
