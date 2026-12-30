use crate::auth::{
    lock,
    mcp::{McpClientName, McpSecret},
};
use crate::cli::args::{Args, Command};
use crate::config::{Config, McpClientGrant, Profile};
use crate::error::{AwzarsError, Result};
use std::{
    io::{IsTerminal, Write},
    path::Path,
};

pub fn execute(args: &Args) -> Result<()> {
    let config = Config::load()?;
    let profile = config.get_profile(&args.profile)?;
    match &args.command {
        Command::EnrollMcp {
            client,
            target,
            capability,
            secret_file,
            secret_stdout,
        } => {
            let destination =
                SecretDestination::from_options(secret_file.as_deref(), *secret_stdout)?;
            if !profile.mcp_readonly_accessible {
                return Err(AwzarsError::McpAuthentication);
            }
            authorize_management(&args.profile, profile)?;
            let (grant, secret) = McpClientGrant::enroll(
                &args.profile,
                profile,
                client,
                target.clone(),
                capability.iter().copied().collect(),
            )?;
            // Re-read after the password prompt; refuse a changed authorization context.
            let _update_guard = management_update_guard()?;
            let mut latest = Config::load()?;
            let current = latest.get_profile_mut(&args.profile)?;
            if !current.mcp_readonly_accessible
                || !grant.matches_profile(&args.profile, client, current)?
            {
                return Err(AwzarsError::Config(
                    "Profile or target changed during enrollment; retry".into(),
                ));
            }
            current
                .read_only
                .as_mut()
                .ok_or(AwzarsError::McpAuthentication)?
                .insert_client(client.clone(), grant)?;
            match destination {
                SecretDestination::CapturedStdout => {
                    latest.save()?;
                    write_registration_secret(&secret, std::io::stdout().lock())?;
                }
                SecretDestination::File(path) => {
                    write_new_secret(path, &secret)?;
                    latest.save().map_err(|error| AwzarsError::Config(format!(
                        "Could not save MCP enrollment: {error}. The new secret file remains at {}; check enrollment before using it.", path.display()
                    )))?;
                    if !args.quiet {
                        println!("Enrolled MCP client '{client}' for target '{target}'. Secret saved to {}.", path.display());
                    }
                }
            }
        }
        Command::SetMcpAccess { enabled } => {
            authorize_management(&args.profile, profile)?;
            let _update_guard = management_update_guard()?;
            let mut latest = Config::load()?;
            let current = latest.get_profile_mut(&args.profile)?;
            if current.lock_verifier != profile.lock_verifier
                || current.mcp_readonly_accessible != profile.mcp_readonly_accessible
            {
                return Err(AwzarsError::Config(
                    "MCP authorization settings changed; retry".into(),
                ));
            }
            current.mcp_readonly_accessible = *enabled;
            latest.save()?;
            if !args.quiet {
                println!("MCP read-only access for '{}': {}. Existing registrations are retained; normal access is unchanged.", args.profile, if *enabled { "enabled" } else { "disabled" });
            }
        }
        Command::RevokeMcp { client } => {
            authorize_management(&args.profile, profile)?;
            let _update_guard = management_update_guard()?;
            let mut latest = Config::load()?;
            let current = latest.get_profile_mut(&args.profile)?;
            if current.lock_verifier != profile.lock_verifier {
                return Err(AwzarsError::Config(
                    "Profile lock changed during revocation; retry".into(),
                ));
            }
            revoke_client(current, client)?;
            latest.save()?;
            if !args.quiet {
                println!("Revoked MCP client '{client}'. Previously issued AWS sessions remain valid until expiry; remove the MCP's stored enrollment secret.");
            }
        }
        _ => return Err(AwzarsError::Config("Invalid command".into())),
    }
    Ok(())
}

/// Remove `client`'s grant, failing when no grant was enrolled under that name
/// so a mistyped name is reported instead of looking like a revocation.
fn revoke_client(profile: &mut Profile, client: &McpClientName) -> Result<()> {
    let removed = profile
        .read_only
        .as_mut()
        .is_some_and(|access| access.remove_client(client));
    if !removed {
        return Err(AwzarsError::Config(format!(
            "MCP client '{client}' is not enrolled for this profile; nothing was changed"
        )));
    }
    Ok(())
}

fn authorize_management(profile_name: &str, profile: &Profile) -> Result<()> {
    authorize_management_from(
        profile_name,
        profile,
        std::io::stdin().is_terminal() && lock::tty_available(),
    )
}

/// [`authorize_management`] with the terminal check already made:
/// `interactive` is whether stdin is a terminal and `/dev/tty` opens.
fn authorize_management_from(
    profile_name: &str,
    profile: &Profile,
    interactive: bool,
) -> Result<()> {
    if !interactive {
        return Err(AwzarsError::LockRequiresTty);
    }
    if let Some(marker) = lock::detect_ai_context(profile) {
        return Err(AwzarsError::AiContextBlocked {
            profile: profile_name.into(),
            marker,
            hint: "Manage MCP enrollment from your own terminal.".into(),
        });
    }
    if let Some(verifier) = &profile.lock_verifier {
        let password = lock::read_password_via_tty(&format!(
            "Password for awzars profile '{profile_name}' (manage MCP access)"
        ))?;
        lock::verify_password_or_fail(&password, verifier, profile_name)?;
    } else {
        let confirmation = lock::read_password_via_tty(&format!(
            "Authorize MCP access change for profile '{profile_name}'? Type yes (input hidden)"
        ))?;
        if confirmation.as_str() != "yes" {
            return Err(AwzarsError::Config("MCP access change cancelled".into()));
        }
    }
    Ok(())
}

/// Serializes read-modify-write updates of config.toml. Fails at once rather
/// than waiting.
///
/// Held by the MCP management commands (`enroll-mcp`, `set-mcp-access`,
/// `revoke-mcp`), by `configure`, and by the TUI's awzars-profile save, so
/// none of them can write back a copy of config.toml read before another's
/// change and undo an enrollment or revocation.
///
/// Not held by the other writers: `login` (saving `remember_me` and the
/// picked `role_arn`), `set-password`, `delete-profile` and the TUI's
/// profile delete. A grant those could restore from a stale copy stays
/// unusable when the lock verifier changed (its enrollment binding covers
/// it) or when the profile was deleted; `login` is the remaining gap.
pub(crate) fn management_update_guard() -> Result<std::fs::File> {
    crate::config::ensure_config_dir()?;
    let guard = open_management_lock(&crate::config::config_dir()?.join("mcp-management.lock"))?;
    guard.try_lock().map_err(|_| {
        AwzarsError::Config("Another awzars config update is in progress; retry".into())
    })?;
    Ok(guard)
}

/// Open the lock file without following a symlink at the leaf, refuse
/// anything but a regular file, and tighten an existing file to 0600
/// through the open descriptor.
fn open_management_lock(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(AwzarsError::Config(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

enum SecretDestination<'a> {
    CapturedStdout,
    File(&'a Path),
}

impl<'a> SecretDestination<'a> {
    fn from_options(path: Option<&'a Path>, stdout: bool) -> Result<Self> {
        use std::os::fd::AsFd;
        match (path, stdout) {
            (None, true) if is_pipe_or_socket(std::io::stdout().as_fd()) => {
                Ok(Self::CapturedStdout)
            }
            (None, true) => Err(AwzarsError::Config(
                "--secret-stdout requires stdout to be a pipe or socket read by the MCP setup; \
                 terminals and redirected files are refused (a redirected file is created with \
                 the shell umask). Use --secret-file with a new absolute path for a 0600 file."
                    .into(),
            )),
            (Some(path), false) => {
                validate_secret_path(path)?;
                Ok(Self::File(path))
            }
            _ => Err(AwzarsError::Config(
                "Choose --secret-file or --secret-stdout; secret stdout must be captured privately, never a terminal".into(),
            )),
        }
    }
}

/// Whether `output` is a pipe or socket, the only stdout kinds that hand the
/// secret straight to a reading process. Terminals, regular files and every
/// other file type are refused.
fn is_pipe_or_socket(output: std::os::fd::BorrowedFd<'_>) -> bool {
    use std::os::unix::fs::FileTypeExt;
    output
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|file| file.metadata())
        .is_ok_and(|metadata| {
            let kind = metadata.file_type();
            kind.is_fifo() || kind.is_socket()
        })
}

fn write_registration_secret(secret: &McpSecret, mut output: impl Write) -> Result<()> {
    writeln!(output, "{}", secret.expose())
        .and_then(|_| output.flush())
        .map_err(|_| AwzarsError::Config(
            "Registration was saved but secret delivery failed. Revoke this client and register again; no secret recovery is available.".into(),
        ))
}

fn validate_secret_path(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(AwzarsError::Config(
            "--secret-file must be an absolute path to a new file".into(),
        ));
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(AwzarsError::Config(
            "--secret-file already exists; choose a new file".into(),
        ));
    }
    check_secret_directory(path.parent().unwrap_or(Path::new("/")))
}

/// The directory that receives a secret file must be a real directory, not
/// a symlink, and not writable by group or others, who could otherwise
/// replace the file or its directory entry. It is checked, never chmodded:
/// it is a directory the user chose.
fn check_secret_directory(directory: &Path) -> Result<()> {
    let refuse = |reason: &str| {
        Err(AwzarsError::Config(format!(
            "--secret-file directory {} {reason}; choose a private directory",
            directory.display()
        )))
    };
    let metadata = std::fs::symlink_metadata(directory)?;
    if metadata.file_type().is_symlink() {
        return refuse("is a symlink");
    }
    if !metadata.is_dir() {
        return refuse("is not a directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return refuse("is writable by other users");
        }
    }
    Ok(())
}

fn write_new_secret(path: &Path, secret: &McpSecret) -> Result<()> {
    validate_secret_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| AwzarsError::Config("Missing secret file directory".into()))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    writeln!(temporary, "{}", secret.expose())?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| AwzarsError::Io(error.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_secret_directory() -> tempfile::TempDir {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        builder.tempdir().unwrap()
    }

    #[test]
    fn secret_file_is_private_and_existing_paths_are_never_replaced() {
        let directory = private_secret_directory();
        let path = directory.path().join("client.secret");
        let secret = McpSecret::generate().unwrap();
        write_new_secret(&path, &secret).unwrap();
        assert!(secret
            .verifier()
            .unwrap()
            .verifies(&McpSecret::from_reader(std::fs::File::open(&path).unwrap()).unwrap()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let link = directory.path().join("link.secret");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(write_new_secret(&link, &secret).is_err());
        }
        let original = std::fs::read(&path).unwrap();
        assert!(write_new_secret(&path, &McpSecret::generate().unwrap()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(validate_secret_path(Path::new("relative.secret")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_directory_must_be_a_private_real_directory() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let secret = McpSecret::generate().unwrap();
        for (name, mode) in [("open", 0o777), ("group", 0o770), ("others", 0o703)] {
            let directory = root.path().join(name);
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
            let path = directory.join("client.secret");
            let error = validate_secret_path(&path).unwrap_err().to_string();
            assert!(error.contains("writable by other users"), "{error}");
            assert!(write_new_secret(&path, &secret).is_err());
            assert!(!path.exists());
        }
        let private = root.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o750)).unwrap();
        let linked = root.path().join("linked");
        std::os::unix::fs::symlink(&private, &linked).unwrap();
        let error = validate_secret_path(&linked.join("client.secret"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("symlink"), "{error}");
        assert!(write_new_secret(&linked.join("client.secret"), &secret).is_err());
        assert!(!private.join("client.secret").exists());
        write_new_secret(&private.join("client.secret"), &secret).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn management_lock_file_is_tightened_and_never_followed() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mcp-management.lock");
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let guard = open_management_lock(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(guard);

        let target = directory.path().join("elsewhere");
        std::fs::write(&target, b"").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = directory.path().join("linked.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_management_lock(&link).is_err());
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn secret_stdout_accepts_only_pipes_and_sockets() {
        use std::os::fd::AsFd;
        let (reader, writer) = std::io::pipe().unwrap();
        assert!(is_pipe_or_socket(writer.as_fd()));
        assert!(is_pipe_or_socket(reader.as_fd()));
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(is_pipe_or_socket(socket.as_fd()));

        let file = tempfile::tempfile().unwrap();
        assert!(!is_pipe_or_socket(file.as_fd()));
        let directory = tempfile::tempdir().unwrap();
        let directory = std::fs::File::open(directory.path()).unwrap();
        assert!(!is_pipe_or_socket(directory.as_fd()));
        // A terminal is a character device, as /dev/null is.
        let device = std::fs::File::open("/dev/null").unwrap();
        assert!(!is_pipe_or_socket(device.as_fd()));
    }

    fn bare_profile() -> Profile {
        Profile::new(crate::config::AzureConfig::new(
            "tenant",
            "https://signin.aws.amazon.com/saml",
        ))
    }

    #[test]
    fn management_without_a_terminal_is_refused_before_any_prompt() {
        let mut profile = bare_profile();
        assert!(matches!(
            authorize_management_from("work", &profile, false),
            Err(AwzarsError::LockRequiresTty)
        ));
        // Also ahead of the AI check and the password prompt.
        profile.lock_verifier = Some("test-lock-verifier".into());
        profile.lock_ai_markers = Some(vec!["PATH".into()]);
        assert!(matches!(
            authorize_management_from("work", &profile, false),
            Err(AwzarsError::LockRequiresTty)
        ));
    }

    #[test]
    fn management_from_an_ai_session_is_refused_before_any_prompt() {
        // `PATH` is set in every test environment, so a profile that lists
        // it as its AI marker always sees an AI session, without the test
        // changing the process environment.
        let mut profile = bare_profile();
        profile.lock_ai_markers = Some(vec!["PATH".into()]);
        for verifier in [None, Some("test-lock-verifier".to_string())] {
            profile.lock_verifier = verifier;
            match authorize_management_from("work", &profile, true) {
                Err(AwzarsError::AiContextBlocked {
                    profile,
                    marker,
                    hint,
                }) => {
                    assert_eq!(profile, "work");
                    assert_eq!(marker, "PATH");
                    assert!(hint.contains("your own terminal"), "{hint}");
                }
                other => panic!("expected AiContextBlocked, got {other:?}"),
            }
        }
    }

    fn destination_error(path: Option<&Path>, stdout: bool) -> String {
        match SecretDestination::from_options(path, stdout) {
            Ok(_) => panic!("{path:?}, stdout {stdout}: destination unexpectedly accepted"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn a_secret_destination_needs_exactly_one_private_choice() {
        let directory = private_secret_directory();
        let new_file = directory.path().join("client.secret");
        for (path, stdout) in [(None, false), (Some(new_file.as_path()), true)] {
            let error = destination_error(path, stdout);
            assert!(
                error.contains("Choose --secret-file or --secret-stdout"),
                "{error}"
            );
        }
        let error = destination_error(Some(Path::new("client.secret")), false);
        assert!(error.contains("absolute path"), "{error}");
        let error = destination_error(Some(directory.path()), false);
        assert!(error.contains("already exists"), "{error}");
        let existing = directory.path().join("existing.secret");
        std::fs::write(&existing, "").unwrap();
        let error = destination_error(Some(&existing), false);
        assert!(error.contains("already exists"), "{error}");

        match SecretDestination::from_options(Some(&new_file), false) {
            Ok(SecretDestination::File(path)) => assert_eq!(path, new_file),
            Ok(SecretDestination::CapturedStdout) => panic!("chose stdout for a file"),
            Err(error) => panic!("{error}"),
        }
        assert!(!new_file.exists(), "choosing a destination writes nothing");
    }

    /// Accepts `accepted` bytes, then fails every write; `flush` fails when
    /// `fail_flush` is set.
    struct FailingOutput {
        accepted: usize,
        fail_flush: bool,
        written: Vec<u8>,
    }

    impl Write for FailingOutput {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let room = self.accepted.saturating_sub(self.written.len());
            if room == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            let taken = room.min(data.len());
            self.written.extend_from_slice(&data[..taken]);
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.fail_flush {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            Ok(())
        }
    }

    #[test]
    fn a_failed_secret_delivery_says_to_revoke_and_never_echoes_the_secret() {
        let secret = McpSecret::generate().unwrap();
        for (accepted, fail_flush) in [(0, false), (5, false), (usize::MAX, true)] {
            let output = FailingOutput {
                accepted,
                fail_flush,
                written: Vec::new(),
            };
            let error = write_registration_secret(&secret, output)
                .unwrap_err()
                .to_string();
            assert!(error.contains("Revoke this client"), "{error}");
            assert!(
                !error.contains(secret.expose()),
                "the error leaks the secret"
            );
        }

        let mut delivered = Vec::new();
        write_registration_secret(&secret, &mut delivered).unwrap();
        assert_eq!(delivered, format!("{}\n", secret.expose()).into_bytes());
    }

    /// Runs `execute` against a scratch config directory in a child test
    /// process (the config-dir override is process-wide) with stdin on
    /// /dev/null, so there is never a terminal to prompt on.
    #[test]
    fn management_commands_refuse_before_changing_the_config() {
        use clap::Parser;
        const DIRECTORY: &str = "AWZARS_MCP_MANAGEMENT_TEST";
        let Ok(directory) = std::env::var(DIRECTORY) else {
            let directory = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::commands::mcp_client::tests::management_commands_refuse_before_changing_the_config",
                ])
                .env(DIRECTORY, directory.path())
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "the child ran no test"
            );
            return;
        };
        crate::config::set_config_dir_override(&directory).unwrap();
        let mut profile = bare_profile();
        profile.read_only = Some(
            toml::from_str(
                r#"
            [targets.workload]
            role_arn = "arn:aws:iam::111111111111:role/Workload"
            region = "ap-southeast-1"
            capabilities = ["s3-list-buckets"]
        "#,
            )
            .unwrap(),
        );
        let mut config = Config::default();
        config.set_profile("work", profile);
        config.save().unwrap();
        let config_file = crate::config::config_file().unwrap();
        let before = std::fs::read(&config_file).unwrap();

        let secrets = private_secret_directory();
        let secret_file = secrets.path().join("client.secret");
        let secret_file = secret_file.to_str().unwrap();
        let run = |command: &[&str]| {
            let args = Args::try_parse_from(
                ["awzars", "--profile", "work"]
                    .into_iter()
                    .chain(command.iter().copied()),
            )
            .unwrap();
            let result = execute(&args);
            assert_eq!(
                std::fs::read(&config_file).unwrap(),
                before,
                "{command:?} changed config.toml"
            );
            assert!(
                !std::path::Path::new(secret_file).exists(),
                "{command:?} wrote a secret"
            );
            result.unwrap_err()
        };
        let enroll = [
            "enroll-mcp",
            "--client",
            "incident-agent",
            "--target",
            "workload",
            "--capability",
            "s3-list-buckets",
        ];

        // The secret destination is checked first, even for a disabled profile.
        let relative = [&enroll[..], &["--secret-file", "client.secret"]].concat();
        let error = run(&relative).to_string();
        assert!(error.contains("absolute path"), "{error}");

        // MCP access is off for this profile: refused before any prompt.
        let to_file = [&enroll[..], &["--secret-file", secret_file]].concat();
        let error = run(&to_file);
        assert!(matches!(error, AwzarsError::McpAuthentication), "{error:?}");

        for command in [
            &["set-mcp-access", "--enabled", "true"][..],
            &["revoke-mcp", "--client", "incident-agent"],
        ] {
            let error = run(command);
            assert!(
                matches!(error, AwzarsError::LockRequiresTty),
                "{command:?}: {error:?}"
            );
        }

        let error = run(&["tui"]).to_string();
        assert!(error.contains("Invalid command"), "{error}");
    }

    #[test]
    fn revoking_an_unknown_client_is_an_error_and_leaves_grants_unchanged() {
        let mut profile = Profile::new(crate::config::AzureConfig::new(
            "tenant",
            "https://signin.aws.amazon.com/saml",
        ));
        let enrolled: McpClientName = "incident-agent".parse().unwrap();
        let unknown: McpClientName = "incident-agnet".parse().unwrap();
        assert!(revoke_client(&mut profile, &unknown).is_err());

        profile.mcp_readonly_accessible = true;
        profile.role_arn = Some("arn:aws:iam::111111111111:role/Source".into());
        profile.read_only = Some(
            toml::from_str(
                r#"
            [targets.workload]
            role_arn = "arn:aws:iam::123456789012:role/Workload"
            region = "ap-southeast-1"
            capabilities = ["s3-list-buckets"]
        "#,
            )
            .unwrap(),
        );
        let (grant, _secret) = McpClientGrant::enroll(
            "work",
            &profile,
            &enrolled,
            "workload".parse().unwrap(),
            [crate::auth::aws::read_only::ReadOnlyCapability::S3ListBuckets].into(),
        )
        .unwrap();
        profile
            .read_only
            .as_mut()
            .unwrap()
            .insert_client(enrolled.clone(), grant)
            .unwrap();
        let before = profile.read_only.clone();

        let error = revoke_client(&mut profile, &unknown).unwrap_err();
        assert!(error.to_string().contains("not enrolled"), "{error}");
        assert_eq!(profile.read_only, before);

        revoke_client(&mut profile, &enrolled).unwrap();
        assert_ne!(profile.read_only, before);
        assert!(revoke_client(&mut profile, &enrolled).is_err());
    }
}
