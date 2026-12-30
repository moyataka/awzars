use std::process::Command;

#[test]
fn malformed_config_toml_exits_with_config_error_code() {
    let directory = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let aws_config = home.path().join("aws-config");
    std::fs::write(&aws_config, "").unwrap();
    let path = directory.path().join("config.toml");
    let broken = "[profiles.dev]\nrole_arn = \"unterminated\n";
    std::fs::write(&path, broken).unwrap();

    for command in [
        &["login"][..],
        &["list-roles"][..],
        &["credential-process"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_awzars"))
            .arg("--config-dir")
            .arg(directory.path())
            .args(["--profile", "dev"])
            .args(command)
            .env("HOME", home.path())
            .env("AWS_CONFIG_FILE", &aws_config)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{:?}: {}", command, stderr);
        assert!(stderr.contains("TOML error"), "{:?}: {}", command, stderr);
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
}

/// A stored `sts_endpoint` that is not an AWS STS host stops `login` and
/// `credential-process` with a configuration error before any browser
/// starts (#216).
#[test]
fn invalid_sts_endpoint_exits_with_config_error_code() {
    let directory = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let aws_config = home.path().join("aws-config");
    std::fs::write(&aws_config, "").unwrap();
    let path = directory.path().join("config.toml");
    let config = "[profiles.dev]\n\
                  role_arn = \"arn:aws:iam::123456789012:role/Test\"\n\
                  region = \"eu-west-1\"\n\
                  sts_endpoint = \"https://sts.eu-west-1.amazonaws.com.evil.example\"\n\
                  lock_ai_markers = []\n\n\
                  [profiles.dev.azure]\n\
                  tenant_id = \"00000000-0000-0000-0000-000000000000\"\n\
                  app_id_uri = \"https://signin.aws.amazon.com/saml\"\n";
    std::fs::write(&path, config).unwrap();

    for command in [
        &["login", "--force-refresh"][..],
        &["credential-process", "--refresh"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_awzars"))
            .arg("--config-dir")
            .arg(directory.path())
            .args(["--profile", "dev"])
            .args(command)
            .env("HOME", home.path())
            .env("AWS_CONFIG_FILE", &aws_config)
            // Sign-in would go to a closed local port, so no browser can
            // start even if the check were skipped.
            .env(
                "CHROME_REMOTE_URL",
                "wss://127.0.0.1:9/devtools/browser/none",
            )
            .env_remove("CHROME")
            .env_remove("CLAUDECODE")
            .env_remove("AI_AGENT")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{:?}: {}", command, stderr);
        assert!(
            stderr.contains(
                "Configuration error: profile 'dev': sts_endpoint host \
                             sts.eu-west-1.amazonaws.com.evil.example is not an AWS STS endpoint"
            ),
            "{:?}: {}",
            command,
            stderr
        );
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), config);
}
