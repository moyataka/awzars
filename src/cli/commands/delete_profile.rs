//! `delete-profile` command: remove an awzars profile and all owned state.
//!
//! Does not touch `~/.aws/config`. AWS profiles still pointing at the deleted
//! awzars profile are listed as a warning so the user can edit them by hand.

use crate::config::cleanup::delete_awzars_profile;
use crate::error::{AwzarsError, Result};
use std::io::IsTerminal;

pub fn run(profile: &str, yes: bool, quiet: bool) -> Result<()> {
    // Say that the profile doesn't exist before asking to delete it.
    crate::config::Config::load()?.get_profile(profile)?;
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(AwzarsError::Dialog(
                "can't ask for confirmation because stdin is not a terminal; \
                 pass --yes to delete without asking"
                    .into(),
            ));
        }
        let confirmed = dialoguer::Confirm::new()
            .with_prompt(format!(
                "Delete awzars profile '{}' and its credentials, cookies, and cached data?",
                profile
            ))
            .default(false)
            .interact()
            .map_err(|e| AwzarsError::Dialog(e.to_string()))?;
        if !confirmed {
            if !quiet {
                println!("Aborted.");
            }
            return Ok(());
        }
    }

    let report = delete_awzars_profile(profile)?;

    if !quiet {
        println!("Deleted awzars profile '{}'.", profile);
    }

    for w in &report.warnings {
        tracing::warn!("{}", w);
    }

    if !quiet && !report.orphaned_aws_profiles.is_empty() {
        eprintln!(
            "\nThe following profiles in your configured AWS file still reference '{}':",
            profile
        );
        for p in &report.orphaned_aws_profiles {
            eprintln!("  - {}", p);
        }
        eprintln!("Edit your configured AWS file to remove or repoint them.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AzureConfig, Config, Profile};
    use crate::storage::keyring::{test_keychain, KeyringStorage};

    #[test]
    fn delete_keeps_the_profile_when_keychain_items_cannot_be_removed() {
        const TEST_DIRECTORY: &str = "AWZARS_DELETE_PROFILE_KEYRING_TEST";
        let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
            // The config directory override is process-wide, so the test
            // body runs in a child process with its own directory.
            let directory = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::commands::delete_profile::tests::delete_keeps_the_profile_when_keychain_items_cannot_be_removed",
                ])
                .env(TEST_DIRECTORY, directory.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        };
        crate::config::set_config_dir_override(&directory).unwrap();
        test_keychain::install();
        let aws_path = std::path::Path::new(&directory).join("aws-config");
        std::fs::write(&aws_path, "").unwrap();
        let mut config = Config {
            aws_config_path: Some(aws_path.to_string_lossy().into()),
            ..Default::default()
        };
        let profile = Profile {
            azure: AzureConfig::new(
                "11111111-2222-3333-4444-aaaaaaaaaaaa",
                "https://signin.aws.amazon.com/saml",
            ),
            ..Default::default()
        };
        config.set_profile("gone", profile);
        config.save().unwrap();
        let keyring = KeyringStorage::new("gone").unwrap();
        let entry = keyring.entry_for_field("cookie_key").unwrap();
        entry.set_password("stored").unwrap();

        test_keychain::fail_deletes(true);
        let result = run("gone", true, true);
        test_keychain::fail_deletes(false);

        let error = result.expect_err("a keychain failure must not report success");
        assert!(matches!(error, AwzarsError::Keyring(_)), "{error}");
        let message = error.to_string();
        assert!(message.contains("profile 'gone' was kept"), "{message}");
        assert!(message.contains("Run the delete again"), "{message}");
        assert!(message.contains("gone:cookie_key ("), "{message}");
        assert!(
            entry.get_password().is_ok(),
            "the cookie key is still stored"
        );
        // The profile is still there, so the delete can be run again.
        assert!(Config::load().unwrap().profiles.contains_key("gone"));

        // The retry removes the keychain items and then the profile.
        run("gone", true, true).unwrap();
        assert!(entry.get_password().is_err(), "the cookie key is removed");
        assert!(!Config::load().unwrap().profiles.contains_key("gone"));
    }

    #[test]
    fn delete_waits_for_the_update_lock_and_keeps_other_edits() {
        const TEST_DIRECTORY: &str = "AWZARS_DELETE_PROFILE_UPDATE_LOCK_TEST";
        let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
            // The config directory override is process-wide, so the test
            // body runs in a child process with its own directory.
            let directory = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::commands::delete_profile::tests::delete_waits_for_the_update_lock_and_keeps_other_edits",
                ])
                .env(TEST_DIRECTORY, directory.path())
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        };
        crate::config::set_config_dir_override(&directory).unwrap();
        test_keychain::install();
        let aws_path = std::path::Path::new(&directory).join("aws-config");
        std::fs::write(&aws_path, "").unwrap();
        let mut config = Config {
            aws_config_path: Some(aws_path.to_string_lossy().into()),
            ..Default::default()
        };
        let profile = Profile {
            azure: AzureConfig::new(
                "11111111-2222-3333-4444-aaaaaaaaaaaa",
                "https://signin.aws.amazon.com/saml",
            ),
            ..Default::default()
        };
        config.set_profile("gone", profile.clone());
        config.set_profile("kept", profile);
        config.save().unwrap();
        let entry = KeyringStorage::new("gone")
            .unwrap()
            .entry_for_field("cookie_key")
            .unwrap();
        entry.set_password("stored").unwrap();

        // While another config update holds the lock, nothing is deleted.
        let guard = crate::cli::commands::mcp_client::management_update_guard().unwrap();
        assert!(run("gone", true, true).is_err());
        drop(guard);
        assert!(entry.get_password().is_ok(), "the cookie key is kept");
        assert!(Config::load().unwrap().profiles.contains_key("gone"));

        // Once the lock is free the delete goes ahead and changes only its
        // own entry; another profile's edit is kept.
        let mut outside = Config::load().unwrap();
        outside.get_profile_mut("kept").unwrap().region = Some("ap-south-1".into());
        outside.save().unwrap();
        run("gone", true, true).unwrap();
        let on_disk = Config::load().unwrap();
        assert!(!on_disk.profiles.contains_key("gone"));
        assert_eq!(
            on_disk.get_profile("kept").unwrap().region.as_deref(),
            Some("ap-south-1")
        );
    }
}
