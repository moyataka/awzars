//! `set-password` command: set, change, or remove a profile's password lock.

use crate::auth::lock;
use crate::config::{Config, Profile};
use crate::error::{AwzarsError, Result};
use std::io::IsTerminal;
use zeroize::Zeroizing;

pub fn run(profile_name: &str, remove: bool, quiet: bool) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        return Err(AwzarsError::LockRequiresTty);
    }

    // The lock the old password is checked against. The save below refuses
    // if the profile has a different lock by then.
    let verified_lock = {
        let config = Config::load()?;
        let profile = config.get_profile(profile_name)?;

        // If currently locked, the old password is required for any change
        // (set new, or remove). Otherwise an attacker with file-system access
        // could disable the lock without knowing the secret.
        if let Some(phc) = profile.lock_verifier.as_deref() {
            let old: lock::PasswordInput = Zeroizing::new(
                dialoguer::Password::new()
                    .with_prompt(format!(
                        "Current password for awzars profile '{}'",
                        profile_name
                    ))
                    .interact()
                    .map_err(|e| AwzarsError::Dialog(e.to_string()))?,
            );
            lock::verify_password_or_fail(&old, phc, profile_name)?;
        } else if remove {
            if !quiet {
                println!("Profile '{}' is not password-locked.", profile_name);
            }
            return Ok(());
        }
        profile.lock_verifier.clone()
    };

    if remove {
        save_lock_change(profile_name, verified_lock.as_deref(), clear_lock)?;
        revoke_session_tokens(profile_name);
        if !quiet {
            println!("Password lock removed from profile '{}'.", profile_name);
        }
        return Ok(());
    }

    let new: lock::PasswordInput = Zeroizing::new(
        dialoguer::Password::new()
            .with_prompt(format!(
                "New password for awzars profile '{}'",
                profile_name
            ))
            .with_confirmation("Confirm new password", "Passwords do not match")
            .interact()
            .map_err(|e| AwzarsError::Dialog(e.to_string()))?,
    );

    let phc = lock::hash_password(&new)?;

    save_lock_change(profile_name, verified_lock.as_deref(), |profile| {
        apply_lock(profile, phc)
    })?;

    // Setting or changing the password ends every session's unlock: tokens
    // are bound to the previous verifier, and are also removed in every
    // session scope here. Callers must re-unlock with the new secret.
    revoke_session_tokens(profile_name);

    if !quiet {
        println!(
            "Password lock set on profile '{}'. Run `awzars --profile {} unlock` \
             in any terminal session before using credentials there.",
            profile_name, profile_name
        );
    }
    Ok(())
}

/// Apply a lock change to the profile as it is on disk now.
///
/// The password prompts can stay open for minutes, so config.toml is read
/// again here, under the config update lock, and only the lock fields
/// change; edits made meanwhile (a `revoke-mcp`, a TUI save, another
/// profile) are kept. `verified_lock` is the lock the old password was
/// checked against, or `None` if the profile had none. If the lock on disk
/// is different now (another `set-password` finished first, or a hand
/// edit), nothing is saved: the password that was checked does not belong
/// to that lock, and overwriting it would replace or remove a lock without
/// its password.
fn save_lock_change(
    profile_name: &str,
    verified_lock: Option<&str>,
    change: impl FnOnce(&mut Profile),
) -> Result<()> {
    let _update_guard = super::mcp_client::management_update_guard()?;
    let mut config = Config::load()?;
    let profile = config.get_profile_mut(profile_name)?;
    if profile.lock_verifier.as_deref() != verified_lock {
        return Err(AwzarsError::Config(format!(
            "The password lock on profile '{profile_name}' changed while set-password \
             was running; nothing was changed. Run set-password again."
        )));
    }
    change(profile);
    config.save()
}

/// Best-effort removal of the profile's session tokens in every scope. A
/// failure is logged rather than returned: the lock change is already saved,
/// and the old tokens no longer match the profile's verifier.
fn revoke_session_tokens(profile_name: &str) {
    if let Err(e) = lock::revoke_all_unlocks(profile_name) {
        tracing::warn!(
            profile = profile_name,
            error = %e,
            "could not remove every session unlock token"
        );
    }
}

/// Drop the lock and the settings tied to it. Persistent AI consent goes too:
/// while locked it was ignored, so keeping it would switch it back on
/// unseen the moment the lock is removed.
fn clear_lock(profile: &mut Profile) {
    profile.lock_verifier = None;
    profile.lock_ttl_hours = None;
    profile.lock_ai_markers = None;
    profile.allow_ai = false;
}

/// Set a new lock. Persistent AI consent is cleared so that a later
/// `--remove` cannot bring back a consent given before the lock.
fn apply_lock(profile: &mut Profile, phc: String) {
    profile.lock_verifier = Some(phc);
    profile.allow_ai = false;
}

#[cfg(test)]
mod lock_state_tests {
    use super::*;

    #[test]
    fn setting_or_removing_a_lock_clears_persistent_ai_consent() {
        let mut profile = Profile {
            allow_ai: true,
            ..Default::default()
        };
        apply_lock(&mut profile, "verifier".into());
        assert_eq!(profile.lock_verifier.as_deref(), Some("verifier"));
        assert!(!profile.allow_ai);

        profile.allow_ai = true;
        profile.lock_ttl_hours = Some(2);
        profile.lock_ai_markers = Some(vec![]);
        clear_lock(&mut profile);
        assert!(profile.lock_verifier.is_none());
        assert!(profile.lock_ttl_hours.is_none());
        assert!(profile.lock_ai_markers.is_none());
        assert!(!profile.allow_ai);
    }

    #[test]
    fn lock_change_keeps_other_edits_and_refuses_a_lock_changed_meanwhile() {
        const DIRECTORY: &str = "AWZARS_SET_PASSWORD_FRESH_SAVE_TEST";
        let Ok(directory) = std::env::var(DIRECTORY) else {
            // The config directory override is process-wide, so the test
            // body runs in a child process with its own directory.
            let directory = tempfile::tempdir().unwrap();
            // Re-runs this test binary itself, not an external program.
            let test_binary = std::env::current_exe().unwrap(); // nosemgrep: rust.lang.security.current-exe.current-exe
            let output = std::process::Command::new(test_binary)
                .args([
                    "--exact",
                    "cli::commands::set_password::lock_state_tests::lock_change_keeps_other_edits_and_refuses_a_lock_changed_meanwhile",
                ])
                .env(DIRECTORY, directory.path())
                .env("HOME", directory.path())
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
        let stored = Profile {
            lock_verifier: Some("old-lock".into()),
            ..Default::default()
        };
        let mut config = Config::default();
        config.set_profile("work", stored.clone());
        config.set_profile("other", stored);
        config.save().unwrap();

        // While set-password prompts, MCP access is switched on, a lock TTL
        // is set and another profile changes.
        let mut outside = Config::load().unwrap();
        let work = outside.get_profile_mut("work").unwrap();
        work.mcp_readonly_accessible = true;
        work.lock_ttl_hours = Some(2);
        outside.get_profile_mut("other").unwrap().region = Some("ap-south-1".into());
        outside.save().unwrap();

        save_lock_change("work", Some("old-lock"), |profile| {
            apply_lock(profile, "new-lock".into())
        })
        .unwrap();
        let on_disk = Config::load().unwrap();
        let work = on_disk.get_profile("work").unwrap();
        assert_eq!(work.lock_verifier.as_deref(), Some("new-lock"));
        assert!(work.mcp_readonly_accessible);
        assert_eq!(work.lock_ttl_hours, Some(2));
        assert_eq!(
            on_disk.get_profile("other").unwrap().region.as_deref(),
            Some("ap-south-1")
        );

        // The lock was changed by someone else after the old password was
        // checked, or set on a profile that had none: nothing is written.
        let before = std::fs::read(crate::config::config_file().unwrap()).unwrap();
        for verified_lock in [Some("old-lock"), None] {
            assert!(save_lock_change("work", verified_lock, clear_lock).is_err());
            assert!(save_lock_change("work", verified_lock, |profile| {
                apply_lock(profile, "third-lock".into())
            })
            .is_err());
        }
        // A profile deleted meanwhile is not recreated.
        assert!(save_lock_change("deleted", None, |profile| {
            apply_lock(profile, "new-lock".into())
        })
        .is_err());
        // A concurrent holder of the update lock blocks the save.
        let guard = super::super::mcp_client::management_update_guard().unwrap();
        assert!(save_lock_change("work", Some("new-lock"), clear_lock).is_err());
        drop(guard);
        assert_eq!(
            std::fs::read(crate::config::config_file().unwrap()).unwrap(),
            before
        );
    }
}
