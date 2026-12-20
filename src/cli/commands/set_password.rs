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

    let mut config = Config::load()?;
    {
        // Scope the immutable borrow so we can mutate later.
        let profile = config.get_profile(profile_name)?;

        // If currently locked, the old password is required for any change
        // (set new, or remove). Otherwise an attacker with file-system access
        // could disable the lock without knowing the secret.
        if let Some(phc) = profile.lock_verifier.clone() {
            let old: lock::PasswordInput = Zeroizing::new(
                dialoguer::Password::new()
                    .with_prompt(format!(
                        "Current password for awzars profile '{}'",
                        profile_name
                    ))
                    .interact()
                    .map_err(|e| AwzarsError::Dialog(e.to_string()))?,
            );
            lock::verify_password_or_fail(&old, &phc, profile_name)?;
        } else if remove {
            if !quiet {
                println!("Profile '{}' is not password-locked.", profile_name);
            }
            return Ok(());
        }
    }

    if remove {
        clear_lock(config.get_profile_mut(profile_name)?);
        config.save()?;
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

    apply_lock(config.get_profile_mut(profile_name)?, phc);
    config.save()?;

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
}
