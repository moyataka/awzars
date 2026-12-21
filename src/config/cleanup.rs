//! Profile deletion: remove an awzars profile and all of its owned state.
//!
//! Cleans up the config entry, keyring credentials (including the cookie
//! encryption key), in-memory cache, and the per-profile chromium data
//! directory. Does **not** modify `~/.aws/config`; AWS profiles whose
//! `credential_process` still references the deleted profile are returned
//! in `orphaned_aws_profiles` so the caller can warn the user.
//!
//! Used by both the CLI `delete-profile` command and the TUI delete handler.

use super::Profile;
use crate::error::{AwzarsError, Result};
use crate::tui::aws_config;

/// Outcome of a profile deletion. The deletion itself succeeded if this is
/// returned (the config entry is gone); fields describe non-fatal issues
/// the caller should surface to the user.
pub struct ProfileDeletionReport {
    /// Names of `~/.aws/config` profiles whose `credential_process` still
    /// references the deleted awzars profile. Read-only — never modified.
    pub orphaned_aws_profiles: Vec<String>,
    /// Non-fatal cleanup failures (chromium dir removal, cache, tokens).
    pub warnings: Vec<String>,
}

/// Delete an awzars profile and clean up all owned state.
///
/// The config entry is the source of truth for "does this profile exist",
/// so it is removed last. The keychain items go first: if any of them can't
/// be removed, the profile is kept and the error says so, so running the
/// delete again retries. Chromium dir, cache and token failures after that
/// are recorded as warnings.
///
/// The whole deletion runs under the config update lock, so a concurrent
/// `revoke-mcp`, `configure`, login preference or TUI save cannot be lost
/// when the entry is removed, and a busy lock refuses before anything is
/// deleted.
pub fn delete_awzars_profile(name: &str) -> Result<ProfileDeletionReport> {
    let _update_guard = crate::cli::commands::mcp_client::management_update_guard()?;
    super::Config::load()?.get_profile(name)?;

    // Full keyring wipe (includes `cookie_key`), unlike the edit-time
    // invalidation which preserves the cookie key.
    if let Err(e) = crate::storage::keyring::KeyringStorage::new(name)
        .and_then(|keyring| keyring.delete_credentials())
    {
        let reason = match e {
            AwzarsError::Keyring(reason) => reason,
            e => e.to_string(),
        };
        return Err(AwzarsError::Keyring(format!(
            "profile '{}' was kept because {}. Run the delete again to retry.",
            name, reason
        )));
    }

    let mut warnings = Vec::new();

    match super::chromium_data_dir(name) {
        Ok(dir) if dir.exists() => {
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                warnings.push(format!("chromium dir: {}", e));
            }
        }
        Ok(_) => {}
        Err(e) => warnings.push(format!("chromium dir: {}", e)),
    }

    if let Err(e) = crate::storage::cache::clear_profile_cache(name) {
        warnings.push(format!("cache: {}", e));
    }

    // Drop the profile's session unlock/consent tokens and failed-attempt
    // counters in every session scope, so a profile later created under the
    // same name starts with none. Best-effort: a token minted under a
    // password lock stays bound to that lock's verifier even if left behind.
    if let Err(e) = crate::auth::lock::revoke_all_unlocks(name) {
        warnings.push(format!("session unlock tokens: {}", e));
    }

    // Load the config again right before removing the entry, so changes
    // made to it while the cleanup ran are kept.
    let mut config = super::Config::load()?;
    if config.remove_profile(name).is_some() {
        config.save()?;
    }

    let orphaned_aws_profiles = linked_aws_profiles(&config, name);

    Ok(ProfileDeletionReport {
        orphaned_aws_profiles,
        warnings,
    })
}

fn linked_aws_profiles(config: &super::Config, name: &str) -> Vec<String> {
    aws_config::load_aws_integration(config.aws_config_path.as_deref())
        .for_awzars_profile(name)
        .iter()
        .map(|profile| profile.name.clone())
        .collect()
}

/// Wipe cached and persisted STS credentials for a profile while leaving the
/// browser cookie key intact.
///
/// Used by edit paths (TUI form save, CLI `configure`) when the profile's
/// identity-defining fields (tenant, app id URI, role ARN) change. The cached
/// session was minted for the previous identity and would be misleading if
/// returned by `try_load_credentials`.
///
/// Best-effort: returns a list of human-readable warnings rather than `Err`,
/// so a flaky keyring backend cannot block the user from saving config.
pub fn invalidate_cached_credentials(name: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    match crate::storage::keyring::KeyringStorage::new(name) {
        Ok(keyring) => {
            if let Err(e) = keyring.delete_session_credentials() {
                warnings.push(format!("keyring: {}", e));
            }
        }
        Err(e) => warnings.push(format!("keyring: {}", e)),
    }
    if let Err(e) = crate::storage::cache::clear_profile_cache(name) {
        warnings.push(format!("cache: {}", e));
    }
    warnings
}

/// Drop a profile's cached and keyring-stored STS credentials for
/// `clear-cache`. The cookie key is kept, so the remembered browser session
/// still works; `delete-profile` removes it.
pub fn clear_stored_credentials(name: &str) -> Result<()> {
    crate::storage::cache::clear_profile_cache(name)?;
    let keyring = crate::storage::keyring::KeyringStorage::new(name)?;
    keyring.delete_session_credentials()
}

/// Whether a profile edit changed any field that the cached STS session was
/// minted against. A `true` answer means existing credentials are no longer
/// valid for the configured identity and must be invalidated.
pub fn credential_identity_changed(prev: &Profile, next: &Profile) -> bool {
    prev.azure.tenant_id != next.azure.tenant_id
        || prev.azure.app_id_uri != next.azure.app_id_uri
        || prev.role_arn != next.role_arn
}

/// Clear persistent AI consent when an edit changes the sign-in identity.
/// Consent was given for one tenant, app and role and does not carry over
/// to another; a consent switched on in the same edit is kept. Returns
/// `true` when consent was cleared.
pub fn drop_ai_consent_on_identity_change(prev: &Profile, next: &mut Profile) -> bool {
    if prev.allow_ai && next.allow_ai && credential_identity_changed(prev, next) {
        next.allow_ai = false;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AzureConfig;

    #[test]
    fn identity_changes_clear_persistent_ai_consent() {
        let prev = Profile {
            allow_ai: true,
            role_arn: Some("arn:aws:iam::111111111111:role/A".into()),
            ..Default::default()
        };
        let mut same = prev.clone();
        same.region = Some("eu-west-1".into());
        assert!(!drop_ai_consent_on_identity_change(&prev, &mut same));
        assert!(same.allow_ai);

        let mut moved = prev.clone();
        moved.role_arn = Some("arn:aws:iam::111111111111:role/B".into());
        assert!(drop_ai_consent_on_identity_change(&prev, &mut moved));
        assert!(!moved.allow_ai);

        let before = Profile {
            allow_ai: false,
            ..prev.clone()
        };
        let mut granted_now = moved.clone();
        granted_now.allow_ai = true;
        assert!(!drop_ai_consent_on_identity_change(
            &before,
            &mut granted_now
        ));
        assert!(granted_now.allow_ai);
    }

    #[test]
    fn orphan_scan_uses_the_configured_aws_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("custom-aws-config");
        std::fs::write(&path, "[profile work]\ncredential_process = /usr/bin/awzars credential-process --profile deleted\n[profile other]\ncredential_process = /usr/bin/awzars credential-process --profile retained\n").unwrap();
        let config = super::super::Config {
            aws_config_path: Some(path.to_string_lossy().into()),
            ..Default::default()
        };
        assert_eq!(linked_aws_profiles(&config, "deleted"), ["work"]);
        assert_eq!(linked_aws_profiles(&config, "retained"), ["other"]);
        assert!(linked_aws_profiles(&config, "absent").is_empty());
    }

    fn profile_with(tenant: &str, app: &str, role: Option<&str>) -> Profile {
        Profile {
            azure: AzureConfig {
                tenant_id: tenant.to_string(),
                app_id_uri: app.to_string(),
                ..AzureConfig::default()
            },
            role_arn: role.map(|s| s.to_string()),
            ..Profile::default()
        }
    }

    #[test]
    fn identity_change_detected_for_role_arn() {
        let a = profile_with("t", "a", Some("arn:aws:iam::1:role/A"));
        let b = profile_with("t", "a", Some("arn:aws:iam::1:role/B"));
        assert!(credential_identity_changed(&a, &b));
    }

    #[test]
    fn identity_change_detected_when_role_cleared() {
        let a = profile_with("t", "a", Some("arn:aws:iam::1:role/A"));
        let b = profile_with("t", "a", None);
        assert!(credential_identity_changed(&a, &b));
    }

    #[test]
    fn identity_change_detected_for_tenant() {
        let a = profile_with("tenant-1", "a", Some("arn"));
        let b = profile_with("tenant-2", "a", Some("arn"));
        assert!(credential_identity_changed(&a, &b));
    }

    #[test]
    fn identity_change_detected_for_app_id_uri() {
        let a = profile_with("t", "app-1", Some("arn"));
        let b = profile_with("t", "app-2", Some("arn"));
        assert!(credential_identity_changed(&a, &b));
    }

    #[test]
    fn identity_unchanged_for_non_identity_fields() {
        let mut a = profile_with("t", "a", Some("arn"));
        let mut b = profile_with("t", "a", Some("arn"));
        a.region = Some("us-east-1".into());
        b.region = Some("eu-west-1".into());
        a.headless = Some(false);
        b.headless = Some(true);
        a.lock_verifier = Some("$argon2id$old".into());
        b.lock_verifier = Some("$argon2id$new".into());
        assert!(!credential_identity_changed(&a, &b));
    }

    #[test]
    fn invalidate_clears_in_memory_cache() {
        use crate::credential_process::protocol::CredentialProcessOutput;
        use crate::storage::cache::CacheHandle;

        let profile = "test-invalidate-cache";
        let creds = CredentialProcessOutput::new("AKIA", "secret")
            .with_session_token("token")
            .with_expiration(
                (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1))
                    .round(jiff::Unit::Second)
                    .unwrap()
                    .to_string(),
            );
        let handle = CacheHandle::new(profile).expect("cache handle");
        handle.store(&creds, "identity").expect("cache store");
        assert!(handle
            .get_valid_credentials(3600, "identity")
            .expect("cache get")
            .is_some());

        let _warnings = invalidate_cached_credentials(profile);

        assert!(handle
            .get_valid_credentials(3600, "identity")
            .expect("cache get after invalidate")
            .is_none());
    }
}
