//! Profile configuration management

use super::{config_file, enforce_config_dir_perms, ensure_config_dir, AzureConfig};
use crate::error::{AwzarsError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Main configuration file structure
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, toml::Value>,
    /// Override the default ~/.aws/config path used by the TUI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aws_config_path: Option<String>,

    /// Named profiles
    #[serde(default)]
    pub profiles: HashMap<String, Profile>,
}

/// A single profile configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Profile {
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, toml::Value>,
    /// Azure AD configuration
    pub azure: AzureConfig,

    /// Optional: Default AWS region
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,

    /// Optional: Default AWS role ARN
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,

    /// Optional: Principal ARN (from SAML)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_arn: Option<String>,

    /// Persist browser session cookies to skip re-authentication
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,

    /// Run browser in headless mode for credential-process auto-login
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headless: Option<bool>,

    /// Disable Chrome sandbox (required when running as root)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_sandbox: Option<bool>,

    /// Allow insecure remote Chrome connections
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_insecure_remote_chrome: Option<bool>,

    /// Argon2id PHC string. `Some(_)` means the profile is password-locked;
    /// credential operations require a prior `awzars unlock <profile>` in the
    /// same terminal session. `None` means no password — but AI agents in the
    /// session still need consent unless `allow_ai` is enabled (see `auth::lock`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_verifier: Option<String>,

    /// Override the default 8h unlock-token TTL for this profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_ttl_hours: Option<u64>,

    /// Replace the built-in AI detection (`CLAUDECODE`, `AI_AGENT` and the
    /// `is-ai-agent` detector) with this marker list. `Some(vec![])`
    /// disables AI detection for this profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_ai_markers: Option<Vec<String>>,

    /// Persistent AI consent across sessions; does not bypass password locks.
    /// Cleared when a password lock is set or removed, when the profile is
    /// cloned, and when an edit changes its tenant, app or role.
    /// Omitted from config.toml while false; a stored `false` still loads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_ai: bool,

    /// Explicit operator opt-in; independent of the normal profile lock.
    /// Omitted from config.toml while false; a stored `false` still loads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mcp_readonly_accessible: bool,

    /// Explicit targets and capabilities available to the approved read-only command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<super::ReadOnlyAccess>,

    /// HTTPS URL of the AWS STS endpoint for sign-in and read-only sessions, such as an
    /// interface VPC endpoint name. Needs `region`. Checked before sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sts_endpoint: Option<String>,

    /// Use the FIPS STS endpoint for sign-in and read-only sessions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sts_use_fips: Option<bool>,

    /// Use the dual-stack (IPv4 and IPv6) STS endpoint for sign-in and read-only sessions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sts_use_dual_stack: Option<bool>,
}

impl Profile {
    /// Create a new profile with Azure configuration
    pub fn new(azure: AzureConfig) -> Self {
        Self {
            azure,
            extra: Default::default(),
            region: None,
            role_arn: None,
            principal_arn: None,
            remember_me: None,
            headless: None,
            no_sandbox: None,
            allow_insecure_remote_chrome: None,
            lock_verifier: None,
            lock_ttl_hours: None,
            lock_ai_markers: None,
            allow_ai: false,
            mcp_readonly_accessible: false,
            read_only: None,
            sts_endpoint: None,
            sts_use_fips: None,
            sts_use_dual_stack: None,
        }
    }

    /// Check the stored `app_id_uri` with the same rules as `--azure-app`
    /// before it is used for a browser sign-in. A hand-edited value would
    /// otherwise fail later with a less clear error from Azure or the SAML
    /// audience check.
    pub fn validate_app_id_uri(&self, profile_name: &str) -> Result<()> {
        crate::cli::args::parse_app_id_uri(&self.azure.app_id_uri)
            .map(|_| ())
            .map_err(|e| {
                AwzarsError::Config(format!(
                    "profile '{p}': app_id_uri in config.toml is not valid: {e}. \
                     Fix it with `awzars configure --profile {p}`.",
                    p = profile_name,
                ))
            })
    }

    /// Check a stored `role_arn` before it is used for a browser sign-in, so
    /// a hand-edited value outside the `aws` partition fails before sign-in.
    pub fn validate_role_arn(&self, profile_name: &str) -> Result<()> {
        let Some(role_arn) = &self.role_arn else {
            return Ok(());
        };
        crate::cli::args::parse_role_arn(role_arn)
            .map(|_| ())
            .map_err(|e| {
                AwzarsError::Config(format!(
                    "profile '{p}': role_arn in config.toml is not valid: {e}. \
                     Fix it with `awzars configure --profile {p}`.",
                    p = profile_name,
                ))
            })
    }

    pub fn saml_endpoint_settings(
        &self,
        profile_name: &str,
    ) -> Result<crate::auth::aws::sts::SamlEndpointSettings> {
        self.sts_endpoint_settings(profile_name)
    }

    /// Check the stored STS endpoint settings before a browser sign-in, so a
    /// hand-edited `sts_endpoint` that is not an AWS STS endpoint for the
    /// profile's region never receives the SAML assertion.
    pub fn sts_endpoint_settings(
        &self,
        profile_name: &str,
    ) -> Result<crate::auth::aws::sts::StsEndpointSettings> {
        crate::auth::aws::sts::StsEndpointSettings::new(
            self.region.as_deref(),
            self.sts_endpoint.as_deref(),
            self.sts_use_fips,
            self.sts_use_dual_stack,
        )
        .map_err(|e| {
            AwzarsError::Config(format!(
                "profile '{profile_name}': {e}. Fix it in config.toml."
            ))
        })
    }
}

/// Maximum size of `config.toml` in bytes. A genuine config holding many
/// profiles is well under 100 KB; anything larger is treated as malformed
/// rather than parsed (prevents OOM from a hostile or corrupted file).
const MAX_CONFIG_SIZE: u64 = 1 << 20; // 1 MiB

impl Config {
    /// Load configuration from file
    pub fn load() -> Result<Self> {
        use std::io::Read;

        // Tighten the configuration directory to 0o700 before reading anything out of it.
        // Save also does this; doing it on load too closes the window where
        // a fresh install's first operation is a load (e.g. credential-process)
        // and the directory was pre-created with loose perms by another tool
        // or a same-UID adversary.
        enforce_config_dir_perms()?;

        let path = config_file()?;
        if !path.exists() {
            return Ok(Self::default());
        }

        let file = std::fs::File::open(&path)?;

        // Auto-tighten the file mode if the bits are looser than 0o600.
        // Catches operator error (e.g. `cp config.toml` from a backup that
        // dropped the original mode). We warn and tighten rather than fail
        // so a one-off permissions slip doesn't render the tool unusable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = file.metadata() {
                let mode = meta.mode() & 0o777;
                if mode & 0o077 != 0 {
                    tracing::warn!(
                        "config file {} has loose permissions {:o}; tightening to 0600",
                        path.display(),
                        mode
                    );
                    // Symlink-safe: refuse to chmod through a planted symlink
                    // (the file we just opened is the real one, but the path
                    // could in principle have been swapped between open and
                    // chmod). Errors are non-fatal — the tighten is
                    // best-effort hardening.
                    let _ = crate::util::enforce_perms_no_symlink(&path, 0o600);
                }
            }
        }

        let mut contents = String::new();
        (&file)
            .take(MAX_CONFIG_SIZE)
            .read_to_string(&mut contents)?;

        // Detect the truncation case: if we hit the cap, the file is bigger
        // than allowed. Reject explicitly rather than parsing a half-file.
        let actual_size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if actual_size > MAX_CONFIG_SIZE {
            return Err(AwzarsError::Config(format!(
                "config file exceeds {} bytes maximum",
                MAX_CONFIG_SIZE
            )));
        }

        let config: Self = toml::from_str(&contents)?;
        Ok(config)
    }

    /// Save configuration to file with restricted permissions.
    ///
    /// On Unix, the file is written with mode 0o600 so that only the owner
    /// can read the configuration (which contains tenant IDs, app ID URIs,
    /// and role ARNs).
    ///
    /// Writes are atomic: contents go to a sibling `<path>.tmp` first, then
    /// are renamed over the target. A crash mid-write leaves the previous
    /// config intact rather than truncating it.
    pub fn save(&self) -> Result<()> {
        ensure_config_dir()?;
        let path = config_file()?;
        let contents = toml::to_string_pretty(self)?;
        crate::util::atomic_write(&path, contents.as_bytes(), 0o600)?;
        Ok(())
    }

    /// Get a profile by name
    pub fn get_profile(&self, name: &str) -> Result<&Profile> {
        self.profiles
            .get(name)
            .ok_or_else(|| AwzarsError::ProfileNotFound(name.to_string()))
    }

    /// Get a mutable profile by name
    pub fn get_profile_mut(&mut self, name: &str) -> Result<&mut Profile> {
        self.profiles
            .get_mut(name)
            .ok_or_else(|| AwzarsError::ProfileNotFound(name.to_string()))
    }

    /// Set or update a profile
    pub fn set_profile(&mut self, name: impl Into<String>, profile: Profile) {
        self.profiles.insert(name.into(), profile);
    }

    /// Remove a profile
    pub fn remove_profile(&mut self, name: &str) -> Option<Profile> {
        self.profiles.remove(name)
    }

    /// List all profile names
    pub fn list_profiles(&self) -> Vec<&String> {
        self.profiles.keys().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_ai_consent_defaults_off_and_round_trips() {
        let document = "[azure]\ntenant_id = 'tenant'\napp_id_uri = 'urn:amazon:webservices'\n";
        let mut profile: Profile = toml::from_str(document).unwrap();
        assert!(!profile.allow_ai);
        profile.allow_ai = true;
        let saved = toml::to_string(&profile).unwrap();
        assert!(toml::from_str::<Profile>(&saved).unwrap().allow_ai);
        assert!(toml::from_str::<Profile>(&format!("allow_ai = 'true'\n{document}")).is_err());
    }

    #[test]
    fn persistent_ai_consent_is_omitted_from_saved_profiles_unless_enabled() {
        let document = "[azure]\ntenant_id = 'tenant'\napp_id_uri = 'urn:amazon:webservices'\n";
        let mut profile: Profile = toml::from_str(document).unwrap();
        let saved = toml::to_string(&profile).unwrap();
        assert!(!saved.contains("allow_ai"), "{saved}");
        assert!(!toml::from_str::<Profile>(&saved).unwrap().allow_ai);

        profile.allow_ai = true;
        let saved = toml::to_string(&profile).unwrap();
        assert!(saved.contains("allow_ai = true"), "{saved}");
        assert!(toml::from_str::<Profile>(&saved).unwrap().allow_ai);

        // A `false` written by an earlier version still loads, and is
        // dropped on the next save.
        let stored: Profile = toml::from_str(&format!("allow_ai = false\n{document}")).unwrap();
        assert!(!stored.allow_ai);
        assert!(!toml::to_string(&stored).unwrap().contains("allow_ai"));
    }

    #[test]
    fn mcp_access_requires_explicit_boolean_opt_in() {
        let document = "[azure]\ntenant_id = 'tenant'\napp_id_uri = 'urn:amazon:webservices'\n";
        assert!(
            !toml::from_str::<Profile>(document)
                .unwrap()
                .mcp_readonly_accessible
        );
        for enabled in [false, true] {
            let profile: Profile =
                toml::from_str(&format!("mcp_readonly_accessible = {enabled}\n{document}"))
                    .unwrap();
            assert_eq!(profile.mcp_readonly_accessible, enabled);
            assert!(profile.read_only.is_none());
        }
        for invalid in ["'true'", "1", "[]"] {
            assert!(toml::from_str::<Profile>(&format!(
                "mcp_readonly_accessible = {invalid}\n{document}"
            ))
            .is_err());
        }
    }

    #[test]
    fn mcp_access_is_omitted_from_saved_profiles_unless_enabled() {
        let document = "[azure]\ntenant_id = 'tenant'\napp_id_uri = 'urn:amazon:webservices'\n";
        let mut profile: Profile = toml::from_str(document).unwrap();
        let saved = toml::to_string(&profile).unwrap();
        assert!(!saved.contains("mcp_readonly_accessible"), "{saved}");
        assert!(
            !toml::from_str::<Profile>(&saved)
                .unwrap()
                .mcp_readonly_accessible
        );

        profile.mcp_readonly_accessible = true;
        let saved = toml::to_string(&profile).unwrap();
        assert!(saved.contains("mcp_readonly_accessible = true"), "{saved}");
        assert!(
            toml::from_str::<Profile>(&saved)
                .unwrap()
                .mcp_readonly_accessible
        );
    }

    #[test]
    fn sts_settings_are_omitted_unless_set_and_round_trip() {
        let document = "[azure]\ntenant_id = 'tenant'\napp_id_uri = 'urn:amazon:webservices'\n";
        let mut profile: Profile = toml::from_str(document).unwrap();
        let saved = toml::to_string(&profile).unwrap();
        assert!(!saved.contains("sts_"), "{saved}");

        profile.sts_endpoint = Some("https://sts.eu-west-1.amazonaws.com".into());
        profile.sts_use_fips = Some(false);
        profile.sts_use_dual_stack = Some(true);
        let saved = toml::to_string(&profile).unwrap();
        let loaded: Profile = toml::from_str(&saved).unwrap();
        assert_eq!(loaded.sts_endpoint, profile.sts_endpoint);
        assert_eq!(loaded.sts_use_fips, Some(false));
        assert_eq!(loaded.sts_use_dual_stack, Some(true));
        assert!(loaded.extra.is_empty(), "{:?}", loaded.extra);
    }

    #[test]
    fn invalid_sts_settings_are_a_config_error_naming_the_profile() {
        let mut profile = profile_with_app_id_uri("https://signin.aws.amazon.com/saml");
        assert!(profile.sts_endpoint_settings("work").is_ok());
        profile.region = Some("eu-west-1".into());
        profile.sts_endpoint = Some("https://sts.eu-west-1.amazonaws.com.evil.example".into());
        let error = profile.sts_endpoint_settings("work").unwrap_err();
        let AwzarsError::Config(message) = &error else {
            panic!("expected a config error, got {error:?}");
        };
        assert!(message.contains("profile 'work'"), "{message}");
        assert!(message.contains("sts_endpoint"), "{message}");

        profile.sts_endpoint = Some("https://sts.eu-west-1.amazonaws.com".into());
        assert!(profile.sts_endpoint_settings("work").is_ok());
        profile.region = None;
        assert!(matches!(
            profile.sts_endpoint_settings("work"),
            Err(AwzarsError::Config(_))
        ));
    }

    fn profile_with_app_id_uri(app_id_uri: &str) -> Profile {
        Profile::new(AzureConfig::new(
            "11111111-2222-3333-4444-aaaaaaaaaaaa",
            app_id_uri,
        ))
    }

    #[test]
    fn validate_app_id_uri_accepts_https_and_urn() {
        for uri in [
            "https://signin.aws.amazon.com/saml",
            "urn:amazon:webservices",
        ] {
            assert!(
                profile_with_app_id_uri(uri)
                    .validate_app_id_uri("work")
                    .is_ok(),
                "{uri}"
            );
        }
    }

    #[test]
    fn validate_role_arn_rejects_other_partitions() {
        let mut profile = profile_with_app_id_uri("https://signin.aws.amazon.com/saml");
        assert!(profile.validate_role_arn("work").is_ok());
        profile.role_arn = Some("arn:aws:iam::123456789012:role/Role".to_string());
        assert!(profile.validate_role_arn("work").is_ok());
        for partition in ["aws-cn", "aws-us-gov"] {
            profile.role_arn = Some(format!("arn:{partition}:iam::123456789012:role/Role"));
            let error = profile.validate_role_arn("work").unwrap_err();
            let AwzarsError::Config(message) = &error else {
                panic!("expected a config error, got {error:?}");
            };
            assert!(message.contains("profile 'work'"), "{message}");
            assert!(message.contains("role_arn"), "{message}");
            assert!(message.contains("only the `aws` partition"), "{message}");
        }
    }

    #[test]
    fn validate_app_id_uri_names_profile_and_field() {
        for uri in [
            "",
            "http://example.com/saml",
            "https://signin.aws.amazon.com/saml ",
            "urn:x",
            "https://example.com/<a>",
        ] {
            let error = profile_with_app_id_uri(uri)
                .validate_app_id_uri("work")
                .unwrap_err();
            let AwzarsError::Config(message) = &error else {
                panic!("expected a config error for {uri:?}, got {error:?}");
            };
            assert!(message.contains("profile 'work'"), "{message}");
            assert!(message.contains("app_id_uri"), "{message}");
        }
    }
}
