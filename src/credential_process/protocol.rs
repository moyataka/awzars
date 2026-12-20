//! AWS credential_process protocol implementation
//!
//! The credential_process protocol allows external tools to provide credentials
//! to the AWS CLI and SDKs. The output must be a JSON object written to stdout.
//!
//! Reference: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::Result;

// Match botocore's advisory refresh window so a refresh does not return the
// same credentials that caused the SDK to call us in the first place. Applies
// to sessions of 30 minutes or more; see `refresh_buffer` for shorter ones.
const REFRESH_BUFFER: jiff::SignedDuration = jiff::SignedDuration::from_mins(15);

/// Refresh window for credentials minted with a `lifetime_secs` session:
/// the SDK's 15-minute advisory window, shrunk to half the lifetime for
/// sessions under 30 minutes. Such sessions are minted inside the advisory
/// window, so this deliberately serves cached credentials while the SDK is
/// already asking for a refresh; otherwise every call would re-run the browser
/// login. A non-positive lifetime yields a zero buffer (serve until expiry).
fn refresh_buffer(lifetime_secs: i64) -> jiff::SignedDuration {
    REFRESH_BUFFER.min(jiff::SignedDuration::from_secs(lifetime_secs.max(0) / 2))
}

/// Whether credentials expiring at `expiration` may still be served at `now`
/// for a session configured to last `lifetime_secs`.
pub fn is_fresh(expiration: jiff::Timestamp, now: jiff::Timestamp, lifetime_secs: i64) -> bool {
    now + refresh_buffer(lifetime_secs) < expiration
}

// SECURITY: `CredentialProcessOutput` and `Credentials` hold AWS secrets in
// plain `String` fields because the credential_process protocol mandates
// `Serialize`/`Deserialize` to/from JSON, and `zeroize::Zeroizing<String>` is
// not (de)serializable. Instead, both types implement `Drop` so that secret
// memory is wiped when the value is dropped.
//
// Caveats accepted by this design:
//   * `clone()` and serde deserialization create transient copies whose
//     buffers are not directly tracked. They will still be wiped when the
//     clone is dropped, but intermediate stack/parser buffers may persist.
//   * `String` reallocation (e.g. `push_str` causing growth) leaves the
//     previous heap allocation un-zeroed. We do not mutate these fields
//     after construction, so this is not exercised in practice.

/// Output format for credential_process protocol
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialProcessOutput {
    /// Version (must be 1)
    #[serde(rename = "Version")]
    pub version: i32,

    /// AWS Access Key ID
    #[serde(rename = "AccessKeyId")]
    pub access_key_id: String,

    /// AWS Secret Access Key
    #[serde(rename = "SecretAccessKey")]
    pub secret_access_key: String,

    /// Session Token (for temporary credentials)
    #[serde(rename = "SessionToken", skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,

    /// Expiration timestamp (ISO 8601 format)
    #[serde(rename = "Expiration", skip_serializing_if = "Option::is_none")]
    pub expiration: Option<String>,
}

impl CredentialProcessOutput {
    /// Create a new credential output
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            version: 1,
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
            expiration: None,
        }
    }

    /// Add session token
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Add expiration
    pub fn with_expiration(mut self, expiration: impl Into<String>) -> Self {
        self.expiration = Some(expiration.into());
        self
    }

    /// Whether cached credentials are outside the refresh window for a
    /// session configured to last `lifetime_secs` (see [`is_fresh`]).
    pub fn is_valid(&self, lifetime_secs: i64) -> bool {
        if let Some(ref expiration) = self.expiration {
            if let Ok(exp_time) = expiration.parse::<jiff::Timestamp>() {
                return is_fresh(exp_time, jiff::Timestamp::now(), lifetime_secs);
            }
        }
        false
    }

    /// Convert to JSON string for credential_process output
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Convert to pretty JSON string for display
    pub fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    /// Get access key ID
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// Get secret access key
    pub fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }

    /// Get session token
    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }

    /// Get expiration
    pub fn expiration(&self) -> Option<&str> {
        self.expiration.as_deref()
    }
}

impl Drop for CredentialProcessOutput {
    fn drop(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(token) = self.session_token.as_mut() {
            token.zeroize();
        }
    }
}

/// Serialize credentials and write to stdout as a single JSON line, then a
/// newline. The intermediate `String` produced by `serde_json` is held in a
/// `Zeroizing<String>` so its heap buffer is wiped on drop instead of leaking
/// the secret to the next allocator user (or to swap / a core dump).
///
/// Use this instead of `println!("{}", serde_json::to_string(&creds)?)` for
/// any path that emits live (unmasked) credentials.
pub fn write_credentials_json(creds: &CredentialProcessOutput) -> Result<()> {
    use std::io::Write;
    let json: Zeroizing<String> = Zeroizing::new(serde_json::to_string(creds)?);
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(json.as_bytes())?;
    handle.write_all(b"\n")?;
    handle.flush()?;
    Ok(())
}

/// Pretty-printed variant for human-facing JSON output (`-o json`). Same
/// zeroization guarantee on the intermediate buffer.
pub fn write_credentials_json_pretty(creds: &CredentialProcessOutput) -> Result<()> {
    use std::io::Write;
    let json: Zeroizing<String> = Zeroizing::new(serde_json::to_string_pretty(creds)?);
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(json.as_bytes())?;
    handle.write_all(b"\n")?;
    handle.flush()?;
    Ok(())
}

/// AWS credentials for internal use
#[derive(Debug, Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub expiration: Option<jiff::Timestamp>,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(token) = self.session_token.as_mut() {
            token.zeroize();
        }
    }
}

impl Credentials {
    /// Whether stored credentials are outside the refresh window for a
    /// session configured to last `lifetime_secs` (see [`is_fresh`]).
    pub fn is_valid(&self, lifetime_secs: i64) -> bool {
        self.expiration
            .is_some_and(|exp_time| is_fresh(exp_time, jiff::Timestamp::now(), lifetime_secs))
    }
}

impl From<Credentials> for CredentialProcessOutput {
    fn from(mut creds: Credentials) -> Self {
        // `Credentials` implements `Drop` to zeroize, so we cannot move
        // fields out of it. Take ownership of the strings via mem::take,
        // leaving empty strings behind for the destructor to wipe harmlessly.
        Self {
            version: 1,
            access_key_id: std::mem::take(&mut creds.access_key_id),
            secret_access_key: std::mem::take(&mut creds.secret_access_key),
            session_token: creds.session_token.take(),
            expiration: creds.expiration.map(|t| t.to_string()),
        }
    }
}

impl From<&Credentials> for CredentialProcessOutput {
    fn from(creds: &Credentials) -> Self {
        Self {
            version: 1,
            access_key_id: creds.access_key_id.clone(),
            secret_access_key: creds.secret_access_key.clone(),
            session_token: creds.session_token.clone(),
            expiration: creds.expiration.map(|t| t.to_string()),
        }
    }
}

impl From<CredentialProcessOutput> for Credentials {
    fn from(mut output: CredentialProcessOutput) -> Self {
        // Same `Drop` constraint as From<Credentials>: take fields out by ref.
        Self {
            access_key_id: std::mem::take(&mut output.access_key_id),
            secret_access_key: std::mem::take(&mut output.secret_access_key),
            session_token: output.session_token.take(),
            expiration: output
                .expiration
                .as_deref()
                .and_then(|s| s.parse::<jiff::Timestamp>().ok()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_and_keyring_refresh_before_sdk_refresh_windows() {
        for (seconds_remaining, expected_fresh) in [
            (3600, true),
            (960, true),
            (900, false),
            (840, false),
            (600, false),
            (300, false),
            (0, false),
            (-60, false),
        ] {
            let expiration =
                jiff::Timestamp::now() + jiff::SignedDuration::from_secs(seconds_remaining);
            let output = CredentialProcessOutput::new("test-key", "test-secret")
                .with_expiration(expiration.to_string());
            let stored = Credentials::from(output.clone());
            assert_eq!(output.is_valid(3600), expected_fresh, "{seconds_remaining}");
            assert_eq!(stored.is_valid(3600), expected_fresh, "{seconds_remaining}");
            let profile = format!("freshness_{}", uuid::Uuid::new_v4());
            let cache = crate::storage::cache::CacheHandle::new(&profile).unwrap();
            cache.store(&output, "identity").unwrap();
            assert_eq!(
                cache
                    .get_valid_credentials(3600, "identity")
                    .unwrap()
                    .is_some(),
                expected_fresh
            );
            cache.clear().unwrap();
        }
        assert!(!CredentialProcessOutput::new("key", "secret")
            .with_expiration("invalid")
            .is_valid(3600));
    }

    #[test]
    fn test_credential_output_json() {
        let output = CredentialProcessOutput::new("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG")
            .with_session_token("AQoDYXdzEJr...<truncated>")
            .with_expiration("2024-01-01T00:00:00Z");

        let json = output.to_json().unwrap();
        assert!(json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(json.contains("AccessKeyId"));
        assert!(json.contains("SessionToken"));
    }

    #[test]
    fn test_credential_output_minimal() {
        let output = CredentialProcessOutput::new("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG");

        let json = output.to_json().unwrap();
        assert!(json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!json.contains("SessionToken"));
        assert!(!json.contains("Expiration"));
    }

    #[test]
    fn test_is_valid() {
        let future = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let output =
            CredentialProcessOutput::new("AKIAIOSFODNN7EXAMPLE", "secret").with_expiration(future);
        assert!(output.is_valid(3600));

        let past = (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)).to_string();
        let output =
            CredentialProcessOutput::new("AKIAIOSFODNN7EXAMPLE", "secret").with_expiration(past);
        assert!(!output.is_valid(3600));
    }

    // (session duration, expected refresh buffer) in seconds: half the
    // session for short sessions, capped at the SDK's 15-minute window.
    const SESSION_BUFFERS: [(i32, i64); 4] = [(900, 450), (1200, 600), (3600, 900), (43200, 900)];

    #[test]
    fn refresh_buffer_scales_with_short_session_durations() {
        let now = jiff::Timestamp::now();
        for (duration, buffer) in SESSION_BUFFERS {
            let lifetime = i64::from(duration);
            for (seconds_remaining, expected_fresh) in [
                (lifetime - 5, true),
                (buffer + 1, true),
                (buffer, false),
                (buffer - 1, false),
                (0, false),
                (-60, false),
            ] {
                let expiration = now + jiff::SignedDuration::from_secs(seconds_remaining);
                assert_eq!(
                    is_fresh(expiration, now, lifetime),
                    expected_fresh,
                    "duration {duration}, {seconds_remaining}s remaining"
                );
            }
        }
        for lifetime in [0, -1] {
            assert_eq!(refresh_buffer(lifetime), jiff::SignedDuration::ZERO);
        }
    }

    #[test]
    fn short_session_credentials_are_served_from_cache() {
        // Stale cases fall through to the keyring, which in tests is the
        // in-memory test keychain.
        for (duration, buffer) in SESSION_BUFFERS {
            let lifetime = i64::from(duration);
            for (seconds_remaining, expected_fresh) in [
                (lifetime - 5, true),
                (buffer + 60, true),
                (buffer - 1, false),
                (-60, false),
            ] {
                let expiration =
                    jiff::Timestamp::now() + jiff::SignedDuration::from_secs(seconds_remaining);
                let output = CredentialProcessOutput::new("test-key", "test-secret")
                    .with_expiration(expiration.to_string());
                let label = format!("duration {duration}, {seconds_remaining}s remaining");
                assert_eq!(output.is_valid(lifetime), expected_fresh, "{label}");
                assert_eq!(
                    Credentials::from(output.clone()).is_valid(lifetime),
                    expected_fresh,
                    "{label}"
                );
                let profile = format!("short_session_{}", uuid::Uuid::new_v4());
                let cache = crate::storage::cache::CacheHandle::new(&profile).unwrap();
                cache.store(&output, "identity").unwrap();
                assert_eq!(
                    cache
                        .get_valid_credentials(lifetime, "identity")
                        .unwrap()
                        .is_some(),
                    expected_fresh,
                    "{label}"
                );
                assert_eq!(
                    crate::auth::credentials::try_load_credentials(
                        &profile, "identity", duration, false
                    )
                    .unwrap()
                    .is_some(),
                    expected_fresh,
                    "{label}"
                );
                cache.clear().unwrap();
            }
        }
    }

    #[test]
    fn expirations_stored_by_earlier_versions_still_parse() {
        // Up to 1.0.x, expirations were written with chrono's `to_rfc3339`,
        // which uses a `+00:00` offset and may carry fractional seconds.
        let want = "2026-12-20T13:56:25Z".parse::<jiff::Timestamp>().unwrap();
        for stored in [
            "2026-12-20T13:56:25+00:00",
            "2026-12-20T13:56:25.250+00:00",
            "2026-12-20T20:56:25+07:00",
            "2026-12-20T13:56:25Z",
        ] {
            let creds = Credentials::from(
                CredentialProcessOutput::new("test-key", "test-secret").with_expiration(stored),
            );
            let parsed = creds.expiration.expect(stored);
            assert_eq!(parsed.as_second(), want.as_second(), "{stored}");
        }
    }

    #[test]
    fn malformed_stored_expirations_are_rejected() {
        // A local time, a bare date or trailing text is not a valid instant:
        // the credentials are treated as having no usable expiration (stale),
        // never as valid until some guessed time.
        for stored in [
            "2026-12-20T13:56:25",
            "2026-12-20",
            "2026-12-20T13:56:25Zjunk",
        ] {
            assert!(stored.parse::<jiff::Timestamp>().is_err(), "{stored}");
            let output =
                CredentialProcessOutput::new("test-key", "test-secret").with_expiration(stored);
            assert!(!output.is_valid(3600), "{stored}");
            let creds = Credentials::from(output);
            assert!(creds.expiration.is_none(), "{stored}");
            assert!(!creds.is_valid(3600), "{stored}");
        }
    }

    #[test]
    fn expiration_is_written_in_utc() {
        let creds = Credentials {
            access_key_id: "test-key".to_string(),
            secret_access_key: "test-secret".to_string(),
            session_token: None,
            expiration: Some("2026-12-20T20:56:25+07:00".parse().unwrap()),
        };
        let output = CredentialProcessOutput::from(&creds);
        assert_eq!(output.expiration(), Some("2026-12-20T13:56:25Z"));
    }
}
