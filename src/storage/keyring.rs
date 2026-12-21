//! OS keychain integration using keyring-rs

use crate::credential_process::protocol::CredentialProcessOutput;
use crate::credential_process::protocol::Credentials;
use crate::error::{AwzarsError, Result};
use keyring::Entry;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The keychain JSON: the credential_process fields plus the fingerprint of
/// the identity they were issued for (see
/// `auth::credentials::credential_identity`). Kept apart from
/// `CredentialProcessOutput` so `credential-process` output stays
/// protocol-clean.
#[derive(Serialize)]
struct StoredCredentials<'a> {
    #[serde(flatten)]
    credentials: &'a CredentialProcessOutput,
    #[serde(rename = "AwzarsIdentity")]
    identity: &'a str,
}

/// The identity fingerprint of a stored entry; `None` for entries written
/// before the fingerprint existed.
#[derive(Deserialize)]
struct StoredIdentity {
    #[serde(rename = "AwzarsIdentity", default)]
    identity: Option<String>,
}

/// Keychain storage for credentials
pub struct KeyringStorage {
    service_name: String,
    profile: String,
}

impl KeyringStorage {
    /// Create a new keyring storage for a profile
    pub fn new(profile: &str) -> Result<Self> {
        Ok(Self {
            service_name: "awzars".to_string(),
            profile: profile.to_string(),
        })
    }

    /// Store credentials in keychain as a single JSON entry.
    ///
    /// Writes only the consolidated entry. Legacy per-field entries (if any)
    /// are left in place — touching them here would trigger extra macOS
    /// Keychain authorization dialogs on every login. They are cleaned up
    /// only by `delete_credentials`.
    ///
    /// `identity` is the fingerprint of the identity the credentials were
    /// issued for; `get_credentials` returns them only for that identity.
    pub fn store_credentials(
        &self,
        credentials: &CredentialProcessOutput,
        identity: &str,
    ) -> Result<()> {
        let entry = self.entry_for_field("credentials")?;
        credentials_to_entry(&entry, credentials, identity)?;

        tracing::info!(
            "Credentials stored in keychain for profile: {}",
            self.profile
        );
        Ok(())
    }

    /// Retrieve credentials from keychain.
    ///
    /// Reads the consolidated entry only. Legacy per-field entries from
    /// pre-consolidation versions are ignored — the next `store_credentials`
    /// after a re-login will write the new format. Reading the legacy layout
    /// here would cost up to 4 macOS Keychain dialogs per call.
    ///
    /// Returns `Ok(None)` when no entry exists, or when the entry was issued
    /// for another identity than `identity` or carries no identity (written
    /// by an earlier version). Any other keychain error is returned so the
    /// caller does not treat an unreadable entry as empty.
    pub fn get_credentials(&self, identity: &str) -> Result<Option<Credentials>> {
        let entry = self.entry_for_field("credentials")?;
        credentials_from_entry(&entry, identity)
    }

    /// Delete credentials from keychain
    pub fn delete_credentials(&self) -> Result<()> {
        let keys = [
            "credentials",
            "access_key_id",
            "secret_access_key",
            "session_token",
            "expiration",
            "cookie_key",
            "mcp_binding_key",
        ];

        self.delete_fields(&keys)?;

        tracing::info!(
            "Credentials deleted from keychain for profile: {}",
            self.profile
        );
        Ok(())
    }

    /// Delete only the STS session credential entries, preserving `cookie_key`.
    ///
    /// Used when a profile is *edited* (role_arn changed, etc.) — the cached
    /// STS session is now stale, but the saved browser cookie store should
    /// survive so the user does not have to re-do an interactive
    /// `--remember-me` login.
    pub fn delete_session_credentials(&self) -> Result<()> {
        let keys = [
            "credentials",
            "access_key_id",
            "secret_access_key",
            "session_token",
            "expiration",
        ];

        self.delete_fields(&keys)
    }

    /// Delete the entry of every field in `keys`. An entry that does not
    /// exist counts as deleted. Every field is tried even after one fails;
    /// the error then names each entry that could not be removed.
    fn delete_fields(&self, keys: &[&str]) -> Result<()> {
        let mut failures = Vec::new();
        for key in keys {
            let failure = match self.entry_for_field(key) {
                Ok(entry) => match delete_entry(&entry, cfg!(target_os = "macos")) {
                    Ok(()) | Err(keyring::Error::NoEntry) => None,
                    Err(e) => Some(e.to_string()),
                },
                Err(e) => Some(e.to_string()),
            };
            if let Some(reason) = failure {
                failures.push(format!("{}:{} ({})", self.profile, key, reason));
            }
        }
        if failures.is_empty() {
            return Ok(());
        }
        let items = if failures.len() == 1 { "item" } else { "items" };
        Err(AwzarsError::Keyring(format!(
            "{} keychain {} could not be removed (service '{}'): {}",
            failures.len(),
            items,
            self.service_name,
            failures.join(", ")
        )))
    }

    /// Create a keyring entry for a key
    pub fn entry_for_field(&self, key: &str) -> Result<Entry> {
        let username = format!("{}:{}", self.profile, key);
        // Unit tests never build an OS keychain entry, whatever their order.
        #[cfg(test)]
        {
            Ok(test_keychain::entry(&self.service_name, &username))
        }
        #[cfg(not(test))]
        {
            Entry::new(&self.service_name, &username)
                .map_err(|e| AwzarsError::Keyring(format!("Failed to create keyring entry: {}", e)))
        }
    }
}

fn delete_entry(entry: &Entry, verify: bool) -> keyring::Result<()> {
    match entry.delete_credential() {
        Ok(()) => {}
        Err(keyring::Error::NoEntry) => return Ok(()),
        Err(error) => return Err(error),
    }
    if verify {
        match entry.get_secret().map(Zeroizing::new) {
            Err(keyring::Error::NoEntry) => {}
            Err(error) => return Err(error),
            Ok(_) => {
                return Err(keyring::Error::PlatformFailure(
                    "keychain item still exists after deletion".into(),
                ))
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_keychain {
    //! An in-memory keychain for the current test thread. In test builds
    //! `KeyringStorage` always uses it instead of the OS keychain; `install`
    //! empties it. Unlike `keyring::mock`, entries for the same service and
    //! user share their secret, so a value stored through one entry reads
    //! back through another.

    use keyring::credential::CredentialApi;
    use keyring::Entry;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    type Slot = Arc<Mutex<Option<Vec<u8>>>>;

    thread_local! {
        static ITEMS: RefCell<Option<HashMap<String, Slot>>> = const { RefCell::new(None) };
        static FAIL_WRITES: Cell<bool> = const { Cell::new(false) };
        static IGNORE_DELETES: Cell<bool> = const { Cell::new(false) };
    }

    /// Route this thread's `KeyringStorage` entries to a fresh, empty store.
    pub(crate) fn install() {
        ITEMS.with(|items| *items.borrow_mut() = Some(HashMap::new()));
        FAIL_WRITES.with(|fail| fail.set(false));
        IGNORE_DELETES.with(|ignore| ignore.set(false));
        FAIL_DELETES.with(|fail| fail.set(false));
    }

    /// Make every write on this thread fail (`true`) or succeed again.
    pub(crate) fn fail_writes(on: bool) {
        FAIL_WRITES.with(|fail| fail.set(on));
    }

    pub(super) fn ignore_deletes(on: bool) {
        IGNORE_DELETES.with(|ignore| ignore.set(on));
    }

    /// The entry for `service`/`user` in this thread's store, created empty
    /// on first use.
    pub(super) fn entry(service: &str, user: &str) -> Entry {
        ITEMS.with(|items| {
            let mut items = items.borrow_mut();
            let slot = items
                .get_or_insert_with(HashMap::new)
                .entry(format!("{service}\0{user}"))
                .or_default()
                .clone();
            Entry::new_with_credential(Box::new(SharedCredential(slot)))
        })
    }

    pub(super) struct SharedCredential(Slot);

    impl CredentialApi for SharedCredential {
        fn set_secret(&self, secret: &[u8]) -> keyring::Result<()> {
            if FAIL_WRITES.with(Cell::get) {
                return Err(keyring::Error::PlatformFailure("write refused".into()));
            }
            *self.0.lock().unwrap() = Some(secret.to_vec());
            Ok(())
        }

        fn get_secret(&self) -> keyring::Result<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .clone()
                .ok_or(keyring::Error::NoEntry)
        }

        fn delete_credential(&self) -> keyring::Result<()> {
            if IGNORE_DELETES.with(Cell::get) {
                return Ok(());
            }
            if FAIL_DELETES.with(|fail| fail.get()) {
                return Err(keyring::Error::NoStorageAccess("keychain locked".into()));
            }
            self.0
                .lock()
                .unwrap()
                .take()
                .map(|_| ())
                .ok_or(keyring::Error::NoEntry)
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    thread_local! {
        static FAIL_DELETES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Make every delete on this test thread fail (`true`) or work again.
    pub(crate) fn fail_deletes(on: bool) {
        FAIL_DELETES.with(|fail| fail.set(on));
    }
}

/// Read a secret from a keychain entry.
///
/// Returns `Ok(None)` only when the entry does not exist
/// (`keyring::Error::NoEntry`). Every other keychain error — locked keychain,
/// denied access, platform failure, undecodable value — is returned as an
/// error, so callers never mistake an unreadable item for a missing one and
/// overwrite it. `item` is a human-readable name used in the error message.
///
/// The returned value is wrapped in `Zeroizing` so the secret is wiped from
/// heap memory when dropped.
pub fn read_secret(entry: &Entry, item: &str) -> Result<Option<Zeroizing<String>>> {
    match entry.get_password() {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(AwzarsError::Keyring(format!(
            "cannot read {} from the OS keychain ({}); not regenerating it — \
             unlock the keychain or allow access, then retry",
            item, e
        ))),
    }
}

/// Serialize `credentials` tagged with `identity` into `entry`.
fn credentials_to_entry(
    entry: &Entry,
    credentials: &CredentialProcessOutput,
    identity: &str,
) -> Result<()> {
    // Hold the serialized JSON in a Zeroizing wrapper so the heap buffer
    // containing the secret access key + session token is wiped after we
    // hand it to the OS keychain backend.
    let stored = StoredCredentials {
        credentials,
        identity,
    };
    let json: Zeroizing<String> =
        Zeroizing::new(serde_json::to_string(&stored).map_err(|e| {
            AwzarsError::Keyring(format!("Failed to serialize credentials: {}", e))
        })?);
    entry.set_password(&json).map_err(|error| {
        AwzarsError::Keyring(format!(
            "Failed to store AWS credentials in the OS keyring. The keyring may be \
             locked after a reboot. Unlock the OS keyring or allow access in this \
             login session, then retry your original command.\n\
             Details: {}",
            error
        ))
    })
}

/// Deserialize the consolidated credentials JSON held in `entry`, if it was
/// issued for `identity`.
fn credentials_from_entry(entry: &Entry, identity: &str) -> Result<Option<Credentials>> {
    let json = match read_secret(entry, "the stored AWS credentials").map_err(|error| {
        AwzarsError::Keyring(format!(
            "Cannot load stored AWS credentials: OS keyring access failed.\n\
             Credential expiration could not be checked. The OS keyring may be \
             locked after a reboot.\n\
             Unlock the OS keyring in this login session, then retry your \
             original AWS CLI command.\n\
             Details: {}",
            error
        ))
    })? {
        Some(j) => j,
        None => return Ok(None),
    };
    let stored: StoredIdentity = serde_json::from_str(&json)
        .map_err(|e| AwzarsError::Keyring(format!("Failed to deserialize credentials: {}", e)))?;
    if stored.identity.as_deref() != Some(identity) {
        tracing::info!(
            "Stored credentials were issued for another identity, or by an earlier \
             version; re-authenticating"
        );
        return Ok(None);
    }
    let output: CredentialProcessOutput = serde_json::from_str(&json)
        .map_err(|e| AwzarsError::Keyring(format!("Failed to deserialize credentials: {}", e)))?;
    Ok(Some(Credentials::from(output)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_verification_detects_silently_retained_items() {
        test_keychain::install();
        let entry = KeyringStorage::new("delete-verification")
            .unwrap()
            .entry_for_field("credentials")
            .unwrap();
        entry.set_secret(b"test-only-secret").unwrap();
        test_keychain::ignore_deletes(true);
        let error = delete_entry(&entry, true).unwrap_err();
        assert!(error.to_string().contains("still exists"));
        assert!(!error.to_string().contains("test-only-secret"));
        test_keychain::ignore_deletes(false);
        delete_entry(&entry, true).unwrap();
        delete_entry(&entry, true).unwrap();
        assert!(matches!(entry.get_secret(), Err(keyring::Error::NoEntry)));
    }
    use keyring::mock::MockCredential;

    fn mock_entry() -> Entry {
        Entry::new_with_credential(Box::new(MockCredential::default()))
    }

    fn mock_of(entry: &Entry) -> &MockCredential {
        entry
            .get_credential()
            .downcast_ref::<MockCredential>()
            .expect("mock credential")
    }

    fn read_errors() -> Vec<keyring::Error> {
        vec![
            keyring::Error::NoStorageAccess("keychain locked".into()),
            keyring::Error::PlatformFailure("platform failure".into()),
            keyring::Error::BadEncoding(vec![0xff, 0xfe]),
        ]
    }

    #[test]
    fn read_secret_missing_entry_is_none() {
        let entry = mock_entry();
        assert!(read_secret(&entry, "item").unwrap().is_none());
    }

    #[test]
    fn read_secret_returns_stored_value() {
        let entry = mock_entry();
        entry.set_password("value").unwrap();
        let v = read_secret(&entry, "item").unwrap().expect("value");
        assert_eq!(v.as_str(), "value");
    }

    #[test]
    fn read_secret_propagates_other_errors() {
        for err in read_errors() {
            let entry = mock_entry();
            mock_of(&entry).set_error(err);
            let res = read_secret(&entry, "the test item");
            match res {
                Err(AwzarsError::Keyring(msg)) => {
                    assert!(msg.contains("the test item"), "message: {}", msg)
                }
                other => panic!("expected Keyring error, got {:?}", other.map(|_| ())),
            }
        }
    }

    #[test]
    fn credentials_missing_entry_is_none() {
        let entry = mock_entry();
        assert!(credentials_from_entry(&entry, "identity")
            .unwrap()
            .is_none());
    }

    #[test]
    fn credentials_read_error_is_reported() {
        for err in read_errors() {
            let entry = mock_entry();
            credentials_to_entry(&entry, &credentials(), "identity").unwrap();
            mock_of(&entry).set_error(err);
            let error = credentials_from_entry(&entry, "identity").unwrap_err();
            assert!(matches!(error, AwzarsError::Keyring(_)));
            let message = error.to_string();
            assert!(message.contains("OS keyring access failed"), "{message}");
            assert!(
                message.contains("Credential expiration could not be checked"),
                "{message}"
            );
            assert_eq!(
                credentials_from_entry(&entry, "identity")
                    .unwrap()
                    .unwrap()
                    .access_key_id,
                "stored-key"
            );
        }
    }

    fn credentials() -> CredentialProcessOutput {
        CredentialProcessOutput::new("stored-key", "test-secret")
            .with_session_token("test-token")
            .with_expiration("2099-01-01T00:00:00Z")
    }

    #[test]
    fn credentials_are_returned_only_for_the_identity_they_were_issued_for() {
        let entry = mock_entry();
        credentials_to_entry(&entry, &credentials(), "identity-a").unwrap();

        assert!(credentials_from_entry(&entry, "identity-b")
            .unwrap()
            .is_none());
        let stored = credentials_from_entry(&entry, "identity-a")
            .unwrap()
            .expect("credentials for the identity they were issued for");
        assert_eq!(stored.access_key_id, "stored-key");
    }

    #[test]
    fn stored_credentials_read_back_only_for_their_identity() {
        test_keychain::install();
        let storage =
            KeyringStorage::new(&format!("keyring_roundtrip_{}", uuid::Uuid::new_v4())).unwrap();
        storage
            .store_credentials(&credentials(), "identity-a")
            .unwrap();

        assert!(storage.get_credentials("identity-b").unwrap().is_none());
        let stored = storage
            .get_credentials("identity-a")
            .unwrap()
            .expect("credentials for the identity they were issued for");
        assert_eq!(stored.access_key_id, "stored-key");
    }

    #[test]
    fn unit_tests_never_build_an_os_keychain_entry() {
        // A new thread has run no keyring code yet and nothing has called
        // `install`, as when this test runs on its own.
        std::thread::spawn(|| {
            let storage = KeyringStorage::new("os_keychain_guard").unwrap();
            for field in ["credentials", "cookie_key"] {
                let entry = storage.entry_for_field(field).unwrap();
                assert!(
                    entry
                        .get_credential()
                        .downcast_ref::<test_keychain::SharedCredential>()
                        .is_some(),
                    "the {field} entry is not in the test keychain"
                );
            }
        })
        .join()
        .unwrap();
    }

    const ALL_FIELDS: [&str; 7] = [
        "credentials",
        "access_key_id",
        "secret_access_key",
        "session_token",
        "expiration",
        "cookie_key",
        "mcp_binding_key",
    ];

    fn store_fields(storage: &KeyringStorage, fields: &[&str]) {
        for field in fields {
            let entry = storage.entry_for_field(field).unwrap();
            entry.set_password("stored").unwrap();
        }
    }

    fn is_stored(storage: &KeyringStorage, field: &str) -> bool {
        let entry = storage.entry_for_field(field).unwrap();
        entry.get_password().is_ok()
    }

    #[test]
    fn deleting_missing_entries_succeeds() {
        test_keychain::install();
        let storage = KeyringStorage::new("delete-missing").unwrap();
        assert!(storage.delete_session_credentials().is_ok());
        assert!(storage.delete_credentials().is_ok());
    }

    #[test]
    fn delete_credentials_reports_every_entry_it_could_not_remove() {
        test_keychain::install();
        let storage = KeyringStorage::new("delete-refused").unwrap();
        store_fields(&storage, &ALL_FIELDS);

        test_keychain::fail_deletes(true);
        let result = storage.delete_credentials();
        test_keychain::fail_deletes(false);

        let message = result.expect_err("a refused delete must fail").to_string();
        assert!(message.contains("7 keychain items"), "{message}");
        for field in ALL_FIELDS {
            assert!(
                message.contains(&format!("delete-refused:{field} (")),
                "{message}"
            );
            assert!(is_stored(&storage, field));
        }
    }

    #[test]
    fn delete_session_credentials_reports_failure_and_keeps_cookie_key() {
        test_keychain::install();
        let storage = KeyringStorage::new("delete-session-refused").unwrap();
        store_fields(&storage, &["credentials", "cookie_key"]);

        test_keychain::fail_deletes(true);
        let result = storage.delete_session_credentials();
        test_keychain::fail_deletes(false);

        let message = result.expect_err("a refused delete must fail").to_string();
        assert!(message.contains("5 keychain items"), "{message}");
        assert!(!message.contains("cookie_key"), "{message}");

        storage.delete_session_credentials().unwrap();
        assert!(!is_stored(&storage, "credentials"));
        assert!(is_stored(&storage, "cookie_key"));
    }

    #[test]
    fn entry_without_an_identity_is_a_miss() {
        // The layout written before identities were recorded.
        let entry = mock_entry();
        entry
            .set_password(&credentials().to_json().unwrap())
            .unwrap();
        assert!(credentials_from_entry(&entry, "identity-a")
            .unwrap()
            .is_none());
    }

    #[test]
    fn stored_entry_keeps_the_credential_process_fields() {
        let entry = mock_entry();
        credentials_to_entry(&entry, &credentials(), "identity-a").unwrap();
        let json = entry.get_password().unwrap();
        let output: CredentialProcessOutput = serde_json::from_str(&json).unwrap();
        assert_eq!(output.access_key_id, "stored-key");
        assert!(json.contains("\"AwzarsIdentity\":\"identity-a\""), "{json}");
    }
}
