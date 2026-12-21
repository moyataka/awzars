use super::*;
use crate::auth::mcp::{McpSecret, McpSecretVerifier};
use crate::config::Profile;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Keychain field holding the key that signs a profile's enrollment bindings.
const BINDING_KEY_FIELD: &str = "mcp_binding_key";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBindingKey {
    version: u8,
    key: String,
    config: String,
}

/// Only the version of a stored binding key; other fields are ignored.
#[derive(Deserialize)]
struct StoredBindingKeyVersion {
    version: u64,
}

/// What resetting an unusable binding key costs, for operator messages.
const BINDING_KEY_RESET: &str = "`awzars delete-profile` resets it, which also deletes \
     the profile, its saved credentials and browser session, and every MCP grant; you \
     will need to configure, sign in and enroll clients again";

/// The error for a binding key that cannot be used. Enrollment, run by the
/// operator, says why and what to do; authentication stays opaque.
fn unusable_binding_key(create: bool, message: impl FnOnce() -> String) -> AwzarsError {
    if create {
        AwzarsError::Config(message())
    } else {
        AwzarsError::McpAuthentication
    }
}

fn unreadable_binding_key_message() -> String {
    format!(
        "This profile's MCP enrollment key in the OS keychain can't be read. If a newer \
         awzars created it, use that version. Otherwise {BINDING_KEY_RESET}"
    )
}

/// The config file whose grants the binding key may sign. Unit tests share
/// one process-wide config override that other tests may set at any time,
/// so they use a fixed name; [`check_key_owner`] is tested directly.
fn config_identity() -> Result<String> {
    #[cfg(test)]
    {
        Ok("test-config".into())
    }
    #[cfg(not(test))]
    {
        let path = crate::config::config_file()?;
        Ok(std::fs::canonicalize(&path)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned())
    }
}

/// A binding key belongs to the config file it was created for. A config
/// file elsewhere (`--config-dir`, `AWZARS_CONFIG_DIR`) cannot reuse it.
fn check_key_owner(stored: &str, current: &str) -> Result<()> {
    if stored == current {
        Ok(())
    } else {
        Err(AwzarsError::McpAuthentication)
    }
}

/// The key that signs `profile_name`'s enrollment bindings, read from the OS
/// keychain. `create` makes one on first enrollment; authentication never
/// creates it. Keeping it out of `config.toml` means a grant cannot be
/// written into the config file without awzars and its keychain item.
fn binding_key(profile_name: &str, create: bool) -> Result<Zeroizing<Vec<u8>>> {
    let keyring = crate::storage::keyring::KeyringStorage::new(profile_name)?;
    let entry = keyring.entry_for_field(BINDING_KEY_FIELD)?;
    let config = config_identity()?;
    if let Some(stored) = crate::storage::keyring::read_secret(&entry, "the MCP enrollment key")? {
        // The version is read on its own first, so an item from a newer
        // awzars with fields this one does not know is reported as such.
        match serde_json::from_str::<StoredBindingKeyVersion>(&stored) {
            Ok(StoredBindingKeyVersion { version: 1 }) => {}
            Ok(StoredBindingKeyVersion { version }) => {
                return Err(unusable_binding_key(create, || {
                    format!(
                        "This profile's MCP enrollment key in the OS keychain has format \
                         version {version}, which this awzars cannot use. If a newer awzars \
                         created it, use that version. Otherwise {BINDING_KEY_RESET}"
                    )
                }));
            }
            Err(_) => return Err(unusable_binding_key(create, unreadable_binding_key_message)),
        }
        let stored: StoredBindingKey = serde_json::from_str(&stored)
            .map_err(|_| unusable_binding_key(create, unreadable_binding_key_message))?;
        let encoded = Zeroizing::new(stored.key);
        if check_key_owner(&stored.config, &config).is_err() {
            return Err(unusable_binding_key(create, || {
                format!(
                    "This profile's MCP enrollment key belongs to another config file; \
                     enroll clients from that config. Otherwise {BINDING_KEY_RESET}"
                )
            }));
        }
        let key = Zeroizing::new(
            BASE64
                .decode(encoded.as_bytes())
                .map_err(|_| unusable_binding_key(create, unreadable_binding_key_message))?,
        );
        if key.len() != 32 {
            return Err(unusable_binding_key(create, unreadable_binding_key_message));
        }
        return Ok(key);
    }
    if !create {
        return Err(AwzarsError::McpAuthentication);
    }
    let mut key = Zeroizing::new(vec![0u8; 32]);
    getrandom::fill(&mut key)
        .map_err(|error| AwzarsError::Config(format!("Cannot generate a random key: {error}")))?;
    let stored = Zeroizing::new(serde_json::to_string(&StoredBindingKey {
        version: 1,
        key: BASE64.encode(&*key),
        config,
    })?);
    entry.set_password(&stored).map_err(|error| {
        AwzarsError::Keyring(format!("Cannot save the MCP enrollment key: {error}"))
    })?;
    Ok(key)
}

fn binding_mac(key: &[u8], document: &[u8]) -> Result<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| AwzarsError::McpAuthentication)?;
    mac.update(document);
    Ok(mac)
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(value.get(index..index + 2)?, 16).ok())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpClientGrant {
    target: TargetName,
    capabilities: BTreeSet<ReadOnlyCapability>,
    secret_verifier: McpSecretVerifier,
    binding: EnrollmentBinding,
}

/// The HMAC tag that binds a grant to the profile state it was enrolled for.
///
/// A binding read from config.toml that fails [`EnrollmentBinding::try_from`]
/// still loads, so one hand-edited grant cannot stop the whole config file
/// from loading. It is kept unchanged on save and never verifies; the client
/// must be revoked and enrolled again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredEnrollmentBinding", into = "String")]
struct EnrollmentBinding {
    tag: String,
    usable: bool,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct StoredEnrollmentBinding(String);

impl From<StoredEnrollmentBinding> for EnrollmentBinding {
    fn from(stored: StoredEnrollmentBinding) -> Self {
        EnrollmentBinding::try_from(stored.0.clone()).unwrap_or(Self {
            tag: stored.0,
            usable: false,
        })
    }
}

impl TryFrom<String> for EnrollmentBinding {
    type Error = String;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Invalid MCP enrollment binding".into());
        }
        Ok(Self {
            tag: value,
            usable: true,
        })
    }
}

impl From<EnrollmentBinding> for String {
    fn from(value: EnrollmentBinding) -> Self {
        value.tag
    }
}

impl EnrollmentBinding {
    /// The state a grant is bound to, signed with the profile's binding key.
    /// What the binding authenticates: the profile's identity and lock state,
    /// the target's settings, and the grant itself (client name, target,
    /// capabilities and secret verifier), so no part of a grant can be
    /// changed, copied to another client or given another secret.
    fn document(
        profile_name: &str,
        profile: &Profile,
        client: &McpClientName,
        target: &TargetName,
        capabilities: &BTreeSet<ReadOnlyCapability>,
        verifier: &McpSecretVerifier,
    ) -> Result<Vec<u8>> {
        let configured = profile
            .read_only
            .as_ref()
            .and_then(|access| access.targets.get(target))
            .ok_or(AwzarsError::McpAuthentication)?;
        Ok(serde_json::to_vec(&(
            "awzars-mcp-enrollment-v3",
            profile_name,
            &profile.azure.tenant_id,
            &profile.azure.app_id_uri,
            &profile.role_arn,
            &profile.lock_verifier,
            client,
            target,
            configured,
            capabilities,
            verifier,
        ))?)
    }

    fn sign(
        profile_name: &str,
        profile: &Profile,
        client: &McpClientName,
        target: &TargetName,
        capabilities: &BTreeSet<ReadOnlyCapability>,
        verifier: &McpSecretVerifier,
    ) -> Result<Self> {
        let key = binding_key(profile_name, true)?;
        let document = Self::document(
            profile_name,
            profile,
            client,
            target,
            capabilities,
            verifier,
        )?;
        Ok(Self {
            tag: binding_mac(&key, &document)?
                .finalize()
                .into_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            usable: true,
        })
    }

    /// Constant-time check of the binding against the current profile state.
    fn verify(
        &self,
        profile_name: &str,
        profile: &Profile,
        client: &McpClientName,
        grant: &McpClientGrant,
    ) -> Result<bool> {
        let key = binding_key(profile_name, false)?;
        let document = Self::document(
            profile_name,
            profile,
            client,
            &grant.target,
            &grant.capabilities,
            &grant.secret_verifier,
        )?;
        if !self.usable {
            return Ok(false);
        }
        let Some(tag) = decode_hex(&self.tag) else {
            return Ok(false);
        };
        Ok(binding_mac(&key, &document)?.verify_slice(&tag).is_ok())
    }
}

impl McpClientGrant {
    pub(crate) fn enroll(
        profile_name: &str,
        profile: &Profile,
        client: &McpClientName,
        target: TargetName,
        capabilities: BTreeSet<ReadOnlyCapability>,
    ) -> Result<(Self, McpSecret)> {
        if !profile.mcp_readonly_accessible {
            return Err(AwzarsError::McpAuthentication);
        }
        let access = profile.read_only.as_ref().ok_or_else(|| {
            AwzarsError::Config("Configure read-only targets before enrolling a client".into())
        })?;
        if capabilities.is_empty() {
            return Err(AwzarsError::Config(
                "Enroll at least one approved capability".into(),
            ));
        }
        for capability in &capabilities {
            access.require_capability(&target, *capability)?;
        }
        let secret = McpSecret::generate()?;
        let secret_verifier = secret.verifier()?;
        let binding = EnrollmentBinding::sign(
            profile_name,
            profile,
            client,
            &target,
            &capabilities,
            &secret_verifier,
        )?;
        Ok((
            Self {
                binding,
                target,
                capabilities,
                secret_verifier,
            },
            secret,
        ))
    }

    /// Whether this grant, stored under `client`, was enrolled for the
    /// profile's current state and has not been edited since.
    pub(crate) fn matches_profile(
        &self,
        profile_name: &str,
        client: &McpClientName,
        profile: &Profile,
    ) -> Result<bool> {
        self.binding.verify(profile_name, profile, client, self)
    }
}

pub struct AuthenticatedMcpRequest<'a> {
    profile_name: &'a str,
    profile: &'a Profile,
    request: AuthorizedReadOnlyRequest,
    client: McpClientName,
    grant: &'a McpClientGrant,
}

impl AuthenticatedMcpRequest<'_> {
    pub fn profile_name(&self) -> &str {
        self.profile_name
    }
    pub fn profile(&self) -> &Profile {
        self.profile
    }
    pub fn request(&self) -> &AuthorizedReadOnlyRequest {
        &self.request
    }

    /// Recheck the exact grant and its binding after potentially slow credential issuance.
    pub fn revalidate(&self, current: &Profile) -> Result<()> {
        let current_grant = current
            .read_only
            .as_ref()
            .and_then(|access| access.clients.get(&self.client));
        if !current.mcp_readonly_accessible
            || current_grant != Some(self.grant)
            || !self
                .grant
                .matches_profile(self.profile_name, &self.client, current)?
        {
            return Err(AwzarsError::McpAuthentication);
        }
        Ok(())
    }
}

impl Profile {
    pub fn authenticate_mcp<'a>(
        &'a self,
        profile_name: &'a str,
        client: &McpClientName,
        target: &TargetName,
        capability: ReadOnlyCapability,
        secret: &McpSecret,
    ) -> Result<AuthenticatedMcpRequest<'a>> {
        self.authenticate_mcp_operation(profile_name, client, target, capability, secret, None)
    }

    pub fn authenticate_mcp_operation<'a>(
        &'a self,
        profile_name: &'a str,
        client: &McpClientName,
        target: &TargetName,
        capability: ReadOnlyCapability,
        secret: &McpSecret,
        operation: Option<&crate::auth::aws::read_only::ApprovedAwsOperation>,
    ) -> Result<AuthenticatedMcpRequest<'a>> {
        if !self.mcp_readonly_accessible {
            return Err(AwzarsError::McpAuthentication);
        }
        let access = self
            .read_only
            .as_ref()
            .ok_or(AwzarsError::McpAuthentication)?;
        let grant = access
            .clients
            .get(client)
            .ok_or(AwzarsError::McpAuthentication)?;
        if &grant.target != target
            || !grant.capabilities.contains(&capability)
            || !grant.matches_profile(profile_name, client, self)?
            || !grant.secret_verifier.verifies(secret)
        {
            return Err(AwzarsError::McpAuthentication);
        }
        let request = match (capability, operation) {
            (ReadOnlyCapability::AwsRead, Some(operation)) => {
                access.authorize_operation(target, operation)
            }
            (ReadOnlyCapability::AwsRead, None) | (_, Some(_)) => {
                Err(AwzarsError::McpAuthentication)
            }
            (_, None) => access.authorize(target, capability),
        }
        .map_err(|_| AwzarsError::McpAuthentication)?;
        Ok(AuthenticatedMcpRequest {
            profile_name,
            profile: self,
            request,
            client: client.clone(),
            grant,
        })
    }
}

impl ReadOnlyAccess {
    pub(crate) fn insert_client(
        &mut self,
        name: McpClientName,
        grant: McpClientGrant,
    ) -> Result<()> {
        if self.clients.contains_key(&name) {
            return Err(AwzarsError::Config(format!(
                "MCP client '{name}' already exists; revoke it before re-enrolling"
            )));
        }
        self.clients.insert(name, grant);
        Ok(())
    }

    pub(crate) fn remove_client(&mut self, name: &McpClientName) -> bool {
        self.clients.remove(name).is_some()
    }
}

#[cfg(test)]
mod tests;
