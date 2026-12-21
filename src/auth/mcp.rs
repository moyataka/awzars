//! Local client authentication; possession of the enrolled secret identifies the client.

use crate::auth::aws::read_only::TargetName;
use crate::error::{AwzarsError, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nix::libc;
use serde::{Deserialize, Serialize};
use std::{fmt, io::Read, str::FromStr};
use zeroize::Zeroizing;

/// Applied only in short-lived MCP credential/registration subprocesses.
pub fn protect_process_secrets() -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid pointer to a local rlimit; changes only this process and its children.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(AwzarsError::Config(
            "Could not disable credential process core dumps".into(),
        ));
    }
    #[cfg(target_os = "linux")]
    // Linux pipe-based core collectors can ignore RLIMIT_CORE.
    // SAFETY: PR_SET_DUMPABLE takes one integer argument, with no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(AwzarsError::Config(
            "Could not disable credential process dumping".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct McpClientName(TargetName);

impl FromStr for McpClientName {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

impl fmt::Display for McpClientName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

pub struct McpSecret(Zeroizing<String>);

impl fmt::Debug for McpSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("McpSecret([REDACTED])")
    }
}

impl McpSecret {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut())
            .map_err(|_| AwzarsError::Config("Could not generate an MCP client secret".into()))?;
        Ok(Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref()))))
    }

    /// The caller closes its private pipe after writing one secret and an optional newline.
    pub fn from_reader(reader: impl Read) -> Result<Self> {
        let mut input = Zeroizing::new(String::new());
        reader
            .take(46)
            .read_to_string(&mut input)
            .map_err(|_| AwzarsError::McpAuthentication)?;
        let secret = input
            .strip_suffix("\r\n")
            .or_else(|| input.strip_suffix('\n'))
            .unwrap_or(&input);
        if secret.len() != 43 {
            return Err(AwzarsError::McpAuthentication);
        }
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(secret)
                .map_err(|_| AwzarsError::McpAuthentication)?,
        );
        if decoded.len() != 32 {
            return Err(AwzarsError::McpAuthentication);
        }
        Ok(Self(Zeroizing::new(secret.to_owned())))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    pub fn verifier(&self) -> Result<McpSecretVerifier> {
        McpSecretVerifier::try_from(crate::auth::lock::hash_password(self.expose())?)
            .map_err(AwzarsError::Config)
    }
}

/// Upper bounds on the Argon2 parameters a stored verifier may ask for. They
/// cap the cost of one verification without pinning today's parameters
/// (m=64 MiB, t=3, p=4), so the hashing parameters can change while older
/// verifiers keep working.
const MAX_VERIFIER_M_COST_KIB: u32 = 256 * 1024;
const MAX_VERIFIER_T_COST: u32 = 16;
const MAX_VERIFIER_P_COST: u32 = 16;

/// An Argon2id verifier for an enrolled client's secret.
///
/// A verifier read from config.toml that fails [`McpSecretVerifier::try_from`]
/// still loads, so one bad grant cannot stop the whole config file from
/// loading. It is kept unchanged on save and never verifies a secret; the
/// client must be revoked and enrolled again.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredMcpSecretVerifier", into = "String")]
pub struct McpSecretVerifier {
    phc: String,
    usable: bool,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct StoredMcpSecretVerifier(String);

impl From<StoredMcpSecretVerifier> for McpSecretVerifier {
    fn from(stored: StoredMcpSecretVerifier) -> Self {
        McpSecretVerifier::try_from(stored.0.clone()).unwrap_or(Self {
            phc: stored.0,
            usable: false,
        })
    }
}

impl fmt::Debug for McpSecretVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("McpSecretVerifier([REDACTED])")
    }
}

impl TryFrom<String> for McpSecretVerifier {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        let invalid = || "Invalid MCP secret verifier".to_owned();
        if value.len() > 256 {
            return Err(invalid());
        }
        let hash = argon2::password_hash::PasswordHash::new(&value).map_err(|_| invalid())?;
        if hash.algorithm.as_str() != "argon2id"
            || hash.version != Some(19)
            || hash.salt.is_none()
            || hash.hash.is_none()
        {
            return Err(invalid());
        }
        // Each parameter must be stated explicitly; argon2 would otherwise
        // fill in its own defaults.
        let stated = |name| hash.params.get_decimal(name).is_some();
        if !(stated("m") && stated("t") && stated("p")) {
            return Err(invalid());
        }
        let params = argon2::Params::try_from(&hash).map_err(|_| invalid())?;
        if params.m_cost() > MAX_VERIFIER_M_COST_KIB
            || params.t_cost() > MAX_VERIFIER_T_COST
            || params.p_cost() > MAX_VERIFIER_P_COST
        {
            return Err(invalid());
        }
        Ok(Self {
            phc: value,
            usable: true,
        })
    }
}

impl From<McpSecretVerifier> for String {
    fn from(value: McpSecretVerifier) -> Self {
        value.phc
    }
}

impl McpSecretVerifier {
    pub fn verifies(&self, secret: &McpSecret) -> bool {
        self.usable && crate::auth::lock::verify_password(secret.expose(), &self.phc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_subprocess_disables_core_dumping() {
        const CHILD: &str = "AWZARS_CORE_LIMIT_TEST";
        if std::env::var_os(CHILD).is_some() {
            protect_process_secrets().unwrap();
            let mut limit = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: valid mutable output pointer to a local rlimit.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
            assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
            #[cfg(target_os = "linux")]
            // SAFETY: PR_GET_DUMPABLE takes no pointer arguments.
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "auth::mcp::tests::private_subprocess_disables_core_dumping",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn secrets_are_bounded_redacted_and_verified_without_echoing_input() {
        let secret = McpSecret::generate().unwrap();
        let verifier = secret.verifier().unwrap();
        for suffix in ["", "\n", "\r\n"] {
            let input = format!("{}{suffix}", secret.expose());
            assert!(verifier.verifies(&McpSecret::from_reader(input.as_bytes()).unwrap()));
        }
        assert!(!verifier.verifies(&McpSecret::generate().unwrap()));
        assert!(!format!("{secret:?}").contains(secret.expose()));
        assert!(!format!("{verifier:?}").contains("argon2"));
        for input in [
            "PRIVATE-SECRET".to_owned(),
            "A".repeat(44),
            "!".repeat(43),
            "A".repeat(4096),
        ] {
            let error = McpSecret::from_reader(input.as_bytes())
                .unwrap_err()
                .to_string();
            assert!(!error.contains(&input));
        }
        let mut input = std::io::Cursor::new(vec![b'A'; 4096]);
        assert!(McpSecret::from_reader(&mut input).is_err());
        assert_eq!(input.position(), 46);
    }

    #[test]
    fn verifiers_accept_other_bounded_hash_parameters() {
        use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
        // A verifier hashed with other parameters (here the argon2 crate's
        // m=19456,t=2,p=1 default) stays valid after a parameter change.
        let secret = McpSecret::generate().unwrap();
        let phc = argon2::Argon2::default()
            .hash_password(
                secret.expose().as_bytes(),
                &SaltString::generate(&mut OsRng),
            )
            .unwrap()
            .to_string();
        assert!(!phc.contains("m=65536"), "{phc}");
        let verifier = McpSecretVerifier::try_from(phc).unwrap();
        assert!(verifier.verifies(&secret));
        assert!(!verifier.verifies(&McpSecret::generate().unwrap()));

        let current = String::from(secret.verifier().unwrap());
        for accepted in [
            current.replace("m=65536", "m=262144"),
            current.replace("t=3", "t=16"),
            current.replace("p=4", "p=16"),
        ] {
            assert!(McpSecretVerifier::try_from(accepted).is_ok());
        }
        for rejected in [
            current.replace("m=65536", "m=262145"),
            current.replace("t=3", "t=17"),
            current.replace("p=4", "p=17"),
            current.replace("t=3", "t=0"),
            current.replace(",t=3", ""),
        ] {
            assert!(McpSecretVerifier::try_from(rejected).is_err());
        }
    }

    #[test]
    fn unusable_stored_verifiers_load_but_never_verify() {
        let secret = McpSecret::generate().unwrap();
        let current = String::from(secret.verifier().unwrap());
        for stored in [
            current.replace("m=65536", "m=999999999"),
            "PRIVATE-SECRET".to_owned(),
        ] {
            let document = format!("verifier = {}\n", toml::Value::String(stored.clone()));
            #[derive(Deserialize, Serialize)]
            struct Document {
                verifier: McpSecretVerifier,
            }
            let loaded: Document = toml::from_str(&document).unwrap();
            assert!(!loaded.verifier.verifies(&secret));
            assert!(!format!("{:?}", loaded.verifier).contains(&stored));
            // Saving keeps the stored value so a later fix can recover it.
            assert_eq!(toml::to_string(&loaded).unwrap(), document);
        }
    }

    #[test]
    fn verifiers_reject_malformed_or_excessive_hash_parameters() {
        let verifier = String::from(McpSecret::generate().unwrap().verifier().unwrap());
        for invalid in [
            verifier.replace("m=65536", "m=999999999"),
            verifier.replace("t=3", "t=999999"),
            "PRIVATE-SECRET".into(),
        ] {
            assert_eq!(
                McpSecretVerifier::try_from(invalid).unwrap_err(),
                "Invalid MCP secret verifier"
            );
        }
    }
}
