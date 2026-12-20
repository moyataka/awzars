//! SAML assertion parsing and validation
//
// SECURITY: This module does NOT verify XML Digital Signatures (XML DSIG) on
// the SAML assertion. There is currently no mature, well-audited Rust crate
// that implements XML DSIG verification (the `xmlsec` C bindings are an option
// for future work).
//
// Integrity of the assertion is therefore relied upon at two layers:
//   1. Transport: the assertion is fetched over TLS from
//      `login.microsoftonline.com` (rustls, no native-tls), so a network
//      attacker cannot tamper with it in flight.
//   2. Server-side: AWS STS verifies the XML signature against the registered
//      SAML provider during `AssumeRoleWithSAML`, so a tampered assertion
//      cannot be exchanged for credentials.
//
// In addition, this module performs the following client-side semantic
// validations on every parse:
//   * Issuer matches `https://sts.windows.net/{tenant_id}/`
//   * `<AudienceRestriction>/<Audience>` contains the expected app ID URI
//   * Current time is within `[NotBefore, NotOnOrAfter)` (30s clock skew)

use crate::auth::aws::arn::{IamArn, IamResource};
use crate::error::{AwzarsError, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use roxmltree::Node;
use std::collections::HashMap;
use zeroize::Zeroizing;

/// Allowed clock skew when validating SAML time conditions.
const CLOCK_SKEW_SECONDS: i64 = 30;

/// Maximum allowed decoded size for a SAML assertion (256 KB).
///
/// Prevents memory exhaustion from maliciously oversized assertions.
/// Real Azure AD SAML assertions are typically 5–20 KB.
const MAX_SAML_SIZE: usize = 256 * 1024;

/// SAML 2.0 assertion namespace. All assertion-scoped elements
/// (`Assertion`, `Issuer`, `Conditions`, `AudienceRestriction`, `Audience`,
/// `AttributeStatement`, `Attribute`, `AttributeValue`,
/// `SubjectConfirmationData`) must carry this namespace. Matching on the
/// namespace as well as the local name prevents a crafted assertion that
/// reuses these local names under an attacker-chosen namespace from
/// influencing parse results.
const SAML_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

/// Whether a node is a SAML-assertion-namespaced element with the given local name.
fn is_saml_tag(node: &Node, local: &str) -> bool {
    let name = node.tag_name();
    name.name() == local && name.namespace() == Some(SAML_ASSERTION_NS)
}

/// Represents a parsed and validated SAML assertion
#[derive(Debug, Clone)]
pub struct SamlAssertion {
    /// Raw base64-encoded assertion (zeroized on drop)
    raw_xml: Zeroizing<String>,

    /// Decoded XML body (zeroized on drop)
    #[allow(dead_code)]
    decoded: Zeroizing<String>,

    /// Available roles (Role ARN -> Principal ARN)
    roles: HashMap<String, String>,

    /// Assertion expiration (NotOnOrAfter)
    expiration: Option<jiff::Timestamp>,
}

#[derive(Debug, Default)]
struct SamlConditions {
    not_before: Option<jiff::Timestamp>,
    not_on_or_after: Option<jiff::Timestamp>,
    audiences: Vec<String>,
}

impl SamlAssertion {
    /// Parse and validate a base64-encoded SAML assertion.
    ///
    /// Validation performed:
    /// * Issuer matches `https://sts.windows.net/{expected_tenant_id}/`
    /// * `expected_audience` is present in the assertion's audience restriction
    /// * Current time is within the assertion's `[NotBefore, NotOnOrAfter)` window
    pub fn parse(encoded: &str, expected_tenant_id: &str, expected_audience: &str) -> Result<Self> {
        // Reject oversized assertions before decoding to prevent memory exhaustion.
        // Base64 encodes 3 bytes as 4 characters, so upper bound is (len * 3) / 4.
        let estimated_size = encoded.len().div_ceil(4) * 3;
        if estimated_size > MAX_SAML_SIZE {
            return Err(AwzarsError::Saml(
                "SAML assertion exceeds maximum allowed size".to_string(),
            ));
        }

        // Decode base64. Wrap the decoded XML in `Zeroizing` immediately so
        // that any of the validation steps below that early-return still wipe
        // the heap holding the assertion body. (Pre-fix, an early-return on a
        // validation failure dropped `decoded_str: String` un-scrubbed.)
        let decoded = BASE64
            .decode(encoded)
            .map_err(|e| AwzarsError::Saml(format!("Failed to decode base64: {}", e)))?;
        let decoded_str: Zeroizing<String> = Zeroizing::new(
            String::from_utf8(decoded)
                .map_err(|e| AwzarsError::Saml(format!("Invalid UTF-8 in SAML: {}", e)))?,
        );

        // Parse XML
        let doc = roxmltree::Document::parse(&decoded_str)
            .map_err(|e| AwzarsError::Saml(format!("Failed to parse SAML XML: {}", e)))?;

        // Locate the single `<saml:Assertion>` element once; all semantic
        // fields are extracted from its subtree so crafted elements placed
        // outside the assertion envelope cannot influence parse results.
        let assertion_node = find_assertion_node(&doc).ok_or_else(|| {
            AwzarsError::Saml("SAML document does not contain an <Assertion> element".to_string())
        })?;

        // Extract semantic fields
        let roles = extract_roles(assertion_node)?;
        let issuer = extract_assertion_issuer_node(assertion_node);
        let conditions = extract_conditions(assertion_node)?;

        // Validate issuer (URL-normalized comparison)
        let expected_issuer = format!("https://sts.windows.net/{}/", expected_tenant_id);
        let issuer_matches = match issuer.as_deref() {
            Some(i) => {
                // Normalize both sides as URLs for comparison
                match (url::Url::parse(i), url::Url::parse(&expected_issuer)) {
                    (Ok(parsed_issuer), Ok(parsed_expected)) => {
                        parsed_issuer.scheme() == parsed_expected.scheme()
                            && parsed_issuer.host_str() == parsed_expected.host_str()
                            && parsed_issuer.path().trim_end_matches('/')
                                == parsed_expected.path().trim_end_matches('/')
                    }
                    // Fallback to exact string match if URL parsing fails
                    _ => i == expected_issuer,
                }
            }
            None => false,
        };
        if !issuer_matches {
            return Err(AwzarsError::Saml("SAML issuer mismatch".to_string()));
        }

        // Validate audience
        if !conditions.audiences.iter().any(|a| a == expected_audience) {
            return Err(AwzarsError::Saml(
                "SAML audience restriction does not match expected app ID URI".to_string(),
            ));
        }

        // Validate time window: temporal sanity check first
        if let (Some(nb), Some(na)) = (conditions.not_before, conditions.not_on_or_after) {
            if nb >= na {
                return Err(AwzarsError::Saml(
                    "SAML assertion has inverted time window (NotBefore >= NotOnOrAfter)"
                        .to_string(),
                ));
            }
        }
        let now = jiff::Timestamp::now();
        let skew = jiff::SignedDuration::from_secs(CLOCK_SKEW_SECONDS);
        if let Some(nb) = conditions.not_before {
            if now + skew < nb {
                return Err(AwzarsError::Saml(
                    "SAML assertion is not yet valid (NotBefore in the future)".to_string(),
                ));
            }
        }
        if let Some(na) = conditions.not_on_or_after {
            if now >= na {
                return Err(AwzarsError::Saml(
                    "SAML assertion has expired (NotOnOrAfter in the past)".to_string(),
                ));
            }
        }

        // Validate SubjectConfirmation Recipient (if present)
        if let Some(recipient) = extract_recipient(assertion_node) {
            const EXPECTED_RECIPIENT: &str = "https://signin.aws.amazon.com/saml";
            if recipient != EXPECTED_RECIPIENT {
                return Err(AwzarsError::Saml("SAML Recipient mismatch".to_string()));
            }
        }

        Ok(Self {
            raw_xml: Zeroizing::new(encoded.to_string()),
            decoded: decoded_str,
            roles,
            expiration: conditions.not_on_or_after,
        })
    }

    /// Get available roles in stable account, role-path, and ARN order.
    pub fn roles(&self) -> Vec<(String, String)> {
        let mut roles: Vec<_> = self.roles.iter().collect();
        roles.sort_unstable_by(|(left, _), (right, _)| role_order(left).cmp(&role_order(right)));
        roles
            .into_iter()
            .map(|(role, principal)| (role.clone(), principal.clone()))
            .collect()
    }

    /// Get principal ARN for a role
    pub fn principal_for_role(&self, role_arn: &str) -> Option<String> {
        self.roles.get(role_arn).cloned()
    }

    /// Get expiration time
    pub fn expiration(&self) -> Option<jiff::Timestamp> {
        self.expiration
    }

    /// Get the raw base64-encoded assertion
    pub fn raw(&self) -> &str {
        &self.raw_xml
    }
}

fn role_order(role: &str) -> (&str, &str, &str) {
    let mut components = role.splitn(6, ':');
    let account = components.nth(4).unwrap_or_default();
    let resource = components.next().unwrap_or_default();
    (account, resource, role)
}

/// Locate the `<saml:Assertion>` element. Scoped by namespace so that a
/// crafted element named `Assertion` under an attacker-chosen namespace
/// cannot be picked up in place of the real one.
fn find_assertion_node<'a, 'input>(
    doc: &'a roxmltree::Document<'input>,
) -> Option<Node<'a, 'input>> {
    doc.descendants().find(|n| is_saml_tag(n, "Assertion"))
}

/// Extract roles from the scoped SAML `<Assertion>` subtree.
fn extract_roles(assertion: Node) -> Result<HashMap<String, String>> {
    let mut roles = HashMap::new();
    let mut other_partition = 0;

    for node in assertion.descendants() {
        if !is_saml_tag(&node, "AttributeStatement") {
            continue;
        }
        for attr in node.descendants() {
            if !is_role_attribute(&attr) {
                continue;
            }
            for value in attr.descendants() {
                if is_saml_tag(&value, "AttributeValue") {
                    if let Some(text) = value.text() {
                        if let Some((role, principal)) = parse_role_value(text) {
                            if is_supported_partition(&role) && is_supported_partition(&principal) {
                                roles.insert(role, principal);
                            } else {
                                other_partition += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    if other_partition > 0 {
        tracing::warn!(
            "Ignoring {} SAML role(s) outside the `aws` partition",
            other_partition
        );
        if roles.is_empty() {
            return Err(AwzarsError::Saml(
                "SAML assertion offers only roles outside the `aws` partition; \
                 only the `aws` partition is supported (aws-cn and aws-us-gov are not)"
                    .to_string(),
            ));
        }
    }
    if roles.is_empty() {
        tracing::warn!("No AWS roles found in SAML assertion");
    }

    Ok(roles)
}

/// Whether an ARN already accepted by [`IamArn::parse`] is in the `aws` partition.
fn is_supported_partition(arn: &str) -> bool {
    IamArn::parse(arn).is_some_and(IamArn::is_supported_partition)
}

/// Check if an attribute is the AWS Role attribute
fn is_role_attribute(node: &Node) -> bool {
    if !is_saml_tag(node, "Attribute") {
        return false;
    }

    if let Some(name) = node.attribute("Name") {
        name == "https://aws.amazon.com/SAML/Attributes/Role"
    } else {
        false
    }
}

/// Parse a role/provider pair in either order.
fn parse_role_value(value: &str) -> Option<(String, String)> {
    let (first, second) = value.split_once(',')?;
    if second.contains(',') {
        return None;
    }
    let first = IamArn::parse(first.trim())?;
    let second = IamArn::parse(second.trim())?;
    let (role, principal) = match (first.resource(), second.resource()) {
        (IamResource::Role, IamResource::SamlProvider) => (first, second),
        (IamResource::SamlProvider, IamResource::Role) => (second, first),
        _ => return None,
    };
    Some((role.as_str().to_string(), principal.as_str().to_string()))
}

/// Extract the assertion-level `<Issuer>` element.
///
/// The `<Issuer>` is always a direct child of `<Assertion>` per the SAML 2.0
/// schema. Scoping to direct children avoids picking up nested / attacker-
/// placed `Issuer` elements deeper in the tree.
fn extract_assertion_issuer_node(assertion: Node) -> Option<String> {
    assertion
        .children()
        .find(|c| is_saml_tag(c, "Issuer"))
        .and_then(|c| c.text())
        .map(|t| t.trim().to_string())
}

/// Extract `<Conditions>`: NotBefore, NotOnOrAfter, and audience restrictions.
///
/// Scoped to the `<Assertion>` subtree with namespace-checked tag matches.
fn extract_conditions(assertion: Node) -> Result<SamlConditions> {
    let mut out = SamlConditions::default();

    // `<Conditions>` is a direct child of `<Assertion>`; iterate children
    // rather than descendants so a nested decoy `Conditions` is ignored.
    for node in assertion.children() {
        if !is_saml_tag(&node, "Conditions") {
            continue;
        }

        // A present but unparsable timestamp is rejected, not treated as absent.
        if let Some(nb) = node.attribute("NotBefore") {
            out.not_before = Some(nb.parse::<jiff::Timestamp>().map_err(|_| {
                AwzarsError::Saml("SAML NotBefore is not a valid timestamp".to_string())
            })?);
        }
        if let Some(na) = node.attribute("NotOnOrAfter") {
            out.not_on_or_after = Some(na.parse::<jiff::Timestamp>().map_err(|_| {
                AwzarsError::Saml("SAML NotOnOrAfter is not a valid timestamp".to_string())
            })?);
        }

        for restriction in node.children() {
            if !is_saml_tag(&restriction, "AudienceRestriction") {
                continue;
            }
            for aud in restriction.children() {
                if is_saml_tag(&aud, "Audience") {
                    if let Some(text) = aud.text() {
                        out.audiences.push(text.trim().to_string());
                    }
                }
            }
        }
    }

    Ok(out)
}

/// Extract the `SubjectConfirmationData Recipient` URL from the assertion.
///
/// Scoped to the assertion subtree. `<SubjectConfirmationData>` lives at
/// `Assertion/Subject/SubjectConfirmation/SubjectConfirmationData`, so
/// descendants() within the assertion subtree is safe (and matches the
/// conventional structure). The namespace check guards against decoy
/// elements under an attacker-chosen namespace.
fn extract_recipient(assertion: Node) -> Option<String> {
    for node in assertion.descendants() {
        if is_saml_tag(&node, "SubjectConfirmationData") {
            if let Some(recipient) = node.attribute("Recipient") {
                return Some(recipient.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT_ID: &str = "11111111-2222-3333-4444-555555555555";
    const AUDIENCE: &str = "https://signin.aws.amazon.com/saml";

    fn build_assertion_xml(
        issuer: &str,
        audience: &str,
        not_before: &str,
        not_on_or_after: &str,
    ) -> String {
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <saml:Assertion>
    <saml:Issuer>{issuer}</saml:Issuer>
    <saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">
      <saml:AudienceRestriction>
        <saml:Audience>{audience}</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="https://aws.amazon.com/SAML/Attributes/Role">
        <saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"#,
        )
    }

    fn encode(xml: &str) -> String {
        BASE64.encode(xml.as_bytes())
    }

    fn valid_xml() -> String {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        build_assertion_xml(
            &format!("https://sts.windows.net/{}/", TENANT_ID),
            AUDIENCE,
            &nb,
            &na,
        )
    }

    #[test]
    fn role_order_is_stable_across_assertions_and_input_order() {
        let roles = [
            "arn:aws:iam::111111111111:role/Alpha",
            "arn:aws:iam::111111111111:role/Zebra",
            "arn:aws:iam::222222222222:role/Alpha",
        ];
        let original = "<saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>";
        for order in [[2, 0, 1], [1, 2, 0], [0, 1, 2]] {
            let values = order
                .into_iter()
                .map(|index| {
                    let role = roles[index];
                    let provider = role
                        .replace("role/Alpha", "saml-provider/Provider")
                        .replace("role/Zebra", "saml-provider/Provider");
                    format!("<saml:AttributeValue>{role},{provider}</saml:AttributeValue>")
                })
                .collect::<String>();
            let assertion = SamlAssertion::parse(
                &encode(&valid_xml().replace(original, &values)),
                TENANT_ID,
                AUDIENCE,
            )
            .unwrap();
            let actual: Vec<_> = assertion
                .roles()
                .into_iter()
                .map(|(role, _)| role)
                .collect();
            assert_eq!(actual, roles);
        }
    }

    #[test]
    fn test_parse_role_value() {
        let value = "arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider";
        let result = parse_role_value(value);
        assert!(result.is_some());

        let (role, principal) = result.unwrap();
        assert_eq!(role, "arn:aws:iam::123456789012:role/MyRole");
        assert_eq!(
            principal,
            "arn:aws:iam::123456789012:saml-provider/MyProvider"
        );
    }

    #[test]
    fn test_parse_role_value_invalid() {
        assert!(parse_role_value("not-a-valid-arn").is_none());
    }

    #[test]
    fn role_pairs_accept_both_orders() {
        let original = "arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider";
        let role = "arn:aws:iam::123456789012:role/team/MyRole";
        let provider = "arn:aws:iam::123456789012:saml-provider/MyProvider";
        for pair in [
            format!("{role},{provider}"),
            format!(" {provider}, {role} "),
        ] {
            let assertion = SamlAssertion::parse(
                &encode(&valid_xml().replace(original, &pair)),
                TENANT_ID,
                AUDIENCE,
            )
            .unwrap();
            assert_eq!(
                assertion.principal_for_role(role),
                Some(provider.to_string())
            );
            assert_eq!(crate::cli::args::parse_role_arn(role).unwrap(), role);
        }
    }

    #[test]
    fn roles_outside_the_aws_partition_are_rejected() {
        let original = "<saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>";
        let aws_role = "arn:aws:iam::123456789012:role/MyRole";
        for partition in ["aws-cn", "aws-us-gov"] {
            let role = format!("arn:{partition}:iam::123456789012:role/MyRole");
            let provider = format!("arn:{partition}:iam::123456789012:saml-provider/MyProvider");
            let other = format!("<saml:AttributeValue>{role},{provider}</saml:AttributeValue>");

            // Only roles in another partition: the assertion is rejected.
            let err = SamlAssertion::parse(
                &encode(&valid_xml().replace(original, &other)),
                TENANT_ID,
                AUDIENCE,
            )
            .unwrap_err();
            assert!(
                matches!(err, AwzarsError::Saml(ref m) if m.contains("only the `aws` partition")),
                "{err}"
            );

            // Mixed with an `aws` role: only the `aws` role is offered.
            let assertion = SamlAssertion::parse(
                &encode(&valid_xml().replace(original, &format!("{original}{other}"))),
                TENANT_ID,
                AUDIENCE,
            )
            .unwrap();
            let roles: Vec<_> = assertion.roles().into_iter().map(|(r, _)| r).collect();
            assert_eq!(roles, vec![aws_role.to_string()]);

            // A role ARN from a flag, the configure prompt or the TUI form.
            let message = crate::cli::args::parse_role_arn(&role).unwrap_err();
            assert!(message.contains("only the `aws` partition"), "{message}");
        }
    }

    #[test]
    fn role_pairs_with_one_arn_outside_the_aws_partition_are_rejected() {
        let original = "<saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>";
        for partition in ["aws-cn", "aws-us-gov"] {
            for (role_partition, provider_partition) in [("aws", partition), (partition, "aws")] {
                let pair = format!(
                    "<saml:AttributeValue>arn:{role_partition}:iam::123456789012:role/MyRole,\
                     arn:{provider_partition}:iam::123456789012:saml-provider/MyProvider\
                     </saml:AttributeValue>"
                );
                let err = SamlAssertion::parse(
                    &encode(&valid_xml().replace(original, &pair)),
                    TENANT_ID,
                    AUDIENCE,
                )
                .unwrap_err();
                assert!(
                    matches!(err, AwzarsError::Saml(ref m) if m.contains("only the `aws` partition")),
                    "{role_partition}/{provider_partition}: {err}"
                );
            }
        }
    }

    #[test]
    fn assertion_without_roles_is_not_a_partition_error() {
        let original = "<saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>";
        let assertion = SamlAssertion::parse(
            &encode(&valid_xml().replace(original, "")),
            TENANT_ID,
            AUDIENCE,
        )
        .unwrap();
        assert!(assertion.roles().is_empty());
    }

    #[test]
    fn role_pairs_reject_wrong_resource_kinds_and_malformed_arns() {
        let role = "arn:aws:iam::123456789012:role/Role";
        let provider = "arn:aws:iam::123456789012:saml-provider/Provider";
        for pair in [
            format!("{role},{role}"),
            format!("{provider},{provider}"),
            format!("{role},{provider},{role}"),
            format!("arn:aws:iam::123:role/Role,{provider}"),
            format!("arn:aws:sts::123456789012:assumed-role/Role/session,{provider}"),
        ] {
            assert!(parse_role_value(&pair).is_none(), "{pair}");
        }
        assert!(crate::cli::args::parse_role_arn(provider).is_err());
    }

    #[test]
    fn test_parse_accepts_valid_assertion() {
        let xml = valid_xml();
        let assertion = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE)
            .expect("valid assertion should parse");
        assert_eq!(assertion.roles().len(), 1);
        assert!(assertion.expiration().is_some());
    }

    #[test]
    fn test_parse_rejects_wrong_issuer() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let xml = build_assertion_xml(
            "https://sts.windows.net/00000000-0000-0000-0000-000000000000/",
            AUDIENCE,
            &nb,
            &na,
        );
        let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("issuer")));
    }

    #[test]
    fn test_parse_accepts_urn_and_escaped_ampersand_audience() {
        // The audience is compared as an exact string, with no URL
        // normalisation, so a urn: app ID URI matches; XML entities in the
        // assertion are decoded before the comparison.
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let issuer = format!("https://sts.windows.net/{}/", TENANT_ID);
        for (in_xml, expected) in [
            ("urn:amazon:webservices", "urn:amazon:webservices"),
            ("urn:example:a&amp;b", "urn:example:a&b"),
            (
                "https://example.com/saml?a=1&amp;b=2",
                "https://example.com/saml?a=1&b=2",
            ),
        ] {
            let xml = build_assertion_xml(&issuer, in_xml, &nb, &na);
            assert!(
                SamlAssertion::parse(&encode(&xml), TENANT_ID, expected).is_ok(),
                "{expected}"
            );
        }
    }

    #[test]
    fn test_parse_rejects_wrong_audience() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let xml = build_assertion_xml(
            &format!("https://sts.windows.net/{}/", TENANT_ID),
            "https://attacker.example/saml",
            &nb,
            &na,
        );
        let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("audience")));
    }

    #[test]
    fn test_parse_rejects_expired_assertion() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2)).to_string();
        let na = (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)).to_string();
        let xml = build_assertion_xml(
            &format!("https://sts.windows.net/{}/", TENANT_ID),
            AUDIENCE,
            &nb,
            &na,
        );
        let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("expired")));
    }

    #[test]
    fn test_parse_rejects_future_not_before() {
        let nb = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2)).to_string();
        let xml = build_assertion_xml(
            &format!("https://sts.windows.net/{}/", TENANT_ID),
            AUDIENCE,
            &nb,
            &na,
        );
        let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("not yet valid")));
    }

    #[test]
    fn test_parse_rejects_unparsable_time_window() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let issuer = format!("https://sts.windows.net/{}/", TENANT_ID);
        for (not_before, not_on_or_after, attribute) in [
            ("not-a-timestamp", na.as_str(), "NotBefore"),
            (nb.as_str(), "not-a-timestamp", "NotOnOrAfter"),
        ] {
            let xml = build_assertion_xml(&issuer, AUDIENCE, not_before, not_on_or_after);
            let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
            assert!(
                matches!(err, AwzarsError::Saml(ref m)
                    if m.contains(attribute) && !m.contains("not-a-timestamp")),
                "{err}"
            );
        }

        // Absent attributes are still accepted.
        let xml = build_assertion_xml(&issuer, AUDIENCE, "", "")
            .replace(r#" NotBefore="" NotOnOrAfter="""#, "");
        let assertion = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap();
        assert!(assertion.expiration().is_none());
    }

    #[test]
    fn test_parse_rejects_offsetless_partial_and_trailing_garbage_times() {
        // `jiff::Timestamp` needs a full RFC 3339 instant with an offset: a
        // local time, a bare date, or extra text after the offset is refused
        // rather than guessed at.
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let issuer = format!("https://sts.windows.net/{}/", TENANT_ID);
        for bad in [
            "2026-12-20T13:56:25",
            "2026-12-20",
            "2026-12-20T13:56:25Zjunk",
        ] {
            for (not_before, not_on_or_after, attribute) in [
                (bad, na.as_str(), "NotBefore"),
                (nb.as_str(), bad, "NotOnOrAfter"),
            ] {
                let xml = build_assertion_xml(&issuer, AUDIENCE, not_before, not_on_or_after);
                let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
                assert!(
                    matches!(err, AwzarsError::Saml(ref m)
                        if m.contains(attribute) && m.contains("not a valid timestamp")),
                    "{attribute}={bad}: {err}"
                );
            }
        }
    }

    #[test]
    fn test_extract_conditions_parses_audiences() {
        let xml = valid_xml();
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let assertion = find_assertion_node(&doc).expect("assertion present");
        let conditions = extract_conditions(assertion).unwrap();
        assert_eq!(conditions.audiences, vec![AUDIENCE.to_string()]);
        assert!(conditions.not_before.is_some());
        assert!(conditions.not_on_or_after.is_some());
    }

    #[test]
    fn test_extract_ignores_foreign_namespace_decoys() {
        // A crafted document with `Conditions`, `Audience`, and
        // `SubjectConfirmationData` elements under an attacker-chosen namespace
        // must be ignored. The real SAML assertion inside should still parse.
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:evil="urn:attacker">
  <evil:Conditions NotBefore="2099-01-01T00:00:00Z" NotOnOrAfter="2099-01-02T00:00:00Z">
    <evil:AudienceRestriction><evil:Audience>urn:evil</evil:Audience></evil:AudienceRestriction>
  </evil:Conditions>
  <evil:SubjectConfirmationData Recipient="https://evil.example.com/" />
  <saml:Assertion>
    <saml:Issuer>https://sts.windows.net/{tenant}/</saml:Issuer>
    <saml:Conditions NotBefore="{nb}" NotOnOrAfter="{na}">
      <saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:Subject>
      <saml:SubjectConfirmation>
        <saml:SubjectConfirmationData Recipient="https://signin.aws.amazon.com/saml" />
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:AttributeStatement>
      <saml:Attribute Name="https://aws.amazon.com/SAML/Attributes/Role">
        <saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"#,
            tenant = TENANT_ID,
            nb = nb,
            na = na,
            aud = AUDIENCE,
        );
        let result = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE);
        assert!(
            result.is_ok(),
            "foreign-namespace decoys should not influence parse: {:?}",
            result
        );
    }

    #[test]
    fn test_parse_rejects_inverted_time_window() {
        let nb = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let xml = build_assertion_xml(
            &format!("https://sts.windows.net/{}/", TENANT_ID),
            AUDIENCE,
            &nb,
            &na,
        );
        let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("inverted time window")));
    }

    #[test]
    fn test_parse_accepts_issuer_without_trailing_slash() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        // Issuer without trailing slash — URL normalization should still match
        let xml = build_assertion_xml(
            &format!("https://sts.windows.net/{}", TENANT_ID),
            AUDIENCE,
            &nb,
            &na,
        );
        let result = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE);
        assert!(
            result.is_ok(),
            "expected URL-normalized issuer to match, got {:?}",
            result
        );
    }

    #[test]
    fn test_parse_rejects_wrong_recipient() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <saml:Assertion>
    <saml:Issuer>https://sts.windows.net/{}/</saml:Issuer>
    <saml:Conditions NotBefore="{}" NotOnOrAfter="{}">
      <saml:AudienceRestriction>
        <saml:Audience>{}</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:Subject>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData Recipient="https://evil.example.com/saml" NotOnOrAfter="{}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:AttributeStatement>
      <saml:Attribute Name="https://aws.amazon.com/SAML/Attributes/Role">
        <saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"#,
            TENANT_ID, nb, na, AUDIENCE, na
        );
        let err = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("Recipient")));
    }

    #[test]
    fn test_parse_accepts_correct_recipient() {
        let nb = (jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5)).to_string();
        let na = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
        let xml = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <saml:Assertion>
    <saml:Issuer>https://sts.windows.net/{}/</saml:Issuer>
    <saml:Conditions NotBefore="{}" NotOnOrAfter="{}">
      <saml:AudienceRestriction>
        <saml:Audience>{}</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:Subject>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData Recipient="https://signin.aws.amazon.com/saml" NotOnOrAfter="{}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:AttributeStatement>
      <saml:Attribute Name="https://aws.amazon.com/SAML/Attributes/Role">
        <saml:AttributeValue>arn:aws:iam::123456789012:role/MyRole,arn:aws:iam::123456789012:saml-provider/MyProvider</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"#,
            TENANT_ID, nb, na, AUDIENCE, na
        );
        let result = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE);
        assert!(
            result.is_ok(),
            "expected correct recipient to pass, got {:?}",
            result
        );
    }

    #[test]
    fn test_parse_accepts_missing_recipient() {
        // Missing recipient should not cause rejection
        let xml = valid_xml();
        let result = SamlAssertion::parse(&encode(&xml), TENANT_ID, AUDIENCE);
        assert!(
            result.is_ok(),
            "expected missing recipient to pass, got {:?}",
            result
        );
    }

    #[test]
    fn test_parse_rejects_oversized_assertion() {
        // Generate a base64 string whose decoded size would exceed MAX_SAML_SIZE.
        // MAX_SAML_SIZE is 256 KB, so we need ~342 KB of base64 (342 KB * 3/4 ≈ 256 KB).
        let oversized = "A".repeat(350_000);
        let err = SamlAssertion::parse(&oversized, TENANT_ID, AUDIENCE).unwrap_err();
        assert!(matches!(err, AwzarsError::Saml(ref m) if m.contains("maximum allowed size")));
    }
}
