use super::*;

fn profile() -> Profile {
    let mut profile = Profile::new(crate::config::AzureConfig::new(
        "tenant",
        "https://signin.aws.amazon.com/saml",
    ));
    profile.mcp_readonly_accessible = true;
    profile.role_arn = Some("arn:aws:iam::111111111111:role/Source".into());
    profile.lock_verifier = Some("test-lock-binding".into());
    profile.read_only = Some(
        toml::from_str(
            r#"
        [targets.workload]
        role_arn = "arn:aws:iam::123456789012:role/Workload"
        region = "ap-southeast-1"
        capabilities = ["s3-list-buckets", "ec2-describe-instances"]
        [targets.other]
        role_arn = "arn:aws:iam::123456789012:role/Other"
        region = "ap-southeast-1"
        capabilities = ["s3-list-buckets"]
    "#,
        )
        .unwrap(),
    );
    profile
}

#[test]
fn grants_require_the_secret_and_reject_other_profiles_targets_capabilities_and_revocation() {
    let mut profile = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let target: TargetName = "workload".parse().unwrap();
    let (grant, secret) = McpClientGrant::enroll(
        "work",
        &profile,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    profile
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client.clone(), grant.clone())
        .unwrap();
    let serialized = toml::to_string(&profile).unwrap();
    assert!(!serialized.contains(secret.expose()));
    let profile: Profile = toml::from_str(&serialized).unwrap();
    let request = profile
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret,
        )
        .unwrap();
    assert_eq!(
        request.request().scope().role().as_str(),
        "arn:aws:iam::123456789012:role/Workload"
    );
    for (profile_name, name, requested_target, capability) in [
        (
            "other-profile",
            client.clone(),
            target.clone(),
            ReadOnlyCapability::S3ListBuckets,
        ),
        (
            "work",
            "unknown".parse().unwrap(),
            target.clone(),
            ReadOnlyCapability::S3ListBuckets,
        ),
        (
            "work",
            client.clone(),
            "other".parse().unwrap(),
            ReadOnlyCapability::S3ListBuckets,
        ),
        (
            "work",
            client.clone(),
            target.clone(),
            ReadOnlyCapability::Ec2DescribeInstances,
        ),
    ] {
        assert!(profile
            .authenticate_mcp(profile_name, &name, &requested_target, capability, &secret)
            .is_err());
    }
    assert!(profile
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &McpSecret::generate().unwrap()
        )
        .is_err());
    let mut profile = profile;
    assert!(profile
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client.clone(), grant)
        .is_err());
    assert!(profile.read_only.as_mut().unwrap().remove_client(&client));
    assert!(profile
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret
        )
        .is_err());
}

#[test]
fn edits_to_source_lock_or_target_invalidate_the_enrollment() {
    let mut original = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let target: TargetName = "workload".parse().unwrap();
    let (grant, secret) = McpClientGrant::enroll(
        "work",
        &original,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    original
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client.clone(), grant)
        .unwrap();
    let encoded = toml::to_string(&original).unwrap();
    for changed in [
        encoded.replace("111111111111", "222222222222"),
        encoded.replace("test-lock-binding", "changed-lock-binding"),
        encoded.replace("123456789012", "333333333333"),
        encoded.replace("ap-southeast-1", "us-east-1"),
        encoded.replace(
            "https://signin.aws.amazon.com/saml",
            "urn:amazon:webservices",
        ),
        encoded.replace("\"s3-list-buckets\",", ""),
    ] {
        let changed: Profile = toml::from_str(&changed).unwrap();
        assert!(changed
            .authenticate_mcp(
                "work",
                &client,
                &target,
                ReadOnlyCapability::S3ListBuckets,
                &secret
            )
            .is_err());
    }
}

#[test]
fn enrollment_rejects_empty_unknown_or_disabled_permissions() {
    let profile = profile();
    for (target, capabilities) in [
        ("workload", BTreeSet::new()),
        ("missing", [ReadOnlyCapability::S3ListBuckets].into()),
        ("workload", [ReadOnlyCapability::EksDescribeCluster].into()),
    ] {
        assert!(McpClientGrant::enroll(
            "work",
            &profile,
            &"incident-agent".parse().unwrap(),
            target.parse().unwrap(),
            capabilities,
        )
        .is_err());
    }
}

#[test]
fn generic_reads_require_the_new_grant_and_an_exact_catalog_operation() {
    let encoded = toml::to_string(&profile()).unwrap().replace(
        "\"ec2-describe-instances\"]",
        "\"ec2-describe-instances\", \"aws-read\"]\naws_read_operations = [\"dynamodb/Query\"]",
    );
    let mut profile: Profile = toml::from_str(&encoded).unwrap();
    let target: TargetName = "workload".parse().unwrap();
    let operation = "dynamodb/Query".parse().unwrap();
    for (client_name, capability) in [
        ("old", ReadOnlyCapability::S3ListBuckets),
        ("new", ReadOnlyCapability::AwsRead),
    ] {
        let client: McpClientName = client_name.parse().unwrap();
        let (grant, secret) = McpClientGrant::enroll(
            "work",
            &profile,
            &client,
            target.clone(),
            [capability].into(),
        )
        .unwrap();
        profile
            .read_only
            .as_mut()
            .unwrap()
            .insert_client(client.clone(), grant)
            .unwrap();
        let result = profile.authenticate_mcp_operation(
            "work",
            &client,
            &target,
            ReadOnlyCapability::AwsRead,
            &secret,
            Some(&operation),
        );
        assert_eq!(result.is_ok(), capability == ReadOnlyCapability::AwsRead);
        if let Ok(approved) = result {
            approved.revalidate(&profile).unwrap();
            assert!(profile
                .authenticate_mcp_operation(
                    "work",
                    &client,
                    &target,
                    ReadOnlyCapability::AwsRead,
                    &secret,
                    None
                )
                .is_err());
            assert!(profile
                .authenticate_mcp_operation(
                    "work",
                    &client,
                    &target,
                    ReadOnlyCapability::S3ListBuckets,
                    &secret,
                    Some(&operation)
                )
                .is_err());
            let mut revoked = profile.clone();
            revoked.read_only.as_mut().unwrap().remove_client(&client);
            assert!(approved.revalidate(&revoked).is_err());
        }
    }
}

#[test]
fn profile_switch_blocks_grants_without_revoking_them_and_delivery_rechecks_authorization() {
    let mut original = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let target: TargetName = "workload".parse().unwrap();
    original.mcp_readonly_accessible = false;
    assert!(McpClientGrant::enroll(
        "work",
        &original,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into()
    )
    .is_err());
    original.mcp_readonly_accessible = true;
    let (grant, secret) = McpClientGrant::enroll(
        "work",
        &original,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    original
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client.clone(), grant.clone())
        .unwrap();
    let request = original
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret,
        )
        .unwrap();
    request.revalidate(&original).unwrap();
    let mut changed = original.clone();
    changed.mcp_readonly_accessible = false;
    assert!(changed
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret
        )
        .is_err());
    assert!(request.revalidate(&changed).is_err());
    changed.mcp_readonly_accessible = true;
    request.revalidate(&changed).unwrap();
    changed
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret,
        )
        .unwrap();
    changed.read_only.as_mut().unwrap().remove_client(&client);
    assert!(request.revalidate(&changed).is_err());
    changed.mcp_readonly_accessible = false;
    changed.mcp_readonly_accessible = true;
    assert!(changed
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret
        )
        .is_err());
    let (replacement, _) = McpClientGrant::enroll(
        "work",
        &changed,
        &client,
        target,
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    changed
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client, replacement)
        .unwrap();
    assert!(request.revalidate(&changed).is_err());
    let mut changed = original.clone();
    changed.role_arn = Some("arn:aws:iam::222222222222:role/Changed".into());
    assert!(request.revalidate(&changed).is_err());
    let mut changed = original.clone();
    changed.lock_verifier = None;
    assert!(request.revalidate(&changed).is_err());
}

#[test]
fn bindings_need_the_keychain_key_and_cannot_be_recomputed_from_the_config() {
    crate::storage::keyring::test_keychain::install();
    let profile = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let target: TargetName = "workload".parse().unwrap();
    let (grant, _secret) = McpClientGrant::enroll(
        "work",
        &profile,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    assert!(grant.matches_profile("work", &client, &profile).unwrap());

    // The unkeyed digest of the same document is not a valid binding.
    use sha2::Digest;
    let unkeyed: String = sha2::Sha256::digest(
        EnrollmentBinding::document(
            "work",
            &profile,
            &client,
            &target,
            &grant.capabilities,
            &grant.secret_verifier,
        )
        .unwrap(),
    )
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect();
    let forged = McpClientGrant {
        binding: EnrollmentBinding::try_from(unkeyed).unwrap(),
        ..grant.clone()
    };
    assert!(!forged.matches_profile("work", &client, &profile).unwrap());

    // Without the keychain item nothing verifies, and nothing is created.
    crate::storage::keyring::test_keychain::install();
    assert!(grant.matches_profile("work", &client, &profile).is_err());
    assert!(binding_key("work", false).is_err());
}

#[test]
fn a_binding_key_serves_only_the_config_file_it_was_created_for() {
    assert!(check_key_owner("/home/a/config.toml", "/home/a/config.toml").is_ok());
    assert!(check_key_owner("/home/a/config.toml", "/tmp/forged/config.toml").is_err());
}

#[test]
fn an_unusable_grant_verifier_blocks_only_that_client_not_the_config() {
    let mut profile = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let target: TargetName = "workload".parse().unwrap();
    let (grant, secret) = McpClientGrant::enroll(
        "work",
        &profile,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    profile
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client.clone(), grant)
        .unwrap();
    let serialized = toml::to_string(&profile).unwrap();
    assert!(serialized.contains("m=65536"));
    let mut config = crate::config::Config::default();
    config.set_profile("work", profile);
    let document = toml::to_string(&config)
        .unwrap()
        .replace("m=65536", "m=999999999");

    let config: crate::config::Config = toml::from_str(&document).unwrap();
    let profile = config.get_profile("work").unwrap();
    let error = profile
        .authenticate_mcp(
            "work",
            &client,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            &secret,
        )
        .err()
        .unwrap();
    assert!(matches!(error, AwzarsError::McpAuthentication), "{error:?}");
    assert_eq!(toml::to_string(&config).unwrap(), document);
}

#[test]
fn a_malformed_grant_binding_blocks_only_that_client_not_the_config() {
    crate::storage::keyring::test_keychain::install();
    let mut profile = profile();
    let target: TargetName = "workload".parse().unwrap();
    let mut enrolled = Vec::new();
    for name in ["edited-agent", "intact-agent"] {
        let client: McpClientName = name.parse().unwrap();
        let (grant, secret) = McpClientGrant::enroll(
            "work",
            &profile,
            &client,
            target.clone(),
            [ReadOnlyCapability::S3ListBuckets].into(),
        )
        .unwrap();
        let binding = String::from(grant.binding.clone());
        profile
            .read_only
            .as_mut()
            .unwrap()
            .insert_client(client.clone(), grant)
            .unwrap();
        enrolled.push((client, secret, binding));
    }
    let [(edited, edited_secret, binding), (intact, intact_secret, _)] = &enrolled[..] else {
        unreachable!()
    };
    let mut config = crate::config::Config::default();
    config.set_profile("work", profile);
    let original = toml::to_string(&config).unwrap();
    assert_eq!(original.matches(binding.as_str()).count(), 1);

    for malformed in [
        String::new(),
        "not a binding".into(),
        binding[..62].to_string(),
        format!("{binding}00"),
        format!("{}zz", &binding[..62]),
        "\u{e9}".repeat(32),
    ] {
        let document = original.replace(binding.as_str(), &malformed);
        let config: crate::config::Config = toml::from_str(&document)
            .unwrap_or_else(|error| panic!("{malformed:?}: config did not load: {error}"));
        let profile = config.get_profile("work").unwrap();
        let error = profile
            .authenticate_mcp(
                "work",
                edited,
                &target,
                ReadOnlyCapability::S3ListBuckets,
                edited_secret,
            )
            .err()
            .unwrap_or_else(|| panic!("{malformed:?}: the edited grant authenticated"));
        assert!(
            matches!(error, AwzarsError::McpAuthentication),
            "{malformed:?}: {error:?}"
        );
        // The other client's binding still verifies (the full check, with
        // its Argon2 secret verification, runs once below).
        let intact_grant = &profile.read_only.as_ref().unwrap().clients[intact];
        assert!(
            intact_grant
                .matches_profile("work", intact, profile)
                .unwrap(),
            "{malformed:?}"
        );
        // The malformed value is kept as it was on save.
        assert_eq!(toml::to_string(&config).unwrap(), document);
    }
    let document = original.replace(binding.as_str(), "not a binding");
    let config: crate::config::Config = toml::from_str(&document).unwrap();
    config
        .get_profile("work")
        .unwrap()
        .authenticate_mcp(
            "work",
            intact,
            &target,
            ReadOnlyCapability::S3ListBuckets,
            intact_secret,
        )
        .unwrap();
}

#[test]
fn a_binding_covers_the_client_name_capabilities_and_secret_verifier() {
    crate::storage::keyring::test_keychain::install();
    let mut profile = profile();
    profile
        .read_only
        .as_mut()
        .unwrap()
        .targets
        .get_mut(&"workload".parse::<TargetName>().unwrap())
        .unwrap()
        .capabilities
        .insert(ReadOnlyCapability::Ec2DescribeInstances);
    let client: McpClientName = "incident-agent".parse().unwrap();
    let (grant, _secret) = McpClientGrant::enroll(
        "work",
        &profile,
        &client,
        "workload".parse().unwrap(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    assert!(grant.matches_profile("work", &client, &profile).unwrap());

    // The same grant stored under another client name.
    let other: McpClientName = "other-agent".parse().unwrap();
    assert!(!grant.matches_profile("work", &other, &profile).unwrap());

    // The binding copied onto a grant whose verifier holds another secret.
    let (_, attacker_secret) = McpClientGrant::enroll(
        "work",
        &profile,
        &other,
        "workload".parse().unwrap(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    let copied_binding = McpClientGrant {
        secret_verifier: attacker_secret.verifier().unwrap(),
        ..grant.clone()
    };
    assert!(!copied_binding
        .matches_profile("work", &client, &profile)
        .unwrap());

    // Capabilities widened after enrollment.
    let mut widened = grant.clone();
    widened
        .capabilities
        .insert(ReadOnlyCapability::Ec2DescribeInstances);
    assert!(!widened.matches_profile("work", &client, &profile).unwrap());
}

/// Store `value` as `profile_name`'s binding-key item in this thread's test
/// keychain, bypassing `binding_key`'s own writer.
fn store_binding_key(profile_name: &str, value: &str) {
    crate::storage::keyring::KeyringStorage::new(profile_name)
        .unwrap()
        .entry_for_field(BINDING_KEY_FIELD)
        .unwrap()
        .set_password(value)
        .unwrap();
}

fn stored_binding_key(profile_name: &str) -> Option<String> {
    crate::storage::keyring::KeyringStorage::new(profile_name)
        .unwrap()
        .entry_for_field(BINDING_KEY_FIELD)
        .unwrap()
        .get_password()
        .ok()
}

fn binding_key_json(version: u8, key: &[u8], config: &str) -> String {
    serde_json::to_string(&StoredBindingKey {
        version,
        key: BASE64.encode(key),
        config: config.into(),
    })
    .unwrap()
}

fn binding_key_error(profile_name: &str, create: bool) -> AwzarsError {
    match binding_key(profile_name, create) {
        Ok(_) => panic!("binding_key({profile_name:?}, {create}) unexpectedly succeeded"),
        Err(error) => error,
    }
}

#[test]
fn a_well_formed_binding_key_item_is_read_back_unchanged() {
    crate::storage::keyring::test_keychain::install();
    let stored = binding_key_json(1, &[0x5a; 32], "test-config");
    store_binding_key("work", &stored);
    for create in [false, true] {
        assert_eq!(*binding_key("work", create).unwrap(), vec![0x5a; 32]);
    }
    assert_eq!(stored_binding_key("work").as_deref(), Some(stored.as_str()));
}

/// The operator hint an unusable binding key gives on enrollment: why the key
/// was refused, then what `delete-profile` resets and deletes.
fn assert_reset_hint(error: &AwzarsError, reason: &str, context: &str) {
    assert!(
        matches!(error, AwzarsError::Config(message)
            if message.contains(reason)
                && message.contains("awzars delete-profile")
                && message.contains("also deletes the profile")
                && message.contains("every MCP grant")
                && message.contains("enroll clients again")),
        "{context}: {error:?}"
    );
}

#[test]
fn a_corrupt_binding_key_item_is_refused_and_never_replaced() {
    crate::storage::keyring::test_keychain::install();
    // A grant enrolled while the key was still readable.
    let mut profile = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let target: TargetName = "workload".parse().unwrap();
    let (grant, secret) = McpClientGrant::enroll(
        "work",
        &profile,
        &client,
        target.clone(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .unwrap();
    profile
        .read_only
        .as_mut()
        .unwrap()
        .insert_client(client.clone(), grant)
        .unwrap();

    let wrong_length = binding_key_json(1, &[0x5a; 16], "test-config");
    let not_base64 = r#"{"version":1,"key":"not base64!","config":"test-config"}"#;
    for corrupt in [
        "not json",
        "{}",
        r#"{"version":1,"config":"test-config"}"#,
        r#"{"version":"1","key":"","config":"test-config"}"#,
        r#"{"version":1,"key":"","config":"test-config","extra":true}"#,
        not_base64,
        wrong_length.as_str(),
    ] {
        store_binding_key("work", corrupt);
        // Authentication gives nothing away about why the key was refused.
        let error = binding_key_error("work", false);
        assert!(
            matches!(error, AwzarsError::McpAuthentication),
            "{corrupt}: {error:?}"
        );
        let error = profile
            .authenticate_mcp(
                "work",
                &client,
                &target,
                ReadOnlyCapability::S3ListBuckets,
                &secret,
            )
            .err()
            .unwrap();
        assert!(
            matches!(error, AwzarsError::McpAuthentication),
            "{corrupt}: {error:?}"
        );
        // Enrollment tells the operator what to do instead.
        assert_reset_hint(
            &binding_key_error("work", true),
            "MCP enrollment key in the OS keychain can't be read",
            corrupt,
        );
        // Enrolling does not overwrite the unreadable item with a new key.
        assert_eq!(stored_binding_key("work").as_deref(), Some(corrupt));
    }

    let error = McpClientGrant::enroll(
        "work",
        &profile,
        &"other-agent".parse().unwrap(),
        target,
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .err()
    .unwrap();
    assert_reset_hint(&error, "can't be read", "enroll");
    assert_eq!(
        stored_binding_key("work").as_deref(),
        Some(wrong_length.as_str())
    );
}

#[test]
fn a_binding_key_item_with_another_version_is_refused() {
    crate::storage::keyring::test_keychain::install();
    let newer = r#"{"version":2,"key":"","config":"test-config","added":true}"#;
    for (version, stored) in [
        (0, binding_key_json(0, &[0x5a; 32], "test-config")),
        (2, binding_key_json(2, &[0x5a; 32], "test-config")),
        (255, binding_key_json(u8::MAX, &[0x5a; 32], "test-config")),
        // A newer format with fields this version does not know.
        (2, newer.to_string()),
        (
            1000,
            r#"{"version":1000,"key":"","config":"test-config"}"#.into(),
        ),
    ] {
        store_binding_key("work", &stored);
        let error = binding_key_error("work", false);
        assert!(
            matches!(error, AwzarsError::McpAuthentication),
            "{stored}: {error:?}"
        );
        let error = binding_key_error("work", true);
        assert_reset_hint(
            &error,
            &format!("has format version {version}, which this awzars cannot use"),
            &stored,
        );
        // The newer-version advice comes before the reset.
        let AwzarsError::Config(message) = &error else {
            unreachable!()
        };
        let advice = message
            .find("If a newer awzars created it, use that version")
            .unwrap_or_else(|| panic!("{message}"));
        assert!(
            advice < message.find("awzars delete-profile").unwrap(),
            "{message}"
        );
        assert_eq!(stored_binding_key("work").as_deref(), Some(stored.as_str()));
    }
}

#[test]
fn a_binding_key_from_another_config_file_is_refused_with_a_reset_hint_only_on_enrollment() {
    crate::storage::keyring::test_keychain::install();
    let stored = binding_key_json(1, &[0x5a; 32], "/elsewhere/config.toml");
    store_binding_key("work", &stored);

    // Authentication gives nothing away about why the key was refused.
    let error = binding_key_error("work", false);
    assert!(matches!(error, AwzarsError::McpAuthentication), "{error:?}");

    // Enrollment tells the operator what to do instead.
    let error = binding_key_error("work", true);
    assert_reset_hint(&error, "belongs to another config file", "another config");

    let profile = profile();
    let client: McpClientName = "incident-agent".parse().unwrap();
    let error = McpClientGrant::enroll(
        "work",
        &profile,
        &client,
        "workload".parse().unwrap(),
        [ReadOnlyCapability::S3ListBuckets].into(),
    )
    .err()
    .unwrap();
    assert!(
        matches!(&error, AwzarsError::Config(message) if message.contains("another config file")),
        "{error:?}"
    );
    assert_eq!(stored_binding_key("work").as_deref(), Some(stored.as_str()));

    // Other profiles have their own key and are unaffected.
    assert_eq!(binding_key("other-profile", true).unwrap().len(), 32);
}
