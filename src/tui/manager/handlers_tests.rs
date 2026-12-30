use super::*;
use crate::config::{AzureConfig, Config, Profile};

#[test]
fn profile_saves_reject_collisions_and_preserve_existing_state() {
    const TEST_DIRECTORY: &str = "AWZARS_PROFILE_SAVE_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tui::manager::handlers::tests::profile_saves_reject_collisions_and_preserve_existing_state"])
            .env(TEST_DIRECTORY, directory.path())
            .output().unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    let aws_path = std::path::Path::new(&directory).join("aws-config");
    let aws_original = "[profile dev]\nregion = us-east-1\n[profile prod]\nregion = us-west-2\n";
    std::fs::write(&aws_path, aws_original).unwrap();
    let profile = Profile {
        azure: AzureConfig::new(
            "11111111-2222-3333-4444-555555555555",
            "https://signin.aws.amazon.com/saml",
        ),
        ..Default::default()
    };
    let protected = Profile {
        mcp_readonly_accessible: true,
        lock_verifier: Some("protected-verifier".into()),
        read_only: Some(
            toml::from_str(
                r#"
            [targets.workload]
            role_arn = "arn:aws:iam::123456789012:role/Workload"
            region = "ap-southeast-1"
            capabilities = ["s3-list-buckets"]
        "#,
            )
            .unwrap(),
        ),
        sts_endpoint: Some("https://sts.eu-west-1.amazonaws.com".into()),
        sts_use_fips: Some(false),
        sts_use_dual_stack: Some(false),
        ..profile.clone()
    };
    let mut config = Config {
        aws_config_path: Some(aws_path.to_string_lossy().into()),
        ..Default::default()
    };
    config.set_profile("dev", profile.clone());
    config.set_profile("prod", protected.clone());
    config.save().unwrap();
    let original_config = std::fs::read(crate::config::config_file().unwrap()).unwrap();
    let mut manager = ConfigManager::new(config).unwrap();

    // Add/clone to an existing name, rename to an existing name, and rename
    // to a fresh name all leave the existing awzars identities intact.
    for (editing, name) in [(false, "prod"), (true, "prod"), (true, "new-name")] {
        let mut form = if editing {
            ProfileForm::from_profile("dev", &profile)
        } else {
            ProfileForm::clone_from("dev", &profile)
        };
        form.fields[0].value = name.into();
        manager.form = Some(form);
        manager.save_awzars_form();
        assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
        assert_eq!(manager.config.profiles.len(), 2);
        assert_eq!(
            manager.config.profiles["prod"].lock_verifier,
            protected.lock_verifier
        );
        assert_eq!(
            std::fs::read(crate::config::config_file().unwrap()).unwrap(),
            original_config
        );
        assert!(manager.form.is_some());
    }

    // A save while another config update holds the update lock is refused
    // and leaves config.toml as it is.
    let held = crate::cli::commands::mcp_client::management_update_guard().unwrap();
    let mut form = ProfileForm::from_profile("prod", &protected);
    form.fields[5].value = "eu-west-1".into();
    manager.form = Some(form);
    manager.save_awzars_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
    assert_eq!(
        std::fs::read(crate::config::config_file().unwrap()).unwrap(),
        original_config
    );
    assert!(manager.form.is_some());
    drop(held);

    let mut form = ProfileForm::from_profile("prod", &protected);
    form.focused = 0;
    assert!(form.focused_field_mut().is_none());
    form.fields[5].value = "eu-west-1".into();
    form.toggle_focused = Some(crate::tui::form::TOGGLE_ALLOW_AI);
    form.toggle_current();
    assert!(form.is_dirty());
    manager.form = Some(form);
    manager.save_awzars_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert!(!Config::load().unwrap().profiles["prod"].allow_ai);
    assert_eq!(
        Config::load().unwrap().profiles["prod"].lock_verifier,
        protected.lock_verifier
    );
    assert_eq!(
        Config::load().unwrap().profiles["prod"].read_only,
        protected.read_only
    );
    assert!(Config::load().unwrap().profiles["prod"].mcp_readonly_accessible);
    // The form does not show the STS settings; an edit keeps them (#216).
    let reloaded = Config::load().unwrap();
    let saved = &reloaded.profiles["prod"];
    assert_eq!(saved.sts_endpoint, protected.sts_endpoint);
    assert_eq!(saved.sts_use_fips, protected.sts_use_fips);
    assert_eq!(saved.sts_use_dual_stack, protected.sts_use_dual_stack);

    for editing in [false, true] {
        let mut form = if editing {
            AwsProfileForm::from_entry(&manager.aws_profiles[0], vec![], vec![])
        } else {
            AwsProfileForm::new_empty(vec![], vec![])
        };
        form.fields[0].value = "prod".into();
        manager.aws_form = Some(form);
        manager.save_aws_form();
        assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
        assert_eq!(std::fs::read_to_string(&aws_path).unwrap(), aws_original);
        assert_eq!(manager.aws_profiles.len(), 2);
        assert!(manager.aws_form.is_some());
    }

    let mut form = AwsProfileForm::from_entry(&manager.aws_profiles[0], vec![], vec![]);
    form.fields[1].value = "eu-central-1".into();
    manager.aws_form = Some(form);
    manager.save_aws_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        manager.aws_profiles[0].region.as_deref(),
        Some("eu-central-1")
    );
    assert_eq!(manager.aws_profiles[1].region.as_deref(), Some("us-west-2"));
}

const AWS_BASE: &str =
    "[profile target]\nregion = us-east-1\noutput = json\n\n[profile other]\nregion = us-west-2\n";

/// Edits made by another tool while the TUI is open: a new profile, another
/// profile's region, a setting the TUI never loaded on the target, and an
/// sso-session.
fn edit_outside(contents: &str) -> String {
    format!(
        "{}\n[profile outside]\nregion = sa-east-1\n\n[sso-session x]\nsso_start_url = https://example.invalid/start\n",
        contents
            .replacen("output = json\n", "output = json\nsso_region = eu-west-1\n", 1)
            .replacen("region = us-west-2", "region = ap-south-1", 1)
    )
}

fn aws_manager(contents: &str) -> (tempfile::TempDir, std::path::PathBuf, ConfigManager) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config");
    std::fs::write(&path, contents).unwrap();
    let mut config = Config {
        aws_config_path: Some(path.to_string_lossy().into()),
        ..Default::default()
    };
    config.set_profile("team", Profile::default());
    let manager = ConfigManager::new(config).unwrap();
    (directory, path, manager)
}

/// Opens the edit form on `target` from the startup snapshot, lets another
/// tool rewrite the file, then saves `value` into `field`.
fn save_target_after_outside_edit(
    manager: &mut ConfigManager,
    path: &std::path::Path,
    outside: &str,
    field: usize,
    value: &str,
) {
    let mut form = AwsProfileForm::from_entry(&manager.aws_profiles[0], vec![], vec![]);
    std::fs::write(path, outside).unwrap();
    form.fields[field].value = value.into();
    manager.aws_form = Some(form);
    manager.save_aws_form();
}

#[test]
fn aws_edit_and_rename_keep_changes_made_outside_the_tui() {
    for (field, value, expected) in [
        (
            1,
            "eu-central-1",
            ("region = us-east-1", "region = eu-central-1"),
        ),
        (0, "renamed", ("[profile target]", "[profile renamed]")),
    ] {
        let (_directory, path, mut manager) = aws_manager(AWS_BASE);
        let outside = edit_outside(AWS_BASE);
        save_target_after_outside_edit(&mut manager, &path, &outside, field, value);

        assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            outside.replacen(expected.0, expected.1, 1)
        );
        assert!(manager.aws_form.is_none());
        assert!(manager.aws_profiles.iter().any(|p| p.name == "outside"));
    }
}

#[test]
fn aws_edit_overriding_an_outside_change_saves_and_warns() {
    let (_directory, path, mut manager) = aws_manager(AWS_BASE);
    let outside =
        edit_outside(AWS_BASE).replacen("region = us-east-1", "region = ap-northeast-1", 1);
    save_target_after_outside_edit(&mut manager, &path, &outside, 1, "eu-central-1");

    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Warning);
    assert!(
        message.contains("overrode outside change to region"),
        "{message}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        outside.replacen("region = ap-northeast-1", "region = eu-central-1", 1)
    );
}

#[test]
fn aws_delete_keeps_changes_made_outside_the_tui() {
    let (_directory, path, mut manager) = aws_manager(AWS_BASE);
    let outside = edit_outside(AWS_BASE);
    std::fs::write(&path, &outside).unwrap();
    manager.aws_selected = 0;
    manager.mode = Mode::DeleteConfirm {
        target: "target".into(),
        is_awzars: false,
    };
    manager.handle_delete_confirm(KeyCode::Char('y')).unwrap();

    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        &outside[outside.find("[profile other]").unwrap()..]
    );
    assert!(manager.aws_profiles.iter().any(|p| p.name == "outside"));
}

#[test]
fn aws_link_and_unlink_keep_changes_made_outside_the_tui() {
    let (_directory, path, mut manager) = aws_manager(AWS_BASE);
    let outside = edit_outside(AWS_BASE);
    std::fs::write(&path, &outside).unwrap();
    manager.aws_selected = 0;
    manager.link_picker_selected = 0;
    manager.apply_link();

    let credential_process = "credential_process = awzars credential-process --profile team\n";
    let linked = outside.replacen(
        "[profile other]",
        &format!("{credential_process}[profile other]"),
        1,
    );
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), linked);

    let outside = linked.replacen("region = ap-south-1", "region = ca-central-1", 1);
    std::fs::write(&path, &outside).unwrap();
    manager.link_picker_selected = 1; // "Unlink"
    manager.apply_link();

    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        outside.replacen(credential_process, "", 1)
    );
}

#[test]
fn aws_save_onto_a_name_added_outside_is_rejected_without_writing() {
    for rename in [false, true] {
        let (_directory, path, mut manager) = aws_manager(AWS_BASE);
        let mut form = if rename {
            AwsProfileForm::from_entry(&manager.aws_profiles[0], vec![], vec![])
        } else {
            AwsProfileForm::new_empty(vec![], vec![])
        };
        let outside = edit_outside(AWS_BASE);
        std::fs::write(&path, &outside).unwrap();
        form.fields[0].value = "outside".into();
        manager.aws_form = Some(form);
        manager.save_aws_form();

        assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), outside);
        assert!(manager.aws_form.is_some());
        assert!(manager.aws_profiles.iter().any(|p| p.name == "outside"));
    }
}

#[test]
fn aws_edit_of_a_profile_removed_outside_is_rejected_and_reloaded() {
    let (_directory, path, mut manager) = aws_manager(AWS_BASE);
    let outside = "[profile other]\nregion = us-west-2\n";
    save_target_after_outside_edit(&mut manager, &path, outside, 1, "eu-central-1");

    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Error);
    assert!(message.contains("changed outside the TUI"), "{message}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), outside);
    assert!(manager.aws_profiles.iter().all(|p| p.name != "target"));
}

#[test]
fn aws_edit_keeps_duplicate_and_default_sections_byte_identical() {
    let contents = "[default]\nregion = us-east-1\n\n[profile default]\nregion = us-east-2\n\n\
                    [profile dup]\nregion = eu-west-1\n\n[profile target]\nregion = us-west-2\n\n\
                    [profile dup]\noutput = json\n";
    let (_directory, path, mut manager) = aws_manager(contents);
    let target = manager
        .aws_profiles
        .iter()
        .position(|p| p.name == "target")
        .unwrap();
    let mut form = AwsProfileForm::from_entry(&manager.aws_profiles[target], vec![], vec![]);
    form.fields[1].value = "ap-southeast-2".into();
    manager.aws_form = Some(form);
    manager.save_aws_form();

    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        contents.replacen("us-west-2", "ap-southeast-2", 1)
    );
}

/// Runs `name` in a child test process with `directory` as the config
/// directory, HOME and cache, so the process-wide config directory override
/// and any session-token cleanup stay in a temporary directory.
fn run_in_child(name: &str, variable: &str) {
    let directory = tempfile::tempdir().unwrap();
    // Re-runs this test binary itself, not an external program.
    let test_binary = std::env::current_exe().unwrap(); // nosemgrep: rust.lang.security.current-exe.current-exe
    let output = std::process::Command::new(test_binary)
        .args(["--exact", &format!("tui::manager::handlers::tests::{name}")])
        .env(variable, directory.path())
        .env("HOME", directory.path())
        .env("XDG_CACHE_HOME", directory.path())
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn tui_profile() -> Profile {
    Profile {
        azure: AzureConfig::new(
            "11111111-2222-3333-4444-aaaaaaaaaaaa",
            "https://signin.aws.amazon.com/saml",
        ),
        ..Default::default()
    }
}

/// A config with an empty AWS config file in `directory`, so the manager
/// never reads the user's AWS config.
fn tui_config(directory: &str) -> Config {
    let aws_path = std::path::Path::new(directory).join("aws-config");
    std::fs::write(&aws_path, "").unwrap();
    Config {
        aws_config_path: Some(aws_path.to_string_lossy().into()),
        ..Default::default()
    }
}

#[test]
fn profile_save_keeps_changes_made_outside_the_tui() {
    const TEST_DIRECTORY: &str = "AWZARS_TUI_OUTSIDE_CHANGE_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "profile_save_keeps_changes_made_outside_the_tui",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    let mut config = tui_config(&directory);
    config.set_profile("dev", tui_profile());
    config.set_profile("prod", tui_profile());
    config.save().unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    // While the TUI is open, another program adds a profile, changes
    // another profile and sets a password lock on the profile being edited.
    let mut outside = Config::load().unwrap();
    outside.set_profile("outside", tui_profile());
    outside.get_profile_mut("prod").unwrap().region = Some("ap-south-1".into());
    outside.get_profile_mut("dev").unwrap().lock_verifier = Some("outside-verifier".into());
    outside
        .extra
        .insert("future_global".into(), toml::Value::Boolean(true));
    outside
        .get_profile_mut("dev")
        .unwrap()
        .extra
        .insert("future_profile".into(), toml::Value::Integer(42));
    outside.get_profile_mut("dev").unwrap().azure.extra.insert(
        "future_azure".into(),
        toml::Value::String("retained".into()),
    );
    outside.save().unwrap();

    let mut form = ProfileForm::from_profile("dev", &tui_profile());
    form.fields[5].value = "eu-west-1".into();
    manager.form = Some(form);
    manager.save_awzars_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);

    let saved = Config::load().unwrap();
    assert_eq!(saved.extra["future_global"], toml::Value::Boolean(true));
    assert_eq!(
        saved.profiles["dev"].extra["future_profile"],
        toml::Value::Integer(42)
    );
    assert_eq!(
        saved.profiles["dev"].azure.extra["future_azure"],
        toml::Value::String("retained".into())
    );
    assert!(saved.profiles.contains_key("outside"));
    assert_eq!(saved.profiles["prod"].region.as_deref(), Some("ap-south-1"));
    assert_eq!(saved.profiles["dev"].region.as_deref(), Some("eu-west-1"));
    assert_eq!(
        saved.profiles["dev"].lock_verifier.as_deref(),
        Some("outside-verifier")
    );
    // The view now shows what was written, outside changes included.
    assert!(manager.config.profiles.contains_key("outside"));

    // Adding a profile under a name that now exists on disk is refused.
    let mut outside = Config::load().unwrap();
    outside.set_profile("outside-2", tui_profile());
    outside.save().unwrap();
    let before_add = std::fs::read(crate::config::config_file().unwrap()).unwrap();
    let mut form = ProfileForm::clone_from("dev", &tui_profile());
    form.fields[0].value = "outside-2".into();
    manager.form = Some(form);
    manager.save_awzars_form();
    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Error);
    assert!(message.contains("already exists"), "{message}");
    assert_eq!(
        std::fs::read(crate::config::config_file().unwrap()).unwrap(),
        before_add
    );
}

#[test]
fn profile_save_writes_nothing_when_config_does_not_load() {
    const TEST_DIRECTORY: &str = "AWZARS_TUI_FRESH_LOAD_FAILURE_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "profile_save_writes_nothing_when_config_does_not_load",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    let mut config = tui_config(&directory);
    config.set_profile("dev", tui_profile());
    config.save().unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    let path = crate::config::config_file().unwrap();
    let broken = "[profiles.dev]\nrole_arn = \"unterminated\n";
    std::fs::write(&path, broken).unwrap();

    let mut form = ProfileForm::from_profile("dev", &tui_profile());
    form.fields[5].value = "eu-west-1".into();
    manager.form = Some(form);
    manager.save_awzars_form();
    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Error);
    assert!(message.contains("could not be loaded"), "{message}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
    assert!(manager.form.is_some());
}

#[test]
fn failed_reload_after_delete_does_not_bring_the_profile_back() {
    const TEST_DIRECTORY: &str = "AWZARS_TUI_RELOAD_FAILURE_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "failed_reload_after_delete_does_not_bring_the_profile_back",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    let path = crate::config::config_file().unwrap();
    // `kept` has a long marker list. Written compactly it loads, but a save
    // puts one item per line, which takes config.toml past the 1 MiB load
    // limit, so the reload after the delete fails.
    let kept = Profile {
        lock_ai_markers: Some(vec!["A".to_string(); 180_000]),
        ..tui_profile()
    };
    let mut config = tui_config(&directory);
    config.set_profile("kept", kept);
    config.set_profile("deleted-profile", tui_profile());
    let compact = toml::to_string(&config).unwrap();
    assert!(compact.len() < 1 << 20);
    std::fs::write(&path, compact).unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    manager.mode = Mode::DeleteConfirm {
        target: "deleted-profile".into(),
        is_awzars: true,
    };
    manager.handle_delete_confirm(KeyCode::Char('y')).unwrap();
    assert!(Config::load().is_err());
    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Warning);
    assert!(message.contains("could not be reloaded"), "{message}");
    assert!(!manager
        .profile_names
        .contains(&"deleted-profile".to_string()));

    // While config.toml doesn't load, a save is refused and writes nothing.
    let before = std::fs::read(&path).unwrap();
    let mut form = ProfileForm::from_profile("kept", &tui_profile());
    form.fields[5].value = "eu-west-1".into();
    manager.form = Some(form);
    manager.save_awzars_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // Once it loads again, the same save goes through and the deleted
    // profile stays deleted.
    let mut fixed = tui_config(&directory);
    fixed.set_profile("kept", tui_profile());
    fixed.save().unwrap();
    manager.save_awzars_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    let saved = Config::load().unwrap();
    assert!(!saved.profiles.contains_key("deleted-profile"));
    assert_eq!(saved.profiles["kept"].region.as_deref(), Some("eu-west-1"));
}

#[test]
fn delete_keeps_the_profile_when_keychain_items_cannot_be_removed() {
    use crate::storage::keyring::{test_keychain, KeyringStorage};
    const TEST_DIRECTORY: &str = "AWZARS_TUI_DELETE_KEYRING_FAILURE_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "delete_keeps_the_profile_when_keychain_items_cannot_be_removed",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    test_keychain::install();
    let mut config = tui_config(&directory);
    config.set_profile("kept", tui_profile());
    config.save().unwrap();
    let path = crate::config::config_file().unwrap();
    let before = std::fs::read(&path).unwrap();
    let entry = KeyringStorage::new("kept")
        .unwrap()
        .entry_for_field("cookie_key")
        .unwrap();
    entry.set_password("stored").unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    test_keychain::fail_deletes(true);
    manager.mode = Mode::DeleteConfirm {
        target: "kept".into(),
        is_awzars: true,
    };
    manager.handle_delete_confirm(KeyCode::Char('y')).unwrap();
    test_keychain::fail_deletes(false);

    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Error);
    assert!(message.contains("profile 'kept' was kept"), "{message}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(manager.config.profiles.contains_key("kept"));
    assert!(manager.profile_names.contains(&"kept".to_string()));
    assert!(entry.get_password().is_ok());

    // Deleting again retries and now succeeds.
    manager.mode = Mode::DeleteConfirm {
        target: "kept".into(),
        is_awzars: true,
    };
    manager.handle_delete_confirm(KeyCode::Char('y')).unwrap();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert!(!Config::load().unwrap().profiles.contains_key("kept"));
    assert!(!manager.profile_names.contains(&"kept".to_string()));
}

#[test]
fn allow_ai_cannot_be_switched_on_from_a_tui_running_under_an_ai_agent() {
    // The child's directory variable doubles as the AI marker: it is set in
    // the child, so no process environment needs changing.
    const TEST_DIRECTORY: &str = "AWZARS_TUI_ALLOW_AI_UNDER_AGENT_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "allow_ai_cannot_be_switched_on_from_a_tui_running_under_an_ai_agent",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    let under_agent = Profile {
        lock_ai_markers: Some(vec![TEST_DIRECTORY.into()]),
        ..tui_profile()
    };
    let without_agent = Profile {
        lock_ai_markers: Some(vec!["AWZARS_TUI_ALLOW_AI_UNSET_MARKER".into()]),
        ..tui_profile()
    };
    let already_allowed = Profile {
        allow_ai: true,
        ..under_agent.clone()
    };
    let mut config = tui_config(&directory);
    config.set_profile("agent", under_agent.clone());
    config.set_profile("human", without_agent.clone());
    config.set_profile("granted", already_allowed.clone());
    config.save().unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    let save_with_allow_ai = |manager: &mut ConfigManager, name: &str, profile: &Profile| {
        let mut form = ProfileForm::from_profile(name, profile);
        form.toggles[crate::tui::form::TOGGLE_ALLOW_AI] = Some(true);
        manager.form = Some(form);
        manager.save_awzars_form();
        manager.status.clone().unwrap()
    };

    let (level, message) = save_with_allow_ai(&mut manager, "agent", &under_agent);
    assert_eq!(level, StatusLevel::Warning);
    assert!(message.contains(TEST_DIRECTORY), "{message}");
    assert!(message.contains("without an AI agent"), "{message}");
    assert!(!Config::load().unwrap().profiles["agent"].allow_ai);

    let (level, message) = save_with_allow_ai(&mut manager, "human", &without_agent);
    assert_eq!(level, StatusLevel::Success, "{message}");
    assert!(Config::load().unwrap().profiles["human"].allow_ai);

    // Consent granted earlier from a terminal is not revoked by an edit.
    let (level, message) = save_with_allow_ai(&mut manager, "granted", &already_allowed);
    assert_eq!(level, StatusLevel::Success, "{message}");
    assert!(Config::load().unwrap().profiles["granted"].allow_ai);
}

// ---- Profile search ----

/// Sorted: alpha-dev, beta-prod, delta, gamma-PROD, omega-prod. The
/// matches for "prod" sit at full-list indices 1, 3 and 4, so a row of the
/// filtered list differs from the index into the full list.
const SEARCH_AWZARS: [&str; 5] = [
    "gamma-PROD",
    "alpha-dev",
    "omega-prod",
    "delta",
    "beta-prod",
];

/// AWS profiles in file order; the "prod" matches are at indices 1, 3, 4.
const SEARCH_AWS: &str = "[profile dev]\nregion = us-east-1\n\n\
    [profile prod-a]\nregion = us-east-1\ncredential_process = awzars credential-process --profile beta-prod\n\n\
    [profile stage]\nregion = us-east-1\ncredential_process = awzars credential-process --profile delta\n\n\
    [profile PROD-b]\nregion = us-east-1\ncredential_process = awzars credential-process --profile gamma-PROD\n\n\
    [profile prod-c]\nregion = us-east-1\ncredential_process = awzars credential-process --profile omega-prod\n";

fn search_manager(aws: &str) -> (tempfile::TempDir, std::path::PathBuf, ConfigManager) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config");
    std::fs::write(&path, aws).unwrap();
    let mut config = Config {
        aws_config_path: Some(path.to_string_lossy().into()),
        ..Default::default()
    };
    for name in SEARCH_AWZARS {
        config.set_profile(name, tui_profile());
    }
    let manager = ConfigManager::new(config).unwrap();
    (directory, path, manager)
}

fn press(manager: &mut ConfigManager, code: KeyCode) -> Result<()> {
    manager.handle_key(KeyModifiers::NONE, code)
}

fn type_text(manager: &mut ConfigManager, text: &str) {
    for character in text.chars() {
        press(manager, KeyCode::Char(character)).unwrap();
    }
}

fn search(manager: &mut ConfigManager, query: &str) {
    press(manager, KeyCode::Char('/')).unwrap();
    type_text(manager, query);
}

fn visible_awzars(manager: &ConfigManager) -> Vec<&str> {
    manager
        .awzars_visible()
        .into_iter()
        .map(|index| manager.profile_names[index].as_str())
        .collect()
}

fn visible_aws(manager: &ConfigManager) -> Vec<&str> {
    manager
        .aws_visible()
        .into_iter()
        .map(|index| manager.aws_profiles[index].name.as_str())
        .collect()
}

fn selected_awzars(manager: &ConfigManager) -> Option<&str> {
    manager.selected_awzars_name().map(String::as_str)
}

fn selected_aws(manager: &ConfigManager) -> Option<&str> {
    manager
        .selected_aws_entry()
        .map(|entry| entry.name.as_str())
}

/// Draws one frame (which also records the layout used for mouse
/// hit-testing) and returns the screen as text, one line per row.
fn draw(manager: &mut ConfigManager) -> String {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 30)).unwrap();
    terminal.draw(|frame| manager.render(frame)).unwrap();
    let buffer = terminal.backend().buffer();
    let width = buffer.area.width as usize;
    buffer
        .content
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn name_match_is_a_case_insensitive_unicode_substring() {
    use super::super::search::name_matches;
    assert!(name_matches("Team-PROD-eu", "prod"));
    assert!(name_matches("team-prod", "PROD"));
    assert!(name_matches("ÉTÉ-prod", "été"));
    assert!(name_matches("ทีม-prod", "ทีม"));
    assert!(name_matches("anything", ""));
    assert!(!name_matches("staging", "prod"));
}

#[test]
fn search_filters_both_lists_case_insensitively() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    search(&mut manager, "PrOd");
    assert_eq!(manager.mode, Mode::Search);
    assert_eq!(
        visible_awzars(&manager),
        ["beta-prod", "gamma-PROD", "omega-prod"]
    );
    assert_eq!(selected_awzars(&manager), Some("beta-prod"));
    press(&mut manager, KeyCode::Enter).unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    assert_eq!(visible_awzars(&manager).len(), 3);

    // The AWS tab has its own query.
    press(&mut manager, KeyCode::Char('2')).unwrap();
    assert_eq!(visible_aws(&manager).len(), 5);
    search(&mut manager, "PROD-");
    assert_eq!(visible_aws(&manager), ["prod-a", "PROD-b", "prod-c"]);
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Char('1')).unwrap();
    assert_eq!(visible_awzars(&manager).len(), 3);

    // Backspace widens the filter again, one character at a time.
    press(&mut manager, KeyCode::Char('/')).unwrap();
    for _ in 0.."PrOd".len() {
        press(&mut manager, KeyCode::Backspace).unwrap();
    }
    assert_eq!(visible_awzars(&manager).len(), 5);
}

#[test]
fn filtered_list_title_shows_the_query_and_counts() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    assert!(draw(&mut manager).contains(" awzars Profiles (5) "));
    search(&mut manager, "prod");
    let screen = draw(&mut manager);
    assert!(screen.contains(" awzars (filter: prod│) 3/5 "), "{screen}");
    assert!(screen.contains(" /prod│  Type to filter"), "{screen}");
    press(&mut manager, KeyCode::Enter).unwrap();
    let screen = draw(&mut manager);
    assert!(screen.contains(" awzars (filter: prod) 3/5 "), "{screen}");
    assert!(screen.contains("[/]search"), "{screen}");
    assert!(!screen.contains("alpha-dev"), "{screen}");
    assert!(screen.contains("omega-prod"), "{screen}");
}

#[test]
fn no_matches_selects_nothing_and_every_action_is_a_no_op() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);
    search(&mut manager, "zzz");
    press(&mut manager, KeyCode::Enter).unwrap();
    assert!(visible_awzars(&manager).is_empty());
    assert_eq!(manager.awzars_list_state.selected(), None);
    assert_eq!(selected_awzars(&manager), None);
    let screen = draw(&mut manager);
    assert!(screen.contains(" awzars (filter: zzz) 0/5 "), "{screen}");
    assert!(screen.contains("No profiles match 'zzz'"), "{screen}");
    assert!(
        screen.contains("No profile matches the filter."),
        "{screen}"
    );

    for key in ['e', 'd', 'c'] {
        press(&mut manager, KeyCode::Char(key)).unwrap();
        assert_eq!(manager.mode, Mode::Browse, "{key}");
        assert!(manager.form.is_none(), "{key}");
    }
    press(&mut manager, KeyCode::Enter).unwrap();
    assert_eq!(manager.mode, Mode::Browse);

    press(&mut manager, KeyCode::Char('2')).unwrap();
    search(&mut manager, "zzz");
    press(&mut manager, KeyCode::Enter).unwrap();
    for key in ['e', 'd', 'l'] {
        press(&mut manager, KeyCode::Char(key)).unwrap();
        assert_eq!(manager.mode, Mode::Browse, "{key}");
        assert!(manager.aws_form.is_none(), "{key}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), SEARCH_AWS);
}

#[test]
fn keys_typed_into_the_search_box_never_act() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);
    for tab in ['1', '2'] {
        press(&mut manager, KeyCode::Char(tab)).unwrap();
        search(&mut manager, "dqeacl?/jk12");
        press(&mut manager, KeyCode::Tab).unwrap();
        assert_eq!(manager.mode, Mode::Search);
        assert!(!manager.show_help);
        assert!(manager.form.is_none() && manager.aws_form.is_none());
        assert_eq!(manager.active_query().value, "dqeacl?/jk12");
        let expected_tab = if tab == '1' {
            Tab::Awzars
        } else {
            Tab::AwsConfig
        };
        assert_eq!(manager.active_tab, expected_tab);
        press(&mut manager, KeyCode::Esc).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), SEARCH_AWS);

    // Shifted letters are typed; Ctrl+C still quits.
    search(&mut manager, "");
    manager
        .handle_key(KeyModifiers::SHIFT, KeyCode::Char('P'))
        .unwrap();
    assert_eq!(manager.active_query().value, "P");
    // Control and Alt chords are not typed; Ctrl+U clears the query.
    for mods in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
        manager.handle_key(mods, KeyCode::Char('s')).unwrap();
    }
    assert_eq!(manager.active_query().value, "P");
    manager
        .handle_key(KeyModifiers::CONTROL, KeyCode::Char('u'))
        .unwrap();
    assert_eq!(manager.active_query().value, "");
    assert!(matches!(
        manager.handle_key(KeyModifiers::CONTROL, KeyCode::Char('c')),
        Err(AwzarsError::UserQuit)
    ));
}

#[test]
fn esc_clears_the_filter_and_keeps_the_selected_profile() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    search(&mut manager, "prod");
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    assert_eq!(selected_awzars(&manager), Some("omega-prod"));
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    assert_eq!(manager.awzars_query.value, "");
    assert_eq!(visible_awzars(&manager).len(), 5);
    assert_eq!(selected_awzars(&manager), Some("omega-prod"));
    assert_eq!(manager.awzars_list_state.selected(), Some(4));

    // After Enter the filter stays; in Browse Esc clears it.
    search(&mut manager, "beta");
    press(&mut manager, KeyCode::Enter).unwrap();
    assert_eq!(visible_awzars(&manager), ["beta-prod"]);
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(visible_awzars(&manager).len(), 5);
    assert_eq!(selected_awzars(&manager), Some("beta-prod"));
}

#[test]
fn esc_in_browse_never_quits_and_q_does() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    // Leaving a form with Esc and pressing it once more stays in the TUI.
    press(&mut manager, KeyCode::Char('e')).unwrap();
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    for tab in ['1', '2'] {
        press(&mut manager, KeyCode::Char(tab)).unwrap();
        press(&mut manager, KeyCode::Esc).unwrap();
        press(&mut manager, KeyCode::Esc).unwrap();
        assert_eq!(manager.mode, Mode::Browse);
        assert_eq!(
            manager.status,
            Some((StatusLevel::Info, "Press q to quit".to_string()))
        );
    }
    assert!(matches!(
        manager.handle_key(KeyModifiers::CONTROL, KeyCode::Char('c')),
        Err(AwzarsError::UserQuit)
    ));
    assert!(matches!(
        press(&mut manager, KeyCode::Char('q')),
        Err(AwzarsError::UserQuit)
    ));
}

#[test]
fn narrowing_keeps_the_selected_profile_while_it_still_matches() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    search(&mut manager, "a");
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    assert_eq!(selected_awzars(&manager), Some("delta"));
    type_text(&mut manager, "-");
    // "delta" no longer matches "a-": the first match is selected.
    assert_eq!(
        visible_awzars(&manager),
        ["alpha-dev", "beta-prod", "gamma-PROD", "omega-prod"]
    );
    assert_eq!(selected_awzars(&manager), Some("alpha-dev"));
    press(&mut manager, KeyCode::Down).unwrap();
    type_text(&mut manager, "p");
    assert_eq!(selected_awzars(&manager), Some("beta-prod"));
}

#[test]
fn awzars_actions_from_a_filtered_list_target_the_visible_profile() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    search(&mut manager, "prod");
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    // Row 1 of the filtered list; row 1 of the full list is "beta-prod".
    assert_eq!(manager.awzars_selected, 1);
    assert_eq!(selected_awzars(&manager), Some("gamma-PROD"));
    assert!(draw(&mut manager).contains("Profile: gamma-PROD"));

    press(&mut manager, KeyCode::Char('d')).unwrap();
    assert_eq!(
        manager.mode,
        Mode::DeleteConfirm {
            target: "gamma-PROD".into(),
            is_awzars: true
        }
    );
    press(&mut manager, KeyCode::Char('n')).unwrap();

    for key in [KeyCode::Char('e'), KeyCode::Enter] {
        press(&mut manager, key).unwrap();
        assert_eq!(manager.mode, Mode::EditAwzars);
        let form = manager.form.as_ref().unwrap();
        assert_eq!(form.original_name.as_deref(), Some("gamma-PROD"));
        press(&mut manager, KeyCode::Esc).unwrap();
        assert_eq!(manager.mode, Mode::Browse);
    }

    press(&mut manager, KeyCode::Char('c')).unwrap();
    assert_eq!(manager.mode, Mode::AddAwzars);
    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Info);
    assert!(message.contains("'gamma-PROD'"), "{message}");
}

#[test]
fn aws_actions_from_a_filtered_list_target_the_visible_profile() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);
    press(&mut manager, KeyCode::Char('2')).unwrap();
    search(&mut manager, "prod");
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    assert_eq!(manager.aws_selected, 1);
    assert_eq!(selected_aws(&manager), Some("PROD-b"));
    assert!(draw(&mut manager).contains("Profile: PROD-b"));

    press(&mut manager, KeyCode::Char('d')).unwrap();
    assert_eq!(
        manager.mode,
        Mode::DeleteConfirm {
            target: "PROD-b".into(),
            is_awzars: false
        }
    );
    press(&mut manager, KeyCode::Char('n')).unwrap();

    press(&mut manager, KeyCode::Char('e')).unwrap();
    assert_eq!(manager.mode, Mode::EditAws);
    let mut form = manager.aws_form.take().unwrap();
    assert_eq!(form.original_name.as_deref(), Some("PROD-b"));
    form.fields[1].value = "eu-central-1".into();
    manager.aws_form = Some(form);
    manager.save_aws_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    let saved = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        saved,
        SEARCH_AWS.replacen(
            "[profile PROD-b]\nregion = us-east-1",
            "[profile PROD-b]\nregion = eu-central-1",
            1
        )
    );
    // The filter and the selection survive the save.
    assert_eq!(visible_aws(&manager), ["prod-a", "PROD-b", "prod-c"]);
    assert_eq!(selected_aws(&manager), Some("PROD-b"));

    // Linking rewrites the selected profile, not row 1 of the full list.
    press(&mut manager, KeyCode::Char('l')).unwrap();
    assert_eq!(manager.mode, Mode::LinkPicker);
    manager.link_picker_selected = 0; // alpha-dev
    press(&mut manager, KeyCode::Enter).unwrap();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        saved.replacen("--profile gamma-PROD", "--profile alpha-dev", 1)
    );
    assert_eq!(selected_aws(&manager), Some("PROD-b"));
}

#[test]
fn aws_delete_from_a_filtered_list_keeps_the_filter_and_a_valid_selection() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);
    press(&mut manager, KeyCode::Char('2')).unwrap();
    search(&mut manager, "prod");
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    assert_eq!(selected_aws(&manager), Some("prod-c"));

    // Deleting the last match selects the match above it.
    press(&mut manager, KeyCode::Char('d')).unwrap();
    press(&mut manager, KeyCode::Char('y')).unwrap();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(!file.contains("[profile prod-c]"), "{file}");
    for kept in ["dev", "prod-a", "stage", "PROD-b"] {
        assert!(file.contains(&format!("[profile {kept}]")), "{file}");
    }
    assert_eq!(manager.aws_query.value, "prod");
    assert_eq!(visible_aws(&manager), ["prod-a", "PROD-b"]);
    assert_eq!(selected_aws(&manager), Some("PROD-b"));

    // Deleting the first match selects the one that moves up.
    press(&mut manager, KeyCode::Up).unwrap();
    press(&mut manager, KeyCode::Char('d')).unwrap();
    press(&mut manager, KeyCode::Char('y')).unwrap();
    assert_eq!(selected_aws(&manager), Some("PROD-b"));

    // Deleting the only match leaves an empty filtered list, nothing selected.
    press(&mut manager, KeyCode::Char('d')).unwrap();
    press(&mut manager, KeyCode::Char('y')).unwrap();
    assert!(visible_aws(&manager).is_empty());
    assert_eq!(manager.aws_list_state.selected(), None);
    assert_eq!(selected_aws(&manager), None);
    assert_eq!(visible_aws(&manager).len(), 0);
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(visible_aws(&manager), ["dev", "stage"]);
    assert!(selected_aws(&manager).is_some());
}

#[test]
fn aws_add_hidden_by_the_filter_says_so_and_keeps_the_selection() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);
    press(&mut manager, KeyCode::Char('2')).unwrap();
    search(&mut manager, "prod");
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    let mut form = AwsProfileForm::new_empty(vec![], vec![]);
    form.fields[0].value = "qa".into();
    manager.aws_form = Some(form);
    manager.save_aws_form();
    let (level, message) = manager.status.clone().unwrap();
    assert_eq!(level, StatusLevel::Success);
    assert!(message.contains("hidden by the filter 'prod'"), "{message}");
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("[profile qa]"));
    assert_eq!(selected_aws(&manager), Some("PROD-b"));
}

#[test]
fn mouse_click_and_scroll_select_rows_of_the_filtered_list() {
    use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    let mouse = |kind, column, row| MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    };
    for tab in ['1', '2'] {
        press(&mut manager, KeyCode::Char(tab)).unwrap();
        search(&mut manager, "prod");
        draw(&mut manager);
        let panel = manager.layout_left_panel;
        let click = |row| {
            mouse(
                MouseEventKind::Down(MouseButton::Left),
                panel.x + 2,
                panel.y + 1 + row,
            )
        };
        // Third visible row, both while typing and after Enter.
        manager.handle_mouse(click(2)).unwrap();
        let expected = if tab == '1' { "omega-prod" } else { "prod-c" };
        let selected = |manager: &ConfigManager| {
            if tab == '1' {
                selected_awzars(manager).map(str::to_string)
            } else {
                selected_aws(manager).map(str::to_string)
            }
        };
        assert_eq!(selected(&manager).as_deref(), Some(expected));
        assert!(draw(&mut manager).contains(&format!("Profile: {expected}")));
        press(&mut manager, KeyCode::Enter).unwrap();
        manager.handle_mouse(click(0)).unwrap();
        let first = if tab == '1' { "beta-prod" } else { "prod-a" };
        assert_eq!(selected(&manager).as_deref(), Some(first));
        // Rows below the last match select nothing new.
        manager.handle_mouse(click(3)).unwrap();
        assert_eq!(selected(&manager).as_deref(), Some(first));
        // Scrolling stops at the last match.
        for _ in 0..5 {
            manager
                .handle_mouse(mouse(MouseEventKind::ScrollDown, panel.x + 2, panel.y + 2))
                .unwrap();
        }
        assert_eq!(selected(&manager).as_deref(), Some(expected));
    }
}

#[test]
fn awzars_delete_from_a_filtered_list_removes_the_visible_profile() {
    use crate::storage::keyring::test_keychain;
    const TEST_DIRECTORY: &str = "AWZARS_TUI_FILTERED_DELETE_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "awzars_delete_from_a_filtered_list_removes_the_visible_profile",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    test_keychain::install();
    let mut config = tui_config(&directory);
    for name in SEARCH_AWZARS {
        config.set_profile(name, tui_profile());
    }
    config.save().unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    search(&mut manager, "prod");
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    // Last match; row 2 of the full list is "delta".
    assert_eq!(selected_awzars(&manager), Some("omega-prod"));
    press(&mut manager, KeyCode::Char('d')).unwrap();
    press(&mut manager, KeyCode::Char('y')).unwrap();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    let saved = Config::load().unwrap();
    assert!(!saved.profiles.contains_key("omega-prod"));
    for kept in ["alpha-dev", "beta-prod", "delta", "gamma-PROD"] {
        assert!(saved.profiles.contains_key(kept), "{kept}");
    }
    assert_eq!(manager.awzars_query.value, "prod");
    assert_eq!(visible_awzars(&manager), ["beta-prod", "gamma-PROD"]);
    assert_eq!(selected_awzars(&manager), Some("gamma-PROD"));

    // Edit from the filtered list saves the visible profile and keeps the
    // filter and the selection.
    press(&mut manager, KeyCode::Up).unwrap();
    press(&mut manager, KeyCode::Char('e')).unwrap();
    let mut form = manager.form.take().unwrap();
    assert_eq!(form.original_name.as_deref(), Some("beta-prod"));
    form.fields[5].value = "eu-west-1".into();
    manager.form = Some(form);
    manager.save_awzars_form();
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    let saved = Config::load().unwrap();
    assert_eq!(
        saved.profiles["beta-prod"].region.as_deref(),
        Some("eu-west-1")
    );
    assert_eq!(saved.profiles["delta"].region, None);
    assert_eq!(selected_awzars(&manager), Some("beta-prod"));
    assert_eq!(visible_awzars(&manager), ["beta-prod", "gamma-PROD"]);
}

// ---- Form editing keys ----

/// Opens the edit form of the AWS profile `name` and focuses `field`.
fn edit_aws_field(manager: &mut ConfigManager, name: &str, field: usize) {
    press(manager, KeyCode::Char('2')).unwrap();
    let row = visible_aws(manager)
        .iter()
        .position(|n| *n == name)
        .unwrap();
    manager.select_visible_row(row);
    press(manager, KeyCode::Char('e')).unwrap();
    assert_eq!(manager.mode, Mode::EditAws);
    let form = manager.aws_form.as_mut().unwrap();
    form.focused = form
        .visible_field_indices()
        .iter()
        .position(|&index| index == field)
        .unwrap();
}

fn aws_field(manager: &ConfigManager, field: usize) -> &str {
    &manager.aws_form.as_ref().unwrap().fields[field].value
}

fn ctrl(manager: &mut ConfigManager, c: char) -> Result<()> {
    manager.handle_key(KeyModifiers::CONTROL, KeyCode::Char(c))
}

#[test]
fn ctrl_s_and_ctrl_d_work_while_an_aws_field_is_edited() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);
    edit_aws_field(&mut manager, "dev", 1);
    press(&mut manager, KeyCode::Enter).unwrap();
    ctrl(&mut manager, 'd').unwrap();
    assert_eq!(aws_field(&manager, 1), "");
    assert!(manager.aws_form.as_ref().unwrap().is_editing());
    type_text(&mut manager, "ap-south-1");
    for mods in [KeyModifiers::ALT, KeyModifiers::CONTROL] {
        manager.handle_key(mods, KeyCode::Char('x')).unwrap();
    }
    assert_eq!(aws_field(&manager, 1), "ap-south-1");
    ctrl(&mut manager, 's').unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        SEARCH_AWS.replacen("region = us-east-1", "region = ap-south-1", 1)
    );
}

#[test]
fn ctrl_s_while_an_awzars_field_is_edited_saves_the_form() {
    const TEST_DIRECTORY: &str = "AWZARS_TUI_CTRL_S_EDITING_TEST";
    let Ok(directory) = std::env::var(TEST_DIRECTORY) else {
        return run_in_child(
            "ctrl_s_while_an_awzars_field_is_edited_saves_the_form",
            TEST_DIRECTORY,
        );
    };
    crate::config::set_config_dir_override(&directory).unwrap();
    let mut config = tui_config(&directory);
    config.set_profile("dev", tui_profile());
    config.save().unwrap();
    let mut manager = ConfigManager::new(Config::load().unwrap()).unwrap();

    press(&mut manager, KeyCode::Char('e')).unwrap();
    manager.form.as_mut().unwrap().focused = 5; // Region
    press(&mut manager, KeyCode::Enter).unwrap();
    type_text(&mut manager, "eu-west-1");
    ctrl(&mut manager, 'd').unwrap();
    assert_eq!(manager.form.as_ref().unwrap().fields[5].value, "");
    type_text(&mut manager, "eu-west-2");
    ctrl(&mut manager, 's').unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Success);
    assert_eq!(
        Config::load().unwrap().profiles["dev"].region.as_deref(),
        Some("eu-west-2")
    );
}

#[test]
fn autocomplete_letters_type_arrows_move_and_tab_accepts() {
    use crate::tui::form::{AWS_IDX_CRED_PROC, AWS_IDX_REGION};
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    edit_aws_field(&mut manager, "dev", AWS_IDX_CRED_PROC);
    press(&mut manager, KeyCode::Enter).unwrap();
    type_text(&mut manager, "awzars credential-process --profile ");
    let form = manager.aws_form.as_ref().unwrap();
    assert!(form.has_suggestions());
    // j and k type while suggestions are shown.
    type_text(&mut manager, "jk");
    assert_eq!(
        aws_field(&manager, AWS_IDX_CRED_PROC),
        "awzars credential-process --profile jk"
    );
    press(&mut manager, KeyCode::Backspace).unwrap();
    press(&mut manager, KeyCode::Backspace).unwrap();
    assert!(manager.aws_form.as_ref().unwrap().has_suggestions());
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Up).unwrap();
    // Tab accepts the highlighted (second) suggestion and ends the edit.
    press(&mut manager, KeyCode::Tab).unwrap();
    let form = manager.aws_form.as_ref().unwrap();
    assert!(!form.is_editing());
    assert_eq!(
        form.fields[AWS_IDX_CRED_PROC].value,
        "awzars credential-process --profile beta-prod"
    );

    // Enter keeps what was typed even while suggestions are shown.
    edit_aws_field(&mut manager, "dev", AWS_IDX_REGION);
    press(&mut manager, KeyCode::Enter).unwrap();
    ctrl(&mut manager, 'u').unwrap();
    type_text(&mut manager, "eu-");
    assert!(manager.aws_form.as_ref().unwrap().has_region_suggestions());
    press(&mut manager, KeyCode::Enter).unwrap();
    assert!(!manager.aws_form.as_ref().unwrap().is_editing());
    assert_eq!(aws_field(&manager, AWS_IDX_REGION), "eu-");

    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    let second = manager.aws_form.as_ref().unwrap().region_suggestions[1];
    press(&mut manager, KeyCode::Tab).unwrap();
    assert_eq!(aws_field(&manager, AWS_IDX_REGION), second);
}

#[test]
fn awzars_region_autocomplete_types_letters_and_tab_accepts() {
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    press(&mut manager, KeyCode::Char('e')).unwrap();
    manager.form.as_mut().unwrap().focused = 5; // Region
    press(&mut manager, KeyCode::Enter).unwrap();
    type_text(&mut manager, "ap-");
    assert!(manager.form.as_ref().unwrap().has_region_suggestions());
    type_text(&mut manager, "k");
    assert_eq!(manager.form.as_ref().unwrap().fields[5].value, "ap-k");
    press(&mut manager, KeyCode::Backspace).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    let second = manager.form.as_ref().unwrap().region_suggestions[1];
    press(&mut manager, KeyCode::Tab).unwrap();
    let form = manager.form.as_ref().unwrap();
    assert!(!form.is_editing());
    assert_eq!(form.fields[5].value, second);

    press(&mut manager, KeyCode::Enter).unwrap();
    ctrl(&mut manager, 'u').unwrap();
    type_text(&mut manager, "us-");
    press(&mut manager, KeyCode::Enter).unwrap();
    assert_eq!(manager.form.as_ref().unwrap().fields[5].value, "us-");
}

#[test]
fn opening_source_profile_keeps_its_value() {
    use crate::tui::form::AWS_IDX_SOURCE_PROFILE as SOURCE;
    let aws = format!(
        "{SEARCH_AWS}\n[profile role-x]\nsource_profile = stage\n\
         role_arn = arn:aws:iam::123456789012:role/X\n"
    );
    let (_directory, _path, mut manager) = search_manager(&aws);
    edit_aws_field(&mut manager, "role-x", SOURCE);

    // Opening the field lists every base profile with the current one
    // highlighted; Enter (or Tab) then leaves the value as it was.
    press(&mut manager, KeyCode::Enter).unwrap();
    let form = manager.aws_form.as_ref().unwrap();
    assert_eq!(form.fields[SOURCE].value, "stage");
    assert_eq!(form.source_suggestions.len(), 5);
    assert_eq!(
        form.source_suggestions[form.source_suggestion_selected].0,
        "stage"
    );
    press(&mut manager, KeyCode::Enter).unwrap();
    assert_eq!(aws_field(&manager, SOURCE), "stage");
    assert!(!manager.aws_form.as_ref().unwrap().is_editing());
    assert!(!manager.aws_form.as_ref().unwrap().is_dirty());
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Tab).unwrap();
    assert_eq!(aws_field(&manager, SOURCE), "stage");
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(aws_field(&manager, SOURCE), "stage");

    // Picking another profile still works.
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Down).unwrap();
    press(&mut manager, KeyCode::Tab).unwrap();
    assert_eq!(aws_field(&manager, SOURCE), "PROD-b");
}

#[test]
fn cursor_is_drawn_at_the_insertion_point() {
    use super::super::render::with_cursor;
    use crate::tui::form::FormField;
    use crate::tui::form_ops::FieldOp;
    let mut field = FormField::new("test", String::new(), true);
    field.start_edit();
    for character in "aé🙂z".chars() {
        field.apply(FieldOp::InsertChar(character));
    }
    assert_eq!(with_cursor(&field), "aé🙂z│");
    field.apply(FieldOp::MoveLeft);
    field.apply(FieldOp::MoveLeft);
    assert_eq!(with_cursor(&field), "aé│🙂z");
    field.apply(FieldOp::MoveHome);
    assert_eq!(with_cursor(&field), "│aé🙂z");
    // An offset inside a character never splits it.
    field.cursor_pos = 2;
    assert_eq!(with_cursor(&field), "aé🙂z│");
    field.cursor_pos = 99;
    assert_eq!(with_cursor(&field), "aé🙂z│");

    // Both forms draw it there.
    let (_directory, _path, mut manager) = search_manager(SEARCH_AWS);
    press(&mut manager, KeyCode::Char('e')).unwrap();
    manager.form.as_mut().unwrap().focused = 5; // Region
    press(&mut manager, KeyCode::Enter).unwrap();
    type_text(&mut manager, "xyz");
    press(&mut manager, KeyCode::Left).unwrap();
    assert!(draw(&mut manager).contains("xy│z"));
    press(&mut manager, KeyCode::Esc).unwrap();
    press(&mut manager, KeyCode::Esc).unwrap();
    edit_aws_field(&mut manager, "dev", 0);
    press(&mut manager, KeyCode::Enter).unwrap();
    press(&mut manager, KeyCode::Home).unwrap();
    press(&mut manager, KeyCode::Right).unwrap();
    assert!(draw(&mut manager).contains("d│ev"));
}

#[test]
fn failed_save_from_the_unsaved_prompt_returns_to_the_form() {
    let (_directory, path, mut manager) = search_manager(SEARCH_AWS);

    // A new awzars profile with only a name fails validation.
    press(&mut manager, KeyCode::Char('a')).unwrap();
    manager.form.as_mut().unwrap().fields[0].value = "new-profile".into();
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(manager.mode, Mode::UnsavedConfirm { is_awzars: true });
    press(&mut manager, KeyCode::Char('y')).unwrap();
    assert_eq!(manager.mode, Mode::AddAwzars);
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
    assert_eq!(
        manager.form.as_ref().unwrap().fields[0].value,
        "new-profile"
    );
    assert!(draw(&mut manager).contains(" Add awzars Profile "));

    // An AWS edit with an empty name fails validation; once corrected,
    // the save goes through.
    // Asked again, it can still be saved, discarded or cancelled.
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(manager.mode, Mode::UnsavedConfirm { is_awzars: true });
    press(&mut manager, KeyCode::Char('n')).unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    assert!(manager.form.is_none());
    edit_aws_field(&mut manager, "dev", 0);
    manager.aws_form.as_mut().unwrap().fields[0].value.clear();
    press(&mut manager, KeyCode::Esc).unwrap();
    assert_eq!(manager.mode, Mode::UnsavedConfirm { is_awzars: false });
    press(&mut manager, KeyCode::Char('y')).unwrap();
    assert_eq!(manager.mode, Mode::EditAws);
    assert_eq!(manager.status.as_ref().unwrap().0, StatusLevel::Error);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), SEARCH_AWS);
    manager.aws_form.as_mut().unwrap().fields[0].value = "dev".into();
    manager.aws_form.as_mut().unwrap().fields[1].value = "eu-west-3".into();
    ctrl(&mut manager, 's').unwrap();
    assert_eq!(manager.mode, Mode::Browse);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        SEARCH_AWS.replacen("region = us-east-1", "region = eu-west-3", 1)
    );
}
