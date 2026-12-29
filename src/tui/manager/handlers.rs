//! Per-mode key handlers and the form save/refresh helpers.
//!
//! Split out of `mod.rs` so the event loop / mouse routing / type
//! definitions stay in one place and the long body of mode-specific
//! state transitions lives here. Methods exposed to mod.rs are marked
//! `pub(super)`; everything else is module-private.

use super::{ConfigManager, Mode, StatusLevel, Tab};
use crate::error::{AwzarsError, Result};
use crate::tui::aws_config::{
    build_awzars_credential_process, detect_awzars_binary, load_aws_integration, save_aws_config,
    AwsProfileOp, SaveError,
};
use crate::tui::form::{AwsProfileForm, ProfileForm, AWS_IDX_SOURCE_PROFILE};
use crate::tui::form_ops::{key_to_field_op, FieldOp};
use crossterm::event::{KeyCode, KeyModifiers};

#[cfg(test)]
#[path = "handlers_tests.rs"]
mod tests;

/// Status line for an AWS config save: `success` when it applied cleanly, a
/// warning naming any outside change it overrode, or the error.
fn aws_save_status(
    result: &std::result::Result<Vec<String>, SaveError>,
    success: String,
) -> (StatusLevel, String) {
    match result {
        Ok(overridden) if overridden.is_empty() => (StatusLevel::Success, success),
        Ok(overridden) => (
            StatusLevel::Warning,
            format!(
                "{}; overrode outside change to {}",
                success,
                overridden.join(", ")
            ),
        ),
        Err(SaveError::Io(error)) => (StatusLevel::Error, format!("Save failed: {}", error)),
        Err(error) => (StatusLevel::Error, error.to_string()),
    }
}

impl ConfigManager {
    // ---- Browse mode ----

    pub(super) fn handle_browse(&mut self, mods: KeyModifiers, code: KeyCode) -> Result<()> {
        match (mods, code) {
            // Esc never quits, so pressing it once too often after leaving a
            // form does not close the TUI. It clears an active filter.
            (_, KeyCode::Esc) if !self.active_query().value.is_empty() => {
                self.clear_search();
            }
            (_, KeyCode::Esc) => {
                self.status = Some((StatusLevel::Info, "Press q to quit".into()));
            }
            (KeyModifiers::CONTROL, KeyCode::Char('c')) | (_, KeyCode::Char('q')) => {
                return Err(AwzarsError::UserQuit);
            }
            (_, KeyCode::Char('/')) => self.start_search(),
            (_, KeyCode::Char('?')) => {
                self.show_help = true;
            }
            // Tab switching
            (_, KeyCode::Tab) => {
                self.active_tab = match self.active_tab {
                    Tab::Awzars => Tab::AwsConfig,
                    Tab::AwsConfig => Tab::Awzars,
                };
                self.status = None;
            }
            (KeyModifiers::SHIFT, KeyCode::BackTab) => {
                self.active_tab = match self.active_tab {
                    Tab::Awzars => Tab::AwsConfig,
                    Tab::AwsConfig => Tab::Awzars,
                };
                self.status = None;
            }
            (_, KeyCode::Char('1')) => {
                self.active_tab = Tab::Awzars;
                self.status = None;
            }
            (_, KeyCode::Char('2')) => {
                self.active_tab = Tab::AwsConfig;
                self.status = None;
            }
            _ => match self.active_tab {
                Tab::Awzars => self.handle_browse_awzars(mods, code),
                Tab::AwsConfig => self.handle_browse_aws(mods, code),
            },
        }
        Ok(())
    }

    fn handle_browse_awzars(&mut self, mods: KeyModifiers, code: KeyCode) {
        match (mods, code) {
            (_, KeyCode::Up) | (_, KeyCode::Char('k')) => self.move_awzars_selection(-1),
            (_, KeyCode::Down) | (_, KeyCode::Char('j')) => self.move_awzars_selection(1),
            (_, KeyCode::Char('a')) => self.start_add_awzars(),
            (_, KeyCode::Char('c')) => self.start_clone_awzars(),
            (_, KeyCode::Char('e')) | (_, KeyCode::Enter) => self.start_edit_awzars(),
            (_, KeyCode::Char('d')) => self.start_delete_awzars(),
            _ => {}
        }
    }

    fn handle_browse_aws(&mut self, mods: KeyModifiers, code: KeyCode) {
        match (mods, code) {
            (_, KeyCode::Up) | (_, KeyCode::Char('k')) => self.move_aws_selection(-1),
            (_, KeyCode::Down) | (_, KeyCode::Char('j')) => self.move_aws_selection(1),
            (_, KeyCode::Char('a')) => self.start_add_aws(),
            (_, KeyCode::Char('e')) | (_, KeyCode::Enter) => self.start_edit_aws(),
            (_, KeyCode::Char('d')) => self.start_delete_aws(),
            (_, KeyCode::Char('l')) => self.start_link_picker(),
            _ => {}
        }
    }

    // ---- Awzars CRUD ----

    fn start_add_awzars(&mut self) {
        self.mode = Mode::AddAwzars;
        self.form = Some(ProfileForm::new_empty());
        self.status = Some((
            StatusLevel::Info,
            "Add awzars profile — Ctrl+S save, Esc cancel".into(),
        ));
    }

    fn start_clone_awzars(&mut self) {
        let name = match self.selected_awzars_name() {
            Some(n) => n.clone(),
            None => {
                self.status = Some((StatusLevel::Warning, "No profile selected to clone".into()));
                return;
            }
        };
        let profile = match self.config.get_profile(&name) {
            Ok(p) => p.clone(),
            Err(_) => {
                self.status = Some((
                    StatusLevel::Error,
                    format!("Cannot read profile '{}'", name),
                ));
                return;
            }
        };
        self.mode = Mode::AddAwzars;
        self.form = Some(ProfileForm::clone_from(&name, &profile));
        self.status = Some((
            StatusLevel::Info,
            format!("Clone from '{}' — Ctrl+S save, Esc cancel", name),
        ));
    }

    fn start_edit_awzars(&mut self) {
        if let Some(name) = self.selected_awzars_name().cloned() {
            if let Ok(profile) = self.config.get_profile(&name) {
                self.mode = Mode::EditAwzars;
                self.form = Some(ProfileForm::from_profile(&name, profile));
                self.status = Some((
                    StatusLevel::Info,
                    "Edit awzars profile — Ctrl+S save, Esc cancel".into(),
                ));
            }
        }
    }

    fn start_delete_awzars(&mut self) {
        if let Some(name) = self.selected_awzars_name().cloned() {
            self.mode = Mode::DeleteConfirm {
                target: name,
                is_awzars: true,
            };
            self.status = None;
        }
    }

    fn save_awzars_form(&mut self) {
        let form = match self.form.as_ref() {
            Some(f) => f,
            None => return,
        };

        let was_add = form.original_name.is_none();

        match form.to_profile() {
            Ok((name, mut profile)) => {
                // Read config.toml again right before writing and change only
                // this profile, so changes made outside the TUI since it was
                // loaded are kept. The update lock keeps an MCP management
                // command or `configure` from writing in between.
                let update_guard = match crate::cli::commands::mcp_client::management_update_guard()
                {
                    Ok(guard) => guard,
                    Err(e) => {
                        self.status = Some((StatusLevel::Error, format!("Not saved: {}", e)));
                        return;
                    }
                };
                let mut updated_config = match crate::config::Config::load() {
                    Ok(config) => config,
                    Err(e) => {
                        self.status = Some((
                            StatusLevel::Error,
                            format!("Not saved: config.toml could not be loaded: {}", e),
                        ));
                        return;
                    }
                };
                if form.original_name.as_deref() != Some(name.as_str())
                    && updated_config.profiles.contains_key(&name)
                {
                    self.status = Some((
                        StatusLevel::Error,
                        format!("Profile '{}' already exists", name),
                    ));
                    return;
                }
                // Snapshot the prior profile (under the original name on edit,
                // or the new name on add) for two purposes:
                //   * preserve password-lock state across saves (the form
                //     does not surface those fields)
                //   * detect identity-defining changes that invalidate any
                //     cached STS session for this profile
                let prev_profile = form
                    .original_name
                    .as_deref()
                    .and_then(|n| updated_config.profiles.get(n))
                    .cloned();

                if let Some(ref prev) = prev_profile {
                    profile.extra = prev.extra.clone();
                    profile.azure.extra = prev.azure.extra.clone();
                    profile.lock_verifier = prev.lock_verifier.clone();
                    if prev.lock_verifier.is_some() {
                        profile.allow_ai = false;
                    }
                    profile.lock_ttl_hours = prev.lock_ttl_hours;
                    profile.lock_ai_markers = prev.lock_ai_markers.clone();
                    profile.read_only = prev.read_only.clone();
                    profile.mcp_readonly_accessible = prev.mcp_readonly_accessible;
                    profile.sts_endpoint = prev.sts_endpoint.clone();
                    profile.sts_use_fips = prev.sts_use_fips;
                    profile.sts_use_dual_stack = prev.sts_use_dual_stack;
                }

                // Persistent AI consent must come from a human. When this TUI
                // itself runs under an AI agent, refuse to switch it on; an
                // already-granted consent is left as it is.
                let ai_consent_refused = if profile.allow_ai
                    && !prev_profile.as_ref().is_some_and(|prev| prev.allow_ai)
                {
                    crate::auth::lock::detect_ai_context(&profile)
                } else {
                    None
                };
                if ai_consent_refused.is_some() {
                    profile.allow_ai = false;
                }

                let identity_changed = prev_profile
                    .as_ref()
                    .map(|prev| crate::config::cleanup::credential_identity_changed(prev, &profile))
                    .unwrap_or(false);
                let consent_cleared = prev_profile
                    .as_ref()
                    .map(|prev| {
                        crate::config::cleanup::drop_ai_consent_on_identity_change(
                            prev,
                            &mut profile,
                        )
                    })
                    .unwrap_or(false);

                updated_config.set_profile(&name, profile);
                if let Err(e) = updated_config.save() {
                    self.status = Some((StatusLevel::Error, format!("Save failed: {}", e)));
                    return;
                }
                self.config = updated_config;
                drop(update_guard);

                // Wipe stale cached/keyring STS credentials so the next
                // `credential-process` call re-authenticates against the
                // current profile rather than returning a session minted for
                // the previous role / tenant / app id.
                let mut warnings: Vec<String> = Vec::new();
                if let Some(marker) = ai_consent_refused {
                    warnings.push(format!(
                        "{}: allow AI was not turned on because an AI agent was detected ({}); \
                         enable it from a terminal without an AI agent",
                        name, marker
                    ));
                }
                if consent_cleared {
                    warnings.push(format!(
                        "{}: persistent AI consent turned off because the tenant, app or role changed",
                        name
                    ));
                }
                if identity_changed {
                    warnings.extend(
                        crate::config::cleanup::invalidate_cached_credentials(&name)
                            .into_iter()
                            .map(|w| format!("{}: {}", name, w)),
                    );
                }

                self.refresh_awzars_list(&name);
                self.form = None;
                self.status = if warnings.is_empty() {
                    Some((StatusLevel::Success, format!("Profile '{}' saved", name)))
                } else {
                    Some((
                        StatusLevel::Warning,
                        format!(
                            "Profile '{}' saved (warnings: {})",
                            name,
                            warnings.join("; ")
                        ),
                    ))
                };
                self.note_hidden_by_filter(&name, Tab::Awzars);
                // Brand-new profile? Offer a password lock now so the user
                // doesn't have to remember to run `awzars set-password` later.
                self.mode = if was_add {
                    Mode::SetPasswordPrompt { name: name.clone() }
                } else {
                    Mode::Browse
                };
            }
            Err(errors) => {
                self.status = Some((StatusLevel::Error, errors.join("; ")));
            }
        }
    }

    pub(super) fn handle_set_password_prompt(&mut self, code: KeyCode, name: String) -> Result<()> {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                self.pending_action = Some(super::PendingAction::SetPassword { name });
                self.mode = Mode::Browse;
            }
            _ => {
                self.mode = Mode::Browse;
                // Keep the existing post-save status — don't clobber it.
            }
        }
        Ok(())
    }

    /// Rebuild the list after a save and select `focus_name`; if the
    /// filter hides it, keep the profile that was selected before.
    fn refresh_awzars_list(&mut self, focus_name: &str) {
        let previous = self.selected_awzars_name().cloned();
        self.profile_names = self.config.profiles.keys().cloned().collect();
        self.profile_names.sort();
        self.awzars_selected = 0;
        self.focus_awzars(&[Some(focus_name.to_string()), previous]);
    }

    // ---- AWS CRUD ----

    fn start_add_aws(&mut self) {
        self.mode = Mode::ProfileTypePicker;
        self.profile_type_picker_selected = 0;
        self.profile_type_picker_state.select(Some(0));
        self.status = Some((
            StatusLevel::Info,
            "Choose profile type — Enter select, Esc cancel".into(),
        ));
    }

    fn start_edit_aws(&mut self) {
        if let Some(entry) = self.selected_aws_entry().cloned() {
            let profiles = self.profile_names.clone();
            let aws_names = self
                .aws_profiles
                .iter()
                .filter(|p| !p.is_assume_role())
                .map(|p| (p.name.clone(), p.uses_awzars))
                .collect();
            self.mode = Mode::EditAws;
            self.aws_form = Some(AwsProfileForm::from_entry(&entry, profiles, aws_names));
            self.status = Some((
                StatusLevel::Info,
                "Edit AWS profile — Ctrl+S save, Esc cancel".into(),
            ));
        }
    }

    fn start_delete_aws(&mut self) {
        if let Some(entry) = self.selected_aws_entry().cloned() {
            if !entry.uses_awzars {
                self.status = Some((
                    StatusLevel::Warning,
                    "Cannot delete non-awzars AWS profiles".into(),
                ));
                return;
            }
            self.mode = Mode::DeleteConfirm {
                target: entry.name,
                is_awzars: false,
            };
            self.status = None;
        }
    }

    fn save_aws_form(&mut self) {
        let form = match self.aws_form.as_ref() {
            Some(f) => f,
            None => return,
        };

        let after = match form.to_entry() {
            Ok(entry) => entry,
            Err(errors) => {
                self.status = Some((StatusLevel::Error, errors.join("; ")));
                return;
            }
        };
        let saved_name = after.name.clone();
        let op = AwsProfileOp::Upsert {
            before: form.original_entry().cloned(),
            after,
        };
        let result = save_aws_config(&op, self.config.aws_config_path.as_deref());
        // Reload after every attempt so the next save starts from the file.
        let focus_name = match &result {
            Ok(_) => saved_name.clone(),
            Err(_) => self.selected_aws_name(),
        };
        self.refresh_aws_list(&focus_name);
        if matches!(result, Ok(_) | Err(SaveError::Missing(_))) {
            self.aws_form = None;
            self.mode = Mode::Browse;
        }
        self.status = Some(aws_save_status(
            &result,
            format!("AWS profile '{}' saved", saved_name),
        ));
        if result.is_ok() {
            self.note_hidden_by_filter(&saved_name, Tab::AwsConfig);
        }
    }

    fn selected_aws_name(&self) -> String {
        self.selected_aws_entry()
            .map(|entry| entry.name.clone())
            .unwrap_or_default()
    }

    /// Reload the AWS list and select `focus_name`; if the filter hides it,
    /// keep the profile that was selected before.
    fn refresh_aws_list(&mut self, focus_name: &str) {
        let previous = self.selected_aws_entry().map(|entry| entry.name.clone());
        self.aws_data = load_aws_integration(self.config.aws_config_path.as_deref());
        self.aws_profiles = self.aws_data.all_profiles.clone();
        self.aws_selected = 0;
        self.focus_aws(&[Some(focus_name.to_string()), previous]);
    }

    // ---- Link picker ----

    fn start_link_picker(&mut self) {
        if self.selected_aws_entry().is_none() {
            self.status = Some((StatusLevel::Warning, "No AWS profile selected".into()));
        } else if !self.profile_names.is_empty() {
            self.mode = Mode::LinkPicker;
            self.link_picker_selected = 0;
            self.link_picker_state.select(Some(0));
            self.status = Some((
                StatusLevel::Info,
                "Select awzars profile to link — Esc cancel".into(),
            ));
        } else {
            self.status = Some((StatusLevel::Warning, "No awzars profiles to link".into()));
        }
    }

    pub(super) fn handle_link_picker(&mut self, code: KeyCode) -> Result<()> {
        let total = self.profile_names.len() + 1; // profiles + "Unlink" option
        match code {
            KeyCode::Up | KeyCode::Char('k') if self.link_picker_selected > 0 => {
                self.link_picker_selected -= 1;
                self.link_picker_state
                    .select(Some(self.link_picker_selected));
            }
            KeyCode::Down | KeyCode::Char('j') if self.link_picker_selected < total - 1 => {
                self.link_picker_selected += 1;
                self.link_picker_state
                    .select(Some(self.link_picker_selected));
            }
            KeyCode::Esc => {
                self.mode = Mode::Browse;
                self.status = None;
            }
            KeyCode::Enter => {
                self.apply_link();
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_link(&mut self) {
        let aws_entry = match self.selected_aws_entry() {
            Some(e) => e.clone(),
            None => return,
        };

        let profile_count = self.profile_names.len();

        let mut after = aws_entry.clone();
        let success = if self.link_picker_selected >= profile_count {
            // "Unlink" selected
            after.credential_process = None;
            after.uses_awzars = false;
            after.awzars_profile = None;
            format!("Unlinked '{}'", aws_entry.name)
        } else {
            // Link to selected awzars profile
            let awzars_name = match self.profile_names.get(self.link_picker_selected) {
                Some(n) => n.clone(),
                None => return,
            };
            let binary = detect_awzars_binary(aws_entry.credential_process.as_deref());
            let cp = if binary == "awzars" {
                build_awzars_credential_process(&awzars_name)
            } else {
                format!("{} credential-process --profile {}", binary, awzars_name)
            };

            after.credential_process = Some(cp);
            after.uses_awzars = true;
            after.awzars_profile = Some(awzars_name.clone());
            format!(
                "Linked '{}' → awzars profile '{}'",
                aws_entry.name, awzars_name
            )
        };

        let op = AwsProfileOp::Upsert {
            before: Some(aws_entry.clone()),
            after,
        };
        let result = save_aws_config(&op, self.config.aws_config_path.as_deref());
        self.status = Some(aws_save_status(&result, success));
        self.refresh_aws_list(&aws_entry.name);

        self.mode = Mode::Browse;
    }

    // ---- Profile type picker ----

    pub(super) fn handle_profile_type_picker(&mut self, code: KeyCode) -> Result<()> {
        match code {
            KeyCode::Up | KeyCode::Char('k') if self.profile_type_picker_selected > 0 => {
                self.profile_type_picker_selected -= 1;
                self.profile_type_picker_state
                    .select(Some(self.profile_type_picker_selected));
            }
            KeyCode::Down | KeyCode::Char('j') if self.profile_type_picker_selected < 1 => {
                self.profile_type_picker_selected += 1;
                self.profile_type_picker_state
                    .select(Some(self.profile_type_picker_selected));
            }
            KeyCode::Esc => {
                self.mode = Mode::Browse;
                self.status = None;
            }
            KeyCode::Enter => {
                let is_assume_role = self.profile_type_picker_selected == 1;
                let profiles = self.profile_names.clone();
                let aws_names = self
                    .aws_profiles
                    .iter()
                    .filter(|p| !p.is_assume_role())
                    .map(|p| (p.name.clone(), p.uses_awzars))
                    .collect();
                self.mode = Mode::AddAws;
                let mut form = AwsProfileForm::new_empty(profiles, aws_names);
                form.is_assume_role = is_assume_role;
                self.aws_form = Some(form);
                let kind = if is_assume_role {
                    "assume-role"
                } else {
                    "base"
                };
                self.status = Some((
                    StatusLevel::Info,
                    format!("Add {} AWS profile — Ctrl+S save, Esc cancel", kind),
                ));
            }
            _ => {}
        }
        Ok(())
    }

    // ---- Delete confirm ----

    pub(super) fn handle_delete_confirm(&mut self, code: KeyCode) -> Result<()> {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                let (target, is_awzars) = match &self.mode {
                    Mode::DeleteConfirm { target, is_awzars } => (target.clone(), *is_awzars),
                    _ => unreachable!(),
                };

                if is_awzars {
                    match crate::config::cleanup::delete_awzars_profile(&target) {
                        Err(e) => {
                            self.status =
                                Some((StatusLevel::Error, format!("Delete failed: {}", e)));
                        }
                        Ok(report) => {
                            // Reload config from disk so in-memory state matches.
                            // If that fails, at least drop the deleted profile
                            // from the view.
                            let reload_error = self.reload_config();
                            if reload_error.is_some() {
                                self.config.remove_profile(&target);
                            }
                            self.profile_names = self.config.profiles.keys().cloned().collect();
                            self.profile_names.sort();
                            // The row stays put, so the next profile moves
                            // up into it (or the last row is selected).
                            self.focus_awzars(&[]);

                            let orphans = report.orphaned_aws_profiles;
                            let warnings = report.warnings;

                            if !warnings.is_empty() {
                                let mut msg = format!(
                                    "Profile '{}' deleted with warnings: {}",
                                    target,
                                    warnings.join("; ")
                                );
                                if !orphans.is_empty() {
                                    msg.push_str(&format!(
                                        ". The configured AWS file still references this profile in: {} (edit to remove)",
                                        orphans.join(", ")
                                    ));
                                }
                                self.status = Some((StatusLevel::Warning, msg));
                            } else if !orphans.is_empty() {
                                self.status = Some((
                                    StatusLevel::Warning,
                                    format!(
                                        "Profile '{}' deleted. The configured AWS file still references this profile in: {} (edit to remove)",
                                        target,
                                        orphans.join(", ")
                                    ),
                                ));
                            } else {
                                self.status = Some((
                                    StatusLevel::Success,
                                    format!("Profile '{}' deleted", target),
                                ));
                            }
                            if let Some(note) = reload_error {
                                let deleted =
                                    self.status.take().map(|(_, m)| m).unwrap_or_default();
                                self.status = Some((
                                    StatusLevel::Warning,
                                    format!("{}; but {}", deleted, note),
                                ));
                            }
                        }
                    }
                } else {
                    let op = AwsProfileOp::Delete {
                        name: target.clone(),
                    };
                    let result = save_aws_config(&op, self.config.aws_config_path.as_deref());
                    self.status = Some(aws_save_status(
                        &result,
                        format!("AWS profile '{}' deleted", target),
                    ));
                    self.refresh_aws_list_after_delete();
                }
                self.mode = Mode::Browse;
            }
            _ => {
                self.mode = Mode::Browse;
                self.status = None;
            }
        }
        Ok(())
    }

    fn refresh_aws_list_after_delete(&mut self) {
        self.aws_data = load_aws_integration(self.config.aws_config_path.as_deref());
        self.aws_profiles = self.aws_data.all_profiles.clone();
        self.focus_aws(&[]);
    }

    pub(super) fn handle_unsaved_confirm(&mut self, code: KeyCode, is_awzars: bool) -> Result<()> {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                // Save and close
                if is_awzars {
                    self.save_awzars_form();
                } else {
                    self.save_aws_form();
                }
                // A failed save keeps the form: go back to it, with the
                // error in the status line, so it can be corrected.
                if matches!(self.mode, Mode::UnsavedConfirm { .. }) {
                    self.mode = self.form_mode(is_awzars);
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') => {
                // Discard and close
                if is_awzars {
                    self.form = None;
                } else {
                    self.aws_form = None;
                }
                self.mode = Mode::Browse;
                self.status = None;
            }
            KeyCode::Esc => {
                // Cancel — go back to editing
                self.mode = self.form_mode(is_awzars);
                self.status = None;
            }
            _ => {}
        }
        Ok(())
    }

    /// The edit or add mode of the open awzars or AWS form.
    fn form_mode(&self, is_awzars: bool) -> Mode {
        if is_awzars {
            if self
                .form
                .as_ref()
                .is_some_and(|f| f.original_name.is_some())
            {
                Mode::EditAwzars
            } else {
                Mode::AddAwzars
            }
        } else if self
            .aws_form
            .as_ref()
            .is_some_and(|f| f.original_name.is_some())
        {
            Mode::EditAws
        } else {
            Mode::AddAws
        }
    }

    // ---- Awzars form handling ----

    pub(super) fn handle_awzars_form(&mut self, mods: KeyModifiers, code: KeyCode) -> Result<()> {
        let form = match self.form.as_mut() {
            Some(f) => f,
            None => {
                self.mode = Mode::Browse;
                return Ok(());
            }
        };

        if form.is_editing() {
            // Ctrl+S and Ctrl+D work while a field is edited too: Ctrl+S
            // keeps the text typed so far and saves, Ctrl+D clears the field.
            match (mods, code) {
                (KeyModifiers::CONTROL, KeyCode::Char('s')) => {
                    if let Some(field) = form.editing_field_mut() {
                        field.finish_edit();
                    }
                    self.save_awzars_form();
                    return Ok(());
                }
                (KeyModifiers::CONTROL, KeyCode::Char('d')) => {
                    if let Some(field) = form.editing_field_mut() {
                        field.apply(FieldOp::Clear);
                    }
                    form.update_region_suggestions();
                    return Ok(());
                }
                _ => {}
            }

            // Check if we should intercept for region autocomplete
            if form.has_region_suggestions() {
                match (mods, code) {
                    // Tab takes the highlighted suggestion and ↑/↓ move it.
                    // Enter keeps the text as typed and letters always type.
                    (_, KeyCode::Tab) => {
                        form.accept_region_suggestion();
                        if let Some(field) = form.editing_field_mut() {
                            field.finish_edit();
                        }
                        return Ok(());
                    }
                    (_, KeyCode::Up) => {
                        form.move_region_suggestion(-1);
                        return Ok(());
                    }
                    (_, KeyCode::Down) => {
                        form.move_region_suggestion(1);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let cancel_info = if let (_, KeyCode::Esc) = (mods, code) {
                let idx = form
                    .fields
                    .iter()
                    .position(|f| f.editing)
                    .unwrap_or(form.focused);
                let original = form.original_values[idx].clone();
                Some(original)
            } else {
                None
            };

            if let Some(field) = form.editing_field_mut() {
                match (mods, code) {
                    (_, KeyCode::Enter) => field.finish_edit(),
                    (_, KeyCode::Esc) => {
                        if let Some(original) = &cancel_info {
                            field.cancel_edit(original);
                        }
                    }
                    other => {
                        if let Some(op) = key_to_field_op(other.0, other.1) {
                            field.apply(op);
                        }
                    }
                }
            }
            form.update_region_suggestions();
            return Ok(());
        }

        match (mods, code) {
            (_, KeyCode::Esc) => {
                if form.is_dirty() {
                    self.mode = Mode::UnsavedConfirm { is_awzars: true };
                    self.status = Some((
                        StatusLevel::Warning,
                        "Unsaved changes! [y] save, [n] discard, [Esc] cancel".into(),
                    ));
                } else {
                    self.form = None;
                    self.mode = Mode::Browse;
                    self.status = None;
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('s')) => self.save_awzars_form(),
            (KeyModifiers::CONTROL, KeyCode::Char('d')) => {
                if let Some(field) = form.focused_field_mut() {
                    field.value.clear();
                    field.cursor_pos = 0;
                }
            }
            (_, KeyCode::Up)
            | (_, KeyCode::Char('k'))
            | (KeyModifiers::SHIFT, KeyCode::BackTab) => {
                form.move_focus(-1);
            }
            (_, KeyCode::Down) | (_, KeyCode::Char('j')) | (_, KeyCode::Tab) => {
                form.move_focus(1);
            }
            (_, KeyCode::Enter) => {
                if form.toggle_focused.is_some() {
                    form.toggle_current();
                } else if let Some(field) = form.focused_field_mut() {
                    field.start_edit();
                }
            }
            (_, KeyCode::Char(' ')) if form.toggle_focused.is_some() => {
                form.toggle_current();
            }
            _ => {}
        }
        Ok(())
    }

    // ---- AWS form handling ----

    pub(super) fn handle_aws_form(&mut self, mods: KeyModifiers, code: KeyCode) -> Result<()> {
        let form = match self.aws_form.as_mut() {
            Some(f) => f,
            None => {
                self.mode = Mode::Browse;
                return Ok(());
            }
        };

        if form.is_editing() {
            // Ctrl+S and Ctrl+D work while a field is edited too: Ctrl+S
            // keeps the text typed so far and saves, Ctrl+D clears the field.
            match (mods, code) {
                (KeyModifiers::CONTROL, KeyCode::Char('s')) => {
                    if let Some(field) = form.editing_field_mut() {
                        field.finish_edit();
                    }
                    self.save_aws_form();
                    return Ok(());
                }
                (KeyModifiers::CONTROL, KeyCode::Char('d')) => {
                    if let Some(field) = form.editing_field_mut() {
                        field.apply(FieldOp::Clear);
                    }
                    form.update_suggestions();
                    form.update_source_suggestions();
                    form.update_region_suggestions();
                    return Ok(());
                }
                _ => {}
            }

            // Check if we should intercept for credential_process autocomplete
            if form.has_suggestions() {
                match (mods, code) {
                    // Tab takes the highlighted suggestion and ↑/↓ move it.
                    // Enter keeps the text as typed and letters always type.
                    (_, KeyCode::Tab) => {
                        form.accept_suggestion();
                        if let Some(field) = form.editing_field_mut() {
                            field.finish_edit();
                        }
                        return Ok(());
                    }
                    (_, KeyCode::Up) => {
                        form.move_suggestion(-1);
                        return Ok(());
                    }
                    (_, KeyCode::Down) => {
                        form.move_suggestion(1);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // Check if we should intercept for source_profile autocomplete
            if form.has_source_suggestions() {
                match (mods, code) {
                    // Tab takes the highlighted suggestion and ↑/↓ move it.
                    // Enter keeps the text as typed and letters always type.
                    (_, KeyCode::Tab) => {
                        form.accept_source_suggestion();
                        if let Some(field) = form.editing_field_mut() {
                            field.finish_edit();
                        }
                        return Ok(());
                    }
                    (_, KeyCode::Up) => {
                        form.move_source_suggestion(-1);
                        return Ok(());
                    }
                    (_, KeyCode::Down) => {
                        form.move_source_suggestion(1);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // Check if we should intercept for region autocomplete
            if form.has_region_suggestions() {
                match (mods, code) {
                    // Tab takes the highlighted suggestion and ↑/↓ move it.
                    // Enter keeps the text as typed and letters always type.
                    (_, KeyCode::Tab) => {
                        form.accept_region_suggestion();
                        if let Some(field) = form.editing_field_mut() {
                            field.finish_edit();
                        }
                        return Ok(());
                    }
                    (_, KeyCode::Up) => {
                        form.move_region_suggestion(-1);
                        return Ok(());
                    }
                    (_, KeyCode::Down) => {
                        form.move_region_suggestion(1);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let cancel_info = if let (_, KeyCode::Esc) = (mods, code) {
                let idx = form
                    .fields
                    .iter()
                    .position(|f| f.editing)
                    .unwrap_or(form.focused);
                let original = form.original_values[idx].clone();
                Some(original)
            } else {
                None
            };

            if let Some(field) = form.editing_field_mut() {
                match (mods, code) {
                    (_, KeyCode::Enter) => field.finish_edit(),
                    (_, KeyCode::Esc) => {
                        if let Some(original) = &cancel_info {
                            field.cancel_edit(original);
                        }
                    }
                    other => {
                        if let Some(op) = key_to_field_op(other.0, other.1) {
                            field.apply(op);
                        }
                    }
                }
            }

            // Update autocomplete suggestions after any field change
            form.update_suggestions();
            form.update_source_suggestions();
            form.update_region_suggestions();
            return Ok(());
        }

        // Form-level navigation (no field being edited)
        match (mods, code) {
            (_, KeyCode::Esc) => {
                if form.is_dirty() {
                    self.mode = Mode::UnsavedConfirm { is_awzars: false };
                    self.status = Some((
                        StatusLevel::Warning,
                        "Unsaved changes! [y] save, [n] discard, [Esc] cancel".into(),
                    ));
                } else {
                    self.aws_form = None;
                    self.mode = Mode::Browse;
                    self.status = None;
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('s')) => self.save_aws_form(),
            (KeyModifiers::CONTROL, KeyCode::Char('d')) => {
                if let Some(field) = form.focused_field_mut() {
                    field.value.clear();
                    field.cursor_pos = 0;
                }
            }
            (_, KeyCode::Up)
            | (_, KeyCode::Char('k'))
            | (KeyModifiers::SHIFT, KeyCode::BackTab) => {
                form.move_focus(-1);
            }
            (_, KeyCode::Down) | (_, KeyCode::Char('j')) | (_, KeyCode::Tab) => {
                form.move_focus(1);
            }
            (_, KeyCode::Enter) => {
                // source_profile keeps its value and lists every profile,
                // the current one highlighted, so Enter or Tab leaves it as is.
                let is_source = form.focused_is(AWS_IDX_SOURCE_PROFILE);
                if let Some(field) = form.focused_field_mut() {
                    field.start_edit();
                    form.update_suggestions();
                    if is_source {
                        form.show_all_source_suggestions();
                    } else {
                        form.update_source_suggestions();
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}
