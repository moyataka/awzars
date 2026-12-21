//! Name search over the two profile lists.
//!
//! Each tab keeps its own query. The list widgets show only the profiles
//! whose name contains the query, so `awzars_selected` / `aws_selected`
//! (and the list states) hold a row of the *filtered* list. Every action
//! resolves that row through [`ConfigManager::selected_awzars_name`] or
//! [`ConfigManager::selected_aws_entry`]; nothing indexes the full lists
//! with it.

use super::{ConfigManager, Mode, Tab};
use crate::error::{AwzarsError, Result};
use crate::tui::aws_config::AwsProfileEntry;
use crate::tui::form::FormField;
use crate::tui::form_ops::{key_to_field_op, move_index, FieldOp};
use crossterm::event::{KeyCode, KeyModifiers};

/// Case-insensitive substring match; an empty query matches every name.
pub(super) fn name_matches(name: &str, query: &str) -> bool {
    query.is_empty() || name.to_lowercase().contains(&query.to_lowercase())
}

/// Positions in `names` whose name matches `query`, in list order.
fn matching<'a>(names: impl Iterator<Item = &'a str>, query: &str) -> Vec<usize> {
    names
        .enumerate()
        .filter(|(_, name)| name_matches(name, query))
        .map(|(index, _)| index)
        .collect()
}

pub(super) fn new_query() -> FormField {
    FormField::new("Search", String::new(), true)
}

impl ConfigManager {
    // ---- Filtered views ----

    /// Indices into `profile_names` shown in the awzars list.
    pub(super) fn awzars_visible(&self) -> Vec<usize> {
        matching(
            self.profile_names.iter().map(String::as_str),
            &self.awzars_query.value,
        )
    }

    /// Indices into `aws_profiles` shown in the AWS list.
    pub(super) fn aws_visible(&self) -> Vec<usize> {
        matching(
            self.aws_profiles.iter().map(|entry| entry.name.as_str()),
            &self.aws_query.value,
        )
    }

    /// The awzars profile on the selected visible row.
    pub(super) fn selected_awzars_name(&self) -> Option<&String> {
        let index = *self.awzars_visible().get(self.awzars_selected)?;
        self.profile_names.get(index)
    }

    /// The AWS profile on the selected visible row.
    pub(super) fn selected_aws_entry(&self) -> Option<&AwsProfileEntry> {
        let index = *self.aws_visible().get(self.aws_selected)?;
        self.aws_profiles.get(index)
    }

    // ---- Selecting rows ----

    fn set_awzars_row(&mut self, row: Option<usize>) {
        self.awzars_selected = row.unwrap_or(0);
        self.awzars_list_state.select(row);
    }

    fn set_aws_row(&mut self, row: Option<usize>) {
        self.aws_selected = row.unwrap_or(0);
        self.aws_list_state.select(row);
    }

    /// Select the first of `names` that is visible; otherwise keep the
    /// selected row, moved up if the list got shorter.
    pub(super) fn focus_awzars(&mut self, names: &[Option<String>]) {
        let visible = self.awzars_visible();
        let row = names
            .iter()
            .flatten()
            .find_map(|name| {
                visible
                    .iter()
                    .position(|&index| &self.profile_names[index] == name)
            })
            .or_else(|| clamp_row(self.awzars_selected, visible.len()));
        self.set_awzars_row(row);
    }

    /// Same as [`Self::focus_awzars`], for the AWS list.
    pub(super) fn focus_aws(&mut self, names: &[Option<String>]) {
        let visible = self.aws_visible();
        let row = names
            .iter()
            .flatten()
            .find_map(|name| {
                visible
                    .iter()
                    .position(|&index| &self.aws_profiles[index].name == name)
            })
            .or_else(|| clamp_row(self.aws_selected, visible.len()));
        self.set_aws_row(row);
    }

    pub(super) fn move_awzars_selection(&mut self, delta: i32) {
        let len = self.awzars_visible().len();
        if len == 0 {
            return;
        }
        let row = move_index(self.awzars_selected.min(len - 1), delta, len);
        self.set_awzars_row(Some(row));
    }

    pub(super) fn move_aws_selection(&mut self, delta: i32) {
        let len = self.aws_visible().len();
        if len == 0 {
            return;
        }
        let row = move_index(self.aws_selected.min(len - 1), delta, len);
        self.set_aws_row(Some(row));
    }

    /// Select the visible row `row` of the active tab, if it exists.
    pub(super) fn select_visible_row(&mut self, row: usize) {
        match self.active_tab {
            Tab::Awzars if row < self.awzars_visible().len() => self.set_awzars_row(Some(row)),
            Tab::AwsConfig if row < self.aws_visible().len() => self.set_aws_row(Some(row)),
            _ => {}
        }
    }

    // ---- Query ----

    /// The query of the active tab.
    pub(super) fn active_query(&self) -> &FormField {
        match self.active_tab {
            Tab::Awzars => &self.awzars_query,
            Tab::AwsConfig => &self.aws_query,
        }
    }

    fn active_query_mut(&mut self) -> &mut FormField {
        match self.active_tab {
            Tab::Awzars => &mut self.awzars_query,
            Tab::AwsConfig => &mut self.aws_query,
        }
    }

    /// Change the active tab's query and refilter, keeping the selected
    /// profile when it still matches and selecting the first match
    /// otherwise.
    fn edit_active_query(&mut self, edit: impl FnOnce(&mut FormField)) {
        match self.active_tab {
            Tab::Awzars => {
                let selected = self.selected_awzars_name().cloned();
                edit(&mut self.awzars_query);
                self.awzars_selected = 0;
                self.focus_awzars(&[selected]);
            }
            Tab::AwsConfig => {
                let selected = self.selected_aws_entry().map(|entry| entry.name.clone());
                edit(&mut self.aws_query);
                self.aws_selected = 0;
                self.focus_aws(&[selected]);
            }
        }
    }

    /// `/` in Browse mode: type into the active tab's query.
    pub(super) fn start_search(&mut self) {
        self.active_query_mut().start_edit();
        self.mode = Mode::Search;
        self.status = None;
    }

    /// Drop the active tab's filter; the selected profile stays selected.
    pub(super) fn clear_search(&mut self) {
        self.edit_active_query(|query| {
            query.apply(FieldOp::Clear);
            query.finish_edit();
        });
    }

    /// Keys while typing a query. Printable keys only edit the query, so
    /// letters that are browse actions (`d`, `e`, `q`, ...) never act.
    pub(super) fn handle_search(&mut self, mods: KeyModifiers, code: KeyCode) -> Result<()> {
        match (mods, code) {
            (KeyModifiers::CONTROL, KeyCode::Char('c')) => return Err(AwzarsError::UserQuit),
            (_, KeyCode::Esc) => {
                self.clear_search();
                self.mode = Mode::Browse;
            }
            (_, KeyCode::Enter) => {
                self.active_query_mut().finish_edit();
                self.mode = Mode::Browse;
            }
            (_, KeyCode::Up) => self.move_active_selection(-1),
            (_, KeyCode::Down) => self.move_active_selection(1),
            _ => {
                let op = match key_to_field_op(mods, code) {
                    Some(FieldOp::InsertChar(_))
                        if mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                    {
                        None
                    }
                    // The cursor stays at the end of the query: no cursor
                    // movement, so no hidden insertion point.
                    Some(op @ (FieldOp::InsertChar(_) | FieldOp::DeleteBack | FieldOp::Clear)) => {
                        Some(op)
                    }
                    _ => None,
                };
                if let Some(op) = op {
                    self.edit_active_query(|query| query.apply(op));
                }
            }
        }
        Ok(())
    }

    /// Tell the user when a profile just saved under `name` is hidden by
    /// the filter of `tab`, so it is not taken for lost.
    pub(super) fn note_hidden_by_filter(&mut self, name: &str, tab: Tab) {
        let query = match tab {
            Tab::Awzars => &self.awzars_query.value,
            Tab::AwsConfig => &self.aws_query.value,
        };
        if name_matches(name, query) {
            return;
        }
        if let Some((_, message)) = self.status.as_mut() {
            message.push_str(&format!(" (hidden by the filter '{}')", query));
        }
    }

    fn move_active_selection(&mut self, delta: i32) {
        match self.active_tab {
            Tab::Awzars => self.move_awzars_selection(delta),
            Tab::AwsConfig => self.move_aws_selection(delta),
        }
    }
}

fn clamp_row(row: usize, len: usize) -> Option<usize> {
    if len == 0 {
        None
    } else {
        Some(row.min(len - 1))
    }
}
