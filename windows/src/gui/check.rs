//! Password check: the saved passwords that are weak or used more than once.
//! Everything is computed here, on this PC.

use authenticator::health::{self, Issue};
use authenticator::{i18n, tr};
use slint::{ModelRc, VecModel};

use super::*;

fn issue_text(issue: Issue) -> String {
    match issue {
        Issue::Reused => tr!("used for more than one login"),
        Issue::Short => tr!("shorter than {} characters", health::MIN_LENGTH),
        Issue::Common => tr!("very common or easy to guess"),
        Issue::Simple => tr!("only one kind of character"),
        Issue::Name => tr!("contains the user name or the name of the site"),
    }
}

fn capitalize(text: String) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => text,
    }
}

fn open(ui: &AppWindow) {
    let a = app(ui);
    let ok = with_state(|s| {
        let Some(vault) = s.vault.as_ref() else {
            return false;
        };
        let mut rows: Vec<(String, CheckRow)> = health::analyze(&vault.logins)
            .into_iter()
            .map(|(index, issues)| {
                let login = &vault.logins[index];
                let title = login.display_title();
                let issues = issues.into_iter().map(issue_text).collect::<Vec<_>>().join("; ");
                let row = CheckRow {
                    id: s.login_ids[index],
                    title: title.as_str().into(),
                    username: login.username.as_str().into(),
                    issues: capitalize(issues).into(),
                };
                (title.to_lowercase(), row)
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let total = vault.logins.len();
        let summary = if total == 0 {
            tr!("No passwords saved yet.")
        } else if rows.is_empty() {
            tr!("No weak or reused passwords found ({} checked).", i18n::plural(total, "password", "passwords"))
        } else {
            tr!("{} of {} need attention.", rows.len(), i18n::plural(total, "password", "passwords"))
        };
        a.set_check_summary(summary.into());
        a.set_check_rows(ModelRc::new(VecModel::from(rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>())));
        true
    });
    if ok {
        open_dialog(ui, Dialog::Check);
    }
}

pub fn wire(ui: &AppWindow) {
    callback!(ui, on_open_check, |ui| open(&ui));

    callback!(ui, on_check_open, |ui, id| {
        close_dialog(&ui);
        // Show the login in the list behind the editor, whatever was being searched.
        with_state(|s| {
            s.filter.clear();
            app(&ui).set_search("".into());
            app(&ui).set_section(Section::Passwords);
            logins::refresh(&ui, s, Some(id));
        });
        logins::open_editor(&ui, id, false);
    });
}
