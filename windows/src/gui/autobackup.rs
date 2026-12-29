//! Automatic backup: writes an encrypted backup file into the chosen folder a
//! few seconds after every change, and the dialog that turns it on and off.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use authenticator::login::Login;
use authenticator::otp::{self, Account};
use authenticator::passkey::Passkey;
use authenticator::{autobackup as files, backup, platform, tr};
use slint::ComponentHandle;
use zeroize::Zeroizing;

use super::*;

/// A change is written this long after the last one.
const DELAY: Duration = Duration::from_secs(5);

struct Job {
    accounts: Vec<Account>,
    logins: Vec<Login>,
    passkeys: Vec<Passkey>,
    password: Zeroizing<String>,
    folder: PathBuf,
    /// Identifies the contents, so the same thing is not written twice.
    fingerprint: u64,
}

fn is_on(s: &State) -> bool {
    s.vault.as_ref().is_some_and(|v| !v.settings.backup_folder.is_empty() && !v.settings.backup_password.is_empty())
}

fn job(s: &State) -> Option<Job> {
    let vault = s.vault.as_ref()?;
    // An empty list is never written over a good backup.
    if !is_on(s) || (vault.entries.is_empty() && vault.logins.is_empty() && vault.passkeys.is_empty()) {
        return None;
    }
    let settings = &vault.settings;
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(&(&vault.entries, &vault.logins, &vault.passkeys)).ok()?.hash(&mut hasher);
    settings.backup_folder.hash(&mut hasher);
    settings.backup_password.hash(&mut hasher);
    Some(Job {
        accounts: vault.entries.clone(),
        logins: vault.logins.clone(),
        passkeys: vault.passkeys.clone(),
        password: Zeroizing::new(settings.backup_password.clone()),
        folder: PathBuf::from(&settings.backup_folder),
        fingerprint: hasher.finish(),
    })
}

fn write(job: &Job) -> Result<(), String> {
    let contents = backup::create(&job.accounts, &job.logins, &job.passkeys, &job.password)?;
    files::write(&job.folder, &contents, &platform::local_date(otp::now_unix() as i64)).map(|_| ())
}

/// Records how a backup went. Returns true when it failed and the one before had not.
fn record(s: &mut State, fingerprint: u64, result: &Result<(), String>) -> bool {
    let failed_before = !s.prefs.backup_error.is_empty();
    s.prefs.backup_last = platform::local_time(otp::now_unix() as i64);
    s.prefs.backup_error = result.as_ref().err().cloned().unwrap_or_default();
    if result.is_ok() {
        s.backup_done = Some(fingerprint);
    }
    let _ = s.prefs.save();
    result.is_err() && !failed_before
}

/// The vault was saved: a backup follows shortly.
pub fn changed(s: &State) {
    if is_on(s) {
        s.backup_due.set(Some(Instant::now() + DELAY));
    }
}

/// After unlocking: catches up if the data is newer than the newest backup
/// (the app was closed, or the folder was away, before one could be written).
pub fn after_unlock(s: &State) {
    let Some(vault) = s.vault.as_ref() else {
        return;
    };
    if !is_on(s) {
        return;
    }
    let modified = |path: &Path| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let newest = std::fs::read_dir(&vault.settings.backup_folder)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(files::is_name))
        .filter_map(|entry| modified(&entry.path()))
        .max();
    let stale = match (modified(&s.vault_path), newest) {
        (Some(data), Some(backup)) => data > backup,
        _ => true,
    };
    if stale {
        s.backup_due.set(Some(Instant::now() + DELAY));
    }
}

/// Starts writing a backup on another thread. `force` writes even if nothing changed.
fn start(ui: &AppWindow, s: &mut State, force: bool) -> bool {
    s.backup_due.set(None);
    let Some(job) = job(s) else {
        return false;
    };
    if !force && s.backup_done == Some(job.fingerprint) {
        return false;
    }
    s.backup_running = true;
    show_status(ui, s);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = write(&job);
        let fingerprint = job.fingerprint;
        drop(job);
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let newly_failed = with_state(|s| {
                s.backup_running = false;
                let newly_failed = record(s, fingerprint, &result);
                show_status(&ui, s);
                newly_failed
            });
            if let Err(e) = result
                && newly_failed
            {
                toast(&ui, true, tr!("Automatic backup failed: {}", e));
            }
        });
    });
    true
}

/// Called a few times per second.
pub fn tick(ui: &AppWindow, s: &mut State) {
    if !s.backup_running && s.backup_due.get().is_some_and(|due| Instant::now() >= due) {
        start(ui, s, false);
    }
}

/// A pending backup is started before the data is locked away.
pub fn before_lock(ui: &AppWindow, s: &mut State) {
    if s.backup_due.get().is_some() && !s.backup_running {
        start(ui, s, false);
    }
}

/// A pending backup is written before the app closes.
pub fn before_quit(s: &mut State) {
    if s.backup_due.take().is_none() {
        return;
    }
    if let Some(job) = job(s)
        && s.backup_done != Some(job.fingerprint)
    {
        let result = write(&job);
        record(s, job.fingerprint, &result);
    }
}

// ------------------------------------------------------------------ dialog

fn show_status(ui: &AppWindow, s: &State) {
    let a = app(ui);
    let on = is_on(s);
    a.set_backup_on(on);
    let folder = match s.vault.as_ref() {
        Some(vault) if on => vault.settings.backup_folder.clone(),
        _ => s.backup_choice.clone(),
    };
    a.set_backup_folder(folder.into());
    let prefs = &s.prefs;
    let failed = !s.backup_running && !prefs.backup_error.is_empty();
    let text = if s.backup_running {
        tr!("Writing the backup…")
    } else if prefs.backup_last.is_empty() {
        tr!("No backup written yet.")
    } else if failed {
        tr!("Last backup failed ({}): {}", prefs.backup_last, prefs.backup_error)
    } else {
        tr!("Last backup: {}", prefs.backup_last)
    };
    a.set_backup_status(text.into());
    a.set_backup_status_error(failed);
}

fn open(ui: &AppWindow) {
    let unlocked = with_state(|s| {
        s.backup_choice.clear();
        show_status(ui, s);
        s.vault.is_some()
    });
    if unlocked {
        app(ui).set_backup_password_shown("".into());
        open_dialog(ui, Dialog::Backup);
    }
}

fn enable(ui: &AppWindow, password: Zeroizing<String>, confirm: &str) {
    if password.chars().count() < backup::MIN_PASSWORD_LEN {
        return report(ui, true, tr!("Use a password with at least {} characters.", backup::MIN_PASSWORD_LEN));
    }
    if *password != confirm {
        return report(ui, true, tr!("The two passwords do not match."));
    }
    let result = with_state(|s| {
        if s.backup_choice.is_empty() {
            return Err(tr!("Choose the folder for the backups first."));
        }
        if !Path::new(&s.backup_choice).is_dir() {
            return Err(tr!("This folder does not exist any more. Choose another one."));
        }
        let folder = std::mem::take(&mut s.backup_choice);
        let Some(vault) = s.vault.as_mut() else {
            return Err(String::new());
        };
        vault.settings.backup_folder = folder;
        vault.settings.backup_password = password.to_string();
        s.prefs.backup_last.clear();
        s.prefs.backup_error.clear();
        save_prefs(ui, s);
        if !save(ui, s) {
            return Err(String::new());
        }
        Ok(start(ui, s, true))
    });
    match result {
        Ok(true) => report(ui, false, tr!("Automatic backup is on.")),
        Ok(false) => {
            with_state(|s| show_status(ui, s));
            report(ui, false, tr!("Automatic backup is on. The first backup is written when you add something."));
        }
        Err(e) if e.is_empty() => {}
        Err(e) => report(ui, true, e),
    }
}

fn disable(ui: &AppWindow) {
    with_state(|s| {
        let Some(vault) = s.vault.as_mut() else {
            return;
        };
        vault.settings.backup_folder.clear();
        vault.settings.backup_password.clear();
        s.backup_due.set(None);
        s.backup_done = None;
        s.prefs.backup_last.clear();
        s.prefs.backup_error.clear();
        save_prefs(ui, s);
        save(ui, s);
        show_status(ui, s);
    });
    app(ui).set_backup_password_shown("".into());
    report(ui, false, tr!("Automatic backup is off. The files already written stay in the folder."));
}

/// Shows the backup password (after the PIN was confirmed).
pub fn reveal(ui: &AppWindow) {
    let password = with_state(|s| {
        show_status(ui, s);
        s.vault.as_ref().map(|v| v.settings.backup_password.clone()).unwrap_or_default()
    });
    open_dialog(ui, Dialog::Backup);
    app(ui).set_backup_password_shown(password.into());
}

pub fn wire(ui: &AppWindow) {
    callback!(ui, on_open_backup, |ui| open(&ui));

    callback!(ui, on_backup_choose_folder, |ui| {
        if let Some(folder) = dialogs::pick_folder(&ui, &tr!("Folder for the automatic backups")) {
            with_state(|s| {
                s.backup_choice = folder.display().to_string();
                show_status(&ui, s);
            });
            app(&ui).set_dialog_error("".into());
        }
    });

    callback!(ui, on_backup_enable, |ui, password, confirm| {
        enable(&ui, Zeroizing::new(password.to_string()), confirm.as_str())
    });

    callback!(ui, on_backup_now, |ui| {
        let (started, running) = with_state(|s| {
            let running = s.backup_running;
            (!running && start(&ui, s, true), running)
        });
        if !started && !running {
            report(&ui, true, tr!("Nothing to back up yet."));
        } else {
            app(&ui).set_dialog_error("".into());
            app(&ui).set_dialog_info("".into());
        }
    });

    callback!(ui, on_backup_disable, |ui| disable(&ui));

    callback!(ui, on_backup_reveal, |ui| transfer::require_pin(&ui, Pending::BackupPassword));
}
