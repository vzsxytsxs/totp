//! Automatic backup: an encrypted backup file written to a folder the user
//! chose, every time something changes. One file per day; the newest few are
//! kept. File names and rotation are the same as in the Android app.

use crate::tr;
use std::path::{Path, PathBuf};

/// How many daily files are kept.
pub const KEEP: usize = 7;

const PREFIX: &str = "authenticator-auto-backup-";
const SUFFIX: &str = ".json";

/// `date` is an ISO date such as `2026-03-09`.
pub fn file_name(date: &str) -> String {
    format!("{PREFIX}{date}{SUFFIX}")
}

pub fn is_name(name: &str) -> bool {
    let Some(date) = name.strip_prefix(PREFIX).and_then(|rest| rest.strip_suffix(SUFFIX)) else {
        return false;
    };
    let bytes = date.as_bytes();
    bytes.len() == 10 && bytes.iter().enumerate().all(|(i, b)| if i == 4 || i == 7 { *b == b'-' } else { b.is_ascii_digit() })
}

/// The backup files to delete so that only the newest `keep` stay. Other files are never touched.
pub fn expired<'a>(names: impl IntoIterator<Item = &'a str>, keep: usize) -> Vec<String> {
    let mut ours: Vec<&str> = names.into_iter().filter(|n| is_name(n)).collect();
    ours.sort_unstable_by(|a, b| b.cmp(a));
    ours.dedup();
    ours.into_iter().skip(keep).map(str::to_string).collect()
}

/// Writes the backup of `date` into `folder` (replacing an earlier one of the
/// same day) and deletes the oldest backups. Returns the path written.
pub fn write(folder: &Path, contents: &str, date: &str) -> Result<PathBuf, String> {
    if !folder.is_dir() {
        return Err(tr!("the folder {} does not exist", folder.display()));
    }
    let name = file_name(date);
    let path = folder.join(&name);
    let tmp = folder.join(format!("{name}.tmp"));
    std::fs::write(&tmp, contents).and_then(|()| std::fs::rename(&tmp, &path)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })?;
    // Rotation is best effort: a backup that was written is a success.
    if let Ok(dir) = std::fs::read_dir(folder) {
        let names: Vec<String> = dir.flatten().filter_map(|entry| entry.file_name().into_string().ok()).collect();
        for old in expired(names.iter().map(String::as_str), KEEP) {
            let _ = std::fs::remove_file(folder.join(old));
        }
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(file_name("2026-03-09"), "authenticator-auto-backup-2026-03-09.json");
        assert!(is_name("authenticator-auto-backup-2026-03-09.json"));
        assert!(!is_name("authenticator-backup-2026-03-09.json"));
        assert!(!is_name("authenticator-auto-backup-2026-03-09 (1).json"));
        assert!(!is_name("authenticator-auto-backup-2026-3-9.json"));
    }

    #[test]
    fn rotation() {
        let mut names: Vec<String> = (1..=9).map(|d| file_name(&format!("2026-03-0{d}"))).collect();
        names.push("notes.txt".into());
        names.push("authenticator-backup-2020-01-01.json".into());
        names.reverse();
        assert_eq!(
            expired(names.iter().map(String::as_str), KEEP),
            ["authenticator-auto-backup-2026-03-02.json", "authenticator-auto-backup-2026-03-01.json"]
        );
        assert!(expired(names.iter().take(6).map(String::as_str), KEEP).is_empty());
    }

    #[test]
    fn writes_and_rotates() {
        let dir = std::env::temp_dir().join(format!("auth-autobackup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep-me.txt"), "x").unwrap();
        for day in 1..=9 {
            write(&dir, "first", &format!("2026-03-0{day}")).unwrap();
        }
        let path = write(&dir, "second", "2026-03-09").unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "second");
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(left.len(), KEEP + 1);
        assert_eq!(left[0], "authenticator-auto-backup-2026-03-03.json");
        assert_eq!(left[KEEP], "keep-me.txt");
        assert!(write(&dir.join("missing"), "x", "2026-03-09").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
