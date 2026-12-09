//! Language of the app. The texts in the code are English; with Portuguese
//! chosen they are looked up in `lang/pt/LC_MESSAGES/authenticator.po`, the
//! same file the window's texts come from.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

pub const ENGLISH: &str = "en";
pub const PORTUGUESE: &str = "pt";

static PORTUGUESE_ON: AtomicBool = AtomicBool::new(false);

const PO: &str = include_str!("../lang/pt/LC_MESSAGES/authenticator.po");

pub fn set_language(code: &str) {
    PORTUGUESE_ON.store(code == PORTUGUESE, Ordering::Relaxed);
}

pub fn language() -> &'static str {
    if PORTUGUESE_ON.load(Ordering::Relaxed) { PORTUGUESE } else { ENGLISH }
}

fn unquote(line: &str) -> Option<String> {
    let inner = line.trim().strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Reads the `msgid` / `msgstr` pairs of a gettext file (no contexts, no plural forms).
pub fn parse_po(text: &str) -> Vec<(String, String)> {
    enum Part {
        None,
        Id,
        Str,
    }
    let mut pairs = Vec::new();
    let (mut id, mut value, mut part) = (String::new(), String::new(), Part::None);
    for line in text.lines().chain(std::iter::once("msgid \"\"")) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("msgid ") {
            if matches!(part, Part::Str) && !id.is_empty() {
                pairs.push((std::mem::take(&mut id), std::mem::take(&mut value)));
            }
            id = unquote(rest).unwrap_or_default();
            value.clear();
            part = Part::Id;
        } else if let Some(rest) = line.strip_prefix("msgstr ") {
            value = unquote(rest).unwrap_or_default();
            part = Part::Str;
        } else if line.starts_with('"') {
            let more = unquote(line).unwrap_or_default();
            match part {
                Part::Id => id.push_str(&more),
                Part::Str => value.push_str(&more),
                Part::None => {}
            }
        }
    }
    pairs
}

fn table() -> &'static HashMap<String, String> {
    static TABLE: OnceLock<HashMap<String, String>> = OnceLock::new();
    TABLE.get_or_init(|| parse_po(PO).into_iter().filter(|(_, v)| !v.is_empty()).collect())
}

/// The text in the chosen language.
pub fn tr(text: &str) -> String {
    if PORTUGUESE_ON.load(Ordering::Relaxed)
        && let Some(found) = table().get(text)
    {
        return found.clone();
    }
    text.to_string()
}

/// Translates `template` and puts `args` where it has `{}` (in order) or `{0}`, `{1}`….
pub fn format(template: &str, args: &[&dyn Display]) -> String {
    let template = tr(template);
    let mut out = String::with_capacity(template.len() + 16 * args.len());
    let mut next = 0;
    let mut rest = template.as_str();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        let index = match &after[..close] {
            "" => {
                next += 1;
                Some(next - 1)
            }
            digits => digits.parse::<usize>().ok(),
        };
        match index.and_then(|i| args.get(i)) {
            Some(arg) => out.push_str(&arg.to_string()),
            None => out.push_str(&rest[open..open + close + 2]),
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// "1 password" / "3 passwords", in the chosen language.
pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", tr(if n == 1 { one } else { many }))
}

/// The text for one or for several: `count(n, "1 row skipped.", "{} rows skipped.")`.
pub fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 { tr(one) } else { format(many, &[&n]) }
}

/// `tr!("Text")` or `tr!("Text with {} and {}", a, b)`: the text in the chosen language.
#[macro_export]
macro_rules! tr {
    ($text:literal) => {
        $crate::i18n::tr($text)
    };
    ($text:literal, $($arg:expr),+ $(,)?) => {
        $crate::i18n::format($text, &[$(&$arg as &dyn ::std::fmt::Display),+])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_po() {
        let pairs = parse_po(
            "# comment\nmsgid \"\"\nmsgstr \"\"\n\"Language: pt\\n\"\n\nmsgid \"Save\"\nmsgstr \"Salvar\"\n\nmsgid \"Two \"\n\"lines \\\"x\\\"\"\nmsgstr \"\"\n\"Duas\\n\"\n\"linhas\"\n",
        );
        assert_eq!(pairs, [("Save".to_string(), "Salvar".to_string()), ("Two lines \"x\"".to_string(), "Duas\nlinhas".to_string())]);
    }

    #[test]
    fn fills_placeholders() {
        assert_eq!(format("{} of {}", &[&1, &"two"]), "1 of two");
        assert_eq!(format("{1} before {0}", &[&"a", &"b"]), "b before a");
        assert_eq!(format("no args {} here", &[]), "no args {} here");
        assert_eq!(format("brace { alone", &[&1]), "brace { alone");
    }

    /// The string literals that are arguments of the call starting at `rest` (just after its `(`).
    fn literals(rest: &str) -> Vec<String> {
        let (mut found, mut depth, mut chars) = (Vec::new(), 1, rest.chars());
        while let Some(c) = chars.next() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                '"' => {
                    let mut raw = String::from('"');
                    while let Some(c) = chars.next() {
                        raw.push(c);
                        match c {
                            '\\' => raw.extend(chars.next()),
                            '"' => break,
                            _ => {}
                        }
                    }
                    if depth == 1 {
                        found.extend(unquote(&raw));
                    }
                }
                _ => {}
            }
        }
        found
    }

    /// Every English text the app can show: `@tr("…")` in the window, `tr!("…")`,
    /// `count(n, "…", "…")` and `plural(n, "…", "…")` in the code.
    fn texts_of_the_app() -> Vec<String> {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs" || e == "slint") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut paths = Vec::new();
        files(&root.join("src"), &mut paths);
        files(&root.join("ui"), &mut paths);
        let mut texts = Vec::new();
        for path in paths {
            if path.ends_with("i18n.rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            for (call, first_only) in [("tr!(", true), ("@tr(", true), ("count(", false), ("plural(", false)] {
                let mut rest = source.as_str();
                while let Some(at) = rest.find(call) {
                    let word_before = rest[..at].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_');
                    rest = &rest[at + call.len()..];
                    if word_before && !call.starts_with('@') {
                        continue;
                    }
                    let found = literals(rest);
                    if first_only {
                        // Only when the text is the first argument (not `tr!` inside a macro definition).
                        if rest.trim_start().starts_with('"') {
                            texts.extend(found.into_iter().next());
                        }
                    } else {
                        texts.extend(found);
                    }
                }
            }
        }
        texts.sort();
        texts.dedup();
        texts
    }

    #[test]
    fn every_text_of_the_app_is_translated() {
        let table: HashMap<String, String> = parse_po(PO).into_iter().collect();
        let texts = texts_of_the_app();
        assert!(texts.len() > 300, "the texts of the app were not found");
        let missing: Vec<&String> = texts.iter().filter(|text| table.get(*text).is_none_or(|v| v.is_empty())).collect();
        assert!(missing.is_empty(), "no Portuguese text for: {missing:#?}");
        let unused: Vec<&String> = table.keys().filter(|key| !texts.contains(key)).collect();
        assert!(unused.is_empty(), "translations of texts that are gone: {unused:#?}");
    }

    #[test]
    fn every_translation_keeps_its_placeholders() {
        for (id, value) in parse_po(PO) {
            if value.is_empty() {
                continue;
            }
            let count = |s: &str| s.matches('{').count();
            assert_eq!(count(&id), count(&value), "placeholders differ in: {id}");
        }
    }
}
