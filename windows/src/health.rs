//! Finds weak and reused passwords. Everything is computed on this PC.
//!
//! Same rules as the Android app (`PasswordHealth.kt`), checked by the shared
//! vectors in `docs/test-vectors/logins.json`.

use std::collections::HashMap;

use crate::login::{Login, Site};

/// Problems of one password, reported in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issue {
    /// The same password is used by another login.
    Reused,
    /// Fewer than 8 characters.
    Short,
    /// A very common password, one repeated character or a run like 12345678.
    Common,
    /// Fewer than 12 characters of a single kind (only digits, only small letters...).
    Simple,
    /// Contains the user name or the name of the website.
    Name,
}

impl Issue {
    pub fn code(self) -> &'static str {
        match self {
            Issue::Reused => "reused",
            Issue::Short => "short",
            Issue::Common => "common",
            Issue::Simple => "simple",
            Issue::Name => "name",
        }
    }
}

pub const MIN_LENGTH: usize = 8;
pub const SIMPLE_BELOW: usize = 12;

const COMMON: &[&str] = &[
    "123456", "123456789", "12345678", "12345", "1234567", "1234567890", "111111", "000000", "123123", "654321",
    "666666", "121212", "112233", "password", "passw0rd", "p@ssw0rd", "qwerty", "qwertyuiop", "1q2w3e4r", "1q2w3e",
    "1qaz2wsx", "asdfghjkl", "asdfgh", "zxcvbnm", "abc123", "abcd1234", "iloveyou", "admin", "administrator", "root",
    "letmein", "welcome", "monkey", "dragon", "master", "login", "princess", "sunshine", "football", "baseball",
    "superman", "batman", "trustno1", "shadow", "michael", "jordan", "hunter", "test", "teste", "guest", "changeme",
    "default", "secret", "senha", "mudar", "brasil", "flamengo", "corinthians", "palmeiras", "starwars", "pokemon",
    "computer", "internet", "whatever", "freedom", "google", "facebook", "minecraft", "roblox",
];

fn is_common(password: &str) -> bool {
    let lower = password.to_lowercase();
    if COMMON.contains(&lower.as_str()) {
        return true;
    }
    let stem = lower.trim_end_matches(|c: char| c.is_ascii_digit());
    if !stem.is_empty() && COMMON.contains(&stem) {
        return true;
    }
    let points: Vec<i64> = password.chars().map(|c| c as i64).collect();
    if points.len() < 3 {
        return false;
    }
    if points.iter().all(|&p| p == points[0]) {
        return true;
    }
    let step = points[1] - points[0];
    (step == 1 || step == -1) && points.windows(2).all(|w| w[1] - w[0] == step)
}

fn classes(password: &str) -> usize {
    let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
    for c in password.chars() {
        if c.is_ascii_digit() {
            digit = true;
        } else if c.is_lowercase() {
            lower = true;
        } else if c.is_uppercase() {
            upper = true;
        } else {
            other = true;
        }
    }
    [lower, upper, digit, other].iter().filter(|&&x| x).count()
}

fn names(login: &Login) -> Vec<String> {
    let user = login.username.split('@').next().unwrap_or("").to_lowercase();
    let host = Site::parse(&login.url).filter(|s| !s.is_ip_or_local()).map(|s| s.host).unwrap_or_default();
    std::iter::once(user)
        .chain(host.split('.').map(str::to_string))
        .filter(|name| name.chars().count() >= 4 && name != "www")
        .collect()
}

/// Problems of one login's password; `uses` is how many logins have it.
pub fn issues(login: &Login, uses: usize) -> Vec<Issue> {
    let password = login.password.as_str();
    if password.is_empty() {
        return Vec::new();
    }
    let length = password.chars().count();
    let short = length < MIN_LENGTH;
    let common = is_common(password);
    let lower = password.to_lowercase();
    let mut found = Vec::new();
    if uses > 1 {
        found.push(Issue::Reused);
    }
    if short {
        found.push(Issue::Short);
    }
    if common {
        found.push(Issue::Common);
    }
    if !short && !common && length < SIMPLE_BELOW && classes(password) == 1 {
        found.push(Issue::Simple);
    }
    if names(login).iter().any(|name| lower.contains(name.as_str())) {
        found.push(Issue::Name);
    }
    found
}

/// Index (into `logins`) and problems of every login that has one.
pub fn analyze(logins: &[Login]) -> Vec<(usize, Vec<Issue>)> {
    let mut uses: HashMap<&str, usize> = HashMap::new();
    for login in logins.iter().filter(|l| !l.password.is_empty()) {
        *uses.entry(login.password.as_str()).or_default() += 1;
    }
    logins
        .iter()
        .enumerate()
        .filter_map(|(i, login)| {
            let found = issues(login, uses.get(login.password.as_str()).copied().unwrap_or(0));
            (!found.is_empty()).then_some((i, found))
        })
        .collect()
}
