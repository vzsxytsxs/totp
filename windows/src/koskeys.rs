//! Reads the backup file of the KOS Keys browser extension, to bring its
//! passkeys here. Every item is encrypted on its own with the master
//! password: PBKDF2-SHA-256 (1,000,000 rounds) and AES-256-GCM.

use std::collections::{BTreeMap, HashMap};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::backup::Contents;
use crate::crypto::EnvelopeError;
use crate::login::Password;
use crate::passkey::Passkey;

const PREFIX: &str = "passkey:";
const ITERATIONS: u32 = 1_000_000;
/// Every salt costs a key derivation; real files have one or two.
const MAX_SALTS: usize = 16;

#[derive(Deserialize)]
struct File {
    #[serde(rename = "kosKeys")]
    items: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Item {
    v: u32,
    s: String,
    iv: String,
    ct: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Secret {
    rp_id: String,
    user_handle: String,
    user_name: String,
    private_key: Password,
    /// Milliseconds.
    created: i64,
}

/// One block of PBKDF2-HMAC-SHA-256, which is all a 32-byte key needs.
fn pbkdf2(password: &str, salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let start = <Hmac<Sha256> as KeyInit>::new_from_slice(password.as_bytes()).expect("HMAC accepts any key length");
    let mac = |parts: &[&[u8]]| -> [u8; 32] {
        let mut mac = start.clone();
        parts.iter().for_each(|part| mac.update(part));
        mac.finalize().into_bytes().into()
    };
    let mut block = mac(&[salt, &1u32.to_be_bytes()]);
    let mut key = Zeroizing::new(block);
    for _ in 1..iterations {
        block = mac(&[&block]);
        key.iter_mut().zip(block).for_each(|(k, b)| *k ^= b);
    }
    key
}

fn read(name: &str, item: &Item, key: &[u8; 32]) -> Option<Passkey> {
    let iv: [u8; 12] = B64URL.decode(&item.iv).ok()?.try_into().ok()?;
    let data = B64URL.decode(&item.ct).ok()?;
    let payload = Payload { msg: &data, aad: name.as_bytes() };
    let plain = Zeroizing::new(Aes256Gcm::new(key.into()).decrypt(&Nonce::from(iv), payload).ok()?);
    let secret: Secret = serde_json::from_slice(&plain).ok()?;
    let passkey = Passkey {
        id: name.strip_prefix(PREFIX)?.to_string(),
        rp_id: secret.rp_id,
        user_handle: secret.user_handle,
        username: secret.user_name,
        display_name: String::new(),
        key: secret.private_key,
        created: secret.created / 1000,
    };
    passkey.validate().ok().map(|()| passkey)
}

/// `None` when the file is not from KOS Keys. Passkeys kept under another
/// master password cannot be read and are counted as invalid.
pub fn open(contents: &[u8], password: &str) -> Option<Result<Contents, EnvelopeError>> {
    let file: File = serde_json::from_slice(contents).ok()?;
    let password = Zeroizing::new(password.nfc().collect::<String>());
    let mut keys: HashMap<String, Zeroizing<[u8; 32]>> = HashMap::new();
    let mut found = Contents::default();
    for (name, item) in file.items.into_iter().filter(|(name, _)| name.starts_with(PREFIX)) {
        let passkey = serde_json::from_value::<Item>(item).ok().filter(|item| item.v == 1).and_then(|item| {
            if !keys.contains_key(&item.s) {
                if keys.len() == MAX_SALTS {
                    return None;
                }
                keys.insert(item.s.clone(), pbkdf2(&password, &B64URL.decode(&item.s).ok()?, ITERATIONS));
            }
            read(&name, &item, &keys[&item.s])
        });
        match passkey {
            Some(passkey) => found.passkeys.push(passkey),
            None => found.invalid += 1,
        }
    }
    Some(if found.passkeys.is_empty() && found.invalid > 0 { Err(EnvelopeError::WrongPassword) } else { Ok(found) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written by the extension's own code: two passkeys under one master
    /// password and one under another.
    const FILE: &[u8] = include_bytes!("../../docs/test-vectors/kos-keys-backup.json");

    #[test]
    fn known_pbkdf2_value() {
        let key = pbkdf2("passwd", b"salt", 1); // RFC 7914, section 11
        assert_eq!(key[..8], [0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f]);
    }

    #[test]
    fn reads_a_real_file() {
        // Typed as "e" + combining accent: the same password.
        let found = crate::backup::open(FILE, "uma frase longa e\u{301} minha").unwrap();
        let mut accounts: Vec<_> = found.passkeys.iter().map(|p| (p.rp_id.as_str(), p.account())).collect();
        accounts.sort();
        assert_eq!(accounts, [("github.com", "bia".to_string()), ("roblox.com", "ana".to_string())]);
        assert_eq!(found.invalid, 1);
        assert!(found.passkeys.iter().all(|p| p.created > 1_700_000_000 && p.created < 10_000_000_000));
    }

    #[test]
    fn wrong_password_and_other_files() {
        assert!(matches!(open(FILE, "errada"), Some(Err(EnvelopeError::WrongPassword))));
        assert!(open(b"{\"format\":\"authenticator-backup\"}", "x").is_none());
        assert!(open(b"not json", "x").is_none());
    }
}
