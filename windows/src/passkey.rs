//! Passkeys (WebAuthn): creating one and signing in with it. The browser
//! hands the website's request to the extension, which passes it on; the
//! private key is made here, stays in the vault and never leaves the app.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto;
use crate::login::{Password, Site};
use crate::tr;

/// ECDSA with P-256 and SHA-256, the algorithm every website accepts.
const ES256: i64 = -7;
/// User present, user verified (the PIN), may be backed up, is backed up.
const FLAGS: u8 = 0x01 | 0x04 | 0x08 | 0x10;
const HAS_CREDENTIAL: u8 = 0x40;
/// Model id (AAGUID) of this app, faf492f4-0b3e-43d2-a75f-b2946e13565f. With zeros, websites
/// guess a name: Google calls the passkey "iCloud Keychain".
const MODEL_ID: [u8; 16] = 0xfaf492f40b3e43d2a75fb2946e13565f_u128.to_be_bytes();
/// DER header of a P-256 public key; the 65-byte point follows.
const SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// A saved passkey. Also the JSON shape used in backups (`passkeys`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Passkey {
    /// Credential id, base64url.
    pub id: String,
    /// The website it belongs to ("github.com").
    pub rp_id: String,
    /// The website's own id of the account, base64url.
    pub user_handle: String,
    pub username: String,
    pub display_name: String,
    /// Private key: PKCS#8, base64url.
    pub key: Password,
    /// Unix seconds.
    pub created: i64,
}

impl Passkey {
    fn signing_key(&self) -> Option<SigningKey> {
        let der = Zeroizing::new(B64URL.decode(self.key.as_str()).ok()?);
        SigningKey::from_pkcs8_der(&der).ok()
    }

    pub fn validate(&self) -> Result<(), String> {
        let id_ok = B64URL.decode(&self.id).is_ok_and(|id| (16..=1023).contains(&id.len()));
        let long = [&self.rp_id, &self.user_handle, &self.username, &self.display_name].iter().any(|s| s.len() > 1024);
        if !id_ok || long || self.rp_id.is_empty() || self.signing_key().is_none() {
            return Err(tr!("This passkey is damaged"));
        }
        Ok(())
    }

    /// The account name to show.
    pub fn account(&self) -> String {
        [&self.username, &self.display_name].into_iter().find(|s| !s.is_empty()).unwrap_or(&self.rp_id).clone()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Named {
    pub id: String,
    pub name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Param {
    alg: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Origin {
    origin: String,
    #[serde(rename = "sameOriginWithAncestors")]
    same_origin: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Extensions {
    #[serde(rename = "remoteDesktopClientOverride")]
    client: Origin,
    #[serde(rename = "credProps")]
    cred_props: bool,
}

/// The website's request, as the browser describes it (WebAuthn's JSON form).
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Options {
    pub rp: Named,
    rp_id: String,
    pub user: Named,
    challenge: String,
    pub_key_cred_params: Vec<Param>,
    exclude_credentials: Vec<Named>,
    allow_credentials: Vec<Named>,
    extensions: Extensions,
}

impl Options {
    pub fn parse(value: &Value) -> Option<Options> {
        let options = Options::deserialize(value).ok()?;
        (!options.challenge.is_empty() && origin_may_use(&options.extensions.client.origin, options.site()))
            .then_some(options)
    }

    /// The website the passkey is for.
    pub fn site(&self) -> &str {
        if self.rp.id.is_empty() { &self.rp_id } else { &self.rp.id }
    }

    pub fn supported(&self) -> bool {
        self.pub_key_cred_params.is_empty() || self.pub_key_cred_params.iter().any(|p| p.alg == ES256)
    }

    /// The website says one of these passkeys is already on the account.
    pub fn already_has(&self, passkeys: &[Passkey]) -> bool {
        passkeys.iter().any(|p| p.rp_id == self.site() && self.exclude_credentials.iter().any(|c| c.id == p.id))
    }

    /// There are passkeys of this website here, but it asked for other ones.
    pub fn wants_another(&self, passkeys: &[Passkey]) -> bool {
        self.matching(passkeys).is_empty() && passkeys.iter().any(|p| p.rp_id == self.site())
    }

    /// The passkeys that can answer this sign-in.
    pub fn matching<'a>(&self, passkeys: &'a [Passkey]) -> Vec<&'a Passkey> {
        passkeys
            .iter()
            .filter(|p| p.rp_id == self.site())
            .filter(|p| self.allow_credentials.is_empty() || self.allow_credentials.iter().any(|c| c.id == p.id))
            .collect()
    }

    fn client_data(&self, kind: &str) -> Vec<u8> {
        // The order of the fields is fixed by the standard.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct ClientData<'a> {
            r#type: &'a str,
            challenge: &'a str,
            origin: &'a str,
            cross_origin: bool,
        }
        let client = &self.extensions.client;
        serde_json::to_vec(&ClientData {
            r#type: kind,
            challenge: &self.challenge,
            origin: &client.origin,
            cross_origin: !client.same_origin,
        })
        .expect("serializable")
    }
}

/// The browser checked this already; checked again so that a passkey can
/// never be used on a look-alike website.
fn origin_may_use(origin: &str, rp_id: &str) -> bool {
    let Some(site) = Site::parse(origin) else { return false };
    let local = site.host == "localhost" || site.host.ends_with(".localhost");
    if site.scheme != "https" && !(site.scheme == "http" && local) {
        return false;
    }
    if site.host == rp_id {
        return true;
    }
    rp_id.contains('.') && !site.is_ip_or_local() && site.host.strip_suffix(rp_id).is_some_and(|sub| sub.ends_with('.'))
}

/// Hash of the website, flags and a counter that stays 0 (passkeys that are backed up have none).
fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend([0; 4]);
    data
}

fn answer(id: &str, response: Value, extensions: Value) -> Value {
    json!({
        "id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
        "response": response, "clientExtensionResults": extensions,
    })
}

fn shorten(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Makes a new passkey and the answer for the website.
pub fn create(options: &Options, now: i64) -> Option<(Passkey, Value)> {
    let key = loop {
        // Practically every 32 random bytes are a valid key.
        let bytes = Zeroizing::new(crypto::random::<32>());
        if let Ok(key) = SigningKey::from_slice(&bytes[..]) {
            break key;
        }
    };
    let id: [u8; 16] = crypto::random();
    let point = key.verifying_key().to_sec1_point(false);
    let point = point.as_bytes(); // 04 || x || y

    let mut auth = authenticator_data(options.site(), FLAGS | HAS_CREDENTIAL);
    auth.extend(MODEL_ID);
    auth.extend((id.len() as u16).to_be_bytes());
    auth.extend(id);
    // COSE key {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    auth.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32]);
    auth.extend(&point[1..33]);
    auth.extend([0x22, 0x58, 32]);
    auth.extend(&point[33..]);

    // CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}
    let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
    attestation.push(auth.len() as u8);
    attestation.extend(&auth);

    let passkey = Passkey {
        id: B64URL.encode(id),
        rp_id: options.site().to_string(),
        user_handle: options.user.id.clone(),
        username: shorten(&options.user.name),
        display_name: shorten(&options.user.display_name),
        key: Password::new(B64URL.encode(key.to_pkcs8_der().ok()?.as_bytes())),
        created: now,
    };
    passkey.validate().ok()?;
    let response = json!({
        "clientDataJSON": B64URL.encode(options.client_data("webauthn.create")),
        "attestationObject": B64URL.encode(attestation),
        "authenticatorData": B64URL.encode(auth),
        "publicKey": B64URL.encode([&SPKI_HEADER[..], point].concat()),
        "publicKeyAlgorithm": ES256,
        "transports": ["internal"],
    });
    let extensions = if options.extensions.cred_props { json!({ "credProps": { "rk": true } }) } else { json!({}) };
    let answer = answer(&passkey.id, response, extensions);
    Some((passkey, answer))
}

/// Signs the website's challenge.
pub fn sign_in(passkey: &Passkey, options: &Options) -> Option<Value> {
    if passkey.rp_id != options.site() {
        return None;
    }
    let client = options.client_data("webauthn.get");
    let auth = authenticator_data(&passkey.rp_id, FLAGS);
    let signature: Signature = passkey.signing_key()?.sign(&[&auth[..], &Sha256::digest(&client)[..]].concat());
    let response = json!({
        "clientDataJSON": B64URL.encode(client),
        "authenticatorData": B64URL.encode(auth),
        "signature": B64URL.encode(signature.to_der().as_bytes()),
        "userHandle": passkey.user_handle,
    });
    Some(answer(&passkey.id, response, json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{VerifyingKey, signature::Verifier};

    fn options(origin: &str, rp_id: &str) -> Value {
        json!({
            "rp": { "id": rp_id, "name": "Site" }, "user": { "id": "dXNlcg", "name": "ana", "displayName": "Ana" },
            "challenge": "Y2hhbGxlbmdl", "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "extensions": { "credProps": true, "remoteDesktopClientOverride": { "origin": origin, "sameOriginWithAncestors": true } },
        })
    }

    fn bytes(value: &Value) -> Vec<u8> {
        B64URL.decode(value.as_str().unwrap()).unwrap()
    }

    #[test]
    fn the_website_can_verify_a_sign_in() {
        let create_options = Options::parse(&options("https://www.example.com", "example.com")).unwrap();
        let (passkey, created) = create(&create_options, 5).unwrap();
        assert_eq!((passkey.account().as_str(), passkey.created), ("ana", 5));
        let request = json!({
            "rpId": "example.com", "challenge": "bG9naW4", "allowCredentials": [{ "type": "public-key", "id": passkey.id }],
            "extensions": { "remoteDesktopClientOverride": { "origin": "https://example.com", "sameOriginWithAncestors": true } },
        });
        let request = Options::parse(&request).unwrap();
        assert_eq!(request.matching(std::slice::from_ref(&passkey)), [&passkey]);
        let signed = sign_in(&passkey, &request).unwrap();

        let client = bytes(&signed["response"]["clientDataJSON"]);
        assert_eq!(
            client,
            br#"{"type":"webauthn.get","challenge":"bG9naW4","origin":"https://example.com","crossOrigin":false}"#
        );
        let auth = bytes(&signed["response"]["authenticatorData"]);
        assert_eq!(auth[..32], Sha256::digest(b"example.com")[..]);
        let public = bytes(&created["response"]["publicKey"]);
        let public = VerifyingKey::from_sec1_bytes(&public[SPKI_HEADER.len()..]).unwrap();
        let signature = Signature::from_der(&bytes(&signed["response"]["signature"])).unwrap();
        let mut data = [&auth[..], &Sha256::digest(&client)[..]].concat();
        assert!(public.verify(&data, &signature).is_ok());
        data[0] ^= 1;
        assert!(public.verify(&data, &signature).is_err());
    }

    #[test]
    fn only_the_right_website() {
        let ok = |origin, rp| Options::parse(&options(origin, rp)).is_some();
        assert!(ok("https://example.com", "example.com"));
        assert!(ok("https://login.example.com:8443", "example.com"));
        assert!(ok("http://localhost:8765", "localhost"));
        assert!(!ok("https://myexample.com", "example.com"));
        assert!(!ok("https://example.com.evil.net", "example.com"));
        assert!(!ok("http://example.com", "example.com"));
        assert!(!ok("https://example.com", "com"));
        assert!(!ok("https://example.com", "login.example.com"));
        assert!(!ok("https://example.com", ""));
        assert!(!ok("", "example.com"));
    }

    #[test]
    fn matching_and_excluding() {
        let create_options = Options::parse(&options("https://a.com", "a.com")).unwrap();
        let (one, _) = create(&create_options, 1).unwrap();
        let (two, _) = create(&create_options, 1).unwrap();
        let other = Passkey { rp_id: "b.com".into(), ..one.clone() };
        let all = [one.clone(), two.clone(), other];
        assert_eq!(create_options.matching(&all).len(), 2, "no list from the website: all of its passkeys");
        assert!(!create_options.already_has(&all));
        let mut value = options("https://a.com", "a.com");
        value["excludeCredentials"] = json!([{ "type": "public-key", "id": two.id }]);
        assert!(Options::parse(&value).unwrap().already_has(&all));
        assert!(!create_options.wants_another(&all));
        value["allowCredentials"] = json!([{ "type": "public-key", "id": "c29tZSBvdGhlciBvbmU" }]);
        assert!(Options::parse(&value).unwrap().wants_another(&all));
        value["pubKeyCredParams"] = json!([{ "type": "public-key", "alg": -257 }]);
        assert!(!Options::parse(&value).unwrap().supported());
        assert!(Passkey { key: Password::new("AAAA"), ..one }.validate().is_err());
    }
}
