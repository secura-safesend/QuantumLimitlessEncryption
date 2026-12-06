//! WebAssembly bindings for the QLE demo website. EXPERIMENTAL AND UNAUDITED.
#![forbid(unsafe_code)]

use qle::{Format, Lock, PasswordKdf, PublicKey, SecretKey, Unlock};
use wasm_bindgen::prelude::*;

/// Argon2id for passwords set on the website: the format's minimum memory, so
/// that a phone's browser can run it on one thread, with the default passes.
/// The command-line tool uses 1024 MiB. Files of either setting open here if
/// the browser can give the memory they need.
const WEB_MEMORY_MIB: u32 = qle::ARGON2_MEMORY_MIN_MIB;
const WEB_PASSES: u32 = qle::ARGON2_PASSES_DEFAULT;

fn err(e: qle::Error) -> JsError {
    JsError::new(&e.to_string())
}

/// Generate a key pair. Returns `[secret_text, public_text]`; the public key is
/// a version 2 key.
#[wasm_bindgen]
pub fn generate_keypair() -> Result<Vec<String>, JsError> {
    let secret = SecretKey::generate().map_err(err)?;
    Ok(vec![secret.to_text().to_string(), secret.public_key().to_text()])
}

/// The version 2 public key text for a secret key text.
#[wasm_bindgen]
pub fn public_from_secret(secret_text: &str) -> Result<String, JsError> {
    Ok(SecretKey::from_text(secret_text).map_err(err)?.public_key().to_text())
}

/// `[signing_public_text, fingerprint]` of the version 2 signing key for a secret key text.
#[wasm_bindgen]
pub fn signing_public_from_secret(secret_text: &str) -> Result<Vec<String>, JsError> {
    let key = SecretKey::from_text(secret_text).map_err(err)?.signing_public_key();
    Ok(vec![key.to_text(), key.fingerprint()])
}

/// The fingerprints of a secret key's signing keys, `[version 1, version 2]`, so
/// that the page recognises the user's own signature on a file of either version.
#[wasm_bindgen]
pub fn signing_fingerprints_from_secret(secret_text: &str) -> Result<Vec<String>, JsError> {
    let secret = SecretKey::from_text(secret_text).map_err(err)?;
    Ok([Format::V1, Format::V2].map(|format| secret.signing_public_key_for(format).fingerprint()).to_vec())
}

fn seal(data: &[u8], lock: &Lock, signer_secret_text: Option<String>) -> Result<Vec<u8>, JsError> {
    let mut out = Vec::with_capacity(data.len() + 32768);
    match signer_secret_text {
        Some(text) => {
            let signer = SecretKey::from_text(&text).map_err(err)?;
            qle::encrypt_signed(&mut &data[..], &mut out, lock, None, &signer).map_err(err)?
        }
        None => qle::encrypt(&mut &data[..], &mut out, lock, None).map_err(err)?,
    }
    Ok(out)
}

/// Encrypt to one public key. The key's version (`QLE1PUB_` or `QLE2PUB_`) sets
/// the file's. If `signer_secret_text` is given, the file is signed.
#[wasm_bindgen]
pub fn encrypt_to_recipient(data: &[u8], public_text: &str, signer_secret_text: Option<String>) -> Result<Vec<u8>, JsError> {
    let recipient = PublicKey::from_text(public_text).map_err(err)?;
    seal(data, &Lock::Recipients(&[recipient]), signer_secret_text)
}

/// Encrypt with a password, as a version 2 file (Argon2id, 256 MiB). This does
/// not judge the password: the website first checks it with the policy module
/// (`wasm/policy`), which applies the command-line tool's floor.
#[wasm_bindgen]
pub fn encrypt_with_password(data: &[u8], password: &str) -> Result<Vec<u8>, JsError> {
    let kdf = PasswordKdf::Argon2id { memory_mib: WEB_MEMORY_MIB, passes: WEB_PASSES };
    seal(data, &Lock::Password { password: password.as_bytes(), kdf }, None)
}

/// A decrypted file. `signer` is the fingerprint of the key that signed it, if
/// any; `version` is the file's format version.
#[wasm_bindgen(getter_with_clone)]
pub struct Opened {
    pub data: Vec<u8>,
    pub signer: Option<String>,
    pub version: u8,
}

/// All or nothing: no plaintext is returned unless the whole file verifies.
fn open(data: &[u8], unlock: &Unlock) -> Result<Opened, JsError> {
    let opened = qle::decrypt(&mut &data[..], unlock, None, None).map_err(err)?;
    Ok(Opened { data: opened.plaintext.to_vec(), signer: opened.signer.map(|key| key.fingerprint()), version: opened.format.number() })
}

#[wasm_bindgen]
pub fn decrypt_with_secret(data: &[u8], secret_text: &str) -> Result<Opened, JsError> {
    open(data, &Unlock::SecretKey(&SecretKey::from_text(secret_text).map_err(err)?))
}

#[wasm_bindgen]
pub fn decrypt_with_password(data: &[u8], password: &str) -> Result<Opened, JsError> {
    open(data, &Unlock::Password(password.as_bytes()))
}
