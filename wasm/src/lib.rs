//! WebAssembly bindings for the QLE demo website. EXPERIMENTAL AND UNAUDITED.
#![forbid(unsafe_code)]

use qle::{Lock, PublicKey, SecretKey, Unlock};
use wasm_bindgen::prelude::*;

fn err(e: qle::Error) -> JsError {
    JsError::new(&e.to_string())
}

/// Generate a key pair. Returns `[secret_text, public_text]`.
#[wasm_bindgen]
pub fn generate_keypair() -> Result<Vec<String>, JsError> {
    let secret = SecretKey::generate().map_err(err)?;
    Ok(vec![secret.to_text().to_string(), secret.public_key().to_text()])
}

/// The public key text for a secret key text.
#[wasm_bindgen]
pub fn public_from_secret(secret_text: &str) -> Result<String, JsError> {
    Ok(SecretKey::from_text(secret_text).map_err(err)?.public_key().to_text())
}

/// `[signing_public_text, fingerprint]` for a secret key text.
#[wasm_bindgen]
pub fn signing_public_from_secret(secret_text: &str) -> Result<Vec<String>, JsError> {
    let key = SecretKey::from_text(secret_text).map_err(err)?.signing_public_key();
    Ok(vec![key.to_text(), key.fingerprint()])
}

fn seal(data: &[u8], lock: &Lock, signer_secret_text: Option<String>) -> Result<Vec<u8>, JsError> {
    let mut out = Vec::with_capacity(data.len() + 16384);
    match signer_secret_text {
        Some(text) => {
            let signer = SecretKey::from_text(&text).map_err(err)?;
            qle::encrypt_signed(&mut &data[..], &mut out, lock, None, &signer).map_err(err)?
        }
        None => qle::encrypt(&mut &data[..], &mut out, lock, None).map_err(err)?,
    }
    Ok(out)
}

/// Encrypt to one public key. If `signer_secret_text` is given, the file is signed.
#[wasm_bindgen]
pub fn encrypt_to_recipient(data: &[u8], public_text: &str, signer_secret_text: Option<String>) -> Result<Vec<u8>, JsError> {
    let recipient = PublicKey::from_text(public_text).map_err(err)?;
    seal(data, &Lock::Recipients(&[recipient]), signer_secret_text)
}

#[wasm_bindgen]
pub fn encrypt_with_password(data: &[u8], password: &str, iterations: f64) -> Result<Vec<u8>, JsError> {
    // JavaScript numbers are floats: refuse anything that is not a whole number
    // in range, instead of letting it wrap around.
    if iterations.fract() != 0.0 || !(qle::PBKDF2_MIN as f64..=qle::PBKDF2_MAX as f64).contains(&iterations) {
        return Err(JsError::new("iteration count out of range"));
    }
    seal(data, &Lock::Password { password: password.as_bytes(), iterations: iterations as u32 }, None)
}

/// A decrypted file. `signer` is the fingerprint of the key that signed it, if any.
#[wasm_bindgen(getter_with_clone)]
pub struct Opened {
    pub data: Vec<u8>,
    pub signer: Option<String>,
}

fn open(data: &[u8], unlock: &Unlock) -> Result<Opened, JsError> {
    let mut out = Vec::with_capacity(data.len());
    let signer = qle::decrypt_verified(&mut &data[..], &mut out, unlock, None, None).map_err(err)?;
    Ok(Opened { data: out, signer: signer.map(|key| key.fingerprint()) })
}

#[wasm_bindgen]
pub fn decrypt_with_secret(data: &[u8], secret_text: &str) -> Result<Opened, JsError> {
    open(data, &Unlock::SecretKey(&SecretKey::from_text(secret_text).map_err(err)?))
}

#[wasm_bindgen]
pub fn decrypt_with_password(data: &[u8], password: &str) -> Result<Opened, JsError> {
    open(data, &Unlock::Password(password.as_bytes()))
}

/// Smallest PBKDF2 iteration count the format allows.
#[wasm_bindgen]
pub fn min_iterations() -> u32 {
    qle::PBKDF2_MIN
}
