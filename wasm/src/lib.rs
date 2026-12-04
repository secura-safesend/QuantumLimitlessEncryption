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

#[wasm_bindgen]
pub fn encrypt_to_recipient(data: &[u8], public_text: &str) -> Result<Vec<u8>, JsError> {
    let recipient = PublicKey::from_text(public_text).map_err(err)?;
    let mut out = Vec::with_capacity(data.len() + 4096);
    qle::encrypt(&mut &data[..], &mut out, &Lock::Recipients(&[recipient]), None).map_err(err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn encrypt_with_password(data: &[u8], password: &str, iterations: u32) -> Result<Vec<u8>, JsError> {
    let lock = Lock::Password { password: password.as_bytes(), iterations };
    let mut out = Vec::with_capacity(data.len() + 256);
    qle::encrypt(&mut &data[..], &mut out, &lock, None).map_err(err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn decrypt_with_secret(data: &[u8], secret_text: &str) -> Result<Vec<u8>, JsError> {
    let secret = SecretKey::from_text(secret_text).map_err(err)?;
    let mut out = Vec::with_capacity(data.len());
    qle::decrypt(&mut &data[..], &mut out, &Unlock::SecretKey(&secret), None).map_err(err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn decrypt_with_password(data: &[u8], password: &str) -> Result<Vec<u8>, JsError> {
    let mut out = Vec::with_capacity(data.len());
    qle::decrypt(&mut &data[..], &mut out, &Unlock::Password(password.as_bytes()), None).map_err(err)?;
    Ok(out)
}

/// Smallest PBKDF2 iteration count the format allows.
#[wasm_bindgen]
pub fn min_iterations() -> u32 {
    qle::PBKDF2_MIN
}
