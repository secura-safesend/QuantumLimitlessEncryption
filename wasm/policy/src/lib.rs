//! The command-line tool's floor for new passwords and its passphrase
//! generator, for the demo website. EXPERIMENTAL AND UNAUDITED.
#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

/// The same source file as the command-line tool's.
#[path = "../../../rust/src/policy.rs"]
#[allow(dead_code)]
mod policy;

/// Why `password` is too weak to set, or undefined if it is strong enough.
#[wasm_bindgen]
pub fn password_weakness(password: &str) -> Option<String> {
    policy::weakness(password)
}

/// A passphrase of `words` random words (5 to 12) from the EFF large wordlist.
#[wasm_bindgen]
pub fn generate_passphrase(words: usize) -> Result<String, JsError> {
    Ok(policy::passphrase(words).map_err(|e| JsError::new(&e))?.to_string())
}

/// The strength of a passphrase of `words` words, in bits.
#[wasm_bindgen]
pub fn passphrase_bits(words: usize) -> f64 {
    policy::passphrase_bits(words)
}
