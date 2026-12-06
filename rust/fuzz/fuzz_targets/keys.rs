//! Arbitrary bytes through every key parser. Anything accepted must encode
//! back to exactly the same bytes or text, and keep its version.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qle::{PublicKey, SecretKey, SigningPublicKey};

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = PublicKey::from_bytes(data) {
        assert_eq!(key.as_bytes(), data);
        assert_eq!(data.len(), key.format().public_key_len());
        assert!(PublicKey::from_text(&key.to_text()).unwrap() == key);
    }
    if let Ok(key) = SigningPublicKey::from_bytes(data) {
        assert_eq!(key.as_bytes(), data);
        assert_eq!(data.len(), key.format().signing_public_key_len());
        assert!(SigningPublicKey::from_text(&key.to_text()).unwrap() == key);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(key) = PublicKey::from_text(text) {
            assert_eq!(key.to_text(), text.trim());
        }
        if let Ok(key) = SigningPublicKey::from_text(text) {
            assert_eq!(key.to_text(), text.trim());
        }
        if let Ok(key) = SecretKey::from_text(text) {
            assert_eq!(key.to_text().as_str(), text.trim());
        }
    }
});
