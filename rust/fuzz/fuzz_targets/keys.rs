//! Arbitrary bytes through every key parser. Anything accepted must encode
//! back to exactly the same bytes or text.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = qle::PublicKey::from_bytes(data) {
        assert_eq!(key.as_bytes(), data);
        assert!(qle::PublicKey::from_text(&key.to_text()).unwrap() == key);
    }
    if let Ok(key) = qle::SigningPublicKey::from_bytes(data) {
        assert_eq!(key.as_bytes(), data);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(key) = qle::PublicKey::from_text(text) {
            assert_eq!(key.to_text(), text.trim());
        }
        if let Ok(key) = qle::SigningPublicKey::from_text(text) {
            assert_eq!(key.to_text(), text.trim());
        }
        if let Ok(key) = qle::SecretKey::from_text(text) {
            assert_eq!(key.to_text().as_str(), text.trim());
        }
    }
});
