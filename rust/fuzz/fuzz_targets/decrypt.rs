//! Arbitrary bytes as a file, opened with the test-vector keys. Must never
//! panic, hang or use unbounded memory. Seed the corpus with ../vectors/*.qle.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn keys() -> &'static [qle::SecretKey; 2] {
    static KEYS: OnceLock<[qle::SecretKey; 2]> = OnceLock::new();
    KEYS.get_or_init(|| {
        let seed = |start: u8| qle::SecretKey::from_seed(&core::array::from_fn(|i| start + i as u8));
        [seed(0), seed(32)]
    })
}

fuzz_target!(|data: &[u8]| {
    let psk: [u8; 32] = core::array::from_fn(|i| 100 + i as u8);
    for key in keys() {
        for psk in [None, Some(&psk[..])] {
            let mut out = Vec::new();
            let _ = qle::decrypt_verified(&mut &data[..], &mut out, &qle::Unlock::SecretKey(key), psk, None);
        }
    }
    // Password mode with a password the format forbids: exercises the header
    // parser without running PBKDF2, which would make fuzzing too slow.
    let mut out = Vec::new();
    let _ = qle::decrypt(&mut &data[..], &mut out, &qle::Unlock::Password(b""), None);
});
