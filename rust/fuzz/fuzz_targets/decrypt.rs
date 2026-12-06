//! Arbitrary bytes as a file of either version, opened with the test-vector
//! keys through both decryption functions. Must never panic, hang or use
//! unbounded memory. Seed the corpus with ../vectors/*.qle and ../vectors/v2/*.qle.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qle::{Format, SecretKey, SigningPublicKey, Unlock};
use std::sync::OnceLock;

struct Keys {
    secret: [SecretKey; 2],
    senders: [SigningPublicKey; 2],
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let seed = |start: u8| SecretKey::from_seed(&core::array::from_fn(|i| start + i as u8));
        let signer = seed(64);
        Keys { secret: [seed(0), seed(32)], senders: [signer.signing_public_key_for(Format::V1), signer.signing_public_key_for(Format::V2)] }
    })
}

fuzz_target!(|data: &[u8]| {
    let keys = keys();
    let psk: [u8; 32] = core::array::from_fn(|i| 100 + i as u8);
    for key in &keys.secret {
        for psk in [None, Some(&psk[..])] {
            let unlock = Unlock::SecretKey(key);
            let mut out = Vec::new();
            let streamed = qle::decrypt_streaming(&mut &data[..], &mut out, &unlock, psk, None);
            let whole = qle::decrypt(&mut &data[..], &unlock, psk, None);
            // The two must agree, and all-or-nothing must return what streaming wrote.
            match (&streamed, &whole) {
                (Ok(a), Ok(b)) => assert!(a.signer == b.signer && a.format == b.format && out == b.plaintext[..]),
                (Err(_), Err(_)) => {}
                _ => panic!("streaming and all-or-nothing decryption disagree"),
            }
            // Naming a sender only adds a condition: a file that opens still
            // opens exactly when that key signed it. (A file that does not open
            // cannot open with a sender named; that is not run, to save time.)
            if let Ok(opened) = &whole {
                for sender in &keys.senders {
                    let named = qle::decrypt(&mut &data[..], &unlock, psk, Some(sender));
                    assert_eq!(named.is_ok(), opened.signer.as_ref() == Some(sender));
                }
            }
        }
    }
    // Password mode with a password the format forbids: exercises the header
    // parser without running the password hash, which would make fuzzing too slow.
    let _ = qle::decrypt(&mut &data[..], &Unlock::Password(b""), None, None);
});
