//! Checks the library against every file in ../vectors, and round-trips.

use qle::{Lock, PublicKey, SecretKey, SigningPublicKey, Unlock};
use sha2::{Digest, Sha256};

fn vectors_dir() -> String {
    format!("{}/../vectors", env!("CARGO_MANIFEST_DIR"))
}

fn seed(hex_seed: &str) -> SecretKey {
    SecretKey::from_seed(&hex::decode(hex_seed).unwrap().try_into().unwrap())
}

#[test]
fn all_vectors() {
    let dir = vectors_dir();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{dir}/manifest.json")).unwrap()).unwrap();
    let mut checked = 0;
    for (seed_hex, key) in manifest["keys"].as_object().unwrap() {
        let sk = seed(seed_hex);
        assert_eq!(hex::encode(sk.public_key().as_bytes()), key["public_key"].as_str().unwrap());
        assert_eq!(sk.public_key().to_text(), key["public_key_text"].as_str().unwrap());
        assert_eq!(sk.public_key().fingerprint(), key["fingerprint"].as_str().unwrap());
        assert_eq!(sk.to_text().as_str(), key["secret_key_text"].as_str().unwrap());
        let parsed = SecretKey::from_text(key["secret_key_text"].as_str().unwrap()).unwrap();
        assert!(parsed.public_key() == PublicKey::from_text(key["public_key_text"].as_str().unwrap()).unwrap());
        checked += 1;
    }
    for (seed_hex, key) in manifest["signing_keys"].as_object().unwrap() {
        let public = seed(seed_hex).signing_public_key();
        assert_eq!(hex::encode(public.as_bytes()), key["public_key"].as_str().unwrap());
        assert_eq!(public.to_text(), key["public_key_text"].as_str().unwrap());
        assert_eq!(public.fingerprint(), key["fingerprint"].as_str().unwrap());
        assert!(SigningPublicKey::from_text(key["public_key_text"].as_str().unwrap()).unwrap() == public);
        checked += 1;
    }
    for item in manifest["public_keys"].as_array().unwrap() {
        let bytes = hex::decode(item["public_key"].as_str().unwrap()).unwrap();
        assert_eq!(PublicKey::from_bytes(&bytes).is_ok(), item["valid"].as_bool().unwrap(), "public key: {}", item["note"]);
        checked += 1;
    }
    for item in manifest["key_texts"].as_array().unwrap() {
        let text = item["text"].as_str().unwrap();
        // The text is passed on untouched: surrounding characters are part of the test.
        let ok = if text.contains("QLE1SEC_") {
            SecretKey::from_text(text).is_ok()
        } else if text.contains("QLE1SIG_") {
            SigningPublicKey::from_text(text).is_ok()
        } else {
            PublicKey::from_text(text).is_ok()
        };
        assert_eq!(ok, item["valid"].as_bool().unwrap(), "key text: {}", item["note"]);
        checked += 1;
    }
    for case in manifest["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let data = std::fs::read(format!("{dir}/{}", case["file"].as_str().unwrap())).unwrap();
        let sk = case["seed"].as_str().map(seed);
        let password = case["password"].as_str().map(|s| s.as_bytes().to_vec());
        let psk = case["psk"].as_str().map(|s| hex::decode(s).unwrap());
        let unlock = match (&sk, &password) {
            (Some(sk), _) => Unlock::SecretKey(sk),
            (None, Some(p)) => Unlock::Password(p),
            _ => panic!("{name}: no credential"),
        };
        let mut plain = Vec::new();
        let signer = |field: &str| case[field].as_str().map(|s| seed(s).signing_public_key());
        let expected = signer("expect_sender");
        let result = qle::decrypt_verified(&mut &data[..], &mut plain, &unlock, psk.as_deref(), expected.as_ref());
        if case["valid"].as_bool().unwrap() {
            let signed_by = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(signed_by == signer("signed_by"), "{name}: wrong signer reported");
            assert_eq!(plain.len() as u64, case["plaintext_len"].as_u64().unwrap(), "{name}");
            assert_eq!(hex::encode(Sha256::digest(&plain)), case["plaintext_sha256"].as_str().unwrap(), "{name}");
        } else {
            assert!(matches!(result, Err(qle::Error::DecryptionFailed)), "{name} must be rejected");
        }
        checked += 1;
    }
    assert_eq!(checked, 97);
}

#[test]
fn round_trips() {
    let a = SecretKey::generate().unwrap();
    let b = SecretKey::generate().unwrap();
    let psk = [7u8; 32];
    for len in [0usize, 1, 65535, 65536, 65537, 131072, 200_000] {
        let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        for psk in [None, Some(&psk[..])] {
            let mut file = Vec::new();
            let recipients = [a.public_key(), b.public_key()];
            qle::encrypt(&mut &msg[..], &mut file, &Lock::Recipients(&recipients), psk).unwrap();
            let chunks = std::cmp::max(1, len.div_ceil(65536));
            assert_eq!(file.len(), 8 + 2 * 1713 + 48 + len + 16 * chunks);
            for sk in [&a, &b] {
                let mut plain = Vec::new();
                qle::decrypt(&mut &file[..], &mut plain, &Unlock::SecretKey(sk), psk).unwrap();
                assert_eq!(plain, msg);
            }
        }
    }
    let mut file = Vec::new();
    let lock = Lock::Password { password: b"hunter2 but longer", iterations: qle::PBKDF2_MIN };
    qle::encrypt(&mut &b"secret"[..], &mut file, &lock, None).unwrap();
    let mut plain = Vec::new();
    qle::decrypt(&mut &file[..], &mut plain, &Unlock::Password(b"hunter2 but longer"), None).unwrap();
    assert_eq!(plain, b"secret");
    let mut sink = Vec::new();
    assert!(qle::decrypt(&mut &file[..], &mut sink, &Unlock::Password(b"wrong"), None).is_err());
    assert!(qle::decrypt(&mut &file[..], &mut sink, &Unlock::SecretKey(&a), None).is_err());
}

#[test]
fn rejects_bad_inputs() {
    let a = SecretKey::generate().unwrap();
    let mut out = Vec::new();
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[]), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[a.public_key()]), Some(&[0u8; 31])).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Password { password: b"x", iterations: 1000 }, None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Password { password: b"", iterations: 600_000 }, None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Password { password: b"zero\0inside", iterations: 600_000 }, None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Password { password: &[b'x'; 129], iterations: 600_000 }, None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[a.public_key()]), Some(&[0u8; 33])).is_err());
    let mut bytes = a.public_key().as_bytes().to_vec();
    bytes[0] = 0x02;
    assert!(PublicKey::from_bytes(&bytes).is_err());
    bytes[0] = 0x04;
    bytes[50] ^= 1; // no longer on the curve
    assert!(PublicKey::from_bytes(&bytes).is_err());
    assert!(PublicKey::from_bytes(&bytes[..100]).is_err());
}
