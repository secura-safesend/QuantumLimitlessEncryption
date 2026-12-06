//! Checks the library against every file in ../vectors (version 1) and
//! ../vectors/v2 (version 2), and round-trips.

use qle::{Format, Lock, PasswordKdf, PublicKey, SecretKey, SigningPublicKey, Unlock};
use sha2::{Digest, Sha256};

fn vectors_dir() -> String {
    format!("{}/../vectors", env!("CARGO_MANIFEST_DIR"))
}

fn seed(hex_seed: &str) -> SecretKey {
    SecretKey::from_seed(&hex::decode(hex_seed).unwrap().try_into().unwrap())
}

/// Every check in one manifest; returns how many were made.
fn check_manifest(dir: &str, format: Format) -> usize {
    let manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(format!("{dir}/manifest.json")).unwrap()).unwrap();
    let mut checked = 0;
    for (seed_hex, key) in manifest["keys"].as_object().unwrap() {
        let sk = seed(seed_hex);
        let public = sk.public_key_for(format);
        assert_eq!(hex::encode(public.as_bytes()), key["public_key"].as_str().unwrap());
        assert_eq!(public.to_text(), key["public_key_text"].as_str().unwrap());
        assert_eq!(public.fingerprint(), key["fingerprint"].as_str().unwrap());
        assert_eq!(sk.to_text().as_str(), key["secret_key_text"].as_str().unwrap());
        let parsed = SecretKey::from_text(key["secret_key_text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed.public_key_for(format), PublicKey::from_text(key["public_key_text"].as_str().unwrap()).unwrap());
        checked += 1;
    }
    for (seed_hex, key) in manifest["signing_keys"].as_object().unwrap() {
        let public = seed(seed_hex).signing_public_key_for(format);
        assert_eq!(hex::encode(public.as_bytes()), key["public_key"].as_str().unwrap());
        assert_eq!(public.to_text(), key["public_key_text"].as_str().unwrap());
        assert_eq!(public.fingerprint(), key["fingerprint"].as_str().unwrap());
        assert_eq!(SigningPublicKey::from_text(key["public_key_text"].as_str().unwrap()).unwrap(), public);
        checked += 1;
    }
    for item in manifest["public_keys"].as_array().unwrap() {
        let bytes = hex::decode(item["public_key"].as_str().unwrap()).unwrap();
        // "Valid" means a valid key of this manifest's version: the library
        // accepts either version and says which it is.
        let valid = PublicKey::from_bytes(&bytes).is_ok_and(|key| key.format() == format);
        assert_eq!(valid, item["valid"].as_bool().unwrap(), "public key: {}", item["note"]);
        checked += 1;
    }
    for item in manifest.get("signing_public_keys").and_then(|v| v.as_array()).into_iter().flatten() {
        let bytes = hex::decode(item["public_key"].as_str().unwrap()).unwrap();
        let valid = SigningPublicKey::from_bytes(&bytes).is_ok_and(|key| key.format() == format);
        assert_eq!(valid, item["valid"].as_bool().unwrap(), "signing public key: {}", item["note"]);
        checked += 1;
    }
    for item in manifest["key_texts"].as_array().unwrap() {
        let text = item["text"].as_str().unwrap();
        // The text is passed on untouched: surrounding characters are part of the test.
        let ok = if text.contains("SEC_") {
            SecretKey::from_text(text).is_ok()
        } else if text.contains("SIG_") {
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
        let signer = |field: &str| case[field].as_str().map(|s| seed(s).signing_public_key_for(format));
        let expected = signer("expect_sender");
        let result = qle::decrypt(&mut &data[..], &unlock, psk.as_deref(), expected.as_ref());
        if case["valid"].as_bool().unwrap() {
            let opened = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(opened.format, format, "{name}");
            assert_eq!(opened.signer, signer("signed_by"), "{name}: wrong signer reported");
            assert_eq!(opened.plaintext.len() as u64, case["plaintext_len"].as_u64().unwrap(), "{name}");
            assert_eq!(hex::encode(Sha256::digest(&opened.plaintext[..])), case["plaintext_sha256"].as_str().unwrap(), "{name}");
            // The streaming reader gives the same bytes.
            let mut streamed = Vec::new();
            qle::decrypt_streaming(&mut &data[..], &mut streamed, &unlock, psk.as_deref(), expected.as_ref()).unwrap();
            assert!(streamed == *opened.plaintext, "{name}: streaming differs");
        } else {
            assert!(matches!(result, Err(qle::Error::DecryptionFailed)), "{name} must be rejected");
        }
        checked += 1;
    }
    // Every .qle file in the folder is listed, once, so a vector dropped from the
    // manifest is noticed.
    let mut listed: Vec<&str> = manifest["cases"].as_array().unwrap().iter().map(|case| case["file"].as_str().unwrap()).collect();
    listed.sort_unstable();
    let mut on_disk: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".qle"))
        .collect();
    on_disk.sort_unstable();
    assert_eq!(listed, on_disk, "the files in {dir} and its manifest differ");
    checked
}

// The same numbers as reference/python/verify_vectors.py: update both when
// vectors are added.
#[test]
fn version_1_vectors() {
    assert_eq!(check_manifest(&vectors_dir(), Format::V1), 113);
}

#[test]
fn version_2_vectors() {
    assert_eq!(check_manifest(&format!("{}/v2", vectors_dir()), Format::V2), 177);
}

fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn round_trips() {
    let a = SecretKey::generate().unwrap();
    let b = SecretKey::generate().unwrap();
    let psk = [7u8; 32];
    for format in [Format::V1, Format::V2] {
        let header = 8 + 2 * if format == Format::V1 { 1713 } else { 23409 } + 48;
        for len in [0usize, 1, 65535, 65536, 65537, 131072, 200_000] {
            let msg = message(len);
            for psk in [None, Some(&psk[..])] {
                let mut file = Vec::new();
                let recipients = [a.public_key_for(format), b.public_key_for(format)];
                qle::encrypt(&mut &msg[..], &mut file, &Lock::Recipients(&recipients), psk).unwrap();
                let chunks = std::cmp::max(1, len.div_ceil(65536));
                assert_eq!(file.len(), header + len + 16 * chunks);
                assert_eq!(&file[..4], if format == Format::V1 { b"QLE1" } else { b"QLE2" });
                for sk in [&a, &b] {
                    let opened = qle::decrypt(&mut &file[..], &Unlock::SecretKey(sk), psk, None).unwrap();
                    assert!(*opened.plaintext == msg);
                    assert_eq!(opened.format, format);
                    assert!(opened.signer.is_none());
                }
            }
        }
    }
    let kdfs = [PasswordKdf::Pbkdf2 { iterations: qle::PBKDF2_MIN }, PasswordKdf::Argon2id { memory_mib: 256, passes: 1 }];
    for kdf in kdfs {
        let mut file = Vec::new();
        let lock = Lock::Password { password: b"hunter2 but longer", kdf };
        qle::encrypt(&mut &b"secret"[..], &mut file, &lock, None).unwrap();
        assert_eq!(file.len(), if kdf.format() == Format::V1 { 74 } else { 78 } + 48 + 6 + 16);
        let opened = qle::decrypt(&mut &file[..], &Unlock::Password(b"hunter2 but longer"), None, None).unwrap();
        assert_eq!(&opened.plaintext[..], b"secret");
        assert_eq!(opened.format, kdf.format());
        assert!(qle::decrypt(&mut &file[..], &Unlock::Password(b"wrong"), None, None).is_err());
        assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(&a), None, None).is_err());
    }
}

#[test]
fn signed_round_trips_in_both_versions() {
    let (reader, signer) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
    for format in [Format::V1, Format::V2] {
        let recipients = [reader.public_key_for(format)];
        let mut file = Vec::new();
        qle::encrypt_signed(&mut &b"signed"[..], &mut file, &Lock::Recipients(&recipients), None, &signer).unwrap();
        let block = if format == Format::V1 { 7235 } else { 7428 };
        assert_eq!(file.len(), 8 + recipients.len() * if format == Format::V1 { 1713 } else { 23409 } + 48 + 6 + 16 + block);
        let expected = signer.signing_public_key_for(format);
        let opened = qle::decrypt(&mut &file[..], &Unlock::SecretKey(&reader), None, Some(&expected)).unwrap();
        assert_eq!(opened.signer.as_ref(), Some(&expected));
        // A signing key of the other version never matches (section 8, step 6).
        let other = signer.signing_public_key_for(if format == Format::V1 { Format::V2 } else { Format::V1 });
        assert!(matches!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(&reader), None, Some(&other)), Err(qle::Error::DecryptionFailed)));
    }
}

#[test]
fn rejects_bad_inputs() {
    let a = SecretKey::generate().unwrap();
    let mut out = Vec::new();
    let pw = |password: &'static [u8], kdf| Lock::Password { password, kdf };
    let v1 = |iterations| PasswordKdf::Pbkdf2 { iterations };
    let v2 = |memory_mib, passes| PasswordKdf::Argon2id { memory_mib, passes };
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[]), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[a.public_key()]), Some(&[0u8; 31])).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[a.public_key()]), Some(&[0u8; 32])).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[a.public_key()]), Some(&[0u8; 33])).is_err());
    // Recipients of both versions in one file.
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&[a.public_key(), a.public_key_for(Format::V1)]), None).is_err());
    let too_many = vec![a.public_key_for(Format::V1); 1025];
    assert!(qle::encrypt(&mut &b""[..], &mut out, &Lock::Recipients(&too_many), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"x", v1(1000)), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"", v1(600_000)), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"zero\0inside", v1(600_000)), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(&[b'x'; 129], v1(600_000)), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"x", v1(10_000_001)), None).is_err());
    for (memory, passes) in [(255, 3), (2049, 3), (1024, 0), (1024, 5), (u32::MAX, 3)] {
        assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"x", v2(memory, passes)), None).is_err(), "{memory} MiB, {passes} passes");
    }
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"", v2(256, 1)), None).is_err());
    assert!(qle::encrypt(&mut &b""[..], &mut out, &pw(b"zero\0inside", v2(256, 1)), None).is_err());
    assert!(out.is_empty(), "nothing is written when the input is refused");
    for format in [Format::V1, Format::V2] {
        let mut bytes = a.public_key_for(format).as_bytes().to_vec();
        bytes[0] = 0x02;
        assert!(PublicKey::from_bytes(&bytes).is_err());
        bytes[0] = 0x04;
        bytes[50] ^= 1; // no longer on the curve
        assert!(PublicKey::from_bytes(&bytes).is_err());
        assert!(PublicKey::from_bytes(&bytes[..100]).is_err());
    }
    // A text form whose prefix names the other version is refused.
    let v2_text = a.public_key().to_text();
    assert!(PublicKey::from_text(&v2_text.replacen("QLE2PUB_", "QLE1PUB_", 1)).is_err());
    let v1_sig = a.signing_public_key_for(Format::V1).to_text();
    assert!(SigningPublicKey::from_text(&v1_sig.replacen("QLE1SIG_", "QLE2SIG_", 1)).is_err());
    // The ECDSA half of a version 2 signing key is validated.
    let mut sig = a.signing_public_key().as_bytes().to_vec();
    sig[2592 + 50] ^= 1;
    assert!(SigningPublicKey::from_bytes(&sig).is_err());
}

/// One seed gives keys of both versions that share nothing.
#[test]
fn versions_share_no_key() {
    let sk = SecretKey::from_seed(&[9u8; 32]);
    let (v1, v2) = (sk.public_key_for(Format::V1), sk.public_key());
    assert_eq!((v1.format(), v2.format()), (Format::V1, Format::V2));
    assert_ne!(v1.as_bytes()[..97], v2.as_bytes()[..97]);
    assert_ne!(v1.as_bytes()[97..], v2.as_bytes()[97..1665]);
    let (s1, s2) = (sk.signing_public_key_for(Format::V1), sk.signing_public_key());
    assert_ne!(s1.as_bytes(), &s2.as_bytes()[..2592]);
    assert_eq!(sk.public_key(), SecretKey::from_text(&sk.to_text()).unwrap().public_key());
}

/// The secret key's text form: whitespace around it is allowed, anything else is
/// refused, and no input makes the parser panic.
#[test]
fn secret_key_text_edges() {
    let sk = SecretKey::from_seed(&[5u8; 32]);
    let text = sk.to_text().to_string();
    for ok in [text.clone(), format!("{text}\n"), format!("  \t{text}\r\n"), format!("\n\n{text}  ")] {
        assert_eq!(SecretKey::from_text(&ok).unwrap().public_key(), sk.public_key(), "{ok:?}");
    }
    let body = &text[8..];
    for bad in [
        String::new(),
        "QLE1SEC_".to_string(),
        format!("QLE1SEC_{}", &body[..42]),
        format!("{text}A"),
        format!("{text} x"),
        format!("{text}\u{e9}"),
        format!("QLE1SEC_{}\u{e9}{}", &body[..20], &body[21..]),
        format!("QLE1SEC_\u{1f511}{}", &body[4..]),
        format!("x{text}"),
        format!("qle1sec_{body}"),
        format!("QLE2SEC_{body}"),
        format!("QLE1SEC_{}=", &body[..42]),
        format!("QLE1SEC_{}+", &body[..42]),
    ] {
        assert!(SecretKey::from_text(&bad).is_err(), "{bad:?}");
    }
    // The last character carries 2 bits of padding, which must be zero.
    let last = body.as_bytes()[42];
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let value = alphabet.find(char::from(last)).unwrap();
    let other = alphabet.as_bytes()[(value & !0x3) | ((value + 1) & 0x3)] as char;
    assert!(SecretKey::from_text(&format!("QLE1SEC_{}{other}", &body[..42])).is_err());
}
