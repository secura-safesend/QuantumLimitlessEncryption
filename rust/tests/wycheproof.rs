//! Project Wycheproof test vectors (vectors/wycheproof/, see NOTICE) against the
//! cryptographic crates QLE uses, called the way QLE calls them. Wycheproof
//! collects the edge cases that broke other implementations: invalid curve
//! points, signature malleability, modulus overflows in ML-KEM keys, AES-GCM tag
//! forgeries, oversized HKDF requests and more.
//!
//! Where QLE is stricter than the algorithm (compressed points, high-s ECDSA
//! signatures, keys of the wrong length), both are checked: the crate must
//! agree with Wycheproof, and QLE's rule must refuse what it is meant to.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::MlDsa87;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024};
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::elliptic_curve::scalar::IsHigh;
use serde_json::Value;
use sha2::{Digest, Sha384, Sha512};

fn load(name: &str) -> Value {
    let path = format!("{}/../vectors/wycheproof/{name}", env!("CARGO_MANIFEST_DIR"));
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let count: usize = doc["testGroups"].as_array().unwrap().iter().map(|g| g["tests"].as_array().unwrap().len()).sum();
    assert_eq!(count as u64, doc["numberOfTests"].as_u64().unwrap(), "{name}");
    doc
}

/// Every (group, test) pair of a file.
fn cases(doc: &Value) -> Vec<(&Value, &Value)> {
    doc["testGroups"].as_array().unwrap().iter().flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t))).collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap_or("")).unwrap()
}

fn id(test: &Value) -> String {
    format!("tcId {} ({})", test["tcId"], test["comment"].as_str().unwrap_or(""))
}

fn valid(test: &Value) -> bool {
    test["result"] == "valid"
}

#[test]
fn aes_256_gcm() {
    let doc = load("aes_gcm_test.json");
    let mut n = 0;
    for (_, t) in cases(&doc) {
        let (key, iv, aad, msg) = (bytes(&t["key"]), bytes(&t["iv"]), bytes(&t["aad"]), bytes(&t["msg"]));
        let sealed = [bytes(&t["ct"]), bytes(&t["tag"])].concat();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::try_from(&iv[..]).unwrap();
        let opened = cipher.decrypt(&nonce, Payload { msg: &sealed, aad: &aad });
        assert_eq!(opened.as_deref().ok(), valid(t).then_some(&msg[..]), "aes-gcm {}", id(t));
        if valid(t) {
            assert_eq!(cipher.encrypt(&nonce, Payload { msg: &msg, aad: &aad }).unwrap(), sealed, "aes-gcm {}", id(t));
        }
        // AWS-LC, which seals and opens payload chunks in the default build.
        #[cfg(feature = "fast-aes")]
        {
            use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce as AwsNonce, UnboundKey, AES_256_GCM};
            let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
            let nonce = || AwsNonce::try_assume_unique_for_key(&iv).unwrap();
            let mut buffer = sealed.clone();
            let opened = key.open_in_place(nonce(), Aad::from(&aad), &mut buffer).map(|plain| plain.to_vec());
            assert_eq!(opened.ok(), valid(t).then(|| msg.clone()), "aws-lc aes-gcm {}", id(t));
            if valid(t) {
                let mut buffer = msg.clone();
                let tag = key.seal_in_place_separate_tag(nonce(), Aad::from(&aad), &mut buffer).unwrap();
                assert_eq!([buffer, tag.as_ref().to_vec()].concat(), sealed, "aws-lc aes-gcm {}", id(t));
            }
        }
        n += 1;
    }
    assert!(n >= 60);
}

#[test]
fn hmac_sha_384() {
    let doc = load("hmac_sha384_test.json");
    for (_, t) in cases(&doc) {
        let mut mac = <Hmac<Sha384> as hmac::KeyInit>::new_from_slice(&bytes(&t["key"])).unwrap();
        mac.update(&bytes(&t["msg"]));
        // QLE compares the whole 48-byte tag, in constant time (`verify_slice`).
        assert_eq!(mac.verify_slice(&bytes(&t["tag"])).is_ok(), valid(t), "hmac {}", id(t));
    }
}

#[test]
fn hkdf_sha_384() {
    let doc = load("hkdf_sha384_test.json");
    for (_, t) in cases(&doc) {
        let (ikm, salt, info) = (bytes(&t["ikm"]), bytes(&t["salt"]), bytes(&t["info"]));
        let mut okm = vec![0u8; t["size"].as_u64().unwrap() as usize];
        let result = Hkdf::<Sha384>::new(Some(&salt), &ikm).expand(&info, &mut okm);
        assert_eq!(result.is_ok(), valid(t), "hkdf {}", id(t));
        if valid(t) {
            assert_eq!(okm, bytes(&t["okm"]), "hkdf {}", id(t));
        }
        // QLE always passes no salt; RFC 5869 makes that the same as an empty one.
        if salt.is_empty() && valid(t) {
            let mut again = vec![0u8; okm.len()];
            Hkdf::<Sha384>::new(None, &ikm).expand(&info, &mut again).unwrap();
            assert_eq!(again, okm, "hkdf without salt {}", id(t));
        }
    }
}

#[test]
fn pbkdf2_hmac_sha_512() {
    let doc = load("pbkdf2_hmacsha512_test.json");
    for (_, t) in cases(&doc) {
        assert!(valid(t));
        let mut dk = vec![0u8; t["dkLen"].as_u64().unwrap() as usize];
        pbkdf2::pbkdf2_hmac::<Sha512>(&bytes(&t["password"]), &bytes(&t["salt"]), t["iterationCount"].as_u64().unwrap() as u32, &mut dk);
        assert_eq!(dk, bytes(&t["dk"]), "pbkdf2 {}", id(t));
    }
}

/// QLE's rule for a P-384 point (util::parse_point): exactly the 97-byte
/// uncompressed form, on the curve and not the identity.
fn parse_point(raw: &[u8]) -> Option<p384::PublicKey> {
    if raw.len() != 97 || raw[0] != 0x04 {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(raw).ok()
}

/// A Wycheproof private key (a big-endian integer, possibly with a sign byte)
/// as 48 bytes, or None if it does not fit.
fn scalar_bytes(raw: &[u8]) -> Option<[u8; 48]> {
    let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let significant = &raw[first..];
    let mut out = [0u8; 48];
    out.get_mut(48usize.checked_sub(significant.len())?..)?.copy_from_slice(significant);
    Some(out)
}

#[test]
fn ecdh_p384() {
    let doc = load("ecdh_secp384r1_ecpoint_test.json");
    let (mut agreed, mut refused) = (0, 0);
    for (_, t) in cases(&doc) {
        let public = bytes(&t["public"]);
        let secret = p384::SecretKey::from_slice(&scalar_bytes(&bytes(&t["private"])).unwrap()).unwrap();
        // The crate on its own: every encoding it accepts must give the right secret.
        if let Ok(point) = p384::PublicKey::from_sec1_bytes(&public) {
            let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), point.as_affine());
            assert_ne!(t["result"], "invalid", "ecdh: crate accepted {}", id(t));
            assert_eq!(&shared.raw_secret_bytes()[..], &bytes(&t["shared"])[..], "ecdh {}", id(t));
        } else {
            assert_ne!(t["result"], "valid", "ecdh: crate refused {}", id(t));
        }
        // QLE's rule: valid uncompressed points pass; everything else, including
        // the compressed points Wycheproof calls acceptable, is refused.
        match parse_point(&public) {
            Some(point) => {
                assert!(valid(t), "ecdh: QLE accepted {}", id(t));
                let shared = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), point.as_affine());
                assert_eq!(&shared.raw_secret_bytes()[..], &bytes(&t["shared"])[..], "ecdh {}", id(t));
                agreed += 1;
            }
            None => {
                assert!(!valid(t) || public.len() != 97, "ecdh: QLE refused {}", id(t));
                refused += 1;
            }
        }
    }
    let all = cases(&doc);
    assert_eq!(agreed, all.iter().filter(|(_, t)| valid(t)).count(), "every valid case agreed");
    assert_eq!(agreed + refused, all.len());
}

#[test]
fn ecdsa_p384_sha_384() {
    let doc = load("ecdsa_secp384r1_sha384_p1363_test.json");
    let (mut high_s, mut checked) = (0, 0);
    for (g, t) in cases(&doc) {
        assert_eq!(g["sha"], "SHA-384");
        let point = parse_point(&bytes(&g["publicKey"]["uncompressed"])).expect("test key");
        let key = p384::ecdsa::VerifyingKey::from(&point);
        let digest = Sha384::digest(bytes(&t["msg"]));
        let signature = p384::ecdsa::Signature::from_slice(&bytes(&t["sig"]));
        // The crate agrees with Wycheproof exactly.
        let crate_ok = signature.as_ref().is_ok_and(|s| key.verify_prehash(&digest, s).is_ok());
        assert_eq!(crate_ok, valid(t), "ecdsa {}", id(t));
        // QLE (sign.rs) also refuses s > (n - 1) / 2, so that signatures cannot be
        // altered into other valid ones.
        let is_high = signature.as_ref().is_ok_and(|s| bool::from(s.s().is_high()));
        let qle_ok = crate_ok && !is_high;
        if crate_ok && is_high {
            high_s += 1;
        }
        assert_eq!(qle_ok, valid(t) && !is_high, "ecdsa {}", id(t));
        checked += 1;
    }
    assert!(checked >= 280 && high_s > 0, "{checked} checked, {high_s} valid with high s");
}

#[test]
fn ml_kem_1024_key_generation() {
    let doc = load("mlkem_1024_keygen_seed_test.json");
    for (_, t) in cases(&doc) {
        assert!(valid(t));
        let seed: [u8; 64] = bytes(&t["seed"]).try_into().unwrap();
        let key = DecapsulationKey::<MlKem1024>::from_seed(seed.into());
        assert_eq!(&key.encapsulation_key().to_bytes()[..], &bytes(&t["ek"])[..], "ml-kem keygen {}", id(t));
        #[allow(deprecated)]
        let expanded = ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&key);
        assert_eq!(&expanded[..], &bytes(&t["dk"])[..], "ml-kem keygen {}", id(t));
    }
}

#[test]
fn ml_kem_1024_decapsulation() {
    let doc = load("mlkem_1024_test.json");
    let (mut n, mut decapsulated) = (0, 0);
    for (_, t) in cases(&doc) {
        n += 1;
        let seed = bytes(&t["seed"]);
        let ciphertext = bytes(&t["c"]);
        // QLE derives keys from 64-byte seeds only; any other length is refused.
        let Ok(seed) = <[u8; 64]>::try_from(&seed[..]) else {
            assert!(!valid(t), "ml-kem {}", id(t));
            continue;
        };
        let key = DecapsulationKey::<MlKem1024>::from_seed(seed.into());
        if !t["ek"].is_null() && valid(t) {
            assert_eq!(&key.encapsulation_key().to_bytes()[..], &bytes(&t["ek"])[..], "ml-kem {}", id(t));
        }
        match key.decapsulate_slice(&ciphertext) {
            Ok(shared) => {
                assert!(valid(t), "ml-kem decapsulated {}", id(t));
                // For a changed ciphertext this is the implicit-rejection value.
                assert_eq!(&shared[..], &bytes(&t["K"])[..], "ml-kem {}", id(t));
                decapsulated += 1;
            }
            Err(_) => assert!(!valid(t), "ml-kem refused {}", id(t)),
        }
    }
    assert_eq!(n, cases(&doc).len());
    assert_eq!(decapsulated, cases(&doc).iter().filter(|(_, t)| valid(t)).count());
}

#[test]
fn ml_kem_1024_encapsulation() {
    let doc = load("mlkem_1024_encaps_test.json");
    let (mut good, mut refused) = (0, 0);
    for (_, t) in cases(&doc) {
        let raw = bytes(&t["ek"]);
        // QLE's rule (util::parse_kem_key): exactly 1568 bytes passing FIPS 203's
        // modulus check.
        let key = <[u8; 1568]>::try_from(&raw[..]).ok().and_then(|k| EncapsulationKey::<MlKem1024>::new(&k.into()).ok());
        match key {
            Some(key) => {
                assert!(valid(t), "ml-kem key accepted {}", id(t));
                let m: [u8; 32] = bytes(&t["m"]).try_into().unwrap();
                let (ciphertext, shared) = key.encapsulate_deterministic(&m.into());
                assert_eq!(&ciphertext[..], &bytes(&t["c"])[..], "ml-kem encaps {}", id(t));
                assert_eq!(&shared[..], &bytes(&t["K"])[..], "ml-kem encaps {}", id(t));
                good += 1;
            }
            None => {
                assert!(!valid(t), "ml-kem key refused {}", id(t));
                refused += 1;
            }
        }
    }
    assert!(good > 100 && refused > 10, "{good} encapsulated, {refused} refused");
}

#[test]
fn ml_dsa_87_verification() {
    let doc = load("mldsa_87_verify_test.json");
    let mut n = 0;
    for (g, t) in cases(&doc) {
        let raw_key = bytes(&g["publicKey"]);
        let signature = bytes(&t["sig"]);
        let context = bytes(&t["ctx"]);
        // QLE takes exactly 2592 key bytes and 4627 signature bytes.
        let ok = match (<[u8; 2592]>::try_from(&raw_key[..]), <[u8; 4627]>::try_from(&signature[..])) {
            (Ok(key), Ok(sig)) => {
                let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&key.into());
                ml_dsa::Signature::<MlDsa87>::decode(&sig.into()).is_some_and(|sig| key.verify_with_context(&bytes(&t["msg"]), &context, &sig))
            }
            _ => false,
        };
        assert_eq!(ok, valid(t), "ml-dsa verify {}", id(t));
        n += 1;
    }
    assert!(n > 200);
}

#[test]
fn ml_dsa_87_signing() {
    let doc = load("mldsa_87_sign_seed_test.json");
    let mut n = 0;
    for (g, t) in cases(&doc) {
        let Ok(seed) = <[u8; 32]>::try_from(&bytes(&g["privateSeed"])[..]) else {
            assert!(!valid(t), "ml-dsa sign {}", id(t));
            continue;
        };
        let key = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into());
        assert_eq!(&key.verifying_key().encode()[..], &bytes(&g["publicKey"])[..], "ml-dsa keygen {}", id(t));
        // QLE signs messages with a context, never a precomputed mu ("Internal").
        if t["msg"].is_null() || t["flags"].as_array().unwrap().iter().any(|f| f == "Internal") {
            continue;
        }
        let (message, context) = (bytes(&t["msg"]), bytes(&t["ctx"]));
        let signed = key.sign_deterministic(&message, &context);
        assert_eq!(signed.is_ok(), valid(t), "ml-dsa sign {}", id(t));
        let Ok(signature) = signed else { continue };
        let randomized = t["flags"].as_array().unwrap().iter().any(|f| f == "Randomized");
        if !randomized {
            assert_eq!(&signature.encode()[..], &bytes(&t["sig"])[..], "ml-dsa sign {}", id(t));
        }
        // Whatever the signing randomness, the expected signature must verify.
        let expected: [u8; 4627] = bytes(&t["sig"]).try_into().unwrap();
        let expected = ml_dsa::Signature::<MlDsa87>::decode(&expected.into()).unwrap();
        assert!(key.verifying_key().verify_with_context(&message, &context, &expected), "ml-dsa sign {}", id(t));
        n += 1;
    }
    assert!(n > 40, "{n}");
}
