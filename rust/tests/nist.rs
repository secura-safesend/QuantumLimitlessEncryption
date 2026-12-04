//! Checks the cryptographic libraries under QLE against NIST's own test vectors
//! for ML-KEM-1024 and ML-DSA-87 (../vectors/nist-acvp.json).

use ml_dsa::MlDsa87;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024};

fn vectors() -> serde_json::Value {
    let path = format!("{}/../vectors/nist-acvp.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes(test: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(test[field].as_str().unwrap()).unwrap()
}

#[test]
#[allow(deprecated)] // NIST's decapsulation vectors give the expanded key, not the seed
fn ml_kem_1024() {
    let v = vectors();
    let mut checked = 0;
    for t in v["mlkem1024_keygen"].as_array().unwrap() {
        let seed: [u8; 64] = [bytes(t, "d"), bytes(t, "z")].concat().try_into().unwrap();
        let key = DecapsulationKey::<MlKem1024>::from_seed(seed.into());
        assert_eq!(key.encapsulation_key().to_bytes()[..], bytes(t, "ek")[..], "keygen {}", t["tcId"]);
        checked += 1;
    }
    for t in v["mlkem1024_encapsulation"].as_array().unwrap() {
        let key = EncapsulationKey::<MlKem1024>::new(&bytes(t, "ek")[..].try_into().unwrap()).unwrap();
        let m: [u8; 32] = bytes(t, "m").try_into().unwrap();
        let (c, k) = key.encapsulate_deterministic(&m.into());
        assert_eq!(c[..], bytes(t, "c")[..], "encapsulation ciphertext {}", t["tcId"]);
        assert_eq!(k[..], bytes(t, "k")[..], "encapsulation key {}", t["tcId"]);
        checked += 1;
    }
    // Includes modified ciphertexts: the listed key is then the "implicit
    // rejection" value FIPS 203 requires instead of an error.
    for t in v["mlkem1024_decapsulation"].as_array().unwrap() {
        let key = DecapsulationKey::<MlKem1024>::from_expanded(&bytes(t, "dk")[..].try_into().unwrap()).unwrap();
        let k = key.decapsulate_slice(&bytes(t, "c")).unwrap();
        assert_eq!(k[..], bytes(t, "k")[..], "decapsulation {}", t["tcId"]);
        checked += 1;
    }
    // Through QLE's own public-key parser: a valid P-384 point followed by the NIST key.
    let point = qle::SecretKey::from_seed(&[0u8; 32]).public_key().as_bytes()[..97].to_vec();
    for t in v["mlkem1024_encapsulation_key_check"].as_array().unwrap() {
        let accepted = qle::PublicKey::from_bytes(&[point.clone(), bytes(t, "ek")].concat()).is_ok();
        assert_eq!(accepted, t["testPassed"].as_bool().unwrap(), "key check {} ({})", t["tcId"], t["reason"]);
        checked += 1;
    }
    assert_eq!(checked, 70);
}

#[test]
fn ml_dsa_87() {
    let v = vectors();
    let mut checked = 0;
    for t in v["mldsa87_keygen"].as_array().unwrap() {
        let seed: [u8; 32] = bytes(t, "seed").try_into().unwrap();
        let key = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into());
        assert_eq!(key.verifying_key().encode()[..], bytes(t, "pk")[..], "keygen {}", t["tcId"]);
        checked += 1;
    }
    for t in v["mldsa87_verify"].as_array().unwrap() {
        let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&bytes(t, "pk")[..].try_into().unwrap());
        let accepted = ml_dsa::Signature::<MlDsa87>::decode(&bytes(t, "signature")[..].try_into().unwrap())
            .is_some_and(|signature| key.verify_with_context(&bytes(t, "message"), &bytes(t, "context"), &signature));
        assert_eq!(accepted, t["testPassed"].as_bool().unwrap(), "verify {} ({})", t["tcId"], t["reason"]);
        checked += 1;
    }
    assert_eq!(checked, 40);
}
