//! Independent QLE v1 decryptor.
//!
//! Written from docs/SPEC.md using a different cryptographic stack (pure-Rust
//! RustCrypto crates) from the Python reference (OpenSSL). It derives public keys
//! and decrypts every file in ../../vectors, and must agree with the manifest.
//!
//! EXPERIMENTAL AND UNAUDITED. This is a verifier, not a product.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, MlKem1024};
use num_bigint::BigUint;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

const CHUNK: usize = 65536;
const TAG: usize = 16;
const EC_PK: usize = 97;
const KEM_CT: usize = 1568;
const STANZA: usize = EC_PK + KEM_CT + 48;
const MAC_LEN: usize = 48;
const PBKDF2_MIN: u32 = 600_000;
const PBKDF2_MAX: u32 = 10_000_000;
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

struct Keypair {
    ec: p384::SecretKey,
    kem: DecapsulationKey<MlKem1024>,
    public: Vec<u8>,
}

fn hkdf(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha384>::new(salt, ikm).expand(info, out).expect("hkdf length");
}

/// SPEC section 3: seed -> key pair.
fn derive_keypair(seed: &[u8]) -> Keypair {
    let mut okm = [0u8; 120];
    hkdf(seed, None, b"QLE1 keygen", &mut okm);
    let n = BigUint::parse_bytes(P384_N.as_bytes(), 16).unwrap();
    let d = BigUint::from_bytes_be(&okm[..56]) % (&n - 1u32) + 1u32;
    let mut d_bytes = [0u8; 48];
    let raw = d.to_bytes_be();
    d_bytes[48 - raw.len()..].copy_from_slice(&raw);
    let ec = p384::SecretKey::from_slice(&d_bytes).expect("scalar in range");
    let kem_seed: [u8; 64] = okm[56..].try_into().unwrap();
    let kem = DecapsulationKey::<MlKem1024>::from_seed(kem_seed.into());
    let mut public = ec.public_key().to_encoded_point(false).as_bytes().to_vec();
    public.extend_from_slice(&kem.encapsulation_key().to_bytes());
    Keypair { ec, kem, public }
}

fn unwrap_file_key(wrap_key: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    Aes256Gcm::new_from_slice(wrap_key)
        .ok()?
        .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: wrapped, aad: b"QLE1 file key" })
        .ok()
}

/// SPEC section 5.3: -> (header MAC, payload key).
fn file_keys(file_key: &[u8], psk: Option<&[u8]>, body: &[u8]) -> ([u8; 48], [u8; 32]) {
    let hk = Hkdf::<Sha384>::new(psk, file_key);
    let mut mac_key = [0u8; 48];
    hk.expand(b"QLE1 header mac", &mut mac_key).unwrap();
    let mut m = <Hmac<Sha384> as Mac>::new_from_slice(&mac_key).unwrap();
    m.update(body);
    let mac: [u8; 48] = m.finalize().into_bytes().into();
    let mut info = b"QLE1 payload".to_vec();
    info.extend_from_slice(&mac);
    let mut payload_key = [0u8; 32];
    hk.expand(&info, &mut payload_key).unwrap();
    (mac, payload_key)
}

/// SPEC section 6.
fn open_payload(key: &[u8; 32], payload: &[u8]) -> Option<Vec<u8>> {
    let aead = Aes256Gcm::new_from_slice(key).ok()?;
    if payload.len() < TAG {
        return None;
    }
    let full = CHUNK + TAG;
    let count = payload.len().div_ceil(full);
    if count as u64 > 1u64 << 32 {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len());
    for (i, piece) in payload.chunks(full).enumerate() {
        if piece.len() < TAG || (piece.len() == TAG && i > 0) {
            return None;
        }
        let mut nonce = [0u8; 12];
        nonce[3..11].copy_from_slice(&(i as u64).to_be_bytes());
        nonce[11] = (i == count - 1) as u8;
        out.extend(aead.decrypt(Nonce::from_slice(&nonce), piece).ok()?);
    }
    Some(out)
}

/// SPEC section 8. Returns None for every failure, with no reason.
fn decrypt(data: &[u8], seed: Option<&[u8]>, password: Option<&[u8]>, psk: Option<&[u8]>) -> Option<Vec<u8>> {
    if data.len() < 6 || &data[..4] != b"QLE1" {
        return None;
    }
    let (mode, flags) = (data[4], data[5]);
    if flags & !1 != 0 || (flags & 1 == 1) != psk.is_some() {
        return None;
    }
    if let Some(p) = psk {
        if p.len() < 32 || p.len() > 64 {
            return None;
        }
    }
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let body_len;
    match mode {
        1 => {
            let seed = seed?;
            if data.len() < 8 {
                return None;
            }
            let count = u16::from_be_bytes([data[6], data[7]]) as usize;
            if count == 0 || count > 1024 {
                return None;
            }
            body_len = 8 + count * STANZA;
            if data.len() < body_len + MAC_LEN {
                return None;
            }
            let kp = derive_keypair(seed);
            for s in data[8..body_len].chunks(STANZA) {
                let (eph_pk, rest) = s.split_at(EC_PK);
                let (kem_ct, wrapped) = rest.split_at(KEM_CT);
                if eph_pk[0] != 0x04 {
                    continue;
                }
                let Ok(peer) = p384::PublicKey::from_sec1_bytes(eph_pk) else { continue };
                let ss_ecdh = p384::ecdh::diffie_hellman(kp.ec.to_nonzero_scalar(), peer.as_affine());
                let Ok(ss_kem) = kp.kem.decapsulate_slice(kem_ct) else { continue };
                let mut ikm = ss_ecdh.raw_secret_bytes().to_vec();
                ikm.extend_from_slice(&ss_kem);
                let mut h = Sha384::new();
                h.update(eph_pk);
                h.update(kem_ct);
                h.update(&kp.public);
                let mut info = b"QLE1 recipient wrap".to_vec();
                info.extend_from_slice(&h.finalize());
                let mut wrap_key = [0u8; 32];
                hkdf(&ikm, None, &info, &mut wrap_key);
                if let Some(fk) = unwrap_file_key(&wrap_key, wrapped) {
                    candidates.push(fk);
                }
            }
        }
        2 => {
            let password = password?;
            body_len = 6 + 16 + 4 + 48;
            if data.len() < body_len + MAC_LEN || password.is_empty() || password.len() > 128 {
                return None;
            }
            let iterations = u32::from_be_bytes(data[22..26].try_into().unwrap());
            if !(PBKDF2_MIN..=PBKDF2_MAX).contains(&iterations) {
                return None;
            }
            let mut stretched = [0u8; 64];
            pbkdf2::pbkdf2_hmac::<Sha512>(password, &data[6..22], iterations, &mut stretched);
            let mut wrap_key = [0u8; 32];
            hkdf(&stretched, None, b"QLE1 password wrap", &mut wrap_key);
            if let Some(fk) = unwrap_file_key(&wrap_key, &data[26..body_len]) {
                candidates.push(fk);
            }
        }
        _ => return None,
    }
    let body = &data[..body_len];
    let stored = &data[body_len..body_len + MAC_LEN];
    for fk in candidates {
        let (mac, payload_key) = file_keys(&fk, psk, body);
        if bool::from(mac.ct_eq(stored)) {
            return open_payload(&payload_key, &data[body_len + MAC_LEN..]);
        }
    }
    None
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "../../vectors".into());
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{dir}/manifest.json")).expect("manifest")).unwrap();
    let (mut total, mut failed) = (0, 0);
    let mut report = |ok: bool, name: &str| {
        total += 1;
        failed += !ok as u32;
        println!("{} {}", if ok { "PASS" } else { "FAIL" }, name);
    };
    for (seed_hex, key) in manifest["keys"].as_object().unwrap() {
        let kp = derive_keypair(&hex::decode(seed_hex).unwrap());
        report(hex::encode(&kp.public) == key["public_key"].as_str().unwrap(), &format!("keygen {}", &seed_hex[..16]));
    }
    for case in manifest["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let data = std::fs::read(format!("{dir}/{}", case["file"].as_str().unwrap())).expect("vector file");
        let seed = case["seed"].as_str().map(|s| hex::decode(s).unwrap());
        let psk = case["psk"].as_str().map(|s| hex::decode(s).unwrap());
        let password = case["password"].as_str().map(|s| s.as_bytes().to_vec());
        let plain = decrypt(&data, seed.as_deref(), password.as_deref(), psk.as_deref());
        let ok = if case["valid"].as_bool().unwrap() {
            plain.is_some_and(|p| {
                p.len() as u64 == case["plaintext_len"].as_u64().unwrap()
                    && hex::encode(Sha256::digest(&p)) == case["plaintext_sha256"].as_str().unwrap()
            })
        } else {
            plain.is_none()
        };
        report(ok, name);
    }
    println!("{}/{} passed", total - failed, total);
    std::process::exit((failed != 0) as i32);
}
