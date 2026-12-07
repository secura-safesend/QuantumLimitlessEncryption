//! FrodoKEM-1344-SHAKE, as the library uses it, against the known-answer tests
//! of the FrodoKEM team's reference implementation (vectors/frodokem-kat.json).
//! The randomness is drawn as their KAT program draws it: NIST's AES-256 CTR
//! DRBG, seeded with each case's seed, gives one 112-byte call for key
//! generation (s, seedSE, z) and one 96-byte call for encapsulation (mu, salt).
//! See reference/python/verify_frodokem_kat.py.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes256;
use frodo_kem_rs::Algorithm;
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

const FRODO: Algorithm = Algorithm::FrodoKem1344Shake;

/// The AES-256 CTR DRBG of NIST's PQC rng.c (randombytes_init, randombytes).
struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    fn new(entropy: &[u8]) -> Drbg {
        // rng.c starts from an all-zero key and V.
        let mut drbg = Drbg { key: Default::default(), v: Default::default() };
        drbg.update(Some(entropy));
        drbg
    }

    fn block(&mut self) -> [u8; 16] {
        self.v = (u128::from_be_bytes(self.v).wrapping_add(1)).to_be_bytes();
        let mut block = self.v.into();
        Aes256::new(&self.key.into()).encrypt_block(&mut block);
        block.into()
    }

    fn update(&mut self, data: Option<&[u8]>) {
        let mut temp = [0u8; 48];
        for chunk in temp.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        if let Some(data) = data {
            temp.iter_mut().zip(data).for_each(|(t, d)| *t ^= d);
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 16);
        while out.len() < n {
            let block = self.block();
            out.extend_from_slice(&block);
        }
        out.truncate(n);
        self.update(None);
        out
    }
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[test]
fn frodokem_1344_shake_known_answers() {
    let path = format!("{}/../vectors/frodokem-kat.json", env!("CARGO_MANIFEST_DIR"));
    let kat: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = kat["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    // The case seeds are the KAT generator's: its own DRBG seeded with 00 01 .. 2f.
    let mut master = Drbg::new(&(0u8..48).collect::<Vec<_>>());
    for (i, case) in cases.iter().enumerate() {
        assert_eq!(case["count"].as_u64().unwrap(), i as u64);
        let seed = hex::decode(case["seed"].as_str().unwrap()).unwrap();
        assert_eq!(seed, master.bytes(48), "count {i}: seed");
        let mut drbg = Drbg::new(&seed);
        let (pk, sk) = FRODO.generate_keypair_from_seed(drbg.bytes(112)).unwrap();
        let mu_salt = drbg.bytes(96);
        let (ct, ss) = FRODO.encapsulate(&pk, &mu_salt[..32], &mu_salt[32..]).unwrap();
        assert_eq!(sha256(pk.value()), case["pk_sha256"].as_str().unwrap(), "count {i}: public key");
        assert_eq!(sha256(sk.value()), case["sk_sha256"].as_str().unwrap(), "count {i}: secret key");
        assert_eq!(sha256(ct.value()), case["ct_sha256"].as_str().unwrap(), "count {i}: ciphertext");
        assert_eq!(hex::encode(ss.value()), case["ss"].as_str().unwrap(), "count {i}: shared secret");
        assert_eq!(FRODO.decapsulate_shared_secret(&sk, &ct).unwrap().value(), ss.value(), "count {i}: decapsulation");
        // A changed ciphertext gets the implicit-rejection value
        // SHAKE256(c1 || c2 || salt || s), not an error and not the real secret.
        let mut bad = ct.value().to_vec();
        bad[1000] ^= 1;
        let bad_ct = FRODO.ciphertext_from_bytes(&bad).unwrap();
        let mut reject = [0u8; 32];
        let mut xof = Shake256::default();
        xof.update(&bad);
        xof.update(&sk.value()[..32]);
        xof.finalize_xof().read(&mut reject);
        assert_eq!(FRODO.decapsulate_shared_secret(&sk, &bad_ct).unwrap().value(), &reject, "count {i}: implicit rejection");
    }
}
