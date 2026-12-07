//! Constant-time checks under Valgrind's Memcheck (the "ctgrind" method).
//!
//! Each check marks its secret inputs as *undefined*. Memcheck then reports
//! every conditional branch and every memory address computed from them: the
//! two ways the timing of compiled code can depend on a secret. Outputs that
//! are public by design (a ciphertext, a signature, a public key, whether a
//! file opened) are marked *defined* again before they are used.
//!
//!   cargo build --release && valgrind --error-exitcode=1 target/release/qle-ct CHECK
//!
//! `qle-ct list` prints the checks. See README.md for what each report means.

use std::ffi::c_void;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use crabgrind::memcheck::{mark_memory, MemState};
use hmac::Mac;
use ml_kem::kem::Decapsulate;
use p384::ecdsa::signature::hazmat::RandomizedPrehashSigner;
use qle::{Format, Lock, PasswordKdf, SecretKey, Unlock};
use sha2::{Digest, Sha384, Sha512};

/// Set by `--baseline`: nothing is marked secret, so any report is a real use
/// of uninitialised memory rather than a timing finding.
static BASELINE: AtomicBool = AtomicBool::new(false);

fn mark<T: ?Sized>(value: &T, state: MemState) {
    if BASELINE.load(Ordering::Relaxed) {
        return;
    }
    let _ = mark_memory(value as *const T as *const c_void, std::mem::size_of_val(value), state);
}

/// Treat these bytes as secret from now on.
fn secret<T: ?Sized>(value: &T) {
    mark(value, MemState::Undefined);
}

/// These bytes are public: stop tracking them.
fn public<T: ?Sized>(value: &T) {
    mark(value, MemState::Defined);
}

/// The same, for a value used again afterwards. Through `&mut`, the compiler
/// must read the value from memory after the mark, not from an earlier copy.
fn declassify<T: ?Sized>(value: &mut T) {
    mark(value, MemState::Defined);
}

/// Set once getrandom has asked for bytes through the function below.
static RANDOM_MARKED: AtomicBool = AtomicBool::new(false);

/// Every byte the library draws from the operating system's generator is secret
/// too: file keys, the ephemeral P-384 scalar, the KEM randomness, salts and the
/// signatures' added randomness. run.sh builds with
/// `--cfg getrandom_backend="custom"`, which sends getrandom's requests here, and
/// `main` refuses to run a check if they do not arrive.
///
/// # Safety
///
/// getrandom passes a writable buffer of `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    use std::io::Read;
    let mut bytes = vec![0u8; len];
    std::fs::File::open("/dev/urandom").and_then(|mut urandom| urandom.read_exact(&mut bytes)).map_err(|_| getrandom::Error::UNEXPECTED)?;
    // SAFETY: as above; once copied, all `len` bytes are initialised.
    let out = unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, len);
        std::slice::from_raw_parts(dest, len)
    };
    secret(out);
    RANDOM_MARKED.store(true, Ordering::Relaxed);
    Ok(())
}

/// A file for the decryption checks. Its randomness was marked secret while it
/// was written, but the file itself is public.
fn file(format: Format, recipient: &SecretKey, psk: Option<&[u8]>, signer: Option<&SecretKey>) -> Vec<u8> {
    let recipients = [recipient.public_key_for(format)];
    let lock = Lock::Recipients(&recipients);
    let mut out = Vec::new();
    let message = vec![0x5a; 70_000];
    match signer {
        Some(signer) => qle::encrypt_signed(&mut &message[..], &mut out, &lock, psk, signer).unwrap(),
        None => qle::encrypt(&mut &message[..], &mut out, &lock, psk).unwrap(),
    }
    public(&out[..]);
    out
}

/// Decrypt `data` with the secret key of a secret seed; checks the result after
/// marking it public.
fn open_with_secret_seed(data: &[u8], seed: [u8; 32], psk: Option<&[u8]>) {
    let seed = Box::new(seed);
    secret(&seed[..]);
    let key = SecretKey::from_seed(&seed);
    let opened = qle::decrypt(&mut &data[..], &Unlock::SecretKey(&key), psk, None).unwrap();
    public(&opened.plaintext[..]);
    assert!(opened.plaintext.iter().all(|&b| b == 0x5a));
}

const SEED: [u8; 32] = [7; 32];

fn run(check: &str) -> bool {
    match check {
        // --- The library, through its public interface -------------------
        // Key derivation from a secret seed: HKDF, the P-384 scalar reduction,
        // ML-KEM, FrodoKEM, ML-DSA and ECDSA key generation. The public keys
        // are public by design.
        "keygen" => {
            let seed = Box::new(SEED);
            secret(&seed[..]);
            let key = SecretKey::from_seed(&seed);
            for format in [Format::V1, Format::V2] {
                let public_key = key.public_key_for(format);
                public(public_key.as_bytes());
                let signing = key.signing_public_key_for(format);
                public(signing.as_bytes());
            }
        }
        // Opening a file: P-384 ECDH, ML-KEM and FrodoKEM decapsulation, the
        // combiner, the file-key unwrap, the header MAC and every chunk.
        "decrypt-v2" => open_with_secret_seed(&file(Format::V2, &SecretKey::from_seed(&SEED), None, None), SEED, None),
        "decrypt-v1" => open_with_secret_seed(&file(Format::V1, &SecretKey::from_seed(&SEED), None, None), SEED, None),
        // A secret pre-shared key (and a public recipient key).
        "psk" => {
            let key = SecretKey::from_seed(&SEED);
            let psk = Box::new([0x42u8; 32]);
            let data = file(Format::V2, &key, Some(&psk[..]), None);
            secret(&psk[..]);
            let opened = qle::decrypt(&mut &data[..], &Unlock::SecretKey(&key), Some(&psk[..]), None).unwrap();
            public(&opened.plaintext[..]);
        }
        // A signed file: the signature block is decrypted and verified.
        "decrypt-signed-v2" => {
            let signer = SecretKey::from_seed(&[9; 32]);
            open_with_secret_seed(&file(Format::V2, &SecretKey::from_seed(&SEED), None, Some(&signer)), SEED, None)
        }
        "decrypt-signed-v1" => {
            let signer = SecretKey::from_seed(&[9; 32]);
            open_with_secret_seed(&file(Format::V1, &SecretKey::from_seed(&SEED), None, Some(&signer)), SEED, None)
        }
        // The reader listed twice: both stanzas open, and the two file keys they
        // give are compared before the header MAC (section 8, step 3). The
        // comparison is the same code in both versions.
        "decrypt-listed-twice" => {
            let key = SecretKey::from_seed(&SEED);
            let recipients = [key.public_key_for(Format::V2), key.public_key_for(Format::V2)];
            let mut data = Vec::new();
            qle::encrypt(&mut &[0x5au8; 1000][..], &mut data, &Lock::Recipients(&recipients), None).unwrap();
            public(&data[..]);
            open_with_secret_seed(&data, SEED, None);
        }
        // Version 1 password files: PBKDF2 over a secret password.
        "password-v1" => {
            let password = b"v8#Lq2!xRt9@pWz-ct-check".to_vec();
            let mut data = Vec::new();
            let lock = Lock::Password { password: &password, kdf: PasswordKdf::Pbkdf2 { iterations: qle::PBKDF2_MIN } };
            qle::encrypt(&mut &[0x5au8; 1000][..], &mut data, &lock, None).unwrap();
            secret(&password[..]);
            let opened = qle::decrypt(&mut &data[..], &Unlock::Password(&password), None, None).unwrap();
            public(&opened.plaintext[..]);
        }
        // Version 2 password files: Argon2id over a secret password.
        "password-v2" => {
            let password = b"v8#Lq2!xRt9@pWz-ct-check".to_vec();
            let mut data = Vec::new();
            let kdf = PasswordKdf::Argon2id { memory_mib: 256, passes: 1 };
            qle::encrypt(&mut &[0x5au8; 1000][..], &mut data, &Lock::Password { password: &password, kdf }, None).unwrap();
            secret(&password[..]);
            let opened = qle::decrypt(&mut &data[..], &Unlock::Password(&password), None, None).unwrap();
            public(&opened.plaintext[..]);
        }
        // Signing a secret plaintext with a secret key: ML-DSA-87 and, in
        // version 2, ECDSA P-384, then the library's own check of the new
        // signature. The file is public.
        "sign-v2" => sign_check(Format::V2),
        "sign-v1" => sign_check(Format::V1),
        // Encrypting a secret plaintext under a secret pre-shared key to a public
        // recipient key: the header, the payload and the content root.
        "encrypt-v2" => {
            let recipient = SecretKey::from_seed(&SEED).public_key();
            let psk = Box::new([0x42u8; 32]);
            let message = vec![0x5au8; 70_000];
            secret(&psk[..]);
            secret(&message[..]);
            let mut out = Vec::new();
            qle::encrypt(&mut &message[..], &mut out, &Lock::Recipients(&[recipient]), Some(&psk[..])).unwrap();
            public(&out[..]);
        }
        // Encrypting a secret plaintext under a secret password: PBKDF2, or
        // Argon2id with the format's least memory and passes.
        "encrypt-password-v1" => encrypt_password_check(PasswordKdf::Pbkdf2 { iterations: qle::PBKDF2_MIN }),
        "encrypt-password-v2" => encrypt_password_check(PasswordKdf::Argon2id { memory_mib: qle::ARGON2_MEMORY_MIN_MIB, passes: qle::ARGON2_PASSES_MIN }),
        // The secret key's text form: base64ct decoding.
        "key-text" => {
            let text = SecretKey::from_seed(&SEED).to_text().to_string();
            secret(&text.as_bytes()[8..]); // the QLE1SEC_ prefix is public
            let key = SecretKey::from_text(&text).unwrap();
            public(key.public_key().as_bytes());
        }

        // --- Each primitive alone, with only its secret part marked --------
        "ecdh" => {
            let key = p384::SecretKey::from_slice(&[0x11; 48]).unwrap();
            let other = p384::SecretKey::from_slice(&[0x22; 48]).unwrap().public_key();
            secret(&key);
            let shared = p384::ecdh::diffie_hellman(key.to_nonzero_scalar(), other.as_affine());
            public(shared.raw_secret_bytes());
        }
        "ml-kem-decaps" => {
            // The expanded key is dk_pke (1536) || ek (1568) || H(ek) (32) || z (32):
            // only dk_pke and z are secret.
            let key = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed([3u8; 64].into());
            let (ciphertext, _) = key.encapsulation_key().encapsulate_deterministic(&[4u8; 32].into());
            #[allow(deprecated)]
            let expanded = Box::new(ml_kem::ExpandedKeyEncoding::to_expanded_bytes(&key));
            secret(&expanded[..1536]);
            secret(&expanded[3136..]);
            #[allow(deprecated)]
            let key = <ml_kem::DecapsulationKey<ml_kem::MlKem1024> as ml_kem::ExpandedKeyEncoding>::from_expanded_bytes(&expanded);
            let Ok(key) = key else { panic!("expanded key refused") };
            let shared = key.decapsulate_slice(&ciphertext).unwrap();
            public(&shared[..]);
            // A changed ciphertext takes the implicit-rejection path.
            let mut bad = ciphertext.to_vec();
            bad[0] ^= 1;
            let shared = key.decapsulate_slice(&bad).unwrap();
            public(&shared[..]);
        }
        "frodo-decaps" => {
            // The secret key is s (32) || seedA (16) || b (21504) || S^T (21504) || pkh (32):
            // only s and S^T are secret.
            let frodo = frodo_kem_rs::Algorithm::FrodoKem1344Shake;
            let (public_key, key) = frodo.generate_keypair_from_seed([5u8; 112]).unwrap();
            let (ciphertext, _) = frodo.encapsulate(&public_key, [6u8; 32], [7u8; 64]).unwrap();
            let raw = key.value().to_vec();
            secret(&raw[..32]);
            secret(&raw[32 + 21520..32 + 21520 + 21504]);
            let key = frodo.decryption_key_from_bytes(&raw).unwrap();
            let shared = frodo.decapsulate_shared_secret(&key, &ciphertext).unwrap();
            public(shared.value());
            let mut bad = ciphertext.value().to_vec();
            bad[0] ^= 1;
            let shared = frodo.decapsulate_shared_secret(&key, &frodo.ciphertext_from_bytes(&bad).unwrap()).unwrap();
            public(shared.value());
        }
        "aes-gcm" => {
            // A random key and nonce: getrandom's bytes arrive marked secret.
            let mut key = Box::new([0u8; 32]);
            getrandom::fill(&mut key[..]).unwrap();
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce).unwrap();
            public(&key[..]);
            public(&nonce);
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key[..]).unwrap();
            let sealed = cipher.encrypt(&nonce.into(), Payload { msg: &[1u8; 100], aad: b"aad" }).unwrap();
            secret(&key[..]);
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key[..]).unwrap();
            let opened = cipher.decrypt(&nonce.into(), Payload { msg: &sealed, aad: b"aad" });
            public(&opened);
            let opened = opened.unwrap();
            public(&opened[..]);
        }
        "hmac-hkdf" => {
            let mut key = Box::new([0u8; 48]);
            getrandom::fill(&mut key[..]).unwrap();
            secret(&key[..]);
            let mut mac = <hmac::Hmac<Sha384> as hmac::KeyInit>::new_from_slice(&key[..]).unwrap();
            mac.update(b"header");
            let tag = mac.finalize().into_bytes();
            public(&tag[..]);
            let mut okm = [0u8; 64];
            hkdf::Hkdf::<Sha384>::new(None, &key[..]).expand(b"label", &mut okm).unwrap();
            public(&okm[..]);
        }
        "ecdsa-sign" => {
            let key = p384::ecdsa::SigningKey::from_slice(&[0x55; 48]).unwrap();
            secret(&key);
            let digest = Sha384::digest(b"message");
            let mut signature: p384::ecdsa::Signature = key.sign_prehash_with_rng(&mut getrandom::SysRng, &digest).unwrap();
            declassify(&mut signature);
            let signature = signature.normalize_s();
            public(&signature);
        }
        "ml-dsa-sign" => {
            let seed = Box::new([0x66u8; 32]);
            secret(&seed[..]);
            let key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&(*seed).into());
            let mut signature = key.sign_randomized(b"message", b"QLE2", &mut getrandom::SysRng).unwrap();
            // The finished signature is public: stop tracking it before it is encoded.
            declassify(&mut signature);
            public(&signature.encode()[..]);
        }
        "pbkdf2" => {
            let password = Box::new(*b"a secret password");
            secret(&password[..]);
            let mut out = [0u8; 64];
            pbkdf2::pbkdf2_hmac::<Sha512>(&password[..], b"salt", 1000, &mut out);
            public(&out[..]);
        }
        // Argon2id is data-independent for the first half of its first pass and
        // data-dependent after that, by design (RFC 9106): reports are expected.
        "argon2id" => argon2_check(argon2::Algorithm::Argon2id),
        // The same code with data-independent addressing throughout: must be clean,
        // which shows the reports above come only from the data-dependent part.
        "argon2i" => argon2_check(argon2::Algorithm::Argon2i),

        // --- Controls ------------------------------------------------------
        // A branch on a secret and a load at a secret address: both must be
        // reported, even with the suppressions file, or the method is broken.
        "canary" => {
            let byte = Box::new([0x5au8]);
            secret(&byte[..]);
            let table: Vec<u8> = (0..=255).collect();
            let value = std::hint::black_box(table[usize::from(std::hint::black_box(byte[0]))]);
            if std::hint::black_box(byte[0]) == 0x5a {
                std::hint::black_box(value);
            }
        }
        _ => return false,
    }
    true
}

fn sign_check(format: Format) {
    let recipient = SecretKey::from_seed(&SEED).public_key_for(format);
    let seed = Box::new([9u8; 32]);
    secret(&seed[..]);
    let signer = SecretKey::from_seed(&seed);
    let message = vec![0x5au8; 1000];
    secret(&message[..]);
    let mut out = Vec::new();
    qle::encrypt_signed(&mut &message[..], &mut out, &Lock::Recipients(&[recipient]), None, &signer).unwrap();
    public(&out[..]);
}

fn encrypt_password_check(kdf: PasswordKdf) {
    let password = b"v8#Lq2!xRt9@pWz-ct-check".to_vec();
    let message = vec![0x5au8; 1000];
    secret(&password[..]);
    secret(&message[..]);
    let mut out = Vec::new();
    qle::encrypt(&mut &message[..], &mut out, &Lock::Password { password: &password, kdf }, None).unwrap();
    public(&out[..]);
}

fn argon2_check(algorithm: argon2::Algorithm) {
    let password = Box::new(*b"a secret password");
    secret(&password[..]);
    let params = argon2::Params::new(8 * 1024, 1, 4, Some(64)).unwrap();
    let argon = argon2::Argon2::new(algorithm, argon2::Version::V0x13, params);
    let mut out = [0u8; 64];
    argon.hash_password_into(&password[..], b"a salt of 16 b..", &mut out).unwrap();
    public(&out[..]);
}

/// Every check but `canary`, which must fail.
const CHECKS: &[&str] = &[
    "keygen", "decrypt-v1", "decrypt-v2", "decrypt-signed-v1", "decrypt-signed-v2", "decrypt-listed-twice", "psk", "password-v1", "password-v2", "sign-v1",
    "sign-v2", "encrypt-v2", "encrypt-password-v1", "encrypt-password-v2", "key-text",
    "ecdh", "ml-kem-decaps", "frodo-decaps", "aes-gcm", "hmac-hkdf", "ecdsa-sign", "ml-dsa-sign", "pbkdf2", "argon2id",
    "argon2i",
];

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "--baseline") {
        BASELINE.store(true, Ordering::Relaxed);
        args.remove(0);
    }
    let check = args.first().cloned().unwrap_or_default();
    // The library marks the secret-derived values that are public by design.
    qle::set_public_hook(declassify);
    if check == "list" {
        println!("{}", CHECKS.join("\n"));
        return ExitCode::SUCCESS;
    }
    if crabgrind::valgrind::running_mode().is_native() {
        eprintln!("qle-ct: run under valgrind, for example: valgrind --error-exitcode=1 {check}");
    }
    let _ = getrandom::fill(&mut [0u8; 1]);
    if !RANDOM_MARKED.load(Ordering::Relaxed) {
        eprintln!("qle-ct: built without --cfg getrandom_backend=\"custom\", so randomness would not be marked secret; build with run.sh");
        return ExitCode::FAILURE;
    }
    if run(&check) {
        eprintln!("qle-ct: {check} finished");
        ExitCode::SUCCESS
    } else {
        eprintln!("qle-ct: unknown check {check:?}; `qle-ct list` prints them");
        ExitCode::from(2)
    }
}
