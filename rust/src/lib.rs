//! QLE (Quantum Limitless Encryption) version 1.
//!
//! Implements `docs/SPEC.md`. Section numbers in comments refer to that document.
//!
//! **Experimental and unaudited. Do not use to protect real data.**
//!
//! ```
//! let secret = qle::SecretKey::generate().unwrap();
//! let public = secret.public_key();
//! let mut file = Vec::new();
//! qle::encrypt(&mut &b"hello"[..], &mut file, &qle::Lock::Recipients(&[public]), None).unwrap();
//! let mut plain = Vec::new();
//! qle::decrypt(&mut &file[..], &mut plain, &qle::Unlock::SecretKey(&secret), None).unwrap();
//! assert_eq!(plain, b"hello");
//! ```
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024};
use num_bigint::BigUint;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use rand_core::OsRng;
use sha2::{Digest, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

// ---- Constants (SPEC section 2) ---------------------------------------------
const MAGIC: &[u8; 4] = b"QLE1";
const MODE_RECIPIENT: u8 = 0x01;
const MODE_PASSWORD: u8 = 0x02;
const FLAG_PSK: u8 = 0x01;
/// Plaintext bytes per chunk.
pub const CHUNK: usize = 65536;
const TAG: usize = 16;
const MAX_CHUNKS: u64 = 1 << 32;
/// Maximum number of recipients in one file.
pub const MAX_RECIPIENTS: usize = 1024;
const EC_PK: usize = 97;
const KEM_PK: usize = 1568;
const KEM_CT: usize = 1568;
/// Length of a binary public key.
pub const PUBLIC_KEY_LEN: usize = EC_PK + KEM_PK;
const WRAPPED: usize = 48;
const STANZA: usize = EC_PK + KEM_CT + WRAPPED;
const MAC_LEN: usize = 48;
const SALT_LEN: usize = 16;
/// Smallest PBKDF2 iteration count a file may use.
pub const PBKDF2_MIN: u32 = 600_000;
/// Iteration count used by default when encrypting.
pub const PBKDF2_DEFAULT: u32 = 1_000_000;
/// Largest PBKDF2 iteration count a reader will run.
pub const PBKDF2_MAX: u32 = 10_000_000;
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const PUB_PREFIX: &str = "QLE1PUB_";
const SEC_PREFIX: &str = "QLE1SEC_";

/// Errors. Decryption has exactly one failure value so that callers cannot
/// leak why it failed (SPEC section 8, rule R-06).
#[derive(Debug)]
pub enum Error {
    /// The file could not be decrypted. No further detail is available by design.
    DecryptionFailed,
    /// A key, password or parameter supplied by the caller is not acceptable.
    InvalidInput(&'static str),
    /// The operating system random generator failed.
    Random,
    /// Reading or writing failed.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::DecryptionFailed => write!(f, "decryption failed"),
            Error::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Error::Random => write!(f, "random number generator failed"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

fn random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::getrandom(buf).map_err(|_| Error::Random)
}

fn hkdf(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha384>::new(None, ikm).expand(info, out).expect("valid HKDF length");
}

// ---- Keys (SPEC section 3) --------------------------------------------------

/// A QLE secret key: a 32-byte seed from which the key pair is derived.
pub struct SecretKey {
    seed: Zeroizing<[u8; 32]>,
    ec: p384::SecretKey,
    kem: DecapsulationKey<MlKem1024>,
    public: PublicKey,
}

/// A validated QLE public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
}

impl SecretKey {
    /// Generate a new secret key from the operating system random generator.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        random(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// Derive the key pair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut okm = Zeroizing::new([0u8; 120]);
        hkdf(seed, b"QLE1 keygen", &mut okm[..]);
        let n = BigUint::parse_bytes(P384_N.as_bytes(), 16).expect("constant");
        let d = BigUint::from_bytes_be(&okm[..56]) % (&n - 1u32) + 1u32;
        let mut raw = d.to_bytes_be();
        let mut d_bytes = Zeroizing::new([0u8; 48]);
        d_bytes[48 - raw.len()..].copy_from_slice(&raw);
        raw.zeroize();
        let ec = p384::SecretKey::from_slice(&d_bytes[..]).expect("scalar is in range by construction");
        let mut kem_seed = [0u8; 64];
        kem_seed.copy_from_slice(&okm[56..]);
        let kem = DecapsulationKey::<MlKem1024>::from_seed(kem_seed.into());
        kem_seed.zeroize();
        let mut bytes = ec.public_key().to_encoded_point(false).as_bytes().to_vec();
        bytes.extend_from_slice(&kem.encapsulation_key().to_bytes());
        SecretKey { seed: Zeroizing::new(*seed), ec, kem, public: PublicKey { bytes } }
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Text form: `QLE1SEC_` followed by base64url.
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{SEC_PREFIX}{}", URL_SAFE_NO_PAD.encode(&self.seed[..])))
    }

    /// Parse the text form.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let body = text.trim().strip_prefix(SEC_PREFIX).ok_or(Error::InvalidInput("not a QLE secret key"))?;
        let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(body).map_err(|_| Error::InvalidInput("bad secret key encoding"))?);
        let seed: &[u8; 32] = raw[..].try_into().map_err(|_| Error::InvalidInput("bad secret key length"))?;
        Ok(Self::from_seed(seed))
    }
}

impl PublicKey {
    /// Parse and validate a 1665-byte public key (rules R-02, R-08).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::InvalidInput("bad public key length"));
        }
        parse_point(&bytes[..EC_PK]).ok_or(Error::InvalidInput("bad P-384 public key"))?;
        parse_kem_key(&bytes[EC_PK..]).ok_or(Error::InvalidInput("bad ML-KEM public key"))?;
        Ok(PublicKey { bytes: bytes.to_vec() })
    }

    /// The 1665-byte binary form.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Text form: `QLE1PUB_` followed by base64url.
    pub fn to_text(&self) -> String {
        format!("{PUB_PREFIX}{}", URL_SAFE_NO_PAD.encode(&self.bytes))
    }

    /// Parse the text form.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let body = text.trim().strip_prefix(PUB_PREFIX).ok_or(Error::InvalidInput("not a QLE public key"))?;
        let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| Error::InvalidInput("bad public key encoding"))?;
        Self::from_bytes(&raw)
    }
}

/// Only the 97-byte uncompressed encoding is accepted; the curve check is done
/// by the library (rules R-02, R-02a).
fn parse_point(bytes: &[u8]) -> Option<p384::PublicKey> {
    if bytes.len() != EC_PK || bytes[0] != 0x04 {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(bytes).ok()
}

fn parse_kem_key(bytes: &[u8]) -> Option<EncapsulationKey<MlKem1024>> {
    let key = bytes.try_into().ok()?;
    EncapsulationKey::<MlKem1024>::new(&key).ok()
}

// ---- Key schedule (SPEC section 5) ------------------------------------------

/// SPEC 5.1.
fn recipient_wrap_key(ss_ecdh: &[u8], ss_kem: &[u8], eph_pk: &[u8], kem_ct: &[u8], recipient: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(80));
    ikm.extend_from_slice(ss_ecdh);
    ikm.extend_from_slice(ss_kem);
    let binding = Sha384::new().chain_update(eph_pk).chain_update(kem_ct).chain_update(recipient).finalize();
    let mut info = b"QLE1 recipient wrap".to_vec();
    info.extend_from_slice(&binding);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(&ikm, &info, &mut key[..]);
    key
}

/// SPEC 5.2.
fn password_wrap_key(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut stretched = Zeroizing::new([0u8; 64]);
    pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut stretched[..]);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(&stretched[..], b"QLE1 password wrap", &mut key[..]);
    key
}

fn aead(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("32-byte key")
}

/// SPEC 5.3. The zero nonce is safe because every wrap key is used once.
fn wrap(wrap_key: &[u8; 32], file_key: &[u8; 32]) -> Vec<u8> {
    aead(wrap_key)
        .encrypt(&Nonce::from([0u8; 12]), Payload { msg: file_key, aad: b"QLE1 file key" })
        .expect("AES-GCM encryption of 32 bytes")
}

fn unwrap(wrap_key: &[u8; 32], wrapped: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let plain = Zeroizing::new(
        aead(wrap_key)
            .decrypt(&Nonce::from([0u8; 12]), Payload { msg: wrapped, aad: b"QLE1 file key" })
            .ok()?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    Some(key)
}

/// SPEC 5.4: -> (header MAC, payload key).
fn file_keys(file_key: &[u8; 32], psk: Option<&[u8]>, body: &[u8]) -> ([u8; MAC_LEN], Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha384>::new(psk, file_key);
    let mut mac_key = Zeroizing::new([0u8; 48]);
    hk.expand(b"QLE1 header mac", &mut mac_key[..]).expect("valid HKDF length");
    let mut m = <Hmac<Sha384> as Mac>::new_from_slice(&mac_key[..]).expect("any key length");
    m.update(body);
    let mac: [u8; MAC_LEN] = m.finalize().into_bytes().into();
    let mut info = b"QLE1 payload".to_vec();
    info.extend_from_slice(&mac);
    let mut payload_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut payload_key[..]).expect("valid HKDF length");
    (mac, payload_key)
}

fn chunk_nonce(index: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = last as u8;
    nonce
}

fn check_psk(psk: Option<&[u8]>) -> bool {
    psk.map_or(true, |p| (32..=64).contains(&p.len()))
}

/// Read until `buf` is full or the input ends; returns the number of bytes read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

// ---- Encryption (SPEC section 7) --------------------------------------------

/// What a file is encrypted to.
pub enum Lock<'a> {
    /// One to 1024 public keys.
    Recipients(&'a [PublicKey]),
    /// A password of 1 to 128 bytes, with a PBKDF2 iteration count.
    Password { password: &'a [u8], iterations: u32 },
}

fn make_stanza(recipient: &PublicKey, file_key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let ec_pk = parse_point(&recipient.bytes[..EC_PK]).ok_or(Error::InvalidInput("bad public key"))?;
    let kem_pk = parse_kem_key(&recipient.bytes[EC_PK..]).ok_or(Error::InvalidInput("bad public key"))?;
    let eph = p384::ecdh::EphemeralSecret::random(&mut OsRng);
    let eph_pk = eph.public_key().to_encoded_point(false);
    let ss_ecdh = eph.diffie_hellman(&ec_pk);
    // FIPS 203 encapsulation with 32 fresh random bytes from the same
    // operating-system generator as every other secret (rule R-11).
    let mut m = Zeroizing::new([0u8; 32]);
    random(&mut m[..])?;
    let (kem_ct, ss_kem) = kem_pk.encapsulate_deterministic(&(*m).into());
    let wrap_key = recipient_wrap_key(ss_ecdh.raw_secret_bytes(), &ss_kem, eph_pk.as_bytes(), &kem_ct, &recipient.bytes);
    let mut stanza = Vec::with_capacity(STANZA);
    stanza.extend_from_slice(eph_pk.as_bytes());
    stanza.extend_from_slice(&kem_ct);
    stanza.extend_from_slice(&wrap(&wrap_key, file_key));
    Ok(stanza)
}

/// Encrypt everything from `input` to `output`.
///
/// `psk` is an optional pre-shared key of 32 to 64 bytes that the reader must
/// also supply.
pub fn encrypt(input: &mut impl Read, output: &mut impl Write, lock: &Lock, psk: Option<&[u8]>) -> Result<(), Error> {
    if !check_psk(psk) {
        return Err(Error::InvalidInput("pre-shared key must be 32 to 64 bytes"));
    }
    let mut file_key = Zeroizing::new([0u8; 32]);
    random(&mut file_key[..])?;
    let flags = if psk.is_some() { FLAG_PSK } else { 0 };
    let mut body = MAGIC.to_vec();
    match lock {
        Lock::Recipients(recipients) => {
            if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
                return Err(Error::InvalidInput("need 1 to 1024 recipients"));
            }
            body.extend_from_slice(&[MODE_RECIPIENT, flags]);
            body.extend_from_slice(&(recipients.len() as u16).to_be_bytes());
            for r in recipients.iter() {
                body.extend_from_slice(&make_stanza(r, &file_key)?);
            }
        }
        Lock::Password { password, iterations } => {
            if password.is_empty() || password.len() > 128 {
                return Err(Error::InvalidInput("password must be 1 to 128 bytes"));
            }
            if !(PBKDF2_MIN..=PBKDF2_MAX).contains(iterations) {
                return Err(Error::InvalidInput("iteration count out of range"));
            }
            let mut salt = [0u8; SALT_LEN];
            random(&mut salt)?;
            let wrap_key = password_wrap_key(password, &salt, *iterations);
            body.extend_from_slice(&[MODE_PASSWORD, flags]);
            body.extend_from_slice(&salt);
            body.extend_from_slice(&iterations.to_be_bytes());
            body.extend_from_slice(&wrap(&wrap_key, &file_key));
        }
    }
    let (mac, payload_key) = file_keys(&file_key, psk, &body);
    output.write_all(&body)?;
    output.write_all(&mac)?;

    // SPEC section 6. One chunk of look-ahead tells us which chunk is last.
    let cipher = aead(&payload_key);
    let mut current = Zeroizing::new(vec![0u8; CHUNK]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK]);
    let mut current_len = read_full(input, &mut current)?;
    let mut index = 0u64;
    loop {
        let next_len = if current_len == CHUNK { read_full(input, &mut next)? } else { 0 };
        let last = next_len == 0;
        if index >= MAX_CHUNKS {
            return Err(Error::InvalidInput("input too large"));
        }
        let sealed = cipher
            .encrypt(&Nonce::from(chunk_nonce(index, last)), &current[..current_len])
            .map_err(|_| Error::InvalidInput("encryption failed"))?;
        output.write_all(&sealed)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
        index += 1;
    }
    output.flush()?;
    Ok(())
}

// ---- Decryption (SPEC section 8) --------------------------------------------

/// What a file is decrypted with.
pub enum Unlock<'a> {
    SecretKey(&'a SecretKey),
    Password(&'a [u8]),
}

fn read_exact_or_fail(r: &mut impl Read, buf: &mut [u8]) -> Result<(), Error> {
    match read_full(r, buf) {
        Ok(n) if n == buf.len() => Ok(()),
        Ok(_) => Err(Error::DecryptionFailed),
        Err(e) => Err(Error::Io(e)),
    }
}

/// Decrypt everything from `input` to `output`.
///
/// This is a streaming reader: each chunk is written as soon as it has been
/// verified. If a later chunk fails, `Err` is returned **after** earlier
/// plaintext has been written. Callers that need all-or-nothing behaviour must
/// write to a temporary location and discard it on error (rule R-30); the `qle`
/// command-line tool does this.
pub fn decrypt(input: &mut impl Read, output: &mut impl Write, unlock: &Unlock, psk: Option<&[u8]>) -> Result<(), Error> {
    let mut body = vec![0u8; 6];
    read_exact_or_fail(input, &mut body)?;
    let (mode, flags) = (body[4], body[5]);
    if &body[..4] != MAGIC || flags & !FLAG_PSK != 0 || (flags & FLAG_PSK != 0) != psk.is_some() || !check_psk(psk) {
        return Err(Error::DecryptionFailed);
    }
    let mut candidates: Vec<Zeroizing<[u8; 32]>> = Vec::new();
    match (mode, unlock) {
        (MODE_RECIPIENT, Unlock::SecretKey(sk)) => {
            let mut count_bytes = [0u8; 2];
            read_exact_or_fail(input, &mut count_bytes)?;
            let count = u16::from_be_bytes(count_bytes) as usize;
            if count == 0 || count > MAX_RECIPIENTS {
                return Err(Error::DecryptionFailed);
            }
            body.extend_from_slice(&count_bytes);
            let mut stanza = vec![0u8; STANZA];
            for _ in 0..count {
                read_exact_or_fail(input, &mut stanza)?;
                body.extend_from_slice(&stanza);
                let (eph_pk, rest) = stanza.split_at(EC_PK);
                let (kem_ct, wrapped) = rest.split_at(KEM_CT);
                let Some(peer) = parse_point(eph_pk) else { continue };
                let ss_ecdh = p384::ecdh::diffie_hellman(sk.ec.to_nonzero_scalar(), peer.as_affine());
                let Ok(ss_kem) = sk.kem.decapsulate_slice(kem_ct) else { continue };
                let wrap_key = recipient_wrap_key(ss_ecdh.raw_secret_bytes(), &ss_kem, eph_pk, kem_ct, &sk.public.bytes);
                if let Some(file_key) = unwrap(&wrap_key, wrapped) {
                    candidates.push(file_key);
                }
            }
        }
        (MODE_PASSWORD, Unlock::Password(password)) => {
            let mut rest = [0u8; SALT_LEN + 4 + WRAPPED];
            read_exact_or_fail(input, &mut rest)?;
            body.extend_from_slice(&rest);
            let iterations = u32::from_be_bytes(rest[SALT_LEN..SALT_LEN + 4].try_into().expect("4 bytes"));
            // Checked before running PBKDF2 (rule R-26).
            if !(PBKDF2_MIN..=PBKDF2_MAX).contains(&iterations) || password.is_empty() || password.len() > 128 {
                return Err(Error::DecryptionFailed);
            }
            let wrap_key = password_wrap_key(password, &rest[..SALT_LEN], iterations);
            if let Some(file_key) = unwrap(&wrap_key, &rest[SALT_LEN + 4..]) {
                candidates.push(file_key);
            }
        }
        _ => return Err(Error::DecryptionFailed),
    }
    let mut stored_mac = [0u8; MAC_LEN];
    read_exact_or_fail(input, &mut stored_mac)?;
    let mut payload_key = None;
    for file_key in &candidates {
        let (mac, key) = file_keys(file_key, psk, &body);
        if bool::from(mac.ct_eq(&stored_mac)) {
            payload_key = Some(key);
            break;
        }
    }
    let payload_key = payload_key.ok_or(Error::DecryptionFailed)?;

    // SPEC section 6. One chunk of look-ahead tells us which chunk is last.
    let cipher = aead(&payload_key);
    const FULL: usize = CHUNK + TAG;
    let mut current = vec![0u8; FULL];
    let mut next = vec![0u8; FULL];
    let mut current_len = read_full(input, &mut current)?;
    let mut index = 0u64;
    loop {
        let next_len = if current_len == FULL { read_full(input, &mut next)? } else { 0 };
        let last = next_len == 0;
        // Too short for a tag, or an empty final chunk after other chunks.
        if current_len < TAG || (current_len == TAG && index > 0) || index >= MAX_CHUNKS {
            return Err(Error::DecryptionFailed);
        }
        let plain = Zeroizing::new(
            cipher
                .decrypt(&Nonce::from(chunk_nonce(index, last)), &current[..current_len])
                .map_err(|_| Error::DecryptionFailed)?,
        );
        output.write_all(&plain)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
        index += 1;
    }
    output.flush()?;
    Ok(())
}
