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
#[allow(deprecated)]
#[cfg(not(all(feature = "fast-aes", not(target_arch = "wasm32"))))]
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024};
use p384::elliptic_curve::bigint::{NonZero, U448};
use p384::elliptic_curve::sec1::ToSec1Point;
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
/// Length of a pre-shared key in bytes.
pub const PSK_LEN: usize = 32;
/// Smallest PBKDF2 iteration count a file may use.
pub const PBKDF2_MIN: u32 = 600_000;
/// Iteration count used by default when encrypting.
pub const PBKDF2_DEFAULT: u32 = 1_000_000;
/// Largest PBKDF2 iteration count a reader will run.
pub const PBKDF2_MAX: u32 = 10_000_000;
/// The P-384 group order minus one, left-padded to 448 bits.
const P384_N_MINUS_1: &str =
    "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972";
const PUB_PREFIX: &str = "QLE1PUB_";
const SEC_PREFIX: &str = "QLE1SEC_";

/// Errors. Every way a file can fail to decrypt gives the one value
/// `DecryptionFailed`, so callers cannot leak why (SPEC section 8, rule R-06).
/// `Io` is reserved for failures of the reader or writer themselves.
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
    getrandom::fill(buf).map_err(|_| Error::Random)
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
        let mut wide = Zeroizing::new([0u8; 56]);
        wide.copy_from_slice(&okm[..56]);
        let ec = scalar_from_wide(&wide);
        let mut kem_seed = [0u8; 64];
        kem_seed.copy_from_slice(&okm[56..]);
        let kem = DecapsulationKey::<MlKem1024>::from_seed(kem_seed.into());
        kem_seed.zeroize();
        let mut bytes = ec.public_key().to_sec1_point(false).as_bytes().to_vec();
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

/// SPEC section 3: d = (x mod (n - 1)) + 1 for a 56-byte value x, using a
/// remainder that is constant-time in x. The result is always in [1, n - 1].
fn scalar_from_wide(wide: &[u8; 56]) -> p384::SecretKey {
    let modulus = NonZero::new(U448::from_be_hex(P384_N_MINUS_1)).expect("constant is non-zero");
    let d = U448::from_be_slice(wide).rem(&modulus).wrapping_add(&U448::ONE);
    let mut d_wide = Zeroizing::new([0u8; 56]);
    d_wide.copy_from_slice(d.to_be_bytes().as_ref());
    p384::SecretKey::from_slice(&d_wide[8..]).expect("scalar is in range by construction")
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
    let mut m = <Hmac<Sha384> as hmac::KeyInit>::new_from_slice(&mac_key[..]).expect("any key length");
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

/// 1 to 128 bytes and no zero byte: HMAC pads keys with zeros, so a trailing
/// zero byte would give an equivalent password (rule R-27a).
fn password_ok(password: &[u8]) -> bool {
    !password.is_empty() && password.len() <= 128 && !password.contains(&0)
}

fn check_psk(psk: Option<&[u8]>) -> bool {
    psk.is_none_or(|p| p.len() == PSK_LEN)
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

// ---- Payload batches (SPEC section 6) ---------------------------------------
// Chunks are independent, so a batch of them is processed on several threads.

const FULL: usize = CHUNK + TAG;
const CHUNKS_PER_WORKER: usize = 16;

/// AES-256-GCM for payload chunks. With the `fast-aes` feature (default, native
/// builds only) this is AWS-LC's hardware-accelerated implementation; otherwise
/// it is the pure-Rust `aes-gcm` crate. Both produce identical bytes.
struct ChunkCipher {
    #[cfg(all(feature = "fast-aes", not(target_arch = "wasm32")))]
    key: aws_lc_rs::aead::LessSafeKey,
    #[cfg(not(all(feature = "fast-aes", not(target_arch = "wasm32"))))]
    key: Aes256Gcm,
}

#[cfg(all(feature = "fast-aes", not(target_arch = "wasm32")))]
impl ChunkCipher {
    fn new(key: &[u8; 32]) -> Self {
        use aws_lc_rs::aead::{LessSafeKey, UnboundKey, AES_256_GCM};
        ChunkCipher { key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32-byte key")) }
    }

    /// `out` is `plain.len() + TAG` bytes.
    fn seal(&self, nonce: [u8; 12], plain: &[u8], out: &mut [u8]) -> bool {
        use aws_lc_rs::aead::{Aad, Nonce};
        let (body, tag_out) = out.split_at_mut(plain.len());
        body.copy_from_slice(plain);
        match self.key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), body) {
            Ok(tag) => {
                tag_out.copy_from_slice(tag.as_ref());
                true
            }
            Err(_) => false,
        }
    }

    /// `piece` is ciphertext followed by its tag; `out` is `piece.len() - TAG` bytes.
    fn open(&self, nonce: [u8; 12], piece: &[u8], out: &mut [u8]) -> bool {
        use aws_lc_rs::aead::{Aad, Nonce};
        let (body, tag) = piece.split_at(piece.len() - TAG);
        self.key.open_separate_gather(Nonce::assume_unique_for_key(nonce), Aad::empty(), body, tag, out).is_ok()
    }
}

// The in-place API is deprecated upstream in favour of an in/out API; it is
// kept here until the replacement is stable across the versions we support.
#[allow(deprecated)]
#[cfg(not(all(feature = "fast-aes", not(target_arch = "wasm32"))))]
impl ChunkCipher {
    fn new(key: &[u8; 32]) -> Self {
        ChunkCipher { key: aead(key) }
    }

    /// `out` is `plain.len() + TAG` bytes.
    fn seal(&self, nonce: [u8; 12], plain: &[u8], out: &mut [u8]) -> bool {
        let (body, tag_out) = out.split_at_mut(plain.len());
        body.copy_from_slice(plain);
        match self.key.encrypt_in_place_detached(&Nonce::from(nonce), b"", body) {
            Ok(tag) => {
                tag_out.copy_from_slice(&tag);
                true
            }
            Err(_) => false,
        }
    }

    /// `piece` is ciphertext followed by its tag; `out` is `piece.len() - TAG` bytes.
    fn open(&self, nonce: [u8; 12], piece: &[u8], out: &mut [u8]) -> bool {
        let (body, tag) = piece.split_at(piece.len() - TAG);
        let Ok(tag) = <[u8; TAG]>::try_from(tag) else { return false };
        out.copy_from_slice(body);
        self.key.decrypt_in_place_detached(&Nonce::from(nonce), b"", out, &tag.into()).is_ok()
    }
}

fn workers() -> usize {
    #[cfg(target_arch = "wasm32")]
    {
        1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::available_parallelism().map_or(1, |n| n.get()).min(16)
    }
}

/// Run `job(group_index, input_group, output_group)` for matching groups of
/// `per` chunks, on up to `threads` threads. Returns false if any job failed.
fn for_each_group<F>(threads: usize, chunks: usize, input: &[u8], in_size: usize, output: &mut [u8], out_size: usize, job: F) -> bool
where
    F: Fn(usize, &[u8], &mut [u8]) -> bool + Sync,
{
    let per = chunks.div_ceil(threads.max(1)).max(1);
    let groups = input.chunks(per * in_size).zip(output.chunks_mut(per * out_size)).enumerate();
    if threads <= 1 || chunks <= 1 {
        return groups.map(|(g, (i, o))| job(g * per, i, o)).fold(true, |a, b| a & b);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let job = &job;
        std::thread::scope(|scope| {
            let handles: Vec<_> = groups.map(|(g, (i, o))| scope.spawn(move || job(g * per, i, o))).collect();
            handles.into_iter().map(|h| h.join().unwrap_or(false)).fold(true, |a, b| a & b)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        groups.map(|(g, (i, o))| job(g * per, i, o)).fold(true, |a, b| a & b)
    }
}

/// Encrypt one batch of plaintext into `sealed`. Returns the next chunk index.
fn seal_batch(cipher: &ChunkCipher, first: u64, last_batch: bool, input: &[u8], sealed: &mut Vec<u8>, threads: usize) -> Result<u64, Error> {
    // An empty batch only happens for an empty plaintext: one empty final chunk.
    let chunks = input.len().div_ceil(CHUNK).max(1);
    let end = first + chunks as u64;
    if end > MAX_CHUNKS {
        return Err(Error::InvalidInput("input too large"));
    }
    // No clear(): every byte is overwritten below, so skip the zero-fill.
    sealed.resize(input.len() + chunks * TAG, 0);
    let seal_one = |index: u64, plain: &[u8], out: &mut [u8]| -> bool {
        cipher.seal(chunk_nonce(index, last_batch && index == end - 1), plain, out)
    };
    let ok = if input.is_empty() {
        seal_one(first, &[], &mut sealed[..])
    } else {
        for_each_group(threads, chunks, input, CHUNK, sealed, FULL, |start, group_in, group_out| {
            group_in
                .chunks(CHUNK)
                .zip(group_out.chunks_mut(FULL))
                .enumerate()
                .all(|(j, (plain, out))| seal_one(first + (start + j) as u64, plain, out))
        })
    };
    if ok {
        Ok(end)
    } else {
        Err(Error::InvalidInput("encryption failed"))
    }
}

/// Verify and decrypt one batch into `plain`. Nothing is returned unless every
/// chunk in the batch verifies. Returns the next chunk index.
fn open_batch(cipher: &ChunkCipher, first: u64, last_batch: bool, input: &[u8], plain: &mut Vec<u8>, threads: usize) -> Result<u64, Error> {
    let chunks = input.len().div_ceil(FULL);
    let end = first + chunks as u64;
    let tail = input.len() - (chunks.max(1) - 1) * FULL;
    // No chunk at all, a chunk too short for a tag, an empty final chunk after
    // other chunks, or too many chunks.
    if chunks == 0 || tail < TAG || (tail == TAG && end > 1) || end > MAX_CHUNKS {
        plain.zeroize();
        plain.clear();
        return Err(Error::DecryptionFailed);
    }
    let open_one = |index: u64, piece: &[u8], out: &mut [u8]| -> bool {
        cipher.open(chunk_nonce(index, last_batch && index == end - 1), piece, out)
    };
    plain.resize(input.len() - chunks * TAG, 0);
    let ok = if plain.is_empty() {
        open_one(first, input, &mut [])
    } else {
        for_each_group(threads, chunks, input, FULL, plain, CHUNK, |start, group_in, group_out| {
            group_in
                .chunks(FULL)
                .zip(group_out.chunks_mut(CHUNK))
                .enumerate()
                .map(|(j, (piece, out))| open_one(first + (start + j) as u64, piece, out))
                .fold(true, |a, b| a & b)
        })
    };
    if ok {
        Ok(end)
    } else {
        plain.zeroize();
        plain.clear();
        Err(Error::DecryptionFailed)
    }
}

// ---- Encryption (SPEC section 7) --------------------------------------------

/// What a file is encrypted to.
pub enum Lock<'a> {
    /// One to 1024 public keys.
    Recipients(&'a [PublicKey]),
    /// A password of 1 to 128 bytes containing no zero byte, with a PBKDF2 iteration count.
    Password { password: &'a [u8], iterations: u32 },
}

fn make_stanza(recipient: &PublicKey, file_key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let ec_pk = parse_point(&recipient.bytes[..EC_PK]).ok_or(Error::InvalidInput("bad public key"))?;
    let kem_pk = parse_kem_key(&recipient.bytes[EC_PK..]).ok_or(Error::InvalidInput("bad public key"))?;
    // A fresh ephemeral key, from the same operating-system generator as every
    // other secret (rule R-11).
    let mut wide = Zeroizing::new([0u8; 56]);
    random(&mut wide[..])?;
    let eph = scalar_from_wide(&wide);
    let eph_pk = eph.public_key().to_sec1_point(false);
    let ss_ecdh = p384::ecdh::diffie_hellman(eph.to_nonzero_scalar(), ec_pk.as_affine());
    // FIPS 203 encapsulation with 32 fresh random bytes from the same
    // operating-system generator as every other secret (rule R-11).
    let mut m = Zeroizing::new([0u8; 32]);
    random(&mut m[..])?;
    let mut m_array = (*m).into();
    let (kem_ct, mut ss_kem) = kem_pk.encapsulate_deterministic(&m_array);
    m_array.zeroize();
    let wrap_key = recipient_wrap_key(ss_ecdh.raw_secret_bytes(), &ss_kem, eph_pk.as_bytes(), &kem_ct, &recipient.bytes);
    ss_kem.zeroize();
    let mut stanza = Vec::with_capacity(STANZA);
    stanza.extend_from_slice(eph_pk.as_bytes());
    stanza.extend_from_slice(&kem_ct);
    stanza.extend_from_slice(&wrap(&wrap_key, file_key));
    Ok(stanza)
}

/// Encrypt everything from `input` to `output`.
///
/// `psk` is an optional pre-shared key of exactly 32 bytes that the reader must
/// also supply.
pub fn encrypt(input: &mut impl Read, output: &mut impl Write, lock: &Lock, psk: Option<&[u8]>) -> Result<(), Error> {
    if !check_psk(psk) {
        return Err(Error::InvalidInput("pre-shared key must be exactly 32 bytes"));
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
            if !password_ok(password) {
                return Err(Error::InvalidInput("password must be 1 to 128 bytes with no zero byte"));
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

    // SPEC section 6. One batch of look-ahead tells us which chunk is last.
    let cipher = ChunkCipher::new(&payload_key);
    let threads = workers();
    let batch = threads * CHUNKS_PER_WORKER * CHUNK;
    let mut current = Zeroizing::new(vec![0u8; batch]);
    let mut next = Zeroizing::new(vec![0u8; batch]);
    let mut sealed = Vec::new();
    let mut current_len = read_full(input, &mut current)?;
    let mut index = 0u64;
    loop {
        let next_len = if current_len == batch { read_full(input, &mut next)? } else { 0 };
        let last = next_len == 0;
        index = seal_batch(&cipher, index, last, &current[..current_len], &mut sealed, threads)?;
        output.write_all(&sealed)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
    output.flush()?;
    Ok(())
}

// ---- Decryption (SPEC section 8) --------------------------------------------

/// What a file is decrypted with.
pub enum Unlock<'a> {
    /// A recipient's secret key, for files encrypted to public keys.
    SecretKey(&'a SecretKey),
    /// The password, for files encrypted with a password.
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
/// This is a streaming reader: plaintext is written in batches, each only after
/// every chunk in it has been verified. If a later batch fails, `Err` is returned
/// **after** earlier plaintext has been written. Callers that need all-or-nothing behaviour must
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
                let Ok(mut ss_kem) = sk.kem.decapsulate_slice(kem_ct) else { continue };
                let wrap_key = recipient_wrap_key(ss_ecdh.raw_secret_bytes(), &ss_kem, eph_pk, kem_ct, &sk.public.bytes);
                ss_kem.zeroize();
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
            if !(PBKDF2_MIN..=PBKDF2_MAX).contains(&iterations) || !password_ok(password) {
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

    // SPEC section 6. One batch of look-ahead tells us which chunk is last.
    // A batch is written only after every chunk in it has verified.
    let cipher = ChunkCipher::new(&payload_key);
    let threads = workers();
    let batch = threads * CHUNKS_PER_WORKER * FULL;
    let mut current = vec![0u8; batch];
    let mut next = vec![0u8; batch];
    let mut plain = Zeroizing::new(Vec::new());
    let mut current_len = read_full(input, &mut current)?;
    let mut index = 0u64;
    loop {
        let next_len = if current_len == batch { read_full(input, &mut next)? } else { 0 };
        let last = next_len == 0;
        index = open_batch(&cipher, index, last, &current[..current_len], &mut plain, threads)?;
        output.write_all(&plain)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
    output.flush()?;
    Ok(())
}
