//! QLE (Quantum Limitless Encryption): post-quantum file encryption.
//!
//! Implements format version 2 (`docs/SPEC.md`), which is written by default,
//! and version 1 (`docs/SPEC-V1.md`), which is always read and written only on
//! request. Section numbers in comments refer to SPEC.md unless they say V1.
//!
//! **Experimental and unaudited. Do not use to protect real data.**
//!
//! ```
//! let secret = qle::SecretKey::generate().unwrap();
//! let public = secret.public_key();
//! let mut file = Vec::new();
//! qle::encrypt(&mut &b"hello"[..], &mut file, &qle::Lock::Recipients(&[public]), None).unwrap();
//! let opened = qle::decrypt(&mut &file[..], &qle::Unlock::SecretKey(&secret), None, None).unwrap();
//! assert_eq!(&opened.plaintext[..], b"hello");
//! assert_eq!(opened.format, qle::Format::V2);
//! ```
#![forbid(unsafe_code)]

mod ct;
mod keys;
mod payload;
mod sign;
mod util;
mod wrap;

use std::io::{self, Read, Write};

#[cfg(feature = "ct-hooks")]
pub use ct::set_public_hook;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

pub use keys::{PublicKey, SecretKey, SigningPublicKey, PUBLIC_KEY_LEN_V1, PUBLIC_KEY_LEN_V2, SIGNING_PUBLIC_KEY_LEN_V1, SIGNING_PUBLIC_KEY_LEN_V2};
pub use payload::CHUNK;
use util::{check_psk, password_ok, random, read_exact_or_fail};
use wrap::WRAPPED;

// ---- Constants (section 2 of both specifications) -----------------------------
const MODE_RECIPIENT: u8 = 0x01;
const MODE_PASSWORD: u8 = 0x02;
const FLAG_PSK: u8 = 0x01;
const FLAG_SIGNED: u8 = 0x02;
const MAC_LEN: usize = 48;
const SALT_LEN: usize = 16;
/// Maximum number of recipients in one file.
pub const MAX_RECIPIENTS: usize = 1024;
/// Length of a pre-shared key in bytes.
pub const PSK_LEN: usize = 32;
/// Version 1: smallest PBKDF2 iteration count a file may use.
pub const PBKDF2_MIN: u32 = 600_000;
/// Version 1: iteration count used by default when encrypting.
pub const PBKDF2_DEFAULT: u32 = 1_000_000;
/// Version 1: largest PBKDF2 iteration count a reader will run.
pub const PBKDF2_MAX: u32 = 10_000_000;
/// Version 2: smallest Argon2id memory, in MiB.
pub const ARGON2_MEMORY_MIN_MIB: u32 = 256;
/// Version 2: Argon2id memory used by default, in MiB.
pub const ARGON2_MEMORY_DEFAULT_MIB: u32 = 1024;
/// Version 2: largest Argon2id memory a reader will use, in MiB.
pub const ARGON2_MEMORY_MAX_MIB: u32 = 2048;
/// Version 2: smallest number of Argon2id passes.
pub const ARGON2_PASSES_MIN: u32 = 1;
/// Version 2: Argon2id passes used by default.
pub const ARGON2_PASSES_DEFAULT: u32 = 3;
/// Version 2: largest number of Argon2id passes a reader will run.
pub const ARGON2_PASSES_MAX: u32 = 4;

/// A QLE format version. Readers identify it from the file's first four bytes,
/// with no fallback from one to the other (section 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// Version 1 (`docs/SPEC-V1.md`): ML-KEM-1024 with P-384, PBKDF2 and ML-DSA-87,
    /// all NIST-approved algorithms.
    V1,
    /// Version 2 (`docs/SPEC.md`), the default: adds FrodoKEM-1344 to the key
    /// exchange, uses Argon2id for passwords, and signs with ML-DSA-87 and ECDSA
    /// P-384 together.
    V2,
}

/// The labels that differ between the versions (section 11).
pub(crate) struct Labels {
    pub(crate) file_key: &'static [u8],
    header_mac: &'static [u8],
    payload: &'static [u8],
    signature_key: &'static [u8],
    pub(crate) signature_block: &'static [u8],
}

const V1_LABELS: Labels = Labels {
    file_key: b"QLE1 file key",
    header_mac: b"QLE1 header mac",
    payload: b"QLE1 payload",
    signature_key: b"QLE1 signature key",
    signature_block: b"QLE1 signature block",
};

const V2_LABELS: Labels = Labels {
    file_key: b"QLE2 file key",
    header_mac: b"QLE2 header mac",
    payload: b"QLE2 payload",
    signature_key: b"QLE2 signature key",
    signature_block: b"QLE2 signature block",
};

impl Format {
    /// The version number, 1 or 2.
    pub const fn number(self) -> u8 {
        match self {
            Format::V1 => 1,
            Format::V2 => 2,
        }
    }

    /// The length of a binary public key of this version.
    pub const fn public_key_len(self) -> usize {
        match self {
            Format::V1 => PUBLIC_KEY_LEN_V1,
            Format::V2 => PUBLIC_KEY_LEN_V2,
        }
    }

    /// The length of a binary signing public key of this version.
    pub const fn signing_public_key_len(self) -> usize {
        match self {
            Format::V1 => SIGNING_PUBLIC_KEY_LEN_V1,
            Format::V2 => SIGNING_PUBLIC_KEY_LEN_V2,
        }
    }

    const fn magic(self) -> &'static [u8; 4] {
        match self {
            Format::V1 => b"QLE1",
            Format::V2 => b"QLE2",
        }
    }

    fn from_magic(magic: &[u8]) -> Option<Self> {
        match magic {
            b"QLE1" => Some(Format::V1),
            b"QLE2" => Some(Format::V2),
            _ => None,
        }
    }

    pub(crate) const fn stanza_len(self) -> usize {
        match self {
            Format::V1 => 97 + 1568 + WRAPPED,
            Format::V2 => 97 + 1568 + 21696 + WRAPPED,
        }
    }

    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Format::V1 => 4627,
            Format::V2 => 4627 + 96,
        }
    }

    const fn signature_block_len(self) -> usize {
        self.signing_public_key_len() + self.signature_len() + payload::TAG
    }

    /// Bytes after the salt in a password header: the stretching parameters and
    /// the wrapped key.
    const fn password_rest_len(self) -> usize {
        match self {
            Format::V1 => 4 + WRAPPED,
            Format::V2 => 4 + 4 + WRAPPED,
        }
    }

    pub(crate) const fn labels(self) -> &'static Labels {
        match self {
            Format::V1 => &V1_LABELS,
            Format::V2 => &V2_LABELS,
        }
    }
}

/// Errors. Every way a file can fail to decrypt gives the one value
/// `DecryptionFailed`, so callers cannot leak why (section 8, rule R-06).
#[derive(Debug)]
pub enum Error {
    /// The file could not be decrypted. No further detail is available by design.
    DecryptionFailed,
    /// A key, password or parameter supplied by the caller is not acceptable.
    InvalidInput(&'static str),
    /// The operating system random generator failed.
    Random,
    /// Reading or writing failed, or memory ran out (`io::ErrorKind::OutOfMemory`).
    Io(io::Error),
    /// A self-check failed: for example, a signature that did not verify right
    /// after it was made. This points to a fault in the machine or a bug.
    Internal(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::DecryptionFailed => write!(f, "decryption failed"),
            Error::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Error::Random => write!(f, "random number generator failed"),
            Error::Io(e) if e.kind() == io::ErrorKind::OutOfMemory => write!(f, "not enough memory"),
            Error::Io(e) => write!(f, "{e}"),
            Error::Internal(what) => write!(f, "internal error: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

// ---- Key schedule (section 5.4) ---------------------------------------------

/// Section 5.4: -> (header MAC, payload key).
fn file_keys(format: Format, file_key: &[u8; 32], psk: Option<&[u8]>, body: &[u8]) -> ([u8; MAC_LEN], Zeroizing<[u8; 32]>) {
    let labels = format.labels();
    let hk = Hkdf::<Sha384>::new(psk, file_key);
    let mut mac_key = Zeroizing::new([0u8; 48]);
    hk.expand(labels.header_mac, &mut mac_key[..]).expect("valid HKDF length");
    let mut m = <Hmac<Sha384> as hmac::KeyInit>::new_from_slice(&mac_key[..]).expect("any key length");
    m.update(body);
    let mac: [u8; MAC_LEN] = m.finalize().into_bytes().into();
    let mut payload_key = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[labels.payload, &mac], &mut payload_key[..]).expect("valid HKDF length");
    (mac, payload_key)
}

/// Section 9: the key that encrypts the signature block.
fn signature_key(format: Format, file_key: &[u8; 32], psk: Option<&[u8]>, mac: &[u8; MAC_LEN]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha384>::new(psk, file_key);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[format.labels().signature_key, mac], &mut key[..]).expect("valid HKDF length");
    key
}

// ---- Encryption (section 7) --------------------------------------------------

/// How a password is stretched. The choice also sets the file's format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordKdf {
    /// Version 2: Argon2id with `memory_mib` MiB (256 to 2048) and `passes`
    /// passes (1 to 4), four lanes.
    Argon2id {
        /// Memory in MiB.
        memory_mib: u32,
        /// Number of passes over the memory.
        passes: u32,
    },
    /// Version 1: PBKDF2-HMAC-SHA-512 with 600,000 to 10,000,000 iterations.
    Pbkdf2 {
        /// Iteration count.
        iterations: u32,
    },
}

impl Default for PasswordKdf {
    /// Argon2id with 1024 MiB and 3 passes.
    fn default() -> Self {
        PasswordKdf::Argon2id { memory_mib: ARGON2_MEMORY_DEFAULT_MIB, passes: ARGON2_PASSES_DEFAULT }
    }
}

impl PasswordKdf {
    /// The format version a file made with this setting has.
    pub fn format(&self) -> Format {
        match self {
            PasswordKdf::Argon2id { .. } => Format::V2,
            PasswordKdf::Pbkdf2 { .. } => Format::V1,
        }
    }

    /// Whether the parameters are within what every reader accepts (R-26).
    pub fn in_range(&self) -> bool {
        match *self {
            PasswordKdf::Argon2id { memory_mib, passes } => {
                (ARGON2_MEMORY_MIN_MIB..=ARGON2_MEMORY_MAX_MIB).contains(&memory_mib) && (ARGON2_PASSES_MIN..=ARGON2_PASSES_MAX).contains(&passes)
            }
            PasswordKdf::Pbkdf2 { iterations } => (PBKDF2_MIN..=PBKDF2_MAX).contains(&iterations),
        }
    }
}

/// What a file is encrypted to.
pub enum Lock<'a> {
    /// One to 1024 public keys, all of the same format version; that version is
    /// the file's.
    Recipients(&'a [PublicKey]),
    /// A password of 1 to 128 bytes containing no zero byte. `kdf` sets how it is
    /// stretched and, with that, the file's version.
    Password {
        /// The password bytes. Applications should normalise text to NFC first.
        password: &'a [u8],
        /// How to stretch it; [`PasswordKdf::default`] is Argon2id, version 2.
        kdf: PasswordKdf,
    },
}

impl Lock<'_> {
    /// Check the lock and return the format version it produces.
    fn format(&self) -> Result<Format, Error> {
        match self {
            Lock::Recipients(recipients) => {
                let first = recipients.first().ok_or(Error::InvalidInput("need 1 to 1024 recipients"))?;
                if recipients.len() > MAX_RECIPIENTS {
                    return Err(Error::InvalidInput("need 1 to 1024 recipients"));
                }
                if recipients.iter().any(|r| r.format() != first.format()) {
                    return Err(Error::InvalidInput("recipients mix version 1 and version 2 public keys"));
                }
                Ok(first.format())
            }
            Lock::Password { password, kdf } => {
                if !password_ok(password) {
                    return Err(Error::InvalidInput("password must be 1 to 128 bytes with no zero byte"));
                }
                if !kdf.in_range() {
                    return Err(Error::InvalidInput("password stretching parameters out of range"));
                }
                Ok(kdf.format())
            }
        }
    }
}

/// Encrypt everything from `input` to `output`.
///
/// The format version follows from `lock`: the recipients' keys, or the
/// password stretching chosen. `psk` is an optional pre-shared key that the
/// reader must also supply: exactly 32 bytes, which must be random (an all-zero
/// key is refused).
///
/// On error, part of the file may already have been written: discard `output`.
pub fn encrypt(input: &mut impl Read, output: &mut impl Write, lock: &Lock, psk: Option<&[u8]>) -> Result<(), Error> {
    encrypt_inner(input, output, lock, psk, None)
}

/// Like [`encrypt`], and also signs the file with `signer` (section 9): with
/// ML-DSA-87 and ECDSA P-384 in a version 2 file, with ML-DSA-87 in a version 1
/// file. Only those who can decrypt the file can see who signed it.
pub fn encrypt_signed(input: &mut impl Read, output: &mut impl Write, lock: &Lock, psk: Option<&[u8]>, signer: &SecretKey) -> Result<(), Error> {
    encrypt_inner(input, output, lock, psk, Some(signer))
}

fn encrypt_inner(input: &mut impl Read, output: &mut impl Write, lock: &Lock, psk: Option<&[u8]>, signer: Option<&SecretKey>) -> Result<(), Error> {
    if !check_psk(psk) {
        return Err(Error::InvalidInput("pre-shared key must be exactly 32 bytes and not all zero"));
    }
    let format = lock.format()?;
    let mut file_key = Zeroizing::new([0u8; 32]);
    random(&mut file_key[..])?;
    let flags = if psk.is_some() { FLAG_PSK } else { 0 } | if signer.is_some() { FLAG_SIGNED } else { 0 };
    let mut body = format.magic().to_vec();
    match lock {
        Lock::Recipients(recipients) => {
            body.extend_from_slice(&[MODE_RECIPIENT, flags]);
            body.extend_from_slice(&(recipients.len() as u16).to_be_bytes());
            // Independent per recipient, and slow for FrodoKEM: in parallel.
            for stanza in util::par_map(recipients, |r| wrap::make_stanza(r, &file_key)) {
                body.extend_from_slice(&stanza?);
            }
        }
        Lock::Password { password, kdf } => {
            let mut salt = [0u8; SALT_LEN];
            random(&mut salt)?;
            body.extend_from_slice(&[MODE_PASSWORD, flags]);
            body.extend_from_slice(&salt);
            let wrap_key = match *kdf {
                PasswordKdf::Pbkdf2 { iterations } => {
                    body.extend_from_slice(&iterations.to_be_bytes());
                    wrap::password_wrap_key_v1(password, &salt, iterations)
                }
                PasswordKdf::Argon2id { memory_mib, passes } => {
                    body.extend_from_slice(&memory_mib.to_be_bytes());
                    body.extend_from_slice(&passes.to_be_bytes());
                    wrap::password_wrap_key_v2(password, &salt, memory_mib, passes)?
                }
            };
            body.extend_from_slice(&wrap::wrap(format, &wrap_key, &file_key)?);
        }
    }
    let (mut mac, payload_key) = file_keys(format, &file_key, psk, &body);
    // The header MAC goes into the file: public by design, like the stanzas.
    ct::public_bytes(&mut mac);
    output.write_all(&body)?;
    output.write_all(&mac)?;
    let root = payload::seal_all(input, output, &payload_key, signer.is_some())?;
    if let Some(signer) = signer {
        let sig_key = signature_key(format, &file_key, psk, &mac);
        output.write_all(&sign::make_block(format, signer, &sig_key, &mac, &root)?)?;
    }
    output.flush()?;
    Ok(())
}

// ---- Decryption (section 8) --------------------------------------------------

/// What a file is decrypted with.
pub enum Unlock<'a> {
    /// A recipient's secret key, for files encrypted to public keys. One secret
    /// key opens files of both versions.
    SecretKey(&'a SecretKey),
    /// The password, for files encrypted with a password.
    Password(&'a [u8]),
}

/// A file decrypted in full by [`decrypt`].
pub struct Decrypted {
    /// The plaintext, wiped from memory when dropped.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The key that signed the file, or `None` for an unsigned file.
    pub signer: Option<SigningPublicKey>,
    /// The file's format version.
    pub format: Format,
}

/// What [`decrypt_streaming`] reports once the whole file has been checked.
pub struct Opened {
    /// The key that signed the file, or `None` for an unsigned file.
    pub signer: Option<SigningPublicKey>,
    /// The file's format version.
    pub format: Format,
}

/// Decrypt a whole file in memory. The plaintext is returned only if
/// everything checks: every chunk, and the signature of a signed file. On any
/// failure nothing is returned, and the partial plaintext is wiped (R-30).
///
/// If `expected_sender` is given, the file must be signed by exactly that key
/// (of the file's version); anything else is `DecryptionFailed`. Without it, a
/// signed file is still verified and its signer is reported.
///
/// For files too large for memory, see [`decrypt_streaming`].
pub fn decrypt(input: &mut impl Read, unlock: &Unlock, psk: Option<&[u8]>, expected_sender: Option<&SigningPublicKey>) -> Result<Decrypted, Error> {
    let mut sink = util::SecretBuffer::default();
    let opened = decrypt_streaming(input, &mut sink, unlock, psk, expected_sender)?;
    Ok(Decrypted { plaintext: sink.into_inner(), signer: opened.signer, format: opened.format })
}

/// Decrypt from `input` to `output` without holding the file in memory.
///
/// Plaintext is written in batches, each only after every chunk in it has been
/// verified. If a later batch fails, or the signature of a signed file (checked
/// last) fails, `Err` is returned **after** earlier plaintext has been written.
/// Treat everything written as unverified until this returns `Ok`, and discard
/// it on error (R-30); the `qle` tool writes to a temporary file for this
/// reason.
pub fn decrypt_streaming(
    input: &mut impl Read,
    output: &mut impl Write,
    unlock: &Unlock,
    psk: Option<&[u8]>,
    expected_sender: Option<&SigningPublicKey>,
) -> Result<Opened, Error> {
    let mut head = [0u8; 6];
    read_exact_or_fail(input, &mut head)?;
    let format = Format::from_magic(&head[..4]).ok_or(Error::DecryptionFailed)?;
    let (mode, flags) = (head[4], head[5]);
    if flags & !(FLAG_PSK | FLAG_SIGNED) != 0 || (flags & FLAG_PSK != 0) != psk.is_some() || !check_psk(psk) {
        return Err(Error::DecryptionFailed);
    }
    let signed = flags & FLAG_SIGNED != 0;
    // A named sender must have signed, with a key of this file's version.
    if expected_sender.is_some_and(|expected| !signed || expected.format() != format) {
        return Err(Error::DecryptionFailed);
    }
    let mut body = head.to_vec();
    let candidates: Vec<wrap::FileKey> = match (mode, unlock) {
        (MODE_RECIPIENT, Unlock::SecretKey(secret)) => {
            let mut count_bytes = [0u8; 2];
            read_exact_or_fail(input, &mut count_bytes)?;
            let count = u16::from_be_bytes(count_bytes) as usize;
            // Checked before any stanza is read.
            if count == 0 || count > MAX_RECIPIENTS {
                return Err(Error::DecryptionFailed);
            }
            body.extend_from_slice(&count_bytes);
            let start = body.len();
            body.resize(start + count * format.stanza_len(), 0);
            read_exact_or_fail(input, &mut body[start..])?;
            // Every stanza is tried, in parallel; a stanza that fails is skipped.
            let stanzas: Vec<&[u8]> = body[start..].chunks(format.stanza_len()).collect();
            util::par_map(&stanzas, |stanza| wrap::open_stanza(format, secret, stanza)).into_iter().flatten().collect()
        }
        (MODE_PASSWORD, Unlock::Password(password)) => {
            let mut rest = vec![0u8; SALT_LEN + format.password_rest_len()];
            read_exact_or_fail(input, &mut rest)?;
            body.extend_from_slice(&rest);
            let (salt, rest) = rest.split_at(SALT_LEN);
            let (params, wrapped) = rest.split_at(rest.len() - WRAPPED);
            let word = |i: usize| u32::from_be_bytes(params[4 * i..4 * i + 4].try_into().expect("4 bytes"));
            let kdf = match format {
                Format::V1 => PasswordKdf::Pbkdf2 { iterations: word(0) },
                Format::V2 => PasswordKdf::Argon2id { memory_mib: word(0), passes: word(1) },
            };
            // Checked before any stretching is run (R-26).
            if !kdf.in_range() || !password_ok(password) {
                return Err(Error::DecryptionFailed);
            }
            let wrap_key = match kdf {
                PasswordKdf::Pbkdf2 { iterations } => wrap::password_wrap_key_v1(password, salt, iterations),
                PasswordKdf::Argon2id { memory_mib, passes } => wrap::password_wrap_key_v2(password, salt, memory_mib, passes)?,
            };
            wrap::unwrap(format, &wrap_key, wrapped).into_iter().collect()
        }
        _ => return Err(Error::DecryptionFailed),
    };
    let mut stored_mac = [0u8; MAC_LEN];
    read_exact_or_fail(input, &mut stored_mac)?;
    // A writer wraps the same file key in every stanza, so every stanza that
    // opens for this reader must give the same key (section 8, step 3). Keys
    // that differ are refused before any header MAC is computed: otherwise a
    // file of 1024 stanzas, each wrapping another key, would cost one MAC over
    // its whole 24 MB header per stanza. The keys are compared in constant
    // time; whether they all agree is public, since the file is then refused.
    let (file_key, others) = candidates.split_first().ok_or(Error::DecryptionFailed)?;
    let agree = others.iter().fold(Choice::from(1), |agree, other| agree & file_key[..].ct_eq(&other[..]));
    if !ct::public_bool(bool::from(agree)) {
        return Err(Error::DecryptionFailed);
    }
    let (mac, payload_key) = file_keys(format, file_key, psk, &body);
    // Whether the MAC matched is public: the file opens or not.
    if !ct::public_bool(bool::from(mac.ct_eq(&stored_mac))) {
        return Err(Error::DecryptionFailed);
    }
    let sig_key = signature_key(format, file_key, psk, &mac);
    drop(candidates);
    // A signed file ends with the signature block; keep it out of the payload.
    let mut held = payload::Holdback::new(input, if signed { format.signature_block_len() } else { 0 });
    let root = payload::open_all(&mut held, output, &payload_key, signed)?;
    output.flush()?;
    if !signed {
        return Ok(Opened { signer: None, format });
    }
    let signer = sign::open_block(format, &held.pending, &sig_key, &stored_mac, &root).ok_or(Error::DecryptionFailed)?;
    match expected_sender {
        Some(expected) if !bool::from(expected.bytes.ct_eq(&signer.bytes)) => Err(Error::DecryptionFailed),
        _ => Ok(Opened { signer: Some(signer), format }),
    }
}
