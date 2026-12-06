//! Keys (section 3 of both specifications).

use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use ml_dsa::MlDsa87;
use ml_kem::kem::KeyExport;
use ml_kem::{DecapsulationKey, MlKem1024};
use zeroize::{Zeroize, Zeroizing};

use crate::util::{derive, encode_point, fingerprint, parse_kem_key, parse_point, random, scalar_from_wide, trim_key_text, EC_PK, KEY_TEXT_SPACE};
use crate::{Error, Format};

/// FrodoKEM-1344-SHAKE, the standard (salted) variant.
pub(crate) const FRODO: frodo_kem_rs::Algorithm = frodo_kem_rs::Algorithm::FrodoKem1344Shake;

pub(crate) const KEM_PK: usize = 1568;
pub(crate) const FRODO_PK: usize = 21520;
pub(crate) const MLDSA_PK: usize = 2592;

/// Length of a binary version 1 public key.
pub const PUBLIC_KEY_LEN_V1: usize = EC_PK + KEM_PK;
/// Length of a binary version 2 public key.
pub const PUBLIC_KEY_LEN_V2: usize = EC_PK + KEM_PK + FRODO_PK;
/// Length of a binary version 1 signing public key (ML-DSA-87).
pub const SIGNING_PUBLIC_KEY_LEN_V1: usize = MLDSA_PK;
/// Length of a binary version 2 signing public key (ML-DSA-87 and ECDSA P-384).
pub const SIGNING_PUBLIC_KEY_LEN_V2: usize = MLDSA_PK + EC_PK;

const SEC_PREFIX: &str = "QLE1SEC_";

/// A QLE secret key: a 32-byte seed from which every key pair of both format
/// versions is derived, each under its own label.
pub struct SecretKey {
    seed: Zeroizing<[u8; 32]>,
    pub(crate) v1: ExchangeKeys,
    pub(crate) v2: ExchangeKeys,
    pub(crate) frodo: frodo_kem_rs::DecryptionKey,
}

/// The key-exchange half of one version's key pair.
pub(crate) struct ExchangeKeys {
    pub(crate) ec: p384::SecretKey,
    pub(crate) kem: DecapsulationKey<MlKem1024>,
    pub(crate) public: PublicKey,
}

impl SecretKey {
    /// Generate a new secret key from the operating system random generator.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        random(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// Derive every key pair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // Version 1 (SPEC-V1 section 3): one HKDF output split into the P-384
        // scalar and the ML-KEM seed.
        let okm = derive::<120>(seed, b"QLE1 keygen");
        let ec = scalar_from_wide(okm[..56].try_into().expect("56 bytes"));
        let kem = kem_from_seed(&okm[56..]);
        let mut bytes = encode_point(&ec.public_key()).to_vec();
        bytes.extend_from_slice(&kem.encapsulation_key().to_bytes());
        crate::ct::public_bytes(&mut bytes);
        let v1 = ExchangeKeys { ec, kem, public: PublicKey { bytes, format: Format::V1 } };

        // Version 2 (section 3): one label per component.
        let ec = scalar_from_wide(&derive::<56>(seed, b"QLE2 keygen P-384"));
        let kem = kem_from_seed(&derive::<64>(seed, b"QLE2 keygen ML-KEM-1024")[..]);
        let frodo_seed = derive::<112>(seed, b"QLE2 keygen FrodoKEM-1344-SHAKE");
        let (frodo_public, frodo) = FRODO.generate_keypair_from_seed(&frodo_seed[..]).expect("112-byte seed");
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN_V2);
        bytes.extend_from_slice(&encode_point(&ec.public_key()));
        bytes.extend_from_slice(&kem.encapsulation_key().to_bytes());
        bytes.extend_from_slice(frodo_public.value());
        crate::ct::public_bytes(&mut bytes);
        let v2 = ExchangeKeys { ec, kem, public: PublicKey { bytes, format: Format::V2 } };

        SecretKey { seed: Zeroizing::new(*seed), v1, v2, frodo }
    }

    /// The version 2 public key, the one to give to people who encrypt to you.
    pub fn public_key(&self) -> PublicKey {
        self.v2.public.clone()
    }

    /// The public key for one format version.
    pub fn public_key_for(&self, format: Format) -> PublicKey {
        self.exchange(format).public.clone()
    }

    pub(crate) fn exchange(&self, format: Format) -> &ExchangeKeys {
        match format {
            Format::V1 => &self.v1,
            Format::V2 => &self.v2,
        }
    }

    /// The version 2 signing public key, which others use to check files you sign.
    pub fn signing_public_key(&self) -> SigningPublicKey {
        self.signing_public_key_for(Format::V2)
    }

    /// The signing public key for one format version.
    pub fn signing_public_key_for(&self, format: Format) -> SigningPublicKey {
        let mut bytes = match format {
            Format::V1 => self.mldsa_v1(),
            Format::V2 => self.mldsa_v2(),
        }
        .verifying_key()
        .encode()
        .to_vec();
        if format == Format::V2 {
            bytes.extend_from_slice(&encode_point(&self.ecdsa_v2().public_key()));
        }
        crate::ct::public_bytes(&mut bytes);
        SigningPublicKey { bytes, format }
    }

    /// SPEC-V1 section 3: the version 1 ML-DSA-87 signing key.
    pub(crate) fn mldsa_v1(&self) -> ml_dsa::ExpandedSigningKey<MlDsa87> {
        mldsa_from_xi(&derive::<32>(&self.seed[..], b"QLE1 signing keygen"))
    }

    /// Section 3: the version 2 ML-DSA-87 signing key.
    pub(crate) fn mldsa_v2(&self) -> ml_dsa::ExpandedSigningKey<MlDsa87> {
        mldsa_from_xi(&derive::<32>(&self.seed[..], b"QLE2 keygen ML-DSA-87"))
    }

    /// Section 3: the version 2 ECDSA P-384 private key `d_sig`.
    pub(crate) fn ecdsa_v2(&self) -> p384::SecretKey {
        scalar_from_wide(&derive::<56>(&self.seed[..], b"QLE2 keygen ECDSA P-384"))
    }

    /// Text form: `QLE1SEC_` followed by base64url. One seed serves both versions,
    /// so the prefix stays the version 1 one.
    pub fn to_text(&self) -> Zeroizing<String> {
        // Encoded in place, in constant time, so no copy of the seed is left.
        let mut body = Zeroizing::new([0u8; 43]);
        let encoded = Base64UrlUnpadded::encode(&self.seed[..], &mut body[..]).expect("43 bytes encode 32");
        let mut text = Zeroizing::new(String::with_capacity(SEC_PREFIX.len() + 43));
        text.push_str(SEC_PREFIX);
        text.push_str(encoded);
        text
    }

    /// Parse the text form.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        // Only the 43 characters after the prefix are secret. The whitespace and
        // prefix around them are examined; they themselves go only to the
        // constant-time decoder (base64ct does no table lookups on the text).
        let rest = text.trim_start_matches(KEY_TEXT_SPACE).strip_prefix(SEC_PREFIX).ok_or(Error::InvalidInput("not a QLE secret key"))?;
        let Some((body, after)) = rest.as_bytes().split_at_checked(43) else {
            return Err(Error::InvalidInput("bad secret key length"));
        };
        if !after.iter().all(|&b| KEY_TEXT_SPACE.contains(&char::from(b))) {
            return Err(Error::InvalidInput("bad secret key length"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        match Base64UrlUnpadded::decode(body, &mut seed[..]) {
            Ok(decoded) if decoded.len() == 32 => Ok(Self::from_seed(&seed)),
            _ => Err(Error::InvalidInput("bad secret key encoding")),
        }
    }
}

fn kem_from_seed(seed: &[u8]) -> DecapsulationKey<MlKem1024> {
    let mut array: [u8; 64] = seed.try_into().expect("64 bytes");
    let key = DecapsulationKey::<MlKem1024>::from_seed(array.into());
    array.zeroize();
    key
}

fn mldsa_from_xi(xi: &[u8; 32]) -> ml_dsa::ExpandedSigningKey<MlDsa87> {
    let mut xi_array = (*xi).into();
    let key = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&xi_array);
    xi_array.zeroize();
    key
}

/// Split `QLEnXXX_body` into the format and the decoded body, checking that the
/// prefix's version matches the decoded length.
fn decode_text(text: &str, kind: &str, v1_prefix: &str, v2_prefix: &str, lengths: [usize; 2]) -> Result<(Format, Vec<u8>), Error> {
    let text = trim_key_text(text);
    let (format, body) = if let Some(body) = text.strip_prefix(v1_prefix) {
        (Format::V1, body)
    } else if let Some(body) = text.strip_prefix(v2_prefix) {
        (Format::V2, body)
    } else {
        return Err(Error::InvalidInput(if kind == "public" { "not a QLE public key" } else { "not a QLE signing public key" }));
    };
    let raw = Base64UrlUnpadded::decode_vec(body).map_err(|_| Error::InvalidInput("bad key encoding"))?;
    let expected = match format {
        Format::V1 => lengths[0],
        Format::V2 => lengths[1],
    };
    if raw.len() != expected {
        return Err(Error::InvalidInput("bad key length for its version"));
    }
    Ok((format, raw))
}

/// A validated QLE public key of either format version.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
    format: Format,
}

impl PublicKey {
    /// Parse and validate a binary public key: 1665 bytes for version 1, 23185
    /// bytes for version 2 (rules R-02, R-08).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let format = match bytes.len() {
            PUBLIC_KEY_LEN_V1 => Format::V1,
            PUBLIC_KEY_LEN_V2 => Format::V2,
            _ => return Err(Error::InvalidInput("bad public key length")),
        };
        parse_point(&bytes[..EC_PK]).ok_or(Error::InvalidInput("bad P-384 public key"))?;
        parse_kem_key(&bytes[EC_PK..EC_PK + KEM_PK]).ok_or(Error::InvalidInput("bad ML-KEM public key"))?;
        // Every 21520-byte string is a valid FrodoKEM public key (section 3).
        Ok(PublicKey { bytes: bytes.to_vec(), format })
    }

    /// The format version this key belongs to.
    pub fn format(&self) -> Format {
        self.format
    }

    /// The binary form.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// A short name for this key, for people to compare: the first 32 bytes of
    /// its SHA-384 hash in lowercase hex.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.bytes)
    }

    /// Text form: `QLE1PUB_` or `QLE2PUB_` followed by base64url.
    pub fn to_text(&self) -> String {
        let prefix = match self.format {
            Format::V1 => "QLE1PUB_",
            Format::V2 => "QLE2PUB_",
        };
        format!("{prefix}{}", Base64UrlUnpadded::encode_string(&self.bytes))
    }

    /// Parse the text form of either version.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let (_, raw) = decode_text(text, "public", "QLE1PUB_", "QLE2PUB_", [PUBLIC_KEY_LEN_V1, PUBLIC_KEY_LEN_V2])?;
        Self::from_bytes(&raw)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(version {}, {})", self.format.number(), self.fingerprint())
    }
}

/// A sender's signing public key: ML-DSA-87 for version 1; ML-DSA-87 followed
/// by an ECDSA P-384 point for version 2 (section 3).
#[derive(Clone, PartialEq, Eq)]
pub struct SigningPublicKey {
    pub(crate) bytes: Vec<u8>,
    format: Format,
}

impl SigningPublicKey {
    /// Accept a 2592-byte version 1 key or a 2689-byte version 2 key. A version 2
    /// key's ECDSA point is validated like any other point (R-02).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let format = match bytes.len() {
            SIGNING_PUBLIC_KEY_LEN_V1 => Format::V1,
            SIGNING_PUBLIC_KEY_LEN_V2 => Format::V2,
            _ => return Err(Error::InvalidInput("bad signing public key length")),
        };
        if format == Format::V2 {
            parse_point(&bytes[MLDSA_PK..]).ok_or(Error::InvalidInput("bad ECDSA P-384 public key"))?;
        }
        Ok(SigningPublicKey { bytes: bytes.to_vec(), format })
    }

    /// The format version this key belongs to.
    pub fn format(&self) -> Format {
        self.format
    }

    /// The binary form.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// A short name for this key, for people to compare: the first 32 bytes of
    /// its SHA-384 hash in lowercase hex.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.bytes)
    }

    /// Text form: `QLE1SIG_` or `QLE2SIG_` followed by base64url.
    pub fn to_text(&self) -> String {
        let prefix = match self.format {
            Format::V1 => "QLE1SIG_",
            Format::V2 => "QLE2SIG_",
        };
        format!("{prefix}{}", Base64UrlUnpadded::encode_string(&self.bytes))
    }

    /// Parse the text form of either version.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let (_, raw) = decode_text(text, "signing", "QLE1SIG_", "QLE2SIG_", [SIGNING_PUBLIC_KEY_LEN_V1, SIGNING_PUBLIC_KEY_LEN_V2])?;
        Self::from_bytes(&raw)
    }
}

impl fmt::Debug for SigningPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningPublicKey(version {}, {})", self.format.number(), self.fingerprint())
    }
}
