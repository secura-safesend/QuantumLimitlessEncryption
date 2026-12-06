//! Wrapping the file key: recipient stanzas and password stretching
//! (section 5 of both specifications).

use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulationKey, MlKem1024};
use sha2::{Digest, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{PublicKey, SecretKey, FRODO, KEM_PK};
use crate::util::{encode_point, hkdf, open_once, out_of_memory, parse_kem_key, parse_point, random, scalar_from_wide, seal_once, EC_PK};
use crate::{Error, Format};

const KEM_CT: usize = 1568;
const FRODO_CT: usize = 21696;
/// A wrapped file key: 32 bytes and a 16-byte tag.
pub(crate) const WRAPPED: usize = 48;
/// Argon2id lanes (section 2).
const ARGON2_LANES: u32 = 4;

/// Section 5.1 (both versions). `shared` is the list of shared secrets in order;
/// `ciphertexts` is the stanza up to the wrapped key; `recipient` is the whole
/// recipient public key.
fn recipient_wrap_key(format: Format, shared: &[&[u8]], ciphertexts: &[u8], recipient: &[u8]) -> Zeroizing<[u8; 32]> {
    // Exact capacity (48 + 32 + 32), so the buffer never moves and leaves no copy.
    let mut ikm = Zeroizing::new(Vec::with_capacity(112));
    for secret in shared {
        ikm.extend_from_slice(secret);
    }
    let transcript = Sha384::new().chain_update(ciphertexts).chain_update(recipient).finalize();
    let label: &[u8] = match format {
        Format::V1 => b"QLE1 recipient wrap",
        Format::V2 => b"QLE2 recipient wrap P-384 ML-KEM-1024 FrodoKEM-1344-SHAKE",
    };
    let info = [label, &transcript[..]].concat();
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(&ikm, &info, &mut key[..]);
    key
}

/// Section 5.3.
pub(crate) fn wrap(format: Format, wrap_key: &[u8; 32], file_key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    seal_once(wrap_key, format.labels().file_key, file_key)
}

/// An unwrapped file key, in a heap allocation of its own. Moving it moves only
/// the pointer, so the key is never copied into a buffer that is freed without
/// being wiped, as a `Zeroizing` value moved out of a `Vec` would be; the one
/// copy is wiped when it is dropped.
pub(crate) type FileKey = Box<Zeroizing<[u8; 32]>>;

pub(crate) fn unwrap(format: Format, wrap_key: &[u8; 32], wrapped: &[u8]) -> Option<FileKey> {
    let plain = open_once(wrap_key, format.labels().file_key, wrapped)?;
    if plain.len() != 32 {
        return None;
    }
    // Allocated as zeros and filled in place, so the key is written only there.
    let mut key = Box::new(Zeroizing::new([0u8; 32]));
    key.copy_from_slice(&plain);
    Some(key)
}

/// FIPS 203 encapsulation with 32 fresh random bytes from the same
/// operating-system generator as every other secret (rule R-11).
fn ml_kem_encapsulate(key: &EncapsulationKey<MlKem1024>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    let mut m = Zeroizing::new([0u8; 32]);
    random(&mut m[..])?;
    let mut m_array = (*m).into();
    let (ciphertext, mut shared) = key.encapsulate_deterministic(&m_array);
    m_array.zeroize();
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&shared);
    shared.zeroize();
    Ok((ciphertext.to_vec(), secret))
}

/// Build one recipient stanza. The recipient key's version decides the layout.
pub(crate) fn make_stanza(recipient: &PublicKey, file_key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let format = recipient.format();
    let bytes = recipient.as_bytes();
    let ec_public = parse_point(&bytes[..EC_PK]).ok_or(Error::InvalidInput("bad public key"))?;
    let kem_public = parse_kem_key(&bytes[EC_PK..EC_PK + KEM_PK]).ok_or(Error::InvalidInput("bad public key"))?;
    // A fresh ephemeral key, from the same generator as every other secret (R-11).
    let mut wide = Zeroizing::new([0u8; 56]);
    random(&mut wide[..])?;
    let ephemeral = scalar_from_wide(&wide);
    // Public by design: it is written into the stanza.
    let ephemeral_public = encode_point(&ephemeral.public_key());
    let ss_ecdh = p384::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), ec_public.as_affine());
    let (kem_ct, ss_kem) = ml_kem_encapsulate(&kem_public)?;
    let mut stanza = Vec::with_capacity(format.stanza_len());
    stanza.extend_from_slice(&ephemeral_public);
    stanza.extend_from_slice(&kem_ct);
    let wrap_key = match format {
        Format::V1 => recipient_wrap_key(format, &[ss_ecdh.raw_secret_bytes(), &ss_kem[..]], &stanza, bytes),
        Format::V2 => {
            let frodo_public = FRODO.encryption_key_from_bytes(&bytes[EC_PK + KEM_PK..]).map_err(|_| Error::InvalidInput("bad public key"))?;
            // Fresh mu (32 bytes) and salt (64 bytes) for every encapsulation (5.1).
            let mut mu = Zeroizing::new([0u8; 32]);
            random(&mut mu[..])?;
            let mut salt = [0u8; 64];
            random(&mut salt)?;
            let (frodo_ct, ss_frodo) =
                FRODO.encapsulate(&frodo_public, &mu[..], &salt[..]).map_err(|_| Error::Internal("FrodoKEM encapsulation failed"))?;
            stanza.extend_from_slice(frodo_ct.value());
            recipient_wrap_key(format, &[ss_ecdh.raw_secret_bytes(), &ss_kem[..], ss_frodo.value()], &stanza, bytes)
        }
    };
    stanza.extend_from_slice(&wrap(format, &wrap_key, file_key)?);
    debug_assert_eq!(stanza.len(), format.stanza_len());
    Ok(stanza)
}

/// Try one stanza with a secret key. `None` if the stanza is malformed or is not
/// for this key; the caller moves on to the next one (section 8, step 2).
pub(crate) fn open_stanza(format: Format, secret: &SecretKey, stanza: &[u8]) -> Option<FileKey> {
    let keys = secret.exchange(format);
    let (ephemeral_public, rest) = stanza.split_at(EC_PK);
    let (kem_ct, rest) = rest.split_at(KEM_CT);
    let peer = parse_point(ephemeral_public)?;
    let ss_ecdh = p384::ecdh::diffie_hellman(keys.ec.to_nonzero_scalar(), peer.as_affine());
    let ss_kem = Zeroizing::new(keys.kem.decapsulate_slice(kem_ct).ok()?);
    match format {
        Format::V1 => {
            let key = recipient_wrap_key(format, &[ss_ecdh.raw_secret_bytes(), &ss_kem[..]], &stanza[..EC_PK + KEM_CT], keys.public.as_bytes());
            unwrap(format, &key, rest)
        }
        Format::V2 => {
            let (frodo_ct, wrapped) = rest.split_at(FRODO_CT);
            let frodo_ct = FRODO.ciphertext_from_bytes(frodo_ct).ok()?;
            let ss_frodo = FRODO.decapsulate_shared_secret(&secret.frodo, &frodo_ct).ok()?;
            let key = recipient_wrap_key(
                format,
                &[ss_ecdh.raw_secret_bytes(), &ss_kem[..], ss_frodo.value()],
                &stanza[..EC_PK + KEM_CT + FRODO_CT],
                keys.public.as_bytes(),
            );
            unwrap(format, &key, wrapped)
        }
    }
}

/// SPEC-V1 5.2: PBKDF2-HMAC-SHA-512.
pub(crate) fn password_wrap_key_v1(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut stretched = Zeroizing::new([0u8; 64]);
    pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut stretched[..]);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(&stretched[..], b"QLE1 password wrap", &mut key[..]);
    key
}

/// Section 5.2: Argon2id. The caller has already checked the parameters (R-26).
/// The memory is allocated here, so that running out of it is an error rather
/// than an abort, and is wiped afterwards: with a single pass, the first blocks
/// of each lane would otherwise let a guess be checked cheaply.
pub(crate) fn password_wrap_key_v2(password: &[u8], salt: &[u8], memory_mib: u32, passes: u32) -> Result<Zeroizing<[u8; 32]>, Error> {
    let memory_kib = memory_mib.checked_mul(1024).ok_or(Error::InvalidInput("Argon2id memory out of range"))?;
    let params = argon2::Params::new(memory_kib, passes, ARGON2_LANES, Some(64)).map_err(|_| Error::InvalidInput("Argon2id parameters out of range"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let blocks = argon.params().block_count();
    let mut memory: Zeroizing<Vec<argon2::Block>> = Zeroizing::new(Vec::new());
    memory.try_reserve_exact(blocks).map_err(|_| out_of_memory())?;
    memory.resize(blocks, argon2::Block::new());
    let mut stretched = Zeroizing::new([0u8; 64]);
    argon
        .hash_password_into_with_memory(password, salt, &mut stretched[..], &mut memory[..])
        .map_err(|_| Error::Internal("Argon2id failed"))?;
    drop(memory);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(&stretched[..], b"QLE2 password wrap Argon2id", &mut key[..]);
    Ok(key)
}
