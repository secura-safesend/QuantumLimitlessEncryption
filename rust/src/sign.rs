//! The encrypted signature block (section 9 of both specifications).
//!
//! Version 1 signs with ML-DSA-87. Version 2 signs with ML-DSA-87 and ECDSA P-384
//! together, and a file verifies only if both signatures do. In both versions the
//! signature is checked right after it is made, before it is written (R-48).

use getrandom::SysRng;
use ml_dsa::MlDsa87;
use p384::ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use p384::elliptic_curve::scalar::IsHigh;
use sha2::{Digest, Sha384};

use crate::keys::{SecretKey, SigningPublicKey, MLDSA_PK};
use crate::util::{open_once, parse_point, seal_once};
use crate::{Error, Format};

const MLDSA_SIG: usize = 4627;
const V1_CONTEXT: &[u8] = b"QLE1";
const V2_CONTEXT: &[u8] = b"QLE2";
const V2_LABEL: &[u8] = b"QLE2 composite signature ML-DSA-87 ECDSA-P-384-SHA-384";

/// SPEC-V1 section 9: the message ML-DSA-87 signs.
fn message_v1(mac: &[u8], root: &[u8]) -> Vec<u8> {
    [&b"QLE1 signed file"[..], mac, root].concat()
}

/// Section 9: the message both components sign. It names the composite and
/// binds the whole signing public key, so the two halves cannot be separated.
fn message_v2(signing_public_key: &[u8], mac: &[u8], root: &[u8]) -> Vec<u8> {
    [V2_LABEL, &Sha384::digest(signing_public_key)[..], mac, root].concat()
}

/// Sign, check the signature, then encrypt the signer's public key and signature.
pub(crate) fn make_block(format: Format, signer: &SecretKey, sig_key: &[u8; 32], mac: &[u8], root: &[u8]) -> Result<Vec<u8>, Error> {
    let public = signer.signing_public_key_for(format);
    let mut inner = public.as_bytes().to_vec();
    match format {
        Format::V1 => {
            let key = signer.mldsa_v1();
            let message = message_v1(mac, root);
            // FIPS 204 hedged signing. Fails (rather than panics) if the random
            // generator fails or no signature is found within the allowed attempts.
            let signature = key.sign_randomized(&message, V1_CONTEXT, &mut SysRng).map_err(|_| Error::Internal("ML-DSA-87 signing failed"))?;
            inner.extend_from_slice(&signature.encode());
        }
        Format::V2 => {
            let message = message_v2(public.as_bytes(), mac, root);
            let mldsa = signer.mldsa_v2().sign_randomized(&message, V2_CONTEXT, &mut SysRng).map_err(|_| Error::Internal("ML-DSA-87 signing failed"))?;
            // RFC 6979 with fresh randomness added (hedged), then the low form of s.
            let ecdsa_key = p384::ecdsa::SigningKey::from(&signer.ecdsa_v2());
            let ecdsa: p384::ecdsa::Signature = ecdsa_key
                .sign_prehash_with_rng(&mut SysRng, &Sha384::digest(&message))
                .map_err(|_| Error::Internal("ECDSA signing failed"))?;
            inner.extend_from_slice(&mldsa.encode());
            inner.extend_from_slice(&ecdsa.normalize_s().to_bytes());
        }
    }
    // The signature is not secret (it is encrypted only to hide who signed),
    // and verification may take time that depends on it and on the content
    // root: see open_block.
    crate::ct::public_bytes(&mut inner);
    let mut root = root.to_vec();
    crate::ct::public_bytes(&mut root);
    // R-48: never write a signature that does not verify.
    let (key_bytes, signature) = inner.split_at(public.as_bytes().len());
    if !verify(format, key_bytes, signature, mac, &root) {
        return Err(Error::Internal("a signature just made did not verify"));
    }
    seal_once(sig_key, format.labels().signature_block, &inner)
}

/// Check `signature` by `key_bytes` (a signing public key of `format`) over this file.
fn verify(format: Format, key_bytes: &[u8], signature: &[u8], mac: &[u8], root: &[u8]) -> bool {
    if key_bytes.len() != format.signing_public_key_len() || signature.len() != format.signature_len() {
        return false;
    }
    let Ok(mldsa_key) = key_bytes[..MLDSA_PK].try_into() else { return false };
    let mldsa_key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&mldsa_key);
    let Ok(mldsa_sig) = signature[..MLDSA_SIG].try_into() else { return false };
    let Some(mldsa_sig) = ml_dsa::Signature::<MlDsa87>::decode(&mldsa_sig) else { return false };
    match format {
        Format::V1 => mldsa_key.verify_with_context(&message_v1(mac, root), V1_CONTEXT, &mldsa_sig),
        Format::V2 => {
            let message = message_v2(key_bytes, mac, root);
            let Some(point) = parse_point(&key_bytes[MLDSA_PK..]) else { return false };
            // r and s in [1, n - 1] (checked when parsing) and s at most (n - 1) / 2.
            let Ok(ecdsa_sig) = p384::ecdsa::Signature::from_slice(&signature[MLDSA_SIG..]) else { return false };
            if bool::from(ecdsa_sig.s().is_high()) {
                return false;
            }
            let ecdsa_ok = p384::ecdsa::VerifyingKey::from(&point).verify_prehash(&Sha384::digest(&message), &ecdsa_sig).is_ok();
            let mldsa_ok = mldsa_key.verify_with_context(&message, V2_CONTEXT, &mldsa_sig);
            ecdsa_ok & mldsa_ok
        }
    }
}

/// Decrypt and verify a signature block; returns the signer's public key.
pub(crate) fn open_block(format: Format, block: &[u8], sig_key: &[u8; 32], mac: &[u8], root: &[u8]) -> Option<SigningPublicKey> {
    let mut inner = open_once(sig_key, format.labels().signature_block, block)?;
    // Verification uses no secret key. The signer's public key and signature are
    // encrypted only to hide who signed. The content root is a hash of the
    // plaintext; ECDSA verification time depends on it only through
    // u1 = z * s^-1, masked by s, which outsiders do not have, and ML-DSA only
    // hashes it. This timing is accepted (rust/ct/README.md).
    crate::ct::public_bytes(&mut inner);
    let mut root = root.to_vec();
    crate::ct::public_bytes(&mut root);
    let (key_bytes, signature) = inner.split_at_checked(format.signing_public_key_len())?;
    if !verify(format, key_bytes, signature, mac, &root) {
        return None;
    }
    SigningPublicKey::from_bytes(key_bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lengths are checked first. Through the library they are always
    /// right, since the signature block has a fixed length, so only a direct
    /// call shows that a key or signature of another length is refused rather
    /// than sliced (which would panic) or read in part.
    #[test]
    fn wrong_lengths_are_refused() {
        for format in [Format::V1, Format::V2] {
            let key = vec![0u8; format.signing_public_key_len()];
            let signature = vec![0u8; format.signature_len()];
            let longer = [&signature[..], &[0u8; 5]].concat();
            for (key, signature) in [(&key[..], &signature[..10]), (&key[..10], &signature[..]), (&key[..], &longer[..])] {
                assert!(!verify(format, key, signature, &[0u8; 48], &[0u8; 48]));
            }
        }
    }
}
