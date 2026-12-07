//! Small helpers shared by both format versions.

use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_kem::{EncapsulationKey, MlKem1024};
use p384::elliptic_curve::bigint::{NonZero, U448};
use p384::elliptic_curve::point::AffineCoordinates;
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

use crate::Error;

/// Length of an uncompressed P-384 point.
pub(crate) const EC_PK: usize = 97;

/// The P-384 group order minus one, left-padded to 448 bits.
const P384_N_MINUS_1: &str =
    "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972";

/// Fill `buf` from the operating system random generator (rule R-11).
pub(crate) fn random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// `N` random bytes, for a value that must never be seen before it is filled.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// Section 3: only space, tab, line feed and carriage return may surround a
/// key's text form.
pub(crate) fn trim_key_text(text: &str) -> &str {
    text.trim_matches(KEY_TEXT_SPACE)
}

/// The whitespace allowed around a key's text form.
pub(crate) const KEY_TEXT_SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// HKDF-SHA-384 with an empty salt: `HKDF(ikm, empty, info, out.len())`.
pub(crate) fn hkdf(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha384>::new(None, ikm).expand(info, out).expect("valid HKDF length");
}

/// `HKDF(ikm, empty, label, N)` as a fixed-size array that is wiped when dropped.
pub(crate) fn derive<const N: usize>(ikm: &[u8], label: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    hkdf(ikm, label, &mut out[..]);
    out
}

/// Section 2: `Scalar(x) = (x mod (n - 1)) + 1` for a 56-byte value `x`, using a
/// remainder that is constant-time in `x`. The result is always in [1, n - 1].
pub(crate) fn scalar_from_wide(wide: &[u8; 56]) -> p384::SecretKey {
    let modulus = NonZero::new(U448::from_be_hex(P384_N_MINUS_1)).expect("constant is non-zero");
    let d = U448::from_be_slice(wide).rem(&modulus).wrapping_add(&U448::ONE);
    let mut d_wide = Zeroizing::new([0u8; 56]);
    d_wide.copy_from_slice(d.to_be_bytes().as_ref());
    p384::SecretKey::from_slice(&d_wide[8..]).expect("scalar is in range by construction")
}

/// The 97-byte uncompressed encoding of a P-384 public key computed from a
/// secret, marked public (`ct`). It is built from the coordinates because the
/// `sec1` encoder branches on its tag byte, which here is derived from the
/// secret; the tag is 0x04 for every key QLE computes, as no scalar is zero.
pub(crate) fn encode_point(key: &p384::PublicKey) -> [u8; EC_PK] {
    let point = key.as_affine();
    let mut bytes = [0u8; EC_PK];
    bytes[0] = 0x04;
    bytes[1..49].copy_from_slice(&point.x());
    bytes[49..].copy_from_slice(&point.y());
    crate::ct::public_bytes(&mut bytes);
    bytes
}

/// Only the 97-byte uncompressed encoding is accepted; the curve check is done
/// by the library (rules R-02, R-02a).
pub(crate) fn parse_point(bytes: &[u8]) -> Option<p384::PublicKey> {
    if bytes.len() != EC_PK || bytes[0] != 0x04 {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(bytes).ok()
}

/// An ML-KEM-1024 encapsulation key that passes the FIPS 203 check (rule R-08).
pub(crate) fn parse_kem_key(bytes: &[u8]) -> Option<EncapsulationKey<MlKem1024>> {
    let key = bytes.try_into().ok()?;
    EncapsulationKey::<MlKem1024>::new(&key).ok()
}

/// The first 32 bytes of SHA-384, in lowercase hex (section 3).
pub(crate) fn fingerprint(bytes: &[u8]) -> String {
    Sha384::digest(bytes)[..32].iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn aead(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("32-byte key")
}

/// AES-256-GCM under a key that is used exactly once, so the nonce is zero
/// (sections 5.3 and 9).
pub(crate) fn seal_once(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    aead(key)
        .encrypt(&Nonce::from([0u8; 12]), Payload { msg: plain, aad })
        .map_err(|_| Error::Internal("AES-GCM encryption failed"))
}

/// The reverse of [`seal_once`]. Nothing is returned unless the tag verifies.
pub(crate) fn open_once(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    aead(key).decrypt(&Nonce::from([0u8; 12]), Payload { msg: sealed, aad }).ok().map(Zeroizing::new)
}

/// 1 to 128 bytes and no zero byte: HMAC pads keys with zeros, so a trailing
/// zero byte would give an equivalent version 1 password (rule R-27a). Version 2
/// keeps the same rule so that one rule covers both.
pub(crate) fn password_ok(password: &[u8]) -> bool {
    // Every byte is looked at, so the time taken does not depend on where a
    // zero byte is.
    let no_zero = password.iter().fold(1u8, |all, &b| all & u8::from(b != 0));
    // Whether the password is acceptable is public: a refusal is reported.
    crate::ct::public_bool(!password.is_empty() && password.len() <= 128 && no_zero == 1)
}

/// Exactly 32 bytes and not all zero: HKDF pads its salt with zeros, so an
/// all-zero key would be the same as no key at all (rule R-38).
pub(crate) fn check_psk(psk: Option<&[u8]>) -> bool {
    // OR every byte together rather than stop at the first non-zero one, so the
    // time taken says nothing about the key.
    // Whether the key is acceptable is public: a refusal is reported.
    crate::ct::public_bool(psk.is_none_or(|p| p.len() == crate::PSK_LEN && p.iter().fold(0u8, |any, &b| any | b) != 0))
}

/// Read until `buf` is full or the input ends; returns the number of bytes read.
pub(crate) fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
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

/// Fill `buf` exactly. A short input is a malformed file, not an I/O failure.
pub(crate) fn read_exact_or_fail(r: &mut impl Read, buf: &mut [u8]) -> Result<(), Error> {
    match read_full(r, buf) {
        Ok(n) if n == buf.len() => Ok(()),
        Ok(_) => Err(Error::DecryptionFailed),
        Err(e) => Err(Error::Io(e)),
    }
}

pub(crate) fn out_of_memory() -> Error {
    Error::Io(io::ErrorKind::OutOfMemory.into())
}

/// A growing buffer for plaintext. When it must grow, the contents move to a
/// new allocation and the old one is wiped, so no copy is left behind; the
/// whole buffer is wiped when dropped. Running out of memory is an error, not
/// an abort.
#[derive(Default)]
pub(crate) struct SecretBuffer(Zeroizing<Vec<u8>>);

impl SecretBuffer {
    pub(crate) fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl Write for SecretBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needed = self.0.len().checked_add(buf.len()).ok_or(io::ErrorKind::OutOfMemory)?;
        if needed > self.0.capacity() {
            let capacity = needed.max(self.0.capacity().saturating_mul(2)).max(1 << 16);
            let mut bigger = Zeroizing::new(Vec::new());
            bigger.try_reserve_exact(capacity).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
            bigger.extend_from_slice(&self.0);
            // The old allocation is wiped as it drops.
            self.0 = bigger;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How many threads to use for independent pieces of work.
pub(crate) fn workers() -> usize {
    #[cfg(target_arch = "wasm32")]
    {
        1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::available_parallelism().map_or(1, |n| n.get()).min(16)
    }
}

/// `items.iter().map(f).collect()`, spread over up to [`workers`] threads, with
/// the results in the same order. A group whose thread cannot be started (for
/// example under a process limit) runs on the calling thread. A panic in `f`
/// is passed on to the caller.
pub(crate) fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = workers().min(items.len());
    if threads <= 1 {
        return items.iter().map(f).collect();
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let per = items.len().div_ceil(threads);
        let f = &f;
        std::thread::scope(|scope| {
            let handles: Vec<_> = items
                .chunks(per)
                .map(|group| (group, std::thread::Builder::new().spawn_scoped(scope, move || group.iter().map(f).collect::<Vec<R>>())))
                .collect();
            let mut out = Vec::with_capacity(items.len());
            for (group, handle) in handles {
                match handle {
                    Ok(handle) => match handle.join() {
                        Ok(results) => out.extend(results),
                        Err(panic) => std::panic::resume_unwind(panic),
                    },
                    Err(_) => out.extend(group.iter().map(f)),
                }
            }
            out
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        items.iter().map(f).collect()
    }
}

/// Run `job(first_index, input_group, output_group)` for matching groups of
/// fixed-size items, on up to `threads` threads. Returns false if any job failed.
pub(crate) fn for_each_group<F>(threads: usize, items: usize, input: &[u8], in_size: usize, output: &mut [u8], out_size: usize, job: F) -> bool
where
    F: Fn(usize, &[u8], &mut [u8]) -> bool + Sync,
{
    let per = items.div_ceil(threads.max(1)).max(1);
    let groups = input.chunks(per * in_size).zip(output.chunks_mut(per * out_size)).enumerate();
    if threads <= 1 || items <= 1 {
        return groups.map(|(g, (i, o))| job(g * per, i, o)).fold(true, |a, b| a & b);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // Each group waits in a slot. A group whose thread cannot be started
        // (for example under a process or memory limit) is run on this thread.
        type Slot<'a> = std::sync::Mutex<Option<(usize, &'a [u8], &'a mut [u8])>>;
        let slots: Vec<Slot> = groups.map(|(g, (i, o))| std::sync::Mutex::new(Some((g * per, i, o)))).collect();
        let run = |slot: &Slot| match slot.lock().ok().and_then(|mut group| group.take()) {
            Some((start, i, o)) => job(start, i, o),
            None => false,
        };
        let run = &run;
        std::thread::scope(|scope| {
            let handles: Vec<_> = slots.iter().map(|slot| std::thread::Builder::new().spawn_scoped(scope, move || run(slot))).collect();
            handles
                .into_iter()
                .zip(&slots)
                .map(|(handle, slot)| match handle {
                    Ok(handle) => handle.join().unwrap_or(false),
                    Err(_) => run(slot),
                })
                .fold(true, |a, b| a & b)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        groups.map(|(g, (i, o))| job(g * per, i, o)).fold(true, |a, b| a & b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn par_map_keeps_order() {
        for n in [0usize, 1, 2, 3, 17, 100] {
            let items: Vec<usize> = (0..n).collect();
            assert_eq!(par_map(&items, |i| i * 3), items.iter().map(|i| i * 3).collect::<Vec<_>>());
        }
    }

    #[test]
    fn secret_buffer_grows_and_keeps_everything() {
        let mut buffer = SecretBuffer::default();
        let mut expected = Vec::new();
        for i in 0..300u32 {
            let piece = vec![(i % 251) as u8; (i as usize * 37) % 5000];
            buffer.write_all(&piece).unwrap();
            expected.extend_from_slice(&piece);
        }
        assert_eq!(&buffer.into_inner()[..], &expected[..]);
    }
}
