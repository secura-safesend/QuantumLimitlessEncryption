//! The chunked payload (section 6, the same in both versions). Chunks are
//! independent, so a batch of them is processed on several threads.

use std::io::{self, Read, Write};

#[allow(deprecated)]
#[cfg(not(all(feature = "fast-aes", not(target_arch = "wasm32"))))]
use aes_gcm::aead::AeadInPlace;
#[cfg(not(all(feature = "fast-aes", not(target_arch = "wasm32"))))]
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, Zeroizing};

use crate::util::{for_each_group, read_full, workers};
use crate::Error;

/// Plaintext bytes per chunk.
pub const CHUNK: usize = 65536;
pub(crate) const TAG: usize = 16;
pub(crate) const MAX_CHUNKS: u64 = 1 << 32;
const FULL: usize = CHUNK + TAG;
const CHUNKS_PER_WORKER: usize = 16;
const HASH_LEN: usize = 48;

/// AES-256-GCM for payload chunks. With the `fast-aes` feature (default, native
/// builds only) this is AWS-LC's hardware-accelerated implementation; otherwise
/// it is the pure-Rust `aes-gcm` crate. Both produce identical bytes.
pub(crate) struct ChunkCipher {
    #[cfg(all(feature = "fast-aes", not(target_arch = "wasm32")))]
    key: aws_lc_rs::aead::LessSafeKey,
    #[cfg(not(all(feature = "fast-aes", not(target_arch = "wasm32"))))]
    key: Aes256Gcm,
}

#[cfg(all(feature = "fast-aes", not(target_arch = "wasm32")))]
impl ChunkCipher {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        use aws_lc_rs::aead::{LessSafeKey, UnboundKey, AES_256_GCM};
        ChunkCipher { key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32-byte key")) }
    }

    /// `out` is `plain.len() + TAG` bytes.
    pub(crate) fn seal(&self, nonce: [u8; 12], plain: &[u8], out: &mut [u8]) -> bool {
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
    pub(crate) fn open(&self, nonce: [u8; 12], piece: &[u8], out: &mut [u8]) -> bool {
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
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        ChunkCipher { key: crate::util::aead(key) }
    }

    /// `out` is `plain.len() + TAG` bytes.
    pub(crate) fn seal(&self, nonce: [u8; 12], plain: &[u8], out: &mut [u8]) -> bool {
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
    pub(crate) fn open(&self, nonce: [u8; 12], piece: &[u8], out: &mut [u8]) -> bool {
        let (body, tag) = piece.split_at(piece.len() - TAG);
        let Ok(tag) = <[u8; TAG]>::try_from(tag) else { return false };
        out.copy_from_slice(body);
        self.key.decrypt_in_place_detached(&Nonce::from(nonce), b"", out, &tag.into()).is_ok()
    }
}

pub(crate) fn chunk_nonce(index: u64, last: bool) -> [u8; 12] {
    // Three zero bytes, the index as 8 big-endian bytes, then the last-chunk
    // flag: the low 12 bytes of the two packed into one number.
    let packed = (u128::from(index) << 8 | u128::from(last)).to_be_bytes();
    packed[4..].try_into().expect("12 of 16 bytes")
}

/// Encrypt one batch of plaintext into `sealed`. Returns the next chunk index.
pub(crate) fn seal_batch(cipher: &ChunkCipher, first: u64, last_batch: bool, input: &[u8], sealed: &mut Vec<u8>, threads: usize) -> Result<u64, Error> {
    // An empty batch only happens for an empty plaintext: one empty final chunk.
    let chunks = input.len().div_ceil(CHUNK).max(1);
    let end = first + chunks as u64;
    if end > MAX_CHUNKS {
        return Err(Error::InvalidInput("input too large"));
    }
    // No clear(): every byte is overwritten below, so skip the zero-fill.
    sealed.resize(input.len() + chunks * TAG, 0);
    let seal_one = |index: u64, plain: &[u8], out: &mut [u8]| -> bool { cipher.seal(chunk_nonce(index, last_batch && index == end - 1), plain, out) };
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
        Err(Error::Internal("AES-GCM encryption failed"))
    }
}

/// Verify and decrypt one batch into `plain`. Nothing is returned unless every
/// chunk in the batch verifies. Returns the next chunk index.
pub(crate) fn open_batch(cipher: &ChunkCipher, first: u64, last_batch: bool, input: &[u8], plain: &mut Vec<u8>, threads: usize) -> Result<u64, Error> {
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
    let open_one = |index: u64, piece: &[u8], out: &mut [u8]| -> bool { cipher.open(chunk_nonce(index, last_batch && index == end - 1), piece, out) };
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
    // Whether every chunk authenticated is public: the file opens or not.
    if crate::ct::public_bool(ok) {
        Ok(end)
    } else {
        plain.zeroize();
        plain.clear();
        Err(Error::DecryptionFailed)
    }
}

/// SHA-384 of each plaintext chunk in a batch, fed in order into `root`
/// (section 9: the content root).
fn hash_batch(root: &mut Sha384, plain: &[u8], hashes: &mut Vec<u8>, threads: usize) {
    if plain.is_empty() {
        root.update(Sha384::digest([]));
        return;
    }
    let chunks = plain.len().div_ceil(CHUNK);
    hashes.resize(chunks * HASH_LEN, 0);
    for_each_group(threads, chunks, plain, CHUNK, hashes, HASH_LEN, |_, group_in, group_out| {
        for (chunk, out) in group_in.chunks(CHUNK).zip(group_out.chunks_mut(HASH_LEN)) {
            out.copy_from_slice(&Sha384::digest(chunk));
        }
        true
    });
    root.update(&hashes[..]);
}

/// Encrypt everything from `input`. With `hash`, also returns the content root
/// that a signature covers. One batch of look-ahead tells which chunk is last.
pub(crate) fn seal_all(input: &mut impl Read, output: &mut impl Write, payload_key: &[u8; 32], hash: bool) -> Result<[u8; HASH_LEN], Error> {
    let cipher = ChunkCipher::new(payload_key);
    let threads = workers();
    let batch = threads * CHUNKS_PER_WORKER * CHUNK;
    let mut current = Zeroizing::new(vec![0u8; batch]);
    let mut next = Zeroizing::new(vec![0u8; batch]);
    let mut sealed = Vec::new();
    let (mut root, mut hashes) = (Sha384::new(), Vec::new());
    let mut current_len = read_full(input, &mut current)?;
    let mut index = 0u64;
    loop {
        let next_len = if current_len == batch { read_full(input, &mut next)? } else { 0 };
        let last = next_len == 0;
        index = seal_batch(&cipher, index, last, &current[..current_len], &mut sealed, threads)?;
        output.write_all(&sealed)?;
        if hash {
            hash_batch(&mut root, &current[..current_len], &mut hashes, threads);
        }
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
    Ok(root.finalize().into())
}

/// Verify and decrypt everything from `input`. A batch is written only after
/// every chunk in it has verified. With `hash`, also returns the content root.
pub(crate) fn open_all(input: &mut impl Read, output: &mut impl Write, payload_key: &[u8; 32], hash: bool) -> Result<[u8; HASH_LEN], Error> {
    let cipher = ChunkCipher::new(payload_key);
    let threads = workers();
    let batch = threads * CHUNKS_PER_WORKER * FULL;
    let mut current = vec![0u8; batch];
    let mut next = vec![0u8; batch];
    let mut plain = Zeroizing::new(Vec::new());
    let (mut root, mut hashes) = (Sha384::new(), Vec::new());
    let mut current_len = read_full(input, &mut current)?;
    let mut index = 0u64;
    loop {
        let next_len = if current_len == batch { read_full(input, &mut next)? } else { 0 };
        let last = next_len == 0;
        index = open_batch(&cipher, index, last, &current[..current_len], &mut plain, threads)?;
        if hash {
            hash_batch(&mut root, &plain, &mut hashes, threads);
        }
        output.write_all(&plain)?;
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }
    Ok(root.finalize().into())
}

/// Passes through everything except the last `hold` bytes of the input, which
/// stay in `pending` (the signature block of a signed file).
pub(crate) struct Holdback<'a, R: Read> {
    inner: &'a mut R,
    hold: usize,
    pub(crate) pending: Vec<u8>,
    done: bool,
}

impl<'a, R: Read> Holdback<'a, R> {
    pub(crate) fn new(inner: &'a mut R, hold: usize) -> Self {
        Holdback { inner, hold, pending: Vec::new(), done: false }
    }
}

impl<R: Read> Read for Holdback<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.hold == 0 {
            return self.inner.read(out);
        }
        while !self.done && self.pending.len() <= self.hold && !out.is_empty() {
            let old = self.pending.len();
            self.pending.resize(old + out.len(), 0);
            let n = read_full(self.inner, &mut self.pending[old..])?;
            self.pending.truncate(old + n);
            self.done = n < out.len();
        }
        let n = self.pending.len().saturating_sub(self.hold).min(out.len());
        out[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The nonce's layout, byte by byte, against one written out by hand.
    #[test]
    fn chunk_nonce_layout() {
        assert_eq!(chunk_nonce(0, false), [0; 12]);
        assert_eq!(chunk_nonce(0, true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(chunk_nonce(0x0102_0304_0506_0708, true), [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1]);
        assert_eq!(chunk_nonce(u64::MAX, false), [0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0]);
        for index in [1, 255, 256, MAX_CHUNKS - 1, MAX_CHUNKS, u64::MAX - 1] {
            for last in [false, true] {
                let mut expected = [0u8; 12];
                expected[3..11].copy_from_slice(&index.to_be_bytes());
                expected[11] = last as u8;
                assert_eq!(chunk_nonce(index, last), expected);
            }
        }
    }

    /// Rule R-17: at most 2^32 chunks. A real file that large is 256 TiB, so the
    /// limit is tested at the batch level by starting just below it.
    #[test]
    fn chunk_count_limit() {
        let cipher = ChunkCipher::new(&[1u8; 32]);
        let (mut sealed, mut plain) = (Vec::new(), Vec::new());
        let two = vec![0u8; CHUNK + 1];
        assert_eq!(seal_batch(&cipher, MAX_CHUNKS - 2, true, &two, &mut sealed, 1).unwrap(), MAX_CHUNKS);
        assert_eq!(open_batch(&cipher, MAX_CHUNKS - 2, true, &sealed, &mut plain, 1).unwrap(), MAX_CHUNKS);
        assert!(plain == two);
        assert!(seal_batch(&cipher, MAX_CHUNKS - 1, true, &two, &mut sealed, 1).is_err());
        // A reader must refuse chunk index 2^32 even when every tag is valid,
        // so seal the chunks directly, one past what seal_batch allows.
        let mut over = vec![0u8; FULL + 1 + TAG];
        assert!(cipher.seal(chunk_nonce(MAX_CHUNKS - 1, false), &two[..CHUNK], &mut over[..FULL]));
        assert!(cipher.seal(chunk_nonce(MAX_CHUNKS, true), &two[CHUNK..], &mut over[FULL..]));
        assert!(matches!(open_batch(&cipher, MAX_CHUNKS - 1, true, &over, &mut plain, 1), Err(Error::DecryptionFailed)));
        assert!(plain.is_empty());
    }

    /// The reader that keeps back a signed file's last bytes, with every read size.
    #[test]
    fn holdback_keeps_exactly_the_tail() {
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        for hold in [0usize, 1, 7, 999, 1000, 1001] {
            for step in [1usize, 2, 3, 64, 999, 1000, 5000] {
                let mut source = &data[..];
                let mut reader = Holdback::new(&mut source, hold);
                let (mut passed, mut buf) = (Vec::new(), vec![0u8; step]);
                loop {
                    let n = reader.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    passed.extend_from_slice(&buf[..n]);
                }
                let split = data.len().saturating_sub(hold);
                assert_eq!(passed, &data[..split], "hold {hold} step {step}");
                if hold > 0 {
                    assert_eq!(reader.pending, &data[split..], "hold {hold} step {step}");
                }
            }
        }
    }
}
