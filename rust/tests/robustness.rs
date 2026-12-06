//! Tamper, truncation and garbage-input tests, plus batch-boundary round trips,
//! for both format versions.

use qle::{Format, Lock, PasswordKdf, SecretKey, Unlock};

fn open(file: &[u8], unlock: &Unlock) -> Result<Vec<u8>, qle::Error> {
    qle::decrypt(&mut &file[..], unlock, None, None).map(|d| d.plaintext.to_vec())
}

fn stanza_len(format: Format) -> usize {
    match format {
        Format::V1 => 1713,
        Format::V2 => 23409,
    }
}

fn block_len(format: Format) -> usize {
    match format {
        Format::V1 => 7235,
        Format::V2 => 7428,
    }
}

/// Header and MAC of a one-recipient file.
fn header_len(format: Format) -> usize {
    8 + stanza_len(format) + 48
}

fn sealed_for(sk: &SecretKey, format: Format, msg: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    qle::encrypt(&mut &msg[..], &mut file, &Lock::Recipients(&[sk.public_key_for(format)]), None).unwrap();
    file
}

/// Positions to tamper with. Version 1: every byte. Version 2: every byte of
/// the short fields, the edges of the two large KEM ciphertexts, the start of
/// the payload and the end of the file, and every 31st byte elsewhere, since
/// each attempt costs a FrodoKEM decapsulation.
fn positions(len: usize, format: Format) -> Vec<usize> {
    if format == Format::V1 {
        return (0..len).collect();
    }
    let frodo_ct = 8 + 97 + 1568;
    let frodo_end = frodo_ct + 21696;
    let dense = |i: usize| {
        i < 8 + 97 + 64 || (frodo_ct - 64..frodo_ct + 64).contains(&i) || (frodo_end - 64..frodo_end + 48 + 48 + 64).contains(&i) || i + 64 >= len
    };
    (0..len).filter(|&i| dense(i) || i % 31 == 0).collect()
}

/// Small deterministic generator for test inputs (not for cryptography).
struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn every_single_bit_flip_is_rejected() {
    let sk = SecretKey::generate().unwrap();
    let unlock = Unlock::SecretKey(&sk);
    for format in [Format::V1, Format::V2] {
        let file = sealed_for(&sk, format, b"tamper test message");
        assert!(open(&file, &unlock).is_ok());
        for i in positions(file.len(), format) {
            let mut bad = file.clone();
            bad[i] ^= 1 << (i % 8);
            assert!(matches!(open(&bad, &unlock), Err(qle::Error::DecryptionFailed)), "{format:?}: flip at byte {i} accepted");
        }
    }
}

#[test]
fn every_truncation_and_extension_is_rejected() {
    let sk = SecretKey::generate().unwrap();
    let unlock = Unlock::SecretKey(&sk);
    for format in [Format::V1, Format::V2] {
        let file = sealed_for(&sk, format, b"truncate me");
        for len in positions(file.len(), format) {
            assert!(open(&file[..len], &unlock).is_err(), "{format:?}: truncation to {len} accepted");
        }
        let mut longer = file.clone();
        longer.push(0);
        assert!(open(&longer, &unlock).is_err());
        longer.extend_from_slice(&[0u8; 16]);
        assert!(open(&longer, &unlock).is_err());
    }
}

#[test]
fn password_file_tampering_is_rejected() {
    let kdfs = [PasswordKdf::Pbkdf2 { iterations: qle::PBKDF2_MIN }, PasswordKdf::Argon2id { memory_mib: 256, passes: 1 }];
    for kdf in kdfs {
        let lock = Lock::Password { password: b"a test password", kdf };
        let mut file = Vec::new();
        qle::encrypt(&mut &b"pw"[..], &mut file, &lock, None).unwrap();
        let unlock = Unlock::Password(b"a test password");
        assert_eq!(open(&file, &unlock).unwrap(), b"pw");
        // Every 9th byte keeps the test quick: each attempt may stretch the password.
        for i in (0..file.len()).step_by(9) {
            let mut bad = file.clone();
            bad[i] ^= 0x80;
            assert!(open(&bad, &unlock).is_err(), "{kdf:?}: flip at byte {i} accepted");
        }
    }
}

/// Stretching parameters out of range are refused before any stretching runs,
/// so a hostile file cannot make a reader use 4 GiB or run for minutes (R-26).
#[test]
fn hostile_password_parameters_are_refused_quickly() {
    let lock = Lock::Password { password: b"a test password", kdf: PasswordKdf::Argon2id { memory_mib: 256, passes: 1 } };
    let mut file = Vec::new();
    qle::encrypt(&mut &b"pw"[..], &mut file, &lock, None).unwrap();
    let unlock = Unlock::Password(b"a test password");
    let start = std::time::Instant::now();
    for (memory, passes) in [(4096u32, 1u32), (u32::MAX, 1), (255, 1), (0, 1), (256, 0), (256, 5), (256, u32::MAX)] {
        let mut bad = file.clone();
        bad[22..26].copy_from_slice(&memory.to_be_bytes());
        bad[26..30].copy_from_slice(&passes.to_be_bytes());
        assert!(matches!(open(&bad, &unlock), Err(qle::Error::DecryptionFailed)));
    }
    assert!(start.elapsed() < std::time::Duration::from_millis(500), "out-of-range parameters were run");
}

#[test]
fn garbage_never_panics_or_decrypts() {
    let sk = SecretKey::generate().unwrap();
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    for round in 0..3000 {
        let len = (rng.next() % 6000) as usize;
        let mut data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Make most inputs get past the first checks.
        if round % 4 != 0 && data.len() >= 8 {
            data[..4].copy_from_slice(if round % 3 == 0 { b"QLE1" } else { b"QLE2" });
            data[4] = 1 + (round % 2) as u8;
            data[5] = (round % 5 == 0) as u8;
            data[6] = 0;
            data[7] = 1 + (round % 3) as u8;
        }
        assert!(open(&data, &Unlock::SecretKey(&sk)).is_err());
        // Password mode with random headers: the stretching parameters are almost
        // always out of range, so this must return quickly without stretching.
        assert!(open(&data, &Unlock::Password(b"pw")).is_err());
    }
}

#[test]
fn batch_boundaries_round_trip() {
    let sk = SecretKey::generate().unwrap();
    let unlock = Unlock::SecretKey(&sk);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    let batch = threads * 16 * qle::CHUNK;
    let mut rng = XorShift(42);
    for (len, format) in [(batch - 1, Format::V2), (batch, Format::V1), (batch + 1, Format::V2), (2 * batch, Format::V2), (2 * batch + qle::CHUNK, Format::V1), (3 * batch - 7, Format::V2)] {
        let msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let file = sealed_for(&sk, format, &msg);
        let header = header_len(format);
        assert_eq!(file.len(), header + len + 16 * len.div_ceil(qle::CHUNK));
        assert!(open(&file, &unlock).unwrap() == msg, "length {len}");
        // Corrupt one byte in the last chunk and one in the first.
        for at in [file.len() - 1, header + 5] {
            let mut bad = file.clone();
            bad[at] ^= 1;
            assert!(open(&bad, &unlock).is_err());
        }
        // Drop the final chunk.
        let last_chunk = if len % qle::CHUNK == 0 { qle::CHUNK } else { len % qle::CHUNK } + 16;
        assert!(open(&file[..file.len() - last_chunk], &unlock).is_err());
    }
}

/// The all-or-nothing reader returns nothing when the last chunk is bad; the
/// streaming reader has already written the batches before it (R-30), which is
/// why its output must be treated as unverified until it returns `Ok`.
#[test]
fn all_or_nothing_versus_streaming() {
    let sk = SecretKey::generate().unwrap();
    let unlock = Unlock::SecretKey(&sk);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    let len = 2 * threads * 16 * qle::CHUNK + 1000;
    let mut file = sealed_for(&sk, Format::V2, &vec![5u8; len]);
    let last = file.len() - 1;
    file[last] ^= 1;
    assert!(matches!(qle::decrypt(&mut &file[..], &unlock, None, None), Err(qle::Error::DecryptionFailed)));
    let mut streamed = Vec::new();
    assert!(qle::decrypt_streaming(&mut &file[..], &mut streamed, &unlock, None, None).is_err());
    assert!(!streamed.is_empty() && streamed.len() < len);
}

fn signed_for(sk: &SecretKey, signer: &SecretKey, format: Format, msg: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    qle::encrypt_signed(&mut &msg[..], &mut file, &Lock::Recipients(&[sk.public_key_for(format)]), None, signer).unwrap();
    file
}

fn open_from(file: &[u8], sk: &SecretKey, sender: &SecretKey, format: Format) -> Result<Vec<u8>, qle::Error> {
    let expected = sender.signing_public_key_for(format);
    qle::decrypt(&mut &file[..], &Unlock::SecretKey(sk), None, Some(&expected)).map(|d| d.plaintext.to_vec())
}

#[test]
fn signed_file_tampering_is_rejected() {
    let (sk, signer, other) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
    let unlock = Unlock::SecretKey(&sk);
    for format in [Format::V1, Format::V2] {
        let file = signed_for(&sk, &signer, format, b"signed tamper test");
        assert_eq!(open_from(&file, &sk, &signer, format).unwrap(), b"signed tamper test");
        assert!(open_from(&file, &sk, &other, format).is_err());
        assert!(open_from(&sealed_for(&sk, format, b"unsigned"), &sk, &signer, format).is_err());
        // One bit in every byte of the payload and signature block, and the header bytes.
        for i in positions(file.len(), format) {
            let mut bad = file.clone();
            bad[i] ^= 1 << (i % 8);
            assert!(matches!(open(&bad, &unlock), Err(qle::Error::DecryptionFailed)), "{format:?}: flip at byte {i} accepted");
        }
        // Every truncation inside the payload and block, and extensions.
        for len in positions(file.len(), format).into_iter().filter(|&l| l >= header_len(format)).chain([0, 6, 100]) {
            assert!(open(&file[..len], &unlock).is_err(), "{format:?}: truncation to {len} accepted");
        }
        let mut longer = file.clone();
        longer.push(0);
        assert!(open(&longer, &unlock).is_err());
        // A signature block moved to another file from the same signer to the same reader.
        let second = signed_for(&sk, &signer, format, b"signed tamper test");
        let block = file.len() - block_len(format);
        let mixed = [&second[..block], &file[block..]].concat();
        assert!(open(&mixed, &unlock).is_err());
    }
}

#[test]
fn signed_batch_boundaries_round_trip() {
    let (sk, signer) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    let batch = threads * 16 * qle::CHUNK;
    let block = block_len(Format::V2);
    let mut rng = XorShift(7);
    for len in [0, 1, block - 1, block, block + 1, qle::CHUNK - 1, qle::CHUNK, qle::CHUNK + 1, batch - block, batch - 1, batch, batch + 1, 2 * batch, 2 * batch + block] {
        let msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let file = signed_for(&sk, &signer, Format::V2, &msg);
        assert_eq!(file.len(), header_len(Format::V2) + len + 16 * len.div_ceil(qle::CHUNK).max(1) + block);
        assert!(open_from(&file, &sk, &signer, Format::V2).unwrap() == msg, "length {len}");
        let mut bad = file.clone();
        let at = file.len() - block - 1;
        bad[at] ^= 1;
        assert!(open_from(&bad, &sk, &signer, Format::V2).is_err());
    }
    // A reader that returns one byte at a time must give the same result.
    struct Trickle<'a>(&'a [u8]);
    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(out.len()).min(1);
            out[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    let msg = vec![9u8; 70_000];
    let file = signed_for(&sk, &signer, Format::V2, &msg);
    let opened = qle::decrypt(&mut Trickle(&file), &Unlock::SecretKey(&sk), None, None).unwrap();
    assert!(*opened.plaintext == msg && opened.signer == Some(signer.signing_public_key()));
}

/// The largest recipient count, with every stanza for the same key: all 1024
/// are tried (in parallel), and the file opens.
#[test]
fn maximum_recipients() {
    let sk = SecretKey::generate().unwrap();
    for format in [Format::V1, Format::V2] {
        let recipients = vec![sk.public_key_for(format); qle::MAX_RECIPIENTS];
        let mut file = Vec::new();
        qle::encrypt(&mut &b"many"[..], &mut file, &Lock::Recipients(&recipients), None).unwrap();
        assert_eq!(file.len(), 8 + 1024 * stanza_len(format) + 48 + 4 + 16);
        assert_eq!(open(&file, &Unlock::SecretKey(&sk)).unwrap(), b"many");
        let other = SecretKey::generate().unwrap();
        assert!(open(&file, &Unlock::SecretKey(&other)).is_err());
    }
}
