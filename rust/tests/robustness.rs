//! Tamper, truncation and garbage-input tests, plus batch-boundary round trips.

use qle::{Lock, SecretKey, Unlock};

fn open(file: &[u8], unlock: &Unlock) -> Result<Vec<u8>, qle::Error> {
    let mut plain = Vec::new();
    qle::decrypt(&mut &file[..], &mut plain, unlock, None).map(|()| plain)
}

fn sealed_for(sk: &SecretKey, msg: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    qle::encrypt(&mut &msg[..], &mut file, &Lock::Recipients(&[sk.public_key()]), None).unwrap();
    file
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
    let file = sealed_for(&sk, b"tamper test message");
    let unlock = Unlock::SecretKey(&sk);
    assert!(open(&file, &unlock).is_ok());
    for i in 0..file.len() {
        let mut bad = file.clone();
        bad[i] ^= 1 << (i % 8);
        assert!(matches!(open(&bad, &unlock), Err(qle::Error::DecryptionFailed)), "flip at byte {i} accepted");
    }
}

#[test]
fn every_truncation_and_extension_is_rejected() {
    let sk = SecretKey::generate().unwrap();
    let file = sealed_for(&sk, b"truncate me");
    let unlock = Unlock::SecretKey(&sk);
    for len in 0..file.len() {
        assert!(open(&file[..len], &unlock).is_err(), "truncation to {len} accepted");
    }
    let mut longer = file.clone();
    longer.push(0);
    assert!(open(&longer, &unlock).is_err());
    longer.extend_from_slice(&[0u8; 16]);
    assert!(open(&longer, &unlock).is_err());
}

#[test]
fn password_file_tampering_is_rejected() {
    let lock = Lock::Password { password: b"a test password", iterations: qle::PBKDF2_MIN };
    let mut file = Vec::new();
    qle::encrypt(&mut &b"pw"[..], &mut file, &lock, None).unwrap();
    let unlock = Unlock::Password(b"a test password");
    assert_eq!(open(&file, &unlock).unwrap(), b"pw");
    // Every 9th byte keeps the test quick: each attempt may run PBKDF2.
    for i in (0..file.len()).step_by(9) {
        let mut bad = file.clone();
        bad[i] ^= 0x80;
        assert!(open(&bad, &unlock).is_err(), "flip at byte {i} accepted");
    }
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
            data[..4].copy_from_slice(b"QLE1");
            data[4] = 1 + (round % 2) as u8;
            data[5] = (round % 3 == 0) as u8;
            data[6] = 0;
            data[7] = 1 + (round % 3) as u8;
        }
        assert!(open(&data, &Unlock::SecretKey(&sk)).is_err());
        // Password mode with random headers: the iteration field is almost always
        // out of range, so this must return quickly without running PBKDF2.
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
    for len in [batch - 1, batch, batch + 1, 2 * batch, 2 * batch + qle::CHUNK, 3 * batch - 7] {
        let msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let file = sealed_for(&sk, &msg);
        assert_eq!(file.len(), 8 + 1713 + 48 + len + 16 * len.div_ceil(qle::CHUNK));
        assert!(open(&file, &unlock).unwrap() == msg, "length {len}");
        // Corrupt one byte in the last chunk and one in the first.
        for at in [file.len() - 1, 8 + 1713 + 48 + 5] {
            let mut bad = file.clone();
            bad[at] ^= 1;
            assert!(open(&bad, &unlock).is_err());
        }
        // Drop the final chunk.
        let last_chunk = if len % qle::CHUNK == 0 { qle::CHUNK } else { len % qle::CHUNK } + 16;
        assert!(open(&file[..file.len() - last_chunk], &unlock).is_err());
    }
}
