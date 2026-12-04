//! The input is a list of edits to valid files (one unsigned, one signed).
//! Any edit that changes the file must make decryption fail.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct Fixture {
    key: qle::SecretKey,
    files: Vec<Vec<u8>>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let key = qle::SecretKey::from_seed(&[7u8; 32]);
        let other = qle::SecretKey::from_seed(&[8u8; 32]);
        let lock = [other.public_key(), key.public_key()];
        let lock = qle::Lock::Recipients(&lock);
        let message: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let (mut plain, mut signed, mut empty) = (Vec::new(), Vec::new(), Vec::new());
        qle::encrypt(&mut &message[..], &mut plain, &lock, None).unwrap();
        qle::encrypt_signed(&mut &message[..], &mut signed, &lock, None, &other).unwrap();
        qle::encrypt_signed(&mut &b""[..], &mut empty, &lock, None, &other).unwrap();
        Fixture { key, files: vec![plain, signed, empty] }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, edits)) = data.split_first() else { return };
    let fixture = fixture();
    let original = &fixture.files[which as usize % fixture.files.len()];
    let mut file = original.clone();
    // Each edit is 5 bytes: kind, 3 bytes of position, value.
    for edit in edits.chunks_exact(5) {
        let at = u32::from_be_bytes([0, edit[1], edit[2], edit[3]]) as usize % (file.len() + 1);
        match edit[0] % 5 {
            0 if at < file.len() => file[at] ^= edit[4],
            1 if at < file.len() => file[at] = edit[4],
            2 => file.truncate(at),
            3 => file.insert(at, edit[4]),
            4 if at < file.len() => {
                // Move a block from elsewhere in the file over this position.
                let from = (at + 1 + edit[4] as usize * 257) % file.len();
                let len = 16.min(file.len() - at).min(file.len() - from);
                file.copy_within(from..from + len, at);
            }
            _ => {}
        }
    }
    if file == *original {
        return;
    }
    let mut out = Vec::new();
    let result = qle::decrypt(&mut &file[..], &mut out, &qle::Unlock::SecretKey(&fixture.key), None);
    assert!(result.is_err(), "a modified file was accepted");
});
