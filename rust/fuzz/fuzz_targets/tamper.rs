//! The input is a list of edits to valid files of both versions (unsigned,
//! signed, and signed and empty). Any edit that changes a file must make
//! decryption fail.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qle::{Format, Lock, SecretKey, Unlock};
use std::sync::OnceLock;

struct Fixture {
    key: SecretKey,
    files: Vec<Vec<u8>>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let key = SecretKey::from_seed(&[7u8; 32]);
        let other = SecretKey::from_seed(&[8u8; 32]);
        let message: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let mut files = Vec::new();
        for format in [Format::V1, Format::V2] {
            let recipients = [other.public_key_for(format), key.public_key_for(format)];
            let lock = Lock::Recipients(&recipients);
            let (mut plain, mut signed, mut empty) = (Vec::new(), Vec::new(), Vec::new());
            qle::encrypt(&mut &message[..], &mut plain, &lock, None).unwrap();
            qle::encrypt_signed(&mut &message[..], &mut signed, &lock, None, &other).unwrap();
            qle::encrypt_signed(&mut &b""[..], &mut empty, &lock, None, &other).unwrap();
            files.extend([plain, signed, empty]);
        }
        Fixture { key, files }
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
    let result = qle::decrypt(&mut &file[..], &Unlock::SecretKey(&fixture.key), None, None);
    assert!(result.is_err(), "a modified file was accepted");
});
