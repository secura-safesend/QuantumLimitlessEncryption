//! Arbitrary plaintext and options: encrypting and then decrypting must give
//! back exactly the plaintext and the signer, in both versions, through both
//! decryption functions; and a different recipient, a wrong pre-shared key or
//! the wrong expected sender must fail.
//!
//! The input is an options byte, then three bytes that set the plaintext's
//! length (up to three chunks and two bytes, so that every chunk boundary is
//! reachable without the fuzzer having to grow inputs to 64 KiB), then bytes
//! that are repeated to fill the plaintext. Shorter inputs are used as the
//! plaintext directly.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qle::{Format, Lock, SecretKey, Unlock};
use std::sync::OnceLock;

const CHUNK: usize = 65536;

fn keys() -> &'static [SecretKey; 3] {
    static KEYS: OnceLock<[SecretKey; 3]> = OnceLock::new();
    KEYS.get_or_init(|| [SecretKey::from_seed(&[1; 32]), SecretKey::from_seed(&[2; 32]), SecretKey::from_seed(&[3; 32])])
}

fn plaintext(rest: &[u8]) -> Vec<u8> {
    match rest {
        [a, b, c, pattern @ ..] => {
            let len = u32::from_be_bytes([0, *a, *b, *c]) as usize % (3 * CHUNK + 3);
            if pattern.is_empty() {
                vec![0; len]
            } else {
                pattern.iter().copied().cycle().take(len).collect()
            }
        }
        short => short.to_vec(),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&options, rest)) = data.split_first() else { return };
    let plaintext = plaintext(rest);
    let [alice, bob, carol] = keys();
    let format = if options & 1 == 0 { Format::V2 } else { Format::V1 };
    let psk = (options & 2 != 0).then(|| core::array::from_fn::<u8, 32, _>(|i| options ^ i as u8 | 1));
    let psk = psk.as_ref().map(|p| &p[..]);
    let signer = (options & 4 != 0).then_some(alice);
    let recipients: Vec<_> = if options & 8 != 0 { vec![alice.public_key_for(format), bob.public_key_for(format)] } else { vec![bob.public_key_for(format)] };
    let lock = Lock::Recipients(&recipients);
    let mut file = Vec::new();
    match signer {
        Some(signer) => qle::encrypt_signed(&mut &plaintext[..], &mut file, &lock, psk, signer).unwrap(),
        None => qle::encrypt(&mut &plaintext[..], &mut file, &lock, psk).unwrap(),
    }
    // The file's length follows from the plaintext's: the header, one tag per
    // chunk and the signature block, with the sizes the specifications give
    // (SPEC and SPEC-V1, sections 2, 4, 6 and 9).
    let (stanza, signature_block) = match format {
        Format::V1 => (1713, 7235),
        Format::V2 => (23409, 7428),
    };
    let chunks = plaintext.len().div_ceil(CHUNK).max(1);
    let header = 6 + 2 + recipients.len() * stanza + 48;
    let signature = if signer.is_some() { signature_block } else { 0 };
    assert_eq!(file.len(), header + plaintext.len() + 16 * chunks + signature);

    // Both decryption functions give back exactly the plaintext and the signer;
    // naming the right sender, when there is one, changes nothing.
    let sender = signer.map(|s| s.signing_public_key_for(format));
    let named = if options & 16 != 0 { sender.as_ref() } else { None };
    let opened = qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), psk, named).unwrap();
    assert_eq!(opened.plaintext[..], plaintext[..]);
    assert_eq!(opened.format, format);
    assert_eq!(opened.signer, sender);
    let mut out = Vec::new();
    let streamed = qle::decrypt_streaming(&mut &file[..], &mut out, &Unlock::SecretKey(bob), psk, named).unwrap();
    assert_eq!(out, plaintext);
    assert_eq!(streamed.signer, opened.signer);

    // Another sender's key fails, and so does the same signer's key of the other version.
    if signer.is_some() {
        let stranger = if options & 32 != 0 { carol.signing_public_key_for(format) } else { alice.signing_public_key_for(other(format)) };
        assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), psk, Some(&stranger)).is_err());
    }
    // A key that is not a recipient fails.
    assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(carol), psk, None).is_err());
    // A wrong pre-shared key fails: a different one when the file has one (it
    // fails only at the header MAC), and any at all when it has none.
    let mut wrong = [0x5a; 32];
    if let Some(psk) = psk {
        wrong.copy_from_slice(psk);
        wrong[options as usize % 32] ^= 0x80;
    }
    assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), Some(&wrong), None).is_err());
    if psk.is_some() {
        assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), None, None).is_err());
    }
});

fn other(format: Format) -> Format {
    match format {
        Format::V1 => Format::V2,
        Format::V2 => Format::V1,
    }
}
