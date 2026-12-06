//! Arbitrary plaintext and options: encrypting and then decrypting must give
//! back exactly the plaintext and the signer, in both versions, through both
//! decryption functions; and a different pre-shared key or a different
//! recipient must fail.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qle::{Format, Lock, SecretKey, Unlock};
use std::sync::OnceLock;

fn keys() -> &'static [SecretKey; 3] {
    static KEYS: OnceLock<[SecretKey; 3]> = OnceLock::new();
    KEYS.get_or_init(|| [SecretKey::from_seed(&[1; 32]), SecretKey::from_seed(&[2; 32]), SecretKey::from_seed(&[3; 32])])
}

fuzz_target!(|data: &[u8]| {
    let Some((&options, plaintext)) = data.split_first() else { return };
    let [alice, bob, carol] = keys();
    let format = if options & 1 == 0 { Format::V2 } else { Format::V1 };
    let psk = (options & 2 != 0).then(|| core::array::from_fn::<u8, 32, _>(|i| options ^ i as u8 | 1));
    let signer = (options & 4 != 0).then_some(alice);
    let recipients: Vec<_> = if options & 8 != 0 { vec![alice.public_key_for(format), bob.public_key_for(format)] } else { vec![bob.public_key_for(format)] };
    let lock = Lock::Recipients(&recipients);
    let mut file = Vec::new();
    match signer {
        Some(signer) => qle::encrypt_signed(&mut &plaintext[..], &mut file, &lock, psk.as_ref().map(|p| &p[..]), signer).unwrap(),
        None => qle::encrypt(&mut &plaintext[..], &mut file, &lock, psk.as_ref().map(|p| &p[..])).unwrap(),
    }
    let psk = psk.as_ref().map(|p| &p[..]);
    let opened = qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), psk, None).unwrap();
    assert_eq!(opened.plaintext[..], plaintext[..]);
    assert_eq!(opened.format, format);
    assert_eq!(opened.signer, signer.map(|s| s.signing_public_key_for(format)));
    let mut out = Vec::new();
    let streamed = qle::decrypt_streaming(&mut &file[..], &mut out, &Unlock::SecretKey(bob), psk, None).unwrap();
    assert_eq!(out, plaintext);
    assert_eq!(streamed.signer, opened.signer);
    // The expected sender is enforced.
    if let Some(signer) = signer {
        let sender = signer.signing_public_key_for(format);
        assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), psk, Some(&sender)).is_ok());
        let stranger = carol.signing_public_key_for(format);
        assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), psk, Some(&stranger)).is_err());
    }
    // Wrong credentials fail.
    assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(carol), psk, None).is_err());
    let other_psk = [0x5a; 32];
    let wrong_psk = if psk.is_some() { None } else { Some(&other_psk[..]) };
    assert!(qle::decrypt(&mut &file[..], &Unlock::SecretKey(bob), wrong_psk, None).is_err());
});
