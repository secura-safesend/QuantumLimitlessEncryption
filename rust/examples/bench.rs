//! In-memory throughput and fixed costs: `cargo run --release --example bench`
//! Output goes to a discarding writer, so this measures the library, not the disk.
use std::io::{self, Write};
use std::time::Instant;

use qle::{Format, Lock, PasswordKdf, Unlock};

struct Count(u64);
impl Write for Count {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    let t = Instant::now();
    let secret = qle::SecretKey::generate().unwrap();
    println!("key generation (both versions) {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    for format in [Format::V2, Format::V1] {
        let recipients = [secret.public_key_for(format)];
        let lock = Lock::Recipients(&recipients);
        // Fixed cost: an empty file, encrypted and decrypted.
        let mut file = Vec::new();
        let t = Instant::now();
        for _ in 0..20 {
            file.clear();
            qle::encrypt(&mut &b""[..], &mut file, &lock, None).unwrap();
        }
        let enc = t.elapsed().as_secs_f64() / 20.0;
        let t = Instant::now();
        for _ in 0..20 {
            qle::decrypt(&mut &file[..], &Unlock::SecretKey(&secret), None, None).unwrap();
        }
        let dec = t.elapsed().as_secs_f64() / 20.0;
        println!("version {}: per file, encrypt {:.1} ms, decrypt {:.1} ms", format.number(), enc * 1e3, dec * 1e3);
    }
    let size = 1usize << 30;
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let recipients = [secret.public_key()];
    let lock = Lock::Recipients(&recipients);
    let mut sealed = Vec::new();
    qle::encrypt(&mut &data[..], &mut sealed, &lock, None).unwrap();
    for round in 0..2 {
        let mut sink = Count(0);
        let t = Instant::now();
        qle::encrypt(&mut &data[..], &mut sink, &lock, None).unwrap();
        let enc = t.elapsed().as_secs_f64();
        let mut sink = Count(0);
        let t = Instant::now();
        qle::decrypt_streaming(&mut &sealed[..], &mut sink, &Unlock::SecretKey(&secret), None, None).unwrap();
        let dec = t.elapsed().as_secs_f64();
        assert_eq!(sink.0, size as u64);
        let mut sink = Count(0);
        let t = Instant::now();
        qle::encrypt_signed(&mut &data[..], &mut sink, &lock, None, &secret).unwrap();
        let signed = t.elapsed().as_secs_f64();
        if round == 1 {
            println!("encrypt {:.0} MiB/s, decrypt {:.0} MiB/s, encrypt and sign {:.0} MiB/s (1 GiB in memory)", 1024.0 / enc, 1024.0 / dec, 1024.0 / signed);
        }
    }
    for (memory_mib, passes) in [(256, 1), (1024, 3)] {
        let mut file = Vec::new();
        let t = Instant::now();
        let kdf = PasswordKdf::Argon2id { memory_mib, passes };
        qle::encrypt(&mut &b""[..], &mut file, &Lock::Password { password: b"benchmark password", kdf }, None).unwrap();
        println!("Argon2id {memory_mib} MiB, {passes} passes: {:.2} s", t.elapsed().as_secs_f64());
    }
}
