//! In-memory throughput: `cargo run --release --example bench`
//! Output goes to a discarding writer, so this measures the library, not the disk.
use std::io::{self, Write};
use std::time::Instant;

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
    let secret = qle::SecretKey::generate().unwrap();
    let recipients = [secret.public_key()];
    let size = 1usize << 30;
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut sealed = Vec::new();
    qle::encrypt(&mut &data[..], &mut sealed, &qle::Lock::Recipients(&recipients), None).unwrap();
    for round in 0..2 {
        let mut sink = Count(0);
        let t = Instant::now();
        qle::encrypt(&mut &data[..], &mut sink, &qle::Lock::Recipients(&recipients), None).unwrap();
        let enc = t.elapsed().as_secs_f64();
        let mut sink = Count(0);
        let t = Instant::now();
        qle::decrypt(&mut &sealed[..], &mut sink, &qle::Unlock::SecretKey(&secret), None).unwrap();
        let dec = t.elapsed().as_secs_f64();
        assert_eq!(sink.0, size as u64);
        let mut sink = Count(0);
        let t = Instant::now();
        qle::encrypt_signed(&mut &data[..], &mut sink, &qle::Lock::Recipients(&recipients), None, &secret).unwrap();
        let signed = t.elapsed().as_secs_f64();
        if round == 1 {
            println!("encrypt and sign {:.0} MiB/s", 1024.0 / signed);
        }
        if round == 1 {
            println!("encrypt {:.0} MiB/s, decrypt {:.0} MiB/s (1 GiB in memory)", 1024.0 / enc, 1024.0 / dec);
        }
    }
}
