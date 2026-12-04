//! In-memory throughput: `cargo run --release --example bench`
use std::time::Instant;

fn main() {
    let secret = qle::SecretKey::generate().unwrap();
    let recipients = [secret.public_key()];
    let size = 1usize << 30;
    let data = vec![0x5au8; size];
    let mut sealed = Vec::with_capacity(size + (size / 65536 + 1) * 16 + 4096);
    let t = Instant::now();
    qle::encrypt(&mut &data[..], &mut sealed, &qle::Lock::Recipients(&recipients), None).unwrap();
    let enc = t.elapsed().as_secs_f64();
    let mut plain = Vec::with_capacity(size);
    let t = Instant::now();
    qle::decrypt(&mut &sealed[..], &mut plain, &qle::Unlock::SecretKey(&secret), None).unwrap();
    let dec = t.elapsed().as_secs_f64();
    assert!(plain == data);
    println!("encrypt {:.0} MiB/s, decrypt {:.0} MiB/s (1 GiB in memory)", 1024.0 / enc, 1024.0 / dec);
}
