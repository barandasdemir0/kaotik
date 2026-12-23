//! Hız ölçümü: `cargo run --release --example bench [MiB]`
//! Her mod için şifreleme/çözme süresi ve MB/s. Argon2/sabit bekleme dahil (gerçek kullanıcı süresi).
use std::io::Cursor;
use std::time::Instant;

const PW: &str = "kX9#vL2qT!m8Rz4$wP7n";

fn mbps(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0) / secs
}

fn run<F: FnMut() -> usize>(name: &str, bytes: usize, mut f: F) {
    let t = Instant::now();
    let out = f();
    let s = t.elapsed().as_secs_f64();
    println!("{name:<28} {:>8.3} s  {:>9.1} MB/s  (çıktı {} B)", s, mbps(bytes, s), out);
}

fn main() {
    let mib: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(256);
    let n = mib * 1024 * 1024;
    let data: Vec<u8> = (0..n).map(|i| (i as u32).wrapping_mul(2654435761) as u8).collect();
    println!("Veri: {mib} MiB, çekirdek: {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));

    // Parolasız (keyfile / STREAM, XChaCha20-Poly1305)
    let sk = kaotik::keyfile::generate().unwrap();
    let pk = sk.public_key();
    let mut ct = Vec::with_capacity(n + n / 1000 + 4096);
    run("keyfile seal", n, || {
        ct.clear();
        kaotik::keyfile::seal(&pk, &data[..], &mut ct).unwrap();
        ct.len()
    });
    let mut pt = Vec::with_capacity(n);
    run("keyfile open", n, || {
        pt.clear();
        kaotik::keyfile::open(&sk, &ct[..], &mut pt).unwrap();
        pt.len()
    });
    assert_eq!(pt, data);

    // AES v8 (Argon2id + AES-256-GCM akış)
    run("aes encrypt (+argon2)", n, || {
        ct.clear();
        kaotik::encrypt_aes(Cursor::new(&data), &mut ct, PW).unwrap();
        ct.len()
    });
    run("aes decrypt (+argon2)", n, || {
        pt.clear();
        kaotik::decrypt_aes(Cursor::new(&ct), &mut pt, PW).unwrap();
        pt.len()
    });
    assert_eq!(pt, data);

    // pq (Argon2id 256 MiB + STREAM)
    run("pq lock (+argon2 256M)", n, || {
        ct.clear();
        kaotik::keystore::lock_stream(PW, kaotik::keystore::KdfParams::default(), &data[..], &mut ct).unwrap();
        ct.len()
    });
    run("pq unlock (+argon2 256M)", n, || {
        pt.clear();
        kaotik::keystore::unlock_stream(PW, &ct[..], &mut pt).unwrap();
        pt.len()
    });
    assert_eq!(pt, data);

    // Kaotik v12 (8 kaotik katman + XChaCha20-Poly1305 + AES-256-GCM, akışlı)
    let kn = n.min(64 * 1024 * 1024);
    run(&format!("kaotik encrypt {} MiB", kn >> 20), kn, || {
        ct.clear();
        kaotik::encrypt_kaotik(Cursor::new(&data[..kn]), &mut ct, PW).unwrap();
        ct.len()
    });
    run(&format!("kaotik decrypt {} MiB", kn >> 20), kn, || {
        pt.clear();
        kaotik::decrypt_kaotik(Cursor::new(&ct), &mut pt, PW).unwrap();
        pt.len()
    });
    assert_eq!(&pt[..], &data[..kn]);

    // Yalnızca KDF
    let t = Instant::now();
    kaotik::crypto::derive_key_argon2(PW, &[1u8; 32]).unwrap();
    println!("{:<28} {:>8.3} s", "argon2id 64MiB t=3", t.elapsed().as_secs_f64());
}
