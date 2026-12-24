//! Çipin rastgele üreteci bozulursa hiçbir anahtar üretilmez.
use kaotik_embedded::hybrid::{generate_key, HybridKemSecretKey, HybridSigningKey};
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

/// 0 = sayaç (çalışan üreteç), 1 = hata döner, 2 = hep aynı bayt.
static MODE: AtomicU8 = AtomicU8::new(0);
static NEXT: AtomicU8 = AtomicU8::new(0);

#[no_mangle]
unsafe extern "C" fn kaotik_random(buf: *mut u8, len: usize) -> i32 {
    for b in std::slice::from_raw_parts_mut(buf, len) {
        *b = if MODE.load(Relaxed) == 2 { 0x55 } else { NEXT.fetch_add(1, Relaxed) };
    }
    (MODE.load(Relaxed) == 1) as i32 * 7
}

#[test]
fn broken_generator_yields_no_key() {
    let key = generate_key().unwrap();
    assert_eq!(key[..].windows(2).filter(|w| w[1] == w[0].wrapping_add(1)).count(), 31, "generator output is used as it is");
    for (mode, why) in [(1, "Crypto error: Hardware random generator failed"), (2, "Crypto error: Hardware random generator is stuck")] {
        MODE.store(mode, Relaxed);
        assert_eq!(generate_key().unwrap_err().to_string(), why);
        assert!(HybridKemSecretKey::generate().is_err() && HybridSigningKey::generate().is_err());
    }
    MODE.store(0, Relaxed);
    assert_eq!(HybridKemSecretKey::from_bytes(b"x").err().unwrap().to_string(), "Format error: Invalid KEM secret key length");
}
