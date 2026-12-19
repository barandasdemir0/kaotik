//! Anahtar dosyaları, Shamir payları, çok alıcılı `seal` ve kaotik v10 yapısı: rastgele baytlarda
//! panik yok, sahte dosya kabul yok.
#![no_main]
use kaotik::hybrid::HybridKemSecretKey;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn key() -> &'static HybridKemSecretKey {
    static K: OnceLock<HybridKemSecretKey> = OnceLock::new();
    K.get_or_init(|| kaotik::keyfile::generate().unwrap())
}

fuzz_target!(|data: &[u8]| {
    let _ = kaotik::keyfile::public_from_bytes(data);
    let _ = kaotik::keyfile::secret_from_bytes(data, None);
    // Kimlik doğrulaması olmayan veri asla açılmamalı (v1 ve çok alıcılı v2 yolları).
    assert!(kaotik::keyfile::open(key(), data, std::io::sink()).is_err());

    // Paylar: veriyi 3 parçaya bölüp birleştirmeyi dene.
    let n = data.len() / 3 + 1;
    let parts: Vec<&[u8]> = data.chunks(n).collect();
    let _ = kaotik::keyfile::combine_shares(&parts);
    let pts: Vec<(u8, &[u8])> = data.chunks(9).map(|c| (c[0], &c[1..])).collect();
    let _ = kaotik::shamir::combine(&pts);

    // Kaotik v10 kayıt yapısı (parola gerektirmez).
    let mut v10 = b"KAOS\x0a\x00\x01".to_vec();
    v10.extend_from_slice(data);
    let _ = kaotik::verify_file(std::io::Cursor::new(&v10));
});
