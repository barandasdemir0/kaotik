//! Rastgele girdilerle simetrik/akış/kutu açıcılar asla panik yapmamalı ve kabul etmemeli.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = [7u8; 32];
    assert!(kaotik::hybrid::open(&key, data, b"").is_err());
    let _ = kaotik::stream::open_stream(&key, b"", data, std::io::sink());
    let _ = kaotik::keystore::params_of(data);
    let _ = kaotik::verify_file(std::io::Cursor::new(data));
    // Parolalı çözücüler (AES/kaotik) her denemede Argon2id + 120 ms alt süre çalıştırır: fuzz hızını
    // ~10/sn'ye düşürür. Onlar `tests/mutation.rs` içindeki mutasyon testinde sınanır.
});
