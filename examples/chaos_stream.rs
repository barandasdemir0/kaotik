//! Kaotik üretecin ham çıktısını stdout'a sonsuz akıtır (istatistik test takımları için).
//!
//! ```text
//! cargo run --release --example chaos_stream | dieharder -a -g 200
//! cargo run --release --example chaos_stream | RNG_test stdin64      # PractRand
//! ```
//! İsteğe bağlı argüman: anahtar metni (varsayılan "kaotik").
use std::io::Write;

fn main() {
    let key = std::env::args().nth(1).unwrap_or_else(|| "kaotik".into());
    let mut gen = kaotik::chaotic::GeneratorStream::new(key.as_bytes(), &[0u8; 32]);
    let mut words = vec![0u64; 1 << 13];
    let mut bytes = vec![0u8; words.len() * 8];
    let mut out = std::io::stdout().lock();
    loop {
        gen.fill(&mut words);
        for (d, w) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(&words) {
            d.copy_from_slice(&w.to_le_bytes());
        }
        if out.write_all(&bytes).is_err() {
            return; // okuyucu kapandı
        }
    }
}
