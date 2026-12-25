//! Rastgelelik **tek bir kaynağa güvenmez**: üç bağımsız kaynak birleştirilir.
//!
//! 1. İşletim sistemi üreteci (`getrandom`: Linux çekirdeği, Windows BCryptGenRandom, macOS).
//! 2. CPU donanım üreteci (x86-64 RDSEED, yoksa RDRAND): yalnızca varsa.
//! 3. **Kaotik zamanlama gürültüsü**: kaotik tent eşlemi bir bellek tablosunda dolaşırken her adımın
//!    süresi nanosaniye düzeyinde ölçülür. Süre; önbellek, kesmeler, frekans değişimi, diğer
//!    çekirdekler gibi fiziksel olarak öngörülemeyen etkilere bağlıdır. Kaotik eşlem bu küçük
//!    farkları bir sonraki adımın bellek adresine katarak **büyütür** (kelebek etkisi): ölçümler
//!    birbirine zincirlenir, saatin kendisi değil, saatin titreşimi kullanılır.
//!
//! Birleştirme: çıktı = OS_baytları ⊕ HKDF-SHA512(OS(64) ‖ donanım ‖ titreşim ‖ sayaç ‖ pid).
//! Sonuç, kaynaklardan **herhangi biri** sağlam olduğu sürece tahmin edilemez: arka kapılı bir
//! donanım üreteci ya da bozuk bir işletim sistemi üreteci tek başına sonucu ele geçiremez.
//! Sayaç ve süreç kimliği, sanal makine anlık görüntüsünden ya da `fork` sonrasında aynı çıktının
//! tekrarlanmasını engeller.
//!
//! Not: Zaman doğrudan anahtar yapılmaz (o tahmin edilebilir olurdu); yalnızca ek gürültü kaynağıdır.
use crate::error::{Error, Result};
use sha2::{Digest, Sha512};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "rdseed")]
fn rdseed(v: &mut u64) -> bool {
    // Rust 1.89'da bu iç işlev `unsafe`, sonraki sürümlerde (özellik etkin işlevde) güvenlidir.
    // SAFETY: `v` geçerli bir `&mut u64`; gereken CPU özelliği bu işlevde etkin.
    #[allow(unused_unsafe)]
    unsafe {
        core::arch::x86_64::_rdseed64_step(v) == 1
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "rdrand")]
fn rdrand(v: &mut u64) -> bool {
    // Rust 1.89'da bu iç işlev `unsafe`, sonraki sürümlerde (özellik etkin işlevde) güvenlidir.
    // SAFETY: `v` geçerli bir `&mut u64`; gereken CPU özelliği bu işlevde etkin.
    #[allow(unused_unsafe)]
    unsafe {
        core::arch::x86_64::_rdrand64_step(v) == 1
    }
}

/// CPU donanım üreteci (varsa) → en fazla 32 bayt; yoksa hiçbir şey.
fn hardware(out: &mut Vec<u8>) {
    #[cfg(target_arch = "x86_64")]
    {
        let (seed, rand) = (std::is_x86_feature_detected!("rdseed"), std::is_x86_feature_detected!("rdrand"));
        for _ in 0..4 {
            let mut v = 0u64;
            // RDSEED geçici olarak boş dönebilir: birkaç deneme.
            // SAFETY: özellikler az önce çalışma anında doğrulandı.
            let ok = (0..16).any(|_| unsafe { (seed && rdseed(&mut v)) || (rand && rdrand(&mut v)) });
            if ok {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = out;
}

/// Titreşim ölçümünün bellek gezintisi (saatten bağımsız kısmı; testte sabit vektörle sınanır).
struct Walk {
    table: [u64; 512],
    /// Tent eşlemi x ∈ (0,1), μ ≈ 1.9999: kaotik bölge.
    x: f64,
    acc: u64,
}

impl Walk {
    fn new() -> Self {
        Self { table: [0; 512], x: 0.618_033_988_749_894_9, acc: 0 }
    }

    /// Gezinti uzunluğu ve adresleri, önceki ölçümün titreşimine bağlı (zincirleme).
    fn walk(&mut self, i: usize) {
        let Self { table, x, acc } = self;
        for _ in 0..(32 + (*acc & 31)) {
            *x = if *x < 0.5 { 1.9999 * *x } else { 1.9999 * (1.0 - *x) };
            if !(1e-9..1.0 - 1e-9).contains(x) {
                *x = 0.3819660112501051 + (*acc as f64 / u64::MAX as f64) * 0.1;
            }
            let idx = ((*x * 512.0) as usize ^ *acc as usize) & 511;
            table[idx] = table[idx].wrapping_add(*acc ^ x.to_bits()).rotate_left(7);
            *acc = acc.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ table[(idx * 7 + i) & 511];
        }
    }

    /// Ölçülen süreyi zincire katar.
    fn absorb(&mut self, i: usize, dt: u64) {
        self.acc ^= dt.rotate_left((i % 61) as u32);
    }
}

/// Kaotik zamanlama titreşimi: 64 ölçüm, her biri bir önceki ölçüme bağlı bir bellek gezintisi.
fn chaotic_jitter(out: &mut Vec<u8>) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let start = std::time::Instant::now();
        let mut w = Walk::new();
        for i in 0..64 {
            let t0 = start.elapsed().as_nanos() as u64;
            w.walk(i);
            let dt = (start.elapsed().as_nanos() as u64).wrapping_sub(t0);
            w.absorb(i, dt);
            out.extend_from_slice(&dt.to_le_bytes()[..2]);
        }
        out.extend_from_slice(&w.acc.to_le_bytes());
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            out.extend_from_slice(&d.as_nanos().to_le_bytes());
        }
    }
    #[cfg(target_arch = "wasm32")]
    let _ = out;
}

/// `buf`'ı karıştırılmış rastgelelikle doldurur.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    let os_err = |e: getrandom::Error| Error::Crypto(format!("OS random generator failed: {e}"));
    getrandom::getrandom(buf).map_err(os_err)?;
    // Havuz bir kez ayrılır (büyürse eski blok silinmeden kalırdı): 512 bayt tüm kaynaklara yeter.
    let mut pool = Zeroizing::new(Vec::with_capacity(512));
    pool.extend_from_slice(b"kaotik-entropy-v1");
    let mut os = Zeroizing::new([0u8; 64]);
    getrandom::getrandom(&mut *os).map_err(os_err)?;
    pool.extend_from_slice(&*os);
    hardware(&mut pool);
    chaotic_jitter(&mut pool);
    pool.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    // wasm32'de süreç numarası yoktur (`process::id` orada panik verir).
    #[cfg(not(target_arch = "wasm32"))]
    pool.extend_from_slice(&std::process::id().to_le_bytes());
    let mut prk = Zeroizing::new([0u8; 64]);
    prk.copy_from_slice(&Sha512::digest(&pool[..]));
    let hk = hkdf::Hkdf::<Sha512>::from_prk(&prk[..]).map_err(|_| Error::Crypto("entropy mixer".into()))?;
    // HKDF tek seferde en fazla 255·64 bayt üretir: blok blok, blok numarasıyla.
    let mut block = Zeroizing::new([0u8; 8 * 1024]);
    for (n, chunk) in buf.chunks_mut(block.len()).enumerate() {
        hk.expand(&(n as u64).to_le_bytes(), &mut block[..chunk.len()])
            .map_err(|_| Error::Crypto("entropy mixer".into()))?;
        for (o, k) in chunk.iter_mut().zip(block.iter()) {
            *o ^= k;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outputs_differ_and_look_random() {
        let mut a = [0u8; 4096];
        let mut b = [0u8; 4096];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, b);
        // Kaba denge: 32768 bitin yarısı ± 6σ.
        let ones: u32 = a.iter().map(|x| x.count_ones()).sum();
        assert!((ones as i64 - 16384).abs() < 6 * 91, "{ones}");
        // Büyük istek (HKDF blok sınırının ötesi) de çalışır.
        let mut big = vec![0u8; 40_000];
        fill(&mut big).unwrap();
        assert!(big[30_000..].iter().any(|&x| x != 0));
    }

    /// Gezinti belirlenimcidir: aynı süre dizisi aynı sonucu verir (sabit vektör), tek bir
    /// nanosaniye farkı ise sonucu tümüyle değiştirir. Çıktı: 64 × 2 bayt süre + 8 bayt durum + 16 bayt saat.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn jitter_walk_is_pinned_and_amplifies_small_differences() {
        let run = |nudge: u64| {
            let mut w = Walk::new();
            for i in 0..64 {
                w.walk(i);
                w.absorb(i, 1000 + i as u64 * 37 + u64::from(i == 40) * nudge);
            }
            let t: u64 = w.table.iter().fold(0, |h, &v| h.rotate_left(5) ^ v);
            (w.acc, t, w.x.to_bits())
        };
        assert_eq!(run(0), (1749064905798709643, 9856708240513187077, 4606973180665887757));
        let (a, b) = (run(0), run(1));
        assert!(a.0 != b.0 && a.1 != b.1 && (a.0 ^ b.0).count_ones() > 10);
        // Eşlem sıfıra düşünce (μ < 2 olduğundan bire çıkamaz) x zincirden yeniden kurulur: yeni
        // değer yalnızca acc'ye bağlıdır, düşüşün tam yerine değil.
        let reset = |x: f64| {
            let mut w = Walk::new();
            (w.x, w.acc) = (x, 0x0123_4567_89ab_cdef);
            w.walk(3);
            let t: u64 = w.table.iter().fold(0, |h, &v| h.rotate_left(5) ^ v);
            (w.acc, t, w.x.to_bits())
        };
        assert_eq!(reset(1e-12), (9405693456535020646, 886980133629576129, 4594708697678665762));
        assert_eq!(reset(1e-12), reset(3e-13));
        let mut out = Vec::new();
        chaotic_jitter(&mut out);
        assert_eq!(out.len(), 64 * 2 + 8 + 16);
    }

    #[test]
    fn cost_is_small() {
        let t = std::time::Instant::now();
        let mut b = [0u8; 32];
        for _ in 0..200 {
            fill(&mut b).unwrap();
        }
        let per = t.elapsed() / 200;
        #[cfg(target_arch = "x86_64")]
        let rdseed = std::is_x86_feature_detected!("rdseed");
        #[cfg(not(target_arch = "x86_64"))]
        let rdseed = false;
        eprintln!("entropy::fill(32) ≈ {per:?}; rdseed={rdseed}");
        assert!(per < std::time::Duration::from_millis(5));
    }

    /// Donanım üreteci (bu işlemcide varsa): başarılı adımlar gerçek, birbirinden farklı değer verir
    /// ve `hardware` 4 × 8 bayt ekler.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn hardware_source_returns_real_values() {
        let (seed, rand) = (std::is_x86_feature_detected!("rdseed"), std::is_x86_feature_detected!("rdrand"));
        for (have, step) in [(seed, rdseed as unsafe fn(&mut u64) -> bool), (rand, rdrand)] {
            if !have {
                continue;
            }
            let mut got = Vec::new();
            for _ in 0..256 {
                let mut v = 0u64;
                // SAFETY: özellik az önce doğrulandı.
                if unsafe { step(&mut v) } {
                    got.push(v);
                }
            }
            assert!(got.len() >= 8, "{} successes", got.len());
            let mut d = got.clone();
            d.sort_unstable();
            d.dedup();
            assert!(d.len() == got.len() && !got.contains(&0));
        }
        if seed || rand {
            let (mut a, mut b) = (Vec::new(), Vec::new());
            hardware(&mut a);
            hardware(&mut b);
            assert_eq!((a.len(), b.len()), (32, 32));
            assert_ne!(a, b);
            assert!(a.chunks(8).all(|c| c != [0; 8]));
        }
    }

    #[test]
    fn jitter_source_varies() {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        chaotic_jitter(&mut a);
        chaotic_jitter(&mut b);
        assert!(a.len() >= 128);
        assert_ne!(a, b, "timing noise must differ between runs");
    }
}
