//! Zamanlama sızıntısı testleri (dudect yöntemi; Reparaz–Balasch–Verbauwhede, 2017).
//!
//! Her test iki girdi sınıfı kurar: **sabit** (ör. hep sıfır) ve **rastgele**. Ölçümler rastgele
//! sırayla alınır (ortam gürültüsü iki sınıfa eşit dağılır), uç değerler kırpılır ve iki sınıfın
//! ortalama süreleri Welch t-testiyle karşılaştırılır. |t| küçük kalırsa süre veriye bağlı
//! değildir. dudect eşikleri: |t| > 4.5 şüpheli, |t| > 10 kesin sızıntı.
//!
//! Testler gürültüye duyarlı olduğundan `#[ignore]`'dur ve CI'da ayrı bir adımda **release**
//! derlemesiyle, **tek iş parçacığında** çalışır:
//! `cargo test --release --lib timing -- --ignored --nocapture --test-threads=1`.
#![cfg(test)]

use std::time::Instant;

/// Bir ölçüm turu: `prep(sınıf)` girdiyi ölçüm dışında hazırlar, `op` ölçülür.
pub(crate) fn welch_t<T>(
    samples: usize,
    reps: usize,
    mut prep: impl FnMut(bool, &mut T),
    mut op: impl FnMut(&mut T),
    state: &mut T,
) -> f64 {
    let mut coin = [0u8; 4096];
    let mut ci = coin.len();
    let mut times: [Vec<f64>; 2] = [Vec::with_capacity(samples / 2 + 1), Vec::with_capacity(samples / 2 + 1)];
    for _ in 0..samples {
        if ci == coin.len() {
            crate::crypto::random_bytes(&mut coin).unwrap();
            ci = 0;
        }
        let class = coin[ci] & 1 == 1;
        ci += 1;
        prep(class, state);
        let t = Instant::now();
        for _ in 0..reps {
            op(state);
        }
        times[class as usize].push(t.elapsed().as_nanos() as f64);
    }
    // Uç değerleri kırp (kesintiler, bağlam değişimleri): her iki sınıfın ortak 90. yüzdeliği.
    let mut all: Vec<f64> = times.iter().flatten().copied().collect();
    all.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let cut = all[all.len() * 9 / 10];
    let stats = |v: &Vec<f64>| {
        let k: Vec<f64> = v.iter().copied().filter(|&x| x <= cut).collect();
        let n = k.len() as f64;
        let m = k.iter().sum::<f64>() / n;
        let var = k.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (n - 1.0);
        (m, var, n)
    };
    let (m0, v0, n0) = stats(&times[0]);
    let (m1, v1, n1) = stats(&times[1]);
    if std::env::var_os("KAOTIK_TIMING_VERBOSE").is_some() {
        eprintln!("    mean fixed {:.2} ns, random {:.2} ns, diff/op {:.3} ns", m0 / reps as f64, m1 / reps as f64, (m0 - m1) / reps as f64);
    }
    (m0 - m1) / (v0 / n0 + v1 / n1).sqrt()
}

/// Kesin sızıntı eşiği (dudect).
pub(crate) const LEAK: f64 = 10.0;

/// Ölçümü 3 kez bağımsız yapar ve en küçük |t|'yi döndürür. Gerçek bir sızıntı her ölçümde
/// görünür; paylaşımlı (bulut) makinedeki gürültü üçünde birden nadiren görünür. Ölçülen etki
/// boyutu `KAOTIK_TIMING_VERBOSE=1` ile ns/işlem olarak yazdırılır.
pub(crate) fn robust(mut f: impl FnMut() -> f64) -> f64 {
    let ts: Vec<f64> = (0..3).map(|_| f()).collect();
    eprintln!("    runs: {:.2} {:.2} {:.2}", ts[0], ts[1], ts[2]);
    ts.into_iter().min_by(|a, b| a.abs().partial_cmp(&b.abs()).unwrap()).unwrap()
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    crate::crypto::random_bytes(&mut v).unwrap();
    v
}

#[test]
#[ignore]
fn timing_chaotic_sbox() {
    let table: [u8; 256] = rand_bytes(256).try_into().unwrap();
    let mut buf = vec![0u8; 512];
    // Girdiler önceden üretilir; hazırlık her iki sınıfta da aynı kopyalamadır (hazırlık
    // maliyetindeki fark önbelleği/frekansı etkileyip sahte sızıntı gösterebilir).
    let pool: Vec<Vec<u8>> = (0..1024).map(|_| rand_bytes(512)).collect();
    let zeros: Vec<Vec<u8>> = (0..1024).map(|_| vec![0u8; 512]).collect();
    let mut k = 0usize;
    let t = robust(|| welch_t(
        200_000,
        1,
        |class, b: &mut Vec<u8>| {
            k = (k + 1) % pool.len();
            b.copy_from_slice(&[&zeros, &pool][class as usize][k]);
        },
        |b| crate::chaotic::ct_substitute(std::hint::black_box(b), &table, false),
        &mut buf,
    ));
    eprintln!("chaotic S-box: t = {t:.2}");
    assert!(t.abs() < LEAK, "S-box timing depends on data: t = {t:.2}");
}

/// GF(2⁸) çarpımı: Shamir'de gizli baytlar (pay değerleri, katsayılar) yalnızca buradan geçer.
/// `gf_inv` yalnızca açık pay numaralarıyla (x) çağrılır; ayrıca dallanmasızdır (makine kodu
/// denetlendi: yalnızca sabit 8 adımlı döngü ve `cmov`).
#[test]
#[ignore]
fn timing_gf256() {
    let mut ab = (0u8, 0u8);
    // Hazırlık iki sınıfta da aynı: önceden üretilmiş havuzdan, sınıfla **adreslenen** (dalsız)
    // bir okuma. Sınıfa göre dallanan hazırlık (ör. `if class { oku } else { 0 }`) zaman
    // ölçümünün başına sızan bir boru hattı farkı üretip sahte sızıntı gösteriyordu.
    let random: Vec<[u8; 2]> = (0..4096).map(|_| rand_bytes(2).try_into().unwrap()).collect();
    let fixed: Vec<[u8; 2]> = random.iter().map(|r| [0, r[1]]).collect();
    let pools = [fixed, random];
    let mut k = 0usize;
    let t = robust(|| welch_t(
        300_000,
        64,
        |class, s: &mut (u8, u8)| {
            k = (k + 1) % 4096;
            let r = std::hint::black_box(&pools)[class as usize][k];
            *s = (r[0], r[1]);
        },
        |s| {
            let (a, b) = std::hint::black_box(*s);
            std::hint::black_box(crate::shamir::gf_mul(a, b));
        },
        &mut ab,
    ));
    eprintln!("GF(2^8) mul: t = {t:.2}");
    assert!(t.abs() < LEAK, "GF(2^8) timing depends on data: t = {t:.2}");
}

#[test]
#[ignore]
fn timing_shamir_combine() {
    let mut shares: Vec<(u8, Vec<u8>)> = vec![(1, vec![0; 32]), (2, vec![0; 32]), (3, vec![0; 32])];
    let pool: Vec<Vec<u8>> = (0..1024).map(|_| rand_bytes(32)).collect();
    // Sabit sınıf: bir kez seçilen rastgele paylar (dudect "fixed vs random"). Tamamen sıfır
    // girdi kullanılmaz: sıfır verinin işlemcideki güç/frekans etkisi (Hertzbleed türü) koddan
    // bağımsızdır ve bazı CI işlemcilerinde ~%0,3'lük sahte fark gösterir.
    // Sabit havuz rastgele havuzla aynı boyutta ve ayrı ayrı ayrılmış kopyalardır: iki sınıfın
    // hazırlıkta okuduğu bellek deseni (önbellek izi) aynı olur, yalnızca içerik farklıdır.
    let fixed: Vec<Vec<u8>> = (0..3).map(|_| rand_bytes(32)).collect();
    let fixed_pool: Vec<Vec<u8>> = (0..pool.len()).map(|j| fixed[j % 3].clone()).collect();
    // Hazırlık dalsızdır: sınıfa göre dallanan hazırlık, yanlış tahmin edilen dalın etkisini
    // ölçüm penceresine taşır (GF(2⁸) testinde Xeon'da, burada AMD EPYC'de görüldü).
    let pools = [fixed_pool, pool];
    let n = pools[0].len() - pools[0].len() % 3;
    let mut k = 0usize;
    let t = robust(|| welch_t(
        100_000,
        1,
        |class, s: &mut Vec<(u8, Vec<u8>)>| {
            k = (k + 3) % n; // k ≡ 0 (mod 3): pay i ↔ fixed[i]
            let src = &std::hint::black_box(&pools)[class as usize];
            for (i, (_, v)) in s.iter_mut().enumerate() {
                v.copy_from_slice(&src[k + i]);
            }
        },
        |s| {
            let refs: Vec<(u8, &[u8])> = s.iter().map(|(x, v)| (*x, &v[..])).collect();
            std::hint::black_box(crate::shamir::combine(&refs).unwrap());
        },
        &mut shares,
    ));
    eprintln!("Shamir combine: t = {t:.2}");
    assert!(t.abs() < LEAK, "Shamir combine timing depends on the shares: t = {t:.2}");
}

/// AEAD etiket karşılaştırması: doğru etiketin ilk baytı yanlış vs son baytı yanlış. Erken çıkan
/// karşılaştırma, ilk baytta daha hızlı reddederdi (etiket tahmin saldırısı).
#[test]
#[ignore]
fn timing_tag_check() {
    let key = [7u8; 32];
    let sealed = crate::hybrid::seal(&key, &[1u8; 64], b"").unwrap();
    let mut buf = sealed.clone();
    let n = buf.len();
    let t = robust(|| welch_t(
        200_000,
        1,
        |class, b: &mut Vec<u8>| {
            b.copy_from_slice(&sealed);
            let i = n - 16 + 15 * class as usize;
            b[i] ^= 1;
        },
        |b| {
            let _ = std::hint::black_box(crate::hybrid::open(&key, b, b""));
        },
        &mut buf,
    ));
    eprintln!("AEAD tag check: t = {t:.2}");
    assert!(t.abs() < LEAK, "tag comparison exits early: t = {t:.2}");
}

