// Çok katmanlı kaotik sistem: tam sayı tabanlı lojistik/henon/lorenz/rossler/tent/cubic benzeri
// durum geçişleri, çapraz bağlama, bayt permütasyonu ve S-box ile çalışır.
use crate::crypto::clean_stack;
use crate::error::Result;
use zeroize::{Zeroize, Zeroizing};

const LAYERS: u32 = 8;
const WARMUP_ROUNDS: usize = 512;
const INNER_ROUNDS: usize = 8;

#[inline(always)]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

#[inline(always)]
fn logistic_step(x: u64, r: u64) -> u64 {
    let folded = ((x as u128 * (!x) as u128) >> 32) as u64;
    folded.wrapping_add(r).rotate_left(11) ^ 0xa0761d6478bd642f
}

#[inline(always)]
fn henon_step(x: u64, y: u64, a: u64, b: u64) -> (u64, u64) {
    let nx = y
        .wrapping_add(a.wrapping_mul(x.rotate_left(19)))
        .wrapping_add(0x9e3779b97f4a7c15);
    let ny = b
        .wrapping_mul(x ^ y.rotate_right(7))
        .wrapping_add(0x517cc1b727220a95);
    (nx, ny)
}

#[inline(always)]
fn lorenz_mix(x: u64, y: u64, z: u64, sigma: u64, rho: u64, beta: u64) -> (u64, u64, u64) {
    let nx = x.wrapping_add((y ^ z).rotate_left((sigma as u32 & 31) + 1));
    let ny = y.wrapping_add((x ^ rho).rotate_right((beta as u32 & 31) + 1));
    let nz = z.wrapping_add((x.wrapping_mul(y) ^ sigma).rotate_left((rho as u32 & 31) + 1));
    (nx, ny, nz)
}

#[inline(always)]
fn rossler_mix(x: u64, y: u64, z: u64, a: u64, b: u64, c: u64) -> (u64, u64, u64) {
    let nx = (x.wrapping_sub(y).wrapping_sub(z)).rotate_left((a as u32 & 31) + 1);
    let ny = x.wrapping_add(a.wrapping_mul(y)).rotate_right((b as u32 & 31) + 1);
    let nz = b
        .wrapping_add(z.wrapping_mul(x.wrapping_sub(c)))
        .rotate_left((c as u32 & 31) + 1);
    (nx, ny, nz)
}

#[inline(always)]
fn tent_step(x: u64, mu: u64) -> u64 {
    // Dalsız seçim: koşul kaotik (≈%50 rastgele) olduğundan dallanma tahmini sürekli şaşar;
    // maske ile seçim hem daha hızlı hem de veri-bağımlı zamanlama sızdırmaz.
    let lo = x.wrapping_shl(1) ^ mu.rotate_left(3);
    let hi = (!x).wrapping_shl(1).wrapping_add(mu.rotate_right(5));
    let m = ((x < (mu | 1)) as u64).wrapping_neg();
    (lo & m) | (hi & !m)
}

#[inline(always)]
fn cubic_step(x: u64, r: u64) -> u64 {
    x.wrapping_mul(x)
        .wrapping_mul(x)
        .wrapping_add(r.rotate_left(13))
}

/// Önceki katmanın dizi özeti (SHA-256(dizi); veriye bağlı değil; None = ilk katman).
fn derive_extended_params(
    secret: &[u8],
    salt: &[u8],
    layer: u32,
    prev_layer_hash: Option<&[u8; 32]>,
) -> [u64; 12] {
    use sha2::{Digest, Sha256};
    let mut seed = Sha256::new();
    seed.update(secret);
    seed.update(layer.to_le_bytes());
    seed.update(salt);
    if let Some(prev) = prev_layer_hash {
        seed.update(prev);
    }
    let base = seed.finalize();

    let mut out = [0u64; 12];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut h = Sha256::new();
        h.update(base);
        h.update((i as u64).to_le_bytes());
        let d = h.finalize();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&d[..8]);
        *slot = u64::from_le_bytes(bytes) | 1;
    }

    out[0] ^= 0x243f6a8885a308d3;
    out[1] ^= 0x13198a2e03707344;
    out[2] ^= 0xa4093822299f31d0;
    out[3] ^= 0x082efa98ec4e6c89;
    out[4] ^= 0x452821e638d01377;
    out[5] ^= 0xbe5466cf34e90c6c;
    out[6] ^= 0xc0ac29b7c97c50dd;
    out[7] ^= 0x3f84d5b5b5470917;
    out[8] ^= 0x9216d5d98979fb1b;
    out[9] ^= 0xd1310ba698dfb5ac;
    out[10] ^= 0x2ffd72dbd01adfb7;
    out[11] ^= 0xb8e1afed6a267e96;
    out
}

/// Dizinin iki özeti, dizi akarken parça parça (dizi hiç saklanmaz):
/// katman özeti = SHA256(dizi), PRK = SHA256(dizi || salt || parola). Eski kodla bayt bayt aynı.
struct SeqDigest {
    layer: sha2::Sha256,
    prk: sha2::Sha256,
    buf: Zeroizing<[u8; 8 * 512]>,
}

impl SeqDigest {
    fn new() -> Self {
        use sha2::Digest;
        Self { layer: sha2::Sha256::new(), prk: sha2::Sha256::new(), buf: Zeroizing::new([0u8; 8 * 512]) }
    }

    fn update(&mut self, seq: &[u64]) {
        use sha2::Digest;
        for part in seq.chunks(512) {
            let bytes = &mut self.buf[..part.len() * 8];
            for (dst, v) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(part) {
                dst.copy_from_slice(&v.to_le_bytes());
            }
            self.layer.update(&*bytes);
            self.prk.update(&*bytes);
        }
    }

    fn finish(mut self, secret: &[u8], salt: &[u8]) -> ([u8; 32], Zeroizing<[u8; 32]>) {
        use sha2::Digest;
        self.prk.update(salt);
        self.prk.update(secret);
        (self.layer.finalize().into(), Zeroizing::new(self.prk.finalize().into()))
    }
}

/// HKDF-SHA256 tek seferde en fazla 255*32 bayt üretir.
const HKDF_MAX: usize = 255 * 32;

/// Kaotik anahtar akışını doğrudan verinin üzerine XOR'lar (ayrı n baytlık anahtar tamponu yok).
/// ≤ 8160 bayt: tek HKDF çıktısı (eski dosyalarla aynı). Daha uzun: bloklar (info = "kaotik-key-ext"
/// || blok no) birbirinden bağımsızdır → çekirdeklere dağıtılır.
fn xor_keystream(data: &mut [u8], prk: &[u8; 32], salt: &[u8]) -> Result<()> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(Some(salt), prk);
    let fail = || crate::error::Error::Crypto("HKDF expand failed".into());
    if data.len() <= HKDF_MAX {
        let mut ks = Zeroizing::new([0u8; HKDF_MAX]);
        hk.expand(b"kaotik-key", &mut ks[..data.len()]).map_err(|_| fail())?;
        data.iter_mut().zip(ks.iter()).for_each(|(d, k)| *d ^= k);
        return Ok(());
    }
    let mut blocks: Vec<(u64, &mut [u8])> = data.chunks_mut(HKDF_MAX).enumerate().map(|(i, c)| (i as u64, c)).collect();
    crate::par::for_each_mut(&mut blocks, |(i, block)| {
        let mut info = [0u8; 14 + 8];
        info[..14].copy_from_slice(b"kaotik-key-ext");
        info[14..].copy_from_slice(&i.to_be_bytes());
        let mut ks = Zeroizing::new([0u8; HKDF_MAX]);
        hk.expand(&info, &mut ks[..block.len()]).map_err(|_| fail())?;
        block.iter_mut().zip(ks.iter()).for_each(|(d, k)| *d ^= k);
        Ok(())
    })
}

/// Hibrit kaotik üreteç: tam sayı tabanlı 6 farklı durum geçişinin çapraz bağlanmış birleşimi.
/// Tüm durum 24 kelimedir; kopyası bir "kontrol noktası"dır (dizi oradan aynen sürer).
#[derive(Clone)]
struct ChaosGen {
    p: [u64; 12],
    /// x_log, hx, hy, lx, ly, lz, rx, ry, rz, x_tent, x_cubic, seed
    s: [u64; 12],
}

impl Drop for ChaosGen {
    fn drop(&mut self) {
        self.p.zeroize();
        self.s.zeroize();
    }
}

impl ChaosGen {
    fn new(p: &[u64; 12]) -> Self {
        let mut seed = p[0] ^ p[5].rotate_left(7) ^ p[11].rotate_right(9);
        let mut s = [0u64; 12];
        for v in &mut s[..11] {
            *v = splitmix64(&mut seed);
        }
        let [mut x_log, mut hx, mut hy, mut lx, mut ly, mut lz, mut rx, mut ry, mut rz, mut x_tent, mut x_cubic, _] = s;
        for _ in 0..WARMUP_ROUNDS {
            x_log = logistic_step(x_log, p[1]);
            (hx, hy) = henon_step(hx, hy, p[2], p[3]);
            (lx, ly, lz) = lorenz_mix(lx, ly, lz, p[4], p[5], p[6]);
            (rx, ry, rz) = rossler_mix(rx, ry, rz, p[7], p[8], p[9]);
            x_tent = tent_step(x_tent, p[10]);
            x_cubic = cubic_step(x_cubic, p[11]);
            seed ^= x_log ^ hx ^ hy ^ lx ^ ly ^ lz ^ rx ^ ry ^ rz ^ x_tent ^ x_cubic;
            let _ = splitmix64(&mut seed);
        }
        s = [x_log, hx, hy, lx, ly, lz, rx, ry, rz, x_tent, x_cubic, seed];
        Self { p: *p, s }
    }

    /// Dizinin sonraki `out.len()` elemanı. Durum yerel değişkenlerde (yazmaçlarda) tutulur.
    #[inline(never)]
    fn fill(&mut self, out: &mut [u64]) {
        let p = &self.p;
        let [mut x_log, mut hx, mut hy, mut lx, mut ly, mut lz, mut rx, mut ry, mut rz, mut x_tent, mut x_cubic, mut seed] =
            self.s;
        let rot = (p[0] as u32 & 31) + 1;
        for slot in out.iter_mut() {
            for _ in 0..INNER_ROUNDS {
                x_log = logistic_step(x_log ^ seed, p[1]);
                (hx, hy) = henon_step(hx ^ x_log, hy ^ seed, p[2], p[3]);
                (lx, ly, lz) = lorenz_mix(lx ^ hy, ly ^ hx, lz ^ x_log, p[4], p[5], p[6]);
                (rx, ry, rz) = rossler_mix(rx ^ ly, ry ^ lz, rz ^ lx, p[7], p[8], p[9]);
                x_tent = tent_step(x_tent ^ rz, p[10]);
                x_cubic = cubic_step(x_cubic ^ rx, p[11]);
                seed ^= x_log
                    .wrapping_add(hx)
                    .wrapping_add(hy)
                    .wrapping_add(lx)
                    .wrapping_add(ly)
                    .wrapping_add(lz)
                    .wrapping_add(rx)
                    .wrapping_add(ry)
                    .wrapping_add(rz)
                    .wrapping_add(x_tent)
                    .wrapping_add(x_cubic);
                let _ = splitmix64(&mut seed);
            }
            let mut mixed = x_log ^ hx ^ hy ^ lx ^ ly ^ lz ^ rx ^ ry ^ rz ^ x_tent ^ x_cubic ^ seed;
            mixed ^= mixed.rotate_left(rot);
            mixed = splitmix64(&mut mixed);
            *slot = mixed;
            seed ^= mixed;
        }
        self.s = [x_log, hx, hy, lx, ly, lz, rx, ry, rz, x_tent, x_cubic, seed];
    }
}

/// `K` bağımsız üreteci aynı döngüde ilerletir: her biri seri bir zincirdir (gecikmeye bağlı),
/// iç içe koşunca çekirdeğin boş çarpma birimleri kullanılır. Çıktı tek tek `fill` ile aynıdır.
#[inline(never)]
#[allow(clippy::needless_range_loop)] // `i` aynı anda K çıktı dizisinin dizini
fn fill_multi<const K: usize>(gens: [&mut ChaosGen; K], outs: [&mut [u64]; K]) {
    let len = outs[0].len();
    debug_assert!(outs.iter().all(|o| o.len() == len));
    let mut p = [[0u64; 12]; K];
    let mut st = [[0u64; 12]; K];
    let mut rot = [0u32; K];
    for k in 0..K {
        p[k] = gens[k].p;
        st[k] = gens[k].s;
        rot[k] = (p[k][0] as u32 & 31) + 1;
    }
    for i in 0..len {
        for _ in 0..INNER_ROUNDS {
            for k in 0..K {
                let p = &p[k];
                let [x_log, hx, hy, lx, ly, lz, rx, ry, rz, x_tent, x_cubic, seed] = &mut st[k];
                *x_log = logistic_step(*x_log ^ *seed, p[1]);
                (*hx, *hy) = henon_step(*hx ^ *x_log, *hy ^ *seed, p[2], p[3]);
                (*lx, *ly, *lz) = lorenz_mix(*lx ^ *hy, *ly ^ *hx, *lz ^ *x_log, p[4], p[5], p[6]);
                (*rx, *ry, *rz) = rossler_mix(*rx ^ *ly, *ry ^ *lz, *rz ^ *lx, p[7], p[8], p[9]);
                *x_tent = tent_step(*x_tent ^ *rz, p[10]);
                *x_cubic = cubic_step(*x_cubic ^ *rx, p[11]);
                *seed ^= x_log
                    .wrapping_add(*hx)
                    .wrapping_add(*hy)
                    .wrapping_add(*lx)
                    .wrapping_add(*ly)
                    .wrapping_add(*lz)
                    .wrapping_add(*rx)
                    .wrapping_add(*ry)
                    .wrapping_add(*rz)
                    .wrapping_add(*x_tent)
                    .wrapping_add(*x_cubic);
                let _ = splitmix64(seed);
            }
        }
        for k in 0..K {
            let [x_log, hx, hy, lx, ly, lz, rx, ry, rz, x_tent, x_cubic, seed] = &mut st[k];
            let mut mixed = *x_log ^ *hx ^ *hy ^ *lx ^ *ly ^ *lz ^ *rx ^ *ry ^ *rz ^ *x_tent ^ *x_cubic ^ *seed;
            mixed ^= mixed.rotate_left(rot[k]);
            mixed = splitmix64(&mut mixed);
            outs[k][i] = mixed;
            *seed ^= mixed;
        }
    }
    for k in 0..K {
        gens[k].s = st[k];
    }
    st.zeroize();
    p.zeroize();
}

/// 256 değeri (her biri < 2¹²⁷) küçükten büyüğe sıralar: Batcher'ın tek-çift birleştirme ağı. Karşılaştırılan yerler
/// sabittir ve değiş tokuş maskeyledir; `sort_unstable`'ın dalları gizli permütasyonu sızdırırdı.
fn ct_sort256(v: &mut [u128; 256]) {
    let n = v.len();
    let mut p = 1;
    while p < n {
        let mut k = p;
        while k > 0 {
            for j in (k % p..n - k).step_by(2 * k) {
                for i in j..(j + k).min(n - k) {
                    if i / (2 * p) == (i + k) / (2 * p) {
                        let (a, b) = (v[i], v[i + k]);
                        // b < a ise 1 (dalsız; `black_box`: derleyici koşula çeviremesin).
                        let borrow = b.wrapping_sub(a) >> 127;
                        let swap = (a ^ b) & std::hint::black_box(borrow).wrapping_neg();
                        v[i] = a ^ swap;
                        v[i + k] = b ^ swap;
                    }
                }
            }
            k /= 2;
        }
        p *= 2;
    }
}

/// S-box (256 byte) kaotik orbit ile türetilir: sbox[i] = permütasyon(i).
/// `head` = dizinin ilk min(n, 256) elemanı (yalnızca bunlar kullanılır).
fn chaos_sbox(head: &[u64], p: &[u64; 12], layer: u32) -> [u8; 256] {
    let mut idx_val = Zeroizing::new([0u128; 256]);
    let seq_seed = head.first().copied().unwrap_or(0);
    let mut seed = p[0] ^ p[1] ^ seq_seed ^ ((layer as u64) << 48);

    for (i, entry) in idx_val.iter_mut().enumerate() {
        let seq_mix = if head.is_empty() {
            (i as u64).wrapping_mul(0x9e3779b97f4a7c15)
        } else {
            head[i % head.len()]
        };
        seed ^= seq_mix.rotate_left((p[2] as u32 & 31) + 1);
        *entry = u128::from(splitmix64(&mut seed) ^ p[i % p.len()]) << 8 | i as u128;
    }
    seed.zeroize();

    // (anahtar, bayt) sırası: anahtarlar eşitse bayt değerine göre.
    ct_sort256(&mut idx_val);
    let mut sbox = [0u8; 256];
    for (dst, &v) in sbox.iter_mut().zip(idx_val.iter()) {
        *dst = v as u8;
    }
    sbox
}

fn inv_sbox(sbox: &[u8; 256]) -> [u8; 256] {
    // (sbox[i], i) sıralanınca i'ler tersi verir: `inv[sbox[i]] = i` gizli adrese yazardı.
    let mut v = Zeroizing::new([0u128; 256]);
    for (i, (d, &b)) in v.iter_mut().zip(sbox).enumerate() {
        *d = u128::from(b) << 8 | i as u128;
    }
    ct_sort256(&mut v);
    std::array::from_fn(|i| v[i] as u8)
}

/// Fisher–Yates seçimleri: `fy[i] = seq[i] mod (i+1)` (64-bit aritmetik, eski çıktıyla aynı).
/// `i < n ≤ u32::MAX` olduğundan seçim `u32`'ye sığar: dizinin yarısı kadar bellek.
#[inline]
fn fill_fy(dst: &mut [u32], start: usize, seq: &[u64]) {
    for (k, (d, &v)) in dst.iter_mut().zip(seq).enumerate() {
        *d = (v % (start + k + 1) as u64) as u32;
    }
}

/// Eski `out[perm[i]] = data[i]` dağıtımı: aynı yer değiştirmeler **artan** sırada, yerinde
/// (perm dizisi ve n baytlık geçici tampon gerekmez).
fn permute(data: &mut [u8], fy: &[u32]) {
    for (i, &j) in fy.iter().enumerate().skip(1) {
        data.swap(i, j as usize);
    }
}

/// Tersi (`out[i] = data[perm[i]]`): aynı yer değiştirmeler **azalan** sırada.
fn unpermute(data: &mut [u8], fy: &[u32]) {
    for (i, &j) in fy.iter().enumerate().skip(1).rev() {
        data.swap(i, j as usize);
    }
}

fn check_len(len: usize) -> Result<()> {
    if len > u32::MAX as usize {
        return Err(crate::error::Error::Format("Kaotik layer input too large".into()));
    }
    Ok(())
}

/// Üretim parça boyu (eleman). Aynı zamanda kontrol noktası aralığı.
const CHUNK: usize = 1 << 13;
/// Bundan kısa dizilerde iş parçacığı açmak kazandırmaz.
const PIPELINE_MIN: usize = 4 * CHUNK;

/// Bir katmanın dizisinden türetilen her şey. Dizinin kendisi (8n bayt) hiç saklanmaz.
struct Layer {
    /// SHA256(dizi): bir sonraki katmanın parametrelerine zincirlenir.
    hash: [u8; 32],
    prk: Zeroizing<[u8; 32]>,
    sbox: [u8; 256],
    /// Fisher–Yates seçimleri (4n bayt); `checkpoints` varsa saklanmamıştır.
    fy: Zeroizing<Vec<u32>>,
    /// Her `CHUNK` başındaki üreteç durumu: `fy` buradan paralel yeniden üretilir.
    checkpoints: Option<Vec<ChaosGen>>,
}

/// Katman dizisini üretir. Çok çekirdekte üreteç ayrı iş parçacığında koşar; özetleme ve
/// Fisher–Yates seçimleri eşzamanlı yapılır (kritik yol yalnızca seri üreteçtir).
fn produce_layer(
    secret: &[u8],
    salt: &[u8],
    layer: u32,
    n: usize,
    prev: Option<&[u8; 32]>,
    keep_fy: bool,
    parallel: bool,
) -> Result<Layer> {
    let p = Zeroizing::new(derive_extended_params(secret, salt, layer, prev));
    let mut gen = ChaosGen::new(&p);
    let mut fy = Zeroizing::new(if keep_fy { vec![0u32; n] } else { Vec::new() });
    let mut checkpoints = (!keep_fy).then(|| Vec::with_capacity(n.div_ceil(CHUNK)));
    let mut digest = SeqDigest::new();
    let mut head = Zeroizing::new([0u64; 256]);
    let head_len = n.min(256);

    let mut consume = |start: usize, chunk: &[u64]| {
        digest.update(chunk);
        if start == 0 {
            head[..head_len].copy_from_slice(&chunk[..head_len]);
        }
        if keep_fy {
            fill_fy(&mut fy[start..start + chunk.len()], start, chunk);
        }
    };
    if parallel && n >= PIPELINE_MIN && crate::par::workers() > 1 {
        pipeline(&mut gen, n, checkpoints.as_mut(), &mut consume)?;
    } else {
        let mut buf = Zeroizing::new(vec![0u64; CHUNK.min(n)]);
        for start in (0..n).step_by(CHUNK) {
            if let Some(c) = checkpoints.as_mut() {
                c.push(gen.clone());
            }
            let chunk = &mut buf[..CHUNK.min(n - start)];
            gen.fill(chunk);
            consume(start, chunk);
        }
    }

    let (hash, prk) = digest.finish(secret, salt);
    let sbox = chaos_sbox(&head[..head_len], &p, layer);
    Ok(Layer { hash, prk, sbox, fy, checkpoints })
}

/// Üretici (ayrı iş parçacığı) → tüketici (çağıran) hattı; sabit sayıda tampon dolaşır.
fn pipeline(
    gen: &mut ChaosGen,
    n: usize,
    mut checkpoints: Option<&mut Vec<ChaosGen>>,
    consume: &mut dyn FnMut(usize, &[u64]),
) -> Result<()> {
    use std::sync::mpsc::sync_channel;
    const DEPTH: usize = 4;
    let (full_tx, full_rx) = sync_channel::<(usize, Zeroizing<Vec<u64>>)>(DEPTH);
    let (free_tx, free_rx) = sync_channel::<Zeroizing<Vec<u64>>>(DEPTH);
    for _ in 0..DEPTH {
        // Kapasite DEPTH: bloklamaz.
        let _ = free_tx.send(Zeroizing::new(vec![0u64; CHUNK]));
    }
    // `move`: tüketici panik ederse kanallar düşer, üretici beklemeden çıkar (kilitlenme yok).
    std::thread::scope(move |s| {
        let producer = s.spawn(move || {
            for start in (0..n).step_by(CHUNK) {
                let Ok(mut buf) = free_rx.recv() else { return };
                if let Some(c) = checkpoints.as_mut() {
                    c.push(gen.clone());
                }
                gen.fill(&mut buf[..CHUNK.min(n - start)]);
                if full_tx.send((start, buf)).is_err() {
                    return;
                }
            }
        });
        for (start, buf) in full_rx.iter() {
            consume(start, &buf[..CHUNK.min(n - start)]);
            let _ = free_tx.send(buf);
        }
        producer.join().map_err(|_| crate::error::Error::Crypto("chaos generator thread panicked".into()))
    })
}

/// Saklanmamış Fisher–Yates seçimlerini kontrol noktalarından tüm çekirdeklerde yeniden üretir.
fn regenerate_fy(checkpoints: &[ChaosGen], n: usize, parallel: bool) -> Result<Zeroizing<Vec<u32>>> {
    let mut fy = Zeroizing::new(vec![0u32; n]);
    let mut jobs: Vec<(usize, ChaosGen, &mut [u32])> = fy
        .chunks_mut(CHUNK)
        .zip(checkpoints)
        .enumerate()
        .map(|(i, (dst, g))| (i * CHUNK, g.clone(), dst))
        .collect();
    let job = |(start, gen, dst): &mut (usize, ChaosGen, &mut [u32])| {
        let mut buf = Zeroizing::new([0u64; CHUNK]);
        let seq = &mut buf[..dst.len()];
        gen.fill(seq);
        fill_fy(dst, *start, seq);
        Ok(())
    };
    if parallel {
        crate::par::for_each_mut(&mut jobs, job)?;
    } else {
        jobs.iter_mut().try_for_each(job)?;
    }
    drop(jobs);
    Ok(fy)
}

/// Sabit zamanlı S-box: `data[i] = table[data[i]]`, ama tablo hiçbir zaman gizli bir dizinle
/// bellekten okunmaz (önbellek-zamanlama saldırısı hangi baytın okunduğunu göremez).
/// - x86-64 (SSSE3/AVX2) ve ARM64 (NEON): tablo yazmaçlarda durur; her bayt için 16 alt tablonun
///   hepsine `pshufb`/`tbl` ile bakılır, doğru sonuç maskeyle seçilir. Bayt başına ~1 döngü.
/// - Diğer hedefler: 256 bayt 32 kelime olarak her bayt için tamamen taranır (`subtle`).
pub(crate) fn ct_substitute(data: &mut [u8], table: &[u8; 256], parallel: bool) {
    let run = |part: &mut [u8]| substitute_best(part, table);
    if parallel && data.len() >= PIPELINE_MIN {
        let mut parts: Vec<&mut [u8]> = data.chunks_mut(64 * 1024).collect();
        let _ = crate::par::for_each_mut(&mut parts, |p| {
            run(p);
            Ok(())
        });
    } else {
        run(data);
    }
}

fn substitute_best(data: &mut [u8], table: &[u8; 256]) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 çalışma anında doğrulandı.
            return unsafe { simd::substitute_avx2(data, table) };
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 çalışma anında doğrulandı.
            return unsafe { simd::substitute_ssse3(data, table) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON, aarch64'te her zaman vardır.
        return unsafe { simd::substitute_neon(data, table) };
    }
    #[allow(unreachable_code)]
    substitute_portable(data, table)
}

fn substitute_portable(data: &mut [u8], table: &[u8; 256]) {
    use subtle::{ConditionallySelectable, ConstantTimeEq};
    let mut words = Zeroizing::new([0u64; 32]);
    for (w, c) in words.iter_mut().zip(table.as_chunks::<8>().0) {
        *w = u64::from_le_bytes(*c);
    }
    for b in data.iter_mut() {
        let hi = *b >> 3;
        let mut acc = 0u64;
        for (i, &w) in words.iter().enumerate() {
            acc.conditional_assign(&w, (i as u8).ct_eq(&hi));
        }
        // Değişken kaydırma x86-64/ARM64'te sabit sürelidir.
        *b = (acc >> ((*b & 7) * 8)) as u8;
    }
}

/// SIMD sabit zamanlı tablo araması. Her fonksiyon tamamı işler; artık (< vektör boyu) baytlar
/// sıfırlanmış yerel bir tampona kopyalanıp aynı yoldan geçer (dallanma uzunluğa bağlıdır, veriye
/// değil). Yerel tampon iş bitince silinir.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod simd {
    use zeroize::Zeroize;

    /// `f`'yi `W` baytlık bloklara uygular; artığı sıfır dolgulu tamponla işler.
    #[inline(always)]
    fn blocks<const W: usize>(data: &mut [u8], mut f: impl FnMut(&mut [u8; W])) {
        let (full, rest) = data.as_chunks_mut::<W>();
        for c in full {
            f(c);
        }
        if !rest.is_empty() {
            let mut buf = [0u8; W];
            buf[..rest.len()].copy_from_slice(rest);
            f(&mut buf);
            rest.copy_from_slice(&buf[..rest.len()]);
            buf.zeroize();
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn substitute_ssse3(data: &mut [u8], table: &[u8; 256]) {
        use std::arch::x86_64::*;
        let t: [__m128i; 16] = core::array::from_fn(|k| _mm_loadu_si128(table[16 * k..].as_ptr().cast()));
        let low = _mm_set1_epi8(0x0f);
        blocks::<16>(data, |c| {
            let v = _mm_loadu_si128(c.as_ptr().cast());
            let lo = _mm_and_si128(v, low);
            let hi = _mm_and_si128(_mm_srli_epi16::<4>(v), low);
            let mut acc = _mm_setzero_si128();
            for (k, tk) in t.iter().enumerate() {
                let m = _mm_cmpeq_epi8(hi, _mm_set1_epi8(k as i8));
                acc = _mm_or_si128(acc, _mm_and_si128(m, _mm_shuffle_epi8(*tk, lo)));
            }
            _mm_storeu_si128(c.as_mut_ptr().cast(), acc);
        });
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn substitute_avx2(data: &mut [u8], table: &[u8; 256]) {
        use std::arch::x86_64::*;
        // `vpshufb` her 128 bitlik yarıda ayrı çalışır: alt tablo iki yarıya da yayılır.
        let t: [__m256i; 16] = core::array::from_fn(|k| {
            _mm256_broadcastsi128_si256(_mm_loadu_si128(table[16 * k..].as_ptr().cast()))
        });
        let low = _mm256_set1_epi8(0x0f);
        blocks::<32>(data, |c| {
            let v = _mm256_loadu_si256(c.as_ptr().cast());
            let lo = _mm256_and_si256(v, low);
            let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(v), low);
            let mut acc = _mm256_setzero_si256();
            for (k, tk) in t.iter().enumerate() {
                let m = _mm256_cmpeq_epi8(hi, _mm256_set1_epi8(k as i8));
                acc = _mm256_or_si256(acc, _mm256_and_si256(m, _mm256_shuffle_epi8(*tk, lo)));
            }
            _mm256_storeu_si256(c.as_mut_ptr().cast(), acc);
        });
    }

    #[cfg(target_arch = "aarch64")]
    pub(super) unsafe fn substitute_neon(data: &mut [u8], table: &[u8; 256]) {
        use std::arch::aarch64::*;
        // `tbl` 64 baytlık tabloda aralık dışı dizine 0 döndürür: dört çeyreğe bakıp OR'la.
        let q = |i: usize| vld1q_u8_x4(table[64 * i..].as_ptr());
        let (t0, t1, t2, t3) = (q(0), q(1), q(2), q(3));
        blocks::<16>(data, |c| {
            let v = vld1q_u8(c.as_ptr());
            let r = vorrq_u8(
                vorrq_u8(vqtbl4q_u8(t0, v), vqtbl4q_u8(t1, vsubq_u8(v, vdupq_n_u8(64)))),
                vorrq_u8(vqtbl4q_u8(t2, vsubq_u8(v, vdupq_n_u8(128))), vqtbl4q_u8(t3, vsubq_u8(v, vdupq_n_u8(192)))),
            );
            vst1q_u8(c.as_mut_ptr(), r);
        });
    }
}

#[cfg(test)]
mod group_tests {
    use super::*;

    #[test]
    fn grouped_layers_match_single_records() {
        // Boş, CHUNK'tan uzun (kontrol noktası sınırı) ve kısa uzunluklar.
        for n in [0usize, 1, 300, CHUNK + 17] {
            let salts: [Vec<u8>; 3] = core::array::from_fn(|k| vec![k as u8 + 1; 41]);
            let src: [Vec<u8>; 3] = core::array::from_fn(|k| (0..n).map(|i| (i * 31 + k) as u8).collect());
            let mut want = src.clone();
            for k in 0..3 {
                apply_layers(&mut want[k], b"secret", &salts[k], false).unwrap();
            }
            let mut got = src.clone();
            let [a, b, c] = &mut got;
            apply_layers_group::<3>([a, b, c], b"secret", [&salts[0], &salts[1], &salts[2]]).unwrap();
            assert_eq!(got, want, "forward n={n}");
            // Geri: hem tam bellekle hem kontrol noktalarından yeniden üreterek.
            for budget in [usize::MAX / 2, 0] {
                let mut back = got.clone();
                let [a, b, c] = &mut back;
                reverse_layers_group::<3>([a, b, c], b"secret", [&salts[0], &salts[1], &salts[2]], budget).unwrap();
                assert_eq!(back, src, "reverse n={n} budget={budget}");
            }
        }
        let (mut x, mut y) = (vec![0u8; 3], vec![0u8; 4]);
        assert!(apply_layers_group::<2>([&mut x, &mut y], b"s", [b"a", b"b"]).is_err());
        assert!(reverse_layers_group::<2>([&mut x, &mut y], b"s", [b"a", b"b"], 0).is_err());
    }

    /// Fisher–Yates seçimleri u32 saklanır: 4 GiB'ın bir bayt üstü reddedilmeli, tam sınır kabul.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn length_limit_is_exactly_u32() {
        assert!(check_len(u32::MAX as usize).is_ok());
        assert!(check_len(u32::MAX as usize + 1).is_err());
        assert!(check_len(usize::MAX).is_err());
        assert!(check_len(0).is_ok());
    }
}

#[cfg(test)]
mod substitute_tests {
    use super::*;

    #[test]
    fn simd_substitution_matches_table_lookup() {
        let mut table = [0u8; 256];
        for (i, t) in table.iter_mut().enumerate() {
            *t = (i as u8).wrapping_mul(167).wrapping_add(13).rotate_left(3);
        }
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 1000, 65_537] {
            let src: Vec<u8> = (0..len).map(|i| (i * 7 + i / 256) as u8).collect();
            let want: Vec<u8> = src.iter().map(|&b| table[b as usize]).collect();
            let mut a = src.clone();
            substitute_best(&mut a, &table);
            assert_eq!(a, want, "best len {len}");
            let mut b = src.clone();
            substitute_portable(&mut b, &table);
            assert_eq!(b, want, "portable len {len}");
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("ssse3") {
                let mut c = src.clone();
                unsafe { simd::substitute_ssse3(&mut c, &table) };
                assert_eq!(c, want, "ssse3 len {len}");
            }
        }
    }
}

fn forward_layer(data: &mut [u8], l: &Layer, salt: &[u8], parallel: bool) -> Result<()> {
    clean_stack(|| {
        xor_keystream(data, &l.prk, salt)?;
        permute(data, &l.fy);
        ct_substitute(data, &l.sbox, parallel);
        Ok(())
    })
}

/// 8 kaotik katmanı uygular; çıktı eski sürümle bayt bayt aynıdır. Katman k+1'in dizisi yalnızca
/// katman k'nin dizi özetine bağlıdır (veriye değil): k uygulanırken k+1 paralel üretilir.
pub fn apply_chaotic_xor_layers(data: &mut [u8], secret: &[u8], salt: &[u8]) -> Result<()> {
    apply_layers(data, secret, salt, true)
}

/// `parallel = false`: tek iş parçacığında (dışarıda zaten parça başına paralellik varken).
pub(crate) fn apply_layers(data: &mut [u8], secret: &[u8], salt: &[u8], parallel: bool) -> Result<()> {
    clean_stack(|| apply_all(data, secret, salt, parallel))
}

fn apply_all(data: &mut [u8], secret: &[u8], salt: &[u8], parallel: bool) -> Result<()> {
    check_len(data.len())?;
    let n = data.len();
    let mut cur = produce_layer(secret, salt, 1, n, None, true, parallel)?;
    for layer in 1..=LAYERS {
        let prev = cur.hash;
        let next = || {
            (layer < LAYERS)
                .then(|| produce_layer(secret, salt, layer + 1, n, Some(&prev), true, parallel))
                .transpose()
        };
        let mut apply = || forward_layer(data, &cur, salt, parallel);
        let (next, applied) =
            if parallel && n >= PIPELINE_MIN { crate::par::join(next, apply) } else { (next(), apply()) };
        applied?;
        match next? {
            Some(l) => cur = l,
            None => break,
        }
    }
    Ok(())
}

/// `K` kaydın (hepsi `n` uzunlukta) aynı katmanını birlikte üretir: üreteçler [`fill_multi`] ile
/// iç içe koşar. Her kayıt için sonuç `produce_layer(.., parallel = false)` ile bayt bayt aynıdır.
fn produce_group<const K: usize>(
    secret: &[u8],
    salts: [&[u8]; K],
    layer: u32,
    n: usize,
    prevs: [Option<[u8; 32]>; K],
    keep_fy: bool,
) -> Result<[Layer; K]> {
    let ps: [Zeroizing<[u64; 12]>; K] =
        core::array::from_fn(|k| Zeroizing::new(derive_extended_params(secret, salts[k], layer, prevs[k].as_ref())));
    let mut gens: [ChaosGen; K] = core::array::from_fn(|k| ChaosGen::new(&ps[k]));
    let mut fys: [Zeroizing<Vec<u32>>; K] =
        core::array::from_fn(|_| Zeroizing::new(if keep_fy { vec![0u32; n] } else { Vec::new() }));
    let mut cps: [Option<Vec<ChaosGen>>; K] =
        core::array::from_fn(|_| (!keep_fy).then(|| Vec::with_capacity(n.div_ceil(CHUNK))));
    let mut digests: [SeqDigest; K] = core::array::from_fn(|_| SeqDigest::new());
    let mut heads: [Zeroizing<[u64; 256]>; K] = core::array::from_fn(|_| Zeroizing::new([0u64; 256]));
    let head_len = n.min(256);
    let mut bufs: [Zeroizing<Vec<u64>>; K] = core::array::from_fn(|_| Zeroizing::new(vec![0u64; CHUNK.min(n)]));
    for start in (0..n).step_by(CHUNK) {
        let len = CHUNK.min(n - start);
        for (c, g) in cps.iter_mut().zip(&gens) {
            if let Some(c) = c {
                c.push(g.clone());
            }
        }
        fill_multi::<K>(gens.each_mut(), bufs.each_mut().map(|b| &mut b[..len]));
        for k in 0..K {
            let chunk = &bufs[k][..len];
            digests[k].update(chunk);
            if start == 0 {
                heads[k][..head_len].copy_from_slice(&chunk[..head_len]);
            }
            if keep_fy {
                fill_fy(&mut fys[k][start..start + len], start, chunk);
            }
        }
    }
    let mut out = Vec::with_capacity(K);
    for (k, ((d, fy), cp)) in digests.into_iter().zip(fys).zip(cps).enumerate() {
        let (hash, prk) = d.finish(secret, salts[k]);
        let sbox = chaos_sbox(&heads[k][..head_len], &ps[k], layer);
        out.push(Layer { hash, prk, sbox, fy, checkpoints: cp });
    }
    Ok(out.try_into().unwrap_or_else(|_| unreachable!("K layers")))
}

/// [`apply_layers`]'ın `K` eşit uzunluklu kayıt için gruplu hâli (tek iş parçacığında).
/// Bağımsız kayıtların üreteçleri iç içe koşar; her kaydın çıktısı tek başına işlemeyle aynıdır.
pub(crate) fn apply_layers_group<const K: usize>(datas: [&mut [u8]; K], secret: &[u8], salts: [&[u8]; K]) -> Result<()> {
    let n = datas[0].len();
    check_len(n)?;
    if datas.iter().any(|d| d.len() != n) {
        return Err(crate::error::Error::Format("Grouped chaotic layers need equal lengths".into()));
    }
    let mut prevs = [None; K];
    for layer in 1..=LAYERS {
        let ls = produce_group::<K>(secret, salts, layer, n, prevs, true)?;
        for k in 0..K {
            forward_layer(datas[k], &ls[k], salts[k], false)?;
            prevs[k] = Some(ls[k].hash);
        }
    }
    Ok(())
}

/// Bir katmanı geri alır. Son geri alınan katman düz metni verir: yığın artığı burada silinir.
fn reverse_layer(data: &mut [u8], l: &mut Layer, salt: &[u8], parallel: bool) -> Result<()> {
    clean_stack(|| {
        let inv = Zeroizing::new(inv_sbox(&l.sbox));
        ct_substitute(data, &inv, parallel);
        let fy = match l.checkpoints.take() {
            Some(cps) => regenerate_fy(&cps, data.len(), parallel)?,
            None => std::mem::replace(&mut l.fy, Zeroizing::new(Vec::new())),
        };
        unpermute(data, &fy);
        drop(fy);
        xor_keystream(data, &l.prk, salt)
    })
}

/// [`reverse_layers`]'ın gruplu hâli. `budget` (bayt) Fisher–Yates seçimleri içindir; sığmayan
/// katmanlar kontrol noktalarından yeniden üretilir.
pub(crate) fn reverse_layers_group<const K: usize>(
    datas: [&mut [u8]; K],
    secret: &[u8],
    salts: [&[u8]; K],
    budget: usize,
) -> Result<()> {
    let n = datas[0].len();
    check_len(n)?;
    if datas.iter().any(|d| d.len() != n) {
        return Err(crate::error::Error::Format("Grouped chaotic layers need equal lengths".into()));
    }
    let keep = if n == 0 { LAYERS as usize } else { (budget / (4 * n * K)).min(LAYERS as usize) };
    let mut all: Vec<[Layer; K]> = Vec::with_capacity(LAYERS as usize);
    let mut prevs = [None; K];
    for layer in 1..=LAYERS {
        let keep_fy = layer as usize > LAYERS as usize - keep;
        let ls = produce_group::<K>(secret, salts, layer, n, prevs, keep_fy)?;
        prevs = core::array::from_fn(|k| Some(ls[k].hash));
        all.push(ls);
    }
    for ls in all.iter_mut().rev() {
        for (k, l) in ls.iter_mut().enumerate() {
            reverse_layer(datas[k], l, salts[k], false)?;
        }
    }
    Ok(())
}

/// Geri alırken saklanacak Fisher–Yates seçimleri için bellek bütçesi (bayt). Sığmayan
/// katmanlar kontrol noktalarından paralel yeniden üretilir.
const REVERSE_FY_BUDGET: usize = 512 * 1024 * 1024;

pub fn reverse_chaotic_xor_layers(data: &mut [u8], secret: &[u8], salt: &[u8]) -> Result<()> {
    reverse_layers(data, secret, salt, true)
}

pub(crate) fn reverse_layers(data: &mut [u8], secret: &[u8], salt: &[u8], parallel: bool) -> Result<()> {
    clean_stack(|| reverse_with_budget(data, secret, salt, REVERSE_FY_BUDGET, parallel))
}

fn reverse_with_budget(data: &mut [u8], secret: &[u8], salt: &[u8], budget: usize, parallel: bool) -> Result<()> {
    check_len(data.len())?;
    let n = data.len();
    // Önce son katmanlar geri alınır: bütçeye sığan en üst katmanların seçimleri saklanır.
    let keep = if n == 0 { LAYERS as usize } else { (budget / (4 * n)).min(LAYERS as usize) };
    let mut layers: Vec<Layer> = Vec::with_capacity(LAYERS as usize);
    let mut prev: Option<[u8; 32]> = None;
    for layer in 1..=LAYERS {
        let keep_fy = layer as usize > LAYERS as usize - keep;
        let l = produce_layer(secret, salt, layer, n, prev.as_ref(), keep_fy, parallel)?;
        prev = Some(l.hash);
        layers.push(l);
    }
    for l in layers.iter_mut().rev() {
        reverse_layer(data, l, salt, parallel)?;
    }
    Ok(())
}

/// Ham kaotik üreteç (1. katman dizisi), sonsuz akış. Yalnızca istatistiksel sınama araçları için
/// (`examples/chaos_stream.rs` → PractRand / dieharder / TestU01); şifreleme API'si değildir.
#[doc(hidden)]
pub struct GeneratorStream(ChaosGen);

impl GeneratorStream {
    pub fn new(secret: &[u8], salt: &[u8]) -> Self {
        let p = Zeroizing::new(derive_extended_params(secret, salt, 1, None));
        Self(ChaosGen::new(&p))
    }

    pub fn fill(&mut self, out: &mut [u64]) {
        self.0.fill(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Optimizasyon öncesi koddan alınmış altın vektörler: katman çıktısı bayt bayt aynı kalmalı
    /// (aksi halde eski kaotik dosyalar açılamaz).
    const GOLDEN: &[(usize, &str)] = &[
        (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (1, "5bad0d1132ac152cf657be8918ae163578448d56d40def9a590fe3dcab0c339b"),
        (255, "14a5f8b8d0927d82da72a2b9cd2785bab6eb5663ab9a8259a53c7c4e4e9b9225"),
        (256, "659cbb56b2df9e342985c46f745a03187badc275a00ad37cd91377ed68b6bdba"),
        (8159, "944113400c381fd78c52ef7546c12767b3e940a10eb7d815bacaf173f6181930"),
        (8160, "e829c1a5d9951da38d9607596b4d23f3a30546f0e59d14d18c3a4e43715e8a4f"),
        (8161, "a5550cda6ca40cec954ff938de8349d5296d8d9f9f70cf510a22b1096dcfc543"),
        (20000, "deca1f2f77b616d64297605dafbfb408907c43b78b1b0d00edac19ade57da817"),
        (100003, "1075a7029b9c73dc7399c1b4d15cb320b42613a78ab4e65c3faeeb9dff410c1f"),
    ];

    fn input(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(7) as u8).collect()
    }

    #[test]
    fn reverse_layers_inverts_serial_and_parallel() {
        // Paralel hat (PIPELINE_MIN üstü) ve seri yol aynı sonucu vermeli ve birbirini geri almalı.
        let orig: Vec<u8> = (0..PIPELINE_MIN + 777).map(|i| (i * 131 % 251) as u8).collect();
        let (secret, salt) = (b"reverse-test-secret", b"reverse-test-salt");
        let mut a = orig.clone();
        let mut b = orig.clone();
        apply_layers(&mut a, secret, salt, true).unwrap();
        apply_layers(&mut b, secret, salt, false).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, orig);
        let mut c = a.clone();
        reverse_layers(&mut a, secret, salt, true).unwrap();
        reverse_layers(&mut c, secret, salt, false).unwrap();
        assert_eq!(a, orig);
        assert_eq!(c, orig);
    }

    #[test]
    fn chaos_gen_state_is_wiped_on_drop() {
        let p: [u64; 12] = core::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15 ^ i as u64);
        let mut g = core::mem::ManuallyDrop::new(ChaosGen::new(&p));
        let mut out = [0u64; 4];
        g.fill(&mut out);
        assert!(g.s.iter().any(|&w| w != 0));
        // SAFETY: yıkıcı yalnızca bir kez çalışır; sonra yalnızca u64 dizileri okunur. Bellek
        // ManuallyDrop içinde geçerli kalır ve yıkıcının bıraktığı bit deseni u64 için geçerlidir.
        unsafe { core::mem::ManuallyDrop::drop(&mut g) };
        let (pw, sw) = unsafe { (core::ptr::read(&g.p), core::ptr::read(&g.s)) };
        assert_eq!(pw, [0; 12]);
        assert_eq!(sw, [0; 12]);
    }

    #[test]
    fn layers_match_golden_vectors_and_invert() {
        for &(n, want) in GOLDEN {
            let mut d = input(n);
            apply_chaotic_xor_layers(&mut d, b"kX9#vL2qT!m8Rz4$wP7n", &[7u8; 32]).unwrap();
            let got: String = Sha256::digest(&d).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, want, "n = {n}");
            reverse_chaotic_xor_layers(&mut d, b"kX9#vL2qT!m8Rz4$wP7n", &[7u8; 32]).unwrap();
            assert_eq!(d, input(n), "n = {n}");
        }
    }

    // ── İstatistiksel testler: 2^20 × 64 bit = 64 Mbit üreteç çıktısı. Eşikler ±6σ: gerçekten
    // rastgele bir kaynak bunları ~10⁻⁹ olasılıkla aşar; yapısal bir kusur ise kat kat aşar.

    fn sample() -> Vec<u64> {
        let mut v = vec![0u64; 1 << 20];
        GeneratorStream::new(b"statistics", &[9u8; 32]).fill(&mut v);
        v
    }

    fn z(observed: f64, expected: f64, sd: f64) -> f64 {
        (observed - expected) / sd
    }

    #[test]
    fn stat_monobit_and_bit_positions() {
        let v = sample();
        let n = v.len() as f64;
        let ones: u64 = v.iter().map(|x| x.count_ones() as u64).sum();
        let zt = z(ones as f64, n * 32.0, (n * 64.0).sqrt() / 2.0);
        assert!(zt.abs() < 6.0, "monobit z = {zt}");
        for bit in 0..64 {
            let c = v.iter().filter(|x| (*x >> bit) & 1 == 1).count() as f64;
            let zb = z(c, n / 2.0, n.sqrt() / 2.0);
            assert!(zb.abs() < 6.0, "bit {bit} z = {zb}");
        }
    }

    #[test]
    fn stat_byte_chi_square() {
        let v = sample();
        let mut bins = [0u64; 256];
        for x in &v {
            for b in x.to_le_bytes() {
                bins[b as usize] += 1;
            }
        }
        let e = (v.len() * 8) as f64 / 256.0;
        let chi: f64 = bins.iter().map(|&o| (o as f64 - e).powi(2) / e).sum();
        // df = 255: ortalama 255, σ = √510 ≈ 22.6
        let zc = z(chi, 255.0, 510f64.sqrt());
        assert!(zc.abs() < 6.0, "chi² = {chi}");
    }

    #[test]
    fn stat_runs_and_serial_correlation() {
        let v = sample();
        // Runs testi: akıştaki ardışık bit çiftlerinin farklı olma sayısı ≈ m/2 (m = bit sayısı − 1).
        // Kelime içi: (x ^ x>>1) ilk 63 biti komşu çiftlerdir; kelimeler arası: önceki üst bit vs bu alt bit.
        let within: u64 = v.iter().map(|x| ((x ^ (x >> 1)) & (u64::MAX >> 1)).count_ones() as u64).sum();
        let across: u64 = v.windows(2).map(|w| (w[0] >> 63) ^ (w[1] & 1)).sum();
        let m = (v.len() * 64 - 1) as f64;
        let zr = z((within + across) as f64, m / 2.0, m.sqrt() / 2.0);
        assert!(zr.abs() < 6.0, "runs z = {zr}");
        // Ardışık çıktılar arası korelasyon (üst 53 bit, [0,1) aralığında).
        let f: Vec<f64> = v.iter().map(|x| (x >> 11) as f64 / (1u64 << 53) as f64).collect();
        let mean = f.iter().sum::<f64>() / f.len() as f64;
        let var = f.iter().map(|a| (a - mean).powi(2)).sum::<f64>();
        let cov: f64 = f.windows(2).map(|w| (w[0] - mean) * (w[1] - mean)).sum();
        let r = cov / var;
        assert!(r.abs() * (f.len() as f64).sqrt() < 6.0, "serial correlation r = {r}");
    }

    /// Kaosun tanımı: başlangıç koşuluna (anahtara) aşırı duyarlılık. Anahtarın **tek biti**
    /// değişince çıktı bitlerinin ~yarısı değişmeli (çığ etkisi) — hem ham dizide hem katman çıktısında.
    #[test]
    fn avalanche_on_single_key_bit() {
        let mut a = vec![0u64; 1 << 14];
        let mut b = vec![0u64; 1 << 14];
        GeneratorStream::new(b"avalanche-key-0", &[3u8; 32]).fill(&mut a);
        GeneratorStream::new(b"avalanche-key-1", &[3u8; 32]).fill(&mut b); // '0'→'1': tek bit farkı
        let diff: u32 = a.iter().zip(&b).map(|(x, y)| (x ^ y).count_ones()).sum();
        let frac = diff as f64 / (a.len() * 64) as f64;
        assert!((frac - 0.5).abs() < 0.01, "sequence avalanche {frac}");
        assert_ne!(a[0], b[0], "ilk eleman bile farklı olmalı");

        let mut x = vec![0u8; 1 << 16];
        let mut y = vec![0u8; 1 << 16];
        apply_chaotic_xor_layers(&mut x, b"avalanche-key-0", &[3u8; 32]).unwrap();
        apply_chaotic_xor_layers(&mut y, b"avalanche-key-1", &[3u8; 32]).unwrap();
        let diff: u32 = x.iter().zip(&y).map(|(p, q)| (p ^ q).count_ones()).sum();
        let frac = diff as f64 / (x.len() * 8) as f64;
        assert!((frac - 0.5).abs() < 0.01, "layer avalanche {frac}");
    }

    #[test]
    fn sorting_network_matches_std_sort() {
        let mut x = 7u64;
        for round in 0..200u32 {
            let mut v: [u128; 256] = std::array::from_fn(|i| match round {
                0 => 255 - i as u128,
                1 => i as u128,
                2 => (1 << 127) - 1 - (i as u128 & 1),
                3..100 => u128::from(splitmix64(&mut x)) << 8 | i as u128,
                // Az farklı değer: eşitlikler.
                _ => u128::from(splitmix64(&mut x) % 9),
            });
            let mut want = v;
            want.sort();
            ct_sort256(&mut v);
            assert!(v == want, "{round}");
        }
        let sbox = chaos_sbox(&[3, 1, 4, 1, 5], &[9; 12], 2);
        let inv = inv_sbox(&sbox);
        assert!((0..256).all(|i| inv[sbox[i] as usize] as usize == i));
    }

    #[test]
    fn ct_substitute_matches_table_lookup() {
        let mut table = [0u8; 256];
        for (i, t) in table.iter_mut().enumerate() {
            *t = (i as u8).wrapping_mul(167).wrapping_add(13);
        }
        let mut d: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
        let want: Vec<u8> = d.iter().map(|&b| table[b as usize]).collect();
        ct_substitute(&mut d, &table, true);
        assert_eq!(d, want);
    }

    #[test]
    fn reverse_regenerates_when_over_budget() {
        let n = 3 * CHUNK + 5; // birden çok kontrol noktası
        for budget in [0, 4 * n * 3, usize::MAX] {
            let mut d = input(n);
            apply_chaotic_xor_layers(&mut d, b"pw", &[1u8; 32]).unwrap();
            reverse_with_budget(&mut d, b"pw", &[1u8; 32], budget, budget % 2 == 0).unwrap();
            assert_eq!(d, input(n), "budget {budget}");
        }
    }
}
