//! Zaman kilidi (Rivest–Shamir–Wagner 1996, "time-lock puzzles"): dosya, ancak belirli sayıda
//! **sıralı** hesaplamadan sonra açılır.
//!
//! * Oluşturan: rastgele 1024 bitlik iki asal p, q → N = p·q (2048 bit). Anahtar
//!   `b = 2^(2^t) mod N`'den türetilir. Oluşturan φ(N) = (p−1)(q−1)'i bildiği için önce
//!   `e = 2^t mod φ(N)`, sonra `b = 2^e mod N` hesaplar: **anında**. Ardından p, q silinir.
//! * Açan: φ(N)'yi bilmeden tek yol `x ← x² mod N` adımını **t kez arka arkaya** yapmaktır. Her
//!   adım bir öncekinin sonucuna bağlıdır: çekirdek sayısı, GPU, bulut **hızlandırmaz**; yalnızca
//!   tek çekirdeğin hızı önemlidir. (N'yi çarpanlarına ayırmak kestirmedir; 2048 bit RSA kadar zordur.)
//! * t, oluşturan makinenin ölçülen hızına göre seçilir. **Dürüst sınır:** süre bir garanti değil,
//!   bir tahmindir: süre bu kodun hızıyla ölçülür; aynı işlemcide eniyilenmiş büyük sayı yazılımı
//!   (GMP, OpenSSL) ~2–3 kat, çok hızlı bir işlemci birkaç kat daha, VDF için tasarlanmış özel
//!   donanım (ASIC) çok daha hızlı açabilir. "En az şu kadar sıralı hesap" garantisi verir, takvim tarihi değil.
//!
//! Büyük sayı aritmetiği burada yazılıdır (bağımlılık yok): Montgomery çarpımı (CIOS), genel
//! bölme kalanı (yalnızca kurulumda), Miller–Rabin asallık testi. Asallar ve φ(N) yalnızca
//! oluşturan tarafta, kısa süre bellekte durur ve sıfırlanır.
use crate::crypto::random_bytes;
use crate::error::{Error, Result};
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"KTLK";
const VERSION: u8 = 1;
const CHECKPOINT: &[u8] = b"KTLC\x02";
const PRIME_BITS: usize = 1024;
const N_LIMBS: usize = 2 * PRIME_BITS / 64;
const AAD: &[u8] = b"kaotik timelock v1";

// ───────────────────────────── Büyük sayılar (küçük uçlu u64) ─────────────────────────────

/// Bırakılırken sıfırlanır: asallar, φ(N) ve ara değerler bellekte kopya bırakmaz.
type Big = Zeroizing<Vec<u64>>;

fn trim(mut a: Big) -> Big {
    while a.len() > 1 && *a.last().expect("len>1") == 0 {
        a.pop();
    }
    a
}

fn cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in (0..n).rev() {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u64;
    for (i, ai) in a.iter_mut().enumerate() {
        let (d1, b1) = ai.overflowing_sub(b.get(i).copied().unwrap_or(0));
        let (d2, b2) = d1.overflowing_sub(borrow);
        *ai = d2;
        borrow = (b1 | b2) as u64;
    }
}

fn mul(a: &[u64], b: &[u64]) -> Big {
    let mut r: Big = vec![0u64; a.len() + b.len()].into();
    for (i, &x) in a.iter().enumerate() {
        let mut c = 0u128;
        for (j, &y) in b.iter().enumerate() {
            let s = r[i + j] as u128 + x as u128 * y as u128 + c;
            r[i + j] = s as u64;
            c = s >> 64;
        }
        r[i + b.len()] = c as u64;
    }
    trim(r)
}

fn bits(a: &[u64]) -> usize {
    for i in (0..a.len()).rev() {
        if a[i] != 0 {
            return i * 64 + 64 - a[i].leading_zeros() as usize;
        }
    }
    0
}

fn bit(a: &[u64], i: usize) -> bool {
    a.get(i / 64).is_some_and(|w| (w >> (i % 64)) & 1 == 1)
}

/// a mod m (bit bit kaydırarak çıkarma; yalnızca kurulumda, birkaç ms).
fn rem(a: &[u64], m: &[u64]) -> Big {
    let mut r: Big = vec![0u64; m.len() + 1].into();
    for i in (0..bits(a)).rev() {
        // r = 2r + bit
        let mut carry = bit(a, i) as u64;
        for w in r.iter_mut() {
            let nc = *w >> 63;
            *w = (*w << 1) | carry;
            carry = nc;
        }
        if cmp(&r, m) != std::cmp::Ordering::Less {
            sub_in_place(&mut r, m);
        }
    }
    trim(r)
}

fn mulmod(a: &[u64], b: &[u64], m: &[u64]) -> Big {
    rem(&mul(a, b), m)
}

fn from_be(b: &[u8]) -> Big {
    let mut v: Big = vec![0u64; b.len().div_ceil(8).max(1)].into();
    for (i, &x) in b.iter().rev().enumerate() {
        v[i / 8] |= (x as u64) << (8 * (i % 8));
    }
    trim(v)
}

fn to_be(a: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for i in 0..len {
        let w = a.get(i / 8).copied().unwrap_or(0);
        out[len - 1 - i] = (w >> (8 * (i % 8))) as u8;
    }
    out
}

/// Tek modüllü Montgomery bağlamı (R = 2^(64·n)).
struct Mont {
    m: Big,
    n: usize,
    minv: Zeroizing<u64>,
    r2: Big,
}

impl Mont {
    fn new(m: &[u64]) -> Self {
        let m = trim(m.to_vec().into());
        let n = m.len();
        // −m⁻¹ mod 2⁶⁴ (Newton).
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
        }
        let mut r2 = vec![0u64; 2 * n + 1];
        r2[2 * n] = 1;
        let r2 = rem(&r2, &m);
        Self { m, n, minv: Zeroizing::new(inv.wrapping_neg()), r2 }
    }

    fn mul(&self, a: &[u64], b: &[u64]) -> Big {
        let mut t = Big::default();
        self.mul_into(&mut t, a, b);
        t.truncate(self.n);
        t
    }

    /// `x`'in `k` kez ardışık karesi. İki tampon dönüşümlü kullanılır: adım başına bellek ayırmak
    /// (ve silmek) dürüst açanı yavaşlatır, saldırganı değil.
    fn square(&self, x: &mut Big, k: u64) {
        let mut t = Big::default();
        for _ in 0..k {
            self.mul_into(&mut t, x, x);
            std::mem::swap(x, &mut t);
        }
    }

    /// `t = a·b·R⁻¹ mod m`; `t` iki sıfır basamak fazlasıyla `n + 2` uzunluktadır.
    fn mul_into(&self, t: &mut Big, a: &[u64], b: &[u64]) {
        let n = self.n;
        t.resize(n + 2, 0);
        t.fill(0);
        for i in 0..n {
            let bi = b.get(i).copied().unwrap_or(0) as u128;
            let mut c = 0u128;
            for (j, tj) in t.iter_mut().take(n).enumerate() {
                let s = *tj as u128 + a.get(j).copied().unwrap_or(0) as u128 * bi + c;
                *tj = s as u64;
                c = s >> 64;
            }
            let s = t[n] as u128 + c;
            t[n] = s as u64;
            t[n + 1] = (s >> 64) as u64;
            let mq = t[0].wrapping_mul(*self.minv) as u128;
            let mut c = (t[0] as u128 + mq * self.m[0] as u128) >> 64;
            for j in 1..n {
                let s = t[j] as u128 + mq * self.m[j] as u128 + c;
                t[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = t[n] as u128 + c;
            t[n - 1] = s as u64;
            t[n] = t[n + 1] + (s >> 64) as u64;
            t[n + 1] = 0;
        }
        if cmp(t, &self.m) != std::cmp::Ordering::Less {
            sub_in_place(t, &self.m);
        }
    }

    fn to(&self, a: &[u64]) -> Big {
        self.mul(&rem(a, &self.m), &self.r2)
    }

    fn from(&self, a: &[u64]) -> Big {
        trim(self.mul(a, &[1]))
    }

    /// base^exp mod m (exp genel büyük sayı).
    fn pow(&self, base: &[u64], exp: &[u64]) -> Big {
        let b = self.to(base);
        let mut r = self.to(&[1]);
        for i in (0..bits(exp)).rev() {
            r = self.mul(&r, &r);
            if bit(exp, i) {
                r = self.mul(&r, &b);
            }
        }
        self.from(&r)
    }
}

const SMALL_PRIMES: [u64; 30] =
    [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127];

fn rem_small(a: &[u64], d: u64) -> u64 {
    let mut r = 0u128;
    for &w in a.iter().rev() {
        r = ((r << 64) | w as u128) % d as u128;
    }
    r as u64
}

/// Miller–Rabin, rastgele tabanlarla (hata olasılığı ≤ 4⁻ʳᵒᵘⁿᵈˢ).
fn probably_prime(n: &[u64], rounds: usize) -> Result<bool> {
    if SMALL_PRIMES.iter().any(|&p| rem_small(n, p) == 0) {
        return Ok(false);
    }
    // Aday asal ve ondan türeyen değerler (n − 1, tek kısım d) iş bitince sıfırlanır.
    let mut d = Big::new(n.to_vec());
    d[0] -= 1; // n tek
    let nm1 = d.clone();
    let mut s = 0;
    while d[0] & 1 == 0 {
        // d >>= 1
        for i in 0..d.len() {
            d[i] = (d[i] >> 1) | (d.get(i + 1).copied().unwrap_or(0) << 63);
        }
        s += 1;
    }
    let mont = Mont::new(n);
    let one = Zeroizing::new(mont.to(&[1]));
    let mone = Zeroizing::new(mont.to(&nm1));
    'rounds: for _ in 0..rounds {
        let mut rb = vec![0u8; n.len() * 8];
        random_bytes(&mut rb)?;
        let a = rem(&from_be(&rb), &nm1);
        if bits(&a) <= 1 {
            continue;
        }
        let mut x = Zeroizing::new(mont.to(&mont.pow(&a, &d)));
        if x == one || x == mone {
            continue;
        }
        for _ in 1..s {
            x = Zeroizing::new(mont.mul(&x, &x));
            if x == mone {
                continue 'rounds;
            }
        }
        return Ok(false);
    }
    Ok(true)
}

fn random_prime(bits_len: usize) -> Result<Big> {
    loop {
        let mut b = Zeroizing::new(vec![0u8; bits_len / 8]);
        random_bytes(&mut b)?;
        b[0] |= 0xc0; // üst iki bit: N tam 2048 bit olsun
        let last = b.len() - 1;
        b[last] |= 1;
        let c = from_be(&b);
        if probably_prime(&c, 40)? {
            return Ok(c);
        }
    }
}

// ───────────────────────────── Bulmaca ─────────────────────────────

/// Bulmaca anahtarı: `SHA-512("kaotik-timelock-v1" || N || t || b)`'nin ilk 32 baytı.
fn derive_key(n_be: &[u8], t: u64, b: &[u64]) -> Zeroizing<[u8; 32]> {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(b"kaotik-timelock-v1");
    h.update(n_be);
    h.update(t.to_be_bytes());
    h.update(Zeroizing::new(to_be(b, N_LIMBS * 8)));
    let d: Zeroizing<[u8; 64]> = Zeroizing::new(h.finalize().into());
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&d[..32]);
    k
}

/// Bu makinede saniyedeki ardışık kare alma sayısı (2048 bit), ~`ms` milisaniyelik ölçümle.
pub fn squarings_per_second(ms: u64) -> Result<u64> {
    // Ölçüm 2048 bitlik modülle yapılmalı: aynı uzunlukta rastgele tek sayı yeterli (hız asallığa
    // bağlı değildir).
    let mut nb = vec![0u8; N_LIMBS * 8];
    random_bytes(&mut nb)?;
    nb[0] |= 0x80;
    let last = nb.len() - 1;
    nb[last] |= 1;
    let mont = Mont::new(&from_be(&nb));
    let mut x = mont.to(&[3]);
    let start = std::time::Instant::now();
    let cpu0 = thread_cpu_secs();
    let mut done = 0u64;
    while start.elapsed().as_millis() < ms as u128 {
        mont.square(&mut x, 1000);
        done += 1000;
    }
    std::hint::black_box(&x);
    let secs = measured_secs(cpu0, thread_cpu_secs(), start.elapsed().as_secs_f64());
    Ok((done as f64 / secs) as u64)
}

/// Ölçümün süresi. İş parçacığının CPU zamanı: çekirdek o sırada meşgulse duvar saati hızı düşük
/// ölçer ve kilit birkaç kat kısa kalırdı (yük kalkınca erken açılır). CPU saati yoksa ya da
/// güvenilir olamayacak kadar kısa ölçtüyse duvar saati.
fn measured_secs(cpu0: Option<f64>, cpu1: Option<f64>, wall: f64) -> f64 {
    match (cpu0, cpu1) {
        (Some(a), Some(b)) if b - a > 0.05 => b - a,
        _ => wall,
    }
}

/// Bu iş parçacığının harcadığı CPU zamanı (saniye); desteklenmeyen platformda `None`.
fn thread_cpu_secs() -> Option<f64> {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: geçerli bir yerel `timespec` yapısına yazar.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } == 0 {
            return Some(ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9);
        }
        None
    }
    #[cfg(not(unix))]
    None
}

/// Zaman kilitli dosya: `"KTLK" || 1 || t(8) || N(256) || gizli_akış(anahtar)`.
pub fn lock<R: Read, W: Write>(t: u64, r: R, mut w: W) -> Result<()> {
    if t == 0 {
        return Err(Error::Format("Time lock needs at least one step".into()));
    }
    let (n, b) = loop {
        let p = random_prime(PRIME_BITS)?;
        let q = random_prime(PRIME_BITS)?;
        if p == q {
            continue;
        }
        let n = mul(&p, &q);
        if bits(&n) != 2 * PRIME_BITS {
            continue;
        }
        // φ(N) = (p−1)(q−1);  e = 2^t mod φ;  b = 2^e mod N  (hızlı yol, yalnızca oluşturanda).
        let (mut pm1, mut qm1) = (p.clone(), q.clone());
        pm1[0] -= 1;
        qm1[0] -= 1;
        let phi = mul(&pm1, &qm1);
        let mut e = Big::new(vec![1]);
        for i in (0..64 - t.leading_zeros()).rev() {
            e = mulmod(&e, &e, &phi);
            if (t >> i) & 1 == 1 {
                e = mulmod(&e, &[2], &phi);
            }
        }
        let b = Mont::new(&n).pow(&[2], &e);
        break (n, b);
    };
    let n_be = to_be(&n, N_LIMBS * 8);
    let key = derive_key(&n_be, t, &b);
    let hdr = header(t, &n_be);
    w.write_all(&hdr)?;
    crate::stream::seal_stream_stealth(&key, &[AAD, &hdr[..]].concat(), r, w)
}

fn header(t: u64, n_be: &[u8]) -> Vec<u8> {
    [&MAGIC[..], &[VERSION], &t.to_be_bytes(), n_be].concat()
}

/// Başlık: (t, N).
pub fn read_header<R: Read>(r: &mut R) -> Result<(u64, Vec<u8>)> {
    let mut h = [0u8; 13];
    r.read_exact(&mut h).map_err(|_| Error::Format("Not a Kaotik time-lock file".into()))?;
    if &h[..4] != MAGIC || h[4] != VERSION {
        return Err(Error::Format("Not a Kaotik time-lock file".into()));
    }
    let t = u64::from_be_bytes(h[5..13].try_into().expect("8"));
    let mut n = vec![0u8; N_LIMBS * 8];
    r.read_exact(&mut n).map_err(|_| Error::Format("Truncated time-lock file".into()))?;
    if n[0] & 0x80 == 0 || n[n.len() - 1] & 1 == 0 || t == 0 {
        return Err(Error::Format("Invalid time-lock header".into()));
    }
    Ok((t, n))
}

/// Sıralı kare alma durumu (kaldığı yerden devam için kaydedilebilir).
pub struct Solver {
    mont: Mont,
    n_be: Vec<u8>,
    t: u64,
    done: u64,
    x: Big,
}

impl Solver {
    pub fn new(n_be: &[u8], t: u64) -> Self {
        let mont = Mont::new(&from_be(n_be));
        let x = mont.to(&[2]);
        Self { mont, n_be: n_be.to_vec(), t, done: 0, x }
    }

    pub fn total(&self) -> u64 {
        self.t
    }

    pub fn done(&self) -> u64 {
        self.done
    }

    /// En fazla `steps` adım ilerler; bitti mi?
    pub fn step(&mut self, steps: u64) -> bool {
        let k = steps.min(self.t - self.done);
        self.mont.square(&mut self.x, k);
        self.done += k;
        self.done == self.t
    }

    /// Ara durum: N'ye ve t'ye bağlı (başka dosyanın durumu kabul edilmez).
    /// Kontrol noktası: `"KTLC" || 2 || T || yapılan || N || x || SHA-256(öncesi)`. Sağlama, tek
    /// bitlik bozulmanın (kabul edilip bütün hesabı boşa harcatmasının) önüne geçer.
    pub fn checkpoint(&self) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let x = to_be(&self.x, N_LIMBS * 8);
        let mut v = [CHECKPOINT, &self.t.to_be_bytes(), &self.done.to_be_bytes(), &self.n_be, &x].concat();
        let h = Sha256::digest(&v);
        v.extend_from_slice(&h);
        v
    }

    /// Kontrol noktasından sürdürür (v2; sağlamasız eski v1 de okunur). Uymayan dosya: `false`.
    pub fn resume(&mut self, cp: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let nl = N_LIMBS * 8;
        let body = 5 + 16 + 2 * nl;
        let cp = match cp.get(..5) {
            Some(b"KTLC\x01") if cp.len() == body => cp,
            Some(CHECKPOINT) if cp.len() == body + 32 && Sha256::digest(&cp[..body])[..] == cp[body..] => &cp[..body],
            _ => return false,
        };
        let t = u64::from_be_bytes(cp[5..13].try_into().expect("8"));
        let done = u64::from_be_bytes(cp[13..21].try_into().expect("8"));
        if t != self.t || done > t || cp[21..21 + nl] != self.n_be[..] {
            return false;
        }
        let mut x = from_be(&cp[21 + nl..]);
        x.resize(self.mont.n, 0);
        // Montgomery çarpımı x < N varsayar; bozuk/kurcalanmış kontrol noktasını reddet.
        if cmp(&x, &self.mont.m) != std::cmp::Ordering::Less {
            return false;
        }
        self.done = done;
        self.x = x;
        true
    }

    fn key(&self) -> Zeroizing<[u8; 32]> {
        derive_key(&self.n_be, self.t, &self.mont.from(&self.x))
    }
}

/// Çözülmüş bulmacayla dosyanın gövdesini açar (`r` başlıktan sonra konumlanmış olmalı).
pub fn open_body<R: Read, W: Write>(solver: &Solver, r: R, w: W) -> Result<()> {
    if solver.done != solver.t {
        return Err(Error::Format("Puzzle not solved yet".into()));
    }
    let hdr = header(solver.t, &solver.n_be);
    crate::stream::open_stream_stealth(&solver.key(), &[AAD, &hdr[..]].concat(), r, w)
        .map_err(|_| Error::Crypto("Time-lock file is corrupted".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_length_and_canonical_zero() {
        assert_eq!(bits(&[]), 0);
        assert_eq!(bits(&[0, 0]), 0);
        assert_eq!(bits(&[1]), 1);
        assert_eq!(bits(&[0x80]), 8);
        assert_eq!(bits(&[u64::MAX]), 64);
        assert_eq!(bits(&[5, 1, 0]), 65);
        assert_eq!(bits(&[0, 1 << 62]), 127);
        assert_eq!(*trim(vec![0, 0, 0].into()), vec![0]);
        assert_eq!(*trim(vec![0].into()), vec![0]);
        assert_eq!(*trim(vec![7, 0, 3, 0].into()), vec![7, 0, 3]);
        assert_eq!(*from_be(&[0, 0]), vec![0]);
    }

    #[test]
    fn montgomery_handles_operands_near_the_modulus() {
        // Üst limbleri dolu modül ve m−1'e yakın işlenenler: CIOS'taki t[n+1] taşması gerçekten oluşur.
        for n in [1usize, 2, 4, 32] {
            let mut m = vec![u64::MAX; n];
            m[0] = u64::MAX - 58;
            let mont = Mont::new(&m);
            for k in 1..4u64 {
                let mut a = m.clone();
                a[0] -= k;
                let mut b = m.clone();
                b[0] -= 2 * k + 1;
                let got = mont.from(&mont.mul(&mont.to(&a), &mont.to(&b)));
                assert_eq!(got, mulmod(&a, &b, &m), "n={n} k={k}");
            }
        }
    }

    #[test]
    fn small_remainder_matches_long_division() {
        let a = from_be(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76]);
        for &p in &SMALL_PRIMES {
            assert_eq!(vec![rem_small(&a, p)], *rem(&a, &[p]), "p={p}");
        }
        assert_eq!(rem_small(&[0, 1], 7), 2); // 2^64 ≡ 2 (mod 7)
        assert_eq!(rem_small(&[21, 0], 7), 0);
    }

    #[test]
    fn rate_uses_thread_cpu_time_when_it_is_long_enough() {
        assert_eq!(measured_secs(Some(1.0), Some(1.5), 2.0), 0.5);
        assert_eq!(measured_secs(Some(1.0), Some(1.04), 2.0), 2.0);
        assert_eq!(measured_secs(Some(0.0), Some(0.05), 2.0), 2.0);
        assert_eq!(measured_secs(Some(0.0), Some(0.0625), 2.0), 0.0625);
        assert_eq!(measured_secs(None, Some(1.5), 2.0), 2.0);
        assert_eq!(measured_secs(Some(1.0), None, 2.0), 2.0);
    }

    #[cfg(unix)]
    #[test]
    fn thread_cpu_time_counts_work_and_not_sleep() {
        let t0 = thread_cpu_secs().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let t1 = thread_cpu_secs().unwrap();
        assert!((0.0..0.1).contains(&(t1 - t0)), "sleep counted: {}", t1 - t0);
        let start = std::time::Instant::now();
        let mut x = 1u64;
        while start.elapsed().as_millis() < 120 {
            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        let t2 = thread_cpu_secs().unwrap();
        let wall = start.elapsed().as_secs_f64();
        assert!(t2 - t1 > 0.01 && t2 - t1 <= wall + 0.02, "cpu {} wall {wall}", t2 - t1);
    }

    #[test]
    fn miller_rabin_rejects_carmichael_numbers() {
        // 211·421·631: küçük asal çarpanı yok, Fermat testini her tabanda geçer; yalnızca
        // Miller–Rabin'in kare alma zinciri yakalar.
        assert!(!probably_prime(&[211 * 421 * 631], 40).unwrap());
        assert!(probably_prime(&[(1 << 61) - 1], 40).unwrap());
        assert!(probably_prime(&[u64::MAX, (1 << 63) - 1], 40).unwrap()); // 2^127 − 1
        assert!(!probably_prime(&[(1 << 61) + 1], 40).unwrap());
        // n − 1'in ikinin yüksek kuvvetine bölündüğü asallar: kare alma zinciri tam yürümeli.
        assert!(probably_prime(&[65537], 40).unwrap()); // 2^16 + 1
        assert!(probably_prime(&[998_244_353], 40).unwrap()); // 119·2^23 + 1
        // Çarpanları büyük Carmichael sayıları, (6k+1)(12k+1)(18k+1): rastgele taban neredeyse hiç
        // ortak çarpan bulmaz, Fermat testi her turda geçer; red yalnızca kare alma zincirinden gelir.
        let big = [
            vec![4906891016376658905, 1],                       // k = 262170, 65 bit
            vec![5498105783757403233, 11673330260140818451], // k = 549755814296, 128 bit
        ];
        for n in &big {
            for _ in 0..4 {
                assert!(!probably_prime(n, 40).unwrap());
            }
        }
    }

    #[test]
    fn random_primes_are_odd_with_top_two_bits_set() {
        let mut low_bytes = std::collections::HashSet::new();
        for _ in 0..8 {
            let p = random_prime(128).unwrap();
            assert_eq!(bits(&p), 128);
            assert!(bit(&p, 126));
            assert!(bit(&p, 0));
            low_bytes.insert(p[0] as u8);
        }
        // Yalnızca en düşük bit zorlanır; son baytın geri kalanı rastgele kalmalı.
        assert!(low_bytes.len() > 1);
    }

    #[test]
    fn puzzle_key_known_answer() {
        let k = derive_key(&[0xab; 4], 5, &[7, 9]);
        let hex: String = k.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, "8563025083b9d084fa039671fdf064050fbb6e1b1bd80a487ea86b689a62a7c6");
    }

    #[test]
    fn squaring_rate_does_not_scale_with_measurement_time() {
        let short = squarings_per_second(40).unwrap().max(1);
        let long = squarings_per_second(800).unwrap().max(1);
        assert!(long < short * 10 && short < long * 10, "short={short} long={long}");
    }

    fn test_modulus() -> Vec<u8> {
        let mut n = vec![0x5au8; N_LIMBS * 8];
        n[0] = 0xc3;
        let last = n.len() - 1;
        n[last] = 0x6b;
        n
    }

    #[test]
    fn header_validation_rejects_each_bad_field() {
        let n = test_modulus();
        let hdr = |magic: &[u8], ver: u8, t: u64, n: &[u8]| [magic, &[ver][..], &t.to_be_bytes()[..], n].concat();
        let (t, got) = read_header(&mut &hdr(MAGIC, VERSION, 7, &n)[..]).unwrap();
        assert_eq!((t, &got[..]), (7, &n[..]));
        assert!(read_header(&mut &hdr(b"KTLX", VERSION, 7, &n)[..]).is_err());
        assert!(read_header(&mut &hdr(MAGIC, VERSION + 1, 7, &n)[..]).is_err());
        assert!(read_header(&mut &hdr(MAGIC, VERSION, 0, &n)[..]).is_err());
        assert!(read_header(&mut &hdr(MAGIC, VERSION, 7, &n[1..])[..]).is_err());
        let mut low = n.clone();
        low[0] = 0x7f;
        assert!(read_header(&mut &hdr(MAGIC, VERSION, 7, &low)[..]).is_err());
        let mut even = n.clone();
        let last = even.len() - 1;
        even[last] = 0x6a;
        assert!(read_header(&mut &hdr(MAGIC, VERSION, 7, &even)[..]).is_err());
        // Ayrı ayrı geçerli bitler, birlikte de geçerli: 0x81…01.
        let mut edge = n.clone();
        edge[0] = 0x81;
        edge[last] = 0x01;
        assert!(read_header(&mut &hdr(MAGIC, VERSION, 7, &edge)[..]).is_ok());
    }

    #[test]
    fn checkpoint_resume_validation() {
        use sha2::{Digest, Sha256};
        let n = test_modulus();
        let mut s = Solver::new(&n, 10);
        assert_eq!((s.total(), s.done()), (10, 0));
        assert!(!s.step(4));
        let cp = s.checkpoint();
        let mut fresh = Solver::new(&n, 10);
        assert!(fresh.resume(&cp));
        assert_eq!(fresh.done(), 4);
        assert!(!fresh.resume(&cp[..cp.len() - 1]));
        let mut bad = cp.clone();
        bad[0] ^= 1;
        assert!(!fresh.resume(&bad));
        // t uyuşmazlığı, done > t ve başka N reddedilir; done == t kabul edilir.
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut c = cp.clone();
            f(&mut c);
            let body = c.len() - 32;
            let sum = Sha256::digest(&c[..body]);
            c[body..].copy_from_slice(&sum);
            c
        };
        // Yalnız sağlaması tutmayan kayıt (diskte bozulmuş) reddedilir; eski sağlamasız v1 okunur.
        for i in [6, 14, 30, cp.len() - 33, cp.len() - 1] {
            let mut c = cp.clone();
            c[i] ^= 1;
            assert!(!fresh.resume(&c), "{i}");
        }
        let mut v1 = cp[..cp.len() - 32].to_vec();
        v1[4] = 1;
        assert!(fresh.resume(&v1));
        assert!(!fresh.resume(&with(&|c| c[5..13].copy_from_slice(&11u64.to_be_bytes()))));
        assert!(!fresh.resume(&with(&|c| c[13..21].copy_from_slice(&11u64.to_be_bytes()))));
        assert!(fresh.resume(&with(&|c| c[13..21].copy_from_slice(&10u64.to_be_bytes()))));
        assert_eq!(fresh.done(), 10);
        assert!(!fresh.resume(&with(&|c| c[21 + 5] ^= 1)));
        let mut other = Solver::new(&n, 11);
        assert!(!other.resume(&cp));
    }

    #[test]
    fn montgomery_matches_schoolbook() {
        let m = from_be(&[0xf1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x13, 0x57, 0x9b, 0xdf, 0x24, 0x68, 0xac, 0xed]);
        let mont = Mont::new(&m);
        let a = from_be(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11]);
        let b = from_be(&[0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21]);
        let got = mont.from(&mont.mul(&mont.to(&a), &mont.to(&b)));
        assert_eq!(got, mulmod(&a, &b, &m));
        // Fermat: 2^(p−1) ≡ 1 (mod p), p = 2^127 − 1
        let p = from_be(&[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let mut pm1 = p.clone();
        pm1[0] -= 1;
        assert_eq!(*Mont::new(&p).pow(&[2], &pm1), vec![1]);
        assert!(probably_prime(&p, 20).unwrap());
        assert!(!probably_prime(&mul(&p, &from_be(&[0x01, 0x0b])), 20).unwrap());
    }

    #[test]
    fn lock_and_solve_roundtrip() {
        let data = b"zaman kapsulu: 2030'da ac".repeat(100);
        let t = 5000;
        let mut f = Vec::new();
        lock(t, &data[..], &mut f).unwrap();
        let mut r = &f[..];
        let (tt, n) = read_header(&mut r).unwrap();
        assert_eq!(tt, t);
        let mut s = Solver::new(&n, tt);
        assert!(open_body(&s, r, &mut Vec::new()).is_err(), "not solved yet");
        assert!(!s.step(1234));
        // Kaldığı yerden devam.
        let cp = s.checkpoint();
        // Tek bit bozuk kontrol noktası reddedilir; sağlamasız eski biçim okunur.
        for i in [6, 30, cp.len() - 1] {
            let mut bad = cp.clone();
            bad[i] ^= 1;
            assert!(!Solver::new(&n, t).resume(&bad), "byte {i}");
        }
        let mut v1 = cp[..cp.len() - 32].to_vec();
        v1[4] = 1;
        assert!(Solver::new(&n, t).resume(&v1));
        // v1: boy tam olmalı; T ve N bu bulmacanınki olmalı; yapılan ≤ T.
        assert!(!Solver::new(&n, t).resume(&v1[..v1.len() - 1]));
        assert!(!Solver::new(&n, t).resume(&[&v1[..], &[0]].concat()));
        assert!(!Solver::new(&n, t + 1).resume(&v1));
        assert!(!Solver::new(&n, t + 1).resume(&cp));
        let mut other_n = n.clone();
        *other_n.last_mut().unwrap() ^= 2;
        assert!(!Solver::new(&other_n, t).resume(&v1));
        let set_done = |d: u64| {
            let mut v = v1.clone();
            v[13..21].copy_from_slice(&d.to_be_bytes());
            v
        };
        assert!(Solver::new(&n, t).resume(&set_done(t)));
        assert!(!Solver::new(&n, t).resume(&set_done(t + 1)));
        let mut s2 = Solver::new(&n, tt);
        assert!(s2.resume(&cp));
        assert_eq!(s2.done(), 1234);
        assert!(s2.step(u64::MAX));
        let mut out = Vec::new();
        open_body(&s2, r, &mut out).unwrap();
        assert_eq!(out, data);
        // Bir adım eksik/fazla → yanlış anahtar.
        let mut short = Solver::new(&n, tt - 1);
        short.step(u64::MAX);
        let mut fake = Solver::new(&n, tt);
        fake.x = short.x.clone();
        fake.done = tt;
        assert!(open_body(&fake, r, &mut Vec::new()).is_err());
    }

    #[test]
    fn rate_is_measured() {
        let r = squarings_per_second(100).unwrap();
        assert!(r > 1000, "{r}");
    }
}
