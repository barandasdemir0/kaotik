//! Gizli (rastgeleden ayırt edilemez) KEM şifreli metinleri.
//!
//! Hibrit KEM şifreli metni iki parçadır; ikisinin de doğal hâli rastgele bayttan ayırt edilebilir:
//!
//! * **X25519 geçici açık anahtarı**: eğri noktalarının u-koordinatları alan elemanlarının ancak
//!   yarısıdır ve en üst bit hep 0'dır. Çözüm **Elligator 2** (Bernstein–Hamburg–Krasnova–Lange
//!   2013): noktayı, 254 bitlik tekdüze bir "temsilciye" çeviririz. Bunun tekdüze olması için geçici
//!   nokta tüm eğri grubundan seçilmelidir ("kirli" anahtar: asal mertebeli alt gruba rastgele bir
//!   8-burulma noktası eklenir; alıcının sıkıştırılmış skaleri 8'in katı olduğundan ortak sır
//!   değişmez). Monocypher'ın `crypto_elligator_*` yaklaşımıyla aynıdır.
//! * **ML-KEM-1024 şifreli metni**: katsayılar 11 ve 5 bite sıkıştırılmıştır; sıkıştırma tekdüze
//!   değildir (bazı değerler iki, bazıları bir ön görüntüye sahiptir). Çözüm **Kemeleon** (Günther–
//!   Stebila–Veitch 2024): her sıkıştırılmış katsayı için ön görüntülerinden biri rastgele seçilir
//!   (sonuç Z_q üzerinde tekdüzedir), 1280 katsayı q tabanında tek bir büyük sayıya yazılır ve
//!   sayı, M = q¹²⁸⁰'in rastgele bir katı eklenerek 15112 bite yayılır (istatistiksel uzaklık
//!   < 2⁻¹³⁰). Alıcı sayıyı q'ya bölerek katsayıları geri alır, yeniden sıkıştırır ve **standart**
//!   ML-KEM ile açar.
//!
//! Bu modüldeki alan aritmetiği sabit süreli **değildir**: yalnızca zaten açık olan değerler
//! (geçici açık anahtar, şifreli metin) üzerinde çalışır. Gizli skaler hiç buraya girmez.
use crate::crypto::random_bytes;
use crate::error::Result;
use crate::prelude::*;

// ───────────────────────────── GF(2²⁵⁵ − 19) ─────────────────────────────

type Fe = [u64; 4];
const P: Fe = [0xffff_ffff_ffff_ffed, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff];
const ZERO: Fe = [0; 4];
const ONE: Fe = [1, 0, 0, 0];
/// Montgomery A = 486662.
const A: Fe = [486_662, 0, 0, 0];

fn ge(a: &Fe, b: &Fe) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_raw(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = (b1 | b2) as u64;
    }
    r
}

fn canon(mut a: Fe) -> Fe {
    while ge(&a, &P) {
        a = sub_raw(&a, &P);
    }
    a
}

fn add(a: &Fe, b: &Fe) -> Fe {
    let mut r = [0u64; 4];
    let mut c = 0u128;
    for i in 0..4 {
        let s = a[i] as u128 + b[i] as u128 + c;
        r[i] = s as u64;
        c = s >> 64;
    }
    // a, b < p < 2²⁵⁵ → toplam < 2²⁵⁶, taşma yok.
    canon(r)
}

fn neg(a: &Fe) -> Fe {
    if *a == ZERO {
        ZERO
    } else {
        sub_raw(&P, a)
    }
}

fn sub(a: &Fe, b: &Fe) -> Fe {
    add(a, &neg(b))
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let mut w = [0u64; 8];
    for i in 0..4 {
        let mut c = 0u128;
        for j in 0..4 {
            let s = w[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + c;
            w[i + j] = s as u64;
            c = s >> 64;
        }
        w[i + 4] = c as u64;
    }
    // 2²⁵⁶ ≡ 38 (mod p)
    let mut r = [0u64; 4];
    let mut c = 0u128;
    for i in 0..4 {
        let s = w[i] as u128 + (w[i + 4] as u128) * 38 + c;
        r[i] = s as u64;
        c = s >> 64;
    }
    let mut c = c * 38;
    for limb in r.iter_mut() {
        let s = *limb as u128 + c;
        *limb = s as u64;
        c = s >> 64;
    }
    if c > 0 {
        // Yalnızca r çok küçükken olur: tekrar 38 ekle.
        r[0] += 38;
    }
    // 2²⁵⁵ ≡ 19
    let top = r[3] >> 63;
    r[3] &= 0x7fff_ffff_ffff_ffff;
    let mut c = (top * 19) as u128;
    for limb in r.iter_mut() {
        let s = *limb as u128 + c;
        *limb = s as u64;
        c = s >> 64;
    }
    canon(r)
}

/// `a^e`, e küçük uçlu 4 limb.
fn pow(a: &Fe, e: &Fe) -> Fe {
    let mut r = ONE;
    for i in (0..256).rev() {
        r = mul(&r, &r);
        if (e[i / 64] >> (i % 64)) & 1 == 1 {
            r = mul(&r, a);
        }
    }
    r
}

/// p − 2
const E_INV: Fe = [0xffff_ffff_ffff_ffeb, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff];
/// (p − 1) / 2 = 2²⁵⁴ − 10
const E_LEGENDRE: Fe = [0xffff_ffff_ffff_fff6, u64::MAX, u64::MAX, 0x3fff_ffff_ffff_ffff];
/// (p + 3) / 8 = 2²⁵² − 2
const E_SQRT: Fe = [0xffff_ffff_ffff_fffe, u64::MAX, u64::MAX, 0x0fff_ffff_ffff_ffff];
/// (p − 1) / 4 = 2²⁵³ − 5
const E_SQRT_M1: Fe = [0xffff_ffff_ffff_fffb, u64::MAX, u64::MAX, 0x1fff_ffff_ffff_ffff];

fn inv(a: &Fe) -> Fe {
    pow(a, &E_INV)
}

fn is_square(a: &Fe) -> bool {
    *a == ZERO || pow(a, &E_LEGENDRE) == ONE
}

/// Karekök (p ≡ 5 mod 8). Kare değilse `None`.
fn sqrt(a: &Fe) -> Option<Fe> {
    let c = pow(a, &E_SQRT);
    let c2 = mul(&c, &c);
    if c2 == *a {
        return Some(c);
    }
    if c2 == neg(a) {
        let i = pow(&[2, 0, 0, 0], &E_SQRT_M1);
        return Some(mul(&c, &i));
    }
    None
}

fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut r = [0u64; 4];
    for (i, limb) in r.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8"));
    }
    canon(r)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut b = [0u8; 32];
    for i in 0..4 {
        b[i * 8..i * 8 + 8].copy_from_slice(&a[i].to_le_bytes());
    }
    b
}

/// x ≤ (p − 1)/2 mi? ("negatif olmayan" kök).
fn is_low(a: &Fe) -> bool {
    ge(&[0xffff_ffff_ffff_fff6, u64::MAX, u64::MAX, 0x3fff_ffff_ffff_ffff], a)
}

// ───────────────────────────── Elligator 2 ─────────────────────────────

/// Temsilciden (üst 2 bit yok sayılır) Montgomery u-koordinatına: RFC 9380 §6.7.1, Z = 2.
pub(crate) fn elligator_decode(rep: &[u8; 32]) -> [u8; 32] {
    let mut b = *rep;
    b[31] &= 0x3f;
    fe_to_bytes(&elligator_map(&fe_from_bytes(&b)))
}

/// RFC 9380 §6.7.1 `map_to_curve_elligator2` (curve25519, Z = 2): alan elemanı → u-koordinatı.
fn elligator_map(r: &Fe) -> Fe {
    let d = add(&ONE, &mul(&[2, 0, 0, 0], &mul(r, r)));
    let x1 = if d == ZERO { neg(&A) } else { mul(&neg(&A), &inv(&d)) };
    let gx1 = add(&mul(&mul(&x1, &x1), &add(&x1, &A)), &x1);
    if is_square(&gx1) { x1 } else { sub(&neg(&x1), &A) }
}

/// u-koordinatının temsilcisi (varsa). `tweak`: bit 0 iki temsilciden hangisinin seçileceği,
/// bit 6-7 üst iki dolgu biti (rastgele olmalı).
pub(crate) fn elligator_encode(u_bytes: &[u8; 32], tweak: u8) -> Option<[u8; 32]> {
    let u = fe_from_bytes(u_bytes);
    if fe_to_bytes(&u) != *u_bytes {
        return None;
    }
    let upa = add(&u, &A);
    if u == ZERO || upa == ZERO {
        return None;
    }
    let two = [2u64, 0, 0, 0];
    // r² = −(u + A) / (2u)  →  çözümde w = u;   r² = −u / (2(u + A))  →  w = −u − A.
    let cands = [
        mul(&neg(&upa), &inv(&mul(&two, &u))),
        mul(&neg(&u), &inv(&mul(&two, &upa))),
    ];
    let first = (tweak & 1) as usize;
    for k in [first, 1 - first] {
        if let Some(mut r) = sqrt(&cands[k]) {
            if !is_low(&r) {
                r = neg(&r);
            }
            let mut out = fe_to_bytes(&r);
            if elligator_decode(&out) != *u_bytes {
                continue;
            }
            out[31] |= tweak & 0xc0;
            return Some(out);
        }
    }
    None
}

/// (gizli skaler, u-koordinatı, temsilci)
pub(crate) type Ephemeral = (zeroize::Zeroizing<[u8; 32]>, [u8; 32], [u8; 32]);

/// Kirli (tüm gruptan) geçici X25519 anahtarı.
/// Gizli kısım `x25519_dalek::x25519` ile olağan biçimde kullanılır (sıkıştırma aynıdır).
pub(crate) fn stealth_ephemeral() -> Result<Ephemeral> {
    use curve25519_dalek::constants::EIGHT_TORSION;
    use curve25519_dalek::edwards::EdwardsPoint;
    loop {
        let mut sk = zeroize::Zeroizing::new([0u8; 32]);
        random_bytes(&mut *sk)?;
        let mut t = [0u8; 2];
        random_bytes(&mut t)?;
        let p = EdwardsPoint::mul_base_clamped(*sk) + EIGHT_TORSION[(t[0] & 7) as usize];
        let u = p.to_montgomery().to_bytes();
        if let Some(rep) = elligator_encode(&u, t[1]) {
            return Ok((sk, u, rep));
        }
    }
}

// ───────────────────────────── Kemeleon (ML-KEM-1024) ─────────────────────────────

const Q: u32 = 3329;
const N_COEFF: usize = 4 * 256 + 256;
const DU: u32 = 11;
const DV: u32 = 5;
pub(crate) const MLKEM_CT_LEN: usize = 1568;
/// 1280·log₂q ≈ 14977,1 bit + ~134,9 bit pay (düzgünlük için) = 15112 bit = 1889 bayt.
pub(crate) const KEMELEON_LEN: usize = 1889;
const LIMBS: usize = KEMELEON_LEN.div_ceil(4);

fn compress(x: u32, d: u32) -> u32 {
    (((x << (d + 1)) + Q) / (2 * Q)) & ((1 << d) - 1)
}

/// `compress(x, d) = c` olan x'ler: q çevresinde ardışık bir aralık. İlk x ve adet. Tablo tutulmaz;
/// böylece bellek erişimi c'ye bağlı değildir ve küçük çiplere de sığar.
fn preimages(c: u32, d: u32) -> (u32, u32) {
    // 2c−1 tek, q tek: bölüm hiç tam çıkmaz, tavan = taban + 1. 2^(d+1) eklemek (mod q'da 0) eksiyi önler.
    let lo = |c: u32| (((2 * c + (1 << (d + 1)) - 1) * Q) >> (d + 1)) + 1;
    (lo(c), lo(c + 1) - lo(c))
}

fn unpack(ct: &[u8]) -> Vec<u32> {
    let mut out = Vec::with_capacity(N_COEFF);
    let mut bit = 0usize;
    for i in 0..N_COEFF {
        let d = if i < 1024 { DU } else { DV } as usize;
        let mut v = 0u32;
        for j in 0..d {
            let b = bit + j;
            v |= (((ct[b / 8] >> (b % 8)) & 1) as u32) << j;
        }
        bit += d;
        out.push(v);
    }
    out
}

fn pack(c: &[u32]) -> Vec<u8> {
    let mut out = vec![0u8; MLKEM_CT_LEN];
    let mut bit = 0usize;
    for (i, &v) in c.iter().enumerate() {
        let d = if i < 1024 { DU } else { DV } as usize;
        for j in 0..d {
            let b = bit + j;
            out[b / 8] |= (((v >> j) & 1) as u8) << (b % 8);
        }
        bit += d;
    }
    out
}

/// Büyük sayıyı küçük bir sayıya böler (yerinde); kalanı döndürür.
fn divmod_small(n: &mut [u32], d: u32) -> u32 {
    let mut rem = 0u64;
    for limb in n.iter_mut().rev() {
        let cur = (rem << 32) | *limb as u64;
        *limb = (cur / d as u64) as u32;
        rem = cur % d as u64;
    }
    rem as u32
}

/// n = n·m + a; sonuç uzuvlara sığmalıdır.
fn mul_add_small(n: &mut [u32], m: u32, a: u32) {
    let mut c = a as u64;
    for limb in n.iter_mut() {
        let s = *limb as u64 * m as u64 + c;
        *limb = s as u32;
        c = s >> 32;
    }
    debug_assert_eq!(c, 0);
}

/// Rastgele sayıyla tekdüze bir tam sayı (0..n) seçer.
fn uniform_below(n: u32, pool: &mut RandPool) -> Result<u32> {
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = pool.next_u32()?;
        if v < zone {
            return Ok(v % n);
        }
    }
}

struct RandPool {
    buf: Vec<u8>,
    pos: usize,
}

impl RandPool {
    fn new() -> Self {
        Self { buf: vec![0u8; 8192], pos: 8192 }
    }
    fn next_u32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.buf.len() {
            random_bytes(&mut self.buf)?;
            self.pos = 0;
        }
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().expect("4"));
        self.pos += 4;
        Ok(v)
    }
}

fn limbs_to_bytes(n: &[u32]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = n.iter().flat_map(|l| l.to_le_bytes()).collect();
    if out[KEMELEON_LEN..].iter().any(|&b| b != 0) {
        return None;
    }
    out.truncate(KEMELEON_LEN);
    Some(out)
}

fn bytes_to_limbs(b: &[u8]) -> Vec<u32> {
    let mut padded = b.to_vec();
    padded.resize(LIMBS * 4, 0);
    padded.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect()
}

/// ML-KEM-1024 şifreli metnini tekdüze 1889 bayta çevirir.
pub(crate) fn kemeleon_encode(ct: &[u8]) -> Result<Vec<u8>> {
    debug_assert_eq!(ct.len(), MLKEM_CT_LEN);
    let comp = unpack(ct);
    let mut pool = RandPool::new();
    let mut xs = Vec::with_capacity(N_COEFF);
    for (i, &c) in comp.iter().enumerate() {
        let (lo, len) = preimages(c, if i < 1024 { DU } else { DV });
        xs.push((lo + uniform_below(len, &mut pool)?) % Q);
    }
    loop {
        // X tekdüze 15112 bit; Q = ⌊X / qⁿ⌋; Y = Q·qⁿ + Σ xᵢ qⁱ.
        let mut x = vec![0u8; KEMELEON_LEN];
        random_bytes(&mut x)?;
        let mut n = bytes_to_limbs(&x);
        for _ in 0..N_COEFF {
            divmod_small(&mut n, Q);
        }
        // Sonuç 2^15112 + qⁿ'den küçüktür: uzuvlardan (15136 bit) taşmaz, 1889 baytı aşarsa yeniden denenir.
        for &xi in xs.iter().rev() {
            mul_add_small(&mut n, Q, xi);
        }
        if let Some(out) = limbs_to_bytes(&n) {
            return Ok(out);
        }
    }
}

/// [`kemeleon_encode`] tersi: her 1889 baytlık girdi geçerli bir ML-KEM şifreli metnine döner.
pub(crate) fn kemeleon_decode(b: &[u8]) -> Vec<u8> {
    debug_assert_eq!(b.len(), KEMELEON_LEN);
    let mut n = bytes_to_limbs(b);
    let c: Vec<u32> =
        (0..N_COEFF).map(|i| compress(divmod_small(&mut n, Q), if i < 1024 { DU } else { DV })).collect();
    pack(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_basics() {
        let a = fe_from_bytes(&[7u8; 32]);
        assert_eq!(mul(&a, &inv(&a)), ONE);
        let s = mul(&a, &a);
        let r = sqrt(&s).unwrap();
        assert_eq!(mul(&r, &r), s);
        // p ≡ 5 (mod 8): −1 karedir, 2 kare değildir (Elligator 2'nin Z = 2 seçimi buna dayanır).
        assert!(!is_square(&[2, 0, 0, 0]));
        assert!(is_square(&neg(&ONE)));
    }

    /// Uç değerlerle çarpım (2²⁵⁶ ve 2²⁵⁵ indirgemesinin taşma dalları dahil); beklenen değerler
    /// Python büyük tamsayılarıyla `a·b mod p` olarak hesaplandı.
    #[test]
    fn mul_matches_bigint_reference() {
        #[rustfmt::skip]
        let cases: &[(Fe, Fe, Fe)] = &[
            ([0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x2, 0x0, 0x0, 0x0], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xb03fbb4810c0b56a, 0x19e6e1c769527d74, 0xa13fa6e9cd813216, 0x594c549d8dd43b1f]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x0, 0x0, 0x0, 0x6000000000000000], [0x3de819c4f9b7bbea, 0xb6496b55388110f4, 0x2388216852ef8d37, 0x3e836044ead069d4]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x1, 0x0, 0x0, 0x0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x7ffffffffffffff6, 0x0, 0x0, 0x4000000000000000]),
            ([0x0, 0x1, 0x0, 0x0], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffec, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x13, 0x0, 0x0, 0x0], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xddbe6392207e75a2, 0xef234195fdca7019, 0xda1d7b1d76986ab, 0x39dc0a678a49662c]),
            ([0x13, 0x0, 0x0, 0x0], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffed, 0x12, 0x0, 0x0]),
            ([0x13, 0x0, 0x0, 0x0], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffd1b, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x26, 0x0, 0x0, 0x0]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xb17a1a0b0db1b188, 0x72ddfc3be311ed70, 0x6a8af15aa7c1b32f, 0x18c1011d053c0e40]),
            ([0x2, 0x0, 0x0, 0x0], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x32a694cbe49f8b49, 0x58af3fac14f884dd, 0xcf8fe50142a1e73e, 0x459ea74b733cc73a]),
            ([0x1, 0x0, 0x0, 0x0], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x0, 0x0, 0x1], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffd9]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x4dda5844068315ca, 0x874e279b30e8752e, 0x62bd0dd709d02b5d, 0x6ff3dee5ab51191]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x62f434161b636310, 0xe5bbf877c623dae1, 0xd515e2b54f83665e, 0x3182023a0a781c80]),
            ([0x1, 0x0, 0x0, 0x0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x0, 0x0, 0x0, 0x1], [0xfccff2bc4d5dcac, 0xda116b3f7ee5d1c9, 0xfae9d6ebf6b6683c, 0x11dd28f728961886]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffee, 0xfffffffffffffffe, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x0, 0x0, 0x0, 0x1], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffec]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x39b1df09e4387c8, 0xbe68140b28a75284, 0x5ce17d817d891a3e, 0x4ac06ab1bb8c7bfb]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xe9745400cedb509d, 0x23be038c2f691653, 0xa250a4021c5eec3f, 0x349f2d68abd72a8a]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x0, 0x6000000000000000], [0x0, 0x0, 0x0, 0x3000000000000000]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xa670820fbf72b66c, 0x76a2fd82e03c237b, 0xf1801e64709fcb16, 0x5b7151efde4e7ea7]),
            ([0x0, 0x0, 0x0, 0x1], [0x0, 0x0, 0x0, 0x1], [0x0, 0x0, 0x26, 0x0]),
            ([0x1, 0x0, 0x0, 0x0], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xf8e5f2520103cd18, 0x7b18cb7c2b14937a, 0x1065e3e067735d7b, 0x5bba5762aaa37b57]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x26, 0x0, 0x0, 0x0], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x0, 0x0, 0x0, 0x1], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7ffffffffffffffd]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xe97c3a31033f9360, 0x961d469822c7fe7c, 0x3cd2ab256fa02f13, 0x4ff1182dad3c4a03]),
            ([0x0, 0x1, 0x0, 0x0], [0x26, 0x0, 0x0, 0x0], [0x0, 0x26, 0x0, 0x0]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x1, 0x0, 0x0, 0x0], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xabae9f7e86439e1a, 0x92bc8dc3c1d57afc, 0x3a2ba69d1846de82, 0x1771a6727ea6a4b9]),
            ([0x0, 0x1, 0x0, 0x0], [0x0, 0x0, 0x0, 0x1], [0x26, 0x0, 0x0, 0x0]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x26, 0x0, 0x0, 0x0], [0x13, 0x0, 0x0, 0x0]),
            ([0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xfffffffffffffff7, 0x7fffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0x0, 0x0, 0x0, 0x6000000000000000], [0x85, 0x0, 0x0, 0x1000000000000000]),
            ([0x13, 0x0, 0x0, 0x0], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x0, 0x4000000000000000]),
            ([0x0, 0x0, 0x0, 0x1], [0x2, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x2]),
            ([0x0, 0x0, 0x0, 0x1], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0x7fffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x0, 0x4000000000000000]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x66acb59a0db03a52, 0xd3a86029f583bd91, 0x98380d7f5eaf0c60, 0x1d30ac5a46619c62]),
            ([0x0, 0x0, 0x0, 0x0], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x0, 0x0, 0x0, 0x0]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xdc45ae11aed3cee9, 0xf1b1d79f616e01db, 0x7b42739e57a30fe7, 0x3ce6380e8739c49e]),
            ([0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x1, 0xffffffffffffffff, 0xfffffffffffffffe, 0x0]),
            ([0x1, 0x0, 0x0, 0x0], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x26, 0x0, 0x0, 0x0]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x0, 0x0, 0x0, 0x4000000000000000], [0xb09742c87df5d5bc, 0x25406e71639c771a, 0x59eb7fc5fc810a68, 0x6ab19aa66360b257]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x3da2f4de0828a8c4, 0x6afe463a718e2395, 0x985200e80dfbd65f, 0x55399566727d36a2]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x2, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x6000000000000000], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x4fffffffffffffff]),
            ([0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xce5ab4b1ffb463ec, 0x7e6ecac3830686ee, 0x318b57e550fed20a, 0x49884c3050ddded1]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x77564622322773df, 0x5cf08a3ef1622260, 0x5a6cc8e540232a30, 0x74a814a6a3f9b8dd]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffee, 0xfffffffffffffffe, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x0, 0x0, 0x0, 0x6000000000000000], [0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x7867ac0d0455082, 0x35253911f6b1f344, 0x62c3622e89ca1c00, 0x2e1d9f343fbd19b2]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xb03fbb4810c0b56a, 0x19e6e1c769527d74, 0xa13fa6e9cd813216, 0x594c549d8dd43b1f]),
            ([0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x0, 0x0, 0x0, 0x1], [0xde46832bfb94e021, 0x1b43af63aed30d57, 0x73b814cf1492cc58, 0x7e327107b0de3c16]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x0, 0x1, 0x0, 0x0], [0x47b380d03941b8ea, 0x34c24d2ffe81c36f, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433]),
            ([0x26, 0x0, 0x0, 0x0], [0x0, 0x1, 0x0, 0x0], [0x0, 0x26, 0x0, 0x0]),
            ([0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x4712fbf38c666fe9, 0xc2f2feca587bd269, 0x63d42fe3478e8883, 0x6939bcd52aa27935]),
            ([0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x22419c6ddf818a4b, 0x10dcbe6a02358fe6, 0xf25e284e28967954, 0x4623f59875b699d3]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x1, 0x0, 0x0, 0x0], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d]),
            ([0x13, 0x0, 0x0, 0x0], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xf54ccd468ec99ec0, 0x645d586281d5529, 0x271a883aaac906e, 0x57eea402881913c3]),
            ([0x13, 0x0, 0x0, 0x0], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0x2, 0x0, 0x0, 0x0], [0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x69849a5ffd0386d2, 0xaf17d4fa13baa5aa, 0x5e07ec53d87e2866, 0x549da876bfa524ae]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffee, 0xfffffffffffffffe, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x26, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x4000000000000000], [0x169, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x13, 0xffffffffffffffda, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x0, 0x0, 0x0, 0x1], [0x0, 0x1, 0x0, 0x0], [0x26, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x5fffffffffffffff]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x4ca9a532f927e2c4, 0x962bcfeb053e2137, 0xb3e3f94050a879cf, 0x7167a9d2dccf31ce]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffef, 0xfffffffffffffffd, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x62f434161b636310, 0xe5bbf877c623dae1, 0xd515e2b54f83665e, 0x3182023a0a781c80]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x1, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x967b65a002fc791b, 0x50e82b05ec455a55, 0xa1f813ac2781d799, 0x2b625789405adb51]),
            ([0x1, 0x0, 0x0, 0x0], [0x1, 0x0, 0x0, 0x0], [0x1, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x1], [0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x386342da91da88aa, 0xb20905d16f704aab, 0x25a45335ff4d99db, 0x4ce1041f7ee56cf3]),
            ([0x2, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x4000000000000000], [0x13, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x7ffffffffffffff6, 0x0, 0x0, 0x4000000000000000]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffee, 0xffffffffffffffff, 0xfffffffffffffffe, 0x7fffffffffffffff]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x13, 0x0, 0x0, 0x0], [0xfffffffffffffe84, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x26, 0x0, 0x0, 0x0], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffef, 0xffffffffffffffff, 0xfffffffffffffffd, 0x7fffffffffffffff]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x0, 0x0, 0x6000000000000000], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x3da2f4de0828a8c4, 0x6afe463a718e2395, 0x985200e80dfbd65f, 0x55399566727d36a2]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x2, 0x0, 0x0, 0x0], [0x23ba51ee512c3104, 0xe4e28609e91fe24, 0x84bd8c61a85cf018, 0x4319c7f178c63b61]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x1, 0x0, 0x0], [0xffffffffffffffed, 0xfffffffffffffffe, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x26, 0x0, 0x0, 0x0], [0xfffffffffffffd1b, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x1, 0x0, 0x0], [0x8000000000000000, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x4000000000000000], [0x0, 0x0, 0x0, 0x0]),
            ([0x13, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xd4943f24c54dc01f, 0x2d752bf8a9132a2e, 0x7183958526a9b473, 0xab5cf9b74a73c14]),
            ([0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xb3565acd06d81d29, 0x69d43014fac1dec8, 0x4c1c06bfaf578630, 0xe98562d2330ce31]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x0, 0x1, 0x0, 0x0], [0xa6b3ab62722bc4da, 0x9d0bcbe9e49c9ce8, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1]),
            ([0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x2, 0x0, 0x0, 0x0], [0xfc64e20f61bc7825, 0x4197ebf4d758ad7b, 0xa31e827e8276e5c1, 0x353f954e44738404]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x663df7c102352617, 0x257409f47f0f7211, 0x39ff866e3d80d3a6, 0x123ab84086c60560]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x1, 0x0, 0x0, 0x0], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x66acb59a0db03a52, 0xd3a86029f583bd91, 0x98380d7f5eaf0c60, 0x1d30ac5a46619c62]),
            ([0x26, 0x0, 0x0, 0x0], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffa1, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x13, 0x0, 0x0, 0x0], [0xb4b34e566b071609, 0x9c31a16d48ed445a, 0xd90482e8b7b82555, 0x12d2299affa6cced]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xee22d708d769e76b, 0xf8d8ebcfb0b700ed, 0x3da139cf2bd187f3, 0x5e731c07439ce24f]),
            ([0x13, 0x0, 0x0, 0x0], [0x2, 0x0, 0x0, 0x0], [0x26, 0x0, 0x0, 0x0]),
            ([0x13, 0x0, 0x0, 0x0], [0x26, 0x0, 0x0, 0x0], [0x2d2, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x0, 0x0, 0x6000000000000000], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x1fffffffffffffff]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0x0, 0x0, 0xffffffffffffffed, 0x7fffffffffffffff]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xb31efbe0811a9302, 0x12ba04fa3f87b908, 0x1cffc3371ec069d3, 0x491d5c20436302b0]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x117320339b3303b3, 0x6cfbaa8fe7d3833b, 0xc48fad55692b4ecf, 0x4f89edae7b29001]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffee, 0xffffffffffffffff, 0xfffffffffffffffe, 0x7fffffffffffffff]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x12f133a03abff581, 0xdd3662b2f4a4709a, 0x2887f4531d9e3ea1, 0x4b521ee8c6c81dc]),
            ([0x2, 0x0, 0x0, 0x0], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xfffffffffffffffe, 0xffffffffffffffff, 0x1, 0x0]),
            ([0x0, 0x0, 0x0, 0x0], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x0, 0x0]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xcb3db2d0017e3c84, 0xa8741582f622ad2a, 0xd0fc09d613c0ebcc, 0x55b12bc4a02d6da8]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x4, 0x0, 0x0, 0x0]),
            ([0x1, 0x0, 0x0, 0x0], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x0, 0x0, 0x0, 0x1], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7ffffffffffffffe]),
            ([0x0, 0x0, 0x0, 0x0], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xcd596b341b6074a4, 0xa750c053eb077b22, 0x30701afebd5e18c1, 0x3a6158b48cc338c5]),
            ([0x26, 0x0, 0x0, 0x0], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffda, 0x25, 0x0, 0x0]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x13, 0x0, 0x0, 0x0], [0xfffffffffffffd1b, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x26, 0x0, 0x0, 0x0], [0x69669cacd60e2c12, 0x386342da91da88b5, 0xb20905d16f704aab, 0x25a45335ff4d99db]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x2, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x13, 0x0, 0x0, 0x0]),
            ([0x2, 0x0, 0x0, 0x0], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x3a1797d3c93939cd, 0x34880f1073b84a3d, 0x55d43a9560f93342, 0x1cfbfb8beb0fc6fe]),
            ([0x13, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x4000000000000000], [0xab, 0x0, 0x0, 0x4000000000000000]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xeedf31c9103f3ad1, 0xf791a0cafee5380c, 0x6d0ebd8ebb4c355, 0x1cee0533c524b316]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x7fffffffffffffed, 0x9, 0x0, 0x4000000000000000]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xa2e70562529a8039, 0xcfb8b4bd0eaef257, 0x4858415ad1854559, 0x7efc9e8ffbe417f6]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x4db1215afc4b8f09, 0xd75a3617dc74c9a1, 0x58b525e742e6a597, 0x6bc4089641e86ec6]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x12f133a03abff581, 0xdd3662b2f4a4709a, 0x2887f4531d9e3ea1, 0x4b521ee8c6c81dc]),
            ([0x1, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x4000000000000000], [0x0, 0x0, 0x0, 0x4000000000000000]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x26, 0x0, 0x0, 0x0]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x9a612697ff40e1ab, 0xabc5f53e84eea96a, 0x9781fb14f61f8a19, 0x55276a1dafe9492b]),
            ([0x0, 0x0, 0x0, 0x1], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x13, 0x0, 0x0, 0x7fffffffffffffff]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x7585a3c763b49030, 0x5d667b0d4531e558, 0x4f3cb4bb2a70e3dd, 0x76ef76981f01b0de]),
            ([0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x1d113e5bfdf4d137, 0xd2ec1ed4a8e6759a, 0xaca32fc86fa2c935, 0x462c2b53497294bb]),
            ([0x1, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x6000000000000000], [0x0, 0x0, 0x0, 0x6000000000000000]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x0, 0x0, 0x1], [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7ffffffffffffffe]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x77564622322773df, 0x5cf08a3ef1622260, 0x5a6cc8e540232a30, 0x74a814a6a3f9b8dd]),
            ([0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x2, 0x0, 0x0, 0x0], [0x99c2083efdcad9d6, 0xda8bf60b80f08dee, 0xc6007991c27f2c59, 0x6dc547bf7939fa9f]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x5a4, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x1], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x8000000000000000, 0x0]),
            ([0x0, 0x0, 0x0, 0x0], [0x26, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xa9b5052c0191e8f9, 0x43f33fcaf135772b, 0x36845acfdfb97472, 0x3eba75bafdad9a0f]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xc5e8682c36c6c620, 0xcb77f0ef8c47b5c2, 0xaa2bc56a9f06ccbd, 0x6304047414f03901]),
            ([0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0x0, 0x0, 0x0, 0x6000000000000000], [0xffffffffffffffed, 0x3fffffffffffffff, 0xe, 0x2000000000000000]),
            ([0x0, 0x1, 0x0, 0x0], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0x73b814cf1492cc4c, 0xfe327107b0de3c16, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x1, 0x0, 0x0], [0xffffffffffffffed, 0xffffffffffffffec, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x0, 0x1], [0x0, 0x0, 0x8000000000000000, 0x0]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x9a7df788d8f27ea, 0x82c7c461aac077ca, 0xef59ea3d895f8b7d, 0x5c6c1f84baf4b621]),
            ([0x0, 0x1, 0x0, 0x0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xfae9d6ebf6b66833, 0x11dd28f728961886, 0x72714304f48ff12, 0x425ec630d42e780c]),
            ([0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0xb17a1a0b0db1b188, 0x72ddfc3be311ed70, 0x6a8af15aa7c1b32f, 0x18c1011d053c0e40]),
            ([0x0, 0x1, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x2d2, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xee22d708d769e76b, 0xf8d8ebcfb0b700ed, 0x3da139cf2bd187f3, 0x5e731c07439ce24f]),
            ([0x9d0bcbe9e49c9cdd, 0x1a44078839dc251e, 0x2aea1d4ab07c99a1, 0x4e7dfdc5f587e37f], [0x0, 0x0, 0x0, 0x4000000000000000], [0xd3f0112dfbcfd29c, 0x7986478e25ab60a2, 0x17b016458c9fb37a, 0x29acead89c8af138]),
            ([0x2, 0x0, 0x0, 0x0], [0x2, 0x0, 0x0, 0x0], [0x4, 0x0, 0x0, 0x0]),
            ([0x2, 0x0, 0x0, 0x0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x23ba51ee512c3104, 0xe4e28609e91fe24, 0x84bd8c61a85cf018, 0x4319c7f178c63b61]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x1, 0x0, 0x0, 0x0], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x1, 0x0, 0x0, 0x0], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x0, 0x0, 0x0, 0x4000000000000000], [0x0, 0x0, 0x0, 0x2000000000000000]),
            ([0xffffffffffffffec, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0xb31efbe0811a9302, 0x12ba04fa3f87b908, 0x1cffc3371ec069d3, 0x491d5c20436302b0]),
            ([0x13, 0x0, 0x0, 0x0], [0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0xea6bba8fe3a1813d, 0x7f626747bb6d25d2, 0x7d4b451c88ae7fcf, 0x23d9c0681ca0dc78]),
            ([0x0, 0x0, 0x0, 0x0], [0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0x0, 0x0, 0x0, 0x0]),
            ([0x1, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x1], [0x0, 0x0, 0x0, 0x1]),
            ([0x0, 0x0, 0x0, 0x6000000000000000], [0x13, 0x0, 0x0, 0x0], [0x10a, 0x0, 0x0, 0x2000000000000000]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0xe90cadf4ce204fb1, 0xab614c6d94d1974, 0x44c84dff7b1a8706, 0x20d1e23817cb5a5b]),
            ([0x0, 0x0, 0x0, 0x4000000000000000], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x99534a65f24fc59b, 0x2c579fd60a7c426e, 0x67c7f280a150f39f, 0x62cf53a5b99e639d], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x9ed17a6f04145462, 0xb57f231d38c711ca, 0x4c29007406fdeb2f, 0x2a9ccab3393e9b51]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x1, 0xfffffffffffffffe, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x1], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffed, 0x25, 0x0, 0x7fffffffffffffff]),
            ([0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xffffffffffffffff, 0x0, 0x0, 0x0], [0x7ffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff]),
            ([0x26, 0x0, 0x0, 0x0], [0x1, 0x0, 0x0, 0x0], [0x26, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffc7, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x0, 0x1, 0x0, 0x0], [0xffffffffffffffed, 0xffffffffffffffd9, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x1, 0x0, 0x0, 0x0], [0x2, 0x0, 0x0, 0x0], [0x2, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffff, 0x0, 0x0, 0x0], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffef, 0xfffffffffffffffd, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x4, 0x0, 0x0, 0x0]),
            ([0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0x34c24d2ffe81c369, 0x578bea7d09dd52d5, 0x2f03f629ec3f1433, 0x2a4ed43b5fd29257], [0xc5d43d0912db3c29, 0xf02796532f64661b, 0x5be57061242af3b, 0x2d3d1641aa0ac07e]),
            ([0x26, 0x0, 0x0, 0x0], [0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x69669cacd60e2c12, 0x386342da91da88b5, 0xb20905d16f704aab, 0x25a45335ff4d99db]),
            ([0xfffffffffffffff6, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0x26, 0x0, 0x0, 0x0], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x1, 0x0, 0x0, 0x0], [0xffffffffffffffda, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff]),
            ([0x11dd28f728961882, 0x72714304f48ff12, 0xc25ec630d42e780c, 0x218ce3f8bc631db0], [0x0, 0x1, 0x0, 0x0], [0xfae9d6ebf6b66833, 0x11dd28f728961886, 0x72714304f48ff12, 0x425ec630d42e780c]),
            ([0x0, 0x0, 0x0, 0x6000000000000000], [0x0, 0x0, 0x0, 0x0], [0x0, 0x0, 0x0, 0x0]),
            ([0x0, 0x0, 0x0, 0x6000000000000000], [0x0, 0x0, 0x0, 0x1], [0x0, 0x0, 0x4000000000000000, 0xe]),
            ([0xfffffffffffffff7, 0xffffffffffffffff, 0xffffffffffffffff, 0x3fffffffffffffff], [0xfe327107b0de3c09, 0xa0cbf5fa6bac56bd, 0x518f413f413b72e0, 0x5a9fcaa72239c202], [0xff193883d86f1dfb, 0x5065fafd35d62b5e, 0x28c7a09fa09db970, 0x6d4fe553911ce101]),
            ([0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff], [0x4ce1041f7ee56ceb, 0xed45fb05c07846f7, 0xe3003cc8e13f962c, 0x36e2a3dfbc9cfd4f], [0x663df7c102352617, 0x257409f47f0f7211, 0x39ff866e3d80d3a6, 0x123ab84086c60560]),
            ([0x0, 0x0, 0x0, 0x6000000000000000], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffed, 0x3fffffffffffffff, 0xe, 0x2000000000000000]),
            ([0x13, 0x0, 0x0, 0x0], [0xffffffffffffffff, 0xffffffffffffffff, 0x0, 0x0], [0xffffffffffffffed, 0xffffffffffffffff, 0x12, 0x0]),
        ];
        for (a, b, c) in cases {
            assert_eq!(mul(a, b), *c, "{a:x?} * {b:x?}");
        }
    }

    #[test]
    fn sqrt_both_branches_and_non_squares() {
        let (mut plain, mut twisted) = (0, 0);
        for i in 1..200u64 {
            let x = mul(&[i, i * 7, i ^ 0x55, i], &[0x1234_5678_9abc_def1, 3, 5, 7]);
            let s = mul(&x, &x);
            let r = sqrt(&s).expect("square");
            assert_eq!(mul(&r, &r), s);
            // Hangi dal kullanıldı: a^((p+3)/8)² = a mı, −a mı?
            let c = pow(&s, &E_SQRT);
            if mul(&c, &c) == s { plain += 1 } else { twisted += 1 }
            // 2 kare değildir → 2·x² de kare değildir.
            assert!(sqrt(&mul(&[2, 0, 0, 0], &s)).is_none());
        }
        assert!(plain > 0 && twisted > 0, "{plain} {twisted}");
        assert_eq!(sqrt(&ZERO), Some(ZERO));
    }

    #[test]
    fn representatives_are_low_and_bad_points_rejected() {
        let half = [0xffff_ffff_ffff_fff6, u64::MAX, u64::MAX, 0x3fff_ffff_ffff_ffff];
        assert!(is_low(&half) && is_low(&ZERO));
        assert!(!is_low(&add(&half, &ONE)) && !is_low(&neg(&ONE)));
        for _ in 0..30 {
            let (_, _, rep) = stealth_ephemeral().unwrap();
            let mut b = rep;
            b[31] &= 0x3f;
            assert!(is_low(&fe_from_bytes(&b)), "representative is the low root");
        }
        // u = 0 ve u = −A için temsilci yoktur (her biri tek başına reddedilmeli).
        assert_eq!(elligator_encode(&[0; 32], 0), None);
        assert_eq!(elligator_encode(&fe_to_bytes(&neg(&A)), 0), None);
        assert_eq!(elligator_encode(&fe_to_bytes(&neg(&A)), 1), None);
    }

    #[test]
    fn elligator_roundtrip_and_shared_secret() {
        for _ in 0..50 {
            let (sk, u, rep) = stealth_ephemeral().unwrap();
            assert_eq!(elligator_decode(&rep), u);
            // Kirli nokta ortak sırrı değiştirmez.
            let peer = [9u8; 32];
            let peer_pub = x25519_dalek::x25519(peer, x25519_dalek::X25519_BASEPOINT_BYTES);
            assert_eq!(x25519_dalek::x25519(*sk, peer_pub), x25519_dalek::x25519(peer, u));
        }
    }

    /// Temsilcilerin her bit konumu ~%50: kirli anahtarsız sürümde (yalnız asal alt grup) bu test
    /// de geçerdi; asıl tekdüzelik kanıtı Elligator teorisidir. Burada üst bitler de denetlenir.
    #[test]
    fn representatives_look_uniform() {
        let n = 2000;
        let mut ones = [0u32; 256];
        for _ in 0..n {
            let (_, _, rep) = stealth_ephemeral().unwrap();
            for (bit, cnt) in ones.iter_mut().enumerate() {
                *cnt += ((rep[bit / 8] >> (bit % 8)) & 1) as u32;
            }
        }
        for (bit, &c) in ones.iter().enumerate() {
            assert!((850..1150).contains(&c), "bit {bit}: {c}/{n}");
        }
    }

    #[test]
    fn kemeleon_roundtrip_real_ciphertexts() {
        use ml_kem::{Encapsulate, KeyExport, MlKem1024};
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed([3u8; 64].into());
        let ek = dk.encapsulation_key().clone();
        let _ = ek.to_bytes();
        for _ in 0..5 {
            let (ct, _) = ek.encapsulate();
            let enc = kemeleon_encode(&ct[..]).unwrap();
            assert_eq!(enc.len(), KEMELEON_LEN);
            assert_eq!(kemeleon_decode(&enc), ct[..].to_vec());
        }
        // Rastgele bayt da geçerli bir şifreli metne döner (çözücü asla reddetmez).
        assert_eq!(kemeleon_decode(&[0xa5; KEMELEON_LEN]).len(), MLKEM_CT_LEN);
    }

    /// Kemeleon çıktısının bayt dağılımı tekdüze (ki-kare); ham ML-KEM şifreli metni değil.
    #[test]
    fn kemeleon_hides_compression_bias() {
        use ml_kem::{Encapsulate, MlKem1024};
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed([4u8; 64].into());
        let ek = dk.encapsulation_key().clone();
        // Ham şifreli metindeki 11 bitlik değerler: bazıları 2, bazıları 1 ön görüntülü → belirgin sapma.
        let mut raw = vec![0u32; 2048];
        let mut enc_hist = [0u64; 256];
        let mut total = 0u64;
        for _ in 0..40 {
            let (ct, _) = ek.encapsulate();
            for v in unpack(&ct[..]).iter().take(1024) {
                raw[*v as usize] += 1;
            }
            let e = kemeleon_encode(&ct[..]).unwrap();
            for &b in &e[..KEMELEON_LEN - 1] {
                enc_hist[b as usize] += 1;
                total += 1;
            }
        }
        let chi = |h: &[u64], n: u64| {
            let e = n as f64 / h.len() as f64;
            h.iter().map(|&o| (o as f64 - e).powi(2) / e).sum::<f64>()
        };
        let raw64: Vec<u64> = raw.iter().map(|&x| x as u64).collect();
        // 2047 sd için %0.1 eşiği ≈ 2264; ham sıkıştırma bunun çok üstünde.
        assert!(chi(&raw64, 40 * 1024) > 3000.0, "raw ML-KEM ciphertext should be visibly biased");
        // 255 sd için %0.1 eşiği ≈ 330.
        assert!(chi(&enc_hist, total) < 400.0, "kemeleon output must look uniform");
    }

    /// Kemeleon'un asıl iddiası: Y mod qⁱ basamakları (xᵢ) Z_q üzerinde tekdüzedir. Ön görüntü
    /// rastgele seçilmezse (ör. hep ilki) bazı xᵢ değerleri hiç görünmez; bayt histogramı bunu
    /// göremez, çünkü rastgele qⁿ katı baytları zaten düzleştirir.
    #[test]
    fn kemeleon_digits_are_uniform_mod_q() {
        use ml_kem::{Encapsulate, MlKem1024};
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed([5u8; 64].into());
        let ek = dk.encapsulation_key().clone();
        let mut hist = vec![0u64; Q as usize];
        let mut total = 0u64;
        for _ in 0..100 {
            let (ct, _) = ek.encapsulate();
            let e = kemeleon_encode(&ct[..]).unwrap();
            let mut n = bytes_to_limbs(&e);
            for _ in 0..N_COEFF {
                hist[divmod_small(&mut n, Q) as usize] += 1;
                total += 1;
            }
        }
        let exp = total as f64 / Q as f64;
        let chi: f64 = hist.iter().map(|&o| (o as f64 - exp).powi(2) / exp).sum();
        // 3328 sd: ortalama 3328, std ≈ 81.6; eşik ortalama + 6 std.
        assert!(chi < 3328.0 + 6.0 * 81.6, "x_i not uniform mod q: chi² = {chi:.0}");
        assert!(hist.iter().all(|&c| c > 0), "some residue never appears");
    }

    #[test]
    fn uniform_below_and_rand_pool() {
        let mut pool = RandPool::new();
        // Tampon (8192 bayt = 2048 değer) birkaç kez yenilenir; değerler tekrar etmez.
        let vals: Vec<u32> = (0..5000).map(|_| pool.next_u32().unwrap()).collect();
        let mut sorted = vals.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert!(sorted.len() > 4990, "{}", sorted.len());
        for n in [1u32, 2, 3, 7, 104] {
            let mut h = vec![0u64; n as usize];
            for _ in 0..(n as usize * 400) {
                let v = uniform_below(n, &mut pool).unwrap();
                assert!(v < n);
                h[v as usize] += 1;
            }
            // Her kutu beklenen 400'ün makul aralığında (±6σ, σ ≈ 20).
            assert!(h.iter().all(|&c| (280..=520).contains(&c)), "n={n} {h:?}");
        }
    }

    /// Belirlenimli tampon: son 4 bayt boşa atılmaz; ret bölgesinin sınırı dahil edilmez.
    #[test]
    fn rand_pool_boundary_and_rejection_edge() {
        let mut buf = vec![0u8; 16];
        buf[12..].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let mut pool = RandPool { buf, pos: 12 };
        assert_eq!(pool.next_u32().unwrap(), 0xdead_beef);
        assert_eq!(pool.pos, 16);

        // zone değerinin kendisi reddedilmeli (kabul edilse sonuç 0 olur); bir sonraki değer kullanılır.
        for n in [3u32, 7, 1000] {
            let zone = u32::MAX - (u32::MAX % n);
            let mut buf = Vec::new();
            buf.extend_from_slice(&zone.to_le_bytes());
            buf.extend_from_slice(&(zone - 1).to_le_bytes());
            let mut pool = RandPool { buf, pos: 0 };
            assert_eq!(uniform_below(n, &mut pool).unwrap(), (zone - 1) % n, "n={n}");
        }
    }

    /// RFC 9380 Ek J.4 (curve25519_XMD:SHA-512_ELL2_NU_ ve _RO_) test vektörleri: u → Q.x.
    /// Kaynak: CFRG hash-to-curve deposu, poc/vectors. Değerler büyük-endian onaltılık.
    #[test]
    fn elligator_map_matches_rfc9380_vectors() {
        const V: &[(&str, &str)] = &[
        ("608d892b641f0328523802a6603427c26e55e6f27e71a91a478148d45b5093cd", "51125222da5e763d97f3c10fcc92ea6860b9ccbbd2eb1285728f566721c1e65b"),
        ("46f5b22494bfeaa7f232cc8d054be68561af50230234d7d1d63d1d9abeca8da5", "7d56d1e08cb0ccb92baf069c18c49bb5a0dcd927eff8dcf75ca921ef7f3e6eeb"),
        ("235fe40c443766ce7e18111c33862d66c3b33267efa50d50f9e8e5d252a40aaa", "3fbe66b9c9883d79e8407150e7c2a1c8680bee496c62fabe4619a72b3cabe90f"),
        ("001e92a544463bda9bd04ddbe3d6eed248f82de32f522669efc5ddce95f46f5b", "227e0bb89de700385d19ec40e857db6e6a3e634b1c32962f370d26f84ff19683"),
        ("1a68a1af9f663592291af987203393f707305c7bac9c8d63d6a729bdc553dc19", "3bcd651ee54d5f7b6013898aab251ee8ecc0688166fce6e9548d38472f6bd196"),
        ("005fe8a7b8fef0a16c105e6cadf5a6740b3365e18692a9c05bfbb4d97f645a6a", "36b4df0c864c64707cbf6cf36e9ee2c09a6cb93b28313c169be29561bb904f98"),
        ("1347edbec6a2b5d8c02e058819819bee177077c9d10a4ce165aab0fd0252261a", "3fa114783a505c0b2b2fbeef0102853c0b494e7757f2a089d0daae7ed9a0db2b"),
        ("49bed021c7a3748f09fa8cdfcac044089f7829d3531066ac9e74e0994e05bc7d", "16b3d86e056b7970fa00165f6f48d90b619ad618791661b7b5e1ec78be10eac1"),
        ("5c36525b663e63389d886105cee7ed712325d5a97e60e140aba7e2ce5ae851b6", "7ec29ddbf34539c40adfa98fcb39ec36368f47f30e8f888cc7e86f4d46e0c264"),
        ("6412b7485ba26d3d1b6c290a8e1435b2959f03721874939b21782df17323d160", "71de3dadfe268872326c35ac512164850860567aea0e7325e6b91a98f86533ad"),
        ("24c7b46c1c6d9a21d32f5707be1380ab82db1054fde82865d5c9e3d968f287b2", "5704069021f61e41779e2ba6b932268316d6d2a6f064f997a22fef16d1eaeaca"),
        ("5e123990f11bbb5586613ffabdb58d47f64bb5f2fa115f8ea8df0188e0c9e1b5", "7a94d45a198fb5daa381f45f2619ab279744efdd8bd8ed587fc5b65d6cea1df0"),
        ("5e8553eb00438a0bb1e7faa59dec6d8087f9c8011e5fb8ed9df31cb6c0d4ac19", "30506fb7a32136694abd61b6113770270debe593027a968a01f271e146e60c18"),
        ("20f481e85da7a3bf60ac0fb11ed1d0558fc6f941b3ac5469aa8b56ec883d6d7d", "02d606e2699b918ee36f2818f2bc5013e437e673c9f9b9cdc15fd0c5ee913970"),
        ("017d57fd257e9a78913999a23b52ca988157a81b09c5442501d07fed20869465", "38920e9b988d1ab7449c0fa9a6058192c0c797bb3d42ac345724341a1aa98745"),
        ];
        let le = |h: &str| -> [u8; 32] {
            let mut b: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect();
            b.reverse();
            b.try_into().unwrap()
        };
        for (u, qx) in V {
            assert_eq!(fe_to_bytes(&elligator_map(&fe_from_bytes(&le(u)))), le(qx), "u = {u}");
        }
        assert_eq!(V.len(), 15);
    }

    /// FIPS 203 §4.2.1 ile birebir: Compress_d(x) = ⌈(2^d / q)·x⌋ mod 2^d (yarım yukarı yuvarlanır),
    /// Decompress_d(y) = ⌈(q / 2^d)·y⌋. Kemeleon'un dayandığı özellikler tüm girdilerde:
    /// her sıkıştırılmış değerin en az bir ön görüntüsü var, ön görüntüler Z_q'yu bölüyor ve
    /// Compress(Decompress(y)) = y (gerçek ML-KEM şifreli metni bu değerlerden oluşur).
    #[test]
    fn compression_matches_fips203_exhaustively() {
        for d in [DU, DV] {
            let two_d = 1u64 << d;
            for x in 0..Q as u64 {
                let want = ((2 * two_d * x + Q as u64) / (2 * Q as u64)) % two_d; // ⌊(2^d·x)/q + 1/2⌋
                assert_eq!(compress(x as u32, d) as u64, want, "d={d} x={x}");
            }
            let mut total = 0;
            for y in 0..1 << d {
                let (lo, len) = preimages(y, d);
                let pre: Vec<u32> = (lo..lo + len).map(|x| x % Q).collect();
                total += len;
                assert!(!pre.is_empty(), "d={d} y={y} has no preimage");
                let dec = ((2 * Q as u64 * y as u64 + two_d) / (2 * two_d)) as u32;
                assert!(pre.contains(&dec), "Decompress({y}) not a preimage (d={d})");
                assert!(pre.iter().all(|&x| compress(x, d) == y));
            }
            assert_eq!(total, Q);
        }
    }
}
