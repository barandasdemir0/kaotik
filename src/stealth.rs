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

/// Kirli (tüm gruptan) geçici X25519 anahtarı: `(gizli skaler baytları, u, temsilci)`.
/// Gizli kısım `x25519_dalek::x25519` ile olağan biçimde kullanılır (sıkıştırma aynıdır).
/// (gizli skaler, u-koordinatı, temsilci)
pub(crate) type Ephemeral = (zeroize::Zeroizing<[u8; 32]>, [u8; 32], [u8; 32]);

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
/// ⌈1280·log₂q + 135⌉ bit → bayt.
pub(crate) const KEMELEON_LEN: usize = 1889;
const LIMBS: usize = KEMELEON_LEN.div_ceil(4);

fn compress(x: u32, d: u32) -> u32 {
    (((x << (d + 1)) + Q) / (2 * Q)) & ((1 << d) - 1)
}

/// Her sıkıştırılmış değer için ön görüntü listesi.
fn preimages(d: u32) -> &'static [Vec<u16>] {
    use std::sync::OnceLock;
    static T11: OnceLock<Vec<Vec<u16>>> = OnceLock::new();
    static T5: OnceLock<Vec<Vec<u16>>> = OnceLock::new();
    let cell = if d == DU { &T11 } else { &T5 };
    cell.get_or_init(|| {
        let mut t = vec![Vec::new(); 1 << d];
        for x in 0..Q {
            t[compress(x, d) as usize].push(x as u16);
        }
        t
    })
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

/// n = n·m + a; taşma olursa `false`.
fn mul_add_small(n: &mut [u32], m: u32, a: u32) -> bool {
    let mut c = a as u64;
    for limb in n.iter_mut() {
        let s = *limb as u64 * m as u64 + c;
        *limb = s as u32;
        c = s >> 32;
    }
    c == 0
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
    padded.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().expect("4"))).collect()
}

/// ML-KEM-1024 şifreli metnini tekdüze 1889 bayta çevirir.
pub(crate) fn kemeleon_encode(ct: &[u8]) -> Result<Vec<u8>> {
    debug_assert_eq!(ct.len(), MLKEM_CT_LEN);
    let comp = unpack(ct);
    let mut pool = RandPool::new();
    let mut xs = Vec::with_capacity(N_COEFF);
    for (i, &c) in comp.iter().enumerate() {
        let t = &preimages(if i < 1024 { DU } else { DV })[c as usize];
        xs.push(t[uniform_below(t.len() as u32, &mut pool)? as usize] as u32);
    }
    loop {
        // X tekdüze 15112 bit; Q = ⌊X / qⁿ⌋; Y = Q·qⁿ + Σ xᵢ qⁱ.
        let mut x = vec![0u8; KEMELEON_LEN];
        random_bytes(&mut x)?;
        let mut n = bytes_to_limbs(&x);
        for _ in 0..N_COEFF {
            divmod_small(&mut n, Q);
        }
        let mut ok = true;
        for &xi in xs.iter().rev() {
            ok &= mul_add_small(&mut n, Q, xi);
        }
        if let (true, Some(out)) = (ok, limbs_to_bytes(&n)) {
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
        assert!(chi(&enc_hist, total) < 330.0, "kemeleon output must look uniform");
    }

    /// RFC 9380 Ek J.7 (curve25519_XMD:SHA-512_ELL2_NU_ ve _RO_) test vektörleri: u → Q.x.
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
            let t = preimages(d);
            assert_eq!(t.len(), two_d as usize);
            assert_eq!(t.iter().map(Vec::len).sum::<usize>(), Q as usize);
            for (y, pre) in t.iter().enumerate() {
                assert!(!pre.is_empty(), "d={d} y={y} has no preimage");
                let dec = ((2 * Q as u64 * y as u64 + two_d) / (2 * two_d)) as u32;
                assert!(pre.contains(&(dec as u16)), "Decompress({y}) not a preimage (d={d})");
                assert!(pre.iter().all(|&x| compress(x as u32, d) == y as u32));
            }
        }
    }
}
