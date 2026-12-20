//! Shamir sır paylaşımı (k-of-n) — GF(2⁸) üzerinde, AES indirgeme polinomu x⁸+x⁴+x³+x+1.
//!
//! Sırrın her baytı, sabit terimi o bayt olan ve diğer k−1 katsayısı rastgele seçilen bir
//! polinomun x = 1..n noktalarındaki değerlerine bölünür. Herhangi k parça Lagrange
//! interpolasyonuyla sırrı geri verir. **k−1 parça sır hakkında hiçbir bilgi vermez**: k−1
//! noktadan geçen polinom, sabit terimin 256 olası değerinin her biri için tam olarak bir tanedir
//! (bilgi-kuramsal güvenlik; işlem gücünden — kuantum dahil — bağımsız).
//!
//! Tüm alan işlemleri sabit sürelidir: tablo okuması ve gizli veriye bağlı dallanma yoktur.
use crate::error::{Error, Result};
use zeroize::Zeroizing;

/// GF(2⁸) çarpımı (sabit süre: 8 tur, maskeyle).
#[inline]
pub(crate) fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & (b & 1).wrapping_neg();
        let carry = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    p
}

/// Ters: a²⁵⁴ (a ≠ 0). Sabit üs, sabit süre.
pub(crate) fn gf_inv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    for _ in 0..8 {
        let bit = (e & 1).wrapping_neg();
        r = (gf_mul(r, base) & bit) | (r & !bit);
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

/// Lagrange taban çarpanı (0 noktasında): x_m / (x_m − x_j); GF(2⁸)'de çıkarma = XOR.
#[inline]
fn basis_factor(xj: u8, xm: u8) -> u8 {
    gf_mul(xm, gf_inv(xm ^ xj))
}

/// `secret`'i `n` parçaya böler; herhangi `k` parça yeter. Dönüş: (x, y) — x = 1..=n.
pub fn split(secret: &[u8], k: u8, n: u8) -> Result<Vec<(u8, Zeroizing<Vec<u8>>)>> {
    if k < 2 || n < k {
        return Err(Error::Format("Shamir: need 2 <= k <= n <= 255".into()));
    }
    let deg = (k - 1) as usize;
    // Her bayt için k−1 rastgele katsayı (tek seferde, OS rastgeleliğinden).
    let mut coeffs = Zeroizing::new(vec![0u8; secret.len() * deg]);
    crate::crypto::random_bytes(&mut coeffs)?;
    let mut shares: Vec<(u8, Zeroizing<Vec<u8>>)> =
        (1..=n).map(|x| (x, Zeroizing::new(vec![0u8; secret.len()]))).collect();
    for (i, &s) in secret.iter().enumerate() {
        let a = &coeffs[i * deg..(i + 1) * deg];
        for (x, y) in shares.iter_mut() {
            // Horner: f(x) = (((a_{k-1}·x + a_{k-2})·x + …)·x + a_1)·x + s
            let mut acc = 0u8;
            for &c in a.iter().rev() {
                acc = gf_mul(acc, *x) ^ c;
            }
            y[i] = gf_mul(acc, *x) ^ s;
        }
    }
    Ok(shares)
}

/// Parçalardan sırrı geri kurar (tam olarak eşik kadar parça verilmelidir; fazlası yok sayılmaz,
/// çağıran ilk k'yı seçer). x'ler farklı ve sıfırdan farklı, uzunluklar eşit olmalıdır.
pub fn combine(shares: &[(u8, &[u8])]) -> Result<Zeroizing<Vec<u8>>> {
    combine_core(shares).map_err(|m| Error::Format(format!("Shamir: {m}")))
}

/// [`combine`]'ın çekirdeği (Kani bunu doğrular).
fn combine_core(shares: &[(u8, &[u8])]) -> core::result::Result<Zeroizing<Vec<u8>>, &'static str> {
    let first = shares.first().ok_or("no shares")?;
    let len = first.1.len();
    for (i, (x, y)) in shares.iter().enumerate() {
        if *x == 0 || y.len() != len {
            return Err("malformed share");
        }
        if shares[..i].iter().any(|(x2, _)| x2 == x) {
            return Err("duplicate share");
        }
    }
    // Lagrange tabanı 0 noktasında: l_j = Π_{m≠j} x_m / (x_m − x_j)  (GF(2⁸)'de çıkarma = XOR).
    let basis: Zeroizing<Vec<u8>> = Zeroizing::new(
        shares
            .iter()
            .enumerate()
            .map(|(j, (xj, _))| {
                shares
                    .iter()
                    .enumerate()
                    .filter(|(m, _)| *m != j)
                    .fold(1u8, |acc, (_, (xm, _))| gf_mul(acc, basis_factor(*xj, *xm)))
            })
            .collect(),
    );
    let mut out = Zeroizing::new(vec![0u8; len]);
    for ((_, y), &l) in shares.iter().zip(basis.iter()) {
        mul_add(&mut out, y, l);
    }
    Ok(out)
}

/// `out[i] ^= y[i]·l` — 8 baytı bir u64'te işler (SWAR). Gizli `y` yalnızca and, xor, sabit
/// kaydırma ve sabitle çarpmadan geçer; `l` (Lagrange katsayısı) x'lerden gelir, gizli değildir.
/// Derleyicinin `gf_mul`'dan ürettiği SIMD karşılaştırma (`pcmpgtb`) yolu bazı işlemcilerde
/// veriye bağlı süre gösterdiği için bu döngü bilerek skalerdir.
fn mul_add(out: &mut [u8], y: &[u8], l: u8) {
    #[inline(always)]
    fn mul8(mut v: u64, l: u8) -> u64 {
        const LO7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
        const ONE: u64 = 0x0101_0101_0101_0101;
        let mut p = 0u64;
        for i in 0..8 {
            p ^= v & 0u64.wrapping_sub(u64::from((l >> i) & 1));
            // Her baytı x ile çarp: sola kaydır, taşan bitler için 0x1b ekle (bayt sınırını aşmaz).
            v = ((v & LO7) << 1) ^ (((v >> 7) & ONE) * 0x1b);
        }
        p
    }
    let (ob, ot) = out.as_chunks_mut::<8>();
    let (yb, yt) = y.as_chunks::<8>();
    for (o, c) in ob.iter_mut().zip(yb) {
        *o = (u64::from_le_bytes(*o) ^ mul8(u64::from_le_bytes(*c), l)).to_le_bytes();
    }
    let mut buf = Zeroizing::new([0u8; 8]);
    buf[..yt.len()].copy_from_slice(yt);
    let r = Zeroizing::new(mul8(u64::from_le_bytes(*buf), l).to_le_bytes());
    for (o, &b) in ot.iter_mut().zip(r.iter()) {
        *o ^= b;
    }
}

#[cfg(test)]
mod tests {
    /// Kani kanıtının sınırsız karşılığı: tüm x1 ≠ x2 çiftleri ve örnek s, c için geri kazanım.
    #[test]
    fn two_share_recovery_exhaustive_points() {
        for x1 in 1..=255u8 {
            for x2 in 1..=255u8 {
                if x1 == x2 {
                    continue;
                }
                let (l1, l2) = (basis_factor(x1, x2), basis_factor(x2, x1));
                assert_eq!(l1 ^ l2, 1);
                for (s, c) in [(0u8, 0u8), (0x53, 0xca), (0xff, 0x01), (x1, x2)] {
                    let (y1, y2) = (gf_mul(c, x1) ^ s, gf_mul(c, x2) ^ s);
                    assert_eq!(gf_mul(y1, l1) ^ gf_mul(y2, l2), s);
                }
            }
        }
    }

    use super::*;

    #[test]
    fn swar_mul_add_matches_gf_mul() {
        let y: Vec<u8> = (0..=255u8).chain(0..=20).collect();
        for l in 0..=255u8 {
            for n in [0usize, 1, 7, 8, 9, 16, 33, y.len()] {
                let mut out: Vec<u8> = (0..n).map(|i| (i * 31) as u8).collect();
                let want: Vec<u8> = out.iter().zip(&y).map(|(o, &b)| o ^ gf_mul(b, l)).collect();
                mul_add(&mut out, &y[..n], l);
                assert_eq!(out, want, "l={l} n={n}");
            }
        }
    }

    #[test]
    fn split_parameter_bounds() {
        for (k, n, ok) in [(0u8, 3u8, false), (1, 3, false), (2, 1, false), (3, 2, false), (2, 2, true), (2, 3, true), (5, 5, true), (255, 255, true)] {
            let r = split(b"secret", k, n);
            assert_eq!(r.is_ok(), ok, "k={k} n={n}");
            if let Ok(sh) = r {
                assert_eq!(sh.len(), n as usize);
                let pick: Vec<(u8, &[u8])> = sh.iter().take(k as usize).map(|(x, y)| (*x, &y[..])).collect();
                assert_eq!(&combine(&pick).unwrap()[..], b"secret", "k={k} n={n}");
            }
        }
    }

    #[test]
    fn combine_rejects_each_malformed_share_alone() {
        let sh = split(b"abc", 2, 3).unwrap();
        let (a, b) = ((sh[0].0, &sh[0].1[..]), (sh[1].0, &sh[1].1[..]));
        assert!(combine(&[a, b]).is_ok());
        assert!(combine(&[a, (0, b.1)]).is_err(), "x = 0 with the right length");
        assert!(combine(&[a, (b.0, &b.1[..2])]).is_err(), "wrong length with a valid x");
        assert!(combine(&[a, a]).is_err(), "duplicate");
        assert!(combine(&[]).is_err());
    }

    #[test]
    fn field_axioms() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse of {a}");
            assert_eq!(gf_mul(a, 1), a);
        }
        // 0x53 · 0xCA = 1 (FIPS-197 örneği)
        assert_eq!(gf_mul(0x53, 0xca), 0x01);
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
    }

    #[test]
    fn any_k_shares_recover_fewer_do_not() {
        let secret: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let shares = split(&secret, 3, 5).unwrap();
        let pick = |idx: &[usize]| -> Vec<(u8, &[u8])> { idx.iter().map(|&i| (shares[i].0, &shares[i].1[..])).collect() };
        for set in [[0, 1, 2], [0, 2, 4], [4, 3, 1], [1, 3, 4]] {
            assert_eq!(&combine(&pick(&set)).unwrap()[..], &secret[..]);
        }
        assert_ne!(&combine(&pick(&[0, 1])).unwrap()[..], &secret[..]);
        assert!(combine(&pick(&[0, 0, 1])).is_err());
    }

    /// Lagrange ile (x_i, y_i) noktalarından geçen polinomun `x`'teki değeri.
    fn eval_at(points: &[(u8, u8)], x: u8) -> u8 {
        points.iter().enumerate().fold(0u8, |sum, (j, &(xj, yj))| {
            let l = points.iter().enumerate().filter(|(m, _)| *m != j).fold(1u8, |acc, (_, &(xm, _))| {
                gf_mul(acc, gf_mul(xm ^ x, gf_inv(xm ^ xj)))
            });
            sum ^ gf_mul(yj, l)
        })
    }

    /// k−1 parça sırrı belirlemez: 3'ten 2 parça, 256 olası sırrın **her biriyle** tutarlıdır ve
    /// her aday sır, üçüncü parçanın farklı bir değerine karşılık gelir (birebir eşleme). Yani
    /// 2 parçayı bilen biri için her sır eşit olasılıklıdır.
    #[test]
    fn threshold_minus_one_reveals_nothing() {
        let shares = split(&[0x42], 3, 5).unwrap();
        let (x1, y1) = (shares[0].0, shares[0].1[0]);
        let (x2, y2) = (shares[1].0, shares[1].1[0]);
        let x3 = shares[2].0;
        let mut third = [false; 256];
        for cand in 0..=255u8 {
            let y3 = eval_at(&[(0, cand), (x1, y1), (x2, y2)], x3);
            assert!(!third[y3 as usize], "two secrets map to the same third share");
            third[y3 as usize] = true;
            // Adaydan ve iki parçadan geçen polinom gerçekten adayı geri verir.
            assert_eq!(eval_at(&[(x1, y1), (x2, y2), (x3, y3)], 0), cand);
        }
        assert_eq!(eval_at(&[(x1, y1), (x2, y2), (x3, shares[2].1[0])], 0), 0x42);
    }
}

/// Kani kanıtları (`cargo kani`): **tüm** girdiler için, örnek değil.
#[cfg(kani)]
mod verification {
    use super::*;

    /// Her sıfırdan farklı eleman için a · a⁻¹ = 1.
    #[kani::proof]
    #[kani::unwind(9)]
    fn gf_inverse_is_correct() {
        let a: u8 = kani::any();
        kani::assume(a != 0);
        assert_eq!(gf_mul(a, gf_inv(a)), 1);
    }

    /// Çarpım değişmeli ve toplamaya (XOR) dağılır: GF(2⁸) bir cisimdir.
    #[kani::proof]
    #[kani::unwind(9)]
    fn gf_mul_is_a_field_product() {
        let (a, b, c): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
        assert_eq!(gf_mul(a, b), gf_mul(b, a));
        assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
        assert_eq!(gf_mul(a, 1), a);
    }

    /// 2-of-n doğruluk, iki adımda. Paylar y_i = c·x_i ⊕ s olduğundan (dağılma yukarıda
    /// kanıtlı) birleştirme y1·l1 ⊕ y2·l2 = s·(l1 ⊕ l2) ⊕ c·(x1·l1 ⊕ x2·l2) olur. Burada her iki
    /// farklı, sıfırdan farklı x için `combine`'ın kullandığı çarpanların l1 ⊕ l2 = 1 ve
    /// x1·l1 = x2·l2 sağladığı kanıtlanır; yani sonuç her s ve c için tam olarak s'dir.
    #[kani::proof]
    #[kani::unwind(9)]
    fn two_shares_recover_the_secret() {
        let (x1, x2): (u8, u8) = (kani::any(), kani::any());
        kani::assume(x1 != 0 && x2 != 0 && x1 != x2);
        let (l1, l2) = (basis_factor(x1, x2), basis_factor(x2, x1));
        assert_eq!(l1 ^ l2, 1);
        assert_eq!(gf_mul(x1, l1), gf_mul(x2, l2));
    }

    /// Mükemmel gizlilik (2-of-n): tek bir pay, sırrın **her** değeriyle tutarlıdır — her (pay,
    /// aday sır) çifti için o payı üreten bir katsayı vardır. Pay, sır hakkında bilgi taşımaz.
    #[kani::proof]
    #[kani::unwind(9)]
    fn one_share_reveals_nothing() {
        let (x, y, candidate): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
        kani::assume(x != 0);
        let c = gf_mul(y ^ candidate, gf_inv(x));
        assert_eq!(gf_mul(c, x) ^ candidate, y);
    }
}
