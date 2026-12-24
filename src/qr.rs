//! Küçük QR kodlayıcı (ISO/IEC 18004): bayt modu, hata düzeltme seviyesi **M**, sürüm 1–6
//! (en çok 106 bayt). Parmak izini telefonla karşılaştırmak için terminale çizilir; bağımlılık yok.
//!
//! Adımlar: veri bitleri → Reed–Solomon (GF(2^8), 0x11D) blokları → iç içe dizme → sabit desenler
//! (bulucu, zamanlama, hizalama) → zikzak yerleşim → 8 maskeden ceza puanı en düşük olanı →
//! biçim bilgisi (BCH(15,5)).
use crate::error::{Error, Result};

/// Sürüm 1..=6 için M seviyesinde blok başına RS bayt sayısı ve blok sayısı.
const ECC_PER_BLOCK: [usize; 6] = [10, 16, 26, 18, 24, 16];
const BLOCKS: [usize; 6] = [1, 1, 1, 2, 2, 4];

/// Kare QR matrisi; `true` = koyu modül.
pub struct Qr {
    pub size: usize,
    modules: Vec<bool>,
    function: Vec<bool>,
}

fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u16 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        z ^= ((y as u16 >> i) & 1) * x as u16;
    }
    z as u8
}

fn rs_divisor(n: usize) -> Vec<u8> {
    let mut d = vec![0u8; n];
    d[n - 1] = 1;
    let mut root = 1u8;
    for _ in 0..n {
        for j in 0..n {
            d[j] = gf_mul(d[j], root);
            if j + 1 < n {
                d[j] ^= d[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    d
}

fn rs_remainder(data: &[u8], div: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; div.len()];
    for &b in data {
        let f = b ^ r[0];
        r.remove(0);
        r.push(0);
        for (ri, &di) in r.iter_mut().zip(div) {
            *ri ^= gf_mul(di, f);
        }
    }
    r
}

/// Sürümdeki veri+RS modülü sayısı (bit).
fn raw_modules(v: usize) -> usize {
    // Hizalama deseni (sürüm ≥ 2, bu aralıkta tek tane) 25 modül kaplar.
    (16 * v + 128) * v + 64 - if v >= 2 { 25 } else { 0 }
}

fn data_capacity(v: usize) -> usize {
    raw_modules(v) / 8 - BLOCKS[v - 1] * ECC_PER_BLOCK[v - 1]
}

/// ISO 18004 Tablo 10 formülleri.
#[allow(clippy::manual_is_multiple_of)]
fn mask_bit(m: u8, x: usize, y: usize) -> bool {
    match m {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (x / 3 + y / 2) % 2 == 0,
        5 => x * y % 2 + x * y % 3 == 0,
        6 => (x * y + x * y % 3) % 2 == 0,
        _ => (x + y + x * y % 3) % 2 == 0,
    }
}

impl Qr {
    /// En küçük uygun sürümle kodlar; maskeyi ceza puanına göre seçer.
    pub fn encode(data: &[u8]) -> Result<Self> {
        Self::encode_with(data, None)
    }

    /// `mask` verilirse o maske kullanılır (test için).
    pub fn encode_with(data: &[u8], mask: Option<u8>) -> Result<Self> {
        let v = (1..=6)
            .find(|&v| data.len() + 2 <= data_capacity(v))
            .ok_or_else(|| Error::Format("Too much data for the built-in QR encoder".into()))?;
        let codewords = Self::codewords(data, v);
        let size = 17 + 4 * v;
        let mut q = Qr { size, modules: vec![false; size * size], function: vec![false; size * size] };
        q.draw_function_patterns(v);
        q.draw_codewords(&codewords);
        let m = match mask {
            Some(m) => m & 7,
            None => (0..8u8)
                .min_by_key(|&m| {
                    q.apply_mask(m);
                    q.draw_format(m);
                    let p = q.penalty();
                    q.apply_mask(m);
                    p
                })
                .unwrap_or(0),
        };
        q.apply_mask(m);
        q.draw_format(m);
        Ok(q)
    }

    fn codewords(data: &[u8], v: usize) -> Vec<u8> {
        let cap = data_capacity(v);
        // Kip (4 bit: 0100) || uzunluk (8 bit) || veri || bitiş (4 bit: 0000), sonra dolgu baytları.
        let mut bytes = vec![0x40u8];
        for b in std::iter::once(data.len() as u8).chain(data.iter().copied()) {
            *bytes.last_mut().expect("not empty") |= b >> 4;
            bytes.push(b << 4);
        }
        bytes.extend([0xECu8, 0x11].iter().cycle().take(cap - bytes.len()));
        // Bloklara böl (bu sürümlerde hepsi eşit boyda), her bloğa RS ekle, iç içe diz.
        let len = cap / BLOCKS[v - 1];
        let div = rs_divisor(ECC_PER_BLOCK[v - 1]);
        let blocks: Vec<&[u8]> = bytes.chunks(len).collect();
        let eccs: Vec<Vec<u8>> = blocks.iter().map(|d| rs_remainder(d, &div)).collect();
        let data_part = (0..len).flat_map(|i| blocks.iter().map(move |d| d[i]));
        let ecc_part = (0..div.len()).flat_map(|i| eccs.iter().map(move |e| e[i]));
        data_part.chain(ecc_part).collect()
    }

    fn set_fn(&mut self, x: usize, y: usize, dark: bool) {
        let i = y * self.size + x;
        self.modules[i] = dark;
        self.function[i] = true;
    }

    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    fn draw_function_patterns(&mut self, v: usize) {
        let s = self.size;
        for i in 0..s {
            self.set_fn(6, i, i % 2 == 0);
            self.set_fn(i, 6, i % 2 == 0);
        }
        for (cx, cy) in [(3, 3), (s - 4, 3), (3, s - 4)] {
            for y in 0..s {
                for x in 0..s {
                    let d = x.abs_diff(cx).max(y.abs_diff(cy));
                    if d <= 4 {
                        self.set_fn(x, y, d != 2 && d != 4);
                    }
                }
            }
        }
        if v >= 2 {
            let c = s - 7;
            for y in c - 2..=c + 2 {
                for x in c - 2..=c + 2 {
                    self.set_fn(x, y, x.abs_diff(c).max(y.abs_diff(c)) != 1);
                }
            }
        }
        self.draw_format(0); // alanı ayır; sonra gerçek maskeyle yazılır
    }

    fn draw_format(&mut self, mask: u8) {
        let data = mask as u32; // üst iki bit: hata düzeltme seviyesi M = 00
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let b = |i: usize| (bits >> i) & 1 == 1;
        let s = self.size;
        for i in 0..=5 {
            self.set_fn(8, i, b(i));
        }
        self.set_fn(8, 7, b(6));
        self.set_fn(8, 8, b(7));
        self.set_fn(7, 8, b(8));
        for i in 9..15 {
            self.set_fn(14 - i, 8, b(i));
        }
        for i in 0..8 {
            self.set_fn(s - 1 - i, 8, b(i));
        }
        for i in 8..15 {
            self.set_fn(8, s - 15 + i, b(i));
        }
        self.set_fn(8, s - 8, true);
    }

    fn draw_codewords(&mut self, data: &[u8]) {
        let s = self.size as i32;
        let total = data.len() * 8;
        let mut i = 0usize;
        let mut right = s - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            let upward = ((right + 1) & 2) == 0;
            for vert in 0..s {
                for j in 0..2 {
                    let x = (right - j) as usize;
                    let y = if upward { s - 1 - vert } else { vert } as usize;
                    let idx = y * self.size + x;
                    if !self.function[idx] && i < total {
                        self.modules[idx] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1;
                        i += 1;
                    }
                }
            }
            right -= 2;
        }
    }

    fn apply_mask(&mut self, m: u8) {
        for y in 0..self.size {
            for x in 0..self.size {
                let i = y * self.size + x;
                if !self.function[i] && mask_bit(m, x, y) {
                    self.modules[i] = !self.modules[i];
                }
            }
        }
    }

    /// ISO 18004 ceza puanı (N1..N4); yalnızca maske seçimi için.
    fn penalty(&self) -> u32 {
        let s = self.size;
        let mut p = 0u32;
        let line = |get: &dyn Fn(usize) -> bool, p: &mut u32| {
            let mut run = 1;
            for i in 1..s {
                run = if get(i) == get(i - 1) { run + 1 } else { 1 };
                *p += match run {
                    ..5 => 0,
                    5 => 3,
                    _ => 1,
                };
            }
            const PAT: [bool; 11] = [true, false, true, true, true, false, true, false, false, false, false];
            for st in 0..s.saturating_sub(10) {
                let fwd = (0..11).all(|k| get(st + k) == PAT[k]);
                let rev = (0..11).all(|k| get(st + k) == PAT[10 - k]);
                *p += 40 * (fwd as u32 + rev as u32);
            }
        };
        for y in 0..s {
            line(&|x| self.get(x, y), &mut p);
        }
        for x in 0..s {
            line(&|y| self.get(x, y), &mut p);
        }
        for y in 0..s - 1 {
            for x in 0..s - 1 {
                let c = self.get(x, y);
                if c == self.get(x + 1, y) && c == self.get(x, y + 1) && c == self.get(x + 1, y + 1) {
                    p += 3;
                }
            }
        }
        let dark = self.modules.iter().filter(|&&d| d).count() as i64;
        let total = (s * s) as i64;
        p += 10 * ((dark * 20 - total * 10).unsigned_abs() as u32 / total as u32);
        p
    }

    /// Terminal çizimi: yarım bloklarla (iki satır bir karakter), 4 modül sessiz bölge.
    /// Açık modüller dolu çizilir (koyu arka planlı terminalde telefon doğru okur).
    pub fn to_terminal(&self) -> String {
        let q = 4i32;
        let n = self.size as i32 + 2 * q;
        let light = |x: i32, y: i32| {
            let (mx, my) = (x - q, y - q);
            !(0..self.size as i32).contains(&mx)
                || !(0..self.size as i32).contains(&my)
                || !self.get(mx as usize, my as usize)
        };
        let mut out = String::new();
        for y in (0..n).step_by(2) {
            for x in 0..n {
                let top = light(x, y);
                let bot = light(x, y + 1); // `n` tektir: son satırın altı karenin dışı, yani açık
                out.push(match (top, bot) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
            }
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacities_match_the_standard() {
        // ISO 18004 Tablo 7, seviye M, veri kod sözcüğü sayısı.
        let want = [16, 28, 44, 64, 86, 108];
        for v in 1..=6 {
            assert_eq!(data_capacity(v), want[v - 1], "v{v}");
        }
    }

    #[test]
    fn rs_matches_known_vector() {
        // Standardın Ek I örneği ("01234567", 1-M): veri ve beklenen 10 RS baytı.
        let data = [0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11];
        let ecc = rs_remainder(&data, &rs_divisor(10));
        assert_eq!(ecc, [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]);
    }

    fn digest(qrs: &[Qr]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for q in qrs {
            h.update(q.modules.iter().map(|&d| d as u8).collect::<Vec<_>>());
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Her sürüm × her maske, tam dolu ve dolgulu veriyle: bütün modüller iki bağımsız kodlayıcının
    /// (Python `qrcodegen` ve `qrcode`) ürettiğiyle aynıdır; tek modül değişse özet değişir.
    #[test]
    fn every_version_and_mask_matches_an_independent_encoder() {
        let mut all = Vec::new();
        for (v, n) in [14usize, 26, 42, 62, 84, 106].into_iter().enumerate() {
            let data: Vec<u8> = (0..n).map(|i| (i * 73 + (v + 1) * 11 + 5) as u8).collect();
            all.extend((0..8).map(|m| Qr::encode_with(&data, Some(m)).unwrap()));
            all.push(Qr::encode_with(&data[..n - 3], Some(0)).unwrap());
        }
        assert_eq!(digest(&all), "90fef91a7e62bbb5ee19ea8c14e62d3497633f0e78c2a9922319663fa3981a02");
        // Maske seçimi dahil.
        let fp = Qr::encode(b"ABCD-EF01-2345-6789-ABCD-EF01-2345-6789").unwrap();
        assert_eq!(digest(&[fp]), "d2157fe9798a89e7db04834a099b1ebe441cf6f8ef1cec58ce4dd5e6cedef279");
    }

    /// Ceza puanları Python `qrcode` paketininkilerle (`util.lost_point`) aynıdır; en düşüğü seçilir.
    #[test]
    fn penalties_match_an_independent_encoder() {
        let want = [
            [364, 404, 311, 571, 421, 433, 509, 599],
            [487, 588, 463, 565, 655, 609, 532, 595],
            [738, 732, 537, 697, 557, 632, 578, 674],
            [802, 895, 734, 904, 807, 763, 863, 779],
            [1128, 915, 1144, 1047, 1010, 1117, 980, 1088],
            [1272, 1209, 1286, 1234, 1138, 1225, 1181, 1418],
        ];
        for ((v, n), want) in [14usize, 26, 42, 62, 84, 106].into_iter().enumerate().zip(want) {
            let data: Vec<u8> = (0..n).map(|i| (i * 73 + (v + 1) * 11 + 5) as u8).collect();
            let with = |m| Qr::encode_with(&data, Some(m)).unwrap();
            assert_eq!([0, 1, 2, 3, 4, 5, 6, 7].map(|m| with(m).penalty()), want, "v{}", v + 1);
            let best = (0..8).min_by_key(|&m| want[m as usize]).unwrap();
            assert!(Qr::encode(&data).unwrap().modules == with(best).modules, "v{}", v + 1);
        }
        // Koyu oranı %50'den uzak kareler: tümü koyu, tümü açık, dörtte üçü koyu sütunlar.
        let draw = |f: fn(usize) -> bool| Qr { size: 21, modules: (0..441).map(|i| f(i % 21)).collect(), function: vec![] };
        assert_eq!([|_| true, |_| false, |x| x % 4 != 3].map(|f| draw(f).penalty()), [2098, 2098, 1049]);
    }

    /// Terminal çizimi geri okununca kare aynen, çevresinde 4 modül açık kenarla çıkar.
    #[test]
    fn terminal_drawing_reads_back() {
        for n in [14usize, 39, 106] {
            let q = Qr::encode(&vec![b'k'; n]).unwrap();
            let side = q.size + 8;
            let mut rows: Vec<Vec<bool>> = Vec::new(); // true: açık
            for line in q.to_terminal().lines() {
                let halves = |c| match c {
                    '█' => (true, true),
                    '▀' => (true, false),
                    '▄' => (false, true),
                    ' ' => (false, false),
                    c => panic!("{c:?}"),
                };
                let (top, bottom): (Vec<_>, Vec<_>) = line.chars().map(halves).unzip();
                assert_eq!(top.len(), side);
                rows.extend([top, bottom]);
            }
            // Kenar tektir: son satırın alt yarısı fazladandır ve açıktır.
            assert_eq!(rows.len(), side + 1);
            for (y, row) in rows.iter().enumerate() {
                for (x, &light) in row.iter().enumerate() {
                    let inside = (4..side - 4).contains(&x) && (4..side - 4).contains(&y);
                    assert_eq!(light, !(inside && q.get(x - 4, y - 4)), "({x}, {y})");
                }
            }
        }
    }

    #[test]
    fn fingerprint_fits_and_renders() {
        let fp = b"ABCD-EF01-2345-6789-ABCD-EF01-2345-6789";
        let q = Qr::encode(fp).unwrap();
        assert_eq!(q.size, 29); // sürüm 3
        // Bulucu desenin köşesi koyu, ayıracı açık.
        assert!(q.get(0, 0) && !q.get(7, 0) && q.get(6, 6));
        assert!(Qr::encode(&[0u8; 107]).is_err());
    }
}

