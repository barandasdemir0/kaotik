//! Hedeflerin ortak araçları: fuzz verisinden komut okuma ve geçerli bir dosyayı yapısal bozma.
#![allow(dead_code)]

/// Kuralları geçen sabit parolalar.
pub const PW: &str = "vT7#qL2x!Rm9zK4w";
pub const PW2: &str = "hB3@wN8c?Yp5jD6s";

/// Fuzz verisini sırayla tüketir; bitince sıfır döner.
pub struct Src<'a>(pub &'a [u8]);

impl<'a> Src<'a> {
    pub fn u8(&mut self) -> u8 {
        let Some((&b, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        b
    }
    pub fn u16(&mut self) -> usize {
        usize::from(self.u8()) << 8 | usize::from(self.u8())
    }
    pub fn u24(&mut self) -> usize {
        self.u16() << 8 | usize::from(self.u8())
    }
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n.min(self.0.len()));
        self.0 = b;
        a
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Geçerli `good` dosyasına en çok 8 bozma uygular (bit, bayt, kesme, ekleme, silme, kopyalama).
pub fn mutate(good: &[u8], s: &mut Src) -> Vec<u8> {
    let mut v = good.to_vec();
    for _ in 0..8 {
        if s.is_empty() || v.is_empty() {
            break;
        }
        let op = s.u8();
        // Konumların yarısı baştan, yarısı sondan ölçülür: başlık ve kuyruk alanları sık vurulsun.
        let raw = if op & 0x80 != 0 { s.u16() } else { s.u24() };
        let at = if op & 0x40 != 0 { v.len() - 1 - raw % v.len() } else { raw % v.len() };
        match op & 7 {
            0 | 1 => v[at] ^= 1 << (s.u8() & 7),
            2 => v[at] = s.u8(),
            3 => v.truncate(at),
            4 => {
                let n = usize::from(s.u8());
                let b = s.take(n).to_vec();
                v.splice(at..at, b);
            }
            5 => {
                let end = (at + 1 + s.u16()).min(v.len());
                v.drain(at..end);
            }
            6 => {
                let n = usize::from(s.u8()).min(v.len() - at);
                let b = s.take(n);
                v[at..at + b.len()].copy_from_slice(b);
            }
            _ => {
                let from = s.u24() % v.len();
                let n = (1 + s.u16()).min(v.len() - from).min(v.len() - at);
                v.copy_within(from..from + n, at);
            }
        }
    }
    v
}
