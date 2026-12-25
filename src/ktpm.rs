//! TPM'e mühürlü anahtar dosyasının (`KTPM`) ayrıştırılması; TPM'e dokunmaz (biçim: FORMAT.md §6b).
//! Ayrı dosyadır: program ve fuzz hedefi (`fuzz/fuzz_targets/ktpm.rs`) aynı kodu derler.
use kaotik::keystore::KdfParams;

pub const MAGIC: &[u8; 4] = b"KTPM";
pub const FLAG_PIN: u8 = 1;
pub const FLAG_PCR: u8 = 2;
/// v2'nin sabit alanları: etiket, sürüm, bayrak, PCR maskesi, tuz, m, t, p.
pub const V2_FIXED: usize = 4 + 1 + 1 + 4 + 32 + 12;

/// Doğrulanmış alanlar. v1'de `flags = mask = 0`, `kdf` boş ve `body` boştur.
pub struct Parsed<'a> {
    pub v2: bool,
    pub flags: u8,
    pub mask: u32,
    /// PIN'li dosyada (tuz, Argon2id parametreleri).
    pub kdf: Option<(&'a [u8], KdfParams)>,
    pub public: &'a [u8],
    pub private: &'a [u8],
    /// v2 gövdesi ve AAD'si (gövdeden önceki tüm baytlar).
    pub body: &'a [u8],
    pub aad: &'a [u8],
}

pub fn parse(blob: &[u8]) -> Option<Parsed<'_>> {
    let (head, version) = (blob.get(..4)?, *blob.get(4)?);
    if head != MAGIC || !(1..=2).contains(&version) {
        return None;
    }
    let v2 = version == 2;
    let num = |i: usize| Some(u32::from_be_bytes(blob.get(i..i + 4)?.try_into().ok()?));
    let (flags, mask) = if v2 { (*blob.get(5)?, num(6)?) } else { (0, 0) };
    if flags & !(FLAG_PIN | FLAG_PCR) != 0 || (flags & FLAG_PCR != 0) != (mask != 0) || mask >> 24 != 0 {
        return None;
    }
    let kdf = if flags & FLAG_PIN != 0 {
        Some((blob.get(10..42)?, KdfParams { m_cost_kib: num(42)?, t_cost: num(46)?, p_cost: num(50)? }))
    } else {
        None
    };
    let mut rest = blob.get(if v2 { V2_FIXED } else { 5 }..)?;
    let mut take = || {
        let (n, tail) = rest.split_at_checked(4)?;
        let (field, tail) = tail.split_at_checked(u32::from_be_bytes(n.try_into().ok()?) as usize)?;
        rest = tail;
        Some(field)
    };
    let (public, private) = (take()?, take()?);
    if !v2 && !rest.is_empty() {
        return None;
    }
    Some(Parsed { v2, flags, mask, kdf, public, private, body: rest, aad: &blob[..blob.len() - rest.len()] })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u32).to_be_bytes()[..], b].concat()
    }

    fn v2(flags: u8, mask: u32, tail: &[u8]) -> Vec<u8> {
        let mut b = [&b"KTPM\x02"[..], &[flags], &mask.to_be_bytes(), &[9; 32]].concat();
        for n in [8u32, 2, 3] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        [&b[..], tail].concat()
    }

    #[test]
    fn fields_are_read_from_their_places() {
        let v1 = [&b"KTPM\x01"[..], &field(b"acik"), &field(b"gizli")].concat();
        let p = parse(&v1).unwrap();
        assert_eq!((p.v2, p.flags, p.mask, p.public, p.private, p.body, p.aad), (false, 0, 0, &b"acik"[..], &b"gizli"[..], &b""[..], &v1[..]));
        assert!(p.kdf.is_none());
        let tail = [&field(b"P")[..], &field(b""), b"govde"].concat();
        let b = v2(3, 0x81, &tail);
        let p = parse(&b).unwrap();
        assert_eq!((p.v2, p.flags, p.mask, p.public, p.private, p.body), (true, 3, 0x81, &b"P"[..], &b""[..], &b"govde"[..]));
        assert_eq!(p.aad, &b[..b.len() - 5]);
        let (salt, k) = p.kdf.unwrap();
        assert_eq!((salt, k), (&[9u8; 32][..], KdfParams { m_cost_kib: 8, t_cost: 2, p_cost: 3 }));
        assert!(parse(&v2(2, 1 << 23, &tail)).unwrap().kdf.is_none());
    }

    #[test]
    fn malformed_files_are_rejected() {
        let v1 = [&b"KTPM\x01"[..], &field(b"acik"), &field(b"gizli")].concat();
        for n in 0..v1.len() {
            assert!(parse(&v1[..n]).is_none(), "{n}");
        }
        assert!(parse(&[&v1[..], b"x"].concat()).is_none()); // v1'de fazlalık
        let tail = [field(b"P"), field(b"S")].concat();
        let b = v2(3, 1, &tail);
        assert!(parse(&b).is_some());
        for n in 0..b.len() {
            assert!(parse(&b[..n]).is_none(), "{n}");
        }
        for (i, x) in [(0, 1), (3, 1), (4, 1), (4, 2), (5, 4), (5, 0x80), (5, 2), (V2_FIXED, 0x80)] {
            let mut bad = b.clone();
            bad[i] ^= x;
            assert!(parse(&bad).is_none(), "{i} {x}");
        }
        // PCR bayrağı ile maske birbirini tutmalı; PCR 24 ve üstü yok.
        for (flags, mask) in [(1, 1), (2, 0), (2, 1 << 24), (2, 1 << 31)] {
            assert!(parse(&v2(flags, mask, &tail)).is_none(), "{flags} {mask}");
        }
    }
}
