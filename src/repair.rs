//! Onarım verisi (Reed–Solomon): disk bozulmasına (bit çürümesi, bozuk sektör, yarım kopya)
//! karşı şifreli dosyanın yanına `.krep` dosyası.
//!
//! * Dosya S baytlık **parçalara** bölünür; her parçanın özeti (SHA-256, 16 bayt) saklanır. Bozuk
//!   parça özetinden tanınır ve "silinmiş" sayılır (konumu bilinen hata: Reed–Solomon'un en güçlü
//!   olduğu durum).
//! * Parçalar **serpiştirilerek** gruplara dağıtılır (parça t → grup t mod G): diskteki bitişik
//!   bir bozulma tek bir gruba yığılmaz, birçok gruba birer parça olarak dağılır.
//! * Her grup K veri parçası için m **eşlik** parçası alır: GF(2⁸) üzerinde Cauchy matrisiyle
//!   (`C[i][j]` = 1 / (xᵢ ⊕ yⱼ)). Cauchy matrisinin her kare alt matrisi tersinirdir: grubun
//!   K + m parçasından **herhangi K tanesi** grubu geri kurar (MDS kod).
//! * `.krep` başlığı iki kez yazılır (başta ve sonda), her biri kendi özetiyle: biri bozulsa diğeri
//!   kullanılır. Eşlik parçalarının da özeti vardır; bozuk eşlik kullanılmaz.
//! * Onarımdan sonra dosyanın tamamının SHA-256'sı denetlenir.
//!
//! Onarım verisi girdinin doğrusal birleşimidir (küçük dosyada eşlik parçası verinin kendisidir):
//! yalnızca **şifreli** dosya için kullanılmalıdır; o zaman gizli hiçbir şey içermez ve buradaki
//! tablo tabanlı GF(2⁸) aritmetiği zamanlama açısından sorun değildir. CLI düz gizli anahtar ve
//! paylar için onarım verisi yazmaz. `.krep`'in kimliği doğrulanmaz: onarım sonucu yalnızca
//! `.krep`'teki özete göre denetlenir.
use crate::error::{Error, Result};
use crate::format::fill;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};

const MAGIC: &[u8; 4] = b"KREP";
const VERSION: u8 = 1;
const HASH: usize = 16;
/// Sabit başlık alanları: etiket(4) sürüm(1) uzunluk(8) S(4) K(2) m(2) G(4) dosya_özeti(32).
const FIXED: usize = 4 + 1 + 8 + 4 + 2 + 2 + 4 + 32;
const MAX_GROUP: usize = 200;

// ───────────────────────────── GF(2⁸) tabloları ─────────────────────────────

struct Gf {
    mul: Vec<[u8; 256]>,
}

fn gf() -> &'static Gf {
    use std::sync::OnceLock;
    static T: OnceLock<Gf> = OnceLock::new();
    T.get_or_init(|| {
        let mut mul = vec![[0u8; 256]; 256];
        for (a, row) in mul.iter_mut().enumerate() {
            for (b, v) in row.iter_mut().enumerate() {
                *v = crate::shamir::gf_mul(a as u8, b as u8);
            }
        }
        Gf { mul }
    })
}

fn inv(a: u8) -> u8 {
    crate::shamir::gf_inv(a)
}

/// dst ^= c · src
fn mul_add(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let row = &gf().mul[c as usize];
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= row[s as usize];
    }
}

/// Cauchy katsayısı: eşlik satırı i, gruptaki veri sütunu j.
fn cauchy(m: usize, i: usize, j: usize) -> u8 {
    inv((i as u8) ^ ((m + j) as u8))
}

/// GF(2⁸) üzerinde kare matrisin tersi (Gauss–Jordan). Cauchy alt matrisleri her zaman tersinirdir.
fn invert(mut a: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let n = a.len();
    let mut b: Vec<Vec<u8>> = (0..n).map(|i| (0..n).map(|j| (i == j) as u8).collect()).collect();
    let t = gf();
    for col in 0..n {
        let piv = (col..n).find(|&r| a[r][col] != 0)?;
        a.swap(col, piv);
        b.swap(col, piv);
        let f = inv(a[col][col]);
        for j in 0..n {
            a[col][j] = t.mul[f as usize][a[col][j] as usize];
            b[col][j] = t.mul[f as usize][b[col][j] as usize];
        }
        for r in 0..n {
            if r != col && a[r][col] != 0 {
                let f = a[r][col];
                for j in 0..n {
                    let (x, y) = (a[col][j], b[col][j]);
                    a[r][j] ^= t.mul[f as usize][x as usize];
                    b[r][j] ^= t.mul[f as usize][y as usize];
                }
            }
        }
    }
    Some(b)
}

// ───────────────────────────── Yerleşim ─────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    len: u64,
    s: usize,
    k: usize,
    m: usize,
    g: usize,
}

impl Layout {
    fn new(len: u64, percent: u8) -> Result<Self> {
        if !(1..=100).contains(&percent) {
            return Err(Error::Format("Repair percentage must be 1..100".into()));
        }
        // Özet yükü ~%0.4'ü geçmesin: S ≥ 4 KiB; büyük dosyada parça sayısı ~8000'de kalsın.
        let s = (len / 8192).next_power_of_two().clamp(4096, 1 << 20) as usize;
        // 32 bitte parça sayısı usize'a sığmalı (kesilseydi gruplar dosyanın yalnızca başını kapsardı).
        let too_big = || Error::Format("File too large for repair data on this platform".into());
        let n = usize::try_from(len.div_ceil(s as u64).max(1)).map_err(|_| too_big())?;
        // k + m ≤ 255 (Cauchy noktaları farklı olmalı).
        let kmax = (255 * 100 / (100 + percent as usize)).min(MAX_GROUP);
        let g = n.div_ceil(kmax);
        let k = n.div_ceil(g);
        // En az iki eşlik: tek eşlikte iki parçanın sınırına denk gelen küçük bir bozulma onarılamazdı.
        let m = (k * percent as usize).div_ceil(100).max(k.min(2));
        let lay = Self { len, s, k, m, g };
        lay.checked_header_len().ok_or_else(too_big)?;
        Ok(lay)
    }

    fn shards(&self) -> usize {
        (self.len.div_ceil(self.s as u64).max(1)) as usize
    }

    /// Grubun veri parçaları (dosyadaki sıra numaraları).
    fn members(&self, group: usize) -> impl Iterator<Item = usize> + '_ {
        (group..self.shards()).step_by(self.g)
    }

    fn header_len(&self) -> usize {
        self.checked_header_len().expect("layout validated by parse_layout or built by Layout::new")
    }

    /// Dosyadan okunan (denetlenmemiş) alanlarla taşmasız başlık boyu ve parça sayısı sınırı.
    fn checked_header_len(&self) -> Option<usize> {
        let n = usize::try_from(self.len.div_ceil(self.s as u64).max(1)).ok().filter(|&n| n <= u32::MAX as usize)?;
        n.checked_add(self.g.checked_mul(self.m)?)?.checked_mul(HASH)?.checked_add(FIXED + 32)
    }
}

fn shard_hash(kind: u8, index: u64, data: &[u8]) -> [u8; HASH] {
    let mut h = Sha256::new();
    h.update(b"kaotik-repair-v1");
    h.update([kind]);
    h.update(index.to_be_bytes());
    h.update(data);
    h.finalize()[..HASH].try_into().expect("16")
}

/// `r`'nin (uzunluğu `len`) onarım verisini `w`'ye yazar. `percent`: eşlik / veri oranı.
pub fn create<R: Read, W: Write>(mut r: R, len: u64, percent: u8, mut w: W) -> Result<()> {
    let lay = Layout::new(len, percent)?;
    let mut parity = vec![vec![0u8; lay.s]; lay.g * lay.m];
    let mut data_hashes = Vec::with_capacity(lay.shards() * HASH);
    let mut file_hash = Sha256::new();
    let mut buf = vec![0u8; lay.s];
    let mut seen = 0u64;
    for t in 0..lay.shards() {
        let n = fill(&mut r, &mut buf)?;
        seen += n as u64;
        buf[n..].fill(0);
        file_hash.update(&buf[..n]);
        data_hashes.extend_from_slice(&shard_hash(0, t as u64, &buf));
        let (grp, j) = (t % lay.g, t / lay.g);
        for i in 0..lay.m {
            mul_add(&mut parity[grp * lay.m + i], &buf, cauchy(lay.m, i, j));
        }
    }
    if seen != len || fill(&mut r, &mut [0u8; 1])? != 0 {
        return Err(Error::Format("File size changed while computing repair data".into()));
    }
    let mut hdr = Vec::with_capacity(lay.header_len());
    hdr.extend_from_slice(MAGIC);
    hdr.push(VERSION);
    hdr.extend_from_slice(&lay.len.to_be_bytes());
    hdr.extend_from_slice(&(lay.s as u32).to_be_bytes());
    hdr.extend_from_slice(&(lay.k as u16).to_be_bytes());
    hdr.extend_from_slice(&(lay.m as u16).to_be_bytes());
    hdr.extend_from_slice(&(lay.g as u32).to_be_bytes());
    hdr.extend_from_slice(&file_hash.finalize());
    hdr.extend_from_slice(&data_hashes);
    for (p, shard) in parity.iter().enumerate() {
        hdr.extend_from_slice(&shard_hash(1, p as u64, shard));
    }
    let check: [u8; 32] = Sha256::digest(&hdr).into();
    hdr.extend_from_slice(&check);
    w.write_all(&hdr)?;
    for shard in &parity {
        w.write_all(shard)?;
    }
    w.write_all(&hdr)?;
    w.flush()?;
    Ok(())
}

/// Ayrıştırılmış `.krep`.
struct Sidecar {
    lay: Layout,
    file_hash: [u8; 32],
    data_hashes: Vec<[u8; HASH]>,
    parity_hashes: Vec<[u8; HASH]>,
    parity_off: u64,
}

fn parse_header(b: &[u8]) -> Option<Sidecar> {
    if b.len() < FIXED {
        return None;
    }
    let lay = parse_layout(b)?;
    let (n, g, m) = (lay.shards(), lay.g, lay.m);
    let hl = lay.header_len();
    if b.len() < hl {
        return None;
    }
    let check: [u8; 32] = Sha256::digest(&b[..hl - 32]).into();
    if check[..] != b[hl - 32..hl] {
        return None;
    }
    let file_hash = b[25..57].try_into().ok()?;
    let hashes = |from: usize, cnt: usize| -> Vec<[u8; HASH]> {
        (0..cnt).map(|i| b[from + i * HASH..from + (i + 1) * HASH].try_into().expect("16")).collect()
    };
    Some(Sidecar {
        lay,
        file_hash,
        data_hashes: hashes(FIXED, n),
        parity_hashes: hashes(FIXED + n * HASH, g * m),
        parity_off: hl as u64,
    })
}

fn read_sidecar<S: Read + Seek>(sc: &mut S) -> Result<Sidecar> {
    let total = sc.seek(SeekFrom::End(0))?;
    // Baştaki kopya.
    sc.seek(SeekFrom::Start(0))?;
    let mut head = vec![0u8; FIXED];
    let got = fill(sc, &mut head)?;
    let try_at = |sc: &mut S, off: u64, want: usize| -> Result<Option<Vec<u8>>> {
        if off.checked_add(want as u64).is_none_or(|e| e > total) {
            return Ok(None);
        }
        let mut b = vec![0u8; want];
        sc.seek(SeekFrom::Start(off))?;
        sc.read_exact(&mut b)?;
        Ok(Some(b))
    };
    let first = if got == FIXED { parse_layout(&head) } else { None };
    if let Some(lay) = first {
        if let Some(b) = try_at(sc, 0, lay.header_len())? {
            if let Some(sc) = parse_header(&b) {
                return Ok(sc);
            }
        }
    }
    // Sondaki kopya: başlık uzunluğu dosya boyundan çözülür (hl·2 + G·m·S = toplam).
    if let Some(found) = tail_header(sc, total)? {
        return Ok(found);
    }
    Err(Error::Format("Repair file is damaged beyond use (both header copies are bad)".into()))
}

fn parse_layout(h: &[u8]) -> Option<Layout> {
    if &h[..4] != MAGIC || h[4] != VERSION {
        return None;
    }
    let lay = Layout {
        len: u64::from_be_bytes(h[5..13].try_into().ok()?),
        s: u32::from_be_bytes(h[13..17].try_into().ok()?) as usize,
        k: u16::from_be_bytes(h[17..19].try_into().ok()?) as usize,
        m: u16::from_be_bytes(h[19..21].try_into().ok()?) as usize,
        g: u32::from_be_bytes(h[21..25].try_into().ok()?) as usize,
    };
    if !(1..=1 << 20).contains(&lay.s) || lay.g == 0 || lay.m == 0 || lay.k + lay.m > 255 {
        return None;
    }
    // Başlık boyu taşmadan hesaplanmalı ve gruplar tüm parçaları taşımalı.
    (lay.checked_header_len().is_some() && lay.shards().div_ceil(lay.g) <= lay.k).then_some(lay)
}

/// Baştaki kopya bozuksa: sondaki kopyanın sabit alanlarını sondan geriye tarayarak bul. Sabit
/// alanlar dosyanın sonundan `hl` geride başlar; hl ile toplam boy arasındaki ilişki
/// (2·hl + G·m·S = toplam) adayları süzer, her aday bütün başlığın sağlamasıyla denenir. Başlık
/// dosyanın yarısından uzun olamaz; tarama 8 MiB'lik bloklarla sabit bellekte yapılır (çok büyük
/// dosyaların başlığı da birkaç MiB'i aşabilir).
fn tail_header<S: Read + Seek>(sc: &mut S, total: u64) -> Result<Option<Sidecar>> {
    tail_scan(sc, total, 8 << 20)
}

/// [`tail_header`]; blok boyu testte küçültülür (blok sınırına düşen etiket).
fn tail_scan<S: Read + Seek>(sc: &mut S, total: u64, block: u64) -> Result<Option<Sidecar>> {
    let floor = total - total / 2;
    let mut end = total;
    let mut b = Vec::new();
    while end > floor {
        let start = end.saturating_sub(block).max(floor);
        // Blok sınırına düşen etiket için FIXED − 1 bayt fazlası.
        let read_end = (end + FIXED as u64 - 1).min(total);
        b.resize((read_end - start) as usize, 0);
        sc.seek(SeekFrom::Start(start))?;
        sc.read_exact(&mut b)?;
        for p in (0..(end - start) as usize).rev() {
            let abs = start + p as u64;
            if p + FIXED > b.len() || &b[p..p + 4] != MAGIC {
                continue;
            }
            let Some(lay) = parse_layout(&b[p..p + FIXED]) else { continue };
            let hl = lay.header_len() as u64;
            let parity = (lay.g as u64).checked_mul(lay.m as u64).and_then(|x| x.checked_mul(lay.s as u64));
            if total - abs != hl || parity.and_then(|x| x.checked_add(2 * hl)) != Some(total) {
                continue;
            }
            let mut h = vec![0u8; hl as usize];
            sc.seek(SeekFrom::Start(abs))?;
            sc.read_exact(&mut h)?;
            if let Some(found) = parse_header(&h) {
                return Ok(Some(found));
            }
        }
        end = start;
    }
    Ok(None)
}

/// Denetim sonucu.
#[derive(Debug, Default)]
pub struct Report {
    pub shards: usize,
    pub bad_data: usize,
    pub bad_parity: usize,
    /// Onarılamayacak kadar bozuk grup sayısı.
    pub unrepairable_groups: usize,
    /// Dosya beklenen boydan farklı (kesik ya da uzamış).
    pub size_mismatch: bool,
    pub intact: bool,
}

fn scan<R: Read>(data: &mut R, sc: &Sidecar) -> Result<(Vec<bool>, bool, bool)> {
    let lay = sc.lay;
    let mut bad = vec![false; lay.shards()];
    let mut buf = vec![0u8; lay.s];
    let mut fh = Sha256::new();
    let mut seen = 0u64;
    for (t, b) in bad.iter_mut().enumerate() {
        let want = (lay.len - t as u64 * lay.s as u64).min(lay.s as u64) as usize;
        let n = fill(data, &mut buf[..want])?;
        seen += n as u64;
        fh.update(&buf[..n]);
        buf[n..].fill(0);
        *b = n != want || shard_hash(0, t as u64, &buf) != sc.data_hashes[t];
    }
    let longer = fill(data, &mut [0u8; 1])? != 0;
    let whole_ok = !longer && seen == lay.len && fh.finalize()[..] == sc.file_hash;
    Ok((bad, longer || seen != lay.len, whole_ok))
}

fn read_parity<S: Read + Seek>(sc_file: &mut S, sc: &Sidecar, p: usize) -> Result<Option<Vec<u8>>> {
    let mut b = vec![0u8; sc.lay.s];
    sc_file.seek(SeekFrom::Start(sc.parity_off + (p * sc.lay.s) as u64))?;
    if fill(sc_file, &mut b)? != b.len() || shard_hash(1, p as u64, &b) != sc.parity_hashes[p] {
        return Ok(None);
    }
    Ok(Some(b))
}

/// Dosyayı onarım verisine göre denetler (değiştirmez).
pub fn check<R: Read, S: Read + Seek>(mut data: R, mut sidecar: S) -> Result<Report> {
    let sc = read_sidecar(&mut sidecar)?;
    let (bad, size_mismatch, whole_ok) = scan(&mut data, &sc)?;
    let mut rep = Report { shards: bad.len(), size_mismatch, intact: whole_ok, ..Default::default() };
    rep.bad_data = bad.iter().filter(|&&b| b).count();
    for grp in 0..sc.lay.g {
        let lost = sc.lay.members(grp).filter(|&t| bad[t]).count();
        let mut good_parity = 0;
        for i in 0..sc.lay.m {
            if read_parity(&mut sidecar, &sc, grp * sc.lay.m + i)?.is_some() {
                good_parity += 1;
            } else {
                rep.bad_parity += 1;
            }
        }
        if lost > good_parity {
            rep.unrepairable_groups += 1;
        }
    }
    Ok(rep)
}

/// Bozuk dosyayı onarıp `out`'a yazar. Dönüş: onarılan parça sayısı. Sonuç, kaydedilmiş tam
/// dosya özetiyle doğrulanır; tutmazsa hata (çıktı kullanılmamalı).
pub fn repair<R: Read + Seek, S: Read + Seek, W: Write>(mut data: R, mut sidecar: S, mut out: W) -> Result<usize> {
    let sc = read_sidecar(&mut sidecar)?;
    let lay = sc.lay;
    data.seek(SeekFrom::Start(0))?;
    let (bad, _, whole_ok) = scan(&mut data, &sc)?;
    let file_len = data.seek(SeekFrom::End(0))?;
    let read_shard = |data: &mut R, t: usize| -> Result<Vec<u8>> {
        let mut b = vec![0u8; lay.s];
        let off = t as u64 * lay.s as u64;
        if off < file_len {
            data.seek(SeekFrom::Start(off))?;
            let want = (lay.len - off).min(lay.s as u64) as usize;
            let n = fill(data, &mut b[..want])?;
            b[n..].fill(0);
        }
        Ok(b)
    };
    let mut fixed: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    if !whole_ok {
        for grp in 0..lay.g {
            let members: Vec<usize> = lay.members(grp).collect();
            let lost: Vec<usize> = (0..members.len()).filter(|&j| bad[members[j]]).collect();
            if lost.is_empty() {
                continue;
            }
            // Sağlam eşlik satırlarından ilk |lost| tanesi.
            let mut rows = Vec::new();
            for i in 0..lay.m {
                if rows.len() == lost.len() {
                    break;
                }
                if let Some(p) = read_parity(&mut sidecar, &sc, grp * lay.m + i)? {
                    rows.push((i, p));
                }
            }
            if rows.len() < lost.len() {
                return Err(Error::Format(format!(
                    "Too much damage to repair: a group lost {} shard(s) but has only {} usable repair shard(s)",
                    lost.len(),
                    rows.len()
                )));
            }
            // Sağ taraf: pᵢ − Σ_{j sağlam} C[i][j]·dⱼ  =  Σ_{j kayıp} C[i][j]·dⱼ
            let mut rhs: Vec<Vec<u8>> = rows.iter().map(|(_, p)| p.clone()).collect();
            for (j, &t) in members.iter().enumerate() {
                if lost.contains(&j) {
                    continue;
                }
                let d = read_shard(&mut data, t)?;
                for (r, (i, _)) in rows.iter().enumerate() {
                    mul_add(&mut rhs[r], &d, cauchy(lay.m, *i, j));
                }
            }
            let a: Vec<Vec<u8>> =
                rows.iter().map(|(i, _)| lost.iter().map(|&j| cauchy(lay.m, *i, j)).collect()).collect();
            let ainv = invert(a).ok_or_else(|| Error::Format("Repair matrix not invertible".into()))?;
            for (x, &j) in lost.iter().enumerate() {
                let mut d = vec![0u8; lay.s];
                for (r, row) in rhs.iter().enumerate() {
                    mul_add(&mut d, row, ainv[x][r]);
                }
                fixed.insert(members[j], d);
            }
        }
    }
    // Sıralı yaz: sağlam parçalar dosyadan, onarılanlar bellekten. Tam dosya özeti doğrulanır.
    let mut fh = Sha256::new();
    for t in 0..lay.shards() {
        let want = (lay.len - t as u64 * lay.s as u64).min(lay.s as u64) as usize;
        let shard = match fixed.get(&t) {
            Some(d) => d.clone(),
            None => read_shard(&mut data, t)?,
        };
        fh.update(&shard[..want]);
        out.write_all(&shard[..want])?;
    }
    out.flush()?;
    if fh.finalize()[..] != sc.file_hash {
        return Err(Error::Format("Repair failed: the result does not match the recorded checksum".into()));
    }
    Ok(fixed.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(7) as u8).collect()
    }

    fn make(d: &[u8], pct: u8) -> Vec<u8> {
        let mut sc = Vec::new();
        create(Cursor::new(d), d.len() as u64, pct, &mut sc).unwrap();
        sc
    }

    /// Alanları verilen, özeti doğru (yani yalnızca alan denetimlerinin reddedebileceği) başlık.
    fn forge(ver: u8, len: u64, s: u32, k: u16, m: u16, g: u32) -> Vec<u8> {
        let mut h = [&MAGIC[..], &[ver]].concat();
        h.extend_from_slice(&len.to_be_bytes());
        h.extend_from_slice(&s.to_be_bytes());
        h.extend_from_slice(&k.to_be_bytes());
        h.extend_from_slice(&m.to_be_bytes());
        h.extend_from_slice(&g.to_be_bytes());
        h.extend_from_slice(&[0x11; 32]);
        let n = if s == 0 { 1 } else { len.div_ceil(s as u64).max(1) as usize };
        let hashes = (n + g as usize * m as usize).min(1 << 16);
        h.resize(h.len() + hashes * HASH, 0x22);
        let check: [u8; 32] = Sha256::digest(&h).into();
        h.extend_from_slice(&check);
        h
    }

    #[test]
    fn header_fields_are_validated_even_with_a_valid_checksum() {
        let ok = |b: &[u8]| parse_header(b).is_some();
        assert!(ok(&forge(VERSION, 10_000, 4096, 3, 1, 1)));
        assert!(ok(&forge(VERSION, 1, 1 << 20, 1, 1, 1)));
        assert!(ok(&forge(VERSION, 1, 4096, 254, 1, 1)));
        assert!(ok(&forge(VERSION, 1, 4096, 3, 1, 1)));
        let mut trailing = forge(VERSION, 10_000, 4096, 3, 1, 1);
        trailing.extend_from_slice(&[0; 100]);
        assert!(ok(&trailing));
        assert!(!ok(&forge(VERSION + 1, 10_000, 4096, 3, 1, 1)));
        let mut magic = forge(VERSION, 10_000, 4096, 3, 1, 1);
        magic[0] ^= 1;
        assert!(!ok(&magic));
        assert!(!ok(&forge(VERSION, 10_000, 0, 3, 1, 1)));
        assert!(!ok(&forge(VERSION, 1, (1 << 20) + 1, 1, 1, 1)));
        assert!(!ok(&forge(VERSION, 10_000, 4096, 3, 1, 0)));
        assert!(!ok(&forge(VERSION, 10_000, 4096, 3, 0, 1)));
        assert!(!ok(&forge(VERSION, 10_000, 4096, 0, 1, 1)));
        assert!(!ok(&forge(VERSION, 1, 4096, 255, 1, 1)));
        assert!(!ok(&forge(VERSION, 1, 4096, 254, 2, 1)));
        assert!(!ok(&forge(VERSION, 10_000, 4096, 2, 1, 1)));
        // Kesik başlıklar panik yapmadan reddedilir.
        let full = forge(VERSION, 10_000, 4096, 3, 1, 1);
        assert!(!ok(&full[..full.len() - 1]));
        for n in 0..FIXED + 32 {
            assert!(!ok(&full[..n]));
        }
    }

    #[test]
    fn create_rejects_size_mismatch() {
        let d = data(10);
        let mut out = Vec::new();
        assert!(create(Cursor::new(&d), 9, 10, &mut out).is_err());
        assert!(create(Cursor::new(&d), 11, 10, &mut out).is_err());
        assert!(create(Cursor::new(&d), 10, 10, &mut out).is_ok());
    }

    /// Kuyruktan başlık arama dosyanın yalnızca arka yarısını okur (başlık yarıdan uzun olamaz);
    /// boş dosyada hemen döner.
    /// Yazıcının seçtiği her yerleşim okuyucunun kurallarına uyar ve hiçbir parça açıkta kalmaz.
    #[test]
    fn every_new_layout_is_readable() {
        let lens = (0..9000u64).map(|n| n * 4096 + n % 3).chain((25..64).flat_map(|b| [(1 << b) - 1, 1 << b, (1 << b) + 1]));
        for len in lens {
            for percent in 1..=100 {
                let l = match Layout::new(len, percent) {
                    Ok(l) => l,
                    // 2³² parçadan fazlası (≥ 4 PiB) okuyucunun da reddettiği bir başlık olurdu; 32 bitte
                    // parça sayısı ya da başlık boyu adres alanını aşar. Bölme hatası değil ret.
                    Err(_) => {
                        let wide = cfg!(target_pointer_width = "32") && len > u64::from(u32::MAX);
                        assert!(len > u64::from(u32::MAX) << 20 || wide, "{len} {percent}");
                        continue;
                    }
                };
                assert!(l.g >= 1 && l.m >= 1 && l.k >= 1 && l.k + l.m <= 255, "{len} {percent} {l:?}");
                assert!(l.shards() <= l.g * l.k && l.shards() as u128 * l.s as u128 >= u128::from(len), "{len} {percent}");
            }
        }
        assert!(Layout::new(1, 0).is_err() && Layout::new(1, 101).is_err());
    }

    #[test]
    fn tail_scan_reads_only_the_back_half() {
        struct Counted(Cursor<Vec<u8>>, u64);
        impl Read for Counted {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(b)?;
                self.1 += n as u64;
                Ok(n)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
                self.0.seek(p)
            }
        }
        assert!(tail_header(&mut Cursor::new(Vec::new()), 0).unwrap().is_none());
        let mut sc = make(&data(3_000_000), 5);
        let total = sc.len() as u64;
        let tail = sc.windows(4).rposition(|w| w == MAGIC).unwrap();
        assert!(tail as u64 >= total / 2);
        // İki kopyanın etiketini de boz: tarama sonuna kadar gider ve hiçbir şey bulmaz.
        sc[0] ^= 1;
        sc[tail] ^= 1;
        let mut c = Counted(Cursor::new(sc.clone()), 0);
        assert!(tail_header(&mut c, total).unwrap().is_none());
        assert!(c.1 <= total / 2 + FIXED as u64, "read {} of {total}", c.1);
        // Küçük bloklarla: arka yarı bir kez, her blok sınırında yalnızca FIXED − 1 bayt örtüşme.
        let block = 64;
        let half = total - (total - total / 2);
        let mut c = Counted(Cursor::new(sc), 0);
        assert!(tail_scan(&mut c, total, block).unwrap().is_none());
        assert_eq!(c.1, half + (half.div_ceil(block) - 1) * (FIXED as u64 - 1));
    }

    /// Baştaki kopya bozukken sondaki kopya her blok boyunda bulunur: etiket blok sınırına düşse
    /// de (FIXED − 1 bayt örtüşme), blok tam etiketin başında ya da sonunda bitse de.
    #[test]
    fn tail_scan_finds_header_across_block_boundaries() {
        let d = data(50_000);
        let mut sc = make(&d, 5);
        let total = sc.len() as u64;
        let tail = sc.windows(4).rposition(|w| w == MAGIC).unwrap() as u64;
        sc[0] ^= 1;
        let want = parse_header(&sc[tail as usize..]).unwrap();
        let from_end = total - tail;
        let mut blocks: Vec<u64> = (1..=FIXED as u64 + 2).collect();
        // Bloğun etiketin içinde (1..FIXED bayt) ya da tam başında bittiği boylar.
        blocks.extend((0..=FIXED as u64).map(|k| from_end - FIXED as u64 + k).filter(|&b| b > 0));
        blocks.extend([from_end, from_end + 1, 4096, total]);
        for b in blocks {
            let got = tail_scan(&mut Cursor::new(&sc), total, b).unwrap().unwrap_or_else(|| panic!("block {b}"));
            assert_eq!((got.lay.len, got.lay.s, got.lay.g, got.file_hash, &got.data_hashes), (want.lay.len, want.lay.s, want.lay.g, want.file_hash, &want.data_hashes), "block {b}");
        }
        let mut c = Cursor::new(&sc);
        let mut out = Vec::new();
        assert_eq!(repair(Cursor::new(&d), &mut c, &mut out).unwrap(), 0);
        assert_eq!(out, d);
        // Başlığın içine (sağlam kopyadan sonra) düşen sahte etiket: düzeni toplam boyla uyuşsa da
        // konumu uymadığı için okunmaz (okunsaydı dosya sonunu aşardı); sondaki kopya bozuksa
        // sonuç "bulunamadı"dır, G/Ç hatası değil.
        let mut fake = sc.clone();
        let t = tail as usize;
        fake.copy_within(t..t + FIXED, t + FIXED + 5);
        assert!(tail_scan(&mut Cursor::new(&fake), total, 4096).unwrap().is_none());
    }

    #[test]
    fn intact_file_checks_clean() {
        for n in [0, 1, 4095, 4096, 100_000, 3_000_000] {
            let d = data(n);
            let sc = make(&d, 5);
            let rep = check(Cursor::new(&d), Cursor::new(&sc)).unwrap();
            assert!(rep.intact && rep.bad_data == 0 && !rep.size_mismatch, "n {n}: {rep:?}");
            let mut out = Vec::new();
            assert_eq!(repair(Cursor::new(&d), Cursor::new(&sc), &mut out).unwrap(), 0);
            assert_eq!(out, d);
        }
    }

    #[test]
    fn repairs_scattered_and_burst_damage() {
        let d = data(3_000_000);
        let sc = make(&d, 5);
        let lay = Layout::new(d.len() as u64, 5).unwrap();
        // %5 → 4 grup × 10 eşlik. Bitişik bozulma: 24 parçalık blok sıfırlanır; serpiştirme
        // sayesinde her gruba 6 parça düşer (serpiştirmesiz tek grup 24 kayıpla onarılamazdı).
        let mut bad = d.clone();
        let s = lay.s;
        assert_eq!((lay.g, lay.m), (4, 10));
        bad[10 * s..34 * s].fill(0);
        // Dağınık bit çevirmeleri.
        for i in (0..d.len()).step_by(400_003) {
            bad[i] ^= 0x40;
        }
        let rep = check(Cursor::new(&bad), Cursor::new(&sc)).unwrap();
        assert!(!rep.intact && rep.bad_data > 24 && rep.unrepairable_groups == 0, "{rep:?}");
        let mut out = Vec::new();
        let n = repair(Cursor::new(&bad), Cursor::new(&sc), &mut out).unwrap();
        assert!(n > 24);
        assert_eq!(out, d);
    }

    /// Denetim raporu: bozuk eşlik parçaları sayılır; bir grupta kayıp = sağlam eşlik onarılabilir,
    /// bir fazlası onarılamaz.
    #[test]
    fn check_counts_parity_and_group_limits() {
        let d = data(3_000_000);
        let mut sc = make(&d, 5);
        let info = read_sidecar(&mut Cursor::new(&sc)).unwrap();
        let (s, g, m) = (info.lay.s, info.lay.g, info.lay.m);
        assert_eq!((g, m), (4, 10));
        // Son gruptaki son eşlik parçası bozuk.
        let last = info.parity_off as usize + (g * m - 1) * s;
        sc[last + 7] ^= 1;
        let rep = check(Cursor::new(&d), Cursor::new(&sc)).unwrap();
        assert!(rep.intact && rep.bad_data == 0 && rep.bad_parity == 1 && rep.unrepairable_groups == 0, "{rep:?}");
        // Grup 0'da tam m veri parçası kayıp: m sağlam eşlikle onarılır.
        let mut bad = d.clone();
        for t in info.lay.members(0).take(m) {
            bad[t * s] ^= 1;
        }
        let rep = check(Cursor::new(&bad), Cursor::new(&sc)).unwrap();
        assert!(rep.bad_data == m && rep.bad_parity == 1 && rep.unrepairable_groups == 0, "{rep:?}");
        let mut out = Vec::new();
        assert_eq!(repair(Cursor::new(&bad), Cursor::new(&sc), &mut out).unwrap(), m);
        assert!(out == d);
        // Grup 0'ın bir eşliği de bozulursa (m kayıp > m − 1 sağlam eşlik) onarılamaz.
        sc[info.parity_off as usize + 3] ^= 1;
        let rep = check(Cursor::new(&bad), Cursor::new(&sc)).unwrap();
        assert!(rep.bad_parity == 2 && rep.unrepairable_groups == 1, "{rep:?}");
    }

    #[test]
    fn repairs_truncated_file_and_damaged_sidecar_header() {
        let d = data(500_000);
        let mut sc = make(&d, 10);
        let short = &d[..d.len() - 3000];
        // Baştaki başlık kopyası bozulur → sondaki kullanılır.
        sc[30] ^= 1;
        let rep = check(Cursor::new(short), Cursor::new(&sc)).unwrap();
        let lay = Layout::new(d.len() as u64, 10).unwrap();
        assert!(rep.size_mismatch && !rep.intact && rep.shards == lay.shards() && rep.bad_data >= 1, "{rep:?}");
        let rep = check(Cursor::new(&d), Cursor::new(&sc)).unwrap();
        assert!(!rep.size_mismatch && rep.intact && rep.shards == lay.shards(), "{rep:?}");
        let mut out = Vec::new();
        repair(Cursor::new(short), Cursor::new(&sc), &mut out).unwrap();
        assert_eq!(out, d);
        // Denetlenmemiş başlık alanları (uzunluk 2⁶⁴ − 1, parça 1 bayt) taşmaya yol açmaz: düzgün hata.
        let mut evil = sc.clone();
        evil[5..13].copy_from_slice(&u64::MAX.to_be_bytes());
        evil[13..17].copy_from_slice(&1u32.to_be_bytes());
        let n = evil.len();
        evil[n - 200..].fill(0);
        assert!(check(Cursor::new(&d), Cursor::new(&evil)).is_err());
    }

    #[test]
    fn too_much_damage_is_reported_not_faked() {
        let d = data(200_000);
        let sc = make(&d, 5);
        let mut bad = d.clone();
        bad.iter_mut().for_each(|b| *b ^= 1);
        let rep = check(Cursor::new(&bad), Cursor::new(&sc)).unwrap();
        assert!(rep.unrepairable_groups > 0);
        assert!(repair(Cursor::new(&bad), Cursor::new(&sc), &mut Vec::new()).is_err());
    }

    #[test]
    fn every_erasure_pattern_up_to_m_is_recoverable() {
        // Küçük grup: tüm 1- ve 2-kayıp desenleri (MDS özelliği).
        let d = data(4096 * 6);
        let sc = make(&d, 34); // k=6 → m=3
        let lay = Layout::new(d.len() as u64, 34).unwrap();
        assert!(lay.m >= 2 && lay.g == 1, "{lay:?}");
        for a in 0..6 {
            for b in a..6 {
                let mut bad = d.clone();
                bad[a * 4096] ^= 1;
                bad[b * 4096 + 7] ^= 1;
                let mut out = Vec::new();
                repair(Cursor::new(&bad), Cursor::new(&sc), &mut out).unwrap();
                assert_eq!(out, d, "lost {a},{b}");
            }
        }
    }

    /// Küçük dosya, düşük yüzde: parça sınırına denk gelen bitişik bozulma da onarılır.
    #[test]
    fn a_small_burst_across_a_shard_boundary_is_repaired() {
        for (n, shards) in [(4096, 1), (4097, 2), (4096 * 5, 5), (4096 * 90, 90)] {
            let d = data(n);
            let sc = make(&d, 1);
            assert_eq!(Layout::new(n as u64, 1).unwrap().shards(), shards);
            for b in 1..shards {
                let mut bad = d.clone();
                bad[(b * 4096 - 1)..(b * 4096 + 1).min(n)].iter_mut().for_each(|x| *x ^= 1);
                let mut out = Vec::new();
                assert_eq!(repair(Cursor::new(&bad), Cursor::new(&sc), &mut out).unwrap(), 2, "{n} {b}");
                assert_eq!(out, d);
            }
        }
    }

    #[test]
    fn layout_prefilter_rejects_each_bad_field() {
        let lay = |b: &[u8]| parse_layout(&b[..FIXED]).map(|l| (l.len, l.s, l.k, l.m, l.g));
        assert_eq!(lay(&forge(VERSION, 10_000, 4096, 3, 1, 1)), Some((10_000, 4096, 3, 1, 1)));
        assert!(lay(&forge(VERSION, 1, 1 << 20, 254, 1, 7)).is_some());
        assert!(lay(&forge(VERSION, 1, 1, 200, 55, 1)).is_some());
        for (i, x) in [(0, 1u8), (3, 0x80)] {
            let mut b = forge(VERSION, 10_000, 4096, 3, 1, 1);
            b[i] ^= x;
            assert!(lay(&b).is_none(), "magic byte {i}");
        }
        assert!(lay(&forge(VERSION + 1, 10_000, 4096, 3, 1, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 0, 3, 1, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, (1 << 20) + 1, 3, 1, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 4096, 3, 1, 0)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 4096, 3, 0, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 4096, 200, 56, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 4096, 1, 255, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 4096, 0, 1, 1)).is_none());
        assert!(lay(&forge(VERSION, 10_000, 4096, 2, 1, 1)).is_none()); // 3 parça, 2 kişilik tek grup
        // Parça sayısı üst sınırı: dev uzunluk başlık boyu hesabını taşıramaz.
        let mut big = forge(VERSION, 1, 1, 200, 1, u32::MAX);
        big[5..13].copy_from_slice(&(u32::MAX as u64).to_be_bytes());
        assert_eq!(lay(&big).is_some(), cfg!(target_pointer_width = "64"), "header would not fit in memory");
        for len in [1 << 32, u64::MAX] {
            big[5..13].copy_from_slice(&len.to_be_bytes());
            assert!(lay(&big).is_none(), "len {len}");
        }
    }

    #[test]
    fn either_header_copy_alone_is_enough() {
        let d = data(300_000);
        let sc = make(&d, 10);
        let hl = Layout::new(d.len() as u64, 10).unwrap().header_len();
        let works = |sc: &[u8]| {
            let mut out = Vec::new();
            repair(Cursor::new(&d), Cursor::new(sc), &mut out).is_ok_and(|n| n == 0) && out == d
        };
        assert!(works(&sc));
        // Baştaki kopyanın sabit alanları bozuk → yalnızca sondaki konumundan bulunabilir.
        let mut head = sc.clone();
        head[0] ^= 1;
        assert!(works(&head));
        let mut head = sc.clone();
        head[13] ^= 0x40;
        assert!(works(&head));
        // Sondaki kopya bozuk → baştaki kullanılır.
        let mut tail = sc.clone();
        let t = tail.len();
        tail[t - 1] ^= 1;
        assert!(works(&tail));
        let mut tail = sc.clone();
        tail[t - hl] ^= 1;
        assert!(works(&tail));
        // Baştaki kopya kesik (sidecar sabit alandan kısa) → hata, çökme yok.
        assert!(!works(&sc[..FIXED - 1]));
        // İkisi de bozuk → hata.
        let mut both = sc.clone();
        both[0] ^= 1;
        both[t - 1] ^= 1;
        assert!(!works(&both));
    }

    #[test]
    fn check_counts_parity_damage_and_group_limits() {
        let d = data(4096 * 6);
        let sc = make(&d, 34);
        let lay = Layout::new(d.len() as u64, 34).unwrap();
        assert_eq!((lay.k, lay.m, lay.g, lay.s), (6, 3, 1, 4096), "{lay:?}");
        let hl = lay.header_len();
        let rep = check(Cursor::new(&d), Cursor::new(&sc)).unwrap();
        assert_eq!((rep.shards, rep.bad_data, rep.bad_parity, rep.unrepairable_groups), (6, 0, 0, 0));
        assert!(rep.intact && !rep.size_mismatch);
        // Tam boyda ama içeriği bozuk eşlik parçası sayılır.
        let mut sc1 = sc.clone();
        sc1[hl + 4096 + 9] ^= 1;
        let rep = check(Cursor::new(&d), Cursor::new(&sc1)).unwrap();
        assert_eq!((rep.bad_data, rep.bad_parity, rep.unrepairable_groups), (0, 1, 0), "{rep:?}");
        assert!(rep.intact);
        // 2 kayıp, 2 sağlam eşlik: sınırda, onarılabilir.
        let mut bad = d.clone();
        bad[0] ^= 1;
        bad[3 * 4096] ^= 1;
        let rep = check(Cursor::new(&bad), Cursor::new(&sc1)).unwrap();
        assert_eq!((rep.bad_data, rep.bad_parity, rep.unrepairable_groups), (2, 1, 0), "{rep:?}");
        let mut out = Vec::new();
        assert_eq!(repair(Cursor::new(&bad), Cursor::new(&sc1), &mut out).unwrap(), 2);
        assert_eq!(out, d);
        // 3 kayıp, 2 sağlam eşlik: onarılamaz.
        bad[5 * 4096] ^= 1;
        let rep = check(Cursor::new(&bad), Cursor::new(&sc1)).unwrap();
        assert_eq!((rep.bad_data, rep.bad_parity, rep.unrepairable_groups), (3, 1, 1), "{rep:?}");
        // Boy uyuşmazlığı iki yönde de bildirilir.
        for f in [&d[..d.len() - 1], &[&d[..], &[0][..]].concat()[..]] {
            let rep = check(Cursor::new(f), Cursor::new(&sc)).unwrap();
            assert!(rep.size_mismatch && !rep.intact, "{rep:?}");
        }
    }

    #[test]
    fn check_reads_the_parity_of_each_group() {
        let d = data(3_000_000);
        let sc = make(&d, 5);
        let lay = Layout::new(d.len() as u64, 5).unwrap();
        assert_eq!((lay.g, lay.m), (4, 10));
        let mut sc1 = sc.clone();
        let p = 2 * lay.m + 3;
        sc1[lay.header_len() + p * lay.s] ^= 1;
        let rep = check(Cursor::new(&d), Cursor::new(&sc1)).unwrap();
        assert_eq!((rep.bad_parity, rep.unrepairable_groups), (1, 0), "{rep:?}");
        // Grup 2'de m kayıp: bozuk eşlikle onarılamaz; diğer gruplar etkilenmez.
        let members: Vec<usize> = lay.members(2).take(lay.m).collect();
        let mut bad = d.clone();
        for &t in &members {
            bad[t * lay.s] ^= 1;
        }
        let rep = check(Cursor::new(&bad), Cursor::new(&sc1)).unwrap();
        assert_eq!((rep.bad_data, rep.unrepairable_groups), (lay.m, 1), "{rep:?}");
        let rep = check(Cursor::new(&bad), Cursor::new(&sc)).unwrap();
        assert_eq!(rep.unrepairable_groups, 0, "{rep:?}");
    }

    #[test]
    fn repair_ignores_bytes_appended_after_the_file() {
        let d = data(4096 * 5 + 100);
        let sc = make(&d, 34);
        let mut bad = [&d[..], &[0xee; 5000][..]].concat();
        bad[7] ^= 1;
        let mut out = Vec::new();
        repair(Cursor::new(&bad), Cursor::new(&sc), &mut out).unwrap();
        assert_eq!(out, d);
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Parça sayısı yerine **her** değer: 64 bitlik bölme çözücüyü kilitler, kanıt ise bölümün ne
    /// olduğuna dayanmaz (gerçek sonuç bu değerlerden biridir).
    fn any_quotient(_: u64, d: u64) -> u64 {
        assert!(d != 0);
        kani::any()
    }

    /// `.krep` başlığı doğrulanmadan önce okunan sabit alanlar: hangi baytlar gelirse gelsin panik ve
    /// taşma yoktur; kabul edilen yerleşim sınırların içindedir.
    #[kani::proof]
    #[kani::stub(u64::div_ceil, any_quotient)]
    fn parse_layout_never_panics() {
        let h: [u8; FIXED] = kani::any();
        if let Some(l) = parse_layout(&h) {
            assert!((1..=1 << 20).contains(&l.s));
            assert!(l.g >= 1 && l.m >= 1 && l.k + l.m <= 255);
            // Dosyada başlığın iki kopyası durur: toplamı da taşmaz.
            if let Some(hl) = l.checked_header_len() {
                assert!(hl > FIXED + 32 && hl.checked_mul(2).is_some());
            }
        }
    }
}
