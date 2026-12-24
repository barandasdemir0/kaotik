//! Şifreli akışın **içindeki** çerçeve katmanı (düz metin tarafı).
//!
//! Şifreleme katmanı (seal akışı / kaotik v11, v12) baytları korur; bu katman o baytların ne olduğunu
//! söyler: veri, gönderen imzası, boyut gizleyen dolgu, isteğe bağlı üst bilgi (ör. "bu bir
//! klasör arşivi") ve açık bir **bitiş işareti**. Hepsi şifrenin içindedir: dışarıdan
//! görünmez, değiştirilemez.
//!
//! Çerçeve: `tür(1) || uzunluk(u64 BE) || yük`. Sıra kesindir:
//! `META? DATA* SIG? PAD? END` — başka her sıra, bilinmeyen tür, END sonrası bayt ya da
//! eksik END reddedilir.
//!
//! - **İmza (SIG)**: Ed25519 + ML-DSA-87 + SLH-DSA (bkz. [`crate::signfile`]). İmzalanan özet,
//!   üst bilgiyi, verinin SHA-512'sini ve **alıcı listesini** (bağlam) kapsar: imzalı bir dosyayı
//!   alan biri onu başka birine "gönderen buymuş gibi" yeniden şifreleyip iletirse, yeni alıcı
//!   kendi anahtarının imzalı listede olmadığını görür (Davis 2001, "surreptitious forwarding").
//! - **Dolgu (PAD)**: PADMÉ (Nikitin ve ark. 2019). Toplam boyut, en fazla ~%12 ek yükle,
//!   üs + birkaç anlamlı bit biçimine yuvarlanır: 1 000 003 baytlık bir dosya ile 1 000 900
//!   baytlık bir dosya aynı boyutta görünür. Sızan bilgi O(log log n) bite iner.
use crate::error::{Error, Result};
use crate::signfile::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub const KIND_DATA: u8 = 0;
pub const KIND_SIG: u8 = 1;
pub const KIND_PAD: u8 = 2;
pub const KIND_END: u8 = 3;
pub const KIND_META: u8 = 4;
pub const FRAME_HDR: usize = 9;
/// META yükü için üst sınır (bellek tüketme saldırısına karşı).
pub const MAX_SMALL_FRAME: u64 = 1 << 16;
/// SIG yükü için üst sınır: 1024 alıcının kimliği (32 KiB) + üçlü imza ve açık anahtar (~36 KiB).
pub const MAX_SIG_FRAME: u64 = 1 << 17;
const DATA_FRAME: usize = 1 << 16;
const SIG_DOMAIN: &[u8] = b"kaotik-frames-sig-v1";

/// PADMÉ: `l` uzunluğunu, üssün bit sayısı kadar anlamlı bit bırakacak şekilde yukarı yuvarlar.
pub fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64; // floor(log2 l)
    let s = 64 - e.leading_zeros() as u64; // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    // Yukarı yuvarlamak u64'ü taşırırsa dolgu yapılamaz: boyut olduğu gibi kalır (asla küçülmez).
    l.checked_add(mask).map_or(l, |v| v & !mask)
}

/// Küçük dosyalar için taban: 256 bayta kadar her şey aynı boyutta görünür.
pub const MIN_PADDED: u64 = 256;

/// Çerçeveli düz metnin dolgulu toplam boyutu.
pub fn pad_target(total: u64) -> u64 {
    padme(total.max(MIN_PADDED))
}

/// Bir alıcının imza bağlamındaki kimliği (açık anahtarın özeti).
pub fn recipient_id(pk_bytes: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(b"kaotik-recipient-v1").chain_update(pk_bytes).finalize().into()
}

fn signed_digest(meta: &[u8], ctx: &[u8], data_hash: &[u8]) -> [u8; 64] {
    Sha512::new()
        .chain_update(SIG_DOMAIN)
        .chain_update((meta.len() as u64).to_be_bytes())
        .chain_update(meta)
        .chain_update((ctx.len() as u64).to_be_bytes())
        .chain_update(ctx)
        .chain_update(data_hash)
        .finalize()
        .into()
}

fn put32(v: &mut Vec<u8>, f: &[u8]) {
    v.extend_from_slice(&(f.len() as u32).to_be_bytes());
    v.extend_from_slice(f);
}

fn take32<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    if b.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    if b.len() - 4 < n {
        return None;
    }
    let (f, r) = b[4..].split_at(n);
    *b = r;
    Some(f)
}

/// Okuyucunun reddedeceği META/SIG çerçevesi hiç yazılmaz (açılamayan dosya üretilmez).
fn check_small(len: usize, max: u64) -> io::Result<()> {
    if len as u64 > max {
        return Err(io::Error::other("frame: metadata or signature context too large"));
    }
    Ok(())
}

fn hdr(kind: u8, len: u64) -> [u8; FRAME_HDR] {
    let mut h = [0u8; FRAME_HDR];
    h[0] = kind;
    h[1..].copy_from_slice(&len.to_be_bytes());
    h
}

/// Gönderici seçenekleri.
#[derive(Default)]
pub struct FrameOptions<'a> {
    pub meta: Option<Vec<u8>>,
    pub signer: Option<&'a SigningKey>,
    /// İmzanın bağlamı (ör. alıcı kimliklerinin art arda dizilişi).
    pub ctx: Vec<u8>,
    pub pad: bool,
    /// Dolguyu PADMÉ yerine **tam** bu toplam çerçeve boyuna getirir (inkâr edilebilir dosyada iki
    /// yarı eşit boyda olsun diye). Çerçeveler zaten daha uzunsa okuma hata verir.
    pub pad_to: Option<u64>,
    /// Boyut sınıfı: PADMÉ'den daha kaba, bilinçli seçilen boyut kovaları.
    pub size_class: Option<SizeClass>,
}

/// Çıktının görünen boyutu için kova.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeClass {
    /// Sonraki ikinin kuvveti, en az [`POW2_MIN`]: boyut yalnızca "hangi 2'nin kuvveti" olarak görünür.
    Pow2,
    /// Hep tam bu çerçeve boyu (içerik daha büyükse hata): aynı sınıftaki her dosya aynı boyda.
    Exact(u64),
}

/// `Pow2` sınıfının en küçük kovası.
pub const POW2_MIN: u64 = 64 * 1024;

impl SizeClass {
    /// "pow2" ya da bir boyut ("50M", "1G", "4096").
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("pow2") {
            return Some(Self::Pow2);
        }
        let t = s.trim();
        let (num, mul) = match t.chars().last()?.to_ascii_uppercase() {
            'K' => (&t[..t.len() - 1], 1u64 << 10),
            'M' => (&t[..t.len() - 1], 1 << 20),
            'G' => (&t[..t.len() - 1], 1 << 30),
            'T' => (&t[..t.len() - 1], 1 << 40),
            _ => (t, 1),
        };
        num.parse::<u64>().ok()?.checked_mul(mul).filter(|&v| v > 0).map(Self::Exact)
    }

    /// Dolgu öncesi `total` çerçeve boyu için hedef; sığmıyorsa `None`.
    pub fn target(self, total: u64) -> Option<u64> {
        match self {
            Self::Pow2 => total.max(POW2_MIN).checked_next_power_of_two(),
            Self::Exact(t) => (t >= total).then_some(t),
        }
    }
}

/// İmzasız, üst bilgisiz `len` baytlık düz metnin dolgu öncesi çerçeveli boyu (DATA başlıkları +
/// PAD + END başlıkları).
pub fn framed_len_unpadded(len: u64) -> u64 {
    len + len.div_ceil(DATA_FRAME as u64) * FRAME_HDR as u64 + 2 * FRAME_HDR as u64
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Meta,
    Data,
    Sig,
    Pad,
    PadBody,
    End,
    Done,
}

/// Düz metni çerçevelere saran okuyucu: şifreleyiciye `Read` olarak verilir.
pub struct FrameReader<'a, R> {
    inner: R,
    opts: FrameOptions<'a>,
    stage: Stage,
    /// Düz metin taşır: bırakılırken sıfırlanır, tam boyda ayrılır ki büyüyüp kopya bırakmasın.
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    emitted: u64,
    pad_left: u64,
    hasher: Sha512,
}

impl<'a, R: Read> FrameReader<'a, R> {
    pub fn new(inner: R, opts: FrameOptions<'a>) -> Self {
        let buf = Zeroizing::new(Vec::with_capacity(FRAME_HDR + DATA_FRAME));
        Self { inner, opts, stage: Stage::Meta, buf, pos: 0, emitted: 0, pad_left: 0, hasher: Sha512::new() }
    }

    /// Sıradaki çıktı parçasını `buf`'a hazırlar.
    fn refill(&mut self) -> io::Result<()> {
        self.buf.clear();
        self.pos = 0;
        while self.buf.is_empty() && self.stage != Stage::Done {
            match self.stage {
                Stage::Meta => {
                    if let Some(m) = &self.opts.meta {
                        check_small(m.len(), MAX_SMALL_FRAME)?;
                        self.buf.extend_from_slice(&hdr(KIND_META, m.len() as u64));
                        self.buf.extend_from_slice(m);
                    }
                    self.stage = Stage::Data;
                }
                Stage::Data => {
                    self.buf.resize(FRAME_HDR + DATA_FRAME, 0);
                    let n = crate::format::fill(&mut self.inner, &mut self.buf[FRAME_HDR..])?;
                    if n == 0 {
                        self.buf.clear();
                        self.stage = Stage::Sig;
                    } else {
                        self.buf.truncate(FRAME_HDR + n);
                        self.buf[..FRAME_HDR].copy_from_slice(&hdr(KIND_DATA, n as u64));
                        self.hasher.update(&self.buf[FRAME_HDR..]);
                    }
                }
                Stage::Sig => {
                    if let Some(sk) = self.opts.signer {
                        let dh = std::mem::take(&mut self.hasher).finalize();
                        let meta = self.opts.meta.as_deref().unwrap_or(&[]);
                        let d = signed_digest(meta, &self.opts.ctx, &dh);
                        let sig = sk.sign_digest(&d).map_err(io::Error::other)?;
                        let mut p = Vec::new();
                        put32(&mut p, &sk.verifying_key().to_bytes());
                        put32(&mut p, &self.opts.ctx);
                        put32(&mut p, &sig);
                        check_small(p.len(), MAX_SIG_FRAME)?;
                        self.buf.extend_from_slice(&hdr(KIND_SIG, p.len() as u64));
                        self.buf.extend_from_slice(&p);
                    }
                    self.stage = Stage::Pad;
                }
                Stage::Pad => {
                    if self.opts.pad || self.opts.pad_to.is_some() || self.opts.size_class.is_some() {
                        let total = self.emitted + 2 * FRAME_HDR as u64;
                        let too_big = || io::Error::other("frame: content larger than the padding target");
                        let target = match (self.opts.pad_to, self.opts.size_class) {
                            (Some(t), _) if t < total => return Err(too_big()),
                            (Some(t), _) => t,
                            (None, Some(c)) => c.target(total).ok_or_else(|| {
                                io::Error::other("frame: content larger than the size class (choose a bigger one)")
                            })?,
                            (None, None) => pad_target(total),
                        };
                        self.pad_left = target - total;
                        self.buf.extend_from_slice(&hdr(KIND_PAD, self.pad_left));
                        self.stage = Stage::PadBody;
                    } else {
                        self.stage = Stage::End;
                    }
                }
                Stage::PadBody => {
                    // Dolgu şifrenin içinde: sıfır bayt yeterli (şifreli hâli rastgele görünür).
                    let n = self.pad_left.min(DATA_FRAME as u64) as usize;
                    self.buf.resize(n, 0);
                    self.pad_left -= n as u64;
                    if self.pad_left == 0 {
                        self.stage = Stage::End;
                    }
                }
                Stage::End => {
                    self.buf.extend_from_slice(&hdr(KIND_END, 0));
                    self.stage = Stage::Done;
                }
                Stage::Done => {}
            }
        }
        self.emitted += self.buf.len() as u64;
        Ok(())
    }
}

impl<R: Read> Read for FrameReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() {
            self.refill()?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Çözülmüş çerçevelerden çıkan bilgi.
pub struct FrameInfo {
    pub meta: Option<Vec<u8>>,
    /// Geçerli imza varsa imzacının doğrulama anahtarı (imza [`FrameWriter::finish`] içinde doğrulandı).
    pub signer: Option<VerifyingKey>,
    /// İmzalı bağlam (imzacının şifrelediği alıcı listesi).
    pub ctx: Vec<u8>,
    /// Dolgu çıkarılmış veri uzunluğu.
    pub data_len: u64,
}

/// Çözücünün çıktısını alıp çerçeveleri ayrıştıran yazıcı: yalnızca DATA yükleri `inner`'a gider.
pub struct FrameWriter<W> {
    inner: W,
    head: [u8; FRAME_HDR],
    head_len: usize,
    kind: u8,
    left: u64,
    small: Vec<u8>,
    meta: Option<Vec<u8>>,
    sig: Option<Vec<u8>>,
    seen: u8, // en son görülen bölüm: 0 başlangıç, 1 meta, 2 veri, 3 imza, 4 dolgu, 5 son
    in_frame: bool,
    hasher: Sha512,
    data_len: u64,
}

struct Malformed;

/// Çerçeve başlığı ve sıra kuralı (saf fonksiyon; Kani tüm girdiler için doğrular).
/// `seen`: son görülen bölüm (0 başlangıç, 1 META, 2 DATA, 3 SIG, 4 PAD, 5 END).
/// Dönüş: (tür, uzunluk, yeni bölüm).
fn check_header(seen: u8, head: &[u8; FRAME_HDR]) -> core::result::Result<(u8, u64, u8), Malformed> {
    let kind = head[0];
    let len = u64::from_be_bytes([head[1], head[2], head[3], head[4], head[5], head[6], head[7], head[8]]);
    let section = match kind {
        KIND_META => 1,
        KIND_DATA => 2,
        KIND_SIG => 3,
        KIND_PAD => 4,
        KIND_END => 5,
        _ => return Err(Malformed),
    };
    // Sıra: META? DATA* SIG? PAD? END — her bölüm en fazla bir kez (DATA hariç).
    let ok = if section == 2 { seen <= 2 } else { section > seen };
    if !ok || seen == 5 {
        return Err(Malformed);
    }
    if (kind == KIND_META && len > MAX_SMALL_FRAME) || (kind == KIND_SIG && len > MAX_SIG_FRAME) {
        return Err(Malformed);
    }
    if kind == KIND_END && len != 0 {
        return Err(Malformed);
    }
    Ok((kind, len, section))
}

fn bad_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid frame structure")
}

impl<W: Write> FrameWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            head: [0; FRAME_HDR],
            head_len: 0,
            kind: 0,
            left: 0,
            small: Vec::new(),
            meta: None,
            sig: None,
            seen: 0,
            in_frame: false,
            hasher: Sha512::new(),
            data_len: 0,
        }
    }

    fn begin(&mut self) -> core::result::Result<(), Malformed> {
        let (kind, len, section) = check_header(self.seen, &self.head)?;
        self.seen = section;
        self.kind = kind;
        self.left = len;
        self.in_frame = len > 0;
        self.small.clear();
        if len == 0 {
            self.end_frame();
        }
        Ok(())
    }

    fn end_frame(&mut self) {
        self.in_frame = false;
        match self.kind {
            KIND_META => self.meta = Some(std::mem::take(&mut self.small)),
            KIND_SIG => self.sig = Some(std::mem::take(&mut self.small)),
            _ => {}
        }
    }

    /// Akış bittikten sonra çağrılır: END görülmüş olmalı; imza varsa doğrulanır.
    pub fn finish(mut self) -> Result<(W, FrameInfo)> {
        if self.seen != 5 || self.in_frame || self.head_len != 0 {
            return Err(Error::Format("Invalid frame structure (truncated)".into()));
        }
        self.inner.flush()?;
        let meta = self.meta.take();
        let dh = self.hasher.finalize();
        let (signer, ctx) = match self.sig {
            None => (None, Vec::new()),
            Some(p) => {
                let bad = || Error::Format("Invalid signature frame".into());
                let mut b = &p[..];
                let vk = take32(&mut b).ok_or_else(bad)?;
                let ctx = take32(&mut b).ok_or_else(bad)?;
                let sig = take32(&mut b).ok_or_else(bad)?;
                if !b.is_empty() {
                    return Err(bad());
                }
                let vk = VerifyingKey::from_bytes(vk)?;
                let d = signed_digest(meta.as_deref().unwrap_or(&[]), ctx, &dh);
                vk.verify_digest(&d, sig)?;
                (Some(vk), ctx.to_vec())
            }
        };
        Ok((self.inner, FrameInfo { meta, signer, ctx, data_len: self.data_len }))
    }
}

/// Ayrıştırma hatası: yapı bozuk ya da alttaki yazıcı hata verdi.
enum FeedError {
    Malformed,
    Io(io::Error),
}

impl<W: Write> FrameWriter<W> {
    /// Ayrıştırıcının çekirdeği (Kani bunu doğrular: hata yolunda yığın ayırma / `dyn Error` yok).
    fn feed(&mut self, mut b: &[u8]) -> core::result::Result<(), FeedError> {
        while !b.is_empty() {
            if !self.in_frame {
                if self.seen == 5 {
                    return Err(FeedError::Malformed);
                }
                let n = (FRAME_HDR - self.head_len).min(b.len());
                self.head[self.head_len..self.head_len + n].copy_from_slice(&b[..n]);
                self.head_len += n;
                b = &b[n..];
                if self.head_len == FRAME_HDR {
                    self.head_len = 0;
                    self.begin().map_err(|_| FeedError::Malformed)?;
                }
                continue;
            }
            let n = (self.left.min(b.len() as u64)) as usize;
            let (part, rest) = b.split_at(n);
            match self.kind {
                KIND_DATA => {
                    self.hasher.update(part);
                    self.data_len += n as u64;
                    self.inner.write_all(part).map_err(FeedError::Io)?;
                }
                KIND_META | KIND_SIG => self.small.extend_from_slice(part),
                _ => {} // PAD: atılır
            }
            self.left -= n as u64;
            b = rest;
            if self.left == 0 {
                self.end_frame();
            }
        }
        Ok(())
    }
}

impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self.feed(b) {
            Ok(()) => Ok(b.len()),
            Err(FeedError::Malformed) => Err(bad_frame()),
            Err(FeedError::Io(e)) => Err(e),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(data: &[u8], opts: FrameOptions) -> Vec<u8> {
        let mut v = Vec::new();
        FrameReader::new(data, opts).read_to_end(&mut v).unwrap();
        v
    }

    fn parse(framed: &[u8]) -> Result<(Vec<u8>, FrameInfo)> {
        let mut w = FrameWriter::new(Vec::new());
        // Küçük, düzensiz parçalarla yaz: başlıkların parça sınırına denk gelmesi de sınanır.
        for c in framed.chunks(7) {
            w.write_all(c)?;
        }
        w.finish()
    }

    /// Çıkan akıştaki DATA çerçevelerinin uzunlukları.
    fn data_frame_lens(f: &[u8]) -> Vec<usize> {
        let (mut pos, mut out) = (0, Vec::new());
        while pos < f.len() {
            let len = u64::from_be_bytes(f[pos + 1..pos + 9].try_into().unwrap()) as usize;
            if f[pos] == KIND_DATA {
                out.push(len);
            }
            pos += FRAME_HDR + len;
        }
        out
    }

    #[test]
    fn framing_sizes_and_reader_errors() {
        for len in [0usize, 1, DATA_FRAME, DATA_FRAME + 1, 5 * DATA_FRAME + 3] {
            let data = vec![1u8; len];
            let mut out = Vec::new();
            // &[u8] okuyucusu tek seferde tamponun tamamını doldurur: çerçeve yine ≤ 64 KiB olmalı.
            // Hedef tam `framed_len_unpadded` ise dolgu gövdesi boştur (inkâr edilebilir dosya buna dayanır).
            let exact = framed_len_unpadded(len as u64);
            let opts = FrameOptions { pad_to: Some(exact), ..Default::default() };
            FrameReader::new(&data[..], opts).read_to_end(&mut out).unwrap();
            assert_eq!(out.len() as u64, exact, "len {len}");
            let short = FrameOptions { pad_to: Some(exact - 1), ..Default::default() };
            assert!(FrameReader::new(&data[..], short).read_to_end(&mut Vec::new()).is_err(), "len {len}");
            let lens = data_frame_lens(&out);
            assert!(lens.iter().all(|&l| l > 0 && l <= DATA_FRAME), "{lens:?}");
            assert_eq!(lens.iter().sum::<usize>(), len);
        }
        // Kesilen (Interrupted) okuma yeniden denenir; diğer hatalar yukarı iletilir (döngü yok).
        struct Flaky(u8);
        impl Read for Flaky {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                self.0 = self.0.saturating_add(1);
                match self.0 {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    2 => {
                        b[0] = 42;
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("disk gone"))
            }
        }
        let mut out = Vec::new();
        FrameReader::new(Flaky(0), FrameOptions::default()).read_to_end(&mut out).unwrap();
        assert_eq!(data_frame_lens(&out), [1]);
        assert!(FrameReader::new(Broken, FrameOptions::default()).read_to_end(&mut Vec::new()).is_err());
    }

    #[test]
    fn writer_flush_reaches_inner() {
        #[derive(Default)]
        struct Counting(usize);
        impl Write for Counting {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0 += 1;
                Ok(())
            }
        }
        let mut w = FrameWriter::new(Counting::default());
        w.flush().unwrap();
        assert_eq!(w.inner.0, 1);
    }

    #[test]
    fn take32_boundaries() {
        let mut b: &[u8] = &[];
        assert!(take32(&mut b).is_none());
        let mut b: &[u8] = &[0, 0, 0];
        assert!(take32(&mut b).is_none());
        // Tam 4 bayt, uzunluk 0: boş alan geçerlidir, geriye bir şey kalmaz.
        let mut b: &[u8] = &[0, 0, 0, 0];
        assert_eq!(take32(&mut b), Some(&[][..]));
        assert!(b.is_empty());
        // Uzunluk kalan bayttan büyük (1, 3, 4 fazla): reddedilir, panik yok.
        for extra in [1u8, 3, 4] {
            let mut v = vec![0, 0, 0, 2 + extra, 7, 8];
            v.truncate(6);
            let mut b: &[u8] = &v;
            assert!(take32(&mut b).is_none(), "extra {extra}");
        }
        let mut b: &[u8] = &[0, 0, 0, 2, 7, 8, 9];
        assert_eq!(take32(&mut b), Some(&[7u8, 8][..]));
        assert_eq!(b, &[9]);
    }

    #[test]
    fn recipient_id_matches_format_md() {
        let want: [u8; 32] = Sha256::new().chain_update(b"kaotik-recipient-v1").chain_update(b"pk").finalize().into();
        assert_eq!(recipient_id(b"pk"), want);
        assert_ne!(recipient_id(b"pk"), recipient_id(b"pl"));
    }

    #[test]
    fn size_classes() {
        assert_eq!(SizeClass::parse("pow2"), Some(SizeClass::Pow2));
        assert_eq!(SizeClass::parse("POW2"), Some(SizeClass::Pow2));
        assert_eq!(SizeClass::parse("3K"), Some(SizeClass::Exact(3 << 10)));
        assert_eq!(SizeClass::parse("3k"), Some(SizeClass::Exact(3 << 10)));
        assert_eq!(SizeClass::parse("2G"), Some(SizeClass::Exact(2 << 30)));
        assert_eq!(SizeClass::parse("5T"), Some(SizeClass::Exact(5 << 40)));
        assert_eq!(SizeClass::parse("20000000T"), None); // taşma
        assert_eq!(SizeClass::parse("16M"), Some(SizeClass::Exact(16 << 20)));
        assert_eq!(SizeClass::parse("4096"), Some(SizeClass::Exact(4096)));
        assert_eq!(SizeClass::parse("0"), None);
        assert_eq!(SizeClass::parse("x"), None);
        assert_eq!(SizeClass::Pow2.target(1), Some(POW2_MIN));
        assert_eq!(SizeClass::Pow2.target(POW2_MIN + 1), Some(2 * POW2_MIN));
        assert_eq!(SizeClass::Exact(100).target(101), None);
        // Uçtan uca: farklı boyutlu içerikler aynı çerçeve boyunda.
        let mut sizes = Vec::new();
        for len in [0usize, 1, 5000, 60_000] {
            let opts = FrameOptions { size_class: Some(SizeClass::Pow2), ..Default::default() };
            let mut out = Vec::new();
            FrameReader::new(&vec![9u8; len][..], opts).read_to_end(&mut out).unwrap();
            sizes.push(out.len());
        }
        assert!(sizes.iter().all(|&s| s as u64 == POW2_MIN), "{sizes:?}");
        let opts = FrameOptions { size_class: Some(SizeClass::Exact(1000)), ..Default::default() };
        assert!(FrameReader::new(&vec![0u8; 2000][..], opts).read_to_end(&mut Vec::new()).is_err());
    }

    #[test]
    fn padme_properties() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        for l in (2u64..5000).chain([1_000_003, 1 << 30, (1 << 40) + 12345, u64::MAX / 3]) {
            let p = padme(l);
            assert!(p >= l, "{l}");
            assert!((p - l) as f64 <= l as f64 * 0.12 + 1.0, "{l} → {p}");
            assert_eq!(padme(p), p, "idempotent {l}");
        }
        assert_eq!(padme(1_000_003), padme(1_000_900));
        // Taşma kolu: yuvarlama sığmıyorsa boyut korunur (eskiden daha küçük bir değer dönüyordu).
        for l in [u64::MAX, u64::MAX - 1, u64::MAX - (1 << 56)] {
            assert!(padme(l) >= l, "{l}");
        }
        // Farklı boyut sayısı küçüktür: 1 MiB civarındaki 1000 boyut yalnızca birkaç kovaya düşer.
        let mut buckets: Vec<u64> = (1_000_000..1_001_000).map(padme).collect();
        buckets.dedup();
        assert!(buckets.len() <= 2, "{}", buckets.len());
    }

    #[test]
    fn roundtrip_plain_padded_signed() {
        let sk = SigningKey::generate().unwrap();
        for len in [0usize, 1, DATA_FRAME - 1, DATA_FRAME, 3 * DATA_FRAME + 17] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let opts = FrameOptions { meta: Some(b"m".to_vec()), signer: Some(&sk), ctx: vec![7; 32], pad: true, pad_to: None, size_class: None };
            let framed = frame(&data, opts);
            assert_eq!(framed.len() as u64, pad_target(framed.len() as u64), "padded to PADMÉ size");
            assert!(framed.len() as u64 >= MIN_PADDED);
            let (out, info) = parse(&framed).unwrap();
            assert_eq!(out, data);
            assert_eq!(info.meta.as_deref(), Some(&b"m"[..]));
            assert_eq!(info.ctx, vec![7; 32]);
            assert_eq!(info.data_len, len as u64);
            assert_eq!(info.signer.unwrap().fingerprint(), sk.verifying_key().fingerprint());

            let (out, info) = parse(&frame(&data, FrameOptions::default())).unwrap();
            assert_eq!(out, data);
            assert!(info.signer.is_none() && info.meta.is_none());
        }
    }

    #[test]
    fn every_truncation_rejected_and_small_frame_limit() {
        let full = frame(&[3u8; 300], FrameOptions { meta: Some(b"mm".to_vec()), pad: true, ..Default::default() });
        assert!(parse(&full).is_ok());
        // Başlık ortasında, çerçeve ortasında ya da END'den önce: her kesim reddedilir.
        for cut in 0..full.len() {
            assert!(parse(&full[..cut]).is_err(), "cut {cut}");
        }
        // META yükü en çok tam 64 KiB (SIG: 128 KiB).
        let max = MAX_SMALL_FRAME as usize;
        let at = frame(b"x", FrameOptions { meta: Some(vec![0; max]), ..Default::default() });
        assert_eq!(parse(&at).unwrap().1.meta.map(|m| m.len()), Some(max));
        // Bir fazlasını yazıcı da okuyucu da reddeder.
        let mut out = Vec::new();
        let over = FrameOptions { meta: Some(vec![0; max + 1]), ..Default::default() };
        assert!(FrameReader::new(&b"x"[..], over).read_to_end(&mut out).is_err());
        let mut forged = hdr(KIND_META, max as u64 + 1).to_vec();
        forged.resize(FRAME_HDR + max + 1, 0);
        forged.extend_from_slice(&hdr(KIND_END, 0));
        assert!(parse(&forged).is_err());
        let sk = SigningKey::generate().unwrap();
        // En kalabalık alıcı listesi (alıcı başına 32 bayt) imza çerçevesine sığar.
        let ctx = vec![7u8; crate::keyfile::MAX_RECIPIENTS * 32];
        let most = frame(b"x", FrameOptions { signer: Some(&sk), ctx: ctx.clone(), ..Default::default() });
        assert_eq!(parse(&most).unwrap().1.ctx, ctx);
        let over = FrameOptions { signer: Some(&sk), ctx: vec![7; MAX_SIG_FRAME as usize], ..Default::default() };
        assert!(FrameReader::new(&b"x"[..], over).read_to_end(&mut Vec::new()).is_err());
    }

    #[test]
    fn signed_context_limit_covers_every_allowed_recipient_count() {
        let sk = SigningKey::generate().unwrap();
        let sig_len = |ctx: usize| {
            let f = frame(b"", FrameOptions { signer: Some(&sk), ctx: vec![7; ctx], ..Default::default() });
            (f.len() - 2 * FRAME_HDR, f)
        };
        // En çok alıcı: açılabilmeli (eskiden 885'ten sonrası yazılıyor ama açılamıyordu).
        let full = 32 * crate::keyfile::MAX_RECIPIENTS;
        let (len, f) = sig_len(full);
        assert_eq!(parse(&f).unwrap().1.ctx.len(), full);
        // Tam sınır kabul; bir fazlası ne yazılır ne okunur.
        let at = MAX_SIG_FRAME as usize - (len - full);
        let (len, f) = sig_len(at);
        assert_eq!(len as u64, MAX_SIG_FRAME);
        assert!(parse(&f).is_ok());
        let over = FrameOptions { signer: Some(&sk), ctx: vec![7; at + 1], ..Default::default() };
        assert!(FrameReader::new(&b""[..], over).read_to_end(&mut Vec::new()).is_err());
        assert!(check_header(0, &hdr(KIND_SIG, MAX_SIG_FRAME + 1)).is_err());
    }

    #[test]
    fn rejects_bad_structure_and_forged_signature() {
        let sk = SigningKey::generate().unwrap();
        let data = vec![5u8; 1000];
        let good = frame(&data, FrameOptions { signer: Some(&sk), ctx: vec![1; 32], ..Default::default() });
        // Eksik END (kesme).
        assert!(parse(&good[..good.len() - FRAME_HDR]).is_err());
        assert!(parse(&good[..good.len() - 1]).is_err());
        // END sonrası bayt.
        let mut ext = good.clone();
        ext.push(0);
        assert!(parse(&ext).is_err());
        // Bilinmeyen tür.
        let mut unk = good.clone();
        unk[0] = 9;
        assert!(parse(&unk).is_err());
        // Veri değişti → imza tutmaz.
        let mut t = good.clone();
        t[FRAME_HDR + 10] ^= 1;
        assert!(parse(&t).is_err());
        // İmzalı bağlamı değiştirmek (alıcı listesini sahtelemek) → imza tutmaz.
        let ctx_pos = good.windows(32).position(|w| w == [1u8; 32]).unwrap();
        let mut t = good.clone();
        t[ctx_pos] ^= 1;
        assert!(parse(&t).is_err());
        // Sıra: imzadan sonra veri yasak; iki META yasak.
        let mut v = frame(b"", FrameOptions { signer: Some(&sk), ..Default::default() });
        v.truncate(v.len() - FRAME_HDR);
        v.extend_from_slice(&hdr(KIND_DATA, 1));
        v.push(0);
        v.extend_from_slice(&hdr(KIND_END, 0));
        assert!(parse(&v).is_err());
        let mut v = [hdr(KIND_META, 0), hdr(KIND_META, 0), hdr(KIND_END, 0)].concat();
        assert!(parse(&v).is_err());
        v.drain(..FRAME_HDR);
        assert!(parse(&v).is_ok());
        // END uzunluğu sıfır olmalı; aşırı büyük META reddedilir.
        assert!(parse(&hdr(KIND_END, 1)).is_err());
        assert!(parse(&hdr(KIND_META, MAX_SMALL_FRAME + 1)).is_err());
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// PADMÉ: her uzunluk için sonuç ≥ girdi, ek yük ≤ girdi/8 (+1), ve sonuç sabit noktadır.
    #[kani::proof]
    fn padme_bounds() {
        let l: u64 = kani::any();
        let p = padme(l);
        // Her girdide: dolgu boyutu asla küçültmez (taşma kolu dahil).
        assert!(p >= l);
        if l < (1u64 << 62) {
            assert!(p - l <= l / 8 + 1);
            assert_eq!(padme(p), p);
        }
    }

    /// Uzunluk önekli alan okuyucusu her girdide güvenli.
    #[kani::proof]
    #[kani::unwind(2)]
    fn take32_never_panics() {
        let buf: [u8; 10] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let mut b = &buf[..len];
        if let Some(f) = take32(&mut b) {
            assert_eq!(f.len() + b.len() + 4, len);
        }
    }

    /// Sıra kuralı, art arda gelen HER başlık dizisi için: bölümler yalnızca ileri gider (DATA
    /// tekrarlanabilir), END'den sonra hiçbir şey kabul edilmez, END'in uzunluğu 0'dır, imza ve üst
    /// bilgi sınırı aşılamaz; panik yoktur.
    #[kani::proof]
    fn header_order_rules() {
        let mut seen = 0u8;
        let mut sigs = 0;
        for _ in 0..4 {
            let head: [u8; FRAME_HDR] = kani::any();
            let before = seen;
            match check_header(seen, &head) {
                Ok((kind, len, section)) => {
                    assert!(before != 5, "nothing after END");
                    assert!(section > before || (section == 2 && before == 2));
                    assert!(kind != KIND_END || len == 0);
                    assert!(kind != KIND_META || len <= MAX_SMALL_FRAME);
                    assert!(kind != KIND_SIG || len <= MAX_SIG_FRAME);
                    assert!(kind != KIND_META || before == 0, "META only first");
                    sigs += usize::from(kind == KIND_SIG);
                    seen = section;
                }
                Err(_) => break,
            }
        }
        assert!(sigs <= 1, "at most one signature");
    }
}
