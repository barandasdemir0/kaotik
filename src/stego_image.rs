//! Steganografi için resim taşıyıcıları: PNG, BMP, PPM/PGM.
//!
//! Gizli bitler yalnızca renk örneklerinin (kanal değerlerinin) en düşük bitlerine yazılır: başlık,
//! alfa kanalı, satır dolgusu ve diğer bütün baytlar olduğu gibi kalır, çıktı yine geçerli bir
//! resimdir. BMP ve PPM/PGM'de dosya yerinde değişir (aynı boy, yalnızca örnek baytları); PNG'de
//! pikseller çözülür ve aynı biçimde yeniden sıkıştırılır (IHDR ve öteki bütün parçalar aynen kalır,
//! IDAT yeniden yazılır).
//!
//! Desteklenenler: PNG gri, RGB, gri+alfa, RGBA (8 ya da 16 bit, taramasız); BMP 24 ve 32 bit
//! (sıkıştırmasız); PPM (P6) ve PGM (P5), en büyük değer 255 ya da 65535. 16 bitte gizli bit örneğin
//! alt baytındadır. Bitleri koruyamayan biçimler (JPEG, GIF, WebP, paletli ya da 8 bitten az PNG,
//! taramalı PNG, sıkıştırılmış BMP) açık bir hatayla reddedilir.
//!
//! Sıkıştırma için dış bağımlılık yoktur: RFC 1950/1951 (zlib, deflate) burada uygulanır. Çözücü
//! saldırganın dosyasını okur: her uzunluk denetlenir, çıktı IHDR'nin söylediği boyla sınırlıdır.

/// Çözülmüş resmin en büyük ham boyu (taşma ve bellek tüketimine karşı).
const MAX_RAW: usize = 1 << 30;

/// Örneklerin tuvaldeki yeri: `base + satır × stride + piksel × pixel + kanal × channel + low`.
#[derive(Clone, Copy, Debug)]
struct Layout {
    base: usize,
    stride: usize,
    width: usize,
    pixel: usize,
    channels: usize,
    channel: usize,
    low: usize,
    rows: usize,
}

impl Layout {
    fn samples(&self) -> usize {
        self.rows * self.width * self.channels
    }

    fn offset(&self, i: usize) -> usize {
        let per_row = self.width * self.channels;
        let (row, rest) = (i / per_row, i % per_row);
        self.base + row * self.stride + rest / self.channels * self.pixel + rest % self.channels * self.channel + self.low
    }
}

/// PNG'yi yeniden yazmak için gerekenler.
struct Png {
    /// Özgün dosyadaki bütün parçalar (uzunluk, tür, veri, CRC dahil ham baytlar) ve türleri.
    chunks: Vec<([u8; 4], std::ops::Range<usize>)>,
    file: Vec<u8>,
    height: usize,
    /// Satır başına bayt (süzgeç baytı hariç) ve piksel başına bayt (süzgeç için).
    row: usize,
    bpp: usize,
}

/// Gizli bit yazılabilecek resim.
pub struct Image {
    canvas: Vec<u8>,
    layout: Layout,
    png: Option<Png>,
}

/// Hata iletilerinde pikseller yazılmaz.
impl std::fmt::Debug for Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Image({} samples)", self.samples())
    }
}

impl Image {
    /// Örnek (gizli bit yeri) sayısı.
    pub fn samples(&self) -> usize {
        self.layout.samples()
    }

    /// `i`. örneğin bayt değeri (16 bitte alt bayt).
    pub fn value(&self, i: usize) -> u8 {
        self.canvas[self.layout.offset(i)]
    }

    /// `i`. örneğin en düşük biti.
    pub fn bit(&self, i: usize) -> u8 {
        self.value(i) & 1
    }

    /// `i`. örneğin en düşük bitini `bit` yapar. Değer ±1 değişir (LSB eşleme): `up` 1 ise artar,
    /// 0 ise azalır; 0 ve 255 sınırlarında tek yön vardır. Bit zaten doğruysa değer değişmez.
    pub fn set(&mut self, i: usize, bit: u8, up: u8) {
        let b = &mut self.canvas[self.layout.offset(i)];
        if *b & 1 != bit & 1 {
            *b = match *b {
                0 => 1,
                255 => 254,
                v if up == 1 => v + 1,
                v => v - 1,
            };
        }
    }

    /// Resmi dosya olarak yazar.
    pub fn encode(self) -> Vec<u8> {
        match self.png {
            None => self.canvas,
            Some(p) => p.encode(&self.canvas),
        }
    }
}

/// Dosya desteklenen bir resim mi: `Ok(None)` resim değil (ya da tanınmayan biçim), `Err` tanınan ama
/// gizli bitleri koruyamayan ya da bozuk bir resim.
pub fn open(file: &[u8]) -> Result<Option<Image>, String> {
    if file.starts_with(b"\x89PNG\r\n\x1a\n") {
        return open_png(file).map(Some);
    }
    if file.starts_with(b"BM") && file.len() >= 30 {
        return open_bmp(file).map(Some);
    }
    if file.len() >= 3 && file[0] == b'P' && file[1].is_ascii_digit() && file[2].is_ascii_whitespace() {
        return open_pnm(file).map(Some);
    }
    let lossy = |name: &str| Err(format!("{name} carriers are not supported (hidden bits would not survive); use PNG, BMP or PPM/PGM"));
    if file.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return lossy("JPEG");
    }
    if file.starts_with(b"GIF87a") || file.starts_with(b"GIF89a") {
        return lossy("GIF");
    }
    if file.len() >= 12 && &file[..4] == b"RIFF" && &file[8..12] == b"WEBP" {
        return lossy("WebP");
    }
    Ok(None)
}

fn unsupported(what: &str) -> String {
    format!("{what} is not supported as a stego carrier; use 8/16-bit grey, RGB or RGBA PNG, 24/32-bit BMP or PPM/PGM")
}

fn le16(b: &[u8], at: usize) -> usize {
    u16::from_le_bytes([b[at], b[at + 1]]) as usize
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4"))
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4"))
}

// --- BMP ---------------------------------------------------------------------------------------

fn open_bmp(f: &[u8]) -> Result<Image, String> {
    let bad = || "Malformed BMP".to_string();
    f.get(..54).ok_or_else(bad)?;
    let (data, header) = (le32(f, 10) as usize, le32(f, 14) as usize);
    if header < 40 {
        return Err(unsupported("OS/2 BMP"));
    }
    let (width, height) = (le32(f, 18) as i32, le32(f, 22) as i32);
    let (planes, bits, compression) = (le16(f, 26), le16(f, 28), le32(f, 30));
    if width <= 0 || height == 0 || planes != 1 {
        return Err(bad());
    }
    match (bits, compression) {
        (24, 0) | (32, 0) => {}
        (32, 3) => {
            // Renk maskeleri (bilgi başlığının hemen ardında ya da V4/V5 başlığının içinde, ikisi de
            // 54. baytta) olağan B, G, R baytlarını göstermeli; 4. bayt alfa ya da boş.
            let m = f.get(54..66).ok_or_else(bad)?;
            if (le32(m, 0), le32(m, 4), le32(m, 8)) != (0xFF0000, 0xFF00, 0xFF) {
                return Err(unsupported("BMP with custom colour masks"));
            }
        }
        (b, 0) => return Err(unsupported(&format!("{b}-bit BMP"))),
        _ => return Err(unsupported("Compressed BMP")),
    }
    let (w, h, pixel) = (width as usize, height.unsigned_abs() as usize, bits / 8);
    let stride = w.checked_mul(bits).and_then(|b| b.checked_add(31)).ok_or_else(bad)? / 32 * 4;
    let end = stride.checked_mul(h).and_then(|n| n.checked_add(data)).ok_or_else(bad)?;
    if data < 14 + header || end > f.len() {
        return Err(bad());
    }
    let layout = Layout { base: data, stride, width: w, pixel, channels: 3, channel: 1, low: 0, rows: h };
    Ok(Image { canvas: f.to_vec(), layout, png: None })
}

// --- PPM / PGM -----------------------------------------------------------------------------------

fn open_pnm(f: &[u8]) -> Result<Image, String> {
    let bad = || "Malformed PPM/PGM".to_string();
    let channels = match f[1] {
        b'5' => 1,
        b'6' => 3,
        _ => return Err(unsupported(&format!("P{} image", f[1] as char))),
    };
    // Başlık: sihirli sayı, genişlik, yükseklik, en büyük değer; araya boşluk ve # yorumları.
    let mut at = 2;
    let mut field = || -> Result<usize, String> {
        loop {
            match f.get(at) {
                Some(c) if c.is_ascii_whitespace() => at += 1,
                Some(b'#') => {
                    while f.get(at).is_some_and(|&c| c != b'\n' && c != b'\r') {
                        at += 1;
                    }
                }
                _ => break,
            }
        }
        let start = at;
        while f.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        // Boş ya da usize'a sığmayan sayı ayrıştırılamaz.
        std::str::from_utf8(&f[start..at]).map_err(|_| bad())?.parse().map_err(|_| bad())
    };
    let (w, h, max) = (field()?, field()?, field()?);
    // Değerden sonra tam bir boşluk karakteri, sonra veri.
    if w == 0 || h == 0 || !f.get(at).is_some_and(u8::is_ascii_whitespace) {
        return Err(bad());
    }
    let base = at + 1;
    let bytes = match max {
        255 => 1,
        65535 => 2,
        _ => return Err(unsupported(&format!("PPM/PGM with maximum value {max}"))),
    };
    let stride = w.checked_mul(channels * bytes).ok_or_else(bad)?;
    let end = stride.checked_mul(h).and_then(|n| n.checked_add(base)).ok_or_else(bad)?;
    if end > f.len() {
        return Err(bad());
    }
    let layout = Layout { base, stride, width: w, pixel: channels * bytes, channels, channel: bytes, low: bytes - 1, rows: h };
    Ok(Image { canvas: f.to_vec(), layout, png: None })
}

// --- PNG -----------------------------------------------------------------------------------------

fn open_png(f: &[u8]) -> Result<Image, String> {
    let bad = |why: &str| format!("Malformed PNG: {why}");
    let mut chunks = Vec::new();
    let mut idat = Vec::new();
    let mut ihdr: Option<&[u8]> = None;
    let (mut at, mut idat_done) = (8usize, false);
    loop {
        if f.len() - at < 12 {
            return Err(bad("truncated"));
        }
        let len = be32(f, at) as usize;
        if f.len() - at - 12 < len {
            return Err(bad("chunk length"));
        }
        let kind: [u8; 4] = f[at + 4..at + 8].try_into().expect("4");
        let data = &f[at + 8..at + 8 + len];
        if crc32(&f[at + 4..at + 8 + len]) != be32(f, at + 8 + len) {
            return Err(bad("chunk checksum"));
        }
        if chunks.is_empty() != (&kind == b"IHDR") {
            return Err(bad("IHDR must come first"));
        }
        match &kind {
            b"IHDR" => ihdr = Some(data),
            b"IDAT" if idat_done => return Err(bad("IDAT chunks must be consecutive")),
            b"IDAT" => idat.extend_from_slice(data),
            _ if !idat.is_empty() => idat_done = true,
            _ => {}
        }
        chunks.push((kind, at..at + 12 + len));
        at += 12 + len;
        if &kind == b"IEND" {
            break;
        }
    }
    if at != f.len() {
        return Err(bad("data after IEND"));
    }
    let h = ihdr.filter(|h| h.len() == 13).ok_or_else(|| bad("IHDR"))?;
    let (width, height) = (be32(h, 0) as usize, be32(h, 4) as usize);
    let (depth, color, interlace) = (h[8], h[9], h[12]);
    // Çok büyük boyutları ham boy sınırı (MAX_RAW) yakalar.
    if width == 0 || height == 0 || h[10] != 0 || h[11] != 0 || interlace > 1 {
        return Err(bad("IHDR"));
    }
    let channels = match color {
        0 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        3 => return Err(unsupported("Palette PNG")),
        _ => return Err(bad("colour type")),
    };
    if !matches!((color, depth), (0, 1 | 2 | 4 | 8 | 16) | (2 | 4 | 6, 8 | 16)) {
        return Err(bad("bit depth"));
    }
    if depth < 8 {
        return Err(unsupported(&format!("{depth}-bit PNG")));
    }
    if interlace == 1 {
        return Err(unsupported("Interlaced PNG"));
    }
    if idat.is_empty() {
        return Err(bad("no image data"));
    }
    let bytes = depth as usize / 8;
    let bpp = channels * bytes;
    let row = width.checked_mul(bpp).ok_or_else(|| bad("size"))?;
    let raw_len = row.checked_add(1).and_then(|r| r.checked_mul(height)).filter(|&n| n <= MAX_RAW).ok_or_else(|| bad("too large"))?;
    let raw = zlib_decompress(&idat, raw_len).map_err(bad)?;
    if raw.len() != raw_len {
        return Err(bad("image data length"));
    }
    let canvas = unfilter(&raw, height, row, bpp).ok_or_else(|| bad("filter type"))?;
    // Alfa kanalı (gri+alfa ve RGBA'da son kanal) kullanılmaz.
    let used = if color & 4 != 0 { channels - 1 } else { channels };
    let layout = Layout { base: 0, stride: row, width, pixel: bpp, channels: used, channel: bytes, low: bytes - 1, rows: height };
    let png = Png { chunks, file: f.to_vec(), height, row, bpp };
    Ok(Image { canvas, layout, png: Some(png) })
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i16 + b as i16 - c as i16;
    let (pa, pb, pc) = ((p - a as i16).abs(), (p - b as i16).abs(), (p - c as i16).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Süzgeç baytlı satırlardan düz pikseller. `None`: bilinmeyen süzgeç türü.
fn unfilter(raw: &[u8], height: usize, row: usize, bpp: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; height * row];
    for y in 0..height {
        let line = &raw[y * (row + 1)..(y + 1) * (row + 1)];
        let (kind, src) = (line[0], &line[1..]);
        let (done, cur) = out.split_at_mut(y * row);
        let prev = if y == 0 { None } else { Some(&done[(y - 1) * row..]) };
        let cur = &mut cur[..row];
        for x in 0..row {
            let a = if x >= bpp { cur[x - bpp] } else { 0 };
            let b = prev.map_or(0, |p| p[x]);
            let c = if x >= bpp { prev.map_or(0, |p| p[x - bpp]) } else { 0 };
            let pred = match kind {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((a as u16 + b as u16) / 2) as u8,
                4 => paeth(a, b, c),
                _ => return None,
            };
            cur[x] = src[x].wrapping_add(pred);
        }
    }
    Some(out)
}

/// Her satıra beş süzgeçten mutlak değer toplamı en küçük olanı (PNG belirtiminin önerdiği yol).
fn filter(pixels: &[u8], height: usize, row: usize, bpp: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(height * (row + 1));
    let mut trial = vec![0u8; row];
    let mut best = vec![0u8; row];
    for y in 0..height {
        let cur = &pixels[y * row..(y + 1) * row];
        let prev = if y == 0 { None } else { Some(&pixels[(y - 1) * row..y * row]) };
        let mut best_kind = 0u8;
        let mut best_cost = u64::MAX;
        for kind in 0..5u8 {
            let mut cost = 0u64;
            for x in 0..row {
                let a = if x >= bpp { cur[x - bpp] } else { 0 };
                let b = prev.map_or(0, |p| p[x]);
                let c = if x >= bpp { prev.map_or(0, |p| p[x - bpp]) } else { 0 };
                let pred = match kind {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => ((a as u16 + b as u16) / 2) as u8,
                    _ => paeth(a, b, c),
                };
                trial[x] = cur[x].wrapping_sub(pred);
                cost += (trial[x] as i8).unsigned_abs() as u64;
            }
            if cost < best_cost {
                (best_cost, best_kind) = (cost, kind);
                best.copy_from_slice(&trial);
            }
        }
        out.push(best_kind);
        out.extend_from_slice(&best);
    }
    out
}

impl Png {
    /// Özgün parçalar aynen; IDAT'ların yerine yeni pikseller tek sırada (en çok 64 KiB'lık parçalar).
    fn encode(&self, pixels: &[u8]) -> Vec<u8> {
        let data = zlib_compress(&filter(pixels, self.height, self.row, self.bpp));
        let mut out = self.file[..8].to_vec();
        let mut wrote = false;
        for (kind, range) in &self.chunks {
            if kind == b"IDAT" {
                if !wrote {
                    for part in data.chunks(1 << 16) {
                        put_chunk(&mut out, b"IDAT", part);
                    }
                    wrote = true;
                }
            } else {
                out.extend_from_slice(&self.file[range.clone()]);
            }
        }
        out
    }
}

fn put_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[n] = c;
        n += 1;
    }
    t
};

/// PNG/zlib CRC-32 (ISO 3309).
fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |c, &b| CRC_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8))
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for block in data.chunks(5552) {
        for &x in block {
            a += x as u32;
            b += a;
        }
        (a, b) = (a % 65521, b % 65521);
    }
    (b << 16) + a
}

// --- zlib / deflate çözücü (RFC 1950, 1951) ------------------------------------------------------

/// `max` bayttan uzun çıktı reddedilir.
fn zlib_decompress(data: &[u8], max: usize) -> Result<Vec<u8>, &'static str> {
    let [cmf, flg, ..] = *data else {
        return Err("zlib stream too short");
    };
    if cmf & 0x0F != 8 || cmf >> 4 > 7 || !(cmf as u16 * 256 + flg as u16).is_multiple_of(31) || flg & 0x20 != 0 {
        return Err("zlib header");
    }
    let mut r = BitReader { data: &data[2..], pos: 0, buf: 0, cnt: 0 };
    let out = inflate(&mut r, max)?;
    let end = 2 + r.pos;
    if data.len() - end != 4 || be32(data, end) != adler32(&out) {
        return Err("zlib checksum");
    }
    Ok(out)
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    cnt: u32,
}

impl BitReader<'_> {
    fn bits(&mut self, n: u32) -> Result<u32, &'static str> {
        while self.cnt < n {
            let b = *self.data.get(self.pos).ok_or("deflate stream truncated")?;
            self.pos += 1;
            self.buf |= (b as u32) << self.cnt;
            self.cnt += 8;
        }
        let v = self.buf & ((1u64 << n) - 1) as u32;
        self.buf = if n == 32 { 0 } else { self.buf >> n };
        self.cnt -= n;
        Ok(v)
    }
}

/// Kanonik Huffman kodu: her uzunlukta kaç kod ve sembollerin kod sırası.
struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    /// `lengths[s]`: `s` sembolünün kod uzunluğu (0 = yok). Fazla dolu kod reddedilir; eksik kod
    /// yalnızca tek kodluysa kabul edilir (RFC 1951'in izin verdiği tek uzaklık kodu).
    fn new(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[l as usize] += 1;
        }
        let mut left: i32 = 1;
        for &c in &count[1..] {
            left = left * 2 - c as i32;
            if left < 0 {
                return Err("over-subscribed Huffman code");
            }
        }
        let used = lengths.len() as u16 - count[0];
        if left > 0 && used > 1 {
            return Err("incomplete Huffman code");
        }
        let mut offs = [0u16; 16];
        for l in 1..15 {
            offs[l + 1] = offs[l] + count[l];
        }
        let mut symbol = vec![0u16; used as usize];
        for (s, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbol[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, r: &mut BitReader) -> Result<usize, &'static str> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= r.bits(1)? as i32;
            let count = self.count[len] as i32;
            if code - count < first {
                return Ok(self.symbol[(index + code - first) as usize] as usize);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid Huffman code")
    }
}

const LEN_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] =
    [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
/// Kod uzunluğu kodlarının yazılış sırası.
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn fixed_lengths() -> ([u8; 288], [u8; 32]) {
    let mut lit = [8u8; 288];
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    // Uzaklık: 32 kod (30 ve 31 geçersiz ama kod tamdır).
    (lit, [5u8; 32])
}

fn inflate(r: &mut BitReader, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = r.bits(1)?;
        match r.bits(2)? {
            0 => {
                (r.buf, r.cnt) = (0, 0); // bayt sınırına
                let p = r.pos;
                let h = r.data.get(p..p + 4).ok_or("deflate stream truncated")?;
                let len = u16::from_le_bytes([h[0], h[1]]);
                if len != !u16::from_le_bytes([h[2], h[3]]) {
                    return Err("stored block length");
                }
                let src = r.data.get(p + 4..p + 4 + len as usize).ok_or("deflate stream truncated")?;
                if out.len() + src.len() > max {
                    return Err("image data too long");
                }
                out.extend_from_slice(src);
                r.pos = p + 4 + len as usize;
            }
            1 => {
                let (lit, dist) = fixed_lengths();
                codes(r, &mut out, &Huffman::new(&lit)?, &Huffman::new(&dist)?, max)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(r)?;
                codes(r, &mut out, &lit, &dist, max)?;
            }
            _ => return Err("invalid block type"),
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn dynamic_tables(r: &mut BitReader) -> Result<(Huffman, Huffman), &'static str> {
    let nlen = r.bits(5)? as usize + 257;
    let ndist = r.bits(5)? as usize + 1;
    let ncode = r.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err("bad code counts");
    }
    let mut cl = [0u8; 19];
    for &i in &CL_ORDER[..ncode] {
        cl[i] = r.bits(3)? as u8;
    }
    let clcode = Huffman::new(&cl)?;
    let mut lengths = vec![0u8; nlen + ndist];
    let mut i = 0;
    while i < nlen + ndist {
        let sym = clcode.decode(r)?;
        let (value, repeat) = match sym {
            0..=15 => (sym as u8, 1),
            16 => (*lengths[..i].last().ok_or("repeat with no previous length")?, 3 + r.bits(2)? as usize),
            17 => (0, 3 + r.bits(3)? as usize),
            _ => (0, 11 + r.bits(7)? as usize),
        };
        if i + repeat > nlen + ndist {
            return Err("too many code lengths");
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return Err("no end-of-block code");
    }
    Ok((Huffman::new(&lengths[..nlen])?, Huffman::new(&lengths[nlen..])?))
}

fn codes(r: &mut BitReader, out: &mut Vec<u8>, lit: &Huffman, dist: &Huffman, max: usize) -> Result<(), &'static str> {
    loop {
        let sym = lit.decode(r)?;
        match sym {
            0..=255 => {
                if out.len() >= max {
                    return Err("image data too long");
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            _ => {
                let s = sym - 257;
                if s >= 29 {
                    return Err("invalid length code");
                }
                let len = LEN_BASE[s] as usize + r.bits(LEN_EXTRA[s] as u32)? as usize;
                let d = dist.decode(r)?;
                if d >= 30 {
                    return Err("invalid distance code");
                }
                let back = DIST_BASE[d] as usize + r.bits(DIST_EXTRA[d] as u32)? as usize;
                if back > out.len() {
                    return Err("distance too far back");
                }
                if out.len() + len > max {
                    return Err("image data too long");
                }
                let from = out.len() - back;
                for k in 0..len {
                    out.push(out[from + k]);
                }
            }
        }
    }
}

// --- deflate sıkıştırıcı -------------------------------------------------------------------------

const WINDOW: usize = 1 << 15;
const MAX_MATCH: usize = 258;
const MAX_CHAIN: usize = 64;
const HASH_BITS: u32 = 15;
/// Blok başına en çok belirteç ve ham bayt (saklı blok tek parçaya, 65 535 bayta sığar).
const BLOCK_TOKENS: usize = 1 << 14;
const BLOCK_BYTES: usize = 0xFFFF - MAX_MATCH;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Token {
    Lit(u8),
    Match(u16, u16),
}

fn len_code(len: usize) -> usize {
    LEN_BASE.iter().rposition(|&b| b as usize <= len).expect("len >= 3")
}

fn dist_code(d: usize) -> usize {
    DIST_BASE.iter().rposition(|&b| b as usize <= d).expect("d >= 1")
}

/// LZ77: karma zincirli açgözlü eşleme, bir adım tembel bakışla. Uzaklık en çok 32 768.
fn lz77(data: &[u8]) -> Vec<Token> {
    let hash = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], 0]).wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS);
    let mut head = vec![u32::MAX; 1 << HASH_BITS];
    let mut prev = vec![u32::MAX; WINDOW];
    let insert = |head: &mut [u32], prev: &mut [u32], i: usize| {
        if data.len() - i >= 3 {
            let h = hash(i) as usize;
            prev[i % WINDOW] = head[h];
            head[h] = i as u32;
        }
    };
    // Zincirdeki her konum `i`'den küçüktür ve `prev` yuvası henüz yeni bir konumca ezilmemiştir
    // (yuvayı ezecek konum `c + WINDOW` ≥ `i`, daha eklenmedi).
    let longest = |head: &[u32], prev: &[u32], i: usize| -> (usize, usize) {
        let limit = (data.len() - i).min(MAX_MATCH);
        let (mut best, mut dist) = (0, 0);
        if limit < 3 {
            return (0, 0);
        }
        let mut cand = head[hash(i) as usize];
        for _ in 0..MAX_CHAIN {
            if cand == u32::MAX || i - cand as usize > WINDOW {
                break;
            }
            let c = cand as usize;
            let n = data[c..c + limit].iter().zip(&data[i..i + limit]).take_while(|(a, b)| a == b).count();
            if n > best {
                (best, dist) = (n, i - c);
                if n == limit {
                    break;
                }
            }
            cand = prev[c % WINDOW];
        }
        if best >= 3 {
            (best, dist)
        } else {
            (0, 0)
        }
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let (len, dist) = longest(&head, &prev, i);
        insert(&mut head, &mut prev, i);
        // Tembel bakış: bir sonraki konumda daha uzun eşleşme varsa bu baytı düz yaz.
        if len == 0 || longest(&head, &prev, i + 1).0 > len {
            out.push(Token::Lit(data[i]));
            i += 1;
            continue;
        }
        out.push(Token::Match(len as u16, dist as u16));
        for k in 1..len {
            insert(&mut head, &mut prev, i + k);
        }
        i += len;
    }
    out
}

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    cnt: u32,
}

impl BitWriter {
    fn put(&mut self, v: u32, n: u32) {
        self.buf |= (v as u64) << self.cnt;
        self.cnt += n;
        while self.cnt >= 8 {
            self.out.push(self.buf as u8);
            self.buf >>= 8;
            self.cnt -= 8;
        }
    }

    /// Huffman kodları en anlamlı biti önce yazılır.
    fn code(&mut self, code: u16, len: u8) {
        self.put((code.reverse_bits() >> (16 - len as u32)) as u32, len as u32);
    }

    fn align(&mut self) {
        if self.cnt > 0 {
            self.put(0, 8 - self.cnt);
        }
    }

    #[cfg(test)]
    fn bits(&self) -> u64 {
        self.out.len() as u64 * 8 + self.cnt as u64
    }
}

/// Uzunluklardan kanonik kodlar (RFC 1951 §3.2.2).
fn canonical(lengths: &[u8]) -> Vec<u16> {
    let mut count = [0u16; 16];
    for &l in lengths {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for l in 1..16 {
        code = (code + count[l - 1]) << 1;
        next[l] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            let c = next[l as usize];
            next[l as usize] += 1;
            c
        })
        .collect()
}

/// Sıklıklardan en çok `limit` bitlik Huffman uzunlukları. Sınır aşılırsa sıklıklar yarıya indirilip
/// yeniden kurulur (her adımda ağaç dengelenir, sonunda sınıra sığar; sıfır sıfır kalır).
fn huffman_lengths(freq: &[u32], limit: u8) -> Vec<u8> {
    let mut f: Vec<u64> = freq.iter().map(|&x| x as u64).collect();
    loop {
        let lengths = huffman_once(&f);
        if lengths.iter().all(|&l| l <= limit) {
            return lengths;
        }
        for x in f.iter_mut() {
            *x = (*x).div_ceil(2);
        }
    }
}

fn huffman_once(freq: &[u64]) -> Vec<u8> {
    let mut lengths = vec![0u8; freq.len()];
    let used: Vec<usize> = (0..freq.len()).filter(|&s| freq[s] > 0).collect();
    match used.len() {
        0 => return lengths,
        1 => {
            lengths[used[0]] = 1;
            return lengths;
        }
        _ => {}
    }
    // Düğümler: (ağırlık, sıra); yapraklar 0..n, iç düğümler n..; ebeveyn dizisinden derinlik.
    let n = used.len();
    let mut parent = vec![usize::MAX; 2 * n - 1];
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, usize)>> =
        used.iter().enumerate().map(|(k, &s)| std::cmp::Reverse((freq[s], k))).collect();
    let mut next = n;
    while heap.len() > 1 {
        let std::cmp::Reverse((wa, a)) = heap.pop().expect("2");
        let std::cmp::Reverse((wb, b)) = heap.pop().expect("2");
        parent[a] = next;
        parent[b] = next;
        heap.push(std::cmp::Reverse((wa + wb, next)));
        next += 1;
    }
    let mut depth = vec![0u8; 2 * n - 1];
    for k in (0..2 * n - 2).rev() {
        depth[k] = depth[parent[k]] + 1;
    }
    for (k, &s) in used.iter().enumerate() {
        lengths[s] = depth[k];
    }
    lengths
}

/// Bir bloğun dinamik Huffman tabloları: uzunluklar 286 ve 30 öğeye tamamlanmış; `nlit`/`ndist`
/// yazılan öğe sayısı.
#[derive(Debug, PartialEq)]
struct Dynamic {
    lit: Vec<u8>,
    dist: Vec<u8>,
    nlit: usize,
    ndist: usize,
    /// Kod uzunluğu dizisinin RLE'si: (sembol, ek bitler).
    rle: Vec<(u8, u8)>,
    cl: Vec<u8>,
    ncl: usize,
}

fn dynamic(tokens: &[Token]) -> Dynamic {
    let mut lf = vec![0u32; 286];
    let mut df = vec![0u32; 30];
    for t in tokens {
        match *t {
            Token::Lit(b) => lf[b as usize] += 1,
            Token::Match(l, d) => {
                lf[257 + len_code(l as usize)] += 1;
                df[dist_code(d as usize)] += 1;
            }
        }
    }
    lf[256] = 1;
    let lit = huffman_lengths(&lf, 15);
    let mut dist = huffman_lengths(&df, 15);
    // Eşleşmesiz blokta da bir uzaklık kodu yazılır (zlib ve PKZIP böyle ister).
    if df.iter().all(|&f| f == 0) {
        dist[0] = 1;
    }
    let last = |v: &[u8]| v.iter().rposition(|&l| l > 0).map_or(0, |p| p + 1);
    let nlit = last(&lit).max(257);
    let ndist = last(&dist);
    let all: Vec<u8> = lit[..nlit].iter().chain(&dist[..ndist]).copied().collect();
    let rle = rle(&all);
    let mut cf = vec![0u32; 19];
    for &(s, _) in &rle {
        cf[s as usize] += 1;
    }
    let cl = huffman_lengths(&cf, 7);
    let ncl = CL_ORDER.iter().rposition(|&s| cl[s] > 0).map_or(0, |p| p + 1).max(4);
    Dynamic { lit, dist, nlit, ndist, rle, cl, ncl }
}

/// Kod uzunluğu dizisinin RLE'si (RFC 1951 §3.2.7): 16 öncekini 3–6 kez, 17 sıfırı 3–10 kez,
/// 18 sıfırı 11–138 kez yineler.
fn rle(all: &[u8]) -> Vec<(u8, u8)> {
    let mut rle = Vec::new();
    let mut i = 0;
    while i < all.len() {
        let v = all[i];
        let run = all[i..].iter().take_while(|&&x| x == v).count();
        if v == 0 && run >= 11 {
            let n = run.min(138);
            rle.push((18, (n - 11) as u8));
            i += n;
        } else if v == 0 && run >= 3 {
            rle.push((17, (run - 3) as u8));
            i += run;
        } else if run >= 4 {
            // Buraya yalnızca sıfır olmayan değer gelir (3+ sıfır yukarıda yazıldı).
            let n = (run - 1).min(6);
            rle.push((v, 0));
            rle.push((16, (n - 3) as u8));
            i += 1 + n;
        } else {
            rle.push((v, 0));
            i += 1;
        }
    }
    rle
}

fn extra_bits(sym: u8) -> u32 {
    match sym {
        16 => 2,
        17 => 3,
        18 => 7,
        _ => 0,
    }
}

/// Tablolarla kodlanmış bloğun gövdesinin bit sayısı (blok sonu kodu dahil).
fn body_bits(tokens: &[Token], lit: &[u8], dist: &[u8]) -> u64 {
    let sym = |t: &Token| -> u64 {
        match *t {
            Token::Lit(b) => lit[b as usize] as u64,
            Token::Match(l, d) => {
                let (lc, dc) = (len_code(l as usize), dist_code(d as usize));
                [lit[257 + lc], LEN_EXTRA[lc], dist[dc], DIST_EXTRA[dc]].iter().map(|&b| b as u64).sum()
            }
        }
    };
    tokens.iter().map(sym).sum::<u64>() + lit[256] as u64
}

fn write_body(w: &mut BitWriter, tokens: &[Token], lit: &[u8], dist: &[u8]) {
    let (lc, dc) = (canonical(lit), canonical(dist));
    for t in tokens {
        match *t {
            Token::Lit(b) => w.code(lc[b as usize], lit[b as usize]),
            Token::Match(l, d) => {
                let (l, d) = (l as usize, d as usize);
                let (s, ds) = (len_code(l), dist_code(d));
                w.code(lc[257 + s], lit[257 + s]);
                w.put((l - LEN_BASE[s] as usize) as u32, LEN_EXTRA[s] as u32);
                w.code(dc[ds], dist[ds]);
                w.put((d - DIST_BASE[ds] as usize) as u32, DIST_EXTRA[ds] as u32);
            }
        }
    }
    w.code(lc[256], lit[256]);
}

/// Eşleşmeleri `min` bayttan kısa olanlar düz bayt olarak yeniden yazılmış belirteçler (`min` =
/// `usize::MAX`: hiç eşleşme yok, yalnızca Huffman). Gürültülü piksel verisinde kısa ve uzak eşleşmeler düz
/// bayttan pahalıdır (zlib'in `Z_FILTERED` ve `Z_HUFFMAN_ONLY` kipleri bu yüzden var).
fn without_short(toks: &[Token], raw: &[u8], min: usize) -> Vec<Token> {
    let mut out = Vec::with_capacity(toks.len());
    let mut at = 0;
    for t in toks {
        let n = match *t {
            Token::Lit(_) => 1,
            Token::Match(l, _) => l as usize,
        };
        if n < min {
            out.extend(raw[at..at + n].iter().map(|&b| Token::Lit(b)));
        } else {
            out.push(*t);
        }
        at += n;
    }
    out
}

enum Block {
    Stored,
    Fixed,
    Dynamic(Vec<Token>, Dynamic),
}

/// Blok başlığı dahil bit sayısı; `cnt`: yazıcıdaki bayt içi konum (saklı blokta hizalamayı belirler).
fn block_bits(b: &Block, toks: &[Token], raw: &[u8], cnt: u32) -> u64 {
    3 + match b {
        Block::Stored => (8 - (cnt + 3) % 8) as u64 % 8 + 32 + 8 * raw.len() as u64,
        Block::Fixed => {
            let (fl, fd) = fixed_lengths();
            body_bits(toks, &fl, &fd)
        }
        Block::Dynamic(t, d) => {
            let rle: u64 = d.rle.iter().map(|&(s, _)| d.cl[s as usize] as u64 + extra_bits(s) as u64).sum();
            14 + 3 * d.ncl as u64 + rle + body_bits(t, &d.lit, &d.dist)
        }
    }
}

fn write_block(w: &mut BitWriter, b: &Block, toks: &[Token], raw: &[u8], last: bool) {
    w.put(last as u32, 1);
    match b {
        Block::Stored => {
            w.put(0, 2);
            w.align();
            let len = raw.len() as u16;
            w.put(len as u32, 16);
            w.put(!len as u32, 16);
            w.out.extend_from_slice(raw);
        }
        Block::Fixed => {
            let (fl, fd) = fixed_lengths();
            w.put(1, 2);
            write_body(w, toks, &fl, &fd);
        }
        Block::Dynamic(t, d) => {
            w.put(2, 2);
            w.put((d.nlit - 257) as u32, 5);
            w.put((d.ndist - 1) as u32, 5);
            w.put((d.ncl - 4) as u32, 4);
            for &s in &CL_ORDER[..d.ncl] {
                w.put(d.cl[s] as u32, 3);
            }
            let cc = canonical(&d.cl);
            for &(s, e) in &d.rle {
                w.code(cc[s as usize], d.cl[s as usize]);
                w.put(e as u32, extra_bits(s));
            }
            write_body(w, t, &d.lit, &d.dist);
        }
    }
}

/// Belirteçleri bloklara böler: her blok en çok `BLOCK_TOKENS` belirteç ve aşağı yukarı
/// `BLOCK_BYTES` ham bayt (son eşleşmeyle en çok 65 535).
fn blocks(tokens: &[Token]) -> Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    let mut out = Vec::new();
    let (mut t0, mut b0, mut b) = (0, 0, 0);
    for (k, t) in tokens.iter().enumerate() {
        b += match *t {
            Token::Lit(_) => 1,
            Token::Match(l, _) => l as usize,
        };
        if k + 1 - t0 == BLOCK_TOKENS || b - b0 >= BLOCK_BYTES {
            out.push((t0..k + 1, b0..b));
            (t0, b0) = (k + 1, b);
        }
    }
    if t0 < tokens.len() || out.is_empty() {
        out.push((t0..tokens.len(), b0..b));
    }
    out
}

/// zlib akışı. Her blokta adaylar: saklı, sabit Huffman, dinamik Huffman ile bütün eşleşmeler,
/// yalnızca 6+ baytlık eşleşmeler ya da hiç eşleşme. Bitleri tam sayılır, en kısası (eşitlikte
/// ilki) yazılır.
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let tokens = lz77(data);
    let mut w = BitWriter { out: vec![0x78, 0xDA], buf: 0, cnt: 0 };
    let parts = blocks(&tokens);
    let n = parts.len();
    for (k, (tr, br)) in parts.into_iter().enumerate() {
        let (toks, raw) = (&tokens[tr], &data[br]);
        let mut cands = vec![Block::Stored, Block::Fixed];
        for min in [0, 6, usize::MAX] {
            let t = without_short(toks, raw, min);
            let d = dynamic(&t);
            cands.push(Block::Dynamic(t, d));
        }
        let best = cands.iter().min_by_key(|b| block_bits(b, toks, raw, w.cnt)).expect("5");
        write_block(&mut w, best, toks, raw, k + 1 == n);
    }
    w.align();
    w.out.extend_from_slice(&adler32(data).to_be_bytes());
    w.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bmp(w: usize, h: i32, bits: usize) -> Vec<u8> {
        let stride = (w * bits).div_ceil(32) * 4;
        let size = 54 + stride * h.unsigned_abs() as usize;
        let mut f = b"BM".to_vec();
        f.extend_from_slice(&(size as u32).to_le_bytes());
        f.extend_from_slice(&[0; 4]);
        f.extend_from_slice(&54u32.to_le_bytes());
        f.extend_from_slice(&40u32.to_le_bytes());
        f.extend_from_slice(&(w as i32).to_le_bytes());
        f.extend_from_slice(&h.to_le_bytes());
        f.extend_from_slice(&1u16.to_le_bytes());
        f.extend_from_slice(&(bits as u16).to_le_bytes());
        f.extend_from_slice(&[0; 24]);
        f.extend((0..stride * h.unsigned_abs() as usize).map(|i| (i * 7 % 251) as u8));
        f
    }

    /// Örneklerin hepsi okunur ve yazılır; değişen tek şey örnek baytlarıdır, en çok ±1.
    fn every_sample_round_trips(file: &[u8]) -> Image {
        let mut img = open(file).unwrap().unwrap();
        let before = img.canvas.clone();
        let n = img.samples();
        for i in 0..n {
            img.set(i, (i as u8 / 3) & 1, (i % 2) as u8);
        }
        for i in 0..n {
            assert_eq!(img.bit(i), (i as u8 / 3) & 1, "{i}");
        }
        let mut touched = vec![false; before.len()];
        for i in 0..n {
            touched[img.layout.offset(i)] = true;
        }
        for (k, (&a, &b)) in before.iter().zip(&img.canvas).enumerate() {
            assert!(a == b || (touched[k] && a.abs_diff(b) == 1), "byte {k}: {a} -> {b}");
        }
        img
    }

    #[test]
    fn bmp_24_and_32_bit_bottom_up_and_top_down() {
        for (w, h, bits) in [(5, 3, 24), (4, -2, 24), (3, 4, 32), (1, 1, 24), (7, -5, 32)] {
            let f = bmp(w, h, bits);
            let img = every_sample_round_trips(&f);
            assert_eq!(img.samples(), w * h.unsigned_abs() as usize * 3);
            let out = img.encode();
            assert_eq!(out.len(), f.len());
            assert_eq!(out[..54], f[..54]);
            if bits == 32 {
                // Dördüncü bayt (alfa/boş) hiç değişmez.
                assert!((54..f.len()).step_by(4).all(|k| out[k + 3] == f[k + 3]));
            } else {
                // Satır dolgusu değişmez.
                let stride = (w * 24).div_ceil(32) * 4;
                for r in 0..h.unsigned_abs() as usize {
                    let row = 54 + r * stride;
                    assert_eq!(out[row + w * 3..row + stride], f[row + w * 3..row + stride]);
                }
            }
        }
    }

    #[test]
    fn bmp_variants_that_cannot_carry_bits_are_refused() {
        let mut f = bmp(4, 4, 24);
        f[28] = 8;
        assert!(open(&f).unwrap_err().contains("8-bit BMP"));
        let mut f = bmp(4, 4, 24);
        f[30] = 1;
        assert!(open(&f).unwrap_err().contains("Compressed"));
        let mut f = bmp(4, 4, 32);
        f[30] = 3;
        f.splice(54..54, [0u8; 12]);
        assert!(open(&f).unwrap_err().contains("masks"));
        let mut good = bmp(4, 4, 32);
        good[30] = 3;
        good.splice(54..54, [0, 0, 0xFF, 0, 0, 0xFF, 0, 0, 0xFF, 0, 0, 0]);
        good[10] = 66;
        assert_eq!(open(&good).unwrap().unwrap().samples(), 48);
        let mut f = bmp(4, 4, 24);
        f[14] = 12;
        assert!(open(&f).unwrap_err().contains("OS/2"));
        // Bozuk: veri dosyadan taşıyor, genişlik sıfır, veri başlığın içinde.
        let f = bmp(4, 4, 24);
        assert!(open(&f[..f.len() - 1]).is_err());
        let mut z = f.clone();
        z[18] = 0;
        assert!(open(&z).is_err());
        let mut o = f.clone();
        o[10] = 20;
        assert!(open(&o).is_err());
        let mut m = f.clone();
        m[22..26].copy_from_slice(&i32::MIN.to_le_bytes());
        assert!(open(&m).is_err());
        assert!(open(&f[..40]).is_err());
    }

    #[test]
    fn ppm_and_pgm_8_and_16_bit() {
        let mut p6 = b"P6\n# yorum\n3 2\n255\n".to_vec();
        p6.extend((0..18).map(|i| i * 13));
        let img = every_sample_round_trips(&p6);
        assert_eq!(img.samples(), 18);
        assert_eq!(img.encode()[..19], p6[..19]);
        let mut p5 = b"P5 2 2 65535\n".to_vec();
        p5.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        let img = every_sample_round_trips(&p5);
        assert_eq!(img.samples(), 4);
        // 16 bitte yalnızca alt bayt değişir.
        let out = img.encode();
        assert_eq!([out[13], out[15], out[17], out[19]], [1, 3, 5, 7]);
        assert!(open(b"P4 2 2\n\0\0").unwrap_err().contains("P4"));
        assert!(open(b"P6 1 1 100\n\0\0\0").unwrap_err().contains("100"));
        for bad in [&b"P6 1 1 255\n\0\0"[..], b"P6 0 1 255\n", b"P6 1 1 255", b"P6 x 1 255\n\0\0\0", b"P6 1 1 2550000000\n\0"] {
            assert!(open(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    /// Bağımsız kodlayıcıların (Python zlib, süzgeçli PIL) ürettiği PNG'ler çözülür ve yeniden yazılır.
    #[test]
    fn png_from_another_encoder_round_trips() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/stego");
        for (name, w, h, ch, used, bytes) in
            [("rgb8.png", 23, 17, 3, 3, 1), ("rgba8.png", 9, 6, 4, 3, 1), ("gray8.png", 31, 5, 1, 1, 1), ("ga8.png", 40, 30, 2, 1, 1), ("rgb16.png", 20, 16, 3, 3, 2), ("pil_rgb8.png", 23, 17, 3, 3, 1), ("pil_rgba8.png", 9, 6, 4, 3, 1)]
        {
            let f = std::fs::read(format!("{dir}/{name}")).unwrap();
            let img = open(&f).unwrap().unwrap();
            assert_eq!(img.samples(), w * h * used, "{name}");
            // Bilinen piksel deseni: (x, y, kanal) → (x·7 + y·13 + kanal·61) mod 256 (16 bitte iki bayt aynı).
            for y in 0..h {
                for x in 0..w {
                    for c in 0..ch {
                        let v = ((x * 7 + y * 13 + c * 61) % 256) as u8;
                        for k in 0..bytes {
                            assert_eq!(img.canvas[(y * w + x) * ch * bytes + c * bytes + k], v, "{name} {x},{y},{c}");
                        }
                    }
                }
            }
            let pixels = img.canvas.clone();
            let mut img = every_sample_round_trips(&f);
            img.set(0, img.bit(0) ^ 1, 1);
            let changed = img.canvas.clone();
            let out = img.encode();
            let back = open(&out).unwrap().unwrap();
            assert_eq!(back.canvas, changed, "{name}");
            assert_ne!(back.canvas, pixels);
            // IDAT dışındaki parçalar aynen kalır.
            let names = |f: &[u8]| open_png_chunks(f).into_iter().filter(|(k, _)| k != b"IDAT").collect::<Vec<_>>();
            assert_eq!(names(&out), names(&f), "{name}");
        }
    }

    fn open_png_chunks(f: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 8;
        while at < f.len() {
            let len = be32(f, at) as usize;
            out.push((f[at + 4..at + 8].try_into().unwrap(), f[at..at + 12 + len].to_vec()));
            at += 12 + len;
        }
        out
    }

    #[test]
    fn png_variants_that_cannot_carry_bits_are_refused() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/stego");
        let read = |n: &str| std::fs::read(format!("{dir}/{n}")).unwrap();
        assert!(open(&read("palette.png")).unwrap_err().contains("Palette"));
        assert!(open(&read("interlaced.png")).unwrap_err().contains("Interlaced"));
        assert!(open(&read("gray1.png")).unwrap_err().contains("1-bit"));
        let f = read("rgb8.png");
        // Her bayt değişikliği (CRC'ler dahil) reddedilir ya da en azından panik yaratmaz.
        for k in 8..f.len() {
            let mut b = f.clone();
            b[k] ^= 0x10;
            assert!(open(&b).is_err(), "byte {k}");
        }
        for cut in [9, 20, 33, f.len() - 1] {
            assert!(open(&f[..cut]).is_err(), "cut {cut}");
        }
        assert!(open(&[&f[..], b"x"].concat()).unwrap_err().contains("after IEND"));
        assert!(open(&[0xFF, 0xD8, 0xFF, 0xE0]).unwrap_err().contains("JPEG"));
        assert!(open(b"GIF89a....").unwrap_err().contains("GIF"));
        assert!(open(b"RIFF\0\0\0\0WEBPVP8 ").unwrap_err().contains("WebP"));
        for other in [&b""[..], b"merhaba", b"BM", b"P", b"Px\n", b"\x89PNG"] {
            assert!(open(other).unwrap().is_none(), "{other:?}");
        }
    }

    /// zlib'in (Python) saklı, sabit ve dinamik bloklu akışları çözülür; bizim akışlarımız da.
    #[test]
    fn inflate_reads_zlib_and_deflate_round_trips() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/stego");
        let plain = std::fs::read(format!("{dir}/zlib.txt")).unwrap();
        for level in ["0", "1", "9", "fixed"] {
            let z = std::fs::read(format!("{dir}/zlib-{level}.z")).unwrap();
            assert_eq!(zlib_decompress(&z, plain.len()).unwrap(), plain, "{level}");
            assert!(zlib_decompress(&z, plain.len() - 1).is_err());
        }
        let mut rng = 1u64;
        let mut noise = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (rng >> 56) as u8
        };
        let random: Vec<u8> = (0..70_000).map(|_| noise()).collect();
        let inputs: Vec<Vec<u8>> = vec![
            vec![],
            vec![7],
            b"abcabcabcabcabcabc".to_vec(),
            vec![0; 100_000],
            random.clone(),
            plain.clone(),
            plain.repeat(40),
            (0..300_000u32).map(|i| (i % 251) as u8).collect(),
            random.iter().map(|&b| b & 0x0F).collect(),
        ];
        for data in inputs {
            let z = zlib_compress(&data);
            assert_eq!(zlib_decompress(&z, data.len()).unwrap(), data, "len {}", data.len());
        }
        // Sıkıştırılamayan veri saklı bloklara düşer: büyüme sınırlı.
        assert!(zlib_compress(&random).len() < random.len() + 64);
        assert!(zlib_compress(&vec![0; 100_000]).len() < 300);
    }

    #[test]
    fn inflate_refuses_malformed_streams() {
        let good = zlib_compress(b"merhaba merhaba merhaba");
        assert!(zlib_decompress(&good, 23).is_ok());
        for k in 0..good.len() {
            for bit in 0..8 {
                let mut b = good.clone();
                b[k] ^= 1 << bit;
                // Bozulmuş akış ya reddedilir ya da (sağlama tutarsa) yine tam olarak aynı içeriği verir.
                if let Ok(out) = zlib_decompress(&b, 23) {
                    assert_eq!(out, b"merhaba merhaba merhaba");
                }
            }
        }
        assert!(zlib_decompress(&good[..good.len() - 1], 23).is_err());
        assert!(zlib_decompress(&[&good[..], &[0]].concat(), 23).is_err());
        assert!(zlib_decompress(&[0x78, 0x9C, 0x07, 0, 0, 0, 0, 1], 10).unwrap_err().contains("block type"));
        // Saklı blok: uzunluk ve tümleyeni uyuşmuyor.
        assert!(zlib_decompress(&[0x78, 0x01, 1, 2, 0, 0, 0, b'a', b'b', 0, 0, 0, 0], 10).is_err());
        // Uzaklık çıktının başından öteye (sabit blok, ilk sembol eşleşme).
        let mut w = BitWriter { out: vec![0x78, 0x01], buf: 0, cnt: 0 };
        let (fl, fd) = fixed_lengths();
        w.put(1, 1);
        w.put(1, 2);
        let (lc, dc) = (canonical(&fl), canonical(&fd));
        w.code(lc[257], fl[257]);
        w.code(dc[0], fd[0]);
        w.code(lc[256], fl[256]);
        w.align();
        w.out.extend_from_slice(&[0, 0, 0, 1]);
        assert!(zlib_decompress(&w.out, 10).unwrap_err().contains("too far"));
        // Başlık: yöntem 8 değil, sözlük isteniyor, FCHECK yanlış.
        assert!(zlib_decompress(&[0x79, 0x9C, 3, 0, 0, 0, 0, 1], 0).is_err());
        assert!(zlib_decompress(&[0x78, 0xBB, 3, 0, 0, 0, 0, 1], 0).is_err());
        assert!(zlib_decompress(&[0x78, 0x9D, 3, 0, 0, 0, 0, 1], 0).is_err());
        assert!(zlib_decompress(&[0x78, 0x9C, 3, 0, 0, 0, 0, 1], 0).is_ok());
        // Fazla dolu ve eksik kodlar.
        assert!(Huffman::new(&[1, 1, 1]).is_err());
        assert!(Huffman::new(&[1, 2]).is_err());
        assert!(Huffman::new(&[0, 1]).is_ok());
        assert!(Huffman::new(&[1, 1]).is_ok());
    }

    #[test]
    fn huffman_lengths_respect_the_limit_and_are_complete() {
        // Fibonacci sıklıkları sınırsız ağaçta çok derin olurdu.
        let mut fib = vec![1u32, 1];
        while fib.len() < 30 {
            let n = fib[fib.len() - 1] + fib[fib.len() - 2];
            fib.push(n);
        }
        for limit in [7, 15] {
            let l = huffman_lengths(&fib, limit);
            assert!(l.iter().all(|&x| (1..=limit).contains(&x)));
            let kraft: f64 = l.iter().map(|&x| 0.5f64.powi(x as i32)).sum();
            assert!((kraft - 1.0).abs() < 1e-9, "{kraft}");
            assert!(Huffman::new(&l).is_ok());
        }
        assert_eq!(huffman_lengths(&[0, 5, 0], 15), [0, 1, 0]);
        assert_eq!(huffman_lengths(&[0, 0], 15), [0, 0]);
        assert_eq!(canonical(&[2, 1, 3, 3]), [2, 0, 6, 7]);
    }

    #[test]
    fn checksums_match_known_values() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(adler32(&vec![0xFF; 100_000]), adler32_slow(&vec![0xFF; 100_000]));
        assert_eq!(paeth(10, 20, 15), 15);
        assert_eq!(paeth(10, 20, 30), 10);
        assert_eq!(paeth(30, 20, 10), 30);
        assert_eq!(paeth(10, 20, 5), 20);
    }

    fn adler32_slow(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u64, 0u64);
        for &x in data {
            a = (a + x as u64) % 65521;
            b = (b + a) % 65521;
        }
        ((b << 16) | a) as u32
    }

    /// Süzgeçler: her türle süzülmüş satır doğru çözülür; seçilen süzgeç kendi tersiyle aynı pikselleri verir.
    #[test]
    fn filters_invert() {
        let (h, row, bpp) = (6, 12, 3);
        let px: Vec<u8> = (0..h * row).map(|i| (i * i * 31 % 256) as u8).collect();
        let f = filter(&px, h, row, bpp);
        assert_eq!(unfilter(&f, h, row, bpp).unwrap(), px);
        assert!((0..h).all(|y| f[y * (row + 1)] <= 4));
        for kind in 0..5u8 {
            // Tek türle süz, çöz.
            let mut raw = Vec::new();
            for y in 0..h {
                raw.push(kind);
                for x in 0..row {
                    let a = if x >= bpp { px[y * row + x - bpp] } else { 0 };
                    let b = if y > 0 { px[(y - 1) * row + x] } else { 0 };
                    let c = if x >= bpp && y > 0 { px[(y - 1) * row + x - bpp] } else { 0 };
                    let p = [0, a, b, ((a as u16 + b as u16) / 2) as u8, paeth(a, b, c)][kind as usize];
                    raw.push(px[y * row + x].wrapping_sub(p));
                }
            }
            assert_eq!(unfilter(&raw, h, row, bpp).unwrap(), px, "kind {kind}");
        }
        let mut raw = f.clone();
        raw[0] = 5;
        assert!(unfilter(&raw, h, row, bpp).is_none());
    }

    #[test]
    fn lsb_matching_stays_in_range() {
        let mut p = b"P5 4 1 255\n".to_vec();
        p.extend([0, 255, 0, 255]);
        let mut img = open(&p).unwrap().unwrap();
        img.set(0, 1, 0);
        img.set(1, 0, 1);
        img.set(2, 0, 1);
        img.set(3, 1, 0);
        assert_eq!(img.canvas[11..], [1, 254, 0, 255]);
        let mut p = b"P5 2 1 255\n".to_vec();
        p.extend([100, 100]);
        let mut img = open(&p).unwrap().unwrap();
        img.set(0, 1, 1);
        img.set(1, 1, 0);
        assert_eq!(img.canvas[11..], [101, 99]);
    }

    fn vec_of(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/vectors/stego/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// PNG'yi parçalarından CRC'leriyle yeniden kurar.
    fn png_of(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut f = b"\x89PNG\r\n\x1a\n".to_vec();
        for (k, d) in chunks {
            put_chunk(&mut f, k, d);
        }
        f
    }

    fn chunk_data(f: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
        open_png_chunks(f).into_iter().map(|(k, raw)| (k, raw[8..raw.len() - 4].to_vec())).collect()
    }

    #[test]
    fn debug_shows_only_the_sample_count() {
        let img = open(b"P5 3 2 255\n\x01\x02\x03\x04\x05\x06").unwrap().unwrap();
        assert_eq!(format!("{img:?}"), "Image(6 samples)");
    }

    /// Her başlık koşulu tek başına reddettirir (koşullar birbirini örtmez).
    #[test]
    fn each_header_check_refuses_on_its_own() {
        let f = bmp(4, 4, 24);
        let mut h0 = f.clone();
        h0[22..26].copy_from_slice(&0i32.to_le_bytes());
        assert!(open(&h0).is_err());
        let mut p2 = f.clone();
        p2[26] = 2;
        assert!(open(&p2).is_err());
        let mut short_masks = bmp(1, 1, 32);
        short_masks[30] = 3;
        short_masks.truncate(60);
        assert!(open(&short_masks).unwrap_err().contains("Malformed BMP"));
        // PPM: sıfır yükseklik; değerden sonra boşluk yok (veri yetse de); usize'a sığmayan sayı.
        assert!(open(b"P6 1 0 255\n").is_err());
        assert!(open(b"P6 1 1 255X\x01\x02\x03\x04").is_err());
        assert!(open(b"P6 99999999999999999999999 1 255\n").is_err());
        assert_eq!(open(b"P6 1 1 255\n\x01\x02\x03").unwrap().unwrap().samples(), 3);
        // PNG IHDR: genişlik, yükseklik, sıkıştırma, süzgeç yöntemi, tarama.
        let png = vec_of("rgb8.png");
        for at in [0, 4] {
            let mut c = chunk_data(&png);
            c[0].1[at..at + 4].fill(0);
            let refs: Vec<(&[u8; 4], Vec<u8>)> = c.iter().map(|(k, d)| (k, d.clone())).collect();
            assert!(open(&png_of(&refs)).unwrap_err().contains("IHDR"), "{at}");
        }
        for (at, v) in [(10, 1u8), (11, 1), (12, 2)] {
            let mut c = chunk_data(&png);
            c[0].1[at] = v;
            let refs: Vec<(&[u8; 4], Vec<u8>)> = c.iter().map(|(k, d)| (k, d.clone())).collect();
            assert!(open(&png_of(&refs)).unwrap_err().contains("IHDR"), "{at}");
        }
        // Aynı parçalardan yeniden kurulan PNG açılır; araya parça giren IDAT reddedilir.
        let c = chunk_data(&png);
        let refs: Vec<(&[u8; 4], Vec<u8>)> = c.iter().map(|(k, d)| (k, d.clone())).collect();
        assert_eq!(png_of(&refs), png);
        let idat: Vec<usize> = (0..c.len()).filter(|&k| &c[k].0 == b"IDAT").collect();
        assert_eq!(idat.len(), 2);
        let mut split = refs.clone();
        split.insert(idat[1], (b"tEXt", b"a\0b".to_vec()));
        assert!(open(&png_of(&split)).unwrap_err().contains("consecutive"));
        // zlib başlığı: yöntem 8 değil (FCHECK doğru), pencere > 32 KiB, kısa akış.
        let ok = zlib_compress(b"abc");
        for hdr in [[0x79u8, 0x18], [0x88, 0x1C]] {
            assert_eq!((hdr[0] as u16 * 256 + hdr[1] as u16) % 31, 0);
            assert_eq!(zlib_decompress(&[&hdr[..], &ok[2..]].concat(), 3).unwrap_err(), "zlib header");
        }
        assert_eq!(zlib_decompress(&ok, 3).unwrap(), b"abc");
        assert_eq!(zlib_decompress(&[0x78], 3).unwrap_err(), "zlib stream too short");
        // Dinamik blok: 287 uzunluk kodu ya da 31 uzaklık kodu.
        for body in [[0xF5u8, 0, 0], [0x05, 0x1E, 0]] {
            assert_eq!(zlib_decompress(&[&[0x78, 0x01][..], &body, &[0; 8]].concat(), 10).unwrap_err(), "bad code counts");
        }
        // Saklı blok başlığı yarım.
        assert_eq!(zlib_decompress(&[0x78, 0x01, 0x01, 0xFF, 0xFF, 0x00], 10).unwrap_err(), "deflate stream truncated");
    }

    /// Süzgeç seçimi: düz satırda 0, aynı satırların altında Up (2), artan satırda Sub (1).
    #[test]
    fn filter_choice_is_the_cheapest_and_first_on_ties() {
        let (h, row, bpp) = (4, 9, 3);
        let zero = vec![0u8; h * row];
        let f = filter(&zero, h, row, bpp);
        assert!((0..h).all(|y| f[y * (row + 1)] == 0));
        let ramp: Vec<u8> = (0..h * row).map(|i| (i % row * 10) as u8).collect();
        let f = filter(&ramp, h, row, bpp);
        assert_eq!((0..h).map(|y| f[y * (row + 1)]).collect::<Vec<_>>(), [1, 2, 2, 2]);
    }

    #[test]
    fn code_length_rle_uses_the_longest_repeat() {
        let r = |v: &[u8]| rle(v);
        assert_eq!(r(&[0; 2]), [(0, 0), (0, 0)]);
        assert_eq!(r(&[0; 3]), [(17, 0)]);
        assert_eq!(r(&[0; 10]), [(17, 7)]);
        assert_eq!(r(&[0; 11]), [(18, 0)]);
        assert_eq!(r(&[0; 138]), [(18, 127)]);
        assert_eq!(r(&[0; 139]), [(18, 127), (0, 0)]);
        assert_eq!(r(&[0; 141]), [(18, 127), (17, 0)]);
        assert_eq!(r(&[5; 3]), [(5, 0), (5, 0), (5, 0)]);
        assert_eq!(r(&[5; 4]), [(5, 0), (16, 0)]);
        assert_eq!(r(&[5; 7]), [(5, 0), (16, 3)]);
        assert_eq!(r(&[5; 8]), [(5, 0), (16, 3), (5, 0)]);
        assert_eq!(r(&[5; 11]), [(5, 0), (16, 3), (5, 0), (16, 0)]);
        assert_eq!(r(&[5; 10]), [(5, 0), (16, 3), (5, 0), (5, 0), (5, 0)]);
        assert_eq!(r(&[5, 5, 0, 0, 0, 7]), [(5, 0), (5, 0), (17, 0), (7, 0)]);
    }

    #[test]
    fn dynamic_tables_are_minimal() {
        // Eşleşmesiz blok: tek uzaklık kodu (1 bit), 257 uzunluk kodu yazılır.
        let d = dynamic(&[Token::Lit(1), Token::Lit(2)]);
        assert_eq!((d.nlit, d.ndist, d.dist[0], d.dist[1..].iter().all(|&l| l == 0)), (257, 1, 1, true));
        let d = dynamic(&[Token::Match(258, 32768), Token::Lit(0)]);
        assert_eq!((d.nlit, d.ndist), (286, 30));
        assert_eq!(d.dist[29], 1);
        // Yazılan kod uzunluğu kodlarının sonuncusu sıfır değil (ya da en az 4).
        for t in [vec![Token::Lit(9)], vec![Token::Match(3, 1); 3], (0..=255).map(Token::Lit).collect()] {
            let d = dynamic(&t);
            assert!(d.ncl == 4 || d.cl[CL_ORDER[d.ncl - 1]] > 0);
            assert!(CL_ORDER[d.ncl..].iter().all(|&s| d.cl[s] == 0));
            // RLE açılınca uzunluklar geri gelir.
            let mut back = Vec::new();
            for &(s, e) in &d.rle {
                match s {
                    16 => back.extend(vec![*back.last().unwrap(); 3 + e as usize]),
                    17 => back.extend(vec![0; 3 + e as usize]),
                    18 => back.extend(vec![0; 11 + e as usize]),
                    v => back.push(v),
                }
            }
            assert_eq!(back, [&d.lit[..d.nlit], &d.dist[..d.ndist]].concat());
        }
    }

    #[test]
    fn short_matches_can_be_spelled_out() {
        let raw = b"abcabcabcXabcabc";
        let toks = [Token::Lit(b'a'), Token::Lit(b'b'), Token::Lit(b'c'), Token::Match(6, 3), Token::Lit(b'X'), Token::Match(3, 10), Token::Match(3, 3)];
        let lits: Vec<Token> = raw.iter().map(|&b| Token::Lit(b)).collect();
        assert_eq!(without_short(&toks, raw, 0), toks);
        assert_eq!(without_short(&toks, raw, 3), toks);
        assert_eq!(without_short(&toks, raw, 7), lits);
        assert_eq!(without_short(&[Token::Lit(0), Token::Match(258, 1)], &[0; 259], usize::MAX), vec![Token::Lit(0); 259]);
        let mid = without_short(&toks, raw, 4);
        assert_eq!(mid[..4], toks[..4]);
        assert_eq!(mid[4..], lits[9..]);
    }

    #[test]
    fn lz77_finds_matches_at_the_edges() {
        let t = |d: &[u8]| lz77(d);
        assert_eq!(t(b"abcabc"), [Token::Lit(b'a'), Token::Lit(b'b'), Token::Lit(b'c'), Token::Match(3, 3)]);
        assert_eq!(t(b"abcab"), b"abcab".map(Token::Lit));
        assert_eq!(t(b"aaaaaaa"), [Token::Lit(b'a'), Token::Match(6, 1)]);
        // Tembel bakış: "abcde" (5) yerine bir sonraki konumdaki "bcdefgh" (7).
        let lazy = t(b"abcde_bcdefgh_abcdefgh");
        assert_eq!(lazy[lazy.len() - 2..], [Token::Lit(b'a'), Token::Match(7, 9)]);
        // En uzun eşleşme 258; tam uzunlukta arama durur, uzak eşleşme değil yakını seçilir.
        assert_eq!(t(&[0; 300]), [Token::Lit(0), Token::Match(258, 1), Token::Match(41, 1)]);
        let rep = b"xyzw".repeat(80);
        assert!(t(&rep)[4..].iter().all(|&k| matches!(k, Token::Match(_, 4))));
        // Pencerenin tam sınırı: 32 768 geride, ama daha geride değil.
        let mut rng = 9u64;
        let noise: Vec<u8> = (0..WINDOW + 7)
            .map(|_| {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                (rng >> 33) as u8
            })
            .collect();
        let twice = [&noise[..WINDOW], &noise[..WINDOW]].concat();
        assert!(t(&twice).contains(&Token::Match(258, WINDOW as u16)));
        // 32 769 geride duran kopya kullanılmaz (sondaki 16 bayt düz kalır).
        let gap = [&noise[..WINDOW], &[0xEE], &noise[..16]].concat();
        let g = t(&gap);
        assert!(!g.iter().any(|&k| matches!(k, Token::Match(_, d) if d as usize > WINDOW)));
        assert_eq!(g[g.len() - 16..], noise[..16].iter().map(|&b| Token::Lit(b)).collect::<Vec<_>>());
    }

    #[test]
    fn blocks_split_by_tokens_and_bytes() {
        let lits = vec![Token::Lit(1); 40_000];
        let b = blocks(&lits);
        assert_eq!(b, [(0..16384, 0..16384), (16384..32768, 16384..32768), (32768..40000, 32768..40000)]);
        assert_eq!(blocks(&lits[..16384]), [(0..16384, 0..16384)]);
        assert_eq!(blocks(&[]), [(0..0, 0..0)]);
        let long = vec![Token::Match(258, 1); 300];
        // 253 × 258 = 65 274 < 65 277 ≤ 254 × 258 = 65 532 ≤ 65 535.
        assert_eq!(blocks(&long), [(0..254, 0..65532), (254..300, 65532..77400)]);
        let mut mixed = vec![Token::Match(258, 1); 253];
        mixed.extend([Token::Lit(0), Token::Lit(0), Token::Lit(0), Token::Lit(0)]);
        assert_eq!(blocks(&mixed)[0], (0..256, 0..65277));
    }

    /// Her aday bloğun öngörülen bit sayısı yazılanla tam aynı (her bayt içi konumda).
    #[test]
    fn block_bit_counts_are_exact() {
        let inputs: Vec<Vec<u8>> = vec![vec![], b"merhaba merhaba".to_vec(), vec_of("zlib.txt"), (0..3000u32).map(|i| (i * i % 253) as u8).collect()];
        for data in inputs {
            let tokens = lz77(&data);
            for (tr, br) in blocks(&tokens) {
                let (toks, raw) = (&tokens[tr], &data[br]);
                let mut cands = vec![Block::Stored, Block::Fixed];
                for min in [0, 6, usize::MAX] {
                    let t = without_short(toks, raw, min);
                    let d = dynamic(&t);
                    cands.push(Block::Dynamic(t, d));
                }
                for b in &cands {
                    for cnt in 0..8 {
                        let mut w = BitWriter { out: vec![], buf: 0, cnt: 0 };
                        w.put(0, cnt);
                        write_block(&mut w, b, toks, raw, true);
                        assert_eq!(w.bits() - cnt as u64, block_bits(b, toks, raw, cnt), "cnt {cnt}");
                        // Tek başına geçerli bir akış.
                        if cnt == 0 {
                            w.align();
                            let z = [&[0x78, 0x01][..], &w.out, &adler32(raw).to_be_bytes()].concat();
                            assert_eq!(zlib_decompress(&z, raw.len()).unwrap(), raw);
                        }
                    }
                }
            }
        }
    }

    /// Sıkıştırıcının çıktısı sabittir: yalnızca verimi değiştiren bir değişiklik de burada görünür.
    #[test]
    fn compressed_sizes_are_pinned() {
        let mut rng = 5u64;
        let mut noise = |n: usize, mask: u8| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    (rng >> 56) as u8 & mask
                })
                .collect()
        };
        // Gürültülü "fotoğraf": yumuşak eğim + düşük bitlerde gürültü, PNG süzgecinden geçmiş.
        let (h, row) = (60, 300);
        let g = noise(h * row, 0x07);
        let photo: Vec<u8> = (0..h * row).map(|i| ((i % row) / 3 + i / row * 2) as u8 ^ g[i]).collect();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("one", vec![7]),
            ("abc", b"abcabcabcabcabcabc".to_vec()),
            ("zeros", vec![0; 100_000]),
            ("random", noise(70_000, 0xFF)),
            ("text", vec_of("zlib.txt")),
            ("text40", vec_of("zlib.txt").repeat(40)),
            ("periodic", (0..300_000u32).map(|i| (i % 251) as u8).collect()),
            ("nibbles", noise(70_000, 0x0F)),
            ("photo", filter(&photo, h, row, 3)),
        ];
        let sizes: Vec<(&str, usize)> = cases.iter().map(|(n, d)| (*n, zlib_compress(d).len())).collect();
        assert_eq!(sizes, PINNED, "{sizes:?}");
        for (_, d) in &cases {
            assert_eq!(zlib_decompress(&zlib_compress(d), d.len()).unwrap(), *d);
        }
    }

    const PINNED: &[(&str, usize)] = &[
        ("empty", 8),
        ("one", 9),
        ("abc", 12),
        ("zeros", 132),
        ("random", 70031),
        ("text", 3363),
        ("text40", 10410),
        ("periodic", 1545),
        ("nibbles", 35558),
        ("photo", 9339),
    ];
}
