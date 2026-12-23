//! Kaotik kaskad: bağımsız anahtarlı üç katman.
//!
//! **v10–v12** (yazılan biçim: etiketsiz v12): veri 1 MiB'lık parçalara bölünür; her parça kendi kaotik tuzuyla
//! (dosya tuzu || parça no || son-parça bayrağı) kaotik katmanlardan, sonra XChaCha20-Poly1305 ve
//! AES-256-GCM'den geçer. Parça no ve son-parça bayrağı her iki AEAD'de AAD'dir (kesme, ekleme,
//! sıra değiştirme reddedilir). Parçalar bağımsız olduğundan tüm çekirdeklerde aynı anda işlenir;
//! boyut sınırı yoktur, bellek sabittir. Dolgu (boyut gizleme) son parçanın içindedir.
//! **v9** (yalnızca okunur): tüm veri tek blok.
//!
//! ```text
//! parola ──Argon2id(salt)──► ana anahtar ──HKDF-SHA512──┬─► k_kaos    ─► 8 kaotik katman
//!                                                       ├─► k_xchacha ─► XChaCha20-Poly1305
//!                                                       └─► k_aes     ─► AES-256-GCM
//! düz metin ─► dolgu ─► kaotik ─► XChaCha20-Poly1305 ─► AES-256-GCM ─► dosya
//! ```
//!
//! * Anahtarlar birbirinden bağımsızdır (HKDF farklı etiketler): bir katmanı kırmak diğerlerinin
//!   anahtarı hakkında bilgi vermez. Gizlilik için **üç katmanın üçü de** kırılmalıdır.
//! * Parola tahmini her yoldan Argon2id'den geçer. Eski v5'te kaotik katman parolayla doğrudan
//!   (hızlı SHA-256) anahtarlanıyordu: AES kırılsaydı parola kaotik katman üzerinden saniyede
//!   milyarlarca denemeyle aranabilirdi. v9'dan beri kaotik katman 256 bit rastgele görünen anahtar alır.
//! * İki AEAD de başlığın tamamını (sürüm, salt, KDF, nonce'lar) AAD olarak doğrular.
//! * Dosya bütünlüğü iki bağımsız etiketle korunur (Poly1305 ve GHASH).
use crate::chaotic;
use crate::crypto::{self, KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::format;
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub(crate) const XNONCE_LEN: usize = 24;
/// magic(4) + sürüm(2) + format(1) + salt(32) + kdf(1) + xnonce(24) + nonce(12)
pub(crate) const HEADER_LEN: usize = 7 + SALT_LEN + 1 + XNONCE_LEN + NONCE_LEN;
/// İki AEAD etiketi.
pub(crate) const OVERHEAD: usize = 2 * TAG_LEN;

struct Keys {
    chaos: Zeroizing<[u8; KEY_LEN]>,
    xchacha: Zeroizing<[u8; KEY_LEN]>,
    aes: Zeroizing<[u8; KEY_LEN]>,
}

const V9_LABELS: [&[u8]; 3] = [
    b"kaotik v9 cascade: chaos layers",
    b"kaotik v9 cascade: xchacha20-poly1305",
    b"kaotik v9 cascade: aes-256-gcm",
];
const V10_LABELS: [&[u8]; 3] = [
    b"kaotik v10 cascade: chaos layers",
    b"kaotik v10 cascade: xchacha20-poly1305",
    b"kaotik v10 cascade: aes-256-gcm",
];

const V11_LABELS: [&[u8]; 3] = [
    b"kaotik v11 cascade: chaos layers",
    b"kaotik v11 cascade: xchacha20-poly1305",
    b"kaotik v11 cascade: aes-256-gcm",
];

const V12_LABELS: [&[u8]; 3] = [
    b"kaotik v12 stealth cascade: chaos layers",
    b"kaotik v12 stealth cascade: xchacha20-poly1305",
    b"kaotik v12 stealth cascade: aes-256-gcm",
];

/// v12 güçlü profil (2 GiB Argon2id): ayrı etiketler, aynı dosya düzeni. Dosyada profil yazmaz.
const V12S_LABELS: [&[u8]; 3] = [
    b"kaotik v12 stealth cascade strong-kdf: chaos layers",
    b"kaotik v12 stealth cascade strong-kdf: xchacha20-poly1305",
    b"kaotik v12 stealth cascade strong-kdf: aes-256-gcm",
];

/// v12 (gizli) kayıt boyu: son olmayan her kayıt tam bu boydadır; son kayıt her zaman daha kısadır
/// (çerçeveli düz metinde son parça < KCHUNK). Bu yüzden dosyada uzunluk alanı gerekmez.
pub(crate) const STEALTH_RECORD: usize = KCHUNK + OVERHEAD;

fn derive_keys(password: &str, salt: &[u8; SALT_LEN], labels: [&[u8]; 3]) -> Result<Keys> {
    let master = Zeroizing::new(if labels == V12S_LABELS {
        crypto::derive_key_argon2_strong(password, salt)?
    } else {
        crypto::derive_key(password, salt, crypto::KDF_ARGON2)?
    });
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), &*master);
    let expand = |label: &[u8]| -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(label, &mut *k).map_err(|_| Error::Crypto("HKDF expand failed".into()))?;
        Ok(k)
    };
    Ok(Keys { chaos: expand(labels[0])?, xchacha: expand(labels[1])?, aes: expand(labels[2])? })
}

fn header(salt: &[u8; SALT_LEN], xnonce: &[u8; XNONCE_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..4].copy_from_slice(format::MAGIC);
    h[4..6].copy_from_slice(&format::VERSION_KAOTIK_CASCADE.to_le_bytes());
    h[6] = format::FORMAT_KAOTIK;
    h[7..39].copy_from_slice(salt);
    h[39] = crypto::KDF_ARGON2;
    h[40..64].copy_from_slice(xnonce);
    h[64..].copy_from_slice(nonce);
    h
}

/// v9 yazıcı: yalnızca eski dosyaların okunabildiğini sınayan testler için.
#[cfg(test)]
pub(crate) fn encrypt_v9(password: &str, buf: &mut Zeroizing<Vec<u8>>) -> Result<[u8; HEADER_LEN]> {
    use aes_gcm::aead::{AeadInPlace, KeyInit as _};
    use chacha20poly1305::aead::{AeadInOut, KeyInit};

    let salt = crypto::gen_salt()?;
    let mut xnonce = [0u8; XNONCE_LEN];
    crypto::random_bytes(&mut xnonce)?;
    let nonce = crypto::gen_nonce()?;
    let hdr = header(&salt, &xnonce, &nonce);
    let keys = derive_keys(password, &salt, V9_LABELS)?;
    let fail = || Error::Crypto("Encryption failed".into());

    // Etiketler için yer: yeniden ayırma (ve eski tamponun sıfırlanmadan serbest kalması) olmasın.
    buf.reserve_exact(OVERHEAD);

    // 1) Kaotik katmanlar (kendi anahtarı; salt ayrıca karıştırılır).
    chaotic::apply_chaotic_xor_layers(buf, &*keys.chaos, &salt)?;

    // 2) XChaCha20-Poly1305.
    let tag = chacha20poly1305::XChaCha20Poly1305::new((&*keys.xchacha).into())
        .encrypt_inout_detached(&chacha20poly1305::XNonce::from(xnonce), &hdr, buf.as_mut_slice().into())
        .map_err(|_| fail())?;
    buf.extend_from_slice(&tag);

    // 3) AES-256-GCM (önceki etiket dahil her şeyi sarar).
    let tag = aes_gcm::Aes256Gcm::new((&*keys.aes).into())
        .encrypt_in_place_detached((&nonce).into(), &hdr, buf.as_mut_slice())
        .map_err(|_| fail())?;
    buf.extend_from_slice(&tag);
    Ok(hdr)
}

/// Başlığın (magic/sürüm/format) okunmasından sonra kalanı çözer; dönüş: dolgulu düz metin.
/// Okuma `max_body` ile sınırlanır (bellek tüketimi saldırısı).
pub(crate) fn decrypt_v9<R: Read>(mut reader: R, password: &str, max_body: usize) -> Result<Zeroizing<Vec<u8>>> {
    use aes_gcm::aead::{AeadInPlace, KeyInit as _};
    use chacha20poly1305::aead::{AeadInOut, KeyInit};

    let bad = || Error::Crypto("Decryption failed".into());
    let mut salt = [0u8; SALT_LEN];
    let mut kdf = [0u8; 1];
    let mut xnonce = [0u8; XNONCE_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    reader.read_exact(&mut salt)?;
    reader.read_exact(&mut kdf)?;
    reader.read_exact(&mut xnonce)?;
    reader.read_exact(&mut nonce)?;
    // v9 yalnızca Argon2id: başlıkla daha zayıf bir KDF'ye düşürme yok.
    if kdf[0] != crypto::KDF_ARGON2 {
        return Err(Error::Format("Unsupported KDF for kaotik v9".into()));
    }
    let hdr = header(&salt, &xnonce, &nonce);

    let mut buf = Zeroizing::new(Vec::new());
    reader.take(max_body as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max_body {
        return Err(Error::Format("Kaotik ciphertext too large".into()));
    }
    if buf.len() < OVERHEAD {
        return Err(bad());
    }
    let keys = derive_keys(password, &salt, V9_LABELS)?;

    // 3) AES-256-GCM
    let n = buf.len() - TAG_LEN;
    let (body, tag) = buf.split_at_mut(n);
    aes_gcm::Aes256Gcm::new((&*keys.aes).into())
        .decrypt_in_place_detached((&nonce).into(), &hdr, body, aes_gcm::Tag::from_slice(tag))
        .map_err(|_| bad())?;
    buf.truncate(n);

    // 2) XChaCha20-Poly1305
    let n = n - TAG_LEN;
    let (body, tag) = buf.split_at_mut(n);
    let tag = <&chacha20poly1305::Tag>::try_from(&*tag).map_err(|_| bad())?;
    chacha20poly1305::XChaCha20Poly1305::new((&*keys.xchacha).into())
        .decrypt_inout_detached(&chacha20poly1305::XNonce::from(xnonce), &hdr, body.into(), tag)
        .map_err(|_| bad())?;
    buf.truncate(n);

    // 1) Kaotik katmanlar
    chaotic::reverse_chaotic_xor_layers(&mut buf, &*keys.chaos, &salt)?;
    Ok(buf)
}

// ───────────────────────────── v10: parçalı, paralel ─────────────────────────────

/// magic(4) + sürüm(2) + format(1) + salt(32) + kdf(1). Nonce'lar parça no'dan türetilir:
/// anahtarlar dosya başına yeni (rastgele salt) olduğundan tekrar imkânsızdır.
pub(crate) const V10_HEADER_LEN: usize = 7 + SALT_LEN + 1;
/// Parça boyu: kaotik permütasyon bu blok içinde karıştırır.
pub(crate) const KCHUNK: usize = 1 << 20;
const PAD_BLOCK: usize = 256;
const PAD_EXTRA_MAX: usize = 8;
/// Son parçanın düz metin üst sınırı: veri (< KCHUNK) + dolgu + 4 bayt dolgu uzunluğu.
const MAX_LAST_PLAIN: usize = KCHUNK - 1 + 4 + (PAD_BLOCK - 1) + PAD_EXTRA_MAX * PAD_BLOCK;
pub(crate) const MAX_RECORD: usize = MAX_LAST_PLAIN + OVERHEAD;

/// v11'de son parçada dolgu alanı yoktur (dolgu çerçeve katmanındadır).
const MAX_RECORD_V11: usize = KCHUNK + OVERHEAD;

fn v10_header(salt: &[u8; SALT_LEN], version: u16) -> [u8; V10_HEADER_LEN] {
    let mut h = [0u8; V10_HEADER_LEN];
    h[..4].copy_from_slice(format::MAGIC);
    h[4..6].copy_from_slice(&version.to_le_bytes());
    h[6] = format::FORMAT_KAOTIK;
    h[7..39].copy_from_slice(salt);
    h[39] = crypto::KDF_ARGON2;
    h
}

struct Ctx {
    chaos: Zeroizing<[u8; KEY_LEN]>,
    salt: [u8; SALT_LEN],
    header: [u8; V10_HEADER_LEN],
    xchacha: chacha20poly1305::XChaCha20Poly1305,
    aes: aes_gcm::Aes256Gcm,
}

impl Ctx {
    fn new(password: &str, salt: [u8; SALT_LEN], version: u16) -> Result<Self> {
        Self::with_profile(password, salt, version, false)
    }

    fn with_profile(password: &str, salt: [u8; SALT_LEN], version: u16, strong: bool) -> Result<Self> {
        use aes_gcm::aead::KeyInit as _;
        use chacha20poly1305::aead::KeyInit;
        let labels = match version {
            format::VERSION_KAOTIK_STEALTH if strong => V12S_LABELS,
            format::VERSION_KAOTIK_STEALTH => V12_LABELS,
            format::VERSION_KAOTIK_FRAMED => V11_LABELS,
            _ => V10_LABELS,
        };
        let keys = derive_keys(password, &salt, labels)?;
        Ok(Self {
            xchacha: chacha20poly1305::XChaCha20Poly1305::new((&*keys.xchacha).into()),
            aes: aes_gcm::Aes256Gcm::new((&*keys.aes).into()),
            chaos: keys.chaos,
            salt,
            header: v10_header(&salt, version),
        })
    }

    fn aad(&self, index: u64, last: bool) -> [u8; V10_HEADER_LEN + 9] {
        let mut a = [0u8; V10_HEADER_LEN + 9];
        a[..V10_HEADER_LEN].copy_from_slice(&self.header);
        a[V10_HEADER_LEN..V10_HEADER_LEN + 8].copy_from_slice(&index.to_be_bytes());
        a[V10_HEADER_LEN + 8] = last as u8;
        a
    }

    /// Kaotik tuzu: dosya tuzu || parça no || son bayrağı (her parçanın dizisi farklı).
    fn chaos_salt(&self, index: u64, last: bool) -> [u8; SALT_LEN + 9] {
        let mut s = [0u8; SALT_LEN + 9];
        s[..SALT_LEN].copy_from_slice(&self.salt);
        s[SALT_LEN..SALT_LEN + 8].copy_from_slice(&index.to_be_bytes());
        s[SALT_LEN + 8] = last as u8;
        s
    }
}

fn xnonce(index: u64, last: bool) -> chacha20poly1305::XNonce {
    let mut n = [0u8; XNONCE_LEN];
    n[..8].copy_from_slice(&index.to_be_bytes());
    n[8] = last as u8;
    chacha20poly1305::XNonce::from(n)
}

fn anonce(index: u64, last: bool) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..8].copy_from_slice(&index.to_be_bytes());
    n[8] = last as u8;
    n
}

struct KChunk {
    buf: Zeroizing<Vec<u8>>,
    len: usize,
    index: u64,
    last: bool,
}

impl KChunk {
    fn new() -> Self {
        Self { buf: Zeroizing::new(vec![0u8; MAX_RECORD]), len: 0, index: 0, last: false }
    }
}

fn seal_chunk(ctx: &Ctx, c: &mut KChunk, parallel: bool) -> Result<()> {
    chaotic::apply_layers(&mut c.buf[..c.len], &*ctx.chaos, &ctx.chaos_salt(c.index, c.last), parallel)?;
    seal_aead(ctx, c)
}

/// Kaotik katmanlardan sonraki iki AEAD katmanı.
fn seal_aead(ctx: &Ctx, c: &mut KChunk) -> Result<()> {
    use aes_gcm::aead::AeadInPlace;
    use chacha20poly1305::aead::AeadInOut;
    let fail = || Error::Crypto("Encryption failed".into());
    let aad = ctx.aad(c.index, c.last);
    let n = c.len;
    let tag = ctx
        .xchacha
        .encrypt_inout_detached(&xnonce(c.index, c.last), &aad, (&mut c.buf[..n]).into())
        .map_err(|_| fail())?;
    c.buf[n..n + TAG_LEN].copy_from_slice(&tag);
    let n = n + TAG_LEN;
    let tag = ctx
        .aes
        .encrypt_in_place_detached((&anonce(c.index, c.last)).into(), &aad, &mut c.buf[..n])
        .map_err(|_| fail())?;
    c.buf[n..n + TAG_LEN].copy_from_slice(&tag);
    c.len = n + TAG_LEN;
    Ok(())
}

fn open_chunk(ctx: &Ctx, c: &mut KChunk, parallel: bool) -> Result<()> {
    open_aead(ctx, c)?;
    chaotic::reverse_layers(&mut c.buf[..c.len], &*ctx.chaos, &ctx.chaos_salt(c.index, c.last), parallel)
}

/// İki AEAD katmanını doğrulayıp çözer (`c.len` kaotik katmanlı içeriğin boyu olur).
fn open_aead(ctx: &Ctx, c: &mut KChunk) -> Result<()> {
    use aes_gcm::aead::AeadInPlace;
    use chacha20poly1305::aead::AeadInOut;
    let bad = || Error::Crypto("Decryption failed".into());
    let aad = ctx.aad(c.index, c.last);
    let n = c.len - TAG_LEN;
    let (body, tag) = c.buf[..c.len].split_at_mut(n);
    ctx.aes
        .decrypt_in_place_detached((&anonce(c.index, c.last)).into(), &aad, body, aes_gcm::Tag::from_slice(tag))
        .map_err(|_| bad())?;
    let n = n - TAG_LEN;
    let (body, tag) = c.buf[..n + TAG_LEN].split_at_mut(n);
    let tag = <&chacha20poly1305::Tag>::try_from(&*tag).map_err(|_| bad())?;
    ctx.xchacha
        .decrypt_inout_detached(&xnonce(c.index, c.last), &aad, body.into(), tag)
        .map_err(|_| bad())?;
    c.len = n;
    Ok(())
}

/// Şifrelemede bir iş parçacığının birlikte işlediği en çok kayıt (üreteçleri iç içe koşar).
const SEAL_GROUP: usize = 4;
/// Çözmede: her kayıt 8 katmanın seçimlerini saklar (1 MiB kayıtta 32 MiB), bu yüzden daha az.
const OPEN_GROUP: usize = 2;
/// Gruplu çözmede Fisher–Yates seçimleri için grup başına bellek bütçesi.
const OPEN_GROUP_BUDGET: usize = OPEN_GROUP * 8 * 4 * KCHUNK;

/// Parçaları çekirdeklere dağıtır; çekirdek başına yeterince parça varsa her çekirdek en çok
/// `max_group` eşit uzunluklu parçayı birlikte işler. Sonuç tek tek işlemeyle bayt bayt aynıdır.
fn run_batch(ctx: &Ctx, chunks: &mut [KChunk], seal: bool) -> Result<()> {
    if chunks.len() == 1 {
        return if seal { seal_chunk(ctx, &mut chunks[0], true) } else { open_chunk(ctx, &mut chunks[0], true) };
    }
    let max_group = if seal { SEAL_GROUP } else { OPEN_GROUP };
    let k = (chunks.len() / crate::par::workers().max(1)).clamp(1, max_group);
    let mut groups: Vec<&mut [KChunk]> = chunks.chunks_mut(k).collect();
    crate::par::for_each_mut(&mut groups, |g| {
        if seal {
            chaos_group(ctx, g, true)?;
            g.iter_mut().try_for_each(|c| seal_aead(ctx, c))
        } else {
            g.iter_mut().try_for_each(|c| open_aead(ctx, c))?;
            chaos_group(ctx, g, false)
        }
    })
}

/// Bir gruptaki parçaların kaotik katmanları: uzunluklar eşitse birlikte, değilse tek tek.
fn chaos_group(ctx: &Ctx, g: &mut [KChunk], forward: bool) -> Result<()> {
    let key = &*ctx.chaos;
    let salts: Vec<[u8; SALT_LEN + 9]> = g.iter().map(|c| ctx.chaos_salt(c.index, c.last)).collect();
    let equal = g.iter().all(|c| c.len == g[0].len);
    macro_rules! group {
        ($k:literal, [$($c:ident),+]) => {{
            let datas = [$(&mut $c.buf[..$c.len]),+];
            let s: [&[u8]; $k] = core::array::from_fn(|i| &salts[i][..]);
            if forward {
                chaotic::apply_layers_group::<$k>(datas, key, s)
            } else {
                chaotic::reverse_layers_group::<$k>(datas, key, s, OPEN_GROUP_BUDGET)
            }
        }};
    }
    match g {
        [a, b] if equal => group!(2, [a, b]),
        [a, b, c] if equal => group!(3, [a, b, c]),
        [a, b, c, d] if equal => group!(4, [a, b, c, d]),
        _ => g.iter_mut().zip(&salts).try_for_each(|(c, s)| {
            if forward {
                chaotic::apply_layers(&mut c.buf[..c.len], key, s, false)
            } else {
                chaotic::reverse_layers(&mut c.buf[..c.len], key, s, false)
            }
        }),
    }
}

/// Son parçaya dolgu: rastgele baytlar + 4 bayt dolgu uzunluğu (hepsi şifrelenir ve doğrulanır).
fn add_padding(c: &mut KChunk) -> Result<()> {
    let mut r = [0u8; 1];
    crypto::random_bytes(&mut r)?;
    let extra = r[0] as usize % (PAD_EXTRA_MAX + 1);
    let base = c.len + 4;
    let target = base.div_ceil(PAD_BLOCK) * PAD_BLOCK + extra * PAD_BLOCK;
    let pad = target - base;
    crypto::random_bytes(&mut c.buf[c.len..c.len + pad])?;
    c.buf[c.len + pad..target].copy_from_slice(&(pad as u32).to_le_bytes());
    c.len = target;
    Ok(())
}

/// `buf` dolana ya da EOF'a kadar okur.
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

/// Kayıt uzunluğu sınırları (sürüme göre).
fn record_range(framed: bool) -> std::ops::RangeInclusive<usize> {
    if framed {
        OVERHEAD..=MAX_RECORD_V11
    } else {
        OVERHEAD + 4..=MAX_RECORD
    }
}

/// Kayıt uzunluğu; temiz EOF → None, yarım alan → hata.
fn read_len<R: Read>(r: &mut R) -> Result<Option<usize>> {
    let mut b = [0u8; 4];
    match fill(r, &mut b)? {
        0 => Ok(None),
        4 => Ok(Some(u32::from_le_bytes(b) as usize)),
        _ => Err(Error::Crypto("Decryption failed".into())),
    }
}

/// Aynı anda okunacak parça sayısı: her çekirdeğe bir grup.
fn batch_len(group: usize) -> usize {
    #[cfg(test)]
    if let Some(n) = bound_tests::BATCH_CAP.get() {
        return n;
    }
    crate::par::workers().max(1) * group
}

/// Yazılacak kaotik biçim.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// v10: çerçevesiz, son parçada dolgu (yalnızca testlerde yazılır).
    V10,
    /// v11: etiketli başlık + uzunluk alanlı kayıtlar.
    V11,
    /// v12 (varsayılan): dosya yalnızca `tuz || kayıtlar`. Etiket, sürüm, uzunluk alanı yok:
    /// dosyanın tamamı rastgele bayttan ayırt edilemez.
    Stealth,
    /// v12, güçlü Argon2id profili (2 GiB). Dışarıdan [`Layout::Stealth`] ile aynıdır.
    StealthStrong,
}

/// `opts` ile çerçevelenmiş düz metni şifreler. `None` → eski v10 (yalnızca testlerde).
pub(crate) fn encrypt_stream<R: Read, W: Write>(
    r: R,
    w: W,
    password: &str,
    opts: Option<crate::frame::FrameOptions>,
    layout: Layout,
) -> Result<()> {
    match opts {
        Some(o) => encrypt_chunks(crate::frame::FrameReader::new(r, o), w, password, layout),
        None => encrypt_chunks(r, w, password, Layout::V10),
    }
}

/// Gizli biçim için tuz: bilinen bir Kaotik etiketiyle başlamasın.
fn stealth_salt() -> Result<[u8; SALT_LEN]> {
    loop {
        let s = crypto::gen_salt()?;
        if !format::starts_with_known_magic(&s) {
            return Ok(s);
        }
    }
}

fn encrypt_chunks<R: Read, W: Write>(mut r: R, mut w: W, password: &str, layout: Layout) -> Result<()> {
    let framed = layout != Layout::V10;
    let stealth = matches!(layout, Layout::Stealth | Layout::StealthStrong);
    let (version, salt) = match layout {
        Layout::V10 => (format::VERSION_KAOTIK_STREAM, crypto::gen_salt()?),
        Layout::V11 => (format::VERSION_KAOTIK_FRAMED, crypto::gen_salt()?),
        Layout::Stealth | Layout::StealthStrong => (format::VERSION_KAOTIK_STEALTH, stealth_salt()?),
    };
    let ctx = Ctx::with_profile(password, salt, version, layout == Layout::StealthStrong)?;
    if stealth {
        w.write_all(&salt)?;
    } else {
        w.write_all(&ctx.header)?;
    }
    let mut batch: Vec<KChunk> = (0..batch_len(SEAL_GROUP)).map(|_| KChunk::new()).collect();
    let mut index = 0u64;
    let mut done = false;
    while !done {
        let mut n = 0;
        while n < batch.len() && !done {
            let c = &mut batch[n];
            c.len = fill(&mut r, &mut c.buf[..KCHUNK])?;
            c.index = index;
            // Tam dolmayan parça sondur (veri KCHUNK'ın katıysa son parça boştur).
            c.last = c.len < KCHUNK;
            if c.last {
                if !framed {
                    add_padding(c)?;
                }
                done = true;
            }
            index = index.checked_add(1).ok_or_else(|| Error::Format("Too many chunks".into()))?;
            n += 1;
        }
        // Tek parça varsa çekirdekler parçanın içinde paylaşılır; çok parçada parça grupları.
        run_batch(&ctx, &mut batch[..n], true)?;
        for c in &batch[..n] {
            if !stealth {
                w.write_all(&(c.len as u32).to_le_bytes())?;
            }
            w.write_all(&c.buf[..c.len])?;
        }
    }
    Ok(())
}

/// v12 gizli dosyayı çözer (tuz dahil tüm girdi `r`'dedir). Çerçeve bilgisini döndürür.
pub(crate) fn decrypt_stealth<R: Read, W: Write>(
    mut r: R,
    w: W,
    password: &str,
    strong: bool,
) -> Result<crate::frame::FrameInfo> {
    let mut salt = [0u8; SALT_LEN];
    if fill(&mut r, &mut salt)? != SALT_LEN {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    StealthProbe::with_profile(password, salt, strong)?.decrypt(r, w)
}

/// Gizli dosyada yalnızca **son** kaydı çözmeyi dener: `[start, start+len)` aralığının bu parola
/// için geçerli bir v12 akışı olup olmadığını tüm dosyayı çözmeden anlamaya yarar (inkâr
/// edilebilir dosyalarda hangi yarının açılacağını seçmek için). Argon2 sonucu `ctx` ile paylaşılır.
pub(crate) struct StealthProbe {
    ctx: Ctx,
}

impl StealthProbe {
    pub(crate) fn with_profile(password: &str, salt: [u8; SALT_LEN], strong: bool) -> Result<Self> {
        Ok(Self { ctx: Ctx::with_profile(password, salt, format::VERSION_KAOTIK_STEALTH, strong)? })
    }

    /// `region_len`: tuz dahil bölge uzunluğu. `read_at(ofs, buf)`: bölge içi okuma.
    pub(crate) fn last_record_ok(
        &self,
        region_len: u64,
        read_at: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<bool> {
        let body = match region_len.checked_sub(SALT_LEN as u64) {
            Some(b) => b,
            None => return Ok(false),
        };
        let full = body / STEALTH_RECORD as u64;
        let rest = (body % STEALTH_RECORD as u64) as usize;
        if rest < OVERHEAD {
            return Ok(false);
        }
        let mut c = KChunk::new();
        read_at(SALT_LEN as u64 + full * STEALTH_RECORD as u64, &mut c.buf[..rest])?;
        c.len = rest;
        c.index = full;
        c.last = true;
        Ok(open_chunk(&self.ctx, &mut c, true).is_ok())
    }

    /// Tuzdan sonraki kayıtları çözer.
    pub(crate) fn decrypt<R: Read, W: Write>(&self, mut r: R, w: W) -> Result<crate::frame::FrameInfo> {
        let bad = || Error::Crypto("Decryption failed".into());
        let ctx = &self.ctx;
        let mut fw = crate::frame::FrameWriter::new(w);
        let mut batch: Vec<KChunk> = (0..batch_len(OPEN_GROUP)).map(|_| KChunk::new()).collect();
        let mut index = 0u64;
        loop {
            let mut n = 0;
            let mut done = false;
            while n < batch.len() && !done {
                let c = &mut batch[n];
                let len = fill(&mut r, &mut c.buf[..STEALTH_RECORD])?;
                // Tam boy kayıt hiçbir zaman son değildir; kısa kayıt sondur. Sondan önce kesilmiş
                // dosya (0 bayt) ya da OVERHEAD'den kısa kayıt reddedilir.
                if len < OVERHEAD {
                    return Err(bad());
                }
                c.len = len;
                c.index = index;
                c.last = len < STEALTH_RECORD;
                done = c.last;
                index = index.checked_add(1).ok_or_else(bad)?;
                n += 1;
            }
            run_batch(ctx, &mut batch[..n], false)?;
            for c in &batch[..n] {
                fw.write_all(&c.buf[..c.len])?;
            }
            if done {
                return Ok(fw.finish()?.1);
            }
        }
    }
}

/// Başlığın ilk 7 baytı (magic/sürüm/format) okunduktan sonra çağrılır. v11'de çerçeve bilgisi döner.
pub(crate) fn decrypt_stream<R: Read, W: Write>(
    r: R,
    w: W,
    password: &str,
    version: u16,
) -> Result<Option<crate::frame::FrameInfo>> {
    if version == format::VERSION_KAOTIK_FRAMED {
        let mut fw = crate::frame::FrameWriter::new(w);
        decrypt_chunks(r, &mut fw, password, version)?;
        Ok(Some(fw.finish()?.1))
    } else {
        decrypt_chunks(r, w, password, version).map(|_| None)
    }
}

fn decrypt_chunks<R: Read, W: Write>(mut r: R, mut w: W, password: &str, version: u16) -> Result<()> {
    let bad = || Error::Crypto("Decryption failed".into());
    let framed = version == format::VERSION_KAOTIK_FRAMED;
    let range = record_range(framed);
    let mut salt = [0u8; SALT_LEN];
    let mut kdf = [0u8; 1];
    r.read_exact(&mut salt)?;
    r.read_exact(&mut kdf)?;
    if kdf[0] != crypto::KDF_ARGON2 {
        return Err(Error::Format("Unsupported KDF for kaotik v10/v11".into()));
    }
    let mut pending = read_len(&mut r)?.ok_or_else(bad)?;
    let ctx = Ctx::new(password, salt, version)?;
    let mut batch: Vec<KChunk> = (0..batch_len(OPEN_GROUP)).map(|_| KChunk::new()).collect();
    let mut index = 0u64;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() && !done {
            let len = pending;
            if !range.contains(&len) {
                return Err(bad());
            }
            let c = &mut batch[n];
            r.read_exact(&mut c.buf[..len]).map_err(|_| bad())?;
            c.len = len;
            c.index = index;
            index = index.checked_add(1).ok_or_else(bad)?;
            match read_len(&mut r)? {
                None => {
                    c.last = true;
                    done = true;
                }
                Some(next) => {
                    // Son olmayan her parça tam boydadır.
                    if len != KCHUNK + OVERHEAD {
                        return Err(bad());
                    }
                    c.last = false;
                    pending = next;
                }
            }
            n += 1;
        }
        run_batch(&ctx, &mut batch[..n], false)?;
        for c in &batch[..n] {
            let mut end = c.len;
            if c.last && !framed {
                let mut p = [0u8; 4];
                p.copy_from_slice(&c.buf[end - 4..end]);
                let pad = u32::from_le_bytes(p) as usize;
                end = (end - 4).checked_sub(pad).ok_or_else(bad)?;
            }
            w.write_all(&c.buf[..end])?;
        }
        if done {
            w.flush()?;
            return Ok(());
        }
    }
}

/// v10/v11 dosya yapısını denetler (parola gerekmez).
pub(crate) fn verify_stream<R: Read>(mut r: R, version: u16) -> Result<()> {
    let bad = || Error::Format("Invalid kaotik v10/v11 structure".into());
    let range = record_range(version == format::VERSION_KAOTIK_FRAMED);
    let mut rest = [0u8; SALT_LEN + 1];
    r.read_exact(&mut rest)?;
    if rest[SALT_LEN] != crypto::KDF_ARGON2 {
        return Err(bad());
    }
    let mut pending = read_len(&mut r)?.ok_or_else(bad)?;
    loop {
        if !range.contains(&pending) {
            return Err(bad());
        }
        let skipped = std::io::copy(&mut (&mut r).take(pending as u64), &mut std::io::sink())?;
        if skipped != pending as u64 {
            return Err(bad());
        }
        match read_len(&mut r)? {
            None => return Ok(()),
            Some(next) if pending == KCHUNK + OVERHEAD => pending = next,
            Some(_) => return Err(bad()),
        }
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    std::thread_local! {
        /// Testlerde toplu iş boyunu küçültür: çok-toplu yollar birkaç MiB ile sınanabilsin.
        pub(super) static BATCH_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }

    /// Bir toplu işe sığmayan (birden çok tur okunan) dosyalar her biçimde bayt bayt geri dönmeli.
    #[test]
    fn multi_batch_files_roundtrip_in_every_layout() {
        let pw = "multi-batch-test-pw-123!";
        let plain: Vec<u8> = (0..2 * KCHUNK + KCHUNK / 2).map(|i| (i * 131 + i / 977) as u8).collect();
        BATCH_CAP.set(Some(2));
        for layout in [Layout::V10, Layout::V11, Layout::Stealth] {
            let opts = (layout != Layout::V10).then(crate::frame::FrameOptions::default);
            let mut file = Vec::new();
            encrypt_stream(std::io::Cursor::new(&plain), &mut file, pw, opts, layout).unwrap();
            let mut out = Vec::new();
            if layout == Layout::Stealth {
                decrypt_stealth(std::io::Cursor::new(&file), &mut out, pw, false).unwrap();
            } else {
                let version = if layout == Layout::V10 { format::VERSION_KAOTIK_STREAM } else { format::VERSION_KAOTIK_FRAMED };
                decrypt_stream(std::io::Cursor::new(&file[7..]), &mut out, pw, version).unwrap();
            }
            assert!(out == plain, "layout {}", layout as u8);
        }
        BATCH_CAP.set(None);
    }

    /// Boş düz metinli v9 dosyası (gövde = yalnızca etiketler) açılır.
    #[test]
    fn v9_empty_plaintext_opens() {
        let pw = "v9-empty-test-password";
        let mut buf = Zeroizing::new(Vec::new());
        let hdr = encrypt_v9(pw, &mut buf).unwrap();
        assert_eq!(buf.len(), OVERHEAD);
        let file = [&hdr[7..], &buf[..]].concat();
        assert!(decrypt_v9(&file[..], pw, OVERHEAD).unwrap().is_empty());
    }

    #[test]
    fn v9_body_limits() {
        let pw = "v9-bounds-test-password";
        let mut buf = Zeroizing::new(b"legacy v9 body".to_vec());
        let hdr = encrypt_v9(pw, &mut buf).unwrap();
        let file = |body: &[u8]| [&hdr[7..], body].concat();
        let n = buf.len();
        // Tam sınırda kabul, bir bayt fazlası "çok büyük".
        assert_eq!(&decrypt_v9(&file(&buf)[..], pw, n).unwrap()[..], b"legacy v9 body");
        let e = decrypt_v9(&file(&buf)[..], pw, n - 1).unwrap_err().to_string();
        assert!(e.contains("too large"), "{e}");
        // Etiketlerden kısa gövde: panik yok, doğrulama hatası (KDF'ye bile gidilmez).
        for len in [0, 1, OVERHEAD - 1] {
            let e = decrypt_v9(&file(&buf[..len])[..], pw, n).unwrap_err().to_string();
            assert!(e.contains("Decryption failed"), "len {len}: {e}");
        }
        // Tam OVERHEAD uzunluğunda (boş düz metin) gövde ayrıştırılır, etiket tutmaz.
        assert!(decrypt_v9(&file(&buf[..OVERHEAD])[..], pw, n).is_err());
    }

    fn chunks(lens: &[usize]) -> Vec<KChunk> {
        lens.iter()
            .enumerate()
            .map(|(i, &n)| {
                let mut c = KChunk::new();
                for (j, b) in c.buf[..n].iter_mut().enumerate() {
                    *b = (i * 31 + j * 7) as u8;
                }
                c.len = n;
                c.index = i as u64;
                c.last = i + 1 == lens.len();
                c
            })
            .collect()
    }

    /// Gruplu kaotik katman (2, 3, 4 eşit uzunluk ve eşit olmayan grup) ve toplu işleme, parça
    /// parça işlemeyle bayt bayt aynı olmalı; katmanlar gerçekten uygulanmış olmalı.
    #[test]
    fn grouped_chaos_and_batches_match_single_chunks() {
        let ctx = Ctx::new("group-test-password", [7u8; SALT_LEN], format::VERSION_KAOTIK_STEALTH).unwrap();
        for lens in [&[3000usize, 3000][..], &[3000; 3], &[3000; 4], &[3000, 1000], &[3000, 3000, 1000], &[3000, 3000, 3000, 1000]] {
            let orig = chunks(lens);
            let mut g = chunks(lens);
            chaos_group(&ctx, &mut g, true).unwrap();
            for (c, o) in g.iter().zip(&orig) {
                let mut one = o.buf[..o.len].to_vec();
                chaotic::apply_layers(&mut one, &*ctx.chaos, &ctx.chaos_salt(o.index, o.last), false).unwrap();
                assert_eq!(&c.buf[..c.len], &one[..], "{lens:?}");
                assert_ne!(&c.buf[..c.len], &o.buf[..o.len]);
            }
            chaos_group(&ctx, &mut g, false).unwrap();
            for (c, o) in g.iter().zip(&orig) {
                assert_eq!(&c.buf[..c.len], &o.buf[..o.len], "{lens:?}");
            }
        }
        // Toplu şifreleme = tek tek seal_chunk; toplu çözme geri alır.
        let lens = [2000usize; 17];
        let mut batch = chunks(&lens);
        run_batch(&ctx, &mut batch, true).unwrap();
        for (c, mut o) in batch.iter().zip(chunks(&lens)) {
            seal_chunk(&ctx, &mut o, false).unwrap();
            assert_eq!(&c.buf[..c.len], &o.buf[..o.len]);
        }
        run_batch(&ctx, &mut batch, false).unwrap();
        for (c, o) in batch.iter().zip(chunks(&lens)) {
            assert_eq!(&c.buf[..c.len], &o.buf[..o.len]);
        }
    }

    #[test]
    fn fill_retries_interrupts_and_reports_errors() {
        struct Flaky(u8);
        impl Read for Flaky {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(std::io::ErrorKind::Interrupted.into()),
                    2 | 3 => {
                        b[0] = self.0;
                        Ok(1)
                    }
                    4 => Err(std::io::Error::other("disk gone")),
                    _ => Ok(0),
                }
            }
        }
        let mut buf = [0u8; 4];
        assert!(fill(&mut Flaky(0), &mut buf).is_err(), "real errors are not swallowed");
        let mut r = Flaky(0);
        r.0 = 4; // sonraki okuma EOF
        assert_eq!(fill(&mut r, &mut buf).unwrap(), 0);
        let mut r = Flaky(0);
        let mut two = [0u8; 2];
        assert_eq!(fill(&mut r, &mut two).unwrap(), 2);
        assert_eq!(two, [2, 3]);
    }

    /// Son kaydın yeri (tuz + tam kayıtlar) çok kayıtlı dosyada da doğru bulunmalı.
    #[test]
    fn stealth_probe_finds_the_last_record() {
        let pw = "probe-test-password-123!";
        let plain = vec![0x5au8; KCHUNK + 1000];
        let mut file = Vec::new();
        crate::encrypt_kaotik(std::io::Cursor::new(&plain), &mut file, pw).unwrap();
        assert!(file.len() > SALT_LEN + STEALTH_RECORD, "two records");
        let salt: [u8; SALT_LEN] = file[..SALT_LEN].try_into().unwrap();
        let mut read_at = |ofs: u64, buf: &mut [u8]| {
            buf.copy_from_slice(&file[ofs as usize..ofs as usize + buf.len()]);
            Ok(())
        };
        let len = file.len() as u64;
        assert!(StealthProbe::with_profile(pw, salt, false).unwrap().last_record_ok(len, &mut read_at).unwrap());
        assert!(!StealthProbe::with_profile("wrong-password-123!!", salt, false).unwrap().last_record_ok(len, &mut read_at).unwrap());
        // Bölge, son kayıt etiketlerden kısa kalacak biçimde kesilirse: false (hata değil).
        let cut = (SALT_LEN + STEALTH_RECORD + OVERHEAD - 1) as u64;
        assert!(!StealthProbe::with_profile(pw, salt, false).unwrap().last_record_ok(cut, &mut read_at).unwrap());
        assert!(!StealthProbe::with_profile(pw, salt, false).unwrap().last_record_ok(5, &mut read_at).unwrap());
    }

    /// Çerçeveli düz metin tam KCHUNK olunca dosya boş bir son kayıtla (yalnızca etiketler) biter;
    /// bu geçerlidir. Etiketlerden kısa bir kuyruk ise panik değil, hata verir.
    #[test]
    fn empty_last_record_opens_and_short_tail_is_rejected() {
        let pw = "empty-last-record-pw-1!";
        let opts = crate::frame::FrameOptions { pad_to: Some(KCHUNK as u64), ..Default::default() };
        let mut file = Vec::new();
        crate::encrypt_kaotik_with(std::io::Cursor::new(b"tam bir parca"), &mut file, pw, opts).unwrap();
        assert_eq!(file.len(), SALT_LEN + STEALTH_RECORD + OVERHEAD);
        let mut out = Vec::new();
        crate::decrypt_kaotik(std::io::Cursor::new(&file), &mut out, pw).unwrap();
        assert_eq!(&out[..], b"tam bir parca");
        // Olasılık sınayıcısı da boş son kaydı geçerli bulur.
        let salt: [u8; SALT_LEN] = file[..SALT_LEN].try_into().unwrap();
        let mut read_at = |ofs: u64, buf: &mut [u8]| {
            buf.copy_from_slice(&file[ofs as usize..ofs as usize + buf.len()]);
            Ok(())
        };
        let probe = StealthProbe::with_profile(pw, salt, false).unwrap();
        assert!(probe.last_record_ok(file.len() as u64, &mut read_at).unwrap());
        for tail in [1, OVERHEAD - 1] {
            let cut = &file[..SALT_LEN + STEALTH_RECORD + tail];
            assert!(crate::decrypt_kaotik(std::io::Cursor::new(cut), &mut Vec::new(), pw).is_err(), "tail {tail}");
        }
    }

    #[test]
    fn verify_stream_checks_record_structure() {
        let v11: &[u8] = include_bytes!("../tests/fixtures/msg.v11.kao");
        let v10: &[u8] = include_bytes!("../tests/fixtures/msg.v10.kao");
        assert!(crate::verify_file(v11).is_ok() && crate::verify_file(v10).is_ok());
        // İki kayıtlı (ilki tam boy) gerçek v11 dosyası.
        let mut big = Vec::new();
        let opts = crate::frame::FrameOptions::default();
        crate::encrypt_kaotik_labeled(std::io::Cursor::new(vec![1u8; KCHUNK + 10]), &mut big, "vT7#qL2x!Rm9zK4w", opts)
            .unwrap();
        assert!(crate::verify_file(&big[..]).is_ok());
        assert!(crate::verify_file(&big[..big.len() - 1]).is_err(), "truncated");
        assert!(crate::verify_file(&[&big[..], &[0u8]].concat()[..]).is_err(), "trailing byte");
        let hdr = 7 + SALT_LEN + 1;
        let mut kdf = big.clone();
        kdf[hdr - 1] ^= 0x7f;
        assert!(crate::verify_file(&kdf[..]).is_err(), "KDF byte");
        // Elle kurulmuş yapı: tam boy olmayan bir kayıttan sonra başka kayıt gelemez.
        let rec = |n: usize| [&(n as u32).to_le_bytes()[..], &vec![0u8; n]].concat();
        let synth = |recs: &[usize]| {
            let mut f = big[..hdr].to_vec();
            for &n in recs {
                f.extend(rec(n));
            }
            f
        };
        assert!(crate::verify_file(&synth(&[100])[..]).is_ok());
        assert!(crate::verify_file(&synth(&[KCHUNK + OVERHEAD, 100])[..]).is_ok());
        assert!(crate::verify_file(&synth(&[100, 100])[..]).is_err(), "short record not last");
        assert!(crate::verify_file(&synth(&[OVERHEAD - 1])[..]).is_err(), "below range");
        assert!(crate::verify_file(&synth(&[KCHUNK + OVERHEAD + 1])[..]).is_err(), "above range");
        assert!(crate::verify_file(&big[..hdr]).is_err(), "no records");
    }

    #[test]
    fn largest_padded_last_chunk_fits_the_record_limit() {
        // Son parça en fazla KCHUNK − 1 veri taşır; dolgu 256'ya yuvarlar ve 0..=8 blok ekler.
        let mut biggest = 0;
        for _ in 0..400 {
            let mut c = KChunk::new();
            c.len = KCHUNK - 1;
            add_padding(&mut c).unwrap();
            biggest = biggest.max(c.len);
        }
        assert_eq!(biggest, KCHUNK + 256 + PAD_EXTRA_MAX * PAD_BLOCK, "extra = 8 should occur in 400 tries");
        assert!(biggest <= MAX_LAST_PLAIN && MAX_LAST_PLAIN - biggest <= 2, "{biggest} vs {MAX_LAST_PLAIN}");
        assert_eq!(MAX_RECORD, MAX_LAST_PLAIN + OVERHEAD);
        assert!(record_range(false).contains(&(biggest + OVERHEAD)));
        assert!(!record_range(false).contains(&(MAX_RECORD + 1)));
        assert!(!record_range(false).contains(&(OVERHEAD + 3)) && record_range(false).contains(&(OVERHEAD + 4)));
        assert!(record_range(true).contains(&OVERHEAD) && !record_range(true).contains(&(KCHUNK + OVERHEAD + 1)));
    }
}
