//! # Kaotik — kuantum sonrası dosya şifreleme kütüphanesi
//!
//! - Anahtarlı şifreleme ve imza: [`hybrid`] (X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87),
//!   [`hashsig`] (SLH-DSA), [`stream`] (büyük dosyalar). CLI `seal` bunlara HQC-256'yı ekler.
//! - Parolalı modlar: **kaotik** (Argon2id → kaotik katmanlar + XChaCha20-Poly1305 + AES-256-GCM,
//!   etiketsiz v12), **aes** (AES-256-GCM akışı, v8), **kyber** (eski Kyber-768 modu, uyumluluk için).

// ---------------------------------------------------------------------------
// ÇEKİRDEK: şifreleme, anahtarlar, imza ve eski biçimlerin okuyucuları. Güvenlik iddiası yalnızca
// bu modüllere dayanır. Çekirdek, aşağıdaki "çevre" modüllerinin hiçbirini kullanamaz: bu sınırı
// derleyici denetler (`cargo build --lib --no-default-features` yalnızca çekirdeği derler; CI'da).
// ---------------------------------------------------------------------------
mod cascade;
pub mod chaotic;
pub mod crypto;
mod ctgrind;
pub mod entropy;
pub mod error;
pub mod format;
pub mod frame;
pub mod hashsig;
pub mod hybrid;
pub mod keyfile;
pub mod keystore;
pub mod memlock;
#[cfg(not(target_arch = "wasm32"))]
pub mod nist_kyber;
pub mod paper;
mod par;
pub mod passhash;
pub mod password;
pub mod selftest;
pub mod shamir;
pub mod signfile;
pub(crate) mod stealth;
pub mod stream;
mod timing;

// ---------------------------------------------------------------------------
// ÇEVRE (`extras`, varsayılan açık): çekirdeğin üstüne kurulan ek özellikler. Çekirdeği kullanır,
// çekirdek onları kullanmaz; birinde hata olsa çekirdeğin şifrelemesini değiştiremez.
// ---------------------------------------------------------------------------
#[cfg(feature = "extras")]
pub mod archive;
#[cfg(feature = "extras")]
pub mod cert;
#[cfg(feature = "extras")]
pub mod date;
#[cfg(feature = "extras")]
pub mod group;
#[cfg(feature = "extras")]
pub mod qr;
#[cfg(feature = "extras")]
pub mod ratchet;
#[cfg(feature = "extras")]
pub mod repair;
#[cfg(feature = "extras")]
pub mod timelock;

#[cfg(feature = "ffi")]
pub mod ffi;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use error::{Error, Result};
pub use password::{estimate_bits as password_strength_bits, validate_password};
pub use format::{
    read_header, read_encrypted_secret_key, read_aes_chunked_start, write_header,
    write_encrypted_secret_key, write_aes_chunked_start,
    write_kyber_payload, read_kyber_payload,
    FORMAT_AES, FORMAT_KAOTIK, FORMAT_KYBER,
    VERSION_AES_CHUNKED, VERSION_AES_STREAM, VERSION_CURRENT, VERSION_KAOTIK_CASCADE, VERSION_KAOTIK_PADDED, VERSION_KAOTIK_STREAM,
    VERSION_LEGACY,
};

use std::io::{Read, Write};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

/// wasm32-unknown-unknown'da saat/uyku yok; zamanlama tamponu orada devre dışı.
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
struct Instant;
#[cfg(target_arch = "wasm32")]
impl Instant {
    fn now() -> Self {
        Instant
    }
}
use zeroize::Zeroizing;

/// AES streaming: blok boyutu (64 KiB); büyük dosyalar bellekte tutulmaz.
const AES_CHUNK_SIZE: usize = 64 * 1024;
/// Chunk boyutu üst sınırı; bozuk/zararlı dosyada bellek taşması önlenir.
const MAX_AES_CHUNK_SIZE: usize = 16 * 1024 * 1024;
/// Tek blokluk eski kaotik biçimlerin (v2–v9) en büyük düz metni (256 MiB); v10+ sınırsızdır.
const MAX_KAOTIK_SIZE: usize = 256 * 1024 * 1024;
/// Kaotik boyut gizleme için dolgu hedef bloğu.
const KAOTIK_PAD_BLOCK: usize = 256;
/// Ek rastgele dolgu blok üst sınırı.
const KAOTIK_PAD_EXTRA_MAX_BLOCKS: usize = 8;
/// Kaotik dolgu üst sınırı: len-prefix + hizalama + ekstra bloklar.
const MAX_KAOTIK_PADDING_OVERHEAD: usize = 8 + (KAOTIK_PAD_BLOCK - 1) + KAOTIK_PAD_EXTRA_MAX_BLOCKS * KAOTIK_PAD_BLOCK;
/// Yan-kanal zaman farkını azaltmak için minimum decrypt süresi.
const MIN_DECRYPT_DURATION: Duration = Duration::from_millis(120);

#[inline]
fn enforce_min_decrypt_duration(start: Instant) {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (start, MIN_DECRYPT_DURATION);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
    let elapsed = start.elapsed();
    if elapsed < MIN_DECRYPT_DURATION {
        std::thread::sleep(MIN_DECRYPT_DURATION - elapsed);
    }
    }
}

/// Eski (v5/v9) dolgu biçimi: yalnızca eski dosyaları üreten testlerde.
#[cfg(test)]
fn apply_random_padding(plain: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut chooser = [0u8; 1];
    crypto::random_bytes(&mut chooser)?;
    let extra_blocks = (chooser[0] as usize) % (KAOTIK_PAD_EXTRA_MAX_BLOCKS + 1);

    let base_len = 8 + plain.len();
    let aligned = base_len.div_ceil(KAOTIK_PAD_BLOCK) * KAOTIK_PAD_BLOCK;
    let target_len = aligned + (extra_blocks * KAOTIK_PAD_BLOCK);
    let pad_len = target_len.saturating_sub(base_len);

    let mut out = Zeroizing::new(Vec::with_capacity(target_len));
    out.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    out.extend_from_slice(plain);
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        crypto::random_bytes(&mut pad)?;
        out.extend_from_slice(&pad);
        crypto::secure_zero(&mut pad);
    }
    Ok(out)
}

fn remove_random_padding(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < 8 {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    let mut len_bytes = [0u8; 8];
    len_bytes.copy_from_slice(&padded[..8]);
    let real_len = u64::from_le_bytes(len_bytes) as usize;
    let payload = &padded[8..];
    if real_len > payload.len() {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    Ok(payload[..real_len].to_vec())
}

/// Kaotik mod (v12): her 1 MiB'lık parça 8 kaotik katman + XChaCha20-Poly1305 + AES-256-GCM'den
/// geçer; üç katmanın anahtarı tek Argon2id sonucundan HKDF ile **bağımsız** türetilir (bkz.
/// `cascade`). Akışlıdır (sabit bellek, boyut sınırı yok) ve parçalar tüm çekirdeklerde işlenir.
/// Düz metin PADMÉ ile dolgulanır (boyut gizleme; bkz. [`frame`]).
pub fn encrypt_kaotik<R: Read, W: Write>(reader: R, writer: W, password: &str) -> Result<()> {
    encrypt_kaotik_with(reader, writer, password, frame::FrameOptions { pad: true, ..Default::default() })
}

/// [`encrypt_kaotik`], çerçeve seçenekleriyle (gönderen imzası, üst bilgi, dolgu).
pub fn encrypt_kaotik_with<R: Read, W: Write>(
    reader: R,
    writer: W,
    password: &str,
    opts: frame::FrameOptions,
) -> Result<()> {
    validate_password(password)?;
    cascade::encrypt_stream(reader, writer, password, Some(opts), cascade::Layout::Stealth)
}

/// [`encrypt_kaotik_with`], **güçlü** Argon2id profiliyle: 2 GiB bellek, t = 1, p = 4 (RFC 9106
/// §4 birinci öneri). Her parola tahmini standart profilin (64 MiB) 32 katı bellek ister. Dosya
/// düzeni v12 ile aynıdır ve profil dosyada yazmaz: dışarıdan ayırt edilemez. Çözen taraf profili
/// bilmelidir ([`decrypt_kaotik_seekable_strong`]). Bellek yetmezse hata döner.
pub fn encrypt_kaotik_strong<R: Read, W: Write>(
    reader: R,
    writer: W,
    password: &str,
    opts: frame::FrameOptions,
) -> Result<()> {
    validate_password(password)?;
    cascade::encrypt_stream(reader, writer, password, Some(opts), cascade::Layout::StealthStrong)
}

/// Eski etiketli v11 biçiminde yazar (yalnızca uyumluluk testleri için).
pub fn encrypt_kaotik_labeled<R: Read, W: Write>(
    reader: R,
    writer: W,
    password: &str,
    opts: frame::FrameOptions,
) -> Result<()> {
    validate_password(password)?;
    cascade::encrypt_stream(reader, writer, password, Some(opts), cascade::Layout::V11)
}

/// Kaotik mod dosyasını parola ile çözer.
pub fn decrypt_kaotik<R: Read, W: Write>(reader: R, writer: W, password: &str) -> Result<()> {
    decrypt_kaotik_full(reader, writer, password).map(|_| ())
}

/// Kaotik mod dosyasını çözer; v11 ve v12'de çerçeve bilgisini (imza doğrulanmış, üst bilgi) döndürür.
pub fn decrypt_kaotik_full<R: Read, W: Write>(
    reader: R,
    writer: W,
    password: &str,
) -> Result<Option<frame::FrameInfo>> {
    decrypt_kaotik_profile(reader, writer, password, false)
}

/// [`decrypt_kaotik_full`], v12 dosyası [`encrypt_kaotik_strong`] ile yazıldıysa. Profil dosyada
/// yazmaz; parolayla birlikte bilinmesi gerekir. Etiketli eski biçimlerde bayrağın etkisi yoktur.
pub fn decrypt_kaotik_full_strong<R: Read, W: Write>(
    reader: R,
    writer: W,
    password: &str,
) -> Result<Option<frame::FrameInfo>> {
    decrypt_kaotik_profile(reader, writer, password, true)
}

fn decrypt_kaotik_profile<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    password: &str,
    strong: bool,
) -> Result<Option<frame::FrameInfo>> {
    let start = Instant::now();
    let result = (|| {
        password::check_decrypt_password(password)?;
        // Etiket yoksa: v12 gizli biçim (dosyanın tamamı rastgele görünür).
        let mut head = [0u8; 7];
        let mut got = 0;
        while got < head.len() {
            match reader.read(&mut head[got..]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        if got < 4 || &head[..4] != format::MAGIC {
            let r = std::io::Cursor::new(&head[..got]).chain(&mut reader);
            return cascade::decrypt_stealth(r, &mut writer, password, strong).map(Some);
        }
        if got < 7 {
            return Err(Error::Format("Truncated header".into()));
        }
        let version = u16::from_le_bytes([head[4], head[5]]);
        let format_byte = head[6];
        if format_byte != format::FORMAT_KAOTIK {
            return Err(Error::Format("Not a Kaotik format file".into()));
        }
        if version == format::VERSION_KAOTIK_STREAM || version == format::VERSION_KAOTIK_FRAMED {
            return cascade::decrypt_stream(&mut reader, &mut writer, password, version);
        }
        if version > format::VERSION_KAOTIK_FRAMED {
            return Err(Error::Format("Unsupported kaotik version".into()));
        }
        // Etiketli eski kaotik dosyalar yalnızca v2, v3 ve v5 olarak yazıldı; başlık bu biçimlerde
        // doğrulanmadığından başka bir sürüm numarası bozulma ya da oynama demektir.
        if !matches!(
            version,
            format::VERSION_LEGACY | format::VERSION_CURRENT | format::VERSION_KAOTIK_PADDED | format::VERSION_KAOTIK_CASCADE
        ) {
            return Err(Error::Format("Unsupported kaotik version".into()));
        }
        if version == format::VERSION_KAOTIK_CASCADE {
            let max_body = MAX_KAOTIK_SIZE + MAX_KAOTIK_PADDING_OVERHEAD + cascade::OVERHEAD;
            let padded = cascade::decrypt_v9(&mut reader, password, max_body)?;
            let plain = Zeroizing::new(remove_random_padding(&padded)?);
            writer.write_all(&plain)?;
            return Ok(None);
        }
        // Eski biçimler (v2/v3/v5): kaotik katman parolayla anahtarlanır; yalnızca okunur.
        // Bellek tüketimi saldırısına karşı okuma sınırı (sınır + 1: aşım tespit edilsin).
        let limit = (MAX_KAOTIK_SIZE + MAX_KAOTIK_PADDING_OVERHEAD + 32 + 64) as u64;
        let (salt, kdf, nonce, ciphertext_with_tag) =
            format::read_kaotik_payload(&mut (&mut reader).take(limit + 1), version)?;
        if ciphertext_with_tag.len() > MAX_KAOTIK_SIZE + MAX_KAOTIK_PADDING_OVERHEAD + 32 {
            return Err(Error::Format("Kaotik ciphertext too large".into()));
        }
        let mut key = crypto::derive_key(password, &salt, kdf)?;
        let mut padded_plain = Zeroizing::new(crypto::aes_gcm_decrypt(&key, &nonce, &ciphertext_with_tag)?);
        chaotic::reverse_chaotic_xor_layers(&mut padded_plain, password.as_bytes(), &salt)?;
        let mut final_plain = if version >= format::VERSION_KAOTIK_PADDED {
            Zeroizing::new(remove_random_padding(&padded_plain)?)
        } else {
            Zeroizing::new(padded_plain.to_vec())
        };
        writer.write_all(&final_plain)?;
        crypto::secure_zero(final_plain.as_mut_slice());
        crypto::secure_zero(padded_plain.as_mut_slice());
        crypto::secure_zero(&mut key);
        Ok(None)
    })();
    enforce_min_decrypt_duration(start);
    result
}

fn read_at<R: Read + std::io::Seek>(r: &mut R, ofs: u64, buf: &mut [u8]) -> Result<()> {
    r.seek(std::io::SeekFrom::Start(ofs))?;
    r.read_exact(buf)?;
    Ok(())
}

/// Konumlanabilir girdiden kaotik dosya çözer; v12 gizli dosyalarda **inkâr edilebilir** iki yarılı
/// dosyaları da tanır (bkz. [`encrypt_deniable`]). Etiketli eski biçimler [`decrypt_kaotik_full`]'e
/// gider.
///
/// Hangi düzenin geçerli olduğu, yalnızca adayın **son kaydı** doğrulanarak seçilir: hiçbir düz
/// metin, kimliği doğrulanmadan yazılmaz.
pub fn decrypt_kaotik_seekable<R: Read + std::io::Seek, W: Write>(
    r: R,
    w: W,
    password: &str,
) -> Result<Option<frame::FrameInfo>> {
    decrypt_seekable_profile(r, w, password, false)
}

/// [`decrypt_kaotik_seekable`], güçlü profille yazılmış ([`encrypt_kaotik_strong`]) v12 dosyalar için.
pub fn decrypt_kaotik_seekable_strong<R: Read + std::io::Seek, W: Write>(
    r: R,
    w: W,
    password: &str,
) -> Result<Option<frame::FrameInfo>> {
    decrypt_seekable_profile(r, w, password, true)
}

fn decrypt_seekable_profile<R: Read + std::io::Seek, W: Write>(
    mut r: R,
    mut w: W,
    password: &str,
    strong: bool,
) -> Result<Option<frame::FrameInfo>> {
    use std::io::SeekFrom;
    let start_pos = r.stream_position()?;
    let total = r.seek(SeekFrom::End(0))? - start_pos;
    r.seek(SeekFrom::Start(start_pos))?;
    let mut head = [0u8; 4];
    if total < 4 || {
        r.read_exact(&mut head)?;
        r.seek(SeekFrom::Start(start_pos))?;
        &head == format::MAGIC
    } {
        return decrypt_kaotik_profile(r, w, password, strong);
    }
    let start = Instant::now();
    let result = (|| {
        password::check_decrypt_password(password)?;
        let bad = || Error::Crypto("Decryption failed".into());
        let salt_len = format::SALT_LEN as u64;
        let mut salt = [0u8; format::SALT_LEN];
        if total < salt_len {
            return Err(bad());
        }
        // Profil dosyada yazmaz: çağıran bilir (parola gibi). Kendiliğinden güçlü profil denenmez:
        // her yanlış parolada 2 GiB ayırmak küçük cihazlarda süreci öldürebilir.
        {
            read_at(&mut r, start_pos, &mut salt)?;
            let p0 = cascade::StealthProbe::with_profile(password, salt, strong)?;
            // 1) Tek parça dosya.
            if p0.last_record_ok(total, &mut |o, b| read_at(&mut r, start_pos + o, b))? {
                r.seek(SeekFrom::Start(start_pos + salt_len))?;
                return p0.decrypt((&mut r).take(total - salt_len), &mut w);
            }
            // 2) İnkâr edilebilir dosya: iki eşit yarı.
            if total % 2 == 0 && total / 2 >= salt_len + cascade::OVERHEAD as u64 {
                let half = total / 2;
                if p0.last_record_ok(half, &mut |o, b| read_at(&mut r, start_pos + o, b))? {
                    r.seek(SeekFrom::Start(start_pos + salt_len))?;
                    return p0.decrypt((&mut r).take(half - salt_len), &mut w);
                }
                read_at(&mut r, start_pos + half, &mut salt)?;
                let p1 = cascade::StealthProbe::with_profile(password, salt, strong)?;
                if p1.last_record_ok(half, &mut |o, b| read_at(&mut r, start_pos + half + o, b))? {
                    r.seek(SeekFrom::Start(start_pos + half + salt_len))?;
                    return p1.decrypt((&mut r).take(half - salt_len), &mut w);
                }
            }
        }
        Err(bad())
    })();
    enforce_min_decrypt_duration(start);
    result.map(Some)
}

struct Counting<W> {
    inner: W,
    n: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(b)?;
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// **İnkâr edilebilir** kaotik dosya: `görünen || gizli`, iki yarı tam eşit boyda ve ikisi de
/// rastgele bayttan ayırt edilemez. `hidden` verilmezse ikinci yarı rastgele baytlarla doldurulur:
/// bu yüzden ikinci yarının varlığı gizli içerik olduğunu **kanıtlamaz** — "inkâr edilebilir
/// modu gizli içerik olmadan kullandım" her zaman geçerli bir açıklamadır. Görünen parola yalnızca
/// görünen içeriği açar; gizli parola gizliyi. Her ikisi de normal `decrypt` ile açılır.
/// `reserve`: her yarının en küçük içerik boyu (bkz. gövde).
pub fn encrypt_deniable<R1: Read, R2: Read, W: Write>(
    visible: R1,
    visible_len: u64,
    visible_password: &str,
    hidden: Option<(R2, u64, &str)>,
    reserve: u64,
    writer: W,
) -> Result<()> {
    validate_password(visible_password)?;
    if let Some((_, _, hp)) = &hidden {
        validate_password(hp)?;
        if *hp == visible_password {
            return Err(Error::Format("Hidden and visible passwords must differ".into()));
        }
    }
    // `reserve`: gizli içerik olsun olmasın her yarının en az bu kadar yer tutması. Görünen içerik
    // çok küçük, gizli çok büyükse görünen yarının büyük dolgusu şüphe uyandırırdı; aynı `reserve`
    // her zaman kullanılırsa büyük dolgu sıradan hâle gelir.
    let biggest = visible_len.max(hidden.as_ref().map_or(0, |h| h.1)).max(reserve);
    let target = frame::pad_target(frame::framed_len_unpadded(biggest));
    let opts = || frame::FrameOptions { pad_to: Some(target), ..Default::default() };
    let mut w = Counting { inner: writer, n: 0 };
    cascade::encrypt_stream(visible, &mut w, visible_password, Some(opts()), cascade::Layout::Stealth)?;
    let half = w.n;
    match hidden {
        Some((r, _, hp)) => {
            cascade::encrypt_stream(r, &mut w, hp, Some(opts()), cascade::Layout::Stealth)?;
            if w.n != 2 * half {
                return Err(Error::Format("Input size changed while encrypting".into()));
            }
        }
        None => {
            let mut buf = Zeroizing::new(vec![0u8; 1 << 16]);
            let mut left = half;
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                crypto::random_bytes(&mut buf[..n])?;
                w.write_all(&buf[..n])?;
                left -= n as u64;
            }
        }
    }
    w.flush()?;
    Ok(())
}

/// Eski Kyber modu: Kyber-768 (NIST 3. tur; FIPS 203 öncesi). Paylaşılan gizlilik AES anahtarı olur; gizli anahtar `secret_key_out`'a parola ile şifrelenmiş yazılır.
#[cfg(not(target_arch = "wasm32"))]
pub fn encrypt_kyber<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    password: &str,
    secret_key_out: &mut dyn Write,
) -> Result<()> {
    validate_password(password)?;
    let mut kp = nist_kyber::generate_keypair()?;
    let (mut ss, kem_ct) = nist_kyber::encapsulate(&kp.public_key)?;
    if ss.len() < 32 {
        crypto::secure_zero(ss.as_mut_slice());
        return Err(Error::Crypto("Kyber shared secret too short".into()));
    }
    let mut aes_key: [u8; 32] = ss[..32]
        .try_into()
        .map_err(|_| Error::Crypto("Kyber shared secret too short".into()))?;
    let nonce = crypto::gen_nonce()?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut plaintext)?;
    let ciphertext_with_tag = crypto::aes_gcm_encrypt(&aes_key, &nonce, &plaintext)?;
    crypto::secure_zero(plaintext.as_mut_slice());
    format::write_header(&mut writer, format::VERSION_LEGACY, format::FORMAT_KYBER)?;
    format::write_kyber_payload(&mut writer, &kem_ct, &nonce, &ciphertext_with_tag)?;
    let key_salt = crypto::gen_salt()?;
    let key_nonce = crypto::gen_nonce()?;
    let kdf = crypto::KDF_ARGON2;
    let mut key_file_key = crypto::derive_key(password, &key_salt, kdf)?;
    let encrypted_sk = crypto::aes_gcm_encrypt(&key_file_key, &key_nonce, &kp.secret_key)?;
    format::write_encrypted_secret_key(secret_key_out, 3, &key_salt, kdf, &key_nonce, &encrypted_sk)?;
    crypto::secure_zero(ss.as_mut_slice());
    crypto::secure_zero(&mut aes_key);
    crypto::secure_zero(kp.secret_key.as_mut_slice());
    crypto::secure_zero(&mut key_file_key);
    Ok(())
}

/// Okuyucudan tampon dolana veya akış bitene kadar okur (kısa okumalara dayanıklı).
fn fill_buf<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

/// v8 başlığı: MAGIC(4) + sürüm(2) + format(1) + salt(32) + kdf(1) + taban nonce(12).
const AES_HDR_LEN: usize = 7 + format::SALT_LEN + 1 + format::NONCE_LEN;

/// v8 parça AAD'si: tam başlık || parça no (BE) || son-parça bayrağı. Yığında (heap ayırmasız).
fn aes_chunk_aad(header: &[u8; AES_HDR_LEN], index: u32, last: bool) -> [u8; AES_HDR_LEN + 5] {
    let mut aad = [0u8; AES_HDR_LEN + 5];
    aad[..AES_HDR_LEN].copy_from_slice(header);
    aad[AES_HDR_LEN..AES_HDR_LEN + 4].copy_from_slice(&index.to_be_bytes());
    aad[AES_HDR_LEN + 4] = last as u8;
    aad
}

fn aes_stream_header(salt: &[u8; format::SALT_LEN], kdf: u8, base_nonce: &[u8; format::NONCE_LEN]) -> [u8; AES_HDR_LEN] {
    let mut h = [0u8; AES_HDR_LEN];
    h[..4].copy_from_slice(format::MAGIC);
    h[4..6].copy_from_slice(&format::VERSION_AES_STREAM.to_le_bytes());
    h[6] = format::FORMAT_AES;
    h[7..7 + format::SALT_LEN].copy_from_slice(salt);
    h[7 + format::SALT_LEN] = kdf;
    h[8 + format::SALT_LEN..].copy_from_slice(base_nonce);
    h
}

/// AES v8 parçası (tampon yeniden kullanılır, bırakılırken sıfırlanır).
struct AesChunk {
    buf: Zeroizing<Vec<u8>>,
    len: usize,
    index: u32,
    last: bool,
}

fn aes_chunks(n: usize) -> Vec<AesChunk> {
    (0..n)
        .map(|_| AesChunk { buf: Zeroizing::new(vec![0u8; AES_CHUNK_SIZE + crypto::TAG_LEN]), len: 0, index: 0, last: false })
        .collect()
}

fn aes_cipher(key: &[u8; crypto::KEY_LEN]) -> aes_gcm::Aes256Gcm {
    use aes_gcm::aead::KeyInit;
    aes_gcm::Aes256Gcm::new(key.into())
}

/// AES modu: sadece AES-256-GCM, 64 KiB chunk (streaming). Büyük dosyalar bellekte tutulmaz.
/// Format v8: başlık ve parça sırası AAD ile doğrulanır; son parça işaretlidir, böylece dosya
/// sonunun kesilmesi, parça eklenmesi/yer değiştirmesi ve başlık (KDF) değişikliği tespit edilir.
/// Parçalar çekirdeklere dağıtılıp yerinde şifrelenir; çıktı sıralıdır.
pub fn encrypt_aes<R: Read, W: Write>(mut reader: R, mut writer: W, password: &str) -> Result<()> {
    use aes_gcm::aead::AeadInPlace;
    validate_password(password)?;
    let salt = crypto::gen_salt()?;
    let base_nonce = crypto::gen_nonce()?;
    let kdf = crypto::KDF_ARGON2;
    let key = Zeroizing::new(crypto::derive_key(password, &salt, kdf)?);
    let cipher = aes_cipher(&key);
    let header = aes_stream_header(&salt, kdf, &base_nonce);
    writer.write_all(&header)?;
    let mut batch = aes_chunks(par::batch_len());
    let mut look = Zeroizing::new(vec![0u8; AES_CHUNK_SIZE + crypto::TAG_LEN]);
    let mut look_len = fill_buf(&mut reader, &mut look[..AES_CHUNK_SIZE])?;
    let mut index: u32 = 0;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() {
            let c = &mut batch[n];
            std::mem::swap(&mut c.buf, &mut look);
            c.len = look_len;
            look_len = if c.len == AES_CHUNK_SIZE { fill_buf(&mut reader, &mut look[..AES_CHUNK_SIZE])? } else { 0 };
            c.last = look_len == 0;
            c.index = index;
            n += 1;
            if c.last {
                done = true;
                break;
            }
            index = index
                .checked_add(1)
                .filter(|i| *i < u32::MAX)
                .ok_or_else(|| Error::Format("Too many chunks".into()))?;
        }
        par::for_each_mut(&mut batch[..n], |c| {
            let nonce = crypto::nonce_for_chunk(&base_nonce, c.index);
            let (msg, tag_slot) = c.buf.split_at_mut(c.len);
            let tag = cipher
                .encrypt_in_place_detached((&nonce).into(), &aes_chunk_aad(&header, c.index, c.last), msg)
                .map_err(|_| Error::Crypto("Encryption failed".into()))?;
            tag_slot[..crypto::TAG_LEN].copy_from_slice(&tag);
            Ok(())
        })?;
        for c in &batch[..n] {
            writer.write_all(&((c.len + crypto::TAG_LEN) as u32).to_le_bytes())?;
            writer.write_all(&c.buf[..c.len + crypto::TAG_LEN])?;
        }
        if done {
            break;
        }
    }
    writer.write_all(&0u32.to_le_bytes())?;
    writer.flush()?;
    Ok(())
}

/// AES v8 gövdesini çözer (başlık okunmuş olarak). Son parça, arkasından sonlandırıcı (0)
/// gelen parçadır; yalnızca "son" bayrağıyla doğrulanır, ardından dosya sonu zorunludur.
fn decrypt_aes_v8<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8; crypto::KEY_LEN],
    header: &[u8; AES_HDR_LEN],
    base_nonce: &[u8; format::NONCE_LEN],
) -> Result<()> {
    use aes_gcm::aead::AeadInPlace;
    let bad = || Error::Crypto("Decryption failed".into());
    let cipher = aes_cipher(key);
    let read_u32 = |r: &mut R| -> Result<usize> {
        let mut b = [0u8; 4];
        r.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b) as usize)
    };
    let mut batch = aes_chunks(par::batch_len());
    let mut next = read_u32(reader)?;
    let mut index: u32 = 0;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() {
            let len = next;
            if !(crypto::TAG_LEN..=AES_CHUNK_SIZE + crypto::TAG_LEN).contains(&len) {
                return Err(bad());
            }
            let c = &mut batch[n];
            reader.read_exact(&mut c.buf[..len])?;
            next = read_u32(reader)?;
            c.len = len;
            c.last = next == 0;
            c.index = index;
            if !c.last && len != AES_CHUNK_SIZE + crypto::TAG_LEN {
                return Err(bad());
            }
            n += 1;
            if c.last {
                done = true;
                break;
            }
            index = index
                .checked_add(1)
                .filter(|i| *i < u32::MAX)
                .ok_or_else(|| Error::Format("Too many chunks".into()))?;
        }
        par::for_each_mut(&mut batch[..n], |c| {
            let nonce = crypto::nonce_for_chunk(base_nonce, c.index);
            let (msg, tag) = c.buf[..c.len].split_at_mut(c.len - crypto::TAG_LEN);
            cipher
                .decrypt_in_place_detached(
                    (&nonce).into(),
                    &aes_chunk_aad(header, c.index, c.last),
                    msg,
                    aes_gcm::Tag::from_slice(tag),
                )
                .map_err(|_| bad())
        })?;
        if done {
            // Sonlandırıcıdan sonra veri olmamalı (ekleme saldırısı). Çıktı yazılmadan önce denetlenir.
            let mut extra = [0u8; 1];
            if fill_buf(reader, &mut extra)? != 0 {
                return Err(bad());
            }
        }
        for c in &batch[..n] {
            writer.write_all(&c.buf[..c.len - crypto::TAG_LEN])?;
        }
        if done {
            writer.flush()?;
            return Ok(());
        }
    }
}

/// AES modu dosyasını çözer. v8 (güncel), v4 (chunked) ve v3 (tek blok) desteklenir.
pub fn decrypt_aes<R: Read, W: Write>(mut reader: R, mut writer: W, password: &str) -> Result<()> {
    let start = Instant::now();
    let result = (|| {
        password::check_decrypt_password(password)?;
        let (version, format_byte) = format::read_header(&mut reader)?;
        if format_byte != format::FORMAT_AES {
            return Err(Error::Format("Not an AES format file".into()));
        }
        // Yazılmış AES sürümleri: v2/v3 (tek blok), v4 (parçalı), v8 (akış).
        if !matches!(
            version,
            format::VERSION_LEGACY | format::VERSION_CURRENT | format::VERSION_AES_CHUNKED | format::VERSION_AES_STREAM
        ) {
            return Err(Error::Format("Unsupported AES version".into()));
        }
        if version == format::VERSION_AES_STREAM {
            let (salt, kdf, base_nonce) = format::read_aes_chunked_start(&mut reader)?;
            let key = Zeroizing::new(crypto::derive_key(password, &salt, kdf)?);
            let header = aes_stream_header(&salt, kdf, &base_nonce);
            decrypt_aes_v8(&mut reader, &mut writer, &key, &header, &base_nonce)?;
        } else if version >= format::VERSION_AES_CHUNKED {
            // Eski v4: geri uyumluluk için okunur. Bu sürümde sonun kesilmesi tespit edilemez;
            // dosyaları yeniden şifreleyip v8'e taşıyın.
            let (salt, kdf, base_nonce) = format::read_aes_chunked_start(&mut reader)?;
            let key = Zeroizing::new(crypto::derive_key(password, &salt, kdf)?);
            let mut chunk_index: u32 = 0;
            loop {
                let mut len_buf = [0u8; 4];
                reader.read_exact(&mut len_buf)?;
                let len = u32::from_le_bytes(len_buf) as usize;
                if len == 0 {
                    break;
                }
                if len > MAX_AES_CHUNK_SIZE {
                    return Err(Error::Format("Chunk size exceeds limit".into()));
                }
                let mut ct = vec![0u8; len];
                reader.read_exact(&mut ct)?;
                let nonce = crypto::nonce_for_chunk(&base_nonce, chunk_index);
                let pt = Zeroizing::new(crypto::aes_gcm_decrypt(&key, &nonce, &ct)?);
                writer.write_all(&pt)?;
                chunk_index = chunk_index.saturating_add(1);
                if chunk_index == u32::MAX {
                    return Err(Error::Format("Too many chunks".into()));
                }
            }
        } else {
            let (salt, kdf, nonce, ciphertext_with_tag) = format::read_kaotik_payload(&mut reader, version)?;
            let key = Zeroizing::new(crypto::derive_key(password, &salt, kdf)?);
            let plaintext = Zeroizing::new(crypto::aes_gcm_decrypt(&key, &nonce, &ciphertext_with_tag)?);
            writer.write_all(&plaintext)?;
        }
        Ok(())
    })();
    enforce_min_decrypt_duration(start);
    result
}

/// Kyber mod dosyasını çözer. Gizli anahtar `key_file_reader`'dan parola ile açılır; KEM decapsulate sonrası AES ile çözülür.
#[cfg(not(target_arch = "wasm32"))]
pub fn decrypt_kyber<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    password: &str,
    key_file_reader: &mut dyn Read,
) -> Result<()> {
    let start = Instant::now();
    let result = (|| {
        password::check_decrypt_password(password)?;
        // Anahtar dosyası birkaç KiB'tır; büyük/zararlı dosyada belleği şişirmemek için sınırla.
        let mut key_file = Vec::new();
        key_file_reader.take(64 * 1024).read_to_end(&mut key_file)?;
        let unlock = |bytes: &[u8]| -> Result<Zeroizing<Vec<u8>>> {
            let (_key_ver, key_salt, key_kdf, key_nonce, encrypted_sk) =
                format::read_encrypted_secret_key(&mut &bytes[..])?;
            let key_file_key = Zeroizing::new(crypto::derive_key(password, &key_salt, key_kdf)?);
            Ok(Zeroizing::new(crypto::aes_gcm_decrypt(&key_file_key, &key_nonce, &encrypted_sk)?))
        };
        // v2 dosyada sürüm baytı yoktur, ilk bayt tuzdur: tuzu 3 ile başlayan v2 dosya (1/256) önce
        // v3 sanılır; o yorum açmazsa v2 olarak da denenir.
        let mut sk_bytes = match unlock(&key_file) {
            Ok(sk) => sk,
            Err(e) if key_file.first() == Some(&3) => {
                format::read_encrypted_secret_key_v2(&mut &key_file[..]).and_then(|p| {
                    let key = Zeroizing::new(crypto::derive_key(password, &p.1, p.2)?);
                    Ok(Zeroizing::new(crypto::aes_gcm_decrypt(&key, &p.3, &p.4)?))
                }).map_err(|_| e)?
            }
            Err(e) => return Err(e),
        };
        let (_version, format_byte) = format::read_header(&mut reader)?;
        if format_byte != format::FORMAT_KYBER {
            crypto::secure_zero(sk_bytes.as_mut_slice());
            return Err(Error::Format("Not a Kyber format file".into()));
        }
        let (kem_ct, nonce, ciphertext_with_tag) = format::read_kyber_payload(&mut reader)?;
        let mut ss = Zeroizing::new(nist_kyber::decapsulate(&kem_ct, &sk_bytes)?);
        crypto::secure_zero(sk_bytes.as_mut_slice());
        if ss.len() < 32 {
            crypto::secure_zero(ss.as_mut_slice());
            return Err(Error::Crypto("Decryption failed".into()));
        }
        let mut aes_key: [u8; 32] = ss[..32]
            .try_into()
            .map_err(|_| Error::Crypto("Decryption failed".into()))?;
        let mut plaintext = Zeroizing::new(crypto::aes_gcm_decrypt(&aes_key, &nonce, &ciphertext_with_tag)?);
        writer.write_all(&plaintext)?;
        crypto::secure_zero(plaintext.as_mut_slice());
        crypto::secure_zero(ss.as_mut_slice());
        crypto::secure_zero(&mut aes_key);
        Ok(())
    })();
    enforce_min_decrypt_duration(start);
    result
}

/// Dosya **yapısını** doğrular (header + payload öneki). Parola veya içeriği çözmez: başarı,
/// dosyanın sağlam ya da gerçek olduğunu göstermez (bunu yalnızca çözme doğrular).
pub fn verify_file<R: Read>(mut reader: R) -> Result<()> {
    let (version, format_byte) = format::read_header(&mut reader)?;
    match format_byte {
        format::FORMAT_KAOTIK
            if version == format::VERSION_KAOTIK_STREAM || version == format::VERSION_KAOTIK_FRAMED =>
        {
            cascade::verify_stream(&mut reader, version)?;
        }
        format::FORMAT_KAOTIK if version >= format::VERSION_KAOTIK_CASCADE => {
            if version != format::VERSION_KAOTIK_CASCADE {
                return Err(Error::Format("Unsupported kaotik version".into()));
            }
            let mut rest = [0u8; cascade::HEADER_LEN - 7 + cascade::OVERHEAD];
            reader.read_exact(&mut rest)?;
            if rest[format::SALT_LEN] != crypto::KDF_ARGON2 {
                return Err(Error::Format("Unsupported KDF for kaotik v9".into()));
            }
        }
        format::FORMAT_KAOTIK => {
            let mut salt = [0u8; format::SALT_LEN];
            reader.read_exact(&mut salt)?;
            if version >= format::VERSION_CURRENT {
                let mut kdf = [0u8; 1];
                reader.read_exact(&mut kdf)?;
            }
            let mut nonce = [0u8; format::NONCE_LEN];
            reader.read_exact(&mut nonce)?;
        }
        format::FORMAT_AES if version == format::VERSION_AES_STREAM => {
            // Çözücünün kuralları: her parça etiket..tam boy, sondan öncekiler tam boy, ardından 0
            // sonlandırıcı ve dosya sonu.
            let _ = format::read_aes_chunked_start(&mut reader)?;
            let bad = || Error::Format("Invalid AES stream structure".into());
            let mut prev_full = true;
            let mut buf = vec![0u8; AES_CHUNK_SIZE + crypto::TAG_LEN];
            loop {
                let mut len_buf = [0u8; 4];
                reader.read_exact(&mut len_buf)?;
                let len = u32::from_le_bytes(len_buf) as usize;
                if len == 0 {
                    break;
                }
                if !prev_full || !(crypto::TAG_LEN..=AES_CHUNK_SIZE + crypto::TAG_LEN).contains(&len) {
                    return Err(bad());
                }
                prev_full = len == AES_CHUNK_SIZE + crypto::TAG_LEN;
                reader.read_exact(&mut buf[..len])?;
            }
            let mut extra = [0u8; 1];
            if fill_buf(&mut reader, &mut extra)? != 0 {
                return Err(bad());
            }
        }
        format::FORMAT_AES => {
            if version >= format::VERSION_AES_CHUNKED {
                let _ = format::read_aes_chunked_start(&mut reader)?;
                loop {
                    let mut len_buf = [0u8; 4];
                    reader.read_exact(&mut len_buf)?;
                    let len = u32::from_le_bytes(len_buf) as usize;
                    if len == 0 {
                        break;
                    }
                    if len > MAX_AES_CHUNK_SIZE {
                        return Err(Error::Format("Chunk size exceeds limit".into()));
                    }
                    let mut skip = vec![0u8; len];
                    reader.read_exact(&mut skip)?;
                }
            } else {
                let mut salt = [0u8; format::SALT_LEN];
                reader.read_exact(&mut salt)?;
                let mut kdf = [0u8; 1];
                reader.read_exact(&mut kdf)?;
                let mut nonce = [0u8; format::NONCE_LEN];
                reader.read_exact(&mut nonce)?;
            }
        }
        format::FORMAT_KYBER => {
            let (_, _, _) = format::read_kyber_payload(&mut reader)?;
        }
        _ => return Err(Error::Format("Unknown format byte".into())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaotic;
    use crate::crypto::SALT_LEN;
    use std::io::Cursor;

    const TEST_PASSWORD: &str = "kX9#vL2qT!m8Rz4$wP7n";

    #[test]
    fn test_password_validation() {
        assert!(validate_password(TEST_PASSWORD).is_ok());
        assert!(validate_password("short").is_err());
        assert!(validate_password("TestPassword123!@#").is_err());
    }

    /// Güçlü Argon2id profili: aynı etiketsiz düzen, ayrı anahtarlar. Profil verilmeden açılmaz
    /// (ve tersi); doğru profille hem akış hem konumlanabilir çözücü açar.
    #[test]
    fn test_strong_kdf_profile() {
        use std::io::Cursor;
        let data = b"strong argon2id profile".repeat(100);
        let opts = || frame::FrameOptions { pad: true, ..Default::default() };
        let mut strong = Vec::new();
        encrypt_kaotik_strong(&data[..], &mut strong, TEST_PASSWORD, opts()).unwrap();
        let mut normal = Vec::new();
        encrypt_kaotik_with(&data[..], &mut normal, TEST_PASSWORD, opts()).unwrap();
        assert!(!format::starts_with_known_magic(&strong));
        assert_eq!(strong.len(), normal.len(), "same layout and size");
        let mut out = Vec::new();
        decrypt_kaotik_full_strong(Cursor::new(&strong), &mut out, TEST_PASSWORD).unwrap();
        assert_eq!(out, data);
        let mut out = Vec::new();
        decrypt_kaotik_seekable_strong(Cursor::new(&strong), &mut out, TEST_PASSWORD).unwrap();
        assert_eq!(out, data);
        assert!(decrypt_kaotik_full(Cursor::new(&strong), &mut Vec::new(), TEST_PASSWORD).is_err());
        assert!(decrypt_kaotik_seekable(Cursor::new(&strong), &mut Vec::new(), TEST_PASSWORD).is_err());
        assert!(decrypt_kaotik_seekable_strong(Cursor::new(&normal), &mut Vec::new(), TEST_PASSWORD).is_err());
        assert!(decrypt_kaotik_full_strong(Cursor::new(&strong), &mut Vec::new(), "Wrong-Password-For-Test-99!x").is_err());
        // Etiketli eski biçimlerde bayrağın etkisi yok.
        let mut out = Vec::new();
        use sha2::{Digest, Sha256};
        let hex: String = Sha256::digest(TEST_PASSWORD.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        let pw = format!("{TEST_PASSWORD}|CTX:{}A1!", &hex[..16]);
        decrypt_kaotik_full_strong(Cursor::new(include_bytes!("../tests/fixtures/msg.v11.kao")), &mut out, &pw).unwrap();
        assert_eq!(out, include_bytes!("../tests/fixtures/msg.bin"));
    }

    /// Sabit test dosyaları (`tests/fixtures`) kütüphaneyle açılır. Parça numarası ve son bayrağı
    /// AAD'ye, nonce'lara ve kaos tuzuna ayrı ayrı bağlıdır; biri bozulsa da şifreleme/çözme kendi
    /// içinde tutarlı kalır, yalnızca eski dosyalar bunu yakalar (CI'daki compat_check'e ek olarak).
    #[test]
    fn test_kaotik_fixtures_open() {
        use sha2::{Digest, Sha256};
        let hex: String = Sha256::digest(TEST_PASSWORD.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        let pw = format!("{TEST_PASSWORD}|CTX:{}A1!", &hex[..16]);
        let msg: &[u8] = include_bytes!("../tests/fixtures/msg.bin");
        let cases: [(&[u8], &[u8]); 6] = [
            (include_bytes!("../tests/fixtures/msg.v10.kao"), msg),
            (include_bytes!("../tests/fixtures/empty.v10.kao"), b""),
            (include_bytes!("../tests/fixtures/msg.v11.kao"), msg),
            (include_bytes!("../tests/fixtures/empty.v11.kao"), b""),
            (include_bytes!("../tests/fixtures/msg.v12.kao"), msg),
            (include_bytes!("../tests/fixtures/empty.v12.kao"), b""),
        ];
        for (i, (file, want)) in cases.iter().enumerate() {
            let mut out = Vec::new();
            decrypt_kaotik(Cursor::new(file), &mut out, &pw).unwrap_or_else(|e| panic!("case {i}: {e}"));
            assert_eq!(&out[..], *want, "case {i}");
        }
    }

    #[test]
    fn test_kaotik_roundtrip() {
        let plain = b"Hello, Kaotik encryption!";
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        assert!(!format::starts_with_known_magic(&cipher), "gizli biçimde etiket yok");
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(&dec[..], &plain[..]);
    }

    #[test]
    fn test_kaotik_v2_payload_parse() {
        // v2 payload: salt(32) + nonce(12) + ct (kdf byte yok); read_kaotik_payload(version=2) kdf=0 döner.
        use crate::format::read_kaotik_payload;
        let mut v2_payload = Vec::new();
        v2_payload.extend_from_slice(&[0u8; 32]);
        v2_payload.extend_from_slice(&[0u8; 12]);
        v2_payload.extend_from_slice(b"tail");
        let (s, kdf, n, c) = read_kaotik_payload(&mut std::io::Cursor::new(&v2_payload), 2).unwrap();
        assert_eq!(kdf, 0, "v2 format has no KDF byte, should default to PBKDF2");
        assert_eq!(s.len(), 32);
        assert_eq!(n.len(), 12);
        assert_eq!(&c[..], b"tail");
    }

    #[test]
    fn test_aes_roundtrip() {
        let plain = b"Hello, AES-only mode!";
        let mut cipher = Vec::new();
        encrypt_aes(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        assert!(cipher.starts_with(b"KAOS"));
        let mut dec = Vec::new();
        decrypt_aes(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(&dec[..], &plain[..]);
    }

    #[test]
    fn test_aes_streaming_large() {
        let plain: Vec<u8> = (0..70 * 1024).map(|i| (i % 251) as u8).collect();
        let mut cipher = Vec::new();
        encrypt_aes(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        decrypt_aes(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec.len(), plain.len());
        assert_eq!(&dec[..], &plain[..]);
    }

    /// Birden çok toplu iş (batch: çekirdek başına 32 parça) süren AES v8 dosyası: batch sınırına
    /// tam denk gelen ve artıklı uzunluklar, şifrelemede ve çözmede.
    #[test]
    fn test_aes_multi_batch_roundtrip() {
        let per_batch = par::batch_len() * AES_CHUNK_SIZE;
        for len in [2 * per_batch, 2 * per_batch + 1234] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u32).wrapping_mul(2654435761) as u8).collect();
            let mut cipher = Vec::new();
            encrypt_aes(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
            let chunks = len.div_ceil(AES_CHUNK_SIZE);
            assert_eq!(cipher.len(), AES_HDR_LEN + chunks * (4 + crypto::TAG_LEN) + len + 4, "len {len}");
            let mut dec = Vec::new();
            decrypt_aes(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
            assert!(dec == plain, "len {len}");
        }
    }

    /// v8 parça uzunluk alanı en çok 64 KiB + etiket olabilir; bir fazlası (ardında yeterli veri
    /// olsa bile) tek tip çözme hatasıyla reddedilir.
    #[test]
    fn test_aes_v8_rejects_oversized_chunk_len() {
        let mut c = Vec::new();
        encrypt_aes(Cursor::new(&b"x"[..]), &mut c, TEST_PASSWORD).unwrap();
        c.truncate(AES_HDR_LEN);
        c.extend_from_slice(&((AES_CHUNK_SIZE + crypto::TAG_LEN + 1) as u32).to_le_bytes());
        c.extend_from_slice(&vec![0u8; AES_CHUNK_SIZE + crypto::TAG_LEN + 1]);
        c.extend_from_slice(&0u32.to_le_bytes());
        let e = decrypt_aes(Cursor::new(&c), &mut Vec::new(), TEST_PASSWORD).unwrap_err();
        assert!(matches!(&e, Error::Crypto(m) if m == "Decryption failed"), "{e:?}");
    }

    #[test]
    fn kyber_v2_key_whose_salt_starts_with_3_opens() {
        let plain = b"v2 anahtar";
        let (mut cipher, mut key_v3) = (Vec::new(), Vec::new());
        encrypt_kyber(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD, &mut key_v3).unwrap();
        let (_, salt, kdf, nonce, enc) = format::read_encrypted_secret_key(&mut &key_v3[..]).unwrap();
        let sk = crypto::aes_gcm_decrypt(&crypto::derive_key(TEST_PASSWORD, &salt, kdf).unwrap(), &nonce, &enc).unwrap();
        // v2 (sürüm baytı yok, PBKDF2) ve tuzun ilk baytı 3: önce v3 sanılır.
        let mut salt2 = [9u8; format::SALT_LEN];
        salt2[0] = 3;
        let k2 = crypto::derive_key(TEST_PASSWORD, &salt2, crypto::KDF_PBKDF2).unwrap();
        let enc2 = crypto::aes_gcm_encrypt(&k2, &nonce, &sk).unwrap();
        let mut key_v2 = Vec::new();
        format::write_encrypted_secret_key(&mut key_v2, 2, &salt2, crypto::KDF_PBKDF2, &nonce, &enc2).unwrap();
        assert_eq!(key_v2[0], 3);
        let mut dec = Vec::new();
        decrypt_kyber(Cursor::new(&cipher), &mut dec, TEST_PASSWORD, &mut &key_v2[..]).unwrap();
        assert_eq!(dec, plain);
        // Yanlış parola her iki yorumda da açmaz.
        assert!(decrypt_kyber(Cursor::new(&cipher), &mut Vec::new(), "yanlis-parola-uzun", &mut &key_v2[..]).is_err());
    }

    #[test]
    fn test_kyber_roundtrip() {
        let plain = b"Hello, Kyber mode!";
        let mut cipher = Vec::new();
        let mut key_out = Vec::new();
        encrypt_kyber(
            Cursor::new(&plain[..]),
            &mut cipher,
            TEST_PASSWORD,
            &mut key_out,
        )
        .unwrap();
        assert!(cipher.starts_with(b"KAOS"));
        let mut key_cursor = Cursor::new(key_out);
        let mut dec = Vec::new();
        decrypt_kyber(
            Cursor::new(&cipher),
            &mut dec,
            TEST_PASSWORD,
            &mut key_cursor,
        )
        .unwrap();
        assert_eq!(&dec[..], &plain[..]);
    }

    #[test]
    fn test_wrong_password_fails() {
        let plain = b"secret";
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        let err = decrypt_kaotik(Cursor::new(&cipher), &mut dec, "Zq8!mW3#rT6@yP1$kL4n").unwrap_err();
        assert!(matches!(err, Error::Crypto(_)));
    }

    #[test]
    fn test_kaotik_large_roundtrip() {
        // Eskiden ~8 KiB üstü "HKDF expand failed" veriyordu.
        let plain: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn test_kaotik_empty_roundtrip() {
        let plain: &[u8] = &[];
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(plain), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert!(dec.is_empty());
    }

    #[test]
    fn test_kaotik_single_byte_roundtrip() {
        let plain: &[u8] = &[0xAB];
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(plain), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn test_kaotik_layers_deterministic_with_fixed_salt() {
        let salt = [7u8; SALT_LEN];
        let plain = b"Deterministic chaos layer check";
        let mut first = plain.to_vec();
        let mut second = plain.to_vec();

        chaotic::apply_chaotic_xor_layers(&mut first, TEST_PASSWORD.as_bytes(), &salt).unwrap();
        chaotic::apply_chaotic_xor_layers(&mut second, TEST_PASSWORD.as_bytes(), &salt).unwrap();
        assert_eq!(first, second);

        chaotic::reverse_chaotic_xor_layers(&mut first, TEST_PASSWORD.as_bytes(), &salt).unwrap();
        assert_eq!(first, plain);
    }

    #[test]
    fn test_corrupted_file_fails() {
        let mut dec = Vec::new();
        let bad: &[u8] = b"NOT_KAOS\x00\x00\x00";
        assert!(decrypt_kaotik(Cursor::new(bad), &mut dec, TEST_PASSWORD).is_err());
    }

    #[test]
    fn test_kaotik_tampered_ciphertext_fails_auth() {
        let plain = b"tamper me";
        // Etiketsiz v12 (salt(32) || kayıt): tuz, gövde ve iki etiket doğrulanmalı.
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        let n = cipher.len();
        let stealth = [0, 31, 32, 33, 32 + 100, n - 33, n - 17, n - 1];
        // Etiketli v11: başlık alanları (sürüm, salt, kdf), kayıt uzunluğu, gövde ve iki etiket.
        let mut labeled = Vec::new();
        encrypt_kaotik_labeled(Cursor::new(&plain[..]), &mut labeled, TEST_PASSWORD, frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
        assert_eq!(read_header(&mut Cursor::new(&labeled)).unwrap(), (format::VERSION_KAOTIK_FRAMED, FORMAT_KAOTIK));
        let h = cascade::V10_HEADER_LEN;
        let m = labeled.len();
        let fields = [5, 7, 38, 39, h, h + 4, h + 4 + 100, m - 17, m - 1];
        for (file, positions) in [(&cipher, &stealth[..]), (&labeled, &fields[..])] {
            for &pos in positions {
                let mut bad = file.clone();
                bad[pos] ^= 0x01;
                let mut dec = Vec::new();
                assert!(decrypt_kaotik(Cursor::new(&bad), &mut dec, TEST_PASSWORD).is_err(), "byte {pos}");
                assert!(dec.is_empty());
            }
            // Kesme
            let mut dec = Vec::new();
            assert!(decrypt_kaotik(Cursor::new(&file[..file.len() - 1]), &mut dec, TEST_PASSWORD).is_err());
        }
    }

    #[test]
    fn test_kaotik_encrypt_uses_fresh_salt_and_nonce() {
        let plain = b"same input, fresh metadata";
        let mut first = Vec::new();
        let mut second = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut first, TEST_PASSWORD).unwrap();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut second, TEST_PASSWORD).unwrap();
        // Etiketsiz v12: dosya başına yeni salt (ilk 32 bayt) → yeni anahtarlar (nonce'lar parça
        // no'dan türetilir), dolayısıyla gövde de tümüyle farklıdır.
        assert_eq!(first.len(), second.len());
        assert_ne!(&first[..32], &second[..32]);
        assert_ne!(&first[32..], &second[32..]);
    }

    #[test]
    fn test_kaotik_labeled_header_uses_framed_version() {
        let plain = b"header version check";
        let mut cipher = Vec::new();
        encrypt_kaotik_labeled(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD, frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
        let mut cur = Cursor::new(&cipher);
        let (version, fmt) = read_header(&mut cur).unwrap();
        assert_eq!(fmt, FORMAT_KAOTIK);
        assert_eq!(version, format::VERSION_KAOTIK_FRAMED);
    }

    /// v10 (önceki varsayılan) dosyaları açılmaya devam eder; v11 imzalı akış doğrulanır.
    #[test]
    fn test_kaotik_v10_legacy_and_v11_signed() {
        let plain: Vec<u8> = (0..(cascade::KCHUNK + 777)).map(|i| (i % 241) as u8).collect();
        let mut v10 = Vec::new();
        cascade::encrypt_stream(Cursor::new(&plain), &mut v10, TEST_PASSWORD, None, cascade::Layout::V10).unwrap();
        assert_eq!(v10[4], 10);
        let mut dec = Vec::new();
        assert!(decrypt_kaotik_full(Cursor::new(&v10), &mut dec, TEST_PASSWORD).unwrap().is_none());
        assert_eq!(dec, plain);
        verify_file(Cursor::new(&v10)).unwrap();

        let sk = signfile::SigningKey::generate().unwrap();
        let opts = frame::FrameOptions { signer: Some(&sk), pad: true, ..Default::default() };
        let mut v11 = Vec::new();
        encrypt_kaotik_labeled(Cursor::new(&plain), &mut v11, TEST_PASSWORD, opts).unwrap();
        verify_file(Cursor::new(&v11)).unwrap();
        let mut dec = Vec::new();
        let info = decrypt_kaotik_full(Cursor::new(&v11), &mut dec, TEST_PASSWORD).unwrap().unwrap();
        assert_eq!(dec, plain);
        assert_eq!(info.signer.unwrap().fingerprint(), sk.verifying_key().fingerprint());
        // Çerçeveli + dolgulu boyut tam 2 × KCHUNK olur: son parça boştur.
        let exact = vec![1u8; cascade::KCHUNK * 2 - 400];
        let mut ct = Vec::new();
        encrypt_kaotik_labeled(Cursor::new(&exact), &mut ct, TEST_PASSWORD, frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
        let last_len = u32::from_le_bytes(ct[ct.len() - 4 - cascade::OVERHEAD..][..4].try_into().unwrap());
        assert_eq!(last_len as usize, cascade::OVERHEAD, "empty last chunk");
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&ct), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, exact);
    }

    /// Eski v5 (parola anahtarlı kaotik + AES-GCM) dosyaları açılmaya devam eder.
    #[test]
    fn test_kaotik_legacy_v5_still_decrypts() {
        let plain = b"legacy v5 kaotik file".repeat(50);
        let salt = crypto::gen_salt().unwrap();
        let nonce = crypto::gen_nonce().unwrap();
        let key = crypto::derive_key(TEST_PASSWORD, &salt, crypto::KDF_ARGON2).unwrap();
        let mut padded = apply_random_padding(&plain).unwrap();
        chaotic::apply_chaotic_xor_layers(&mut padded, TEST_PASSWORD.as_bytes(), &salt).unwrap();
        let ct = crypto::aes_gcm_encrypt(&key, &nonce, &padded).unwrap();
        let mut file = Vec::new();
        format::write_header(&mut file, format::VERSION_KAOTIK_PADDED, FORMAT_KAOTIK).unwrap();
        format::write_kaotik_payload(&mut file, &salt, crypto::KDF_ARGON2, &nonce, &ct).unwrap();
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&file), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, plain);
    }

    /// Etiketli v11 dosyada sürüm alanı anahtarlara bağlıdır: etiketli 12 (yok) ve sürüm düşürme
    /// (v10 diye okutma) reddedilir; zayıf KDF (PBKDF2) baytı biçim hatası verir.
    #[test]
    fn test_kaotik_rejects_unknown_version_and_weak_kdf() {
        let mut cipher = Vec::new();
        encrypt_kaotik_labeled(Cursor::new(&b"x"[..]), &mut cipher, TEST_PASSWORD, frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
        let mut v12 = cipher.clone();
        v12[4] = 12;
        assert!(decrypt_kaotik(Cursor::new(&v12), &mut Vec::new(), TEST_PASSWORD).is_err());
        // v11 dosyasını v10 diye okutmak (sürüm düşürme) da reddedilir: anahtarlar sürüme bağlı.
        let mut v10 = cipher.clone();
        v10[4] = 10;
        assert!(decrypt_kaotik(Cursor::new(&v10), &mut Vec::new(), TEST_PASSWORD).is_err());
        let mut pbkdf = cipher.clone();
        pbkdf[39] = crypto::KDF_PBKDF2;
        assert!(matches!(
            decrypt_kaotik(Cursor::new(&pbkdf), &mut Vec::new(), TEST_PASSWORD),
            Err(Error::Format(_))
        ));
    }

    #[test]
    fn test_kaotik_padme_obfuscates_length() {
        // PADMÉ: yakın boyutlar aynı şifreli boyuta düşer; 256 bayta kadar hepsi aynıdır.
        let size = |n: usize| {
            let mut cipher = Vec::new();
            encrypt_kaotik(Cursor::new(vec![0x42_u8; n]), &mut cipher, TEST_PASSWORD).unwrap();
            cipher.len()
        };
        assert_eq!(size(0), size(200));
        assert_eq!(size(100_000), size(100_300));
        assert_ne!(size(100_000), size(200_000));
    }

    #[test]
    fn test_aes_v8_detects_truncation_and_tampering() {
        for len in [0usize, 10, AES_CHUNK_SIZE, AES_CHUNK_SIZE + 1, 3 * AES_CHUNK_SIZE + 7] {
            let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut cipher = Vec::new();
            encrypt_aes(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
            let (ver, _) = read_header(&mut Cursor::new(&cipher)).unwrap();
            assert_eq!(ver, format::VERSION_AES_STREAM);
            let mut dec = Vec::new();
            decrypt_aes(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
            assert_eq!(dec, plain, "len {len}");
            assert!(verify_file(Cursor::new(&cipher)).is_ok());

            // Ekleme: sonlandırıcıdan sonra fazladan bayt
            let mut ext = cipher.clone();
            ext.push(0);
            assert!(decrypt_aes(Cursor::new(&ext), &mut Vec::new(), TEST_PASSWORD).is_err());
            assert!(verify_file(Cursor::new(&ext)).is_err(), "sonda veri: yapı da geçersiz");
            // Başlıktaki salt/kdf değişikliği
            let mut hdr = cipher.clone();
            hdr[10] ^= 1;
            assert!(decrypt_aes(Cursor::new(&hdr), &mut Vec::new(), TEST_PASSWORD).is_err());
            // Kesme: ilk parçadan sonra sonlandırıcı koy (sondaki parçalar atılmış)
            if len > AES_CHUNK_SIZE {
                let first_end = 7 + 32 + 1 + 12 + 4 + AES_CHUNK_SIZE + 16;
                let mut cut = cipher[..first_end].to_vec();
                cut.extend_from_slice(&0u32.to_le_bytes());
                assert!(decrypt_aes(Cursor::new(&cut), &mut Vec::new(), TEST_PASSWORD).is_err());
            }
        }
    }

    /// v8 yapı denetimi (parolasız): her parça etiket..tam boy, yalnızca sonuncusu kısa, ardından
    /// 0 sonlandırıcı ve dosya sonu.
    #[test]
    fn test_verify_file_aes_v8_chunk_rules() {
        let mut head = Vec::new();
        encrypt_aes(Cursor::new(&b""[..]), &mut head, TEST_PASSWORD).unwrap();
        head.truncate(7 + 32 + 1 + 12);
        let (tag, full) = (crypto::TAG_LEN, AES_CHUNK_SIZE + crypto::TAG_LEN);
        let file = |lens: &[usize]| {
            let mut f = head.clone();
            for &n in lens {
                f.extend_from_slice(&(n as u32).to_le_bytes());
                f.resize(f.len() + n, 0xa5);
            }
            f.extend_from_slice(&0u32.to_le_bytes());
            f
        };
        for (lens, ok) in [
            (&[][..], true),
            (&[tag][..], true),
            (&[tag + 1][..], true),
            (&[full][..], true),
            (&[full, tag][..], true),
            (&[full, full, full - 1][..], true),
            (&[tag - 1][..], false),
            (&[full + 1][..], false),
            (&[full, full + 1][..], false),
            (&[tag + 1, tag][..], false),
            (&[full - 1, full][..], false),
        ] {
            assert_eq!(verify_file(Cursor::new(&file(lens))).is_ok(), ok, "{lens:?}");
        }
        // Sonlandırıcı eksik ya da kesik parça: hata.
        let f = file(&[tag]);
        assert!(verify_file(Cursor::new(&f[..f.len() - 4])).is_err());
        assert!(verify_file(Cursor::new(&f[..f.len() - 5])).is_err());
    }

    #[test]
    fn test_aes_legacy_v4_still_decrypts() {
        // Eski v4 kodlayıcının birebir kopyası (AAD yok, son-parça bayrağı yok).
        let plain = b"legacy v4 content".to_vec();
        let salt = [3u8; 32];
        let base_nonce = [5u8; 12];
        let key = crypto::derive_key(TEST_PASSWORD, &salt, crypto::KDF_ARGON2).unwrap();
        let mut c = Vec::new();
        format::write_header(&mut c, format::VERSION_AES_CHUNKED, format::FORMAT_AES).unwrap();
        format::write_aes_chunked_start(&mut c, &salt, crypto::KDF_ARGON2, &base_nonce).unwrap();
        let ct = crypto::aes_gcm_encrypt(&key, &crypto::nonce_for_chunk(&base_nonce, 0), &plain).unwrap();
        c.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        c.extend_from_slice(&ct);
        c.extend_from_slice(&0u32.to_le_bytes());
        let mut dec = Vec::new();
        decrypt_aes(Cursor::new(&c), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, plain);
    }

    /// v4 parça uzunluk sınırı tam 16 MiB: sınırdaki uzunluk kabul edilip veri okunmaya çalışılır
    /// (kesik → G/Ç hatası), bir fazlası veri okunmadan biçim hatasıyla reddedilir.
    #[test]
    fn test_aes_legacy_v4_chunk_limit() {
        let mut head = Vec::new();
        format::write_header(&mut head, format::VERSION_AES_CHUNKED, format::FORMAT_AES).unwrap();
        format::write_aes_chunked_start(&mut head, &[3u8; 32], crypto::KDF_ARGON2, &[5u8; 12]).unwrap();
        for (len, over) in [(16usize << 20, false), ((16 << 20) + 1, true)] {
            let mut c = head.clone();
            c.extend_from_slice(&(len as u32).to_le_bytes());
            c.extend_from_slice(&[0u8; 64]);
            let d = decrypt_aes(Cursor::new(&c), &mut Vec::new(), TEST_PASSWORD);
            let v = verify_file(Cursor::new(&c));
            for r in [d, v] {
                match r {
                    Err(Error::Format(_)) => assert!(over, "len {len}"),
                    Err(Error::Io(_)) => assert!(!over, "len {len}"),
                    other => panic!("len {len}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn test_empty_data_roundtrip() {
        let plain: &[u8] = &[];
        let mut cipher = Vec::new();
        encrypt_aes(Cursor::new(plain), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        decrypt_aes(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
        assert!(dec.is_empty());
    }

    /// Etiketli v11 parçalı (v10 ile aynı kayıt düzeni): tam parça katı (boş son parça), çok parça,
    /// kurcalama/kesme/sıra değiştirme.
    #[test]
    fn test_kaotik_v11_multi_chunk() {
        let k = cascade::KCHUNK;
        for len in [k - 1, k, 2 * k + 12345] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u32).wrapping_mul(2654435761) as u8).collect();
            let mut cipher = Vec::new();
            encrypt_kaotik_labeled(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD, frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
            assert!(verify_file(Cursor::new(&cipher)).is_ok());
            let mut dec = Vec::new();
            decrypt_kaotik(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
            assert!(dec == plain, "len {len}");
            if len < 2 * k {
                continue;
            }
            let rec = 4 + k + cascade::OVERHEAD;
            let h = cascade::V10_HEADER_LEN;
            // Son kaydı at: önceki kayıt "son" değil diye şifrelendi → reddedilir.
            let trunc = &cipher[..h + 2 * rec];
            assert!(decrypt_kaotik(Cursor::new(trunc), &mut Vec::new(), TEST_PASSWORD).is_err());
            assert!(verify_file(Cursor::new(trunc)).is_ok(), "yapı geçerli, kimlik doğrulama yakalar");
            // İlk iki kaydın yerini değiştir.
            let mut swapped = cipher.clone();
            swapped[h..h + rec].copy_from_slice(&cipher[h + rec..h + 2 * rec]);
            swapped[h + rec..h + 2 * rec].copy_from_slice(&cipher[h..h + rec]);
            assert!(decrypt_kaotik(Cursor::new(&swapped), &mut Vec::new(), TEST_PASSWORD).is_err());
            // Ortadaki bir bayt
            let mut bad = cipher.clone();
            bad[h + rec + 4 + 1000] ^= 1;
            assert!(decrypt_kaotik(Cursor::new(&bad), &mut Vec::new(), TEST_PASSWORD).is_err());
        }
    }

    /// v9 (tek blok kaskad) dosyaları açılmaya devam eder.
    #[test]
    fn test_kaotik_legacy_v9_still_decrypts() {
        let plain = b"legacy v9 cascade".repeat(100);
        let mut buf = apply_random_padding(&plain).unwrap();
        let header = cascade::encrypt_v9(TEST_PASSWORD, &mut buf).unwrap();
        let mut file = header.to_vec();
        file.extend_from_slice(&buf);
        assert!(verify_file(Cursor::new(&file)).is_ok());
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&file), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn test_cross_mode_error() {
        let plain = b"kaotik encrypted";
        let mut cipher = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        let err = decrypt_aes(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap_err();
        assert!(matches!(err, Error::Format(_)));
    }

    #[test]
    fn test_verify_file() {
        let plain = b"verify me";
        let mut cipher = Vec::new();
        encrypt_kaotik_labeled(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD, frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
        assert!(verify_file(Cursor::new(&cipher)).is_ok());
        let bad: &[u8] = b"KAOS\x00\x00\x01\x00";
        assert!(verify_file(Cursor::new(bad)).is_err());
        // Eski etiketli biçimler (kaotik v5, AES v8) ve Kyber dosyaları da yapıca doğrulanır.
        for f in [&include_bytes!("../tests/fixtures/msg.v5.kao")[..], include_bytes!("../tests/fixtures/empty.v5.kao"), include_bytes!("../tests/fixtures/msg.v8.aes")] {
            verify_file(Cursor::new(f)).unwrap();
        }
        let (mut kyber, mut sk) = (Vec::new(), Vec::new());
        encrypt_kyber(Cursor::new(&plain[..]), &mut kyber, TEST_PASSWORD, &mut sk).unwrap();
        verify_file(Cursor::new(&kyber)).unwrap();
        // v9: KDF baytı Argon2id değilse, ya da bilinmeyen (gelecekteki) sürümse reddedilir.
        let mut buf = apply_random_padding(&plain[..]).unwrap();
        let mut v9 = cascade::encrypt_v9(TEST_PASSWORD, &mut buf).unwrap().to_vec();
        v9.extend_from_slice(&buf);
        verify_file(Cursor::new(&v9)).unwrap();
        v9[7 + SALT_LEN] ^= 0xff;
        let e = verify_file(Cursor::new(&v9)).unwrap_err().to_string();
        assert!(e.contains("Unsupported KDF"), "{e}");
        let mut future = format::MAGIC.to_vec();
        future.extend_from_slice(&99u16.to_le_bytes());
        future.push(format::FORMAT_KAOTIK);
        future.extend_from_slice(&[0u8; 200]);
        let e = verify_file(Cursor::new(&future)).unwrap_err().to_string();
        assert!(e.contains("Unsupported kaotik version"), "{e}");
        // v9 öneki: başlık + en az iki etiket boyu gövde gerekir.
        v9[7 + SALT_LEN] ^= 0xff;
        let min = cascade::HEADER_LEN + cascade::OVERHEAD;
        verify_file(Cursor::new(&v9[..min])).unwrap();
        assert!(verify_file(Cursor::new(&v9[..min - 1])).is_err());
        // Eski kaotik önek: v2'de KDF baytı yok (tuz + nonce), v3+'da var.
        for (version, need) in [(format::VERSION_LEGACY, SALT_LEN + 12), (format::VERSION_KAOTIK_PADDED, SALT_LEN + 1 + 12)] {
            let mut f = format::MAGIC.to_vec();
            f.extend_from_slice(&version.to_le_bytes());
            f.push(format::FORMAT_KAOTIK);
            f.extend_from_slice(&vec![0xffu8; need]);
            verify_file(Cursor::new(&f)).unwrap();
            assert!(verify_file(Cursor::new(&f[..f.len() - 1])).is_err(), "v{version}");
        }
        // AES v3 (tek blok) öneki parça çerçevesi olarak okunmaz; v8 sonlandırıcısız ise reddedilir.
        let mut v3 = format::MAGIC.to_vec();
        v3.extend_from_slice(&format::VERSION_CURRENT.to_le_bytes());
        v3.push(format::FORMAT_AES);
        v3.extend_from_slice(&[0xffu8; SALT_LEN + 1 + 12 + 64]);
        verify_file(Cursor::new(&v3)).unwrap();
        let v8 = include_bytes!("../tests/fixtures/msg.v8.aes");
        assert!(verify_file(Cursor::new(&v8[..v8.len() - 4])).is_err());
    }

    /// v12 gizli biçim: etiket/uzunluk alanı yok, boyut tam hesaplanabilir, kurcalama, kesme,
    /// sıra değiştirme ve sona ekleme reddedilir; boş son parça çalışır.
    #[test]
    fn test_kaotik_stealth_multi_chunk() {
        let k = cascade::KCHUNK;
        let rec = cascade::STEALTH_RECORD;
        for len in [0, 1, k - 1, k, 2 * k + 12345] {
            let plain: Vec<u8> = (0..len).map(|i| (i as u32).wrapping_mul(2654435761) as u8).collect();
            let mut cipher = Vec::new();
            encrypt_kaotik_with(Cursor::new(&plain[..]), &mut cipher, TEST_PASSWORD, frame::FrameOptions::default())
                .unwrap();
            // Dosya = tuz + tam kayıtlar + kısa son kayıt; çerçeve yükü 9 (DATA başı/1 MiB) + 9 (END).
            let body = cipher.len() - 32;
            assert!(body % rec >= cascade::OVERHEAD && body % rec < rec, "len {len}");
            let mut dec = Vec::new();
            decrypt_kaotik(Cursor::new(&cipher), &mut dec, TEST_PASSWORD).unwrap();
            assert!(dec == plain, "len {len}");
            assert!(decrypt_kaotik(Cursor::new(&cipher), &mut Vec::new(), "Wrong-Password-For-Test-99!x").is_err());
            let mut ext = cipher.clone();
            ext.push(0);
            assert!(decrypt_kaotik(Cursor::new(&ext), &mut Vec::new(), TEST_PASSWORD).is_err(), "append");
            if len < 2 * k {
                continue;
            }
            let h = 32;
            assert!(decrypt_kaotik(Cursor::new(&cipher[..h + 2 * rec]), &mut Vec::new(), TEST_PASSWORD).is_err());
            let mut swapped = cipher.clone();
            swapped[h..h + rec].copy_from_slice(&cipher[h + rec..h + 2 * rec]);
            swapped[h + rec..h + 2 * rec].copy_from_slice(&cipher[h..h + rec]);
            assert!(decrypt_kaotik(Cursor::new(&swapped), &mut Vec::new(), TEST_PASSWORD).is_err());
            let mut bad = cipher.clone();
            bad[h + rec + 1000] ^= 1;
            assert!(decrypt_kaotik(Cursor::new(&bad), &mut Vec::new(), TEST_PASSWORD).is_err());
        }
    }

    /// Gizli dosya bayt dağılımı tekdüzedir (ki-kare, 255 sd; %0.1 eşiği ≈ 330) ve ilk baytlar
    /// dosyadan dosyaya değişir: sabit bir "imza" yoktur.
    #[test]
    fn test_kaotik_stealth_looks_random() {
        let plain = vec![0u8; 200_000];
        let mut a = Vec::new();
        let mut b = Vec::new();
        encrypt_kaotik(Cursor::new(&plain), &mut a, TEST_PASSWORD).unwrap();
        encrypt_kaotik(Cursor::new(&plain), &mut b, TEST_PASSWORD).unwrap();
        assert_ne!(a[..16], b[..16]);
        let mut hist = [0u64; 256];
        a.iter().for_each(|&x| hist[x as usize] += 1);
        let e = a.len() as f64 / 256.0;
        let chi: f64 = hist.iter().map(|&o| (o as f64 - e).powi(2) / e).sum();
        assert!(chi < 400.0, "chi2 {chi}");
    }

    /// İnkâr edilebilir dosya: iki parola iki içeriği açar, yarılar eşit, gizli içerik yokken
    /// ikinci yarı rastgele; yanlış parola reddedilir; etiket yok.
    #[test]
    fn test_deniable_two_passwords() {
        let hidden_pw = "Another-Strong-Hidden-Pass-42!";
        let visible = b"alisveris listesi".to_vec();
        let hidden: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        for with_hidden in [true, false] {
            let mut file = Vec::new();
            let h = with_hidden.then(|| (Cursor::new(&hidden), hidden.len() as u64, hidden_pw));
            encrypt_deniable(Cursor::new(&visible), visible.len() as u64, TEST_PASSWORD, h, 0, &mut file).unwrap();
            assert!(!format::starts_with_known_magic(&file));
            assert_eq!(file.len() % 2, 0);
            assert!(!with_hidden || file.len() as u64 >= 2 * frame::framed_len_unpadded(hidden.len() as u64));
            let mut dec = Vec::new();
            decrypt_kaotik_seekable(Cursor::new(&file), &mut dec, TEST_PASSWORD).unwrap();
            assert_eq!(dec, visible);
            // Görünen içerik tam olarak ilk yarıdır: ikinci yarı (gizli ya da rastgele) gerçekten yazıldı.
            let mut dec = Vec::new();
            decrypt_kaotik_seekable(Cursor::new(&file[..file.len() / 2]), &mut dec, TEST_PASSWORD).unwrap();
            assert_eq!(dec, visible);
            let mut dec = Vec::new();
            let r = decrypt_kaotik_seekable(Cursor::new(&file), &mut dec, hidden_pw);
            if with_hidden {
                r.unwrap();
                assert_eq!(dec, hidden);
            } else {
                assert!(r.is_err());
            }
            assert!(decrypt_kaotik_seekable(Cursor::new(&file), &mut Vec::new(), "Wrong-Password-For-Test-99!x").is_err());
        }
        // Yazıcının flush hatası yutulmaz.
        struct NoFlush(Vec<u8>);
        impl Write for NoFlush {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("flush"))
            }
        }
        let none: Option<(Cursor<&[u8]>, u64, &str)> = None;
        assert!(encrypt_deniable(Cursor::new(&visible), visible.len() as u64, TEST_PASSWORD, none, 0, NoFlush(Vec::new())).is_err());
        // Normal gizli dosya da aynı fonksiyonla açılır.
        let mut one = Vec::new();
        encrypt_kaotik(Cursor::new(&visible), &mut one, TEST_PASSWORD).unwrap();
        let mut dec = Vec::new();
        decrypt_kaotik_seekable(Cursor::new(&one), &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(dec, visible);
    }

    /// CLI'ın parola dönüşümü (sabit test dosyaları CLI ile üretildi).
    fn fixture_password() -> String {
        use sha2::{Digest, Sha256};
        let hex: String = Sha256::digest(TEST_PASSWORD.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        format!("{TEST_PASSWORD}|CTX:{}A1!", &hex[..16])
    }

    /// Eski AES v8 ve kaotik v5 sabit dosyaları da kütüphane testlerinde açılır: AES parça boyu
    /// (64 KiB) gibi biçim sabitleri değişirse yeni dosyalar kendi içinde tutarlı kalır, yalnızca
    /// eski dosyalar bunu yakalar.
    #[test]
    fn legacy_aes_v8_and_kaotik_v5_fixtures_open() {
        let pw = fixture_password();
        let msg: &[u8] = include_bytes!("../tests/fixtures/msg.bin");
        let aes: [(&[u8], &[u8]); 2] =
            [(include_bytes!("../tests/fixtures/msg.v8.aes"), msg), (include_bytes!("../tests/fixtures/empty.v8.aes"), b"")];
        for (i, (file, want)) in aes.iter().enumerate() {
            let mut out = Vec::new();
            decrypt_aes(Cursor::new(file), &mut out, &pw).unwrap_or_else(|e| panic!("aes case {i}: {e}"));
            assert_eq!(&out[..], *want, "aes case {i}");
        }
        let v5: [(&[u8], &[u8]); 2] =
            [(include_bytes!("../tests/fixtures/msg.v5.kao"), msg), (include_bytes!("../tests/fixtures/empty.v5.kao"), b"")];
        for (i, (file, want)) in v5.iter().enumerate() {
            let mut out = Vec::new();
            decrypt_kaotik(Cursor::new(file), &mut out, &pw).unwrap_or_else(|e| panic!("v5 case {i}: {e}"));
            assert_eq!(&out[..], *want, "v5 case {i}");
        }
    }

    /// MiB'larca gövdeli eski v9 dosyası da açılır (okuma sınırı 256 MiB'dir, birkaç KiB değil).
    #[test]
    fn legacy_v9_multi_mib_body_opens() {
        let plain: Vec<u8> = (0..2 * 1024 * 1024 + 3).map(|i: usize| (i.wrapping_mul(7) ^ (i >> 9)) as u8).collect();
        let mut buf = apply_random_padding(&plain).unwrap();
        let header = cascade::encrypt_v9(TEST_PASSWORD, &mut buf).unwrap();
        let mut file = header.to_vec();
        file.extend_from_slice(&buf);
        let mut dec = Vec::new();
        decrypt_kaotik(Cursor::new(&file), &mut dec, TEST_PASSWORD).unwrap();
        assert!(dec == plain);
    }

    /// Eski dolgu: boş içerik (yalnızca 8 baytlık uzunluk) ve dolgusuz (uzunluk = yük) geçerlidir.
    #[test]
    fn legacy_padding_edges() {
        assert!(remove_random_padding(&[0u8; 7]).is_err());
        assert_eq!(remove_random_padding(&0u64.to_le_bytes()).unwrap(), b"");
        let with = |n: u64, body: &[u8]| [&n.to_le_bytes()[..], body].concat();
        assert_eq!(remove_random_padding(&with(3, b"abc")).unwrap(), b"abc");
        assert_eq!(remove_random_padding(&with(2, b"abc")).unwrap(), b"ab");
        assert!(remove_random_padding(&with(4, b"abc")).is_err());
    }

    /// Başlık okunurken kesintiye uğrayan okuma yeniden denenir; gerçek okuma hatası yutulmaz.
    #[test]
    fn decrypt_retries_interrupted_reads_and_reports_errors() {
        struct Flaky<'a> {
            data: &'a [u8],
            pos: usize,
            calls: u32,
            fail: bool,
        }
        impl Read for Flaky<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                match self.calls {
                    1 => return Err(std::io::ErrorKind::Interrupted.into()),
                    2 if self.fail => return Err(std::io::Error::other("disk gone")),
                    _ => {}
                }
                let n = buf.len().min(3).min(self.data.len() - self.pos);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        let plain = b"interrupted reads";
        let mut file = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut file, TEST_PASSWORD).unwrap();
        let mut out = Vec::new();
        decrypt_kaotik(Flaky { data: &file, pos: 0, calls: 0, fail: false }, &mut out, TEST_PASSWORD).unwrap();
        assert_eq!(&out[..], &plain[..]);
        let e = decrypt_kaotik(Flaky { data: &file, pos: 0, calls: 0, fail: true }, &mut Vec::new(), TEST_PASSWORD)
            .unwrap_err()
            .to_string();
        assert!(e.contains("disk gone"), "{e}");
        // AES akış şifrelemesi de düz metni okurken kesintiyi yeniden dener, gerçek hatayı bildirir.
        let mut c = Vec::new();
        encrypt_aes(Flaky { data: plain, pos: 0, calls: 0, fail: false }, &mut c, TEST_PASSWORD).unwrap();
        let mut out = Vec::new();
        decrypt_aes(Cursor::new(&c), &mut out, TEST_PASSWORD).unwrap();
        assert_eq!(&out[..], &plain[..]);
        let e = encrypt_aes(Flaky { data: plain, pos: 0, calls: 0, fail: true }, &mut Vec::new(), TEST_PASSWORD).unwrap_err();
        assert!(e.to_string().contains("disk gone"), "{e}");
    }

    /// Etiketli ama bilinmeyen (gelecekteki) sürüm açık bir hatayla reddedilir.
    #[test]
    fn labeled_unknown_kaotik_version_is_reported() {
        let mut f = format::MAGIC.to_vec();
        f.extend_from_slice(&99u16.to_le_bytes());
        f.push(format::FORMAT_KAOTIK);
        f.extend_from_slice(&[0u8; 200]);
        let e = decrypt_kaotik(Cursor::new(&f), &mut Vec::new(), TEST_PASSWORD).unwrap_err().to_string();
        assert!(e.contains("Unsupported kaotik version"), "{e}");
    }

    /// Hızlı başarısız olan çözme de en az MIN_DECRYPT_DURATION sürer (zamanlama farkı yok).
    #[test]
    fn decrypt_failures_take_the_minimum_time() {
        let t = Instant::now();
        assert!(decrypt_kaotik(Cursor::new(b"xyz"), &mut Vec::new(), TEST_PASSWORD).is_err());
        assert!(t.elapsed() >= MIN_DECRYPT_DURATION, "{:?}", t.elapsed());
    }

    /// Eski biçimlerde (v5, v9) okuma tavanı 256 MiB civarındadır: daha uzun bir gövde sonuna kadar
    /// belleğe okunmaz, tavanda kesilip "too large" ile reddedilir (bellek tüketimi koruması).
    #[test]
    fn legacy_bodies_over_the_read_cap_are_cut_off() {
        struct Count<R>(R, u64);
        impl<R: Read> Read for Count<R> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(b)?;
                self.1 += n as u64;
                Ok(n)
            }
        }
        let body = (MAX_KAOTIK_SIZE + (8 << 20)) as u64;
        for version in [format::VERSION_KAOTIK_PADDED, format::VERSION_KAOTIK_CASCADE] {
            let mut head = Vec::new();
            format::write_header(&mut head, version, format::FORMAT_KAOTIK).unwrap();
            head.extend_from_slice(&[0u8; 32]);
            head.push(crypto::KDF_ARGON2);
            let mut r = Count(Cursor::new(head.clone()).chain(std::io::repeat(0).take(body)), 0);
            let e = decrypt_kaotik(&mut r, &mut Vec::new(), TEST_PASSWORD).unwrap_err().to_string();
            assert!(e.contains("too large"), "v{version}: {e}");
            assert!(r.1 < head.len() as u64 + body - (4 << 20), "v{version}: {} bayt okundu", r.1);
        }
    }

    /// Konumlanabilir çözme, tuzdan bile kısa etiketsiz girdide akış yoluyla aynı tek tip hatayı
    /// verir (G/Ç hatası değil): hata türü girdinin uzunluğunu ele vermez.
    #[test]
    fn seekable_short_inputs_fail_uniformly() {
        for n in [0usize, 2, 3, 4, 10, 31, 32, 40, 64, 66, 95, 127] {
            let f = vec![0x55u8; n];
            let e = decrypt_kaotik_seekable(Cursor::new(&f), &mut Vec::new(), TEST_PASSWORD).err().unwrap();
            assert!(matches!(&e, Error::Crypto(m) if m == "Decryption failed"), "n={n}: {e:?}");
        }
    }

    /// Etiketin 4 baytı var ama 7 baytlık başlık yarımsa "Truncated header"; etiket bile tam değilse
    /// gizli biçim yoluna gidilir (orada da reddedilir ama başka bir hatayla).
    #[test]
    fn truncated_labeled_header_is_reported_as_such() {
        for f in [&b"KAOS"[..], &b"KAOS\x0b\x00"[..]] {
            let e = decrypt_kaotik(Cursor::new(f), &mut Vec::new(), TEST_PASSWORD).unwrap_err().to_string();
            assert!(e.contains("Truncated header"), "{f:?}: {e}");
        }
        let e = decrypt_kaotik(Cursor::new(&b"KAO"[..]), &mut Vec::new(), TEST_PASSWORD).unwrap_err().to_string();
        assert!(!e.contains("Truncated header"), "{e}");
    }

    /// Tampon yalnızca kalan süre kadar uyur: 100 ms önce başlamış bir işlem ~20 ms bekler,
    /// süresi dolmuş olan hiç beklemez.
    #[test]
    fn min_decrypt_duration_sleeps_only_the_remainder() {
        let start = Instant::now().checked_sub(Duration::from_millis(100)).unwrap();
        let t = Instant::now();
        enforce_min_decrypt_duration(start);
        assert!(start.elapsed() >= MIN_DECRYPT_DURATION);
        assert!(t.elapsed() < Duration::from_millis(150), "{:?}", t.elapsed());
        let start = Instant::now().checked_sub(Duration::from_millis(500)).unwrap();
        let t = Instant::now();
        enforce_min_decrypt_duration(start);
        assert!(t.elapsed() < Duration::from_millis(100), "{:?}", t.elapsed());
    }

    /// Konumlanabilir çözme: etiketli eski dosya doğru yola gider; okuyucu dosyanın başında değil
    /// de bir önekten sonra konumlanmışsa (başka bir kabın içindeki dosya) uzunluk oradan ölçülür.
    #[test]
    fn seekable_decrypt_handles_labeled_files_and_offsets() {
        let pw = fixture_password();
        let mut out = Vec::new();
        decrypt_kaotik_seekable(Cursor::new(&include_bytes!("../tests/fixtures/msg.v11.kao")[..]), &mut out, &pw).unwrap();
        assert_eq!(&out[..], &include_bytes!("../tests/fixtures/msg.bin")[..]);

        let plain = b"embedded after a prefix";
        let mut file = Vec::new();
        encrypt_kaotik(Cursor::new(&plain[..]), &mut file, TEST_PASSWORD).unwrap();
        let prefix = b"PREFIX-0123";
        let mut c = Cursor::new([&prefix[..], &file[..]].concat());
        c.set_position(prefix.len() as u64);
        let mut dec = Vec::new();
        decrypt_kaotik_seekable(c, &mut dec, TEST_PASSWORD).unwrap();
        assert_eq!(&dec[..], &plain[..]);
    }
}
