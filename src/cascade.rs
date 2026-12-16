//! Kaotik v9: bağımsız anahtarlı üç katmanlı kaskad.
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
//!   milyarlarca denemeyle aranabilirdi. v9'da kaotik katman 256 bit rastgele görünen anahtar alır.
//! * İki AEAD de başlığın tamamını (sürüm, salt, KDF, nonce'lar) AAD olarak doğrular.
//! * Dosya bütünlüğü iki bağımsız etiketle korunur (Poly1305 ve GHASH).
use crate::chaotic;
use crate::crypto::{self, KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::format;
use std::io::Read;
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

fn derive_keys(password: &str, salt: &[u8; SALT_LEN]) -> Result<Keys> {
    let master = Zeroizing::new(crypto::derive_key(password, salt, crypto::KDF_ARGON2)?);
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), &*master);
    let expand = |label: &[u8]| -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(label, &mut *k).map_err(|_| Error::Crypto("HKDF expand failed".into()))?;
        Ok(k)
    };
    Ok(Keys {
        chaos: expand(b"kaotik v9 cascade: chaos layers")?,
        xchacha: expand(b"kaotik v9 cascade: xchacha20-poly1305")?,
        aes: expand(b"kaotik v9 cascade: aes-256-gcm")?,
    })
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

/// `buf` (dolgulu düz metin) yerinde şifrelenir; dönüş: dosya başlığı. Dosya = başlık || buf.
pub(crate) fn encrypt(password: &str, buf: &mut Zeroizing<Vec<u8>>) -> Result<[u8; HEADER_LEN]> {
    use aes_gcm::aead::{AeadInPlace, KeyInit as _};
    use chacha20poly1305::aead::{AeadInOut, KeyInit};

    let salt = crypto::gen_salt()?;
    let mut xnonce = [0u8; XNONCE_LEN];
    crypto::random_bytes(&mut xnonce)?;
    let nonce = crypto::gen_nonce()?;
    let hdr = header(&salt, &xnonce, &nonce);
    let keys = derive_keys(password, &salt)?;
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
pub(crate) fn decrypt<R: Read>(mut reader: R, password: &str, max_body: usize) -> Result<Zeroizing<Vec<u8>>> {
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
    let keys = derive_keys(password, &salt)?;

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
