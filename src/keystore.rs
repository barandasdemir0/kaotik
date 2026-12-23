//! Gizli anahtarların güvenli saklanması.
//!
//! 1. **Parolalı anahtar kutusu** (`lock` / `unlock`): Argon2id (parametreler dosyada saklı,
//!    ileride artırılabilir) + XChaCha20-Poly1305. Her platformda çalışır.
//! 2. **İşletim sistemi anahtar zinciri** (`--features keyring`): macOS/iOS Keychain,
//!    Windows Credential Manager, Linux kernel keyutils. Anahtar diskte düz durmaz;
//!    donanım destekli depolama (Secure Enclave / TPM) işletim sistemi tarafından kullanılır.
//!    **Linux keyutils bellektedir: yeniden başlatmada silinir.** Orada cihaz anahtarının
//!    parolalı yedeği (`lock`) şarttır.
//!
//! Öneri: rastgele bir "cihaz anahtarı" üret (`hybrid::generate_key`), onu işletim sistemi
//! anahtar zincirine koy; uygulama verilerini (ratchet oturumları, kimlik anahtarları) bu
//! anahtarla `seal` et. Yedek/taşıma için `lock` ile parolalı kopya çıkar.
use crate::error::{Error, Result};
use crate::hybrid;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"KKEY";
const VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + 12;

/// Argon2id maliyet parametreleri.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 256 MiB, 4 geçiş: uzun ömürlü anahtarlar için etkileşimli girişten daha ağır.
    fn default() -> Self {
        Self { m_cost_kib: 256 * 1024, t_cost: 4, p_cost: 1 }
    }
}

impl KdfParams {
    /// Güçlü profil: 2 GiB, 1 geçiş, 4 şerit (RFC 9106 §4'ün ilk önerisi). Parola başına
    /// saldırgana 2 GiB bellek ödetir; GPU/ASIC paralelliğini bellek bant genişliğiyle sınırlar.
    /// Parametreler kutuda saklandığından açarken ayrıca belirtmek gerekmez.
    pub fn strong() -> Self {
        Self { m_cost_kib: 2 * 1024 * 1024, t_cost: 1, p_cost: 4 }
    }

    /// Mobil/düşük bellekli cihazlar için (64 MiB, 3 geçiş; OWASP alt sınırının üstünde).
    pub fn moderate() -> Self {
        Self { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1 }
    }
}

fn derive(password: &[u8], salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    // Zararlı dosyanın aşırı bellek istemesini engelle (en fazla 4 GiB, 64 geçiş).
    if p.m_cost_kib > 4 * 1024 * 1024 || p.t_cost > 64 || p.p_cost == 0 || p.p_cost > 16 {
        return Err(Error::Format("Unsupported KDF parameters".into()));
    }
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32)).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    crate::crypto::argon2id_into(&Argon2::new(Algorithm::Argon2id, Version::V0x13, params), password, salt, &mut key[..])?;
    Ok(key)
}

/// Argon2id ile paroladan 32 baytlık anahtar (parametre sınırları [`lock`] ile aynı).
pub fn derive_key(password: &str, salt: &[u8], params: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    if password.is_empty() {
        return Err(Error::Password("Empty password".into()));
    }
    derive(password.as_bytes(), salt, params)
}

/// Gizli veriyi parolayla kilitler.
pub fn lock(password: &str, secret: &[u8], params: KdfParams) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::Password("Empty password".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    crate::crypto::random_bytes(&mut salt)?;
    let mut hdr = Vec::with_capacity(HEADER_LEN);
    hdr.extend_from_slice(MAGIC);
    hdr.push(VERSION);
    hdr.extend_from_slice(&salt);
    for v in [params.m_cost_kib, params.t_cost, params.p_cost] {
        hdr.extend_from_slice(&v.to_be_bytes());
    }
    let key = derive(password.as_bytes(), &salt, params)?;
    let body = hybrid::seal(&key, secret, &hdr)?;
    hdr.extend_from_slice(&body);
    Ok(hdr)
}

/// `lock` çıktısını açar. Yanlış parola veya değiştirilmiş dosya → hata.
pub fn unlock(password: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::Crypto("Decryption failed".into());
    if blob.len() < HEADER_LEN + hybrid::SEAL_OVERHEAD || &blob[..4] != MAGIC || blob[4] != VERSION {
        return Err(bad());
    }
    let (hdr, body) = blob.split_at(HEADER_LEN);
    let salt = &hdr[5..5 + SALT_LEN];
    let num = |i: usize| u32::from_be_bytes(hdr[5 + SALT_LEN + i * 4..5 + SALT_LEN + i * 4 + 4].try_into().expect("4"));
    let params = KdfParams { m_cost_kib: num(0), t_cost: num(1), p_cost: num(2) };
    let key = derive(password.as_bytes(), salt, params)?;
    hybrid::open(&key, body, hdr).map_err(|_| bad())
}

/// Parolayla akış şifreleme (sınırsız boyut): `KKEY başlığı (gövdesiz) || seal_stream`.
pub fn lock_stream<R: std::io::Read, W: std::io::Write>(password: &str, params: KdfParams, r: R, mut w: W) -> Result<()> {
    if password.is_empty() {
        return Err(Error::Password("Empty password".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    crate::crypto::random_bytes(&mut salt)?;
    let mut hdr = Vec::with_capacity(HEADER_LEN);
    hdr.extend_from_slice(b"KSPW");
    hdr.push(VERSION);
    hdr.extend_from_slice(&salt);
    for v in [params.m_cost_kib, params.t_cost, params.p_cost] {
        hdr.extend_from_slice(&v.to_be_bytes());
    }
    let key = derive(password.as_bytes(), &salt, params)?;
    w.write_all(&hdr)?;
    crate::stream::seal_stream(&key, &hdr, r, w)
}

pub fn unlock_stream<R: std::io::Read, W: std::io::Write>(password: &str, mut r: R, w: W) -> Result<()> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr).map_err(|_| Error::Crypto("Decryption failed".into()))?;
    if &hdr[..4] != b"KSPW" || hdr[4] != VERSION {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    let num = |i: usize| u32::from_be_bytes(hdr[5 + SALT_LEN + i * 4..5 + SALT_LEN + i * 4 + 4].try_into().expect("4"));
    let params = KdfParams { m_cost_kib: num(0), t_cost: num(1), p_cost: num(2) };
    let key = derive(password.as_bytes(), &hdr[5..5 + SALT_LEN], params)?;
    crate::stream::open_stream(&key, &hdr, r, w)
}

/// Kutunun hangi parametrelerle kilitlendiği (parola gerekmez) — yükseltme kararı için.
pub fn params_of(blob: &[u8]) -> Option<KdfParams> {
    if blob.len() < HEADER_LEN || &blob[..4] != MAGIC {
        return None;
    }
    let num = |i: usize| u32::from_be_bytes(blob[5 + SALT_LEN + i * 4..5 + SALT_LEN + i * 4 + 4].try_into().ok().unwrap_or_default());
    Some(KdfParams { m_cost_kib: num(0), t_cost: num(1), p_cost: num(2) })
}

/// İşletim sistemi anahtar zinciri.
#[cfg(feature = "keyring")]
pub mod os {
    use crate::error::{Error, Result};
    use zeroize::Zeroizing;

    fn entry(service: &str, account: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(service, account).map_err(|e| Error::Crypto(format!("keyring: {e}")))
    }

    pub fn store(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        entry(service, account)?.set_secret(secret).map_err(|e| Error::Crypto(format!("keyring: {e}")))
    }

    pub fn load(service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>> {
        entry(service, account)?
            .get_secret()
            .map(Zeroizing::new)
            .map_err(|e| Error::Crypto(format!("keyring: {e}")))
    }

    /// Kayıt var mı? Yalnızca "kayıt yok" yanıtı `false` verir; erişim hatası hata olarak döner
    /// (eski kaydın üstüne yazılmasın diye).
    pub fn exists(service: &str, account: &str) -> Result<bool> {
        match entry(service, account)?.get_secret() {
            Ok(mut s) => {
                zeroize::Zeroize::zeroize(&mut s);
                Ok(true)
            }
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(Error::Crypto(format!("keyring: {e}"))),
        }
    }

    pub fn delete(service: &str, account: &str) -> Result<()> {
        entry(service, account)?.delete_credential().map_err(|e| Error::Crypto(format!("keyring: {e}")))
    }

    /// Kayıtlı cihaz anahtarını döndürür; **yalnızca kayıt yoksa** yenisini üretip saklar. Başka
    /// her hata (anahtar zincirine erişilemiyor, kilitli) ya da yanlış uzunluk hata olarak döner:
    /// eski anahtarın üstüne yazmak onunla mühürlü bütün verileri kaybettirirdi.
    pub fn device_key(service: &str, account: &str) -> Result<Zeroizing<[u8; 32]>> {
        let e = entry(service, account)?;
        let to_key = |k: &[u8]| -> Result<Zeroizing<[u8; 32]>> {
            let mut out = Zeroizing::new([0u8; 32]);
            if k.len() != 32 {
                return Err(Error::Crypto("keyring: the stored device key has the wrong length".into()));
            }
            out.copy_from_slice(k);
            Ok(out)
        };
        match e.get_secret() {
            Ok(k) => to_key(&Zeroizing::new(k)),
            Err(keyring::Error::NoEntry) => {
                let k = crate::hybrid::generate_key()?;
                e.set_secret(&k[..]).map_err(|e| Error::Crypto(format!("keyring: {e}")))?;
                // Geri okuyup karşılaştır: aynı anda üreten başka bir süreç kazandıysa onunkini kullan.
                let back = to_key(&load(service, account)?)?;
                Ok(back)
            }
            Err(err) => Err(Error::Crypto(format!("keyring: {err}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn derive_key_is_argon2id_of_password_and_salt() {
        let p = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let k = derive_key("parola", &[7; 32], p).unwrap();
        assert_eq!(k, derive(b"parola", &[7; 32], p).unwrap());
        assert_ne!(k, derive_key("parola", &[8; 32], p).unwrap());
        assert_ne!(k, derive_key("parolA", &[7; 32], p).unwrap());
        assert!(![[0u8; 32], [1u8; 32]].contains(&*k));
        assert!(derive_key("", &[7; 32], p).is_err());
    }

    #[test]
    fn lock_unlock() {
        let p = KdfParams { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
        let blob = lock("parola", b"gizli anahtar", p).unwrap();
        assert_eq!(params_of(&blob), Some(p));
        assert_eq!(&unlock("parola", &blob).unwrap()[..], b"gizli anahtar");
        assert!(unlock("yanlis", &blob).is_err());
        let mut t = blob.clone();
        t[40] ^= 1; // parametre/başlık değişikliği tespit edilir
        assert!(unlock("parola", &t).is_err());
        assert!(lock("", b"x", p).is_err());
        let mut ct = Vec::new();
        lock_stream("pw", p, &b"buyuk dosya"[..], &mut ct).unwrap();
        let mut pt = Vec::new();
        unlock_stream("pw", &ct[..], &mut pt).unwrap();
        assert_eq!(pt, b"buyuk dosya");
        assert!(unlock_stream("px", &ct[..], &mut Vec::new()).is_err());
    }

    /// Profiller sabittir: dosyada saklandıkları için değiştirmek eski kutuları bozmaz,
    /// ama zayıflatmak yeni kutuları zayıflatır.
    #[test]
    fn kdf_profiles_are_pinned() {
        assert_eq!(KdfParams::default(), KdfParams { m_cost_kib: 262_144, t_cost: 4, p_cost: 1 });
        assert_eq!(KdfParams::moderate(), KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 });
        assert_eq!(KdfParams::strong(), KdfParams { m_cost_kib: 2_097_152, t_cost: 1, p_cost: 4 });
        // Güçlü profil açma sınırları içinde kalır (zararlı dosya sınırı 4 GiB).
        let s = KdfParams::strong();
        assert!(s.m_cost_kib <= 4 * 1024 * 1024 && s.p_cost <= 16);
        // Sınırın hemen üstü reddedilir, tam sınır kabul edilir (bellek ayrılmadan önce).
        let over = KdfParams { m_cost_kib: 4 * 1024 * 1024 + 1, t_cost: 1, p_cost: 1 };
        assert!(matches!(derive(b"pw", &[0; 32], over), Err(Error::Format(_))));
        for bad in [
            KdfParams { m_cost_kib: 8, t_cost: 65, p_cost: 1 },
            KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 0 },
            KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 17 },
        ] {
            assert!(matches!(derive(b"pw", &[0; 32], bad), Err(Error::Format(_))), "{bad:?}");
        }
        assert!(derive(b"pw", &[0; 32], KdfParams { m_cost_kib: 8 * 16, t_cost: 64, p_cost: 16 }).is_ok());
    }
}
