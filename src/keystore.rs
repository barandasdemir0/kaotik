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
use crate::crypto::clean_stack;
use crate::hybrid::{self, secret_box, SecretBox};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"KKEY";
const STREAM_MAGIC: &[u8; 4] = b"KSPW";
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

fn derive(password: &[u8], salt: &[u8], p: KdfParams) -> Result<SecretBox<32>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    // Zararlı dosyanın aşırı bellek istemesini engelle (en fazla 4 GiB, 64 geçiş).
    if p.m_cost_kib > 4 * 1024 * 1024 || p.t_cost > 64 || p.p_cost == 0 || p.p_cost > 16 {
        return Err(Error::Format("Unsupported KDF parameters".into()));
    }
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32)).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut key = secret_box(&[0; 32]);
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    clean_stack(|| crate::crypto::argon2id_into(&argon, password, salt, &mut key[..]))?;
    Ok(key)
}

/// Argon2id ile paroladan 32 baytlık anahtar (parametre sınırları [`lock`] ile aynı).
pub fn derive_key(password: &str, salt: &[u8], params: KdfParams) -> Result<SecretBox<32>> {
    if password.is_empty() {
        return Err(Error::Password("Empty password".into()));
    }
    derive(password.as_bytes(), salt, params)
}

/// Yeni kutunun başlığı (`magic || sürüm || tuz || parametreler`) ve parolanın anahtarı.
fn new_box(magic: &[u8; 4], password: &str, p: KdfParams) -> Result<(Vec<u8>, SecretBox<32>)> {
    if password.is_empty() {
        return Err(Error::Password("Empty password".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    crate::crypto::random_bytes(&mut salt)?;
    let cost = [p.m_cost_kib, p.t_cost, p.p_cost].map(u32::to_be_bytes);
    let hdr = [magic, &[VERSION][..], &salt, cost.as_flattened()].concat();
    Ok((hdr, derive(password.as_bytes(), &salt, p)?))
}

/// Başlıktaki Argon2id parametreleri (`hdr` en az [`HEADER_LEN`] bayt).
fn read_params(hdr: &[u8]) -> KdfParams {
    let num = |i: usize| u32::from_be_bytes(hdr[5 + SALT_LEN + i * 4..][..4].try_into().expect("4"));
    KdfParams { m_cost_kib: num(0), t_cost: num(1), p_cost: num(2) }
}

/// Var olan kutunun başlığından anahtarı türetir.
fn box_key(magic: &[u8; 4], password: &str, hdr: &[u8]) -> Result<SecretBox<32>> {
    if &hdr[..4] != magic || hdr[4] != VERSION {
        return Err(bad());
    }
    derive(password.as_bytes(), &hdr[5..5 + SALT_LEN], read_params(hdr))
}

fn bad() -> Error {
    Error::Crypto("Decryption failed".into())
}

/// Gizli veriyi parolayla kilitler.
pub fn lock(password: &str, secret: &[u8], params: KdfParams) -> Result<Vec<u8>> {
    let (hdr, key) = new_box(MAGIC, password, params)?;
    let body = hybrid::seal(&key, secret, &hdr)?;
    Ok([hdr, body].concat())
}

/// `lock` çıktısını açar. Yanlış parola veya değiştirilmiş dosya → hata.
pub fn unlock(password: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < HEADER_LEN + hybrid::SEAL_OVERHEAD {
        return Err(bad());
    }
    let (hdr, body) = blob.split_at(HEADER_LEN);
    hybrid::open(&*box_key(MAGIC, password, hdr)?, body, hdr).map_err(|_| bad())
}

/// Parolayla akış şifreleme (sınırsız boyut): `KSPW başlığı (gövdesiz) || seal_stream`.
pub fn lock_stream<R: std::io::Read, W: std::io::Write>(password: &str, params: KdfParams, r: R, mut w: W) -> Result<()> {
    let (hdr, key) = new_box(STREAM_MAGIC, password, params)?;
    w.write_all(&hdr)?;
    crate::stream::seal_stream(&key, &hdr, r, w)
}

pub fn unlock_stream<R: std::io::Read, W: std::io::Write>(password: &str, mut r: R, w: W) -> Result<()> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr).map_err(|_| bad())?;
    crate::stream::open_stream(&*box_key(STREAM_MAGIC, password, &hdr)?, &hdr, r, w)
}

/// Kutunun hangi parametrelerle kilitlendiği (parola gerekmez) — yükseltme kararı için.
pub fn params_of(blob: &[u8]) -> Option<KdfParams> {
    (blob.len() >= HEADER_LEN && blob.starts_with(MAGIC)).then(|| read_params(blob))
}

/// İşletim sistemi anahtar zinciri.
#[cfg(feature = "keyring")]
pub mod os {
    use crate::error::{Error, Result};
    use crate::hybrid::{secret_box, SecretBox};
    use zeroize::Zeroizing;

    fn entry(service: &str, account: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(service, account).map_err(|e| Error::Crypto(format!("keyring: {e}")))
    }

    pub fn store(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        entry(service, account)?.set_secret(secret).map_err(|e| Error::Crypto(format!("keyring: {e}")))
    }

    /// Kayıt yoksa `None`; kilitli ya da erişilemeyen zincir ise hatadır (kayıt yok sayılmaz).
    fn find(service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match entry(service, account)?.get_secret() {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::Crypto(format!("keyring: {e}"))),
        }
    }

    /// [`store`] gibi, ama var olan kaydın üzerine yazmaz.
    pub fn store_new(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        match find(service, account)? {
            Some(_) => Err(Error::Format(format!("keyring entry \"{account}\" already exists; refusing to overwrite a key"))),
            None => store(service, account, secret),
        }
    }

    pub fn load(service: &str, account: &str) -> Result<Zeroizing<Vec<u8>>> {
        find(service, account)?.ok_or_else(|| Error::Crypto(format!("keyring: no entry \"{account}\"")))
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

    /// Kayıtlı cihaz anahtarını döndürür; yalnızca kayıt **yoksa** yenisini üretip saklar. Okuma
    /// hatasında yeni anahtar yazmak, eskisiyle şifrelenmiş her oturumu açılamaz yapardı.
    pub fn device_key(service: &str, account: &str) -> Result<SecretBox<32>> {
        if find(service, account)?.is_none() {
            store(service, account, &crate::hybrid::generate_key()?[..])?;
        }
        // Yeni kayıt da geri okunur: aynı anda üreten başka bir süreç kazandıysa onunki geçerlidir.
        let k = load(service, account)?;
        if k.len() != 32 {
            return Err(Error::Format("keyring: stored device key has the wrong length".into()));
        }
        Ok(secret_box(&k))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use keyring::credential::{Credential, CredentialApi, CredentialBuilderApi};
        use std::{any::Any, collections::HashMap, sync::Mutex};

        /// Süreç içi zincir; "kilitli" hesabı her okumada erişim hatası verir.
        static DB: Mutex<Option<HashMap<String, Vec<u8>>>> = Mutex::new(None);
        struct Mem(String);
        struct Builder;

        impl CredentialApi for Mem {
            fn set_password(&self, p: &str) -> keyring::Result<()> {
                self.set_secret(p.as_bytes())
            }
            fn set_secret(&self, s: &[u8]) -> keyring::Result<()> {
                DB.lock().unwrap().get_or_insert_default().insert(self.0.clone(), s.to_vec());
                Ok(())
            }
            fn get_password(&self) -> keyring::Result<String> {
                unimplemented!()
            }
            fn get_secret(&self) -> keyring::Result<Vec<u8>> {
                if self.0 == "kilitli" {
                    return Err(keyring::Error::NoStorageAccess("locked".into()));
                }
                DB.lock().unwrap().get_or_insert_default().get(&self.0).cloned().ok_or(keyring::Error::NoEntry)
            }
            fn delete_credential(&self) -> keyring::Result<()> {
                DB.lock().unwrap().get_or_insert_default().remove(&self.0).map(|_| ()).ok_or(keyring::Error::NoEntry)
            }
            fn as_any(&self) -> &dyn Any {
                self
            }
        }

        impl CredentialBuilderApi for Builder {
            fn build(&self, _: Option<&str>, _: &str, user: &str) -> keyring::Result<Box<Credential>> {
                Ok(Box::new(Mem(user.into())))
            }
            fn as_any(&self) -> &dyn Any {
                self
            }
        }

        #[test]
        fn existing_or_unreadable_entries_are_never_replaced() {
            keyring::set_default_credential_builder(Box::new(Builder));
            let raw = |a: &str| DB.lock().unwrap().as_ref().and_then(|m| m.get(a).cloned());

            let k = device_key("t", "cihaz").unwrap();
            assert_eq!(*device_key("t", "cihaz").unwrap(), *k);
            // Zincir kilitliyken yeni anahtar üretilip eskisinin üzerine yazılmaz.
            store("t", "kilitli", &[7; 32]).unwrap();
            assert!(device_key("t", "kilitli").is_err() && store_new("t", "kilitli", b"x").is_err());
            assert!(exists("t", "kilitli").is_err()); // erişim hatası "kayıt yok" sayılmaz
            assert_eq!(raw("kilitli").unwrap(), [7; 32]);
            store("t", "kisa", b"baska").unwrap();
            assert!(device_key("t", "kisa").is_err());
            assert_eq!(raw("kisa").unwrap(), b"baska");

            assert!(!exists("t", "ad").unwrap());
            store_new("t", "ad", b"bir").unwrap();
            assert!(exists("t", "ad").unwrap());
            assert!(store_new("t", "ad", b"iki").unwrap_err().to_string().contains("already exists"));
            assert_eq!(&load("t", "ad").unwrap()[..], b"bir");
            delete("t", "ad").unwrap();
            assert!(load("t", "ad").is_err() && delete("t", "ad").is_err() && !exists("t", "ad").unwrap());
            store_new("t", "ad", b"iki").unwrap();
            assert_eq!(&load("t", "ad").unwrap()[..], b"iki");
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

    /// Sürüm ve etiket ayrı ayrı denetlenir; bilinmeyen sürüm için Argon2id hiç çalışmaz.
    #[test]
    fn box_key_checks_magic_and_version() {
        let p = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        let (hdr, key) = new_box(MAGIC, "parola", p).unwrap();
        assert_eq!(*box_key(MAGIC, "parola", &hdr).unwrap(), *key);
        assert!(box_key(STREAM_MAGIC, "parola", &hdr).is_err());
        let mut newer = hdr.clone();
        newer[4] = VERSION + 1;
        assert!(box_key(MAGIC, "parola", &newer).is_err());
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
        // Bellek sınırının içi (tam 4 GiB ve güçlü profil) sınır denetimini geçer; t_cost = 0 ile
        // Argon2 parametre denetiminde, bellek ayrılmadan düşer (Format değil Crypto hatası).
        for m in [4 * 1024 * 1024, 2 * 1024 * 1024] {
            let p = KdfParams { m_cost_kib: m, t_cost: 0, p_cost: 1 };
            assert!(matches!(derive(b"pw", &[0; 32], p), Err(Error::Crypto(_))), "{p:?}");
        }
    }

    #[test]
    fn params_of_reads_only_complete_kkey_headers() {
        let p = KdfParams { m_cost_kib: 8, t_cost: 2, p_cost: 1 };
        let blob = lock("parola", b"x", p).unwrap();
        assert_eq!(params_of(&blob[..HEADER_LEN]), Some(p));
        for n in 0..HEADER_LEN {
            assert_eq!(params_of(&blob[..n]), None, "prefix {n}");
        }
        let mut other = blob.clone();
        other[..4].copy_from_slice(b"KSPW");
        assert_eq!(params_of(&other), None);
    }

    #[test]
    fn unlock_rejects_short_blobs_and_accepts_the_minimum() {
        let p = KdfParams { m_cost_kib: 8, t_cost: 1, p_cost: 1 };
        let blob = lock("parola", b"", p).unwrap();
        assert_eq!(blob.len(), HEADER_LEN + hybrid::SEAL_OVERHEAD);
        assert!(unlock("parola", &blob).unwrap().is_empty());
        for n in 0..blob.len() {
            assert!(unlock("parola", &blob[..n]).is_err(), "prefix {n}");
        }
    }
}
