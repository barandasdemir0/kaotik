//! Dosya imzalama (yazılım sürümleri, belgeler): **üç ayrı matematik ailesi aynı anda**.
//!
//! İmza = Ed25519 (eliptik eğri) + ML-DSA-87 (kafes) + SLH-DSA-SHAKE-256s (yalnızca hash).
//! Doğrulama **üçünün de** geçmesini ister: imza sahteciliği için üç ailenin üçü birden
//! kırılmalıdır (kuantum bilgisayar eliptik eğriyi kırsa bile kafes ve hash ayakta kalır).
//!
//! İmzalanan değer dosyanın SHA-512 özetidir (akışla, sabit bellek; alan ayırıcılı).
//! Biçimler (uzunluk alanları u32 BE):
//! - Gizli: `"KSGS" || 1 || len||hibrit_gizli || len||slh_gizli` (isteğe bağlı `KKEY` parola kilidi)
//! - Açık: `"KSGP" || 1 || len||hibrit_açık || len||slh_açık`
//! - İmza: `"KSIG" || 1 || len||hibrit_imza || len||slh_imza`
use crate::error::{Error, Result};
use crate::hashsig::{SlhSigningKey, SlhVerifyingKey};
use crate::hybrid::{HybridSigningKey, HybridVerifyingKey};
use sha2::{Digest, Sha256, Sha512};
use std::io::Read;
use zeroize::Zeroizing;

const SEC_MAGIC: &[u8; 4] = b"KSGS";
const PUB_MAGIC: &[u8; 4] = b"KSGP";
/// Kart sertifikası (`cert`, çevre modülü) iletisinin öneki; dosya imzası bununla başlayan içeriği reddeder.
pub(crate) const CERT_DOMAIN: &[u8] = b"kaotik-card-cert-v1";
const SIG_MAGIC: &[u8; 4] = b"KSIG";
const VERSION: u8 = 1;
const CTX: &[u8] = b"kaotik file signature v1";

pub struct SigningKey {
    hybrid: HybridSigningKey,
    slh: SlhSigningKey,
}

pub struct VerifyingKey {
    hybrid: HybridVerifyingKey,
    slh: SlhVerifyingKey,
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// `magic || 1 || alan || alan` ayrıştırır (tam uzunluk; fazla bayt reddedilir).
fn parse<'a>(b: &'a [u8], magic: &[u8; 4], what: &str) -> Result<(&'a [u8], &'a [u8])> {
    parse_core(b, magic).ok_or_else(|| Error::Format(format!("Not a Kaotik {what}")))
}

/// [`parse`]'ın çekirdeği (Kani bunu doğrular).
fn parse_core<'a>(b: &'a [u8], magic: &[u8; 4]) -> Option<(&'a [u8], &'a [u8])> {
    if b.len() < 5 || &b[..4] != magic || b[4] != VERSION {
        return None;
    }
    let mut rest = &b[5..];
    let mut take = || -> Option<&'a [u8]> {
        if rest.len() < 4 {
            return None;
        }
        let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if rest.len() - 4 < n {
            return None;
        }
        let (f, r) = rest[4..].split_at(n);
        rest = r;
        Some(f)
    };
    let (a, c) = (take()?, take()?);
    if !rest.is_empty() {
        return None;
    }
    Some((a, c))
}

impl SigningKey {
    pub fn generate() -> Result<Self> {
        Ok(Self { hybrid: HybridSigningKey::generate()?, slh: SlhSigningKey::generate()? })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey { hybrid: self.hybrid.verifying_key(), slh: self.slh.verifying_key() }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let (hybrid, slh) = (self.hybrid.to_bytes(), self.slh.to_bytes());
        // Tek ayırma: büyüyen tampon, gizli baytların silinmemiş kopyalarını bırakırdı.
        let len = |b: &[u8]| (b.len() as u32).to_be_bytes();
        Zeroizing::new([&SEC_MAGIC[..], &[VERSION], &len(&hybrid), &hybrid, &len(&slh), &slh].concat())
    }

    /// Parolayla kilitliyse (`KKEY`) `password` gerekir.
    pub fn from_bytes(b: &[u8], password: Option<&str>) -> Result<Self> {
        if b.len() >= 4 && &b[..4] == b"KKEY" {
            let pw = password.ok_or_else(|| Error::Password("Signing key is password-protected".into()))?;
            let inner = crate::keystore::unlock(pw, b)?;
            return Self::from_bytes(&inner, None);
        }
        let (h, s) = parse(b, SEC_MAGIC, "signing key")?;
        Ok(Self { hybrid: HybridSigningKey::from_bytes(h)?, slh: SlhSigningKey::from_bytes(s)? })
    }

    /// Dosya (akış) imzası. Kart sertifikası iletisiyle başlayan içerik reddedilir: sertifika v1 aynı
    /// özeti kullanır, böyle bir "belgeyi" imzalamak saldırganın kartını onaylamak olurdu.
    pub fn sign<R: Read>(&self, mut r: R) -> Result<Vec<u8>> {
        let mut head = Vec::new();
        r.by_ref().take(CERT_DOMAIN.len() as u64).read_to_end(&mut head)?;
        if head == CERT_DOMAIN {
            return Err(Error::Format("Refusing to sign: this content is a card certificate request; use `certify`".into()));
        }
        self.sign_any((&head[..]).chain(r))
    }

    /// [`Self::sign`], içerik denetimi olmadan (yalnızca `cert::certify` için).
    pub(crate) fn sign_any<R: Read>(&self, r: R) -> Result<Vec<u8>> {
        self.sign_digest(&digest(r)?)
    }

    /// Önceden hesaplanmış (alan ayırıcılı) 64 baytlık özetin imzası.
    ///
    /// **Hata enjeksiyonuna karşı** (voltaj/saat oynatma, Rowhammer, lazer): belirlenimci imzalarda
    /// (Ed25519; ML-DSA burada rastgeleleştirilmiştir ama aynı denetimden geçer) hesap sırasında tek bir bit hatası, hatalı imzanın yayımlanmasıyla gizli
    /// anahtarı sızdırabilir. Bu yüzden imza dışarı verilmeden önce kendi açık anahtarımızla
    /// doğrulanır; tutmazsa imza atılır ve hata döner.
    pub(crate) fn sign_digest(&self, d: &[u8; 64]) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        v.extend_from_slice(SIG_MAGIC);
        v.push(VERSION);
        put(&mut v, &self.hybrid.sign(d, CTX)?);
        put(&mut v, &self.slh.sign(d, CTX)?);
        if self.verifying_key().verify_digest(d, &v).is_err() {
            return Err(Error::Crypto("Signature self-check failed (possible hardware fault); nothing was output".into()));
        }
        Ok(v)
    }
}

impl VerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(PUB_MAGIC);
        v.push(VERSION);
        put(&mut v, &self.hybrid.to_bytes());
        put(&mut v, &self.slh.to_bytes());
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let (h, s) = parse(b, PUB_MAGIC, "signature public key")?;
        Ok(Self { hybrid: HybridVerifyingKey::from_bytes(h)?, slh: SlhVerifyingKey::from_bytes(s)? })
    }

    /// Üç imzanın üçü de geçerliyse `Ok`.
    /// Kart sertifikası iletisiyle başlayan içerik dosya imzası olarak kabul edilmez: sertifikadaki imza
    /// ayıklanıp "ana anahtarın imzaladığı belge" diye gösterilemesin (bkz. [`SigningKey::sign`]).
    pub fn verify<R: Read>(&self, mut r: R, sig: &[u8]) -> Result<()> {
        let mut head = Vec::new();
        r.by_ref().take(CERT_DOMAIN.len() as u64).read_to_end(&mut head)?;
        if head == CERT_DOMAIN {
            return Err(Error::Crypto("This is a card certificate message, not a signed file".into()));
        }
        self.verify_any((&head[..]).chain(r), sig)
    }

    /// [`Self::verify`], içerik denetimi olmadan (yalnızca `cert` için).
    pub(crate) fn verify_any<R: Read>(&self, r: R, sig: &[u8]) -> Result<()> {
        self.verify_digest(&digest(r)?, sig)
    }

    pub(crate) fn verify_digest(&self, d: &[u8; 64], sig: &[u8]) -> Result<()> {
        let (h, s) = parse(sig, SIG_MAGIC, "signature")?;
        // Kısa devre yok: iki doğrulama da her zaman çalışır.
        let ok_h = self.hybrid.verify(d, CTX, h);
        let ok_s = self.slh.verify(d, CTX, s);
        if ok_h & ok_s {
            Ok(())
        } else {
            Err(Error::Crypto("Signature verification failed".into()))
        }
    }

    /// İnsan tarafından karşılaştırılabilir parmak izi (yayınlarken duyurmak için).
    pub fn fingerprint(&self) -> String {
        let d = Sha256::new().chain_update(b"kaotik-sign-fingerprint-v1").chain_update(self.to_bytes()).finalize();
        crate::keyfile::hex_groups(&d)
    }
}

fn digest<R: Read>(mut r: R) -> Result<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(b"kaotik-file-digest-v1");
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_tamper_and_roundtrip() {
        let sk = SigningKey::generate().unwrap();
        let sk2 = SigningKey::from_bytes(&sk.to_bytes(), None).unwrap();
        let vk = VerifyingKey::from_bytes(&sk.verifying_key().to_bytes()).unwrap();
        let data = b"kaotik-v1.0.0-x86_64-linux".repeat(1000);
        let sig = sk2.sign(&data[..]).unwrap();
        vk.verify(&data[..], &sig).unwrap();

        let mut other = data.clone();
        other[5] ^= 1;
        assert!(vk.verify(&other[..], &sig).is_err());
        // Her iki imza bileşeni de zorunlu: birini bozmak yeter.
        for pos in [10, sig.len() - 10] {
            let mut bad = sig.clone();
            bad[pos] ^= 1;
            assert!(vk.verify(&data[..], &bad).is_err(), "byte {pos}");
        }
        let foreign = SigningKey::generate().unwrap().verifying_key();
        assert!(foreign.verify(&data[..], &sig).is_err());
        assert!(VerifyingKey::from_bytes(&sig).is_err());
        assert_eq!(vk.fingerprint(), sk.verifying_key().fingerprint());
    }

    #[test]
    fn parse_core_bounds() {
        let ok = |b: &[u8]| parse_core(b, SIG_MAGIC).map(|(a, c)| (a.to_vec(), c.to_vec()));
        let mut v = b"KSIG\x01".to_vec();
        put(&mut v, b"ab");
        put(&mut v, b"");
        assert_eq!(ok(&v), Some((b"ab".to_vec(), Vec::new())));
        // Boş iki alan: son uzunluk alanı tam 4 bayt.
        assert_eq!(ok(b"KSIG\x01\0\0\0\0\0\0\0\0"), Some((Vec::new(), Vec::new())));
        // Kısa girdi, yanlış etiket, yanlış sürüm.
        for n in 0..v.len() {
            assert_eq!(ok(&v[..n]), None, "prefix {n}");
        }
        let mut m = v.clone();
        m[0] = b'X';
        assert_eq!(ok(&m), None);
        let mut m = v.clone();
        m[4] = 2;
        assert_eq!(ok(&m), None);
        // Alan uzunluğu kalan baytı bir aşar.
        let mut m = b"KSIG\x01\0\0\0\x03ab".to_vec();
        assert_eq!(ok(&m), None);
        m.push(b'c');
        assert_eq!(ok(&m), None); // ikinci alan eksik
        m.extend_from_slice(&[0, 0, 0, 0, 9]);
        assert_eq!(ok(&m), None); // fazla bayt
    }

    #[test]
    fn locked_signing_key_needs_its_password() {
        let sk = SigningKey::generate().unwrap();
        let p = crate::keystore::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let locked = crate::keystore::lock("kilit", &sk.to_bytes(), p).unwrap();
        assert!(matches!(SigningKey::from_bytes(&locked, None).err().unwrap(), Error::Password(_)));
        assert!(SigningKey::from_bytes(&locked, Some("yanlis")).is_err());
        let back = SigningKey::from_bytes(&locked, Some("kilit")).unwrap();
        assert_eq!(back.verifying_key().to_bytes(), sk.verifying_key().to_bytes());
        assert!(SigningKey::from_bytes(b"KKE", None).is_err());
    }

    #[test]
    fn fingerprint_shape() {
        let a = SigningKey::generate().unwrap().verifying_key().fingerprint();
        let b = SigningKey::generate().unwrap().verifying_key().fingerprint();
        assert_ne!(a, b);
        let groups: Vec<&str> = a.split('-').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())));
    }

    #[test]
    fn digest_retries_interrupts_and_reports_errors() {
        struct R(u8, std::io::ErrorKind);
        impl Read for R {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(self.1.into()),
                    2 => {
                        buf[..3].copy_from_slice(b"abc");
                        Ok(3)
                    }
                    _ => Ok(0),
                }
            }
        }
        assert_eq!(digest(R(0, std::io::ErrorKind::Interrupted)).unwrap(), digest(&b"abc"[..]).unwrap());
        assert!(digest(R(0, std::io::ErrorKind::Other)).is_err());
    }
}

#[cfg(kani)]
mod verification {
    /// Ayrıştırıcı her girdide panik/taşma olmadan döner ve dönen alanlar girdinin içindedir.
    #[kani::proof]
    #[kani::unwind(6)]
    fn parse_never_panics() {
        let buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Some((a, c)) = super::parse_core(&buf[..len], super::SIG_MAGIC) {
            assert!(a.len() + c.len() + 13 == len);
        }
    }
}
