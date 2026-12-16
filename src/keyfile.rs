//! **Parolasız, anahtarla şifreleme** (dosya düzeyi).
//!
//! Parola yerine rastgele üretilmiş hibrit kuantum sonrası anahtar çifti kullanılır
//! (X25519 + ML-KEM-1024). Şifreleyen yalnızca alıcının **açık** anahtarını bilir; çözmek için
//! **gizli** anahtar dosyası gerekir. Parola tahmini diye bir saldırı yüzeyi yoktur: anahtar 256
//! bit rastgeledir, yapay zekâ destekli tahmin işe yaramaz.
//!
//! Dosya biçimi: `"KPQF" || ver(1) || kem_ct || KSTR akışı` — akış şifreleme sayesinde boyut
//! sınırsız, bellek sabittir; kesme/ekleme/sıra değişikliği tespit edilir. Başlıkta alıcıyı
//! tanımlayan bilgi (parmak izi vb.) **yoktur**: şifreli dosya kime ait olduğunu sızdırmaz.
//!
//! Anahtar dosyaları:
//! - Açık: `"KPQP" || ver || açık_anahtar`
//! - Gizli: `"KPQS" || ver || gizli_anahtar` (işletim sistemi izinleriyle korunmalı), ya da
//!   isteğe bağlı olarak [`crate::keystore::lock`] ile parolayla kilitlenmiş hâli (`"KKEY"`).
use crate::error::{Error, Result};
use crate::hybrid::{HybridKemPublicKey, HybridKemSecretKey, KEM_PUBLIC_LEN, KEM_SECRET_LEN};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

const FILE_MAGIC: &[u8; 4] = b"KPQF";
const PUB_MAGIC: &[u8; 4] = b"KPQP";
const SEC_MAGIC: &[u8; 4] = b"KPQS";
const VERSION: u8 = 1;

/// Yeni anahtar çifti üretir.
pub fn generate() -> Result<HybridKemSecretKey> {
    HybridKemSecretKey::generate()
}

pub fn public_to_bytes(pk: &HybridKemPublicKey) -> Vec<u8> {
    [&PUB_MAGIC[..], &[VERSION], &pk.to_bytes()].concat()
}

pub fn public_from_bytes(b: &[u8]) -> Result<HybridKemPublicKey> {
    if b.len() != 5 + KEM_PUBLIC_LEN || &b[..4] != PUB_MAGIC || b[4] != VERSION {
        return Err(Error::Format("Not a Kaotik public key file".into()));
    }
    HybridKemPublicKey::from_bytes(&b[5..])
}

pub fn secret_to_bytes(sk: &HybridKemSecretKey) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(5 + KEM_SECRET_LEN));
    v.extend_from_slice(SEC_MAGIC);
    v.push(VERSION);
    v.extend_from_slice(&sk.to_bytes());
    v
}

/// Gizli anahtar dosyasını okur. Dosya parolayla kilitliyse (`KKEY`) `password` gerekir.
pub fn secret_from_bytes(b: &[u8], password: Option<&str>) -> Result<HybridKemSecretKey> {
    if b.len() >= 4 && &b[..4] == b"KKEY" {
        let pw = password.ok_or_else(|| Error::Password("Secret key is password-protected".into()))?;
        let inner = crate::keystore::unlock(pw, b)?;
        return secret_from_bytes(&inner, None);
    }
    if b.len() != 5 + KEM_SECRET_LEN || &b[..4] != SEC_MAGIC || b[4] != VERSION {
        return Err(Error::Format("Not a Kaotik secret key file".into()));
    }
    HybridKemSecretKey::from_bytes(&b[5..])
}

/// Açık anahtarın insan tarafından karşılaştırılabilir parmak izi (anahtarı paylaşırken
/// telefonda / yüz yüze doğrulamak için). Şifreli dosyalara yazılmaz.
pub fn fingerprint(pk: &HybridKemPublicKey) -> String {
    let mut h = Sha256::new();
    h.update(b"kaotik-keyfile-fingerprint-v1");
    h.update(pk.to_bytes());
    let d = h.finalize();
    d[..16]
        .chunks(2)
        .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join("-")
}

fn header() -> [u8; 5] {
    let mut h = [0u8; 5];
    h[..4].copy_from_slice(FILE_MAGIC);
    h[4] = VERSION;
    h
}

/// Akışı alıcının açık anahtarına şifreler. Parola yok, boyut sınırı yok.
pub fn seal<R: Read, W: Write>(recipient: &HybridKemPublicKey, r: R, mut w: W) -> Result<()> {
    let hdr = header();
    w.write_all(&hdr)?;
    crate::stream::seal_stream_to(recipient, &hdr, r, w)
}

/// [`seal`] çıktısını gizli anahtarla çözer. `Ok` dönmeden çıktı kesin kabul edilmemelidir
/// (akış; çağıran geçici dosyaya yazıp başarıda taşımalıdır).
pub fn open<R: Read, W: Write>(sk: &HybridKemSecretKey, mut r: R, w: W) -> Result<()> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).map_err(|_| Error::Format("Not a Kaotik key-encrypted file".into()))?;
    if hdr != header() {
        return Err(Error::Format("Not a Kaotik key-encrypted file".into()));
    }
    crate::stream::open_stream_from(sk, &hdr, r, w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfile_roundtrip_wrong_key_and_tamper() {
        let sk = generate().unwrap();
        let pk = public_from_bytes(&public_to_bytes(&sk.public_key())).unwrap();
        let sk2 = secret_from_bytes(&secret_to_bytes(&sk), None).unwrap();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 249) as u8).collect();
        let mut ct = Vec::new();
        seal(&pk, &data[..], &mut ct).unwrap();
        let mut pt = Vec::new();
        open(&sk2, &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);

        let other = generate().unwrap();
        assert!(open(&other, &ct[..], &mut Vec::new()).is_err());
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(open(&sk, &bad[..], &mut Vec::new()).is_err());
        assert!(open(&sk, &ct[..ct.len() - 1], &mut Vec::new()).is_err());
        assert_eq!(fingerprint(&pk), fingerprint(&sk.public_key()));
    }

    #[test]
    fn password_protected_secret_key() {
        let sk = generate().unwrap();
        let p = crate::keystore::KdfParams { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
        let locked = crate::keystore::lock("kilit", &secret_to_bytes(&sk), p).unwrap();
        assert!(secret_from_bytes(&locked, None).is_err());
        assert!(secret_from_bytes(&locked, Some("yanlis")).is_err());
        let back = secret_from_bytes(&locked, Some("kilit")).unwrap();
        assert!(back.public_key() == sk.public_key());
    }
}
