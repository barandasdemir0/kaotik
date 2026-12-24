//! Kart sertifikası: **ana anahtar → alt anahtar** düzeni.
//!
//! Ana kimlik bir imza anahtarıdır (`sign-keygen`, Ed25519 + ML-DSA-87 + SLH-DSA); çevrimdışı
//! (kasada, kâğıtta) durur. Günlük kullanılan şifreleme kartlarını (`keygen`) o onaylar:
//! `certify` bir kartın tamamına (son kullanma ve iptal özeti dahil) bağlı bir sertifika üretir.
//! Gönderen `seal --trust ana.sigpub` derse yalnızca bu ana anahtarın onayladığı kartlara şifreler:
//! günlük anahtar değişse ya da çalınıp yenilense bile kimlik (ana anahtarın parmak izi) aynı kalır,
//! sahte bir kart da onaysız olduğu için reddedilir.
//!
//! Biçim: `"KCRT" || 1 || kart_özeti(32) || verilme_günü(u32 BE) || ad_uz(u16 BE) || ad(UTF-8)
//! || imzacı_açık_anahtar_uz(u32 BE) || imzacı_açık_anahtar || imza_uz(u32 BE) || imza`.
//! İmzalanan: `"kaotik-card-cert-v1" || kart_özeti || verilme_günü || ad_uz || ad`.
use crate::error::{Error, Result};
use crate::signfile::{SigningKey, VerifyingKey, CERT_DOMAIN as DOMAIN};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 4] = b"KCRT";
const VERSION: u8 = 1;
/// Ad (ör. "Ali Yılmaz <ali@ornek>") için üst sınır.
pub const MAX_LABEL: usize = 256;

/// Ayrıştırılmış sertifika. `verify` geçmeden hiçbir alanına güvenilmemelidir.
pub struct Certificate {
    pub card_hash: [u8; 32],
    pub issued_days: u32,
    pub label: String,
    pub signer: VerifyingKey,
    sig: Vec<u8>,
}

/// Kartın tamamının özeti (son kullanma ve iptal özeti dahil: kart değişirse sertifika tutmaz).
pub fn card_hash(card_raw: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(DOMAIN).chain_update(card_raw).finalize().into()
}

fn signed_message(card_hash: &[u8; 32], issued: u32, label: &str) -> Vec<u8> {
    [DOMAIN, card_hash, &issued.to_be_bytes(), &(label.len() as u16).to_be_bytes(), label.as_bytes()].concat()
}

/// `card_raw` kartını ana anahtar `sk` ile onaylar.
pub fn certify(sk: &SigningKey, card_raw: &[u8], label: &str, issued_days: u32) -> Result<Vec<u8>> {
    crate::keyfile::PublicCard::parse(card_raw)?;
    if label.len() > MAX_LABEL || label.chars().any(char::is_control) {
        return Err(Error::Format(format!("Label must be at most {MAX_LABEL} bytes without control characters")));
    }
    let h = card_hash(card_raw);
    let msg = signed_message(&h, issued_days, label);
    let sig = sk.sign_any(&msg[..])?;
    let vk = sk.verifying_key().to_bytes();
    let len = |b: &[u8]| (b.len() as u32).to_be_bytes();
    // Alanlar imzalananlarla aynı baytlardır (etki alanı öneki dışında).
    Ok([&MAGIC[..], &[VERSION], &msg[DOMAIN.len()..], &len(&vk), &vk, &len(&sig), &sig].concat())
}

impl Certificate {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let bad = || Error::Format("Not a valid Kaotik card certificate".into());
        let mut r = b;
        let mut take = |n: usize| -> Result<&[u8]> {
            if r.len() < n {
                return Err(bad());
            }
            let (h, t) = r.split_at(n);
            r = t;
            Ok(h)
        };
        if take(4)? != MAGIC || take(1)? != [VERSION] {
            return Err(bad());
        }
        let card_hash: [u8; 32] = take(32)?.try_into().map_err(|_| bad())?;
        let issued_days = u32::from_be_bytes(take(4)?.try_into().map_err(|_| bad())?);
        let ll = u16::from_be_bytes(take(2)?.try_into().map_err(|_| bad())?) as usize;
        if ll > MAX_LABEL {
            return Err(bad());
        }
        let label = String::from_utf8(take(ll)?.to_vec()).map_err(|_| bad())?;
        // Ad terminale basılır: `certify`ın yazmayacağı denetim karakterleri burada da reddedilir.
        if label.chars().any(char::is_control) {
            return Err(bad());
        }
        let vl = u32::from_be_bytes(take(4)?.try_into().map_err(|_| bad())?) as usize;
        let signer = VerifyingKey::from_bytes(take(vl)?)?;
        let sl = u32::from_be_bytes(take(4)?.try_into().map_err(|_| bad())?) as usize;
        let sig = take(sl)?.to_vec();
        if !r.is_empty() {
            return Err(bad());
        }
        Ok(Self { card_hash, issued_days, label, signer, sig })
    }

    /// İmza geçerli mi ve sertifika **bu** kart için mi?
    pub fn verify(&self, card_raw: &[u8]) -> Result<()> {
        if card_hash(card_raw) != self.card_hash {
            return Err(Error::Crypto("Certificate is for a different card".into()));
        }
        self.signer.verify_any(&signed_message(&self.card_hash, self.issued_days, &self.label)[..], &self.sig)
    }

    /// `verify` + imzacı güvenilenlerden biri mi (açık anahtarı bayt bayt aynı)?
    pub fn verify_trusted(&self, card_raw: &[u8], trusted: &[VerifyingKey]) -> Result<()> {
        self.verify(card_raw)?;
        let me = self.signer.to_bytes();
        if trusted.iter().any(|t| t.to_bytes() == me) {
            Ok(())
        } else {
            Err(Error::Crypto(format!("Certificate is signed by {}, which is not trusted", self.signer.fingerprint())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card() -> Vec<u8> {
        crate::keyfile::KeyMaterial::generate(0).unwrap().public_card()
    }

    #[test]
    fn certify_verify_and_reject_forgeries() {
        let master = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let c = card();
        let cert = certify(&master, &c, "Ali <ali@ornek>", 20_000).unwrap();
        let parsed = Certificate::parse(&cert).unwrap();
        assert_eq!(parsed.label, "Ali <ali@ornek>");
        parsed.verify_trusted(&c, &[master.verifying_key()]).unwrap();
        // Başka bir ana anahtara güvenen reddeder.
        assert!(parsed.verify_trusted(&c, &[other.verifying_key()]).is_err());
        // Başka kart (ör. saldırganın kartı) için geçmez.
        assert!(parsed.verify(&card()).is_err());
        // Ad ya da tarih değiştirilirse imza tutmaz.
        let mut t = cert.clone();
        t[37 + 4 + 2] ^= 1; // adın ilk baytı
        assert!(Certificate::parse(&t).map(|x| x.verify(&c)).map_or(true, |r| r.is_err()));
        let mut t = cert.clone();
        t[37] ^= 1; // verilme günü
        assert!(Certificate::parse(&t).unwrap().verify(&c).is_err());
        // Kesik/uzatılmış dosya.
        assert!(Certificate::parse(&cert[..cert.len() - 1]).is_err());
        let mut long = cert.clone();
        long.push(0);
        assert!(Certificate::parse(&long).is_err());
        assert!(certify(&master, &c, "a\nb", 1).is_err());
        // Elle hazırlanmış, imzası geçerli ama adında terminal kaçış dizisi olan sertifika.
        for bad in ["a\nb", "\u{1b}[2J", "x\u{7f}", "\u{9b}1m"] {
            let msg = signed_message(&card_hash(&c), 1, bad);
            let (vk, sig) = (master.verifying_key().to_bytes(), master.sign_any(&msg[..]).unwrap());
            let len = |b: &[u8]| (b.len() as u32).to_be_bytes();
            let forged = [&MAGIC[..], &[VERSION], &msg[DOMAIN.len()..], &len(&vk), &vk, &len(&sig), &sig].concat();
            assert!(Certificate::parse(&forged).is_err(), "{bad:?}");
        }
        // Ad sınırı: tam MAX_LABEL bayt kabul, bir fazlası (yazarken de okurken de) red.
        let at = certify(&master, &c, &"a".repeat(MAX_LABEL), 1).unwrap();
        Certificate::parse(&at).unwrap().verify(&c).unwrap();
        assert!(certify(&master, &c, &"a".repeat(MAX_LABEL + 1), 1).is_err());
        let mut over = at.clone();
        over[41..43].copy_from_slice(&((MAX_LABEL + 1) as u16).to_be_bytes());
        over.insert(43, b'a');
        assert!(Certificate::parse(&over).is_err());
        assert!(certify(&master, b"not a card", "x", 1).is_err());
    }

    /// Dosya imzası kart sertifikası olarak kullanılamamalı: ana anahtar sahibine "belge" diye
    /// sertifika iletisi imzalatan saldırgan kendi kartını onaylatamaz.
    #[test]
    fn file_signing_cannot_produce_a_certificate() {
        let master = SigningKey::generate().unwrap();
        let msg = signed_message(&card_hash(&card()), 20_000, "Ali");
        assert!(master.sign(&msg[..]).is_err());
        assert!(master.sign(DOMAIN).is_err());
        // Ters yön: sertifikadaki imza ayıklanıp dosya imzası diye doğrulanamaz.
        let cert = certify(&master, &card(), "Ali", 20_000).unwrap();
        let parsed = Certificate::parse(&cert).unwrap();
        let msg = signed_message(&parsed.card_hash, parsed.issued_days, &parsed.label);
        assert!(master.verifying_key().verify_any(&msg[..], &parsed.sig).is_ok());
        assert!(master.verifying_key().verify(&msg[..], &parsed.sig).is_err());
        // Önek tam değilse sıradan dosyadır ve imzası olduğu gibi doğrulanır.
        for file in [&DOMAIN[..DOMAIN.len() - 1], b"", b"x"] {
            let sig = master.sign(file).unwrap();
            master.verifying_key().verify(file, &sig).unwrap();
        }
    }
}
