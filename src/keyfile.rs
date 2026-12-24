//! **Parolasız, anahtarla şifreleme** (dosya düzeyi).
//!
//! Parola yerine rastgele üretilmiş hibrit kuantum sonrası anahtar çifti kullanılır
//! (X25519 + ML-KEM-1024, v3/v4 kartlarda + HQC-256). Şifreleyen yalnızca alıcının **açık** anahtarını bilir; çözmek için
//! **gizli** anahtar dosyası gerekir. Parola tahmini diye bir saldırı yüzeyi yoktur: anahtar 256
//! bit rastgeledir, yapay zekâ destekli tahmin işe yaramaz.
//!
//! Güncel biçim ([`seal_with`]): etiketsiz v4–v7 (tüm kartlar HQC'li ise v5/v7, bir kart v4 ise bağlı
//! v6/v7); `--labeled` ile
//! `"KPQF" || 3 || adet || sarmalar || KSTR(çerçeveler)`. Hepsi gönderen imzası, PADMÉ boyut gizleme ve
//! ucuz alıcı değişikliği ([`rekey`]) içerir; ayrıntı [`crate::frame`]. Aşağıdaki v1/v2 biçimleri hâlâ okunur.
//!
//! Dosya biçimi (tek alıcı, v1): `"KPQF" || 1 || kem_ct || KSTR akışı`.
//! Çok alıcı (v2): `"KPQF" || 2 || adet(u16 BE) || adet × (kem_ct || sarılı_anahtar(48))
//! || KSTR akışı`. Rastgele bir dosya anahtarı her alıcının açık anahtarına ayrı ayrı sarılır;
//! akışın AAD'si başlığın tamamıdır (alıcı listesi değiştirilemez). Akış şifreleme sayesinde boyut
//! sınırsız, bellek sabittir; kesme/ekleme/sıra değişikliği tespit edilir. Başlıkta alıcıyı
//! tanımlayan bilgi (parmak izi vb.) **yoktur**: şifreli dosya kime ait olduğunu sızdırmaz.
//!
//! Anahtar dosyaları:
//! - Açık: `"KPQP" || ver || açık_anahtar`
//! - Gizli: `"KPQS" || ver || gizli_anahtar` (işletim sistemi izinleriyle korunmalı), ya da
//!   isteğe bağlı olarak [`crate::keystore::lock`] ile parolayla kilitlenmiş hâli (`"KKEY"`).
use crate::error::{Error, Result};
use crate::hybrid::{self, HybridKemPublicKey, HybridKemSecretKey, KEM_CIPHERTEXT_LEN, KEM_PUBLIC_LEN, KEM_SECRET_LEN};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

const FILE_MAGIC: &[u8; 4] = b"KPQF";
const PUB_MAGIC: &[u8; 4] = b"KPQP";
const SEC_MAGIC: &[u8; 4] = b"KPQS";
const VERSION: u8 = 1;
const VERSION_MULTI: u8 = 2;
const VERSION_V3: u8 = 3;
/// v4 (alıcılardan biri HQC'siz karta sahipse): etiketsiz, rastgeleden ayırt edilemez. Dosyada yazılmaz; anahtar etiketlerine bağlıdır.
pub const VERSION_V4: u8 = 4;
const V4_AAD: &[u8] = b"kaotik seal v4";
const V4_WRAP: &[u8] = b"kpqf4 wrap";
/// v5: v4 ile aynı kapsül düzeni + kapsüllerden sonra alıcı başına HQC-256 bloğu (üçüncü aile).
pub const VERSION_V5: u8 = 5;
const V5_AAD: &[u8] = b"kaotik seal v5";
const V5_WRAP: &[u8] = b"kpqf5 wrap";
const V5_MASK: &[u8] = b"kpqf5 mask";
const V5_CHECK: &[u8] = b"kpqf5 check";
/// v6 / v7: v4 / v5 ile aynı kapsüller, ardından dosya anahtarının özeti (`commit_of`: `derive_subkey(DEK, "kaotik-file-key-commit-v1", "")`). Gövde
/// akışı v4 / v5 ile aynıdır; özet, dosyanın her alıcıya **aynı** anahtarı (dolayısıyla aynı
/// içeriği) verdiğini garanti eder.
pub const VERSION_V6: u8 = 6;
pub const VERSION_V7: u8 = 7;
const V6_WRAP: &[u8] = b"kpqf6 wrap";
const V7_WRAP: &[u8] = b"kpqf7 wrap";
const V7_MASK: &[u8] = b"kpqf7 mask";
const V7_CHECK: &[u8] = b"kpqf7 check";
const COMMIT_LABEL: &[u8] = b"kaotik-file-key-commit-v1";
pub const COMMIT_LEN: usize = 32;
/// v5/v7 HQC bloğu girdisi: HQC şifreli metni (dolgu bitleri rastgele) + denetim etiketi.
pub const V5_HQC_ENTRY: usize = hybrid::HQC_CT_LEN + 16;
/// Sarılı yük: tür(1) || alıcı sayısı(2) || eşik k(1) || pay x(1) || anahtar ya da pay(32).
const V4_PAYLOAD: usize = 37;
/// Gizli kapsül + sarılı yük + etiket.
pub const V4_STANZA: usize = hybrid::STEALTH_CT_LEN + V4_PAYLOAD + 16;
const KIND_KEY: u8 = 1;
const KIND_SHARE: u8 = 2;
const PART_MAGIC: &[u8; 4] = b"KPRT";
/// Eşikli dosya parçası: etiket(4) || sürüm(1–4; dosya sürümü − 3) || başlık özeti(32) || n(2) || k(1) || x(1) || pay(32).
pub const PART_LEN: usize = 4 + 1 + 32 + 2 + 1 + 1 + 32;
/// Çok alıcılı dosyada üst sınır (her biri bir KEM çözme denemesi: DoS sınırı).
pub const MAX_RECIPIENTS: usize = 1024;
const WRAPPED_LEN: usize = 32 + 16;
const STANZA_LEN: usize = KEM_CIPHERTEXT_LEN + WRAPPED_LEN;

/// Yeni anahtar çifti üretir.
pub fn generate() -> Result<HybridKemSecretKey> {
    HybridKemSecretKey::generate()
}

pub fn public_to_bytes(pk: &HybridKemPublicKey) -> Vec<u8> {
    [&PUB_MAGIC[..], &[VERSION], &pk.to_bytes()].concat()
}

/// Açık anahtar (v1–v4 kart). Son kullanma / iptal denetimi için [`PublicCard`].
pub fn public_from_bytes(b: &[u8]) -> Result<HybridKemPublicKey> {
    if b.len() == PUB_V2_HDR + KEM_PUBLIC_LEN && &b[..4] == PUB_MAGIC && b[4] == KEY_V2 {
        return HybridKemPublicKey::from_bytes(&b[PUB_V2_HDR..]);
    }
    if b.len() == PUB_V3_LEN && &b[..4] == PUB_MAGIC && b[4] == CARD_V3 {
        return card_v3_key(b);
    }
    if b.len() == PUB_V3_LEN && &b[..4] == PUB_MAGIC && b[4] == CARD_V4 {
        return Ok(card_v3_key(b)?.with_commitment());
    }
    if b.len() != 5 + KEM_PUBLIC_LEN || &b[..4] != PUB_MAGIC || b[4] != VERSION {
        return Err(Error::Format("Not a Kaotik public key file".into()));
    }
    HybridKemPublicKey::from_bytes(&b[5..])
}

/// v1 (tohumsuz) gizli anahtar dosyası. Tohumdan üretilmiş anahtarlarda (HQC'li, v2/v3) tohum,
/// HQC bileşeni ve "yalnızca bağlı dosya" kuralı bu biçime sığmaz: onlar için
/// [`KeyMaterial::to_bytes`] kullanın ([`secret_to_bytes_checked`] bunları reddeder).
pub fn secret_to_bytes(sk: &HybridKemSecretKey) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(5 + KEM_SECRET_LEN));
    v.extend_from_slice(SEC_MAGIC);
    v.push(VERSION);
    v.extend_from_slice(&sk.to_bytes());
    v
}

/// [`secret_to_bytes`], ama v1 biçimine sığmayan (HQC'li ya da yalnızca bağlı dosya açan) anahtarı
/// sessizce zayıflatmak yerine hata verir.
pub fn secret_to_bytes_checked(sk: &HybridKemSecretKey) -> Result<Zeroizing<Vec<u8>>> {
    if sk.has_hqc() || sk.requires_commitment() {
        return Err(Error::Format("This key needs its seed (KeyMaterial::to_bytes); the v1 key format would drop it".into()));
    }
    Ok(secret_to_bytes(sk))
}

/// Gizli anahtar dosyasını okur. Dosya parolayla kilitliyse (`KKEY`) `password` gerekir.
pub fn secret_from_bytes(b: &[u8], password: Option<&str>) -> Result<HybridKemSecretKey> {
    if b.len() >= 4 && &b[..4] == b"KKEY" {
        let pw = password.ok_or_else(|| Error::Password("Secret key is password-protected".into()))?;
        let inner = crate::keystore::unlock(pw, b)?;
        return secret_from_bytes(&inner, None);
    }
    if b.len() == SEC_V2_LEN && &b[..4] == SEC_MAGIC && (b[4] == KEY_V2 || b[4] == KEY_V3) {
        return KeyMaterial::from_bytes(b, None).map(KeyMaterial::into_kem);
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

// ───────────────────────── v2/v3 anahtarlar: tohum, son kullanma, iptal ─────────────────────────

const KEY_V2: u8 = 2;
/// v3 gizli anahtar: v2 ile aynı düzen; yalnızca dosya anahtarına bağlı (v6/v7) dosyaları açar.
const KEY_V3: u8 = 3;
/// Kâğıt yedekte son kullanma alanının üst biti: v3 anahtar (gün numarası 2³¹'e ulaşmaz).
const PAPER_COMMITTED: u32 = 1 << 31;
const SEC_V2_LEN: usize = 5 + 32 + 4;
const PUB_V2_HDR: usize = 5 + 4 + 32;
/// v3 kart: v2 + HQC-256 açık anahtarı (üçüncü aile).
const CARD_V3: u8 = 3;
/// v4 kart: v3 ile aynı düzen; v3 anahtarın kartı (eski sürümler okuyamaz, dolayısıyla bu alıcıya
/// bağlı olmayan biçimde dosya yazamaz).
const CARD_V4: u8 = 4;
pub const PUB_V3_LEN: usize = PUB_V2_HDR + KEM_PUBLIC_LEN + hybrid::HQC_PUBLIC_LEN;

fn card_v3_key(b: &[u8]) -> Result<HybridKemPublicKey> {
    let (hy, q) = b[PUB_V2_HDR..].split_at(KEM_PUBLIC_LEN);
    HybridKemPublicKey::from_bytes(hy)?.with_hqc(q)
}
const REV_MAGIC: &[u8; 4] = b"KREV";
const SECONDS_PER_DAY: u64 = 86_400;

/// Bugünün UNIX gün numarası.
pub fn today_days() -> u32 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    u32::try_from(secs / SECONDS_PER_DAY).unwrap_or(u32::MAX)
}

/// Gizli anahtar malzemesi. v2: 32 baytlık ana tohum (kâğıda 27 kelime) + son kullanma günü;
/// açık kart ve iptal sertifikası tohumdan **yeniden üretilebilir**. v1: ham anahtar.
pub struct KeyMaterial {
    kem: HybridKemSecretKey,
    seed: Option<Zeroizing<[u8; 32]>>,
    expires_days: u32,
    /// v3: yalnızca dosya anahtarına bağlı dosyalar (v6/v7).
    committed: bool,
}

fn revocation_secret(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(b"kaotik-revocation-v1"), seed);
    let mut r = Zeroizing::new([0u8; 32]);
    hk.expand(b"revocation secret", &mut *r).expect("32 <= 255*64");
    r
}

fn revocation_hash(r: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(b"kaotik-revocation-hash-v1").chain_update(r).finalize().into()
}

impl KeyMaterial {
    /// Yeni (v3) anahtar: yalnızca dosya anahtarına bağlı dosyaları açar. `expires_days`: UNIX gün
    /// numarası, 0 = süresiz (2³¹'den küçük olmalı).
    pub fn generate(expires_days: u32) -> Result<Self> {
        if expires_days >= PAPER_COMMITTED {
            return Err(Error::Format("Expiry date is too far in the future".into()));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::crypto::random_bytes(&mut *seed)?;
        Ok(Self::from_seed_committed(seed, expires_days))
    }

    /// v2 anahtar (eski biçimdeki dosyaları da açar).
    pub fn from_seed(seed: Zeroizing<[u8; 32]>, expires_days: u32) -> Self {
        Self { kem: HybridKemSecretKey::from_master_seed(&seed), seed: Some(seed), expires_days, committed: false }
    }

    /// v3 anahtar: [`from_seed`](Self::from_seed) ile aynı anahtarlar, yalnızca bağlı dosyalar.
    pub fn from_seed_committed(seed: Zeroizing<[u8; 32]>, expires_days: u32) -> Self {
        let kem = HybridKemSecretKey::from_master_seed(&seed).with_commitment();
        Self { kem, seed: Some(seed), expires_days, committed: true }
    }

    /// Kâğıt yedek yükünden (tohum || son kullanma; üst bit v3 anahtarı belirtir).
    pub fn from_paper(p: &[u8; crate::paper::PAYLOAD_LEN]) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&p[..32]);
        let e = u32::from_be_bytes([p[32], p[33], p[34], p[35]]);
        if e & PAPER_COMMITTED != 0 {
            Self::from_seed_committed(seed, e & !PAPER_COMMITTED)
        } else {
            Self::from_seed(seed, e)
        }
    }

    /// v3 anahtar mı (yalnızca dosya anahtarına bağlı dosyalar)?
    pub fn requires_commitment(&self) -> bool {
        self.committed
    }

    pub fn kem(&self) -> &HybridKemSecretKey {
        &self.kem
    }

    pub fn into_kem(self) -> HybridKemSecretKey {
        self.kem
    }

    pub fn expires_days(&self) -> u32 {
        self.expires_days
    }

    /// Gizli anahtar dosyası (v2: `"KPQS" || 2 || tohum || son_kullanma`, v1: ham).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match &self.seed {
            None => secret_to_bytes(&self.kem),
            Some(seed) => {
                let mut v = Zeroizing::new(Vec::with_capacity(SEC_V2_LEN));
                v.extend_from_slice(SEC_MAGIC);
                v.push(if self.committed { KEY_V3 } else { KEY_V2 });
                v.extend_from_slice(&seed[..]);
                v.extend_from_slice(&self.expires_days.to_be_bytes());
                v
            }
        }
    }

    /// Kilitliyse (`KKEY`) `password` gerekir.
    pub fn from_bytes(b: &[u8], password: Option<&str>) -> Result<Self> {
        if b.len() >= 4 && &b[..4] == b"KKEY" {
            let pw = password.ok_or_else(|| Error::Password("Secret key is password-protected".into()))?;
            let inner = crate::keystore::unlock(pw, b)?;
            return Self::from_bytes(&inner, None);
        }
        if b.len() == SEC_V2_LEN && &b[..4] == SEC_MAGIC && (b[4] == KEY_V2 || b[4] == KEY_V3) {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&b[5..37]);
            let e = u32::from_be_bytes([b[37], b[38], b[39], b[40]]);
            if b[4] == KEY_V3 {
                if e >= PAPER_COMMITTED {
                    return Err(Error::Format("Invalid secret key".into()));
                }
                return Ok(Self::from_seed_committed(seed, e));
            }
            return Ok(Self::from_seed(seed, e));
        }
        Ok(Self { kem: secret_from_bytes(b, None)?, seed: None, expires_days: 0, committed: false })
    }

    /// Açık anahtar kartı. v3: `"KPQP" || 3 || son_kullanma(u32 BE) || iptal_özeti(32) ||
    /// hibrit_açık_anahtar || hqc_açık_anahtar`; v3 anahtarın kartı aynı düzende, sürüm 4.
    /// Tohumsuz (v1) anahtarlar v1 kart verir.
    pub fn public_card(&self) -> Vec<u8> {
        let pk = self.kem.public_key();
        match &self.seed {
            None => public_to_bytes(&pk),
            Some(seed) => {
                let mut v = Vec::with_capacity(PUB_V3_LEN);
                v.extend_from_slice(PUB_MAGIC);
                v.push(if self.committed { CARD_V4 } else { CARD_V3 });
                v.extend_from_slice(&self.expires_days.to_be_bytes());
                v.extend_from_slice(&revocation_hash(&revocation_secret(seed)[..]));
                v.extend_from_slice(&pk.to_bytes());
                v.extend_from_slice(pk.hqc_bytes().expect("seeded keys have HQC"));
                v
            }
        }
    }

    /// İptal sertifikası (`"KREV" || 1 || r`). Yayınlandığında bu anahtara şifreleme durur.
    /// Önceden üretip güvenli yerde saklamak önerilir (anahtar kaybolursa da iptal edebilmek için).
    pub fn revocation(&self) -> Result<Vec<u8>> {
        let seed = self.seed.as_ref().ok_or_else(|| Error::Format("Old (v1) keys cannot be revoked; make a new key".into()))?;
        Ok([&REV_MAGIC[..], &[1], &revocation_secret(seed)[..]].concat())
    }

    /// Kâğıt yedek yükü (tohum || son kullanma).
    pub fn paper_payload(&self) -> Result<Zeroizing<[u8; crate::paper::PAYLOAD_LEN]>> {
        let seed = self.seed.as_ref().ok_or_else(|| Error::Format("Old (v1) keys have no seed; make a new key".into()))?;
        let mut p = Zeroizing::new([0u8; crate::paper::PAYLOAD_LEN]);
        p[..32].copy_from_slice(&seed[..]);
        let e = if self.committed { self.expires_days | PAPER_COMMITTED } else { self.expires_days };
        p[32..].copy_from_slice(&e.to_be_bytes());
        Ok(p)
    }
}

/// Açık anahtar kartı (v1–v4).
pub struct PublicCard {
    pub pk: HybridKemPublicKey,
    /// UNIX gün numarası; 0 = süresiz.
    pub expires_days: u32,
    rev_hash: Option<[u8; 32]>,
    raw: Vec<u8>,
}

impl PublicCard {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let v2 = b.len() == PUB_V2_HDR + KEM_PUBLIC_LEN && b[4] == KEY_V2;
        let v3 = b.len() == PUB_V3_LEN && (b[4] == CARD_V3 || b[4] == CARD_V4);
        if (v2 || v3) && &b[..4] == PUB_MAGIC {
            let mut rh = [0u8; 32];
            rh.copy_from_slice(&b[9..41]);
            let pk = match (v3, b[4] == CARD_V4) {
                (true, true) => card_v3_key(b)?.with_commitment(),
                (true, false) => card_v3_key(b)?,
                _ => HybridKemPublicKey::from_bytes(&b[PUB_V2_HDR..])?,
            };
            return Ok(Self {
                pk,
                expires_days: u32::from_be_bytes([b[5], b[6], b[7], b[8]]),
                rev_hash: Some(rh),
                raw: b.to_vec(),
            });
        }
        Ok(Self { pk: public_from_bytes(b)?, expires_days: 0, rev_hash: None, raw: b.to_vec() })
    }

    /// v2–v4'te parmak izi **kartın tamamını** (son kullanma ve iptal özeti dahil) kapsar: süresi
    /// silinmiş ya da iptal özeti değiştirilmiş bir kart farklı parmak izi verir.
    pub fn fingerprint(&self) -> String {
        if self.rev_hash.is_none() {
            return fingerprint(&self.pk);
        }
        let d = Sha256::new().chain_update(b"kaotik-card-fingerprint-v2").chain_update(&self.raw).finalize();
        d[..16].chunks(2).map(|c| format!("{:02X}{:02X}", c[0], c[1])).collect::<Vec<_>>().join("-")
    }

    pub fn is_expired(&self, today: u32) -> bool {
        self.expires_days != 0 && today >= self.expires_days
    }

    /// Sertifika bu kartı iptal ediyor mu?
    pub fn is_revoked_by(&self, cert: &[u8]) -> bool {
        match &self.rev_hash {
            Some(h) if cert.len() == 37 && &cert[..4] == REV_MAGIC && cert[4] == 1 => {
                bool::from(subtle::ConstantTimeEq::ct_eq(&revocation_hash(&cert[5..])[..], &h[..]))
            }
            _ => false,
        }
    }

    /// Şifrelemeden önce: süresi dolmuşsa ya da verilen sertifikalardan biri iptal ediyorsa hata.
    pub fn check_usable(&self, today: u32, revocations: &[Vec<u8>]) -> Result<()> {
        if revocations.iter().any(|c| self.is_revoked_by(c)) {
            return Err(Error::Format(format!("Key {} is REVOKED; do not encrypt to it", self.fingerprint())));
        }
        if self.is_expired(today) {
            return Err(Error::Format(format!("Key {} has expired; ask the owner for a new key", self.fingerprint())));
        }
        Ok(())
    }
}

fn header() -> [u8; 5] {
    let mut h = [0u8; 5];
    h[..4].copy_from_slice(FILE_MAGIC);
    h[4] = VERSION;
    h
}

/// Akışı alıcının açık anahtarına şifreler. Parola yok, boyut sınırı yok. v4 karta (yalnızca bağlı
/// dosyalar) v6/v7 yazılır, diğerlerine v1.
pub fn seal<R: Read, W: Write>(recipient: &HybridKemPublicKey, r: R, mut w: W) -> Result<()> {
    if recipient.requires_commitment() {
        return seal_with(std::slice::from_ref(recipient), SealOptions::default(), r, w);
    }
    let hdr = header();
    w.write_all(&hdr)?;
    crate::stream::seal_stream_to(recipient, &hdr, r, w)
}

const SHARE_MAGIC: &[u8; 4] = b"KSHR";
const SHARE_VERSION: u8 = 1;
const SHARE_HDR: usize = 4 + 1 + 1 + 1 + 16 + 32;
/// Paylaşılan değer = gizli anahtar || sağlama(16). Sağlama da polinomun içindedir (SLIP-39 fikri):
/// k−1 pay onu da göstermez; birleştirmede tüm baytların (açık anahtara yansımayan ML-KEM `z`
/// dahil) doğruluğu denetlenir.
const SHARE_CHECK_LEN: usize = 16;
const SHARE_BODY: usize = 5 + KEM_SECRET_LEN + SHARE_CHECK_LEN;

fn share_check(secret: &[u8]) -> [u8; SHARE_CHECK_LEN] {
    let mut h = Sha256::new();
    h.update(b"kaotik-share-check-v1");
    h.update(secret);
    let d = h.finalize();
    let mut c = [0u8; SHARE_CHECK_LEN];
    c.copy_from_slice(&d[..SHARE_CHECK_LEN]);
    c
}

/// Paylarda saklanan açık anahtar özeti: birleşen anahtarın doğruluğu bununla denetlenir. Açık
/// anahtar zaten herkese açık olduğundan paylar sır hakkında ek bilgi taşımaz.
fn share_pk_hash(pk: &HybridKemPublicKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kaotik-share-pk-v1");
    h.update(pk.to_bytes());
    h.finalize().into()
}

/// Gizli anahtarı Shamir ile `n` paya böler; herhangi `k` pay anahtarı geri kurar, `k−1` pay
/// hiçbir şey söylemez. Pay dosyası: `"KSHR" || 1 || k || x || takım_no(16) || pk_özeti(32) || y`.
/// Yalnızca v1 (tohumsuz) anahtar: tohumdan üretilmiş anahtar için [`split_key`].
pub fn split_secret(sk: &HybridKemSecretKey, k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    split_bytes(secret_to_bytes_checked(sk)?, &sk.public_key(), k, n)
}

/// [`split_secret`], v2/v3 anahtar için (tohum ve son kullanma da paylara girer).
pub fn split_key(km: &KeyMaterial, k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    split_bytes(km.to_bytes(), &km.kem().public_key(), k, n)
}

fn split_bytes(raw: Zeroizing<Vec<u8>>, pk: &HybridKemPublicKey, k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    // Sağlama yeni, yeterli kapasiteli bir tampona eklenir: `extend` yeniden ayırıp sırrın eski
    // kopyasını silinmemiş bellekte bırakmasın.
    let check = share_check(&raw);
    let mut secret = Zeroizing::new(Vec::with_capacity(raw.len() + check.len()));
    secret.extend_from_slice(&raw);
    secret.extend_from_slice(&check);
    let mut set_id = [0u8; 16];
    crate::crypto::random_bytes(&mut set_id)?;
    let pk_hash = share_pk_hash(pk);
    Ok(crate::shamir::split(&secret, k, n)?
        .into_iter()
        .map(|(x, y)| {
            let mut v = Zeroizing::new(Vec::with_capacity(SHARE_HDR + y.len()));
            v.extend_from_slice(SHARE_MAGIC);
            v.extend_from_slice(&[SHARE_VERSION, k, x]);
            v.extend_from_slice(&set_id);
            v.extend_from_slice(&pk_hash);
            v.extend_from_slice(&y);
            v
        })
        .collect())
}

/// Paylardan gizli anahtarı kurar. Paylar aynı takımdan olmalı; en az eşik kadar farklı pay
/// gerekir. Sonuç, paylarda kayıtlı açık anahtar özetiyle denetlenir (bozuk/sahte pay reddedilir).
pub fn combine_shares(shares: &[&[u8]]) -> Result<HybridKemSecretKey> {
    combine_key(shares).map(KeyMaterial::into_kem)
}

/// [`combine_shares`]; v2/v3 anahtarda tohum ve son kullanma da geri gelir.
pub fn combine_key(shares: &[&[u8]]) -> Result<KeyMaterial> {
    let bad = |m: &str| Error::Format(format!("Key shares: {m}"));
    let first = shares.first().ok_or_else(|| bad("no shares given"))?;
    let valid = |b: &[u8]| {
        (b.len() == SHARE_HDR + SHARE_BODY || b.len() == SHARE_HDR + SEC_V2_LEN + SHARE_CHECK_LEN)
            && &b[..4] == SHARE_MAGIC
            && b[4] == SHARE_VERSION
    };
    if !valid(first) {
        return Err(bad("not a Kaotik key share"));
    }
    let k = first[5] as usize;
    let mut picked: Vec<(u8, &[u8])> = Vec::with_capacity(k);
    for b in shares {
        if !valid(b) || b.len() != first.len() {
            return Err(bad("not a Kaotik key share"));
        }
        if b[5] != first[5] || b[7..SHARE_HDR] != first[7..SHARE_HDR] {
            return Err(bad("shares belong to different keys or splits"));
        }
        if picked.len() < k && !picked.iter().any(|(x, _)| *x == b[6]) {
            picked.push((b[6], &b[SHARE_HDR..]));
        }
    }
    if picked.len() < k {
        return Err(bad(&format!("need {k} different shares, got {}", picked.len())));
    }
    let joined = crate::shamir::combine(&picked)?;
    let (secret, check) = joined.split_at(joined.len() - SHARE_CHECK_LEN);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&share_check(secret)[..], check)) {
        return Err(bad("shares are corrupted or forged"));
    }
    let km = KeyMaterial::from_bytes(secret, None).map_err(|_| bad("shares are corrupted"))?;
    if share_pk_hash(&km.kem().public_key())[..] != first[23..SHARE_HDR] {
        return Err(bad("shares are corrupted or forged"));
    }
    Ok(km)
}

/// Gönderim seçenekleri.
#[derive(Default)]
pub struct SealOptions<'a> {
    /// Gönderen imzası (üç aile: Ed25519 + ML-DSA-87 + SLH-DSA). Alıcı listesine bağlanır.
    pub signer: Option<&'a crate::signfile::SigningKey>,
    /// Şifreli üst bilgi (ör. klasör arşivi işareti).
    pub meta: Option<Vec<u8>>,
    /// PADMÉ boyut gizleme.
    pub pad: bool,
    /// Eşik: dosya ancak bu kadar alıcı **birlikte** açabilir (2 ≤ k ≤ alıcı sayısı).
    pub threshold: Option<u8>,
    /// Eski etiketli v3 biçimini yaz (yalnızca uyumluluk için).
    pub labeled: bool,
    /// PADMÉ yerine boyut sınıfı.
    pub size_class: Option<crate::frame::SizeClass>,
}

/// Şifre çözme sonucu bilgisi.
pub struct OpenInfo {
    pub version: u8,
    pub recipients: usize,
    /// İmza geçerliyse imzacı (imza burada **doğrulanmıştır**; kim olduğu parmak iziyle karşılaştırılmalı).
    pub signer: Option<crate::signfile::VerifyingKey>,
    /// İmzalıysa: açan anahtar, imzacının şifrelediği alıcılar arasında mı? `false` → dosya
    /// imzacıdan başka biri tarafından yeniden şifrelenip iletilmiş (ya da `rekey` yapılmış).
    pub signed_for_me: Option<bool>,
    pub meta: Option<Vec<u8>>,
    pub data_len: u64,
    /// Eşikli (k-of-n) dosyada k.
    pub threshold: Option<u8>,
}

const V3_AAD: &[u8] = b"KPQF\x03";

fn wrap_for(pk: &HybridKemPublicKey, dek: &[u8; 32], label: &[u8], out: &mut Vec<u8>) -> Result<()> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    let (ct, ss) = pk.encapsulate()?;
    let wrap = hybrid::derive_subkey(&ss[..], label, &ct);
    let mut wrapped = *dek;
    // Sarma anahtarı her kapsülleme için yenidir: sabit nonce güvenlidir.
    let tag = chacha20poly1305::XChaCha20Poly1305::new((&*wrap).into())
        .encrypt_inout_detached(&chacha20poly1305::XNonce::default(), &ct, (&mut wrapped[..]).into())
        .map_err(|_| Error::Crypto("Encryption failed".into()))?;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&tag);
    Ok(())
}

fn unwrap_any(sk: &HybridKemSecretKey, stanzas: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    let bad = || Error::Crypto("Decryption failed".into());
    for st in stanzas.as_chunks::<STANZA_LEN>().0 {
        let (ct, rest) = st.split_at(KEM_CIPHERTEXT_LEN);
        let (wrapped, tag) = rest.split_at(32);
        // Yanlış alıcıda ML-KEM örtük ret: rastgele sır → sarmayı açamaz → sonraki. Reddedilen
        // kapsül (ör. düşük mertebeli X25519 noktası) da yalnızca o sarmayı geçersiz kılar.
        let Ok(ss) = sk.decapsulate(ct) else { continue };
        let wrap = hybrid::derive_subkey(&ss[..], label, ct);
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(wrapped);
        let tag = <&chacha20poly1305::Tag>::try_from(tag).map_err(|_| bad())?;
        if chacha20poly1305::XChaCha20Poly1305::new((&*wrap).into())
            .decrypt_inout_detached(&chacha20poly1305::XNonce::default(), ct, (&mut k[..]).into(), tag)
            .is_ok()
        {
            return Ok(k);
        }
    }
    Err(bad())
}

fn check_count(n: usize) -> Result<()> {
    match n {
        0 => Err(Error::Format("At least one recipient is required".into())),
        n if n > MAX_RECIPIENTS => Err(Error::Format("Too many recipients".into())),
        _ => Ok(()),
    }
}

fn v3_header(recipients: &[HybridKemPublicKey], dek: &[u8; 32]) -> Result<Vec<u8>> {
    check_count(recipients.len())?;
    let mut hdr = Vec::with_capacity(7 + recipients.len() * STANZA_LEN);
    hdr.extend_from_slice(FILE_MAGIC);
    hdr.push(VERSION_V3);
    hdr.extend_from_slice(&(recipients.len() as u16).to_be_bytes());
    for pk in recipients {
        wrap_for(pk, dek, b"kpqf3 wrap", &mut hdr)?;
    }
    Ok(hdr)
}

struct V4Payload {
    kind: u8,
    count: usize,
    k: u8,
    x: u8,
    key: Zeroizing<[u8; 32]>,
    /// Dosya sürümü (4–7): kapsülün sarma etiketinden.
    version: u8,
    /// v5/v7 kapsülü: hibrit sır (maske HQC bloğundan sonra kaldırılır).
    v5: Option<Zeroizing<[u8; 32]>>,
}

/// HQC bloğu var mı (v5, v7)?
fn has_hqc_block(version: u8) -> bool {
    version == VERSION_V5 || version == VERSION_V7
}

/// Başlık sonunda dosya anahtarının özeti var mı (v6, v7)?
fn is_committed(version: u8) -> bool {
    version >= VERSION_V6
}

fn wrap_label(version: u8) -> &'static [u8] {
    match version {
        VERSION_V4 => V4_WRAP,
        VERSION_V5 => V5_WRAP,
        VERSION_V6 => V6_WRAP,
        _ => V7_WRAP,
    }
}

/// HQC maskesi ve denetim etiketi (v5 / v7).
fn hqc_labels(version: u8) -> (&'static [u8], &'static [u8]) {
    if version == VERSION_V7 {
        (V7_MASK, V7_CHECK)
    } else {
        (V5_MASK, V5_CHECK)
    }
}

/// Dosya anahtarının özeti (v6/v7): başlıkta durur. Çakışmaya dayanıklı olduğu için gönderen iki
/// alıcıya farklı anahtar (dolayısıyla farklı içerik) veremez; eşikli dosyada tutarsız paylar da
/// yakalanır.
fn commit_of(dek: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hybrid::derive_subkey(&dek[..], COMMIT_LABEL, b"")
}

/// Hangi biçim yazılır: HQC'li mi (tüm kartlar v3/v4), bağlı mı (bir kart v4)?
fn write_version(hqc: bool, committed: bool) -> u8 {
    match (hqc, committed) {
        (false, false) => VERSION_V4,
        (true, false) => VERSION_V5,
        (false, true) => VERSION_V6,
        (true, true) => VERSION_V7,
    }
}

/// v4/v6 kapsülü; v5/v7'de ayrıca yükteki anahtar üç aileli sırla maskelenir, HQC şifreli metni
/// ve kapsülün tamamına bağlı denetim etiketi `hqc`'ye eklenir.
fn v4_stanza(
    pk: &HybridKemPublicKey,
    payload: &[u8; V4_PAYLOAD],
    out: &mut Vec<u8>,
    hqc: Option<&mut Vec<u8>>,
    version: u8,
) -> Result<()> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    let mut buf = Zeroizing::new(*payload);
    let (ct, wrap, ss3) = match hqc {
        None => {
            let (ct, ss) = pk.encapsulate_stealth()?;
            let wrap = hybrid::derive_subkey(&ss[..], wrap_label(version), &ct);
            (ct, wrap, None)
        }
        Some(block) => {
            let (mut ct, ss_h, ss3) = pk.encapsulate_stealth3()?;
            let ct_q = ct.split_off(hybrid::STEALTH_CT_LEN);
            let mask = hybrid::derive_subkey(&ss3[..], hqc_labels(version).0, &ct);
            for (b, m) in buf[5..].iter_mut().zip(mask.iter()) {
                *b ^= m;
            }
            let wrap = hybrid::derive_subkey(&ss_h[..], wrap_label(version), &ct);
            (ct, wrap, Some((ss3, ct_q, block)))
        }
    };
    // Sarma anahtarı her kapsülleme için yenidir: sabit nonce güvenlidir.
    let tag = chacha20poly1305::XChaCha20Poly1305::new((&*wrap).into())
        .encrypt_inout_detached(&chacha20poly1305::XNonce::default(), &ct, (&mut buf[..]).into())
        .map_err(|_| Error::Crypto("Encryption failed".into()))?;
    let start = out.len();
    out.extend_from_slice(&ct);
    out.extend_from_slice(&buf[..]);
    out.extend_from_slice(&tag);
    if let Some((ss3, ct_q, block)) = ss3 {
        block.extend_from_slice(&ct_q);
        block.extend_from_slice(&v5_check(&ss3, &out[start..], &ct_q, hqc_labels(version).1)?);
    }
    Ok(())
}

/// v5/v7 denetim etiketi: üç aileli sırdan türeyen anahtarla, kapsül + HQC şifreli metni üzerinde MAC.
fn v5_check(ss3: &[u8; 32], stanza: &[u8], ct_q: &[u8], label: &[u8]) -> Result<[u8; 16]> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    let k = hybrid::derive_subkey(&ss3[..], label, &stanza[..hybrid::STEALTH_CT_LEN]);
    let aad = [stanza, ct_q].concat();
    let tag = chacha20poly1305::XChaCha20Poly1305::new((&*k).into())
        .encrypt_inout_detached(&chacha20poly1305::XNonce::default(), &aad, (&mut [][..]).into())
        .map_err(|_| Error::Crypto("Encryption failed".into()))?;
    Ok(tag.into())
}

/// Kapsülü dener: tek hibrit çözmeyle dört sarma etiketi (v4–v7) sınanır. v5/v7'de anahtar alanı
/// hâlâ maskelidir ve `v5` hibrit sırrı taşır (HQC bloğu okununca açılır).
fn v4_try(sk: &HybridKemSecretKey, st: &[u8]) -> Option<V4Payload> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    let (ct, rest) = st.split_at(hybrid::STEALTH_CT_LEN);
    let (body, tag) = rest.split_at(V4_PAYLOAD);
    let ss = sk.decapsulate_stealth(ct).ok()?;
    let tag = <&chacha20poly1305::Tag>::try_from(tag).ok()?;
    let mut p = Zeroizing::new([0u8; V4_PAYLOAD]);
    let version = [VERSION_V4, VERSION_V5, VERSION_V6, VERSION_V7].into_iter().find(|&v| {
        let wrap = hybrid::derive_subkey(&ss[..], wrap_label(v), ct);
        p.copy_from_slice(body);
        chacha20poly1305::XChaCha20Poly1305::new((&*wrap).into())
            .decrypt_inout_detached(&chacha20poly1305::XNonce::default(), ct, (&mut p[..]).into(), tag)
            .is_ok()
    })?;
    let v5 = has_hqc_block(version).then(|| ss.clone());
    let count = u16::from_be_bytes([p[1], p[2]]) as usize;
    let ok = match p[0] {
        KIND_KEY => p[3] == 0 && p[4] == 0,
        KIND_SHARE => p[3] >= 2 && (p[3] as usize) <= count && p[4] != 0,
        _ => false,
    };
    if !ok || !(1..=MAX_RECIPIENTS).contains(&count) {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&p[5..]);
    Some(V4Payload { kind: p[0], count, k: p[3], x: p[4], key, version, v5 })
}

/// v5/v7: eşleşen kapsülün HQC girdisiyle anahtar alanının maskesini kaldırır.
fn v5_unmask(sk: &HybridKemSecretKey, p: &mut V4Payload, stanza: &[u8], entry: &[u8]) -> Result<()> {
    let bad = || Error::Crypto("Decryption failed (not for these keys, or not a Kaotik file)".into());
    let ss_h = p.v5.take().ok_or_else(bad)?;
    let (mask_label, check_label) = hqc_labels(p.version);
    let (ct_h, ct_q) = (&stanza[..hybrid::STEALTH_CT_LEN], &entry[..hybrid::HQC_CT_LEN]);
    let ss3 = sk.decapsulate_hqc3(&ss_h, ct_h, ct_q)?;
    let want = v5_check(&ss3, stanza, ct_q, check_label)?;
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&want[..], &entry[hybrid::HQC_CT_LEN..])) {
        return Err(bad());
    }
    let mask = hybrid::derive_subkey(&ss3[..], mask_label, ct_h);
    for (b, m) in p.key.iter_mut().zip(mask.iter()) {
        *b ^= m;
    }
    Ok(())
}

/// v4–v7 başlığı: alıcı başına bir gizli kapsül (v5/v7: ardından HQC bloğu; v6/v7: ardından dosya
/// anahtarının özeti). Eşikli dosyada her alıcının yükü kendi Shamir payıdır.
fn v4_header(recipients: &[HybridKemPublicKey], dek: &[u8; 32], threshold: Option<u8>, version: u8) -> Result<Vec<u8>> {
    check_count(recipients.len())?;
    let v5 = has_hqc_block(version);
    if v5 && !recipients.iter().all(HybridKemPublicKey::has_hqc) {
        return Err(Error::Format("Every recipient needs a v3 or v4 key card (with HQC) for a v5/v7 file".into()));
    }
    let n = recipients.len();
    let shares = match threshold {
        None => None,
        Some(k) if k >= 2 && (k as usize) <= n && n <= 255 => Some(crate::shamir::split(dek, k, n as u8)?),
        Some(_) => return Err(Error::Format("Threshold must be between 2 and the number of recipients (max 255)".into())),
    };
    let mut hdr = Vec::with_capacity(n * V4_STANZA);
    let mut block = Vec::with_capacity(if v5 { n * V5_HQC_ENTRY } else { 0 });
    for (i, pk) in recipients.iter().enumerate() {
        let mut p = Zeroizing::new([0u8; V4_PAYLOAD]);
        p[1..3].copy_from_slice(&(n as u16).to_be_bytes());
        match (&shares, threshold) {
            (Some(sh), Some(k)) => {
                p[0] = KIND_SHARE;
                p[3] = k;
                p[4] = sh[i].0;
                p[5..].copy_from_slice(&sh[i].1);
            }
            _ => {
                p[0] = KIND_KEY;
                p[5..].copy_from_slice(dek);
            }
        }
        loop {
            let start = hdr.len();
            let bstart = block.len();
            v4_stanza(pk, &p, &mut hdr, v5.then_some(&mut block), version)?;
            if !must_reroll(start, &hdr) {
                break;
            }
            hdr.truncate(start);
            block.truncate(bstart);
        }
    }
    hdr.extend_from_slice(&block);
    if is_committed(version) {
        hdr.extend_from_slice(&commit_of(dek)[..]);
    }
    Ok(hdr)
}

fn v4_header_hash(header: &[u8], version: u8) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(match version {
        VERSION_V4 => &b"kaotik-v4-header"[..],
        VERSION_V5 => &b"kaotik-v5-header"[..],
        VERSION_V6 => &b"kaotik-v6-header"[..],
        _ => &b"kaotik-v7-header"[..],
    });
    h.update(header);
    h.finalize().into()
}

struct Part {
    /// Parçanın geldiği dosyanın sürümü (4–7).
    version: u8,
    hash: [u8; 32],
    n: usize,
    k: u8,
    x: u8,
    share: Zeroizing<[u8; 32]>,
}

fn parse_part(b: &[u8]) -> Result<Part> {
    if b.len() != PART_LEN || &b[..4] != PART_MAGIC || !(1..=4).contains(&b[4]) {
        return Err(Error::Format("Not a Kaotik threshold part".into()));
    }
    // Yazıcının kuralları: 2 ≤ k ≤ n ≤ 255, 1 ≤ x ≤ n. Dışındaki değerler (ör. n = 65535 ile
    // gereksiz büyük okuma) baştan reddedilir.
    let (n, k, x) = (u16::from_be_bytes([b[37], b[38]]) as usize, b[39], b[40]);
    if !(2..=255).contains(&n) || k < 2 || usize::from(k) > n || x == 0 || usize::from(x) > n {
        return Err(Error::Format("Not a Kaotik threshold part".into()));
    }
    let mut share = Zeroizing::new([0u8; 32]);
    share.copy_from_slice(&b[41..]);
    Ok(Part { version: b[4] + 3, hash: b[5..37].try_into().expect("32"), n, k, x, share })
}

/// Dosya hiçbir zaman bilinen bir Kaotik etiketiyle başlamasın (okuyucu karıştırmasın): yalnızca
/// ilk kapsül dosyanın başıdır; o bir etiketle başlarsa yeniden üretilir.
fn must_reroll(start: usize, hdr: &[u8]) -> bool {
    start == 0 && crate::format::starts_with_known_magic(hdr)
}

fn unbound_refused() -> Error {
    Error::Format(
        "This file is in an older format that does not bind its content to one file key; \
         this key (v3, card v4) opens only bound (v6/v7) files"
            .into(),
    )
}

/// v4–v7 başlığını okur: verilen anahtarlarla kapsülleri dener, parçaları (eşikli dosyalar için)
/// ekler. Dönüş: (dosya anahtarı, alıcı sayısı, eşik, sürüm).
#[allow(clippy::type_complexity)]
fn read_v4<R: Read>(
    keys: &[&HybridKemSecretKey],
    parts: &[&[u8]],
    r: &mut R,
) -> Result<(Zeroizing<[u8; 32]>, usize, Option<u8>, u8)> {
    let bad = || Error::Crypto("Decryption failed (not for these keys, or not a Kaotik file)".into());
    let parts: Vec<Part> = parts.iter().map(|p| parse_part(p)).collect::<Result<_>>()?;
    let mut n_known: Option<usize> = parts.first().map(|p| p.n);
    let mut suite: Option<u8> = parts.first().map(|p| p.version);
    if parts.iter().any(|p| Some(p.version) != suite) {
        return Err(Error::Format("A part belongs to a different file".into()));
    }
    let mut matched = vec![false; keys.len()];
    let mut found: Vec<V4Payload> = Vec::new();
    let mut at: Vec<(usize, usize)> = Vec::new();
    let mut header = Vec::new();
    let mut st = vec![0u8; V4_STANZA];
    let mut i = 0usize;
    while i < n_known.unwrap_or(MAX_RECIPIENTS) {
        r.read_exact(&mut st).map_err(|_| bad())?;
        for (j, sk) in keys.iter().enumerate() {
            if matched[j] {
                continue;
            }
            if let Some(p) = v4_try(sk, &st) {
                if p.count <= i || n_known.is_some_and(|n| n != p.count) || suite.is_some_and(|v| v != p.version) {
                    return Err(bad());
                }
                n_known = Some(p.count);
                suite = Some(p.version);
                matched[j] = true;
                found.push(p);
                at.push((i, j));
            }
        }
        header.extend_from_slice(&st);
        i += 1;
    }
    let n = n_known.ok_or_else(bad)?;
    let version = suite.unwrap_or(VERSION_V4);
    if !is_committed(version) && at.iter().any(|&(_, j)| keys[j].requires_commitment()) {
        return Err(unbound_refused());
    }
    if has_hqc_block(version) {
        let mut block = vec![0u8; n * V5_HQC_ENTRY];
        r.read_exact(&mut block).map_err(|_| bad())?;
        for (p, &(i, j)) in found.iter_mut().zip(&at) {
            let st = &header[i * V4_STANZA..(i + 1) * V4_STANZA];
            v5_unmask(keys[j], p, st, &block[i * V5_HQC_ENTRY..(i + 1) * V5_HQC_ENTRY])?;
        }
        header.extend_from_slice(&block);
    }
    let mut commit = [0u8; COMMIT_LEN];
    if is_committed(version) {
        r.read_exact(&mut commit).map_err(|_| bad())?;
        header.extend_from_slice(&commit);
    }
    let check = |dek: &[u8; 32]| -> Result<()> {
        if is_committed(version) && !bool::from(subtle::ConstantTimeEq::ct_eq(&commit_of(dek)[..], &commit[..])) {
            return Err(Error::Crypto("The file key does not match the file's commitment (forged or corrupted file)".into()));
        }
        Ok(())
    };
    if let Some(p) = found.iter().find(|p| p.kind == KIND_KEY) {
        check(&p.key)?;
        return Ok((p.key.clone(), n, None, version));
    }
    // Eşikli: paylar kapsüllerden ve parçalardan.
    let hash = v4_header_hash(&header, version);
    let mut shares: Vec<(u8, Zeroizing<Vec<u8>>, u8)> = Vec::new();
    for p in &found {
        shares.push((p.x, Zeroizing::new(p.key.to_vec()), p.k));
    }
    for p in &parts {
        if p.hash != hash || p.n != n {
            return Err(Error::Format("A part belongs to a different file".into()));
        }
        shares.push((p.x, Zeroizing::new(p.share.to_vec()), p.k));
    }
    let k = shares.first().map(|s| s.2).ok_or_else(bad)?;
    if shares.iter().any(|s| s.2 != k) {
        return Err(bad());
    }
    shares.sort_by_key(|s| s.0);
    // Aynı x'li iki pay farklıysa biri sahtedir.
    if shares.windows(2).any(|w| w[0].0 == w[1].0 && w[0].1[..] != w[1].1[..]) {
        return Err(Error::Crypto("Two shares for the same recipient disagree (forged part)".into()));
    }
    shares.dedup_by_key(|s| s.0);
    if shares.len() < k as usize {
        return Err(Error::Format(format!(
            "This file needs {k} of its {n} recipients together; have {} (add --key or --part)",
            shares.len()
        )));
    }
    let k = k as usize;
    let picked: Vec<(u8, &[u8])> = shares.iter().take(k).map(|s| (s.0, &s.1[..])).collect();
    let joined = crate::shamir::combine(&picked)?;
    // Fazladan paylar aynı polinomda olmalı: her biri ilk k−1 payla aynı anahtarı vermeli.
    for extra in &shares[k..] {
        let mut alt = picked[..k - 1].to_vec();
        alt.push((extra.0, &extra.1[..]));
        if crate::shamir::combine(&alt)?[..] != joined[..] {
            return Err(Error::Crypto("The shares do not agree on one file key (forged part or file)".into()));
        }
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&joined);
    check(&dek)?;
    Ok((dek, n, Some(k as u8), version))
}

/// Eşikli v4–v7 dosyadan **kendi parçanızı** çıkarır (dosyanın kendisini açmaz). Parça, yalnızca bu
/// dosyaya bağlıdır; k parça bir araya gelince dosya açılır. Parçayı birleştirecek kişiye
/// güvenli kanaldan (ör. `seal` ile ona şifreleyerek) gönderin.
pub fn open_part<R: Read>(sk: &HybridKemSecretKey, mut r: R) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::Crypto("Decryption failed (not for this key, or not a Kaotik file)".into());
    let mut header = Vec::new();
    let mut st = vec![0u8; V4_STANZA];
    let mut mine: Option<V4Payload> = None;
    let mut mine_at = 0;
    let mut i = 0;
    while i < mine.as_ref().map_or(MAX_RECIPIENTS, |p| p.count) {
        r.read_exact(&mut st).map_err(|_| bad())?;
        if mine.is_none() {
            if let Some(p) = v4_try(sk, &st) {
                if p.count <= i {
                    return Err(bad());
                }
                mine = Some(p);
                mine_at = i;
            }
        }
        header.extend_from_slice(&st);
        i += 1;
    }
    let mut p = mine.ok_or_else(bad)?;
    if p.kind != KIND_SHARE {
        return Err(Error::Format("This file is not a threshold file; open it directly".into()));
    }
    let version = p.version;
    if !is_committed(version) && sk.requires_commitment() {
        return Err(unbound_refused());
    }
    if has_hqc_block(version) {
        let mut block = vec![0u8; p.count * V5_HQC_ENTRY];
        r.read_exact(&mut block).map_err(|_| bad())?;
        let st = header[mine_at * V4_STANZA..(mine_at + 1) * V4_STANZA].to_vec();
        v5_unmask(sk, &mut p, &st, &block[mine_at * V5_HQC_ENTRY..(mine_at + 1) * V5_HQC_ENTRY])?;
        header.extend_from_slice(&block);
    }
    if is_committed(version) {
        let mut commit = [0u8; COMMIT_LEN];
        r.read_exact(&mut commit).map_err(|_| bad())?;
        header.extend_from_slice(&commit);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(PART_LEN));
    out.extend_from_slice(PART_MAGIC);
    out.push(version - 3);
    out.extend_from_slice(&v4_header_hash(&header, version));
    out.extend_from_slice(&(p.count as u16).to_be_bytes());
    out.push(p.k);
    out.push(p.x);
    out.extend_from_slice(&p.key[..]);
    Ok(out)
}

/// Alıcılar için imza bağlamı: alıcı kimliklerinin art arda dizilişi.
fn recipients_ctx(recipients: &[HybridKemPublicKey]) -> Vec<u8> {
    recipients.iter().flat_map(|pk| crate::frame::recipient_id(&pk.to_bytes())).collect()
}

/// Bir ya da çok alıcıya; isteğe bağlı gönderen imzası, PADMÉ dolgusu, şifreli üst bilgi ve eşik.
///
/// **Varsayılan**: tüm kartlar HQC'li (v3/v4) ise v5/v7, değilse **v4/v6** (bir kart v4 ise bağlı v6/v7): `adet × gizli_kapsül(1974) || gizli_akış(çerçeveler)`. Etiket, sürüm,
/// alıcı sayısı yoktur; dosyanın tamamı rastgele bayttan ayırt edilemez. Alıcı sayısı şifreli yükün
/// içindedir; açan taraf kapsülleri sırayla dener.
///
/// v3 (`labeled`): `"KPQF" || 3 || adet(u16 BE) || adet × (kem_ct || sarılı_anahtar(48)) || KSTR(çerçeveler)`.
/// Akış AAD'si yalnızca `"KPQF" || 3`'tür: alıcı listesi dosyanın gövdesine dokunmadan
/// değiştirilebilir ([`rekey`]); listeye alıcı eklemek dosya anahtarını bilmeyi gerektirir.
pub fn seal_with<R: Read, W: Write>(
    recipients: &[HybridKemPublicKey],
    opts: SealOptions,
    r: R,
    mut w: W,
) -> Result<()> {
    let mut dek = Zeroizing::new([0u8; 32]);
    crate::crypto::random_bytes(&mut *dek)?;
    let framed = crate::frame::FrameReader::new(
        r,
        crate::frame::FrameOptions {
            meta: opts.meta,
            signer: opts.signer,
            ctx: recipients_ctx(recipients),
            pad: opts.pad,
            pad_to: None,
            size_class: opts.size_class,
        },
    );
    let committed = recipients.iter().any(HybridKemPublicKey::requires_commitment);
    if opts.labeled {
        if opts.threshold.is_some() {
            return Err(Error::Format("Threshold files cannot use --labeled (needs v4–v7)".into()));
        }
        if committed {
            return Err(Error::Format("A v4 card accepts only bound (v6/v7) files; --labeled is not possible".into()));
        }
        w.write_all(&v3_header(recipients, &dek)?)?;
        return crate::stream::seal_stream(&dek, V3_AAD, framed, w);
    }
    // Tüm alıcıların kartı HQC taşıyorsa üç aileli v5/v7, yoksa v4/v6; bir kart v4 ise bağlı (v6/v7).
    let hqc = recipients.iter().all(HybridKemPublicKey::has_hqc);
    w.write_all(&v4_header(recipients, &dek, opts.threshold, write_version(hqc, committed))?)?;
    crate::stream::seal_stream_stealth(&dek, if hqc { V5_AAD } else { V4_AAD }, framed, w)
}

/// Birden çok alıcıya, boyutu PADMÉ ile gizleyerek şifreler (v4–v7, imzasız).
pub fn seal_to_many<R: Read, W: Write>(recipients: &[HybridKemPublicKey], r: R, w: W) -> Result<()> {
    seal_with(recipients, SealOptions { pad: true, ..Default::default() }, r, w)
}

/// Başlığı okur: (sürüm, alıcı sayısı, sarma bölgesi). v1'de sarma bölgesi boştur.
fn read_header<R: Read>(r: &mut R) -> Result<(u8, usize, Vec<u8>)> {
    let not = || Error::Format("Not a Kaotik key-encrypted file".into());
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).map_err(|_| not())?;
    if &hdr[..4] != FILE_MAGIC {
        return Err(not());
    }
    match hdr[4] {
        VERSION => Ok((VERSION, 1, Vec::new())),
        v @ (VERSION_MULTI | VERSION_V3) => {
            let mut cnt = [0u8; 2];
            r.read_exact(&mut cnt).map_err(|_| not())?;
            let n = u16::from_be_bytes(cnt) as usize;
            let min = if v == VERSION_MULTI { 2 } else { 1 };
            if !(min..=MAX_RECIPIENTS).contains(&n) {
                return Err(Error::Format("Invalid recipient count".into()));
            }
            let mut st = vec![0u8; n * STANZA_LEN];
            r.read_exact(&mut st).map_err(|_| Error::Crypto("Decryption failed".into()))?;
            Ok((v, n, st))
        }
        v => Err(Error::Format(format!("Unsupported key-encrypted file version {v} (newer Kaotik?)"))),
    }
}

/// Anahtarsız bilgi: (biçim sürümü, alıcı sayısı). İmzacı ve içerik şifrenin içindedir.
pub fn inspect<R: Read>(mut r: R) -> Result<(u8, usize)> {
    read_header(&mut r).map(|(v, n, _)| (v, n))
}

/// Tüm sürümleri (v1–v7) çözer ve imza / üst bilgi bilgisini döndürür. İmza varsa ve
/// geçersizse hata döner. `Ok` dönmeden çıktı kesin kabul edilmemelidir (akış; çağıran geçici
/// dosyaya yazıp başarıda taşımalıdır).
pub fn open_full<R: Read, W: Write>(sk: &HybridKemSecretKey, r: R, w: W) -> Result<OpenInfo> {
    open_with(&[sk], &[], r, w)
}

/// Birden çok anahtar ve/veya eşik parçasıyla açar ([`open_part`]). Eşiksiz dosyalarda tek anahtar
/// yeter; eşikli dosyalarda toplam k farklı pay (anahtar ya da parça) gerekir.
pub fn open_with<R: Read, W: Write>(
    keys: &[&HybridKemSecretKey],
    parts: &[&[u8]],
    mut r: R,
    w: W,
) -> Result<OpenInfo> {
    let mut head = [0u8; 5];
    let got = crate::stream::fill(&mut r, &mut head)?;
    let legacy = got == 5 && &head[..4] == FILE_MAGIC && (VERSION..=VERSION_V3).contains(&head[4]);
    let r = std::io::Cursor::new(head[..got].to_vec()).chain(r);
    if !legacy {
        let mut r = r;
        let (dek, n, threshold, version) = read_v4(keys, parts, &mut r)?;
        let mut fw = crate::frame::FrameWriter::new(w);
        let aad = if has_hqc_block(version) { V5_AAD } else { V4_AAD };
        crate::stream::open_stream_stealth(&dek, aad, r, &mut fw)?;
        let (_, fi) = fw.finish()?;
        let mut info = OpenInfo {
            version,
            recipients: n,
            signer: None,
            signed_for_me: None,
            meta: fi.meta,
            data_len: fi.data_len,
            threshold,
        };
        if fi.signer.is_some() {
            let mine: Vec<[u8; 32]> =
                keys.iter().map(|k| crate::frame::recipient_id(&k.public_key().to_bytes())).collect();
            info.signed_for_me = Some(fi.ctx.as_chunks::<32>().0.iter().any(|c| mine.iter().any(|m| m == c)));
        }
        info.signer = fi.signer;
        return Ok(info);
    }
    let sk = match (keys, parts.is_empty()) {
        ([sk], true) => *sk,
        _ => return Err(Error::Format("Older (v1-v3) files open with exactly one key".into())),
    };
    if sk.requires_commitment() {
        return Err(unbound_refused());
    }
    open_legacy(sk, r, w)
}

fn open_legacy<R: Read, W: Write>(sk: &HybridKemSecretKey, mut r: R, w: W) -> Result<OpenInfo> {
    let (version, recipients, stanzas) = read_header(&mut r)?;
    let mut info =
        OpenInfo { version, recipients, signer: None, signed_for_me: None, meta: None, data_len: 0, threshold: None };
    match version {
        VERSION => {
            let mut cw = CountingWriter(w, 0);
            crate::stream::open_stream_from(sk, &header(), r, &mut cw)?;
            info.data_len = cw.1;
        }
        VERSION_MULTI => {
            let dek = unwrap_any(sk, &stanzas, b"kpqf2 wrap")?;
            let hdr = [&FILE_MAGIC[..], &[VERSION_MULTI], &(recipients as u16).to_be_bytes(), &stanzas].concat();
            let mut cw = CountingWriter(w, 0);
            crate::stream::open_stream(&dek, &hdr, r, &mut cw)?;
            info.data_len = cw.1;
        }
        _ => {
            let dek = unwrap_any(sk, &stanzas, b"kpqf3 wrap")?;
            let mut fw = crate::frame::FrameWriter::new(w);
            crate::stream::open_stream(&dek, V3_AAD, r, &mut fw)?;
            let (_, fi) = fw.finish()?;
            if fi.signer.is_some() {
                let me = crate::frame::recipient_id(&sk.public_key().to_bytes());
                info.signed_for_me = Some(fi.ctx.as_chunks::<32>().0.contains(&me));
            }
            info.signer = fi.signer;
            info.meta = fi.meta;
            info.data_len = fi.data_len;
        }
    }
    Ok(info)
}

struct CountingWriter<W>(W, u64);
impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.0.write(b)?;
        self.1 += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// [`seal`] / [`seal_to_many`] / [`seal_with`] çıktısını gizli anahtarla çözer.
pub fn open<R: Read, W: Write>(sk: &HybridKemSecretKey, r: R, w: W) -> Result<()> {
    open_full(sk, r, w).map(|_| ())
}

/// Alıcı listesini değiştirir (anahtar yenileme / anahtar kaybı / ekip değişikliği).
///
/// v3–v7'de yalnızca başlık yeniden yazılır: gövde (ve varsa gönderen imzası) olduğu gibi kopyalanır,
/// GiB'larca dosya için bile anlıktır. Gövde burada doğrulanmaz; açılışta doğrulanır. v1/v2 dosyalar
/// bellekte boru üzerinden çözülüp v4–v7 olarak yeniden şifrelenir (düz metin diske yazılmaz).
pub fn rekey<R: Read + Send, W: Write + Send>(
    sk: &HybridKemSecretKey,
    new_recipients: &[HybridKemPublicKey],
    mut r: R,
    mut w: W,
) -> Result<()> {
    check_count(new_recipients.len())?;
    let mut magic = [0u8; 5];
    r.read_exact(&mut magic).map_err(|_| Error::Format("Not a Kaotik key-encrypted file".into()))?;
    let labeled = magic[..4] == FILE_MAGIC[..] && (VERSION..=VERSION_V3).contains(&magic[4]);
    if !labeled {
        // v4: yalnızca başlık yeniden yazılır (eşikli dosyalarda önce açıp yeniden gönderin).
        let mut rr = std::io::Cursor::new(magic).chain(&mut r);
        let no_threshold =
            || Error::Format("Threshold files cannot be re-keyed by one recipient; open with enough keys and seal again".into());
        // Tek anahtarla eşikli dosya okuma "--key ya da --part ekleyin" der: rekey'de bu seçenek yok.
        let (dek, _, threshold, version) = read_v4(&[sk], &[], &mut rr).map_err(|e| match e {
            Error::Format(m) if m.contains("recipients together") => no_threshold(),
            e => e,
        })?;
        if threshold.is_some() {
            return Err(no_threshold());
        }
        // Gövdenin AAD'si HQC'ye bağlıdır: v5/v7 dosya HQC'li kalır (yeni alıcıların hepsi HQC'li
        // olmalı). Bağlı dosya bağlı kalır; yeni alıcılardan biri v4 kartlıysa dosya bağlanır.
        let committed = is_committed(version) || new_recipients.iter().any(HybridKemPublicKey::requires_commitment);
        w.write_all(&v4_header(new_recipients, &dek, None, write_version(has_hqc_block(version), committed))?)?;
        std::io::copy(&mut rr, &mut w)?;
        w.flush()?;
        return Ok(());
    }
    if sk.requires_commitment() {
        return Err(unbound_refused());
    }
    if magic[..4] == FILE_MAGIC[..] && magic[4] == VERSION_V3 {
        // v3 başlığı bağsızdır; v1/v2 ise aşağıda yeniden şifrelenir (v4 karta bağlı biçimde).
        if new_recipients.iter().any(HybridKemPublicKey::requires_commitment) {
            return Err(Error::Format("A v4 card accepts only bound files; open this v3 file and seal it again".into()));
        }
        let (_, _, stanzas) = read_header(&mut std::io::Cursor::new(magic).chain(&mut r))?;
        let dek = unwrap_any(sk, &stanzas, b"kpqf3 wrap")?;
        w.write_all(&v3_header(new_recipients, &dek)?)?;
        std::io::copy(&mut r, &mut w)?;
        w.flush()?;
        return Ok(());
    }
    rekey_legacy(sk, new_recipients, std::io::Cursor::new(magic).chain(r), w)
}

#[cfg(not(target_arch = "wasm32"))]
fn rekey_legacy<R: Read + Send, W: Write + Send>(
    sk: &HybridKemSecretKey,
    new_recipients: &[HybridKemPublicKey],
    r: R,
    w: W,
) -> Result<()> {
    let (mut pr, pw) = std::io::pipe()?;
    std::thread::scope(|s| {
        let opener = s.spawn(move || open(sk, r, pw));
        let sealed = seal_to_many(new_recipients, &mut pr, w);
        // Yazma erken düşerse boru açık kalıp sonuna dek boşaltılır: kapanan boruya yazan açıcı
        // (CLI SIGPIPE'ı varsayılana döndürür) süreci hata iletisi vermeden öldürmesin.
        if sealed.is_err() {
            let _ = std::io::copy(&mut pr, &mut std::io::sink());
        }
        drop(pr);
        // Açma hatası (bozuk / yanlış anahtar) her zaman öncelikli: yarım düz metinden üretilen
        // çıktı kullanılmamalıdır.
        let opened = opener.join().map_err(|_| Error::Crypto("Rekey failed".into()))?;
        opened.and(sealed)
    })
}

#[cfg(target_arch = "wasm32")]
fn rekey_legacy<R: Read, W: Write>(_: &HybridKemSecretKey, _: &[HybridKemPublicKey], _: R, _: W) -> Result<()> {
    Err(Error::Format("Rekeying v1/v2 files is not supported here; open and seal again".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded(b: u8) -> HybridKemSecretKey {
        HybridKemSecretKey::from_master_seed(&[b; 32])
    }

    /// v5: tüm alıcılar HQC'li ise seçilir; biri eski kartlıysa v4. Üç aile de bağlı: HQC bloğundaki
    /// tek bir bit, kapsüldeki tek bir bit ya da sıralamanın değişmesi açmayı bozar.
    #[test]
    fn v5_three_families_selected_and_bound() {
        let (a, b, old) = (seeded(1), seeded(2), HybridKemSecretKey::generate().unwrap());
        let data = b"three families".repeat(500);
        let mut ct = Vec::new();
        seal_with(&[a.public_key(), b.public_key()], SealOptions::default(), &data[..], &mut ct).unwrap();
        let hdr = 2 * (V4_STANZA + V5_HQC_ENTRY);
        assert!(ct.len() > hdr && !crate::format::starts_with_known_magic(&ct));
        for k in [&a, &b] {
            let mut pt = Vec::new();
            let info = open_with(&[k], &[], &ct[..], &mut pt).unwrap();
            assert_eq!((info.version, info.recipients, pt == data), (VERSION_V5, 2, true));
        }
        assert!(open_full(&seeded(3), &ct[..], Vec::new()).is_err());
        // Aynı kapsülü açabilen ama HQC'si olmayan anahtar (aynı x25519/ML-KEM, tohumsuz) açamaz.
        let a_nohqc = HybridKemSecretKey::from_bytes(&a.to_bytes()).unwrap();
        assert!(open_full(&a_nohqc, &ct[..], Vec::new()).is_err());
        // Her alıcı kendi kapsülünü ve kendi HQC girdisini doğrular (diğerlerininkini değil, v4 gibi).
        let e1 = 2 * V4_STANZA + V5_HQC_ENTRY;
        for (k, at) in [(&a, 0), (&a, V4_STANZA - 1), (&a, 2 * V4_STANZA), (&a, 2 * V4_STANZA + 9000), (&a, e1 - 1), (&b, e1), (&b, hdr - 1)] {
            let mut bad = ct.clone();
            bad[at] ^= 0x01;
            assert!(open_full(k, &bad[..], Vec::new()).is_err(), "flip at {at}");
        }
        // HQC dolgu bitleri (u'nun son baytının üst 3 biti) da denetim etiketine bağlı.
        let mut padflip = ct.clone();
        padflip[2 * V4_STANZA + 7204] ^= 0x80;
        assert!(open_full(&a, &padflip[..], Vec::new()).is_err());
        // HQC girdileri yer değiştirirse ikisi de açamaz.
        let mut sw = ct.clone();
        let (e0, e1) = (2 * V4_STANZA, 2 * V4_STANZA + V5_HQC_ENTRY);
        let first = sw[e0..e1].to_vec();
        sw.copy_within(e1..e1 + V5_HQC_ENTRY, e0);
        sw[e1..e1 + V5_HQC_ENTRY].copy_from_slice(&first);
        assert!(open_full(&a, &sw[..], Vec::new()).is_err() && open_full(&b, &sw[..], Vec::new()).is_err());
        // Kesik HQC bloğu.
        assert!(open_full(&b, &ct[..hdr - 1], Vec::new()).is_err());
        // Karışık alıcılar → v4.
        let mut ct4 = Vec::new();
        seal_with(&[a.public_key(), old.public_key()], SealOptions::default(), &data[..], &mut ct4).unwrap();
        assert_eq!(open_full(&a, &ct4[..], Vec::new()).unwrap().version, VERSION_V4);
        assert_eq!(open_full(&old, &ct4[..], Vec::new()).unwrap().version, VERSION_V4);
        assert!(v4_header(&[old.public_key()], &[0; 32], None, VERSION_V5).is_err());
        // v4 gövdesi v5 AAD'siyle açılmaz (biçim bağlı): v5 başlığı + v4 gövdesi reddedilir.
        let mut mix = ct[..hdr].to_vec();
        mix.extend_from_slice(&ct4[2 * V4_STANZA..]);
        assert!(open_full(&a, &mix[..], Vec::new()).is_err());
    }

    /// Sabit v5 dosyası ve v3 kart (biçim donmuş: bu bayt düzeni hep açılmalı).
    #[test]
    fn v5_fixture_and_card_open() {
        let km = KeyMaterial::from_bytes(include_bytes!("../tests/fixtures/test4.key"), None).unwrap();
        let card: &[u8] = include_bytes!("../tests/fixtures/test4.v3.pub");
        assert_eq!(km.public_card(), card);
        let data: &[u8] = include_bytes!("../tests/fixtures/msg.bin");
        let mut pt = Vec::new();
        let info = open_full(km.kem(), &include_bytes!("../tests/fixtures/msg.v5.kpq")[..], &mut pt).unwrap();
        assert_eq!((info.version, info.recipients, pt.as_slice()), (VERSION_V5, 1, data));
        assert!(info.signer.is_some() && info.signed_for_me == Some(true));
    }

    #[test]
    fn v5_threshold_parts_and_rekey() {
        let keys: Vec<_> = (10..13).map(seeded).collect();
        let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
        let data = b"k of n, three families".to_vec();
        let mut ct = Vec::new();
        seal_with(&pks, SealOptions { threshold: Some(2), ..Default::default() }, &data[..], &mut ct).unwrap();
        assert!(open_full(&keys[0], &ct[..], Vec::new()).is_err());
        let mut pt = Vec::new();
        let info = open_with(&[&keys[2], &keys[0]], &[], &ct[..], &mut pt).unwrap();
        assert_eq!((info.version, info.threshold, pt == data), (VERSION_V5, Some(2), true));
        let p1 = open_part(&keys[1], &ct[..]).unwrap();
        assert_eq!(p1[4], 2, "v5 part version");
        let p0 = open_part(&keys[0], &ct[..]).unwrap();
        let mut pt = Vec::new();
        open_with(&[], &[&p0[..], &p1[..]], &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        // v4 parçası ile v5 parçası karışmaz; sürümü değiştirilmiş parça reddedilir.
        let mut p1v4 = p1.to_vec();
        p1v4[4] = 1;
        assert!(open_with(&[], &[&p0[..], &p1v4[..]], &ct[..], &mut Vec::new()).is_err());
        assert!(open_with(&[], &[&p1v4[..]], &ct[..], &mut Vec::new()).is_err());
        let mut p1v3 = p1.to_vec();
        p1v3[4] = 5;
        assert!(parse_part(&p1v3).is_err());
        // rekey: v5 kalır, HQC'siz alıcıya reddedilir.
        let mut one = Vec::new();
        seal_with(&[pks[0].clone()], SealOptions::default(), &data[..], &mut one).unwrap();
        let mut re = Vec::new();
        rekey(&keys[0], &[pks[1].clone()], &one[..], &mut re).unwrap();
        let mut pt = Vec::new();
        assert_eq!(open_full(&keys[1], &re[..], &mut pt).unwrap().version, VERSION_V5);
        assert_eq!(pt, data);
        assert!(open_full(&keys[0], &re[..], Vec::new()).is_err());
        let old = HybridKemSecretKey::generate().unwrap();
        assert!(rekey(&keys[0], &[old.public_key()], &one[..], Vec::new()).is_err());
    }

    #[test]
    fn card_v3_carries_hqc_and_is_checked() {
        let km = KeyMaterial::from_seed(Zeroizing::new([5u8; 32]), 30000);
        let card = km.public_card();
        assert_eq!((card.len(), card[4]), (PUB_V3_LEN, CARD_V3));
        let pc = PublicCard::parse(&card).unwrap();
        assert!(pc.pk == km.kem().public_key() && pc.pk.has_hqc());
        assert_eq!(pc.expires_days, 30000);
        assert!(public_from_bytes(&card).unwrap() == km.kem().public_key());
        assert!(pc.is_revoked_by(&km.revocation().unwrap()));
        // Kimlik (alıcı kimliği, eski parmak izi) hibrit anahtardan: v2 kartla aynı anahtar.
        assert_eq!(fingerprint(&pc.pk), fingerprint(&HybridKemPublicKey::from_bytes(&card[PUB_V2_HDR..PUB_V2_HDR + KEM_PUBLIC_LEN]).unwrap()));
        for (i, x) in [(0, 1u8), (4, 1), (PUB_V3_LEN - 1, 0x20)] {
            let mut b = card.clone();
            b[i] ^= x;
            assert!(PublicCard::parse(&b).is_err() && public_from_bytes(&b).is_err(), "byte {i}");
        }
        assert!(PublicCard::parse(&card[..PUB_V3_LEN - 1]).is_err());
        // Kartın HQC kısmı değişirse parmak izi de değişir.
        let mut other = card.clone();
        other[PUB_V3_LEN - 2] ^= 1;
        assert_ne!(PublicCard::parse(&other).unwrap().fingerprint(), pc.fingerprint());
    }

    /// Kart ve gizli anahtar ayrıştırma: her bozukluk (magic, sürüm, uzunluk) tek başına reddedilir.
    #[test]
    fn key_file_headers_each_checked_alone() {
        let v1: &[u8] = include_bytes!("../tests/fixtures/test.pub");
        let v2: &[u8] = include_bytes!("../tests/fixtures/test4.pub");
        let s1: &[u8] = include_bytes!("../tests/fixtures/test.key");
        let s2: &[u8] = include_bytes!("../tests/fixtures/test4.key");
        let pk1 = public_from_bytes(v1).unwrap();
        let pk2 = public_from_bytes(v2).unwrap();
        assert_eq!(secret_from_bytes(s1, None).unwrap().public_key().to_bytes(), pk1.to_bytes());
        assert_eq!(secret_from_bytes(s2, None).unwrap().public_key().to_bytes(), pk2.to_bytes());
        let bad = |b: &[u8], i: usize, x: u8| {
            let mut v = b.to_vec();
            v[i] ^= x;
            v
        };
        for card in [v1, v2] {
            assert!(public_from_bytes(&bad(card, 0, 1)).is_err(), "magic");
            assert!(public_from_bytes(&bad(card, 4, 3)).is_err(), "version");
            assert!(public_from_bytes(&card[..card.len() - 1]).is_err(), "short");
            assert!(public_from_bytes(&[card, &[0]].concat()).is_err(), "long");
        }
        // Sürüm baytı öbür sürüme çevrilirse uzunluk tutmaz → ret.
        assert!(public_from_bytes(&bad(v1, 4, 1 ^ 2)).is_err());
        assert!(public_from_bytes(&bad(v2, 4, 2 ^ 1)).is_err());
        for key in [s1, s2] {
            assert!(secret_from_bytes(&bad(key, 0, 1), None).is_err(), "magic");
            assert!(secret_from_bytes(&bad(key, 4, 3), None).is_err(), "version");
            assert!(secret_from_bytes(&key[..key.len() - 1], None).is_err(), "short");
            assert!(secret_from_bytes(&[key, &[0]].concat(), None).is_err(), "long");
        }
        assert!(secret_from_bytes(&bad(s1, 4, 1 ^ 2), None).is_err());
        assert!(secret_from_bytes(&bad(s2, 4, 2 ^ 1), None).is_err());
        // Açık anahtar kartı gizli anahtar diye, gizli anahtar kart diye okunmaz.
        assert!(secret_from_bytes(v1, None).is_err() && public_from_bytes(s1).is_err());
    }

    #[test]
    fn key_material_v2_roundtrip_and_header_checks() {
        let km = KeyMaterial::from_seed(Zeroizing::new([9u8; 32]), 20_500);
        let b = km.to_bytes();
        let back = KeyMaterial::from_bytes(&b, None).unwrap();
        assert_eq!(back.expires_days(), 20_500);
        assert_eq!(back.public_card(), km.public_card());
        assert_eq!(&back.paper_payload().unwrap()[..], &km.paper_payload().unwrap()[..]);
        // v2 başlığının her parçası ayrı ayrı: bozulursa v2 diye okunmaz (v1 de değil → hata).
        for (i, x) in [(0usize, 1u8), (4, 1 ^ 2)] {
            let mut v = b.to_vec();
            v[i] ^= x;
            assert!(KeyMaterial::from_bytes(&v, None).is_err(), "byte {i}");
        }
        assert!(KeyMaterial::from_bytes(&b[..b.len() - 1], None).is_err());
        // Kısa girdi panik yapmaz; kilitli dosya parolasız açılmaz.
        for short in [&b""[..], b"KK", b"KKE"] {
            assert!(KeyMaterial::from_bytes(short, None).is_err());
        }
        assert!(matches!(KeyMaterial::from_bytes(b"KKEY....", None), Err(Error::Password(_))));
    }

    /// Kontroller kendi hata mesajlarıyla sabitlenir: aynı girdiyi daha aşağıda başka bir katman da
    /// reddetse bile (Shamir, sağlama özeti) bu denetimin kendisi çalışmalı.
    #[test]
    fn explicit_checks_fire_with_their_own_errors() {
        let fmt = |r: Result<()>| match r {
            Err(Error::Format(m)) => m,
            other => panic!("expected format error, got {other:?}"),
        };
        assert!(check_count(1).is_ok() && check_count(MAX_RECIPIENTS).is_ok());
        assert!(fmt(check_count(0)).contains("At least one"));
        assert!(fmt(check_count(MAX_RECIPIENTS + 1)).contains("Too many"));

        let pk = generate().unwrap().public_key();
        let three = vec![pk.clone(); 3];
        for k in [0u8, 1, 4] {
            assert!(fmt(v4_header(&three, &[0; 32], Some(k), VERSION_V4).map(drop)).contains("Threshold must be"), "k={k}");
        }
        assert!(v4_header(&three, &[0; 32], Some(3), VERSION_V4).is_ok());
        let lots = vec![pk; 256];
        assert!(fmt(v4_header(&lots, &[0; 32], Some(2), VERSION_V4).map(drop)).contains("Threshold must be"));

        // Aynı pay iki kez verilmek k farklı pay sayılmaz; fazladan pay sorun değildir.
        let km = KeyMaterial::from_seed(Zeroizing::new([9u8; 32]), 0);
        let sh = split_key(&km, 2, 3).unwrap();
        let km_fmt = |r: Result<KeyMaterial>| match r {
            Err(Error::Format(m)) => m,
            Err(e) => panic!("expected format error, got {e:?}"),
            Ok(_) => panic!("expected an error"),
        };
        assert!(km_fmt(combine_key(&[&sh[0][..], &sh[0][..]])).contains("need 2 different shares, got 1"));
        assert!(km_fmt(combine_key(&[&sh[1][..]])).contains("need 2 different shares, got 1"));
        // k pay toplandıktan sonra gelen pay kullanılmaz: bozuk olsa bile sonucu etkilemez.
        let mut bad = sh[2].to_vec();
        bad[SHARE_HDR] ^= 0x5a;
        assert_eq!(combine_key(&[&sh[0][..], &sh[1][..], &bad[..]]).unwrap().public_card(), km.public_card());
        assert!(combine_key(&[&bad[..], &sh[1][..]]).is_err(), "a corrupted share that is used is caught");
        for set in [[0usize, 1, 2], [2, 0, 1], [1, 1, 2]] {
            let s: Vec<&[u8]> = set.iter().map(|&i| &sh[i][..]).collect();
            assert_eq!(combine_key(&s).unwrap().public_card(), km.public_card(), "{set:?}");
        }

        // Yalnızca dosyanın başı (ilk kapsül) bilinen bir etiketle başlayamaz.
        assert!(must_reroll(0, b"KAOS\x00\x01"));
        assert!(!must_reroll(V4_STANZA, b"KAOS\x00\x01"));
        assert!(!must_reroll(0, &[0x5a; 8]));
        assert!(!must_reroll(0, b"KAO"));
    }

    /// Okuyucu, alıcı sayısı alanı tutarsız kapsülleri reddeder (değiştirilmiş başlık).
    #[test]
    fn v4_reader_rejects_inconsistent_counts() {
        let (a, b) = (generate().unwrap(), generate().unwrap());
        let stanza = |pk: &HybridKemPublicKey, count: u16| {
            let mut p = [0u8; V4_PAYLOAD];
            p[0] = KIND_KEY;
            p[1..3].copy_from_slice(&count.to_be_bytes());
            p[5..].fill(0x11);
            let mut out = Vec::new();
            v4_stanza(pk, &p, &mut out, None, VERSION_V4).unwrap();
            out
        };
        let filler = || {
            let mut f = vec![0u8; V4_STANZA];
            crate::crypto::random_bytes(&mut f).unwrap();
            f
        };
        let read = |hdr: Vec<u8>| read_v4(&[&a, &b], &[], &mut &hdr[..]).map(|(_, n, _, _)| n);
        // Tutarlı: ikisi de 3 der.
        assert_eq!(read([stanza(&a.public_key(), 3), stanza(&b.public_key(), 3), filler()].concat()).unwrap(), 3);
        // A 2 der, B 3 der (aynı suite): ret.
        assert!(read([stanza(&a.public_key(), 2), stanza(&b.public_key(), 3), filler()].concat()).is_err());
        // Konumu sayısından büyük kapsül (1. konumda count=1): ret.
        assert!(read([filler(), stanza(&a.public_key(), 1), filler()].concat()).is_err());
    }

    /// v2 kartı (sabit dosya) v2 olarak tanınmalı: süre ve iptal özeti okunur. Tanıma
    /// koşulu bozulsa kart v1 gibi (süresiz, iptal edilemez) açılırdı; bu test onu yakalar.
    #[test]
    fn v2_card_fixture_is_recognized_as_v2() {
        let raw = include_bytes!("../tests/fixtures/test4.pub");
        let cert = include_bytes!("../tests/fixtures/test4.revoke.cert");
        let card = PublicCard::parse(raw).unwrap();
        assert!(card.is_revoked_by(cert), "v2 card carries its revocation hash");
        assert_ne!(card.fingerprint(), fingerprint(&card.pk), "v2 fingerprint covers the whole card");
        let mut dated = raw.to_vec();
        dated[5..9].copy_from_slice(&20_000u32.to_be_bytes());
        let d = PublicCard::parse(&dated).unwrap();
        assert_eq!(d.expires_days, 20_000);
        assert!(d.is_expired(20_000) && !d.is_expired(19_999));
        // Sürüm baytı ya da uzunluk tutmazsa v2 sayılmaz.
        let mut wrong_ver = raw.to_vec();
        wrong_ver[4] = CARD_V3;
        assert!(PublicCard::parse(&wrong_ver).map(|c| c.expires_days == 0 && !c.is_revoked_by(cert)).unwrap_or(true));
        assert!(PublicCard::parse(&raw[..raw.len() - 1]).map(|c| !c.is_revoked_by(cert)).unwrap_or(true));
        // v3 kartı da aynı şekilde tanınır.
        let v3 = PublicCard::parse(include_bytes!("../tests/fixtures/test4.v3.pub")).unwrap();
        assert!(v3.pk.has_hqc() && v3.is_revoked_by(cert));
    }

    #[test]
    fn public_card_parse_and_revocation_checks() {
        let km = KeyMaterial::from_seed(Zeroizing::new([3u8; 32]), 0);
        let card = PublicCard::parse(&km.public_card()).unwrap();
        let v1 = PublicCard::parse(include_bytes!("../tests/fixtures/test.pub")).unwrap();
        assert_eq!(v1.expires_days, 0);
        let cert = km.revocation().unwrap();
        assert_eq!(cert.len(), 37);
        assert!(card.is_revoked_by(&cert));
        assert!(!v1.is_revoked_by(&cert), "v1 cards have no revocation hash");
        // Doğru gizli değerle bile başlığı bozuk sertifika iptal etmez; kısa girdi panik yapmaz.
        for (i, x) in [(0usize, 1u8), (4, 4)] {
            let mut c = cert.clone();
            c[i] ^= x;
            assert!(!card.is_revoked_by(&c), "byte {i}");
        }
        assert!(!card.is_revoked_by(&[&cert[..], &[0]].concat()));
        assert!(!card.is_revoked_by(&cert[..36]));
        for short in [&b""[..], b"KREV", b"KREV\x01"] {
            assert!(!card.is_revoked_by(short));
        }
        let other = KeyMaterial::from_seed(Zeroizing::new([4u8; 32]), 0).revocation().unwrap();
        assert!(!card.is_revoked_by(&other));
        assert!(card.check_usable(0, std::slice::from_ref(&other)).is_ok());
        assert!(card.check_usable(0, &[other, cert]).is_err());
    }

    /// Eski sürümün ürettiği paylar açılır (pay biçimi ve açık anahtar özeti sabit kalmalı) ve
    /// birleştirmedeki her denetim tek başına çalışır.
    #[test]
    fn share_fixtures_and_combine_checks() {
        let s1: &[u8] = include_bytes!("../tests/fixtures/test3.share1");
        let s2: &[u8] = include_bytes!("../tests/fixtures/test3.share2");
        let pk = public_from_bytes(include_bytes!("../tests/fixtures/test3.pub")).unwrap();
        let sk = combine_shares(&[s1, s2]).unwrap();
        assert_eq!(sk.public_key().to_bytes(), pk.to_bytes());
        assert_eq!(&s1[23..SHARE_HDR], &share_pk_hash(&pk)[..]);
        // Tek pay yetmez; aynı pay iki kez de yetmez.
        assert!(combine_shares(&[s1]).is_err());
        assert!(combine_shares(&[s1, s1]).is_err());
        // v2 anahtar payları (farklı uzunluk) ile karışmaz.
        let km = KeyMaterial::from_seed(Zeroizing::new([8u8; 32]), 0);
        let v2 = split_key(&km, 2, 3).unwrap();
        assert_eq!(combine_key(&[&v2[0], &v2[2]]).unwrap().public_card(), km.public_card());
        assert!(combine_key(&[s1, &v2[1]]).is_err());
        assert!(combine_key(&[&v2[1], s1]).is_err());
        // İkinci payın her alanı ayrı ayrı: magic, sürüm, eşik, takım, uzunluk.
        for (i, x) in [(0usize, 1u8), (4, 2), (5, 1), (7, 1), (30, 1)] {
            let mut b = s2.to_vec();
            b[i] ^= x;
            assert!(combine_shares(&[s1, &b]).is_err(), "byte {i}");
        }
        assert!(combine_shares(&[s1, &s2[..s2.len() - 1]]).is_err());
        // İlk payın başlığı bozuksa da.
        let mut b = s1.to_vec();
        b[4] ^= 2;
        assert!(combine_shares(&[&b, s2]).is_err());
        // Pay verisi bozulursa sağlama yakalar.
        let mut b = s2.to_vec();
        let last = b.len() - 1;
        b[last] ^= 1;
        assert!(combine_shares(&[s1, &b]).is_err());
    }

    #[test]
    fn fingerprint_and_today_are_pinned() {
        // Sabit test kartının parmak izi (README/kılavuzdaki biçim: 8 grup × 4 onaltılık).
        let pk = public_from_bytes(include_bytes!("../tests/fixtures/test.pub")).unwrap();
        assert_eq!(fingerprint(&pk), "E642-F025-F841-BC9C-A792-9514-5469-408B");
        // Gün numarası şimdiki zamanı içeren günü verir (saniye/86400, kalan değil).
        let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let t = u64::from(today_days());
        let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert!(t * SECONDS_PER_DAY <= after && before < (t + 1) * SECONDS_PER_DAY, "{t}");
        assert!(t >= 20_089, "after 2025-01-01");
    }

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
    fn multi_recipient_each_can_open_outsider_cannot() {
        let keys: Vec<_> = (0..3).map(|_| generate().unwrap()).collect();
        let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
        let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let mut ct = Vec::new();
        seal_to_many(&pks, &data[..], &mut ct).unwrap();
        for k in &keys {
            let mut pt = Vec::new();
            open(k, &ct[..], &mut pt).unwrap();
            assert_eq!(pt, data);
        }
        assert!(open(&generate().unwrap(), &ct[..], &mut Vec::new()).is_err());
        // Bozuk sarma yalnızca kendi alıcısını etkiler; gövde bozulması herkesi; kesme yakalanır.
        let mut bad = ct.clone();
        bad[10] ^= 1;
        assert!(open(&keys[0], &bad[..], &mut Vec::new()).is_err());
        open(&keys[2], &bad[..], &mut Vec::new()).unwrap();
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n - 20] ^= 1;
        assert!(open(&keys[2], &bad[..], &mut Vec::new()).is_err());
        assert!(open(&keys[0], &ct[..ct.len() - 1], &mut Vec::new()).is_err());
        let mut one = Vec::new();
        seal_to_many(&pks[..1], &data[..], &mut one).unwrap();
        assert!(!crate::format::starts_with_known_magic(&one), "v4: no label");
        let mut pt = Vec::new();
        open(&keys[1], &one[..], &mut pt).unwrap_err();
        open(&keys[0], &one[..], &mut pt).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn key_shares_threshold_and_tamper() {
        let sk = generate().unwrap();
        let shares = split_secret(&sk, 3, 5).unwrap();
        let refs: Vec<&[u8]> = shares.iter().map(|s| &s[..]).collect();
        let got = combine_shares(&[refs[4], refs[0], refs[2]]).unwrap();
        assert_eq!(&secret_to_bytes(&got)[..], &secret_to_bytes(&sk)[..]);
        assert!(combine_shares(&[refs[0], refs[1]]).is_err());
        assert!(combine_shares(&[refs[0], refs[1], refs[1]]).is_err());
        // Payın her baytı (ML-KEM `z` ve sağlama bölgesi dahil son 80 bayt, başlık alanları) korunur.
        let n = shares[1].len();
        for pos in (5..SHARE_HDR).chain(n - 80..n) {
            let mut bad = shares[1].to_vec();
            bad[pos] ^= 1;
            assert!(combine_shares(&[refs[0], &bad, refs[2]]).is_err(), "byte {pos}");
        }
        let other = split_secret(&generate().unwrap(), 3, 5).unwrap();
        // Tohumlu anahtar v1 paylarına bölünmez (HQC ve bağlılık bayrağı kaybolurdu).
        let km = KeyMaterial::generate(0).unwrap();
        assert!(split_secret(km.kem(), 2, 3).is_err());
        assert!(secret_to_bytes_checked(km.kem()).is_err());
        assert!(split_key(&km, 2, 3).is_ok());
        assert!(combine_shares(&[refs[0], refs[1], &other[2]]).is_err());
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

    fn fixture_key(name: &str) -> HybridKemSecretKey {
        let p = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        secret_from_bytes(&std::fs::read(p).unwrap(), None).unwrap()
    }

    /// Başlık manipülasyonu: kapsül sırası/sayısı, alıcılar arası sayı uyuşmazlığı, yük alanları.
    #[test]
    fn v4_header_structure_is_enforced() {
        let (a, b) = (generate().unwrap(), generate().unwrap());
        let data = b"header structure".to_vec();
        let mut one = Vec::new();
        seal_with(&[b.public_key()], SealOptions::default(), &data[..], &mut one).unwrap();
        // Başa sahte kapsül: b'nin kapsülü 1. sırada ama "1 alıcı" diyor → reddedilir.
        let mut fake = vec![0u8; V4_STANZA];
        crate::crypto::random_bytes(&mut fake).unwrap();
        let shifted = [&fake[..], &one[..]].concat();
        assert!(open_full(&b, &shifted[..], Vec::new()).is_err());
        assert!(open_part(&b, &shifted[..]).is_err());
        // İki alıcılı dosyada a ve b farklı sayılar görürse (a: 2, b'nin kapsülü 1'den alınmış) hata.
        let mut two = Vec::new();
        seal_with(&[a.public_key(), b.public_key()], SealOptions::default(), &data[..], &mut two).unwrap();
        let mixed = [&two[..V4_STANZA], &one[..V4_STANZA], &two[2 * V4_STANZA..]].concat();
        assert!(open_with(&[&a, &b], &[], &mixed[..], Vec::new()).is_err());
        // Yük alanları: her geçersiz alan tek başına reddedilir.
        let pk = a.public_key();
        let try_payload = |p: [u8; V4_PAYLOAD]| {
            let mut st = Vec::new();
            v4_stanza(&pk, &p, &mut st, None, VERSION_V4).unwrap();
            v4_try(&a, &st).is_some()
        };
        let mut good = [0u8; V4_PAYLOAD];
        good[0] = KIND_KEY;
        good[2] = 1;
        assert!(try_payload(good));
        for (i, v) in [(0, 3u8), (3, 1), (4, 1), (1, 0x04), (2, 0)] {
            let mut p = good;
            if (i, v) == (1, 0x04) {
                p[1] = 0x04; // 1025 alıcı > MAX_RECIPIENTS
                p[2] = 1;
            } else {
                p[i] = v;
            }
            assert!(!try_payload(p), "key payload field {i}={v}");
        }
        let mut share = [0u8; V4_PAYLOAD];
        share[0] = KIND_SHARE;
        share[2] = 3;
        share[3] = 2;
        share[4] = 1;
        assert!(try_payload(share));
        for (i, v) in [(3, 1u8), (3, 4), (4, 0)] {
            let mut p = share;
            p[i] = v;
            assert!(!try_payload(p), "share payload field {i}={v}");
        }
    }

    /// Etiketsiz dosyanın 5. baytı 1–3 olabilir (eski sürüm numarası gibi): ilk 4 bayt "KPQF"
    /// değilse yine v4 olarak açılmalı ve rekey edilebilmeli.
    #[test]
    fn v4_with_version_like_fifth_byte_opens() {
        let (a, b) = (generate().unwrap(), generate().unwrap());
        let data = b"fifth byte".to_vec();
        let ct = loop {
            let mut ct = Vec::new();
            seal_with(&[a.public_key()], SealOptions::default(), &data[..], &mut ct).unwrap();
            if (1..=3).contains(&ct[4]) {
                break ct;
            }
        };
        let mut pt = Vec::new();
        open_full(&a, &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        let mut re = Vec::new();
        rekey(&a, &[b.public_key()], &ct[..], &mut re).unwrap();
        let mut pt = Vec::new();
        open_full(&b, &re[..], &mut pt).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn recipient_limits_and_threshold_bounds() {
        let a = generate().unwrap();
        let pk = a.public_key();
        assert!(seal_with(&[], SealOptions::default(), &b"x"[..], Vec::new()).is_err());
        let many = vec![pk.clone(); MAX_RECIPIENTS + 1];
        assert!(seal_with(&many, SealOptions::default(), &b"x"[..], Vec::new()).is_err());
        assert!(v4_header(&many, &[0; 32], None, VERSION_V4).is_err());
        let three = vec![pk.clone(); 3];
        for k in [0u8, 1, 4] {
            assert!(seal_with(&three, SealOptions { threshold: Some(k), ..Default::default() }, &b"x"[..], Vec::new()).is_err(), "k={k}");
        }
        let lots = vec![pk.clone(); 256];
        assert!(v4_header(&lots, &[0; 32], Some(2), VERSION_V4).is_err());
        assert!(seal_with(&three, SealOptions { threshold: Some(2), labeled: true, ..Default::default() }, &b"x"[..], Vec::new()).is_err());
        // seal_to_many dolgular (PADMÉ): dolgulu seal_with ile aynı boy, dolgusuzdan büyük.
        let data = vec![7u8; 69_001];
        let (mut x, mut y, mut z) = (Vec::new(), Vec::new(), Vec::new());
        seal_to_many(std::slice::from_ref(&pk), &data[..], &mut x).unwrap();
        seal_with(std::slice::from_ref(&pk), SealOptions { pad: true, ..Default::default() }, &data[..], &mut y).unwrap();
        seal_with(&[pk], SealOptions::default(), &data[..], &mut z).unwrap();
        assert_eq!(x.len(), y.len());
        assert!(z.len() < x.len());
    }

    /// Eşik parçaları: başka dosyanın parçası ya da `n`'si değiştirilmiş parça açıkça reddedilir.
    #[test]
    fn threshold_parts_bound_to_header_and_count() {
        let keys: Vec<_> = (0..3).map(|_| generate().unwrap()).collect();
        let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
        let opts = || SealOptions { threshold: Some(2), ..Default::default() };
        let (mut ct, mut other) = (Vec::new(), Vec::new());
        seal_with(&pks, opts(), &b"one"[..], &mut ct).unwrap();
        seal_with(&pks, opts(), &b"two"[..], &mut other).unwrap();
        let part = open_part(&keys[1], &ct[..]).unwrap();
        let foreign = open_part(&keys[1], &other[..]).unwrap();
        let msg = |r: Result<OpenInfo>| match r {
            Err(Error::Format(m)) => m,
            other => panic!("expected format error, got {:?}", other.map(|i| i.version)),
        };
        assert!(msg(open_with(&[&keys[2]], &[&foreign[..]], &ct[..], Vec::new())).contains("different file"));
        let mut wrong_n = part.to_vec();
        wrong_n[38] ^= 1;
        assert!(msg(open_with(&[&keys[2]], &[&wrong_n[..]], &ct[..], Vec::new())).contains("different file"));
        for (i, x) in [(0usize, 1u8), (4, 4)] {
            let mut b = part.to_vec();
            b[i] ^= x;
            assert!(parse_part(&b).is_err(), "byte {i}");
        }
        assert!(parse_part(&part[..PART_LEN - 1]).is_err());
        // Yazıcının asla üretmediği n / k / x değerleri.
        for (i, v) in [(37usize, 0xffu8), (39, 1), (39, 200), (40, 0), (40, 200)] {
            let mut b = part.to_vec();
            b[i] = v;
            assert!(parse_part(&b).is_err(), "byte {i} = {v}");
        }
        let mut pt = Vec::new();
        open_with(&[&keys[2]], &[&part[..]], &ct[..], &mut pt).unwrap();
        assert_eq!(pt, b"one");
    }

    /// Eski v1/v2 dosyalarda boyut sayacı ve flush iletimi; v3 rekey etiketli v3 kalır.
    #[test]
    fn legacy_counts_flush_and_v3_rekey_stays_v3() {
        struct W(Vec<u8>, bool);
        impl Write for W {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.1 = true;
                Ok(())
            }
        }
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
        let msg = std::fs::read(format!("{dir}msg.bin")).unwrap();
        let sk = fixture_key("test.key");
        for f in ["msg.v1.kpq", "msg.v2.kpq"] {
            let ct = std::fs::read(format!("{dir}{f}")).unwrap();
            let mut w = W(Vec::new(), false);
            let info = open_full(&sk, &ct[..], &mut w).unwrap();
            assert_eq!((info.data_len, w.0 == msg, w.1), (msg.len() as u64, true, true), "{f}");
        }
        let v3 = std::fs::read(format!("{dir}msg.v3.kpq")).unwrap();
        let fresh = generate().unwrap();
        let mut re = Vec::new();
        rekey(&sk, &[fresh.public_key()], &v3[..], &mut re).unwrap();
        assert_eq!(&re[..5], b"KPQF\x03");
        let mut pt = Vec::new();
        assert_eq!(open_full(&fresh, &re[..], &mut pt).unwrap().version, VERSION_V3);
        assert_eq!(pt, msg);
    }

    #[test]
    fn old_formats_still_open_and_rekey_to_stealth() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
        let msg = std::fs::read(format!("{dir}msg.bin")).unwrap();
        let sk = fixture_key("test.key");
        let fresh = generate().unwrap();
        for f in ["msg.v1.kpq", "msg.v2.kpq"] {
            let ct = std::fs::read(format!("{dir}{f}")).unwrap();
            let mut pt = Vec::new();
            let info = open_full(&sk, &ct[..], &mut pt).unwrap();
            assert_eq!(pt, msg, "{f}");
            assert!(info.signer.is_none());
            let mut re = Vec::new();
            rekey(&sk, &[fresh.public_key()], &ct[..], &mut re).unwrap();
            assert!(!crate::format::starts_with_known_magic(&re), "rekeyed to label-free v4");
            let mut pt = Vec::new();
            open(&fresh, &re[..], &mut pt).unwrap();
            assert_eq!(pt, msg, "{f} rekeyed");
            // Yanlış anahtarla rekey çıktı üretse bile hata döner.
            assert!(rekey(&fresh, &[fresh.public_key()], &ct[..], Vec::new()).is_err());
            // Bozuk gövde: legacy rekey hatayı bildirir.
            let mut bad = ct.clone();
            let n = bad.len();
            bad[n - 3] ^= 1;
            assert!(rekey(&sk, &[fresh.public_key()], &bad[..], Vec::new()).is_err());
        }
    }

    #[test]
    fn signed_padded_v3_rekey_and_forwarding() {
        let alice = crate::signfile::SigningKey::generate().unwrap();
        let (bob, carol, mallory) = (generate().unwrap(), generate().unwrap(), generate().unwrap());
        let data: Vec<u8> = (0..1_000_003u32).map(|i| (i % 253) as u8).collect();
        let opts = SealOptions { signer: Some(&alice), pad: true, meta: Some(b"x".to_vec()), ..Default::default() };
        let mut ct = Vec::new();
        seal_with(&[bob.public_key()], opts, &data[..], &mut ct).unwrap();
        // Boyut kovaya yuvarlandı: 900 bayt farklı dosya aynı boyutta.
        let mut ct2 = Vec::new();
        seal_with(&[bob.public_key()], SealOptions { signer: Some(&alice), pad: true, meta: Some(b"x".to_vec()), ..Default::default() }, &data[..1_000_003 - 900], &mut ct2).unwrap();
        assert_eq!(ct.len(), ct2.len());

        let mut pt = Vec::new();
        let info = open_full(&bob, &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        assert_eq!(info.signer.as_ref().unwrap().fingerprint(), alice.verifying_key().fingerprint());
        assert_eq!(info.signed_for_me, Some(true));
        assert_eq!(info.meta.as_deref(), Some(&b"x"[..]));
        assert_eq!(info.data_len, data.len() as u64);
        assert!(open(&carol, &ct[..], &mut Vec::new()).is_err());

        // Bob dosyayı Mallory'ye "Alice'ten" diye iletir (rekey): imza geçerli kalır ama
        // Mallory imzalı alıcı listesinde değildir → uyarı.
        let mut fwd = Vec::new();
        rekey(&bob, &[mallory.public_key(), carol.public_key()], &ct[..], &mut fwd).unwrap();
        assert_eq!(fwd.len() - ct.len(), V4_STANZA, "header-only rekey");
        assert_eq!(fwd[fwd.len() - 1000..], ct[ct.len() - 1000..]);
        let mut pt = Vec::new();
        let info = open_full(&mallory, &fwd[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        assert_eq!(info.signed_for_me, Some(false));
        assert!(open(&bob, &fwd[..], &mut Vec::new()).is_err(), "old recipient removed");
        assert!(inspect(&fwd[..]).is_err(), "v4 reveals nothing without a key");

        // Gövdenin bir baytı → reddedilir (imza ya da AEAD).
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert!(open(&bob, &bad[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn seeded_keys_cards_expiry_revocation_and_shares() {
        let km = KeyMaterial::generate(today_days() + 365).unwrap();
        let back = KeyMaterial::from_bytes(&km.to_bytes(), None).unwrap();
        assert_eq!(back.public_card(), km.public_card(), "card is reproducible from the seed");
        let card = PublicCard::parse(&km.public_card()).unwrap();
        assert!(card.pk == km.kem().public_key());
        card.check_usable(today_days(), &[]).unwrap();
        assert!(card.is_expired(today_days() + 365));
        // Kartı değiştirmek (süreyi silmek) parmak izini değiştirir.
        let mut forged = km.public_card();
        forged[5..9].copy_from_slice(&[0; 4]);
        assert_ne!(PublicCard::parse(&forged).unwrap().fingerprint(), card.fingerprint());
        // İptal: yalnızca doğru sertifika.
        let rev = km.revocation().unwrap();
        assert!(card.check_usable(today_days(), std::slice::from_ref(&rev)).is_err());
        let other = KeyMaterial::generate(0).unwrap();
        assert!(!card.is_revoked_by(&other.revocation().unwrap()));
        assert!(!PublicCard::parse(&other.public_card()).unwrap().is_expired(u32::MAX));
        // Kâğıt yükünden aynı anahtar.
        let p = km.paper_payload().unwrap();
        assert_eq!(KeyMaterial::from_paper(&p).public_card(), km.public_card());
        // Paylar tohumlu anahtarı (v3; tohum dahil) taşır; v1 paylar ve dosyalar çalışmaya devam eder.
        let shares = split_key(&km, 2, 3).unwrap();
        let got = combine_key(&[&shares[2], &shares[0]]).unwrap();
        assert_eq!(&got.to_bytes()[..], &km.to_bytes()[..]);
        let v1 = fixture_key("test.key");
        assert!(KeyMaterial::from_bytes(&secret_to_bytes(&v1), None).unwrap().revocation().is_err());
        // Tohumlu (v3) anahtarla seal/open.
        let mut ct = Vec::new();
        seal_to_many(std::slice::from_ref(&card.pk), &b"merhaba"[..], &mut ct).unwrap();
        let sk = secret_from_bytes(&km.to_bytes(), None).unwrap();
        let mut pt = Vec::new();
        open(&sk, &ct[..], &mut pt).unwrap();
        assert_eq!(pt, b"merhaba");
    }

    /// v4: etiketsiz, bayt dağılımı tekdüze; v3 isteğe bağlı yazılabilir; yanlış anahtar reddedilir.
    #[test]
    fn v4_is_label_free_and_uniform() {
        let (a, b) = (generate().unwrap(), generate().unwrap());
        let data = vec![0u8; 300_000];
        let mut ct = Vec::new();
        seal_with(&[a.public_key(), b.public_key()], SealOptions { pad: true, ..Default::default() }, &data[..], &mut ct)
            .unwrap();
        assert!(!crate::format::starts_with_known_magic(&ct));
        let mut hist = [0u64; 256];
        ct.iter().for_each(|&x| hist[x as usize] += 1);
        let e = ct.len() as f64 / 256.0;
        let chi: f64 = hist.iter().map(|&o| (o as f64 - e).powi(2) / e).sum();
        assert!(chi < 400.0, "chi2 {chi}");
        // Başlığın kendisi de (kapsüller) tekdüze: en üst bitler dahil.
        let hdr = &ct[..2 * V4_STANZA];
        let mut h2 = [0u64; 256];
        hdr.iter().for_each(|&x| h2[x as usize] += 1);
        let e2 = hdr.len() as f64 / 256.0;
        let chi2: f64 = h2.iter().map(|&o| (o as f64 - e2).powi(2) / e2).sum();
        assert!(chi2 < 400.0, "header chi2 {chi2}");
        for k in [&a, &b] {
            let mut pt = Vec::new();
            let info = open_full(k, &ct[..], &mut pt).unwrap();
            assert_eq!(pt, data);
            assert_eq!((info.version, info.recipients, info.threshold), (VERSION_V4, 2, None));
        }
        assert!(open(&generate().unwrap(), &ct[..], &mut Vec::new()).is_err());
        let mut v3 = Vec::new();
        seal_with(&[a.public_key()], SealOptions { labeled: true, ..Default::default() }, &b"hi"[..], &mut v3).unwrap();
        assert_eq!(&v3[..5], b"KPQF\x03");
        let mut pt = Vec::new();
        open(&a, &v3[..], &mut pt).unwrap();
        assert_eq!(pt, b"hi");
    }

    /// Eşik 2/3: tek anahtar açamaz; iki anahtar, ya da bir anahtar + bir parça açar; başka dosyanın
    /// parçası reddedilir; rekey tek kişiyle yapılamaz.
    #[test]
    fn threshold_two_of_three() {
        let keys: Vec<_> = (0..3).map(|_| generate().unwrap()).collect();
        let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
        let data = b"nukleer santral kodlari".repeat(1000);
        let opts = || SealOptions { threshold: Some(2), pad: true, ..Default::default() };
        let mut ct = Vec::new();
        seal_with(&pks, opts(), &data[..], &mut ct).unwrap();
        for k in &keys {
            let err = open_with(&[k], &[], &ct[..], &mut Vec::new()).err().unwrap();
            assert!(err.to_string().contains("needs 2 of its 3"), "{err}");
        }
        let mut pt = Vec::new();
        let info = open_with(&[&keys[2], &keys[0]], &[], &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        assert_eq!(info.threshold, Some(2));
        // Parça yoluyla: 1. kişi parçasını çıkarır, 3. kişi kendi anahtarı + parça ile açar.
        let part = open_part(&keys[1], &ct[..]).unwrap();
        assert_eq!(part.len(), PART_LEN);
        let mut pt = Vec::new();
        open_with(&[&keys[2]], &[&part[..]], &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        // Yalnızca parçalarla (anahtar sahibi olmayan birleştirici).
        let p0 = open_part(&keys[0], &ct[..]).unwrap();
        let mut pt = Vec::new();
        open_with(&[], &[&p0[..], &part[..]], &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        // Aynı pay iki kez sayılmaz.
        assert!(open_with(&[&keys[1]], &[&part[..]], &ct[..], &mut Vec::new()).is_err());
        // Başka dosyanın parçası.
        let mut other = Vec::new();
        seal_with(&pks, opts(), &data[..], &mut other).unwrap();
        let foreign = open_part(&keys[1], &other[..]).unwrap();
        assert!(open_with(&[&keys[2]], &[&foreign[..]], &ct[..], &mut Vec::new()).is_err());
        assert!(rekey(&keys[0], &pks, &ct[..], Vec::new()).is_err());
        // Eşiksiz dosyadan parça çıkarılamaz; geçersiz eşikler reddedilir.
        let mut plain = Vec::new();
        seal_to_many(&pks, &data[..], &mut plain).unwrap();
        assert!(open_part(&keys[0], &plain[..]).is_err());
        for k in [1u8, 4] {
            let o = SealOptions { threshold: Some(k), ..Default::default() };
            assert!(seal_with(&pks, o, &data[..], &mut Vec::new()).is_err());
        }
    }

    #[test]
    fn bound_files_give_every_recipient_the_same_key() {
        // Yeni (v3) anahtar: kart v4, dosya v7 (HQC'li) ve bağlı.
        let a = KeyMaterial::generate(0).unwrap();
        let b = KeyMaterial::generate(0).unwrap();
        assert!(a.requires_commitment() && a.kem().requires_commitment());
        let ca = PublicCard::parse(&a.public_card()).unwrap();
        assert_eq!(a.public_card()[4], CARD_V4);
        assert!(ca.pk.requires_commitment());
        assert!(public_from_bytes(&a.public_card()).unwrap().requires_commitment());
        let cb = PublicCard::parse(&b.public_card()).unwrap();
        let data = b"ayni icerik".to_vec();
        let mut ct = Vec::new();
        seal_with(&[ca.pk.clone(), cb.pk.clone()], SealOptions::default(), &data[..], &mut ct).unwrap();
        for k in [&a, &b] {
            let mut pt = Vec::new();
            assert_eq!(open_with(&[k.kem()], &[], &ct[..], &mut pt).unwrap().version, VERSION_V7);
            assert_eq!(pt, data);
        }
        // Eski (v2) anahtar + v4 kart: v6 (HQC'siz kart varsa) yine bağlı.
        let old = fixture_key("test.key");
        let mut ct6 = Vec::new();
        seal_with(&[old.public_key(), ca.pk.clone()], SealOptions::default(), &data[..], &mut ct6).unwrap();
        assert_eq!(open_with(&[&old], &[], &ct6[..], &mut Vec::new()).unwrap().version, VERSION_V6);
        assert_eq!(open_with(&[a.kem()], &[], &ct6[..], &mut Vec::new()).unwrap().version, VERSION_V6);
        // v1 `seal` v4 karta bağlı biçim yazar.
        let mut one = Vec::new();
        seal(&ca.pk, &data[..], &mut one).unwrap();
        assert_eq!(open_with(&[a.kem()], &[], &one[..], &mut Vec::new()).unwrap().version, VERSION_V7);
        // --labeled v4 karta yazılamaz.
        let labeled = SealOptions { labeled: true, ..Default::default() };
        assert!(seal_with(std::slice::from_ref(&ca.pk), labeled, &data[..], Vec::new()).is_err());

        // Kötü niyetli gönderen: alıcılara farklı dosya anahtarı veren v7 başlık.
        let (dek_a, dek_b) = ([1u8; 32], [2u8; 32]);
        let mut hdr = Vec::new();
        let mut block = Vec::new();
        for (pk, dek) in [(&ca.pk, &dek_a), (&cb.pk, &dek_b)] {
            let mut p = [0u8; V4_PAYLOAD];
            p[0] = KIND_KEY;
            p[1..3].copy_from_slice(&2u16.to_be_bytes());
            p[5..].copy_from_slice(dek);
            v4_stanza(pk, &p, &mut hdr, Some(&mut block), VERSION_V7).unwrap();
        }
        hdr.extend_from_slice(&block);
        hdr.extend_from_slice(&commit_of(&dek_a)[..]);
        let framed = || {
            crate::frame::FrameReader::new(&data[..], crate::frame::FrameOptions::default())
        };
        let mut forged = hdr.clone();
        crate::stream::seal_stream_stealth(&dek_a, V5_AAD, framed(), &mut forged).unwrap();
        assert!(open_with(&[a.kem()], &[], &forged[..], &mut Vec::new()).is_ok());
        let err = open_with(&[b.kem()], &[], &forged[..], &mut Vec::new()).err().expect("B must refuse");
        assert!(err.to_string().contains("commitment"), "{err}");

        // Sürüm düşürme: aynı saldırı eski (bağsız) v5 biçiminde; v3 anahtar reddeder.
        let mut legacy = v4_header(&[ca.pk.clone(), cb.pk.clone()], &dek_a, None, VERSION_V5).unwrap();
        crate::stream::seal_stream_stealth(&dek_a, V5_AAD, framed(), &mut legacy).unwrap();
        let err = open_with(&[a.kem()], &[], &legacy[..], &mut Vec::new()).err().expect("v3 key refuses v5");
        assert!(err.to_string().contains("older format"), "{err}");
        // Eski etiketli biçimler de reddedilir; v2 anahtar eski dosyaları açmaya devam eder.
        let mut v3file = Vec::new();
        let lab = SealOptions { labeled: true, ..Default::default() };
        seal_with(&[old.public_key()], lab, &data[..], &mut v3file).unwrap();
        assert!(open_with(&[&old], &[], &v3file[..], &mut Vec::new()).is_ok());
        let strict_old = HybridKemSecretKey::from_bytes(&old.to_bytes()).unwrap().with_commitment();
        assert!(open_with(&[&strict_old], &[], &v3file[..], &mut Vec::new()).err().unwrap().to_string().contains("older format"));

        // rekey: eski v5 dosya, v4 kartlı yeni alıcıya bağlı (v7) olarak taşınır.
        let v2 = KeyMaterial::from_seed(Zeroizing::new([9u8; 32]), 0);
        assert_eq!(v2.public_card()[4], CARD_V3);
        let mut old5 = Vec::new();
        seal_with(std::slice::from_ref(&v2.kem().public_key()), SealOptions::default(), &data[..], &mut old5).unwrap();
        assert_eq!(open_with(&[v2.kem()], &[], &old5[..], &mut Vec::new()).unwrap().version, VERSION_V5);
        let mut moved = Vec::new();
        rekey(v2.kem(), std::slice::from_ref(&ca.pk), &old5[..], &mut moved).unwrap();
        let mut pt = Vec::new();
        assert_eq!(open_with(&[a.kem()], &[], &moved[..], &mut pt).unwrap().version, VERSION_V7);
        assert_eq!(pt, data);
        // v1 dosya v4 karta bağlı biçimde yeniden şifrelenir; v3 etiketli (bağsız başlık) reddedilir.
        let mut v1f = Vec::new();
        seal(&old.public_key(), &data[..], &mut v1f).unwrap();
        let mut v1moved = Vec::new();
        rekey(&old, std::slice::from_ref(&ca.pk), &v1f[..], &mut v1moved).unwrap();
        assert_eq!(open_with(&[a.kem()], &[], &v1moved[..], &mut Vec::new()).unwrap().version, VERSION_V7);
        assert!(rekey(&old, std::slice::from_ref(&ca.pk), &v3file[..], Vec::new()).is_err());
        // v7 dosya rekey'den sonra da bağlı kalır.
        let mut again = Vec::new();
        rekey(a.kem(), &[v2.kem().public_key()], &moved[..], &mut again).unwrap();
        assert_eq!(open_with(&[v2.kem()], &[], &again[..], &mut Vec::new()).unwrap().version, VERSION_V7);

        // Kâğıt yedek: v3 anahtar v3 olarak, v2 anahtar v2 olarak geri gelir.
        let back = KeyMaterial::from_paper(&a.paper_payload().unwrap());
        assert!(back.requires_commitment());
        assert_eq!(back.public_card(), a.public_card());
        assert_eq!(back.to_bytes()[4], KEY_V3);
        let back2 = KeyMaterial::from_paper(&v2.paper_payload().unwrap());
        assert!(!back2.requires_commitment());
        assert_eq!(back2.public_card(), v2.public_card());
        // Anahtar payları da sürümü korur.
        let sh = split_key(&a, 2, 2).unwrap();
        assert!(combine_key(&[&sh[0], &sh[1]]).unwrap().requires_commitment());
        assert!(KeyMaterial::generate(PAPER_COMMITTED).is_err());
    }

    #[test]
    fn part_header_hash_labels_are_pinned() {
        // Eşik parçaları kullanıcıda duran dosyalardır: etiketler değişirse eski parçalar açılmaz.
        use sha2::Digest;
        for (v, label) in [
            (VERSION_V4, &b"kaotik-v4-header"[..]),
            (VERSION_V5, b"kaotik-v5-header"),
            (VERSION_V6, b"kaotik-v6-header"),
            (VERSION_V7, b"kaotik-v7-header"),
        ] {
            let want: [u8; 32] = sha2::Sha256::new().chain_update(label).chain_update(b"hdr").finalize().into();
            assert_eq!(v4_header_hash(b"hdr", v), want, "v{v}");
        }
    }

    #[test]
    fn threshold_shares_must_agree() {
        let keys: Vec<KeyMaterial> = (0..3).map(|_| KeyMaterial::generate(0).unwrap()).collect();
        let pks: Vec<HybridKemPublicKey> = keys.iter().map(|k| k.kem().public_key()).collect();
        let data = b"esik".to_vec();
        let mut ct = Vec::new();
        let opts = SealOptions { threshold: Some(2), ..Default::default() };
        seal_with(&pks, opts, &data[..], &mut ct).unwrap();
        let parts: Vec<_> = keys.iter().map(|k| open_part(k.kem(), &ct[..]).unwrap()).collect();
        assert!(parts.iter().all(|p| p[4] == 4), "v7 parts");
        let all: Vec<&[u8]> = parts.iter().map(|p| &p[..]).collect();
        let mut pt = Vec::new();
        open_with(&[], &all, &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        // Fazladan payın değeri değiştirilirse (sahte parça) birleştirme reddedilir.
        let mut bad = parts[2].to_vec();
        bad[PART_LEN - 1] ^= 1;
        let err = open_with(&[], &[&parts[0][..], &parts[1][..], &bad[..]], &ct[..], &mut Vec::new()).err().unwrap();
        assert!(err.to_string().contains("do not agree"), "{err}");
        // Seçilen iki paydan biri sahteyse dosya özeti yakalar.
        let err = open_with(&[], &[&parts[0][..], &bad[..]], &ct[..], &mut Vec::new()).err().unwrap();
        assert!(err.to_string().contains("commitment"), "{err}");
        // Aynı alıcının iki farklı payı.
        let err = open_with(&[keys[2].kem()], &[&parts[0][..], &bad[..]], &ct[..], &mut Vec::new()).err().unwrap();
        assert!(err.to_string().contains("disagree"), "{err}");
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Eşik parçası (`.part`): her uzunluk ve içerikte panik yok; kabul edilen parçada
    /// 2 ≤ k ≤ n ≤ 255 ve 1 ≤ x ≤ n (x = 0 sırrın kendisi olurdu).
    #[kani::proof]
    #[kani::unwind(34)]
    fn parse_part_never_panics() {
        let b: [u8; PART_LEN + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= b.len());
        if let Ok(p) = parse_part(&b[..len]) {
            assert!(len == PART_LEN);
            assert!((4..=7).contains(&p.version));
            assert!(p.n <= 255 && p.k >= 2 && usize::from(p.k) <= p.n);
            assert!(p.x >= 1 && usize::from(p.x) <= p.n);
        }
    }
}
