//! **Parolasız, anahtarla şifreleme** (dosya düzeyi).
//!
//! Parola yerine rastgele üretilmiş hibrit kuantum sonrası anahtar çifti kullanılır
//! (X25519 + ML-KEM-1024). Şifreleyen yalnızca alıcının **açık** anahtarını bilir; çözmek için
//! **gizli** anahtar dosyası gerekir. Parola tahmini diye bir saldırı yüzeyi yoktur: anahtar 256
//! bit rastgeledir, yapay zekâ destekli tahmin işe yaramaz.
//!
//! Güncel biçim (v3, [`seal_with`]): `"KPQF" || 3 || adet || sarmalar || KSTR(çerçeveler)` — gönderen
//! imzası, PADMÉ boyut gizleme ve ucuz alıcı değişikliği ([`rekey`]) içerir; ayrıntı [`crate::frame`].
//! Aşağıdaki v1/v2 biçimleri hâlâ okunur.
//!
//! Dosya biçimi (tek alıcı, v1): `"KPQF" || 1 || kem_ct || KSTR akışı`.
//! Çok alıcı (v2): `"KPQF" || 2 || adet(u16 BE) || adet × (kem_ct || sarılı_anahtar(48))
//! || KSTR akışı`. Rastgele bir dosya anahtarı her alıcının açık anahtarına ayrı ayrı sarılır;
//! akışın AAD'si başlığın tamamıdır (alıcı listesi değiştirilemez). — akış şifreleme sayesinde boyut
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

/// Açık anahtar (v1 ya da v2 kart). Son kullanma / iptal denetimi için [`PublicCard`].
pub fn public_from_bytes(b: &[u8]) -> Result<HybridKemPublicKey> {
    if b.len() == PUB_V2_HDR + KEM_PUBLIC_LEN && &b[..4] == PUB_MAGIC && b[4] == KEY_V2 {
        return HybridKemPublicKey::from_bytes(&b[PUB_V2_HDR..]);
    }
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
    if b.len() == SEC_V2_LEN && &b[..4] == SEC_MAGIC && b[4] == KEY_V2 {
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

// ───────────────────────── v2 anahtarlar: tohum, son kullanma, iptal ─────────────────────────

const KEY_V2: u8 = 2;
const SEC_V2_LEN: usize = 5 + 32 + 4;
const PUB_V2_HDR: usize = 5 + 4 + 32;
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
    /// `expires_days`: UNIX gün numarası, 0 = süresiz.
    pub fn generate(expires_days: u32) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::crypto::random_bytes(&mut *seed)?;
        Ok(Self::from_seed(seed, expires_days))
    }

    pub fn from_seed(seed: Zeroizing<[u8; 32]>, expires_days: u32) -> Self {
        Self { kem: HybridKemSecretKey::from_master_seed(&seed), seed: Some(seed), expires_days }
    }

    /// Kâğıt yedek yükünden (tohum || son kullanma).
    pub fn from_paper(p: &[u8; crate::paper::PAYLOAD_LEN]) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&p[..32]);
        Self::from_seed(seed, u32::from_be_bytes([p[32], p[33], p[34], p[35]]))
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
                v.push(KEY_V2);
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
        if b.len() == SEC_V2_LEN && &b[..4] == SEC_MAGIC && b[4] == KEY_V2 {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&b[5..37]);
            return Ok(Self::from_seed(seed, u32::from_be_bytes([b[37], b[38], b[39], b[40]])));
        }
        Ok(Self { kem: secret_from_bytes(b, None)?, seed: None, expires_days: 0 })
    }

    /// Açık anahtar kartı. v2: `"KPQP" || 2 || son_kullanma(u32 BE) || iptal_özeti(32) || açık_anahtar`.
    pub fn public_card(&self) -> Vec<u8> {
        let pk = self.kem.public_key();
        match &self.seed {
            None => public_to_bytes(&pk),
            Some(seed) => {
                let mut v = Vec::with_capacity(PUB_V2_HDR + KEM_PUBLIC_LEN);
                v.extend_from_slice(PUB_MAGIC);
                v.push(KEY_V2);
                v.extend_from_slice(&self.expires_days.to_be_bytes());
                v.extend_from_slice(&revocation_hash(&revocation_secret(seed)[..]));
                v.extend_from_slice(&pk.to_bytes());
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
        p[32..].copy_from_slice(&self.expires_days.to_be_bytes());
        Ok(p)
    }
}

/// Açık anahtar kartı (v1 ya da v2).
pub struct PublicCard {
    pub pk: HybridKemPublicKey,
    /// UNIX gün numarası; 0 = süresiz.
    pub expires_days: u32,
    rev_hash: Option<[u8; 32]>,
    raw: Vec<u8>,
}

impl PublicCard {
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() == PUB_V2_HDR + KEM_PUBLIC_LEN && &b[..4] == PUB_MAGIC && b[4] == KEY_V2 {
            let mut rh = [0u8; 32];
            rh.copy_from_slice(&b[9..41]);
            return Ok(Self {
                pk: HybridKemPublicKey::from_bytes(&b[PUB_V2_HDR..])?,
                expires_days: u32::from_be_bytes([b[5], b[6], b[7], b[8]]),
                rev_hash: Some(rh),
                raw: b.to_vec(),
            });
        }
        Ok(Self { pk: public_from_bytes(b)?, expires_days: 0, rev_hash: None, raw: b.to_vec() })
    }

    /// v2'de parmak izi **kartın tamamını** (son kullanma ve iptal özeti dahil) kapsar: süresi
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

/// Akışı alıcının açık anahtarına şifreler. Parola yok, boyut sınırı yok.
pub fn seal<R: Read, W: Write>(recipient: &HybridKemPublicKey, r: R, mut w: W) -> Result<()> {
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
pub fn split_secret(sk: &HybridKemSecretKey, k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    split_bytes(secret_to_bytes(sk), &sk.public_key(), k, n)
}

/// [`split_secret`], v2 anahtar için (tohum ve son kullanma da paylara girer).
pub fn split_key(km: &KeyMaterial, k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    split_bytes(km.to_bytes(), &km.kem().public_key(), k, n)
}

fn split_bytes(mut secret: Zeroizing<Vec<u8>>, pk: &HybridKemPublicKey, k: u8, n: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let check = share_check(&secret);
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

/// [`combine_shares`]; v2 anahtarda tohum ve son kullanma da geri gelir.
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

/// Gönderim seçenekleri (v3).
#[derive(Default)]
pub struct SealOptions<'a> {
    /// Gönderen imzası (üç aile: Ed25519 + ML-DSA-87 + SLH-DSA). Alıcı listesine bağlanır.
    pub signer: Option<&'a crate::signfile::SigningKey>,
    /// Şifreli üst bilgi (ör. klasör arşivi işareti).
    pub meta: Option<Vec<u8>>,
    /// PADMÉ boyut gizleme.
    pub pad: bool,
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
    for st in stanzas.chunks_exact(STANZA_LEN) {
        let (ct, rest) = st.split_at(KEM_CIPHERTEXT_LEN);
        let (wrapped, tag) = rest.split_at(32);
        // Yanlış alıcıda ML-KEM örtük ret: rastgele sır → sarmayı açamaz → sonraki.
        let ss = sk.decapsulate(ct)?;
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

/// Alıcılar için imza bağlamı: alıcı kimliklerinin art arda dizilişi.
fn recipients_ctx(recipients: &[HybridKemPublicKey]) -> Vec<u8> {
    recipients.iter().flat_map(|pk| crate::frame::recipient_id(&pk.to_bytes())).collect()
}

/// v3: bir ya da çok alıcıya; isteğe bağlı gönderen imzası, PADMÉ dolgusu ve şifreli üst bilgi.
///
/// Biçim: `"KPQF" || 3 || adet(u16 BE) || adet × (kem_ct || sarılı_anahtar(48)) || KSTR(çerçeveler)`.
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
    let hdr = v3_header(recipients, &dek)?;
    let framed = crate::frame::FrameReader::new(
        r,
        crate::frame::FrameOptions { meta: opts.meta, signer: opts.signer, ctx: recipients_ctx(recipients), pad: opts.pad, pad_to: None },
    );
    w.write_all(&hdr)?;
    crate::stream::seal_stream(&dek, V3_AAD, framed, w)
}

/// Birden çok alıcıya, boyutu PADMÉ ile gizleyerek şifreler (v3, imzasız).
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

/// Tüm sürümleri (v1/v2/v3) çözer ve imza / üst bilgi bilgisini döndürür. İmza varsa ve
/// geçersizse hata döner. `Ok` dönmeden çıktı kesin kabul edilmemelidir (akış; çağıran geçici
/// dosyaya yazıp başarıda taşımalıdır).
pub fn open_full<R: Read, W: Write>(sk: &HybridKemSecretKey, mut r: R, w: W) -> Result<OpenInfo> {
    let (version, recipients, stanzas) = read_header(&mut r)?;
    let mut info = OpenInfo { version, recipients, signer: None, signed_for_me: None, meta: None, data_len: 0 };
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
                info.signed_for_me = Some(fi.ctx.chunks_exact(32).any(|c| c == me));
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
/// v3'te yalnızca başlık yeniden yazılır: gövde (ve varsa gönderen imzası) olduğu gibi kopyalanır,
/// GiB'larca dosya için bile anlıktır. Gövde burada doğrulanmaz; açılışta doğrulanır. v1/v2 dosyalar
/// bellekte boru üzerinden çözülüp v3 olarak yeniden şifrelenir (düz metin diske yazılmaz).
pub fn rekey<R: Read + Send, W: Write + Send>(
    sk: &HybridKemSecretKey,
    new_recipients: &[HybridKemPublicKey],
    mut r: R,
    mut w: W,
) -> Result<()> {
    check_count(new_recipients.len())?;
    let mut magic = [0u8; 5];
    r.read_exact(&mut magic).map_err(|_| Error::Format("Not a Kaotik key-encrypted file".into()))?;
    if magic[..4] == FILE_MAGIC[..] && magic[4] == VERSION_V3 {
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
    let (pr, pw) = std::io::pipe()?;
    std::thread::scope(|s| {
        let opener = s.spawn(move || open(sk, r, pw));
        let sealed = seal_to_many(new_recipients, pr, w);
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
        assert_eq!(one[4], VERSION_V3);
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

    #[test]
    fn old_formats_still_open_and_rekey_to_v3() {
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
            assert_eq!(re[4], VERSION_V3);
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
        let opts = SealOptions { signer: Some(&alice), pad: true, meta: Some(b"x".to_vec()) };
        let mut ct = Vec::new();
        seal_with(&[bob.public_key()], opts, &data[..], &mut ct).unwrap();
        // Boyut kovaya yuvarlandı: 900 bayt farklı dosya aynı boyutta.
        let mut ct2 = Vec::new();
        seal_with(&[bob.public_key()], SealOptions { signer: Some(&alice), pad: true, meta: Some(b"x".to_vec()) }, &data[..1_000_003 - 900], &mut ct2).unwrap();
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
        assert_eq!(fwd.len() - ct.len(), STANZA_LEN, "header-only rekey");
        assert_eq!(fwd[fwd.len() - 1000..], ct[ct.len() - 1000..]);
        let mut pt = Vec::new();
        let info = open_full(&mallory, &fwd[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        assert_eq!(info.signed_for_me, Some(false));
        assert!(open(&bob, &fwd[..], &mut Vec::new()).is_err(), "old recipient removed");
        assert_eq!(inspect(&fwd[..]).unwrap(), (VERSION_V3, 2));

        // Gövdenin bir baytı → reddedilir (imza ya da AEAD).
        let mut bad = ct.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert!(open(&bob, &bad[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn v2_keys_cards_expiry_revocation_and_shares() {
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
        // Paylar v2 anahtarı (tohum dahil) taşır; v1 paylar ve dosyalar çalışmaya devam eder.
        let shares = split_key(&km, 2, 3).unwrap();
        let got = combine_key(&[&shares[2], &shares[0]]).unwrap();
        assert_eq!(&got.to_bytes()[..], &km.to_bytes()[..]);
        let v1 = fixture_key("test.key");
        assert!(KeyMaterial::from_bytes(&secret_to_bytes(&v1), None).unwrap().revocation().is_err());
        // v2 anahtarla seal/open.
        let mut ct = Vec::new();
        seal_to_many(std::slice::from_ref(&card.pk), &b"merhaba"[..], &mut ct).unwrap();
        let sk = secret_from_bytes(&km.to_bytes(), None).unwrap();
        let mut pt = Vec::new();
        open(&sk, &ct[..], &mut pt).unwrap();
        assert_eq!(pt, b"merhaba");
    }
}
