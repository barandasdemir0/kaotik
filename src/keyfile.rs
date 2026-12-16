//! **Parolasız, anahtarla şifreleme** (dosya düzeyi).
//!
//! Parola yerine rastgele üretilmiş hibrit kuantum sonrası anahtar çifti kullanılır
//! (X25519 + ML-KEM-1024). Şifreleyen yalnızca alıcının **açık** anahtarını bilir; çözmek için
//! **gizli** anahtar dosyası gerekir. Parola tahmini diye bir saldırı yüzeyi yoktur: anahtar 256
//! bit rastgeledir, yapay zekâ destekli tahmin işe yaramaz.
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
    let mut secret = secret_to_bytes(sk);
    let check = share_check(&secret);
    secret.extend_from_slice(&check);
    let mut set_id = [0u8; 16];
    crate::crypto::random_bytes(&mut set_id)?;
    let pk_hash = share_pk_hash(&sk.public_key());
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
    let bad = |m: &str| Error::Format(format!("Key shares: {m}"));
    let first = shares.first().ok_or_else(|| bad("no shares given"))?;
    let valid = |b: &[u8]| b.len() == SHARE_HDR + SHARE_BODY && &b[..4] == SHARE_MAGIC && b[4] == SHARE_VERSION;
    if !valid(first) {
        return Err(bad("not a Kaotik key share"));
    }
    let k = first[5] as usize;
    let mut picked: Vec<(u8, &[u8])> = Vec::with_capacity(k);
    for b in shares {
        if !valid(b) {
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
    let sk = secret_from_bytes(secret, None).map_err(|_| bad("shares are corrupted"))?;
    if share_pk_hash(&sk.public_key())[..] != first[23..SHARE_HDR] {
        return Err(bad("shares are corrupted or forged"));
    }
    Ok(sk)
}

/// Akışı birden çok alıcıya şifreler (her alıcı kendi gizli anahtarıyla açar). Tek alıcıda
/// [`seal`] ile aynı (v1) biçimi yazar.
pub fn seal_to_many<R: Read, W: Write>(recipients: &[HybridKemPublicKey], r: R, mut w: W) -> Result<()> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    match recipients.len() {
        0 => return Err(Error::Format("At least one recipient is required".into())),
        1 => return seal(&recipients[0], r, w),
        n if n > MAX_RECIPIENTS => return Err(Error::Format("Too many recipients".into())),
        _ => {}
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    crate::crypto::random_bytes(&mut *dek)?;
    let mut hdr = Vec::with_capacity(7 + recipients.len() * STANZA_LEN);
    hdr.extend_from_slice(FILE_MAGIC);
    hdr.push(VERSION_MULTI);
    hdr.extend_from_slice(&(recipients.len() as u16).to_be_bytes());
    for pk in recipients {
        let (ct, ss) = pk.encapsulate()?;
        let wrap = hybrid::derive_subkey(&ss[..], b"kpqf2 wrap", &ct);
        let mut wrapped = *dek;
        // Sarma anahtarı her kapsülleme için yenidir: sabit nonce güvenlidir.
        let tag = chacha20poly1305::XChaCha20Poly1305::new((&*wrap).into())
            .encrypt_inout_detached(&chacha20poly1305::XNonce::default(), &ct, (&mut wrapped[..]).into())
            .map_err(|_| Error::Crypto("Encryption failed".into()))?;
        hdr.extend_from_slice(&ct);
        hdr.extend_from_slice(&wrapped);
        hdr.extend_from_slice(&tag);
    }
    w.write_all(&hdr)?;
    crate::stream::seal_stream(&dek, &hdr, r, w)
}

fn open_multi<R: Read, W: Write>(sk: &HybridKemSecretKey, mut r: R, w: W) -> Result<()> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    let bad = || Error::Crypto("Decryption failed".into());
    let mut cnt = [0u8; 2];
    r.read_exact(&mut cnt).map_err(|_| bad())?;
    let n = u16::from_be_bytes(cnt) as usize;
    if !(2..=MAX_RECIPIENTS).contains(&n) {
        return Err(Error::Format("Invalid recipient count".into()));
    }
    let mut hdr = Vec::with_capacity(7 + n * STANZA_LEN);
    hdr.extend_from_slice(FILE_MAGIC);
    hdr.push(VERSION_MULTI);
    hdr.extend_from_slice(&cnt);
    let start = hdr.len();
    hdr.resize(start + n * STANZA_LEN, 0);
    r.read_exact(&mut hdr[start..]).map_err(|_| bad())?;
    let mut dek: Option<Zeroizing<[u8; 32]>> = None;
    for st in hdr[start..].chunks_exact(STANZA_LEN) {
        let (ct, rest) = st.split_at(KEM_CIPHERTEXT_LEN);
        let (wrapped, tag) = rest.split_at(32);
        // Yanlış alıcıda ML-KEM örtük ret: rastgele sır → sarmayı açamaz → sonraki.
        let ss = sk.decapsulate(ct)?;
        let wrap = hybrid::derive_subkey(&ss[..], b"kpqf2 wrap", ct);
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(wrapped);
        let tag = <&chacha20poly1305::Tag>::try_from(tag).map_err(|_| bad())?;
        if chacha20poly1305::XChaCha20Poly1305::new((&*wrap).into())
            .decrypt_inout_detached(&chacha20poly1305::XNonce::default(), ct, (&mut k[..]).into(), tag)
            .is_ok()
        {
            dek = Some(k);
            break;
        }
    }
    let dek = dek.ok_or_else(bad)?;
    crate::stream::open_stream(&dek, &hdr, r, w)
}

/// [`seal`] / [`seal_to_many`] çıktısını gizli anahtarla çözer. `Ok` dönmeden çıktı kesin kabul edilmemelidir
/// (akış; çağıran geçici dosyaya yazıp başarıda taşımalıdır).
pub fn open<R: Read, W: Write>(sk: &HybridKemSecretKey, mut r: R, w: W) -> Result<()> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).map_err(|_| Error::Format("Not a Kaotik key-encrypted file".into()))?;
    if &hdr[..4] == FILE_MAGIC && hdr[4] == VERSION_MULTI {
        return open_multi(sk, r, w);
    }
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
        // Alıcı listesi (başlık) değiştirilemez; kesme yakalanır.
        let mut bad = ct.clone();
        bad[10] ^= 1;
        assert!(open(&keys[2], &bad[..], &mut Vec::new()).is_err());
        assert!(open(&keys[0], &ct[..ct.len() - 1], &mut Vec::new()).is_err());
        // Tek alıcı: v1 biçimi (önceki sürümle uyumlu).
        let mut one = Vec::new();
        seal_to_many(&pks[..1], &data[..], &mut one).unwrap();
        assert_eq!(one[4], VERSION);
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
}
