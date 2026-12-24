//! Hibrit (klasik + kuantum sonrası) kripto katmanı — uygulamalara gömülmek için.
//!
//! Tasarım ilkesi: **iki bağımsız matematik problemine birden** dayanmak. Saldırganın
//! hem eliptik eğriyi (X25519 / Ed25519) **hem de** kafes problemini (ML-KEM-1024 /
//! ML-DSA-87, NIST FIPS 203/204, en yüksek güvenlik kategorisi 5) kırması gerekir.
//! Biri ileride kırılsa bile diğeri korumaya devam eder. Dosya şifrelemede (seal v5/v7) üçüncü,
//! kod tabanlı bir aile de eklenir: HQC-256.
//!
//! | İşlev | Algoritma |
//! |-------|-----------|
//! | Simetrik şifreleme (`seal`/`open`) | XChaCha20-Poly1305 (256-bit anahtar, 192-bit rastgele nonce) |
//! | Anahtar anlaşması (`HybridKem*`) | X25519 + ML-KEM-1024, X-Wing tarzı birleştirici (HKDF-SHA512) |
//! | İmza (`HybridSign*`) | Ed25519 (strict) + ML-DSA-87 (hedged); **ikisi de** geçerli olmalı |
//! | Açık anahtarla şifreleme (`seal_to`/`open_from`) | Hibrit KEM + XChaCha20-Poly1305, KEM şifreli metni AAD'ye bağlı |
//!
//! Tüm gizli anahtarlar `Zeroize` ile bellekten silinir; serileştirme sabit uzunluktadır.

use crate::crypto::{clean_depth, clean_stack, random_bytes, DEEP_STACK, KEM_STACK};
use crate::error::{Error, Result};
use crate::prelude::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use libcrux_ml_dsa::ml_dsa_87 as mldsa;
use libcrux_ml_kem::mlkem1024 as mlkem;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Uzun ömürlü sır: kutudadır, taşınırken yalnızca gösterici kopyalanır. Değer olarak tutulan bir
/// anahtar her taşımada (dönüş değeri, `Option`, yapı alanı) yığında silinmeyen bir kopya bırakır.
pub type SecretBox<const N: usize> = Box<Zeroizing<[u8; N]>>;

pub(crate) fn secret_box<const N: usize>(b: &[u8]) -> SecretBox<N> {
    let mut s = Box::new(Zeroizing::new([0u8; N]));
    s.copy_from_slice(b);
    s
}

pub(crate) fn random_box<const N: usize>() -> Result<SecretBox<N>> {
    let mut s = secret_box(&[0; N]);
    random_bytes(&mut s[..])?;
    Ok(s)
}

/// Protokol/suite etiketi; tüm türetmelerde alan ayırıcı (domain separation) olarak kullanılır.
pub const SUITE: &[u8] = b"KAOTIK-HYBRID-v1/X25519+MLKEM1024/Ed25519+MLDSA87/XChaCha20Poly1305/HKDF-SHA512";

pub const KEY_LEN: usize = 32;
pub const SEAL_VERSION: u8 = 1;
const XNONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// `seal` çıktısı ek yükü: sürüm + nonce + etiket.
pub const SEAL_OVERHEAD: usize = 1 + XNONCE_LEN + TAG_LEN;

const MLKEM_SEED_LEN: usize = 64;
const MLKEM_EK_LEN: usize = 1568;
const MLKEM_CT_LEN: usize = 1568;
const MLDSA_VK_LEN: usize = 2592;
const MLDSA_SIG_LEN: usize = 4627;

pub const KEM_PUBLIC_LEN: usize = 32 + MLKEM_EK_LEN;
pub const KEM_SECRET_LEN: usize = 32 + MLKEM_SEED_LEN;
pub const KEM_CIPHERTEXT_LEN: usize = 32 + MLKEM_CT_LEN;
/// Gizli (rastgeleden ayırt edilemez) şifreli metin: Elligator 2 temsilcisi + Kemeleon.
pub const STEALTH_CT_LEN: usize = 32 + crate::stealth::KEMELEON_LEN;
/// HQC-256 (NIST seçimi, FIPS 207 olarak planlanıyor; kod tabanlı — üçüncü bağımsız matematik ailesi) açık anahtarı.
pub const HQC_PUBLIC_LEN: usize = hqc_kem::hqc256::PUBLIC_KEY_SIZE;
/// HQC-256 şifreli metni: u (7205 bayt, n = 57637 bit) || v (7200 bayt) || tuz (16 bayt).
pub const HQC_CT_LEN: usize = hqc_kem::hqc256::CIPHERTEXT_SIZE;
/// u'nun son baytı: üst 3 biti dolgudur (57637 = 7205·8 − 3). Gizli kipte rastgele doldurulur.
const HQC_U_LAST: usize = 7204;
const HQC_PAD_MASK: u8 = 0xE0;
/// HQC-256 açık anahtarında `s` vektörünün başı (önce 32 baytlık tohum gelir).
const HQC_S_START: usize = 32;

/// `u`'nun 57637 anlamlı bitinin paritesi (dolgu bitleri hariç). `v` için `s` de aynı düzende.
fn hqc_vec_parity(v: &[u8]) -> u8 {
    let x = v[..HQC_U_LAST].iter().fold(v[HQC_U_LAST] & !HQC_PAD_MASK, |a, b| a ^ b);
    (x.count_ones() & 1) as u8
}

/// `u ← u + J`, J = 1 + x + … + x^(n−1) (anlamlı bitlerin tümü). n tek olduğundan pariteyi çevirir.
///
/// Neden: F₂[x]/(xⁿ−1)'de x = 1'de değerlendirme halka homomorfizmasıdır; `u = r₁ + h·r₂` ve
/// ağırlıklar tek (r₁, r₂, e: 149; x, y: 131) olduğundan parite(u) = 1 + parite(h) = parite(s) olur: açık anahtarı bilen
/// her v5 dosyayı rastgele bayttan (1 bit/dosya) ayırt eder. Şifreleyici J'yi yarı olasılıkla ekler,
/// çözücü pariteyi `s`'ninkine getirip çıkarır; böylece parite düzgün dağılır. HQC'de (xⁿ−1)/(x−1)
/// indirgenemez seçildiğinden başka böyle bir doğrusal işlev yoktur.
fn hqc_flip_u(u: &mut [u8]) {
    for b in &mut u[..HQC_U_LAST] {
        *b ^= 0xFF;
    }
    u[HQC_U_LAST] ^= !HQC_PAD_MASK;
}
/// Üç aileli gizli şifreli metin: [`STEALTH_CT_LEN`] || HQC-256 (dolgu bitleri rastgele).
pub const STEALTH3_CT_LEN: usize = STEALTH_CT_LEN + HQC_CT_LEN;
pub const SIGN_PUBLIC_LEN: usize = 32 + MLDSA_VK_LEN;
pub const SIGN_SECRET_LEN: usize = 32 + 32;
pub const SIGNATURE_LEN: usize = 64 + MLDSA_SIG_LEN;

fn crypto_err() -> Error {
    Error::Crypto("Decryption failed".into())
}

fn random_array<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut buf = Zeroizing::new([0u8; N]);
    random_bytes(&mut buf[..])?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Simetrik: seal / open
// ---------------------------------------------------------------------------

/// Yeni rastgele 256-bit simetrik anahtar.
pub fn generate_key() -> Result<SecretBox<KEY_LEN>> {
    random_box()
}

/// Kaotik'in kendi imza bağlamları `kaotik` ile başlar (dosya imzası, ratchet ön anahtarı, grup …).
/// Genel imza API'leri (FFI, wasm) bunları dışarıdan imzalatmaz: aynı kimlik anahtarıyla uygulama
/// verisi imzalanırken kütüphane içi bir ileti üretilemesin.
pub fn is_internal_context(ctx: &[u8]) -> bool {
    ctx.starts_with(b"kaotik")
}

/// Ham anahtarla kimlik doğrulamalı şifreleme. `aad` şifrelenmez ama doğrulanır
/// (ör. sohbet id'si, gönderen, mesaj sırası). Çıktı: `ver(1) || nonce(24) || ct || tag(16)`.
///
/// Parola türetme veya yapay bekleme yoktur; mesaj başına mikro saniyeler mertebesindedir.
pub fn seal(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_array::<XNONCE_LEN>()?;
    let nonce = XNonce::from(*nonce);
    let full_aad = [&[SEAL_VERSION][..], aad].concat();
    let payload = Payload { msg: plaintext, aad: &full_aad };
    let ct = clean_stack(|| XChaCha20Poly1305::new(key.into()).encrypt(&nonce, payload))
        .map_err(|_| Error::Crypto("Encryption failed".into()))?;
    Ok([&[SEAL_VERSION][..], &nonce[..], &ct].concat())
}

/// `seal` çıktısını açar. Yanlış anahtar, değiştirilmiş veri veya farklı `aad` → hata.
pub fn open(key: &[u8; KEY_LEN], sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < SEAL_OVERHEAD || sealed[0] != SEAL_VERSION {
        return Err(crypto_err());
    }
    let nonce = &XNonce::try_from(&sealed[1..1 + XNONCE_LEN]).map_err(|_| crypto_err())?;
    let full_aad = [&[SEAL_VERSION][..], aad].concat();
    let payload = Payload { msg: &sealed[1 + XNONCE_LEN..], aad: &full_aad };
    clean_stack(|| XChaCha20Poly1305::new(key.into()).decrypt(nonce, payload))
        .map(Zeroizing::new)
        .map_err(|_| crypto_err())
}

// ---------------------------------------------------------------------------
// Hibrit KEM: X25519 + ML-KEM-1024
// ---------------------------------------------------------------------------

/// Hibrit KEM gizli anahtarı (X25519 skaler + ML-KEM-1024 tohumu; ana tohumdan türetilmişse
/// ayrıca HQC-256 tohumu). Bellekten otomatik silinir.
#[derive(Clone)]
pub struct HybridKemSecretKey {
    x25519: SecretBox<32>,
    mlkem_seed: SecretBox<MLKEM_SEED_LEN>,
    hqc_seed: Option<SecretBox<32>>,
    /// Tohumdan bir kez üretilen HQC çözme anahtarı (kendi `Drop`'unda silinir).
    hqc_dk: OnceLock<Box<hqc_kem::hqc256::DecapsulationKey>>,
    /// v3 gizli anahtar / v4 kart: yalnızca dosya anahtarına bağlı (v6/v7) dosyaları açar.
    committed: bool,
}

/// Her alanı kendi `Drop`'unda silinir.
impl ZeroizeOnDrop for HybridKemSecretKey {}

/// Hibrit KEM açık anahtarı; karşı tarafa paylaşılır. `hqc` yalnızca v3/v4 kartlarda vardır;
/// kimlik ve parmak izi ([`to_bytes`](Self::to_bytes)) onu kapsamaz.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridKemPublicKey {
    x25519: [u8; 32],
    mlkem: Vec<u8>,
    hqc: Option<Vec<u8>>,
    /// v4 kart: bu alıcıya yalnızca dosya anahtarına bağlı (v6/v7) dosya yazılır.
    committed: bool,
}

/// FIPS 203 ML-KEM.KeyGen_internal(d, z): 64 baytlık tohum `d || z`. Gizli anahtar düşerken
/// libcrux tarafından sıfırlanır.
fn mlkem_keypair(seed: &[u8; MLKEM_SEED_LEN]) -> mlkem::MlKem1024KeyPair {
    mlkem::generate_key_pair(*seed)
}

/// Açık anahtarı uzunluk ve FIPS 203 modulus kontrolüyle ayrıştırır.
fn mlkem_ek(b: &[u8]) -> Result<mlkem::MlKem1024PublicKey> {
    let ek = mlkem::MlKem1024PublicKey::try_from(b).map_err(|_| Error::Format("Invalid ML-KEM public key".into()))?;
    if !mlkem::validate_public_key(&ek) {
        return Err(Error::Format("Invalid ML-KEM public key".into()));
    }
    Ok(ek)
}

/// FIPS 203 ML-KEM.Encaps: yeni 32 baytlık rastgelelikle `(ct, ss)`.
fn mlkem_encaps(ek: &[u8]) -> Result<(Vec<u8>, SecretBox<32>)> {
    let ek = mlkem_ek(ek)?;
    let m = random_array::<32>()?;
    let (ct, ss) = mlkem::encapsulate(&ek, *m);
    Ok((ct.as_slice().to_vec(), Box::new(Zeroizing::new(ss))))
}

impl HybridKemSecretKey {
    pub fn generate() -> Result<Self> {
        Ok(Self { x25519: random_box()?, mlkem_seed: random_box()?, hqc_seed: None, hqc_dk: Default::default(), committed: false })
    }

    /// 32 baytlık ana tohumdan belirlenimci anahtar (kâğıt yedek: tohum yeter). Üç bileşenin
    /// tohumu HKDF-SHA512 ile bağımsız türetilir.
    pub fn from_master_seed(seed: &[u8; 32]) -> Self {
        fn part<const N: usize>(hk: &Hkdf<Sha512>, label: &[u8]) -> SecretBox<N> {
            let mut s = secret_box(&[0; N]);
            hk.expand(label, &mut s[..]).expect("N <= 255*64");
            s
        }
        clean_stack(|| {
            let hk = Hkdf::<Sha512>::new(Some(b"kaotik-kem-seed-v1"), seed);
            let (x25519, mlkem_seed) = (part(&hk, b"x25519"), part(&hk, b"ml-kem-1024"));
            Self { x25519, mlkem_seed, hqc_seed: Some(part(&hk, b"hqc-256")), hqc_dk: Default::default(), committed: false }
        })
    }

    /// Anahtarın HQC-256 bileşeni var mı (ana tohumdan türetilmiş v2/v3 anahtarlar)?
    pub fn has_hqc(&self) -> bool {
        self.hqc_seed.is_some()
    }

    /// Yalnızca dosya anahtarına bağlı (v6/v7) dosyaları açan anahtar (v3 gizli anahtar).
    pub fn requires_commitment(&self) -> bool {
        self.committed
    }

    /// Anahtarı "yalnızca bağlı dosyalar" kipine alır; açık anahtarı da bunu taşır.
    pub fn with_commitment(mut self) -> Self {
        self.committed = true;
        self
    }

    fn hqc_dk(&self) -> Option<&hqc_kem::hqc256::DecapsulationKey> {
        let seed = self.hqc_seed.as_ref()?;
        Some(self.hqc_dk.get_or_init(|| clean_depth::<DEEP_STACK, _>(|| Box::new(hqc_kem::hqc256::generate_key_deterministic(seed).1))))
    }

    pub fn public_key(&self) -> HybridKemPublicKey {
        clean_depth::<KEM_STACK, _>(|| self.compute_public())
    }

    fn compute_public(&self) -> HybridKemPublicKey {
        let x_pub = x25519_dalek::x25519(**self.x25519, x25519_dalek::X25519_BASEPOINT_BYTES);
        let ek = mlkem_keypair(&self.mlkem_seed).public_key().as_slice().to_vec();
        let hqc = self.hqc_dk().map(|dk| dk.encapsulation_key().as_ref().to_vec());
        HybridKemPublicKey { x25519: x_pub, mlkem: ek, hqc, committed: self.committed }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([&self.x25519[..], &self.mlkem_seed[..]].concat())
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != KEM_SECRET_LEN {
            return Err(Error::Format("Invalid KEM secret key length".into()));
        }
        let (x, s) = b.split_at(32);
        Ok(Self { x25519: secret_box(x), mlkem_seed: secret_box(s), hqc_seed: None, hqc_dk: Default::default(), committed: false })
    }

    /// Kapsüllenmiş anahtarı açar ve ortak 32 baytlık sırrı döndürür.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<SecretBox<32>> {
        if ct.len() != KEM_CIPHERTEXT_LEN {
            return Err(crypto_err());
        }
        clean_depth::<KEM_STACK, _>(|| self.decapsulate_parts(ct))
    }

    fn decapsulate_parts(&self, ct: &[u8]) -> Result<SecretBox<32>> {
        let (ct_x, ct_m) = ct.split_at(32);
        let mut ct_x_arr = [0u8; 32];
        ct_x_arr.copy_from_slice(ct_x);
        let ss_x = Zeroizing::new(x25519_dalek::x25519(**self.x25519, ct_x_arr));
        if bool::from(ss_x.ct_eq(&[0u8; 32])) {
            return Err(crypto_err());
        }
        let kp = mlkem_keypair(&self.mlkem_seed);
        let ct = mlkem::MlKem1024Ciphertext::try_from(ct_m).map_err(|_| crypto_err())?;
        let ss_m = Zeroizing::new(mlkem::decapsulate(kp.private_key(), &ct));
        let x_pub = x25519_dalek::x25519(**self.x25519, x25519_dalek::X25519_BASEPOINT_BYTES);
        Ok(combine(&ss_m[..], &ss_x[..], ct_x, &x_pub, ct_m, kp.public_key().as_slice()))
    }
}

impl HybridKemSecretKey {
    /// [`HybridKemPublicKey::encapsulate_stealth`] çıktısını açar. Her girdi geçerli bir şifreli
    /// metne çözülür; yanlış alıcıda ML-KEM örtük ret rastgele bir sır üretir.
    pub fn decapsulate_stealth(&self, ct: &[u8]) -> Result<SecretBox<32>> {
        if ct.len() != STEALTH_CT_LEN {
            return Err(crypto_err());
        }
        let rep: [u8; 32] = ct[..32].try_into().expect("32");
        let ct_x = crate::stealth::elligator_decode(&rep);
        self.decapsulate(&[&ct_x[..], &crate::stealth::kemeleon_decode(&ct[32..])].concat())
    }

    /// [`HybridKemPublicKey::encapsulate_stealth3`] çıktısını açar (HQC bileşeni gerekir).
    /// HQC çözme örtük reddir: yanlış alıcıda rastgele bir sır çıkar.
    pub fn decapsulate_stealth3(&self, ct: &[u8]) -> Result<SecretBox<32>> {
        if ct.len() != STEALTH3_CT_LEN {
            return Err(crypto_err());
        }
        let (ct_h, ct_q) = ct.split_at(STEALTH_CT_LEN);
        let ss_h = self.decapsulate_stealth(ct_h)?;
        self.decapsulate_hqc3(&ss_h, ct_h, ct_q)
    }

    /// İki aşamalı açma için: hibrit sır `ss_h` ([`decapsulate_stealth`](Self::decapsulate_stealth)
    /// ile `ct_h`'den) zaten biliniyorsa HQC kısmını ekleyip üç aileli sırrı verir.
    pub fn decapsulate_hqc3(&self, ss_h: &[u8; 32], ct_h: &[u8], ct_q: &[u8]) -> Result<SecretBox<32>> {
        let dk = self.hqc_dk().ok_or_else(|| Error::Format("This file needs the key's HQC part (a v2/v3 key made from a seed)".into()))?;
        if ct_q.len() != HQC_CT_LEN {
            return Err(crypto_err());
        }
        let mut q = Zeroizing::new(ct_q.to_vec());
        q[HQC_U_LAST] &= !HQC_PAD_MASK;
        // Gerçek `u`'nun paritesi her zaman `s`'ninkidir: tutmuyorsa şifreleyici J eklemiştir.
        // Eski dosyalarda tutar ve hiçbir şey değişmez.
        let pk_q = dk.encapsulation_key();
        if hqc_vec_parity(&q) != hqc_vec_parity(&pk_q.as_ref()[HQC_S_START..]) {
            hqc_flip_u(&mut q);
        }
        clean_depth::<DEEP_STACK, _>(|| {
            let ct = hqc_kem::hqc256::Ciphertext::try_from(&q[..]).map_err(|_| crypto_err())?;
            Ok(combine3(&ss_h[..], dk.decapsulate(&ct).as_ref(), ct_h, &q, pk_q.as_ref()))
        })
    }
}

/// Üçüncü aile birleştiricisi: hibrit sır (X25519 + ML-KEM, kendi transkriptine bağlı) ile HQC
/// sırrı, HQC şifreli metni ve açık anahtarı. Üç aileden **herhangi biri** sağlam kaldıkça çıktı
/// rastgeledir.
fn combine3(ss_h: &[u8], ss_q: &[u8], ct_h: &[u8], ct_q: &[u8], pk_q: &[u8]) -> SecretBox<32> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_h);
    ikm[32..].copy_from_slice(ss_q);
    let mut h = Sha512::new();
    for part in [ct_h, ct_q, pk_q] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    derive_subkey(&ikm[..], b"kaotik-kem3/x25519+mlkem1024+hqc256", &h.finalize())
}

impl HybridKemPublicKey {
    /// [`encapsulate`](Self::encapsulate) ile aynı güvenlik, ama şifreli metin rastgele bayttan
    /// ayırt edilemez (bkz. `stealth`). Ortak sır, standart biçimdeki şifreli metne bağlanır.
    pub fn encapsulate_stealth(&self) -> Result<(Vec<u8>, SecretBox<32>)> {
        clean_depth::<KEM_STACK, _>(|| {
            let (eph, ct_x, rep) = crate::stealth::stealth_ephemeral()?;
            let (ct_m, ss) = self.encapsulate_from(&eph, &ct_x)?;
            Ok(([&rep[..], &crate::stealth::kemeleon_encode(&ct_m)?].concat(), ss))
        })
    }

    /// Geçici skaler `eph` ve açık karşılığı `ct_x` ile: (ML-KEM şifreli metni, birleşik sır).
    fn encapsulate_from(&self, eph: &[u8; 32], ct_x: &[u8; 32]) -> Result<(Vec<u8>, SecretBox<32>)> {
        let ss_x = Zeroizing::new(x25519_dalek::x25519(*eph, self.x25519));
        if bool::from(ss_x.ct_eq(&[0u8; 32])) {
            return Err(Error::Crypto("Invalid X25519 public key".into()));
        }
        let (ct_m, ss_m) = mlkem_encaps(&self.mlkem)?;
        let ss = combine(&ss_m[..], &ss_x[..], ct_x, &self.x25519, &ct_m, &self.mlkem);
        Ok((ct_m, ss))
    }

    /// Üç aileli gizli kapsülleme: [`encapsulate_stealth`](Self::encapsulate_stealth) çıktısına
    /// HQC-256 eklenir. Saldırganın X25519'u, ML-KEM'i (kafes) **ve** HQC'yi (kod) birlikte kırması
    /// gerekir. HQC şifreli metninin dolgu bitleri rastgeledir: tamamı rastgele bayttan ayırt edilemez.
    ///
    /// Dönüş: `(ct_h || ct_q, hibrit sır ss_h, üç aileli sır)`. Tek başına ss_h yalnızca iki aileye
    /// dayanır; anahtar korumak için üç aileli sır kullanılmalıdır.
    #[allow(clippy::type_complexity)]
    pub fn encapsulate_stealth3(&self) -> Result<(Vec<u8>, SecretBox<32>, SecretBox<32>)> {
        let pk_q = self.hqc.as_deref().ok_or_else(|| Error::Format("This key has no HQC part (old card)".into()))?;
        let (mut ct, ss_h) = self.encapsulate_stealth()?;
        let m = random_array::<32>()?;
        let salt = random_array::<16>()?;
        let (ct_q, ss) = clean_depth::<DEEP_STACK, _>(|| {
            let ek = hqc_kem::hqc256::EncapsulationKey::try_from(pk_q)
                .map_err(|_| Error::Format("Invalid HQC public key".into()))?;
            let (ct_q, ss_q) =
                ek.encapsulate_deterministic(&m[..], &salt).map_err(|_| Error::Crypto("Encryption failed".into()))?;
            let ss = combine3(&ss_h[..], ss_q.as_ref(), &ct, ct_q.as_ref(), pk_q);
            Ok::<_, Error>((ct_q.as_ref().to_vec(), ss))
        })?;
        let start = ct.len();
        ct.extend_from_slice(&ct_q);
        let mut pad = [0u8; 1];
        random_bytes(&mut pad)?;
        // Bit 0: J eklensin mi (parite gizleme, bkz. `hqc_flip_u`); üst 3 bit: dolgu.
        if pad[0] & 1 == 1 {
            hqc_flip_u(&mut ct[start..]);
        }
        ct[start + HQC_U_LAST] |= pad[0] & HQC_PAD_MASK;
        Ok((ct, ss_h, ss))
    }

    /// HQC bileşeni var mı (v3/v4 kart)?
    pub fn has_hqc(&self) -> bool {
        self.hqc.is_some()
    }

    /// Alıcı yalnızca dosya anahtarına bağlı (v6/v7) dosyaları açar mı (v4 kart)?
    pub fn requires_commitment(&self) -> bool {
        self.committed
    }

    /// v4 kart: bu alıcıya yazılan dosyalar dosya anahtarına bağlanır.
    pub fn with_commitment(mut self) -> Self {
        self.committed = true;
        self
    }

    /// HQC-256 açık anahtarı (v3/v4 kart).
    pub fn hqc_bytes(&self) -> Option<&[u8]> {
        self.hqc.as_deref()
    }

    /// HQC-256 açık anahtarını ekler (uzunluk ve `s` vektörünün dolgu bitleri denetlenir).
    pub fn with_hqc(mut self, b: &[u8]) -> Result<Self> {
        if b.len() != HQC_PUBLIC_LEN || b[HQC_PUBLIC_LEN - 1] & HQC_PAD_MASK != 0 {
            return Err(Error::Format("Invalid HQC public key".into()));
        }
        self.hqc = Some(b.to_vec());
        Ok(self)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.x25519[..], &self.mlkem].concat()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != KEM_PUBLIC_LEN {
            return Err(Error::Format("Invalid KEM public key length".into()));
        }
        // ML-KEM açık anahtarını FIPS 203 modulus kontrolüyle doğrula.
        mlkem_ek(&b[32..])?;
        let mut x = [0u8; 32];
        x.copy_from_slice(&b[..32]);
        Ok(Self { x25519: x, mlkem: b[32..].to_vec(), hqc: None, committed: false })
    }

    /// Bu açık anahtara ortak sır kapsüller: `(ciphertext, shared_secret)`.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, SecretBox<32>)> {
        clean_depth::<KEM_STACK, _>(|| {
            let eph = random_array::<32>()?;
            let ct_x = x25519_dalek::x25519(*eph, x25519_dalek::X25519_BASEPOINT_BYTES);
            let (ct_m, ss) = self.encapsulate_from(&eph, &ct_x)?;
            Ok(([&ct_x[..], &ct_m].concat(), ss))
        })
    }
}

/// X-Wing tarzı birleştirici: her iki sır + tüm şifreli metin/açık anahtar transkripti.
/// Bileşenlerden biri kırılsa bile çıktı diğerinin gücünü korur.
fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8], ct_m: &[u8], pk_m: &[u8]) -> SecretBox<32> {
    let ikm = Zeroizing::new([ss_m, ss_x].concat());
    let mut h = Sha512::new();
    for part in [ct_x, pk_x, ct_m, pk_m] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    let transcript = h.finalize();
    let hk = Hkdf::<Sha512>::new(Some(SUITE), &ikm);
    let mut out = secret_box(&[0; 32]);
    hk.expand(&transcript, &mut out[..]).expect("32 <= 255*64");
    out
}

// ---------------------------------------------------------------------------
// Açık anahtarla şifreleme (HPKE benzeri, tek atımlık)
// ---------------------------------------------------------------------------

/// Alıcının açık anahtarına şifreler. Çıktı: `kem_ct || seal(...)`.
pub fn seal_to(recipient: &HybridKemPublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (kem_ct, ss) = recipient.encapsulate()?;
    let key = derive_subkey(&ss[..], b"seal_to", &kem_ct);
    let body = seal(&key, plaintext, &[&kem_ct[..], aad].concat())?;
    Ok([kem_ct, body].concat())
}

/// `seal_to` çıktısını alıcının gizli anahtarıyla açar.
pub fn open_from(sk: &HybridKemSecretKey, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < KEM_CIPHERTEXT_LEN + SEAL_OVERHEAD {
        return Err(crypto_err());
    }
    let (kem_ct, body) = sealed.split_at(KEM_CIPHERTEXT_LEN);
    let ss = sk.decapsulate(kem_ct)?;
    let key = derive_subkey(&ss[..], b"seal_to", kem_ct);
    open(&key, body, &[kem_ct, aad].concat())
}

/// Ortak sırdan amaç-ayrık alt anahtar türetir (ör. sohbet gönderme/alma anahtarları).
pub fn derive_subkey(secret: &[u8], label: &[u8], context: &[u8]) -> SecretBox<32> {
    let mut out = secret_box(&[0; 32]);
    clean_stack(|| {
        Hkdf::<Sha512>::new(Some(SUITE), secret)
            .expand_multi_info(&[&(label.len() as u32).to_be_bytes(), label, context], &mut out[..])
            .expect("32 <= 255*64")
    });
    out
}

// ---------------------------------------------------------------------------
// Hibrit imza: Ed25519 + ML-DSA-87
// ---------------------------------------------------------------------------

/// Hibrit imza gizli anahtarı (iki 32 baytlık tohum).
#[derive(Clone)]
pub struct HybridSigningKey {
    ed: SecretBox<32>,
    mldsa: SecretBox<32>,
}

/// Her alanı kendi `Drop`'unda silinir.
impl ZeroizeOnDrop for HybridSigningKey {}

#[derive(Clone, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    ed: [u8; 32],
    mldsa: Vec<u8>,
}

/// FIPS 204 ML-DSA.KeyGen_internal(ξ). libcrux genişletilmiş gizli anahtarı kendisi silmediği için
/// sarmalayıcı düşerken sıfırlar.
struct MlDsaKeys(mldsa::MLDSA87KeyPair);

impl Drop for MlDsaKeys {
    fn drop(&mut self) {
        self.0.signing_key.as_mut_slice().zeroize();
    }
}

fn mldsa_keys(seed: &[u8; 32]) -> MlDsaKeys {
    MlDsaKeys(mldsa::generate_key_pair(*seed))
}

impl HybridSigningKey {
    pub fn generate() -> Result<Self> {
        Ok(Self { ed: random_box()?, mldsa: random_box()? })
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        clean_depth::<DEEP_STACK, _>(|| HybridVerifyingKey {
            ed: ed25519_dalek::SigningKey::from_bytes(&self.ed).verifying_key().to_bytes(),
            mldsa: mldsa_keys(&self.mldsa).0.verification_key.as_slice().to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([&self.ed[..], &self.mldsa[..]].concat())
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != SIGN_SECRET_LEN {
            return Err(Error::Format("Invalid signing key length".into()));
        }
        let (ed, mldsa) = b.split_at(32);
        Ok(Self { ed: secret_box(ed), mldsa: secret_box(mldsa) })
    }

    /// `ctx` (≤255 bayt) imzayı bir amaca bağlar (ör. b"chat-msg"); doğrulamada aynısı verilmeli.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.sign_suite(SUITE, msg, ctx)
    }

    /// `suite` imzalanan baytların başına gelir ve imzanın türünü ayırır: sıradan imza ile toplu imza
    /// kökü (`batchsig`) birbirinin yerine geçemez. Suite'ler birbirinin öneki değildir.
    pub(crate) fn sign_suite(&self, suite: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if ctx.len() > 255 {
            return Err(Error::Format("Context too long".into()));
        }
        let out = clean_depth::<DEEP_STACK, _>(|| self.sign_bound(suite, msg, ctx))?;
        // Hata enjeksiyonu (glitch / Rowhammer) ile bozulmuş belirlenimci Ed25519 imzası anahtarı
        // sızdırabilir: dışarı vermeden önce doğrula.
        let vk = self.verifying_key();
        if !clean_depth::<DEEP_STACK, _>(|| vk.verify_suite(suite, msg, ctx, &out)) {
            return Err(Error::Crypto("Signature self-check failed (possible hardware fault)".into()));
        }
        Ok(out)
    }

    fn sign_bound(&self, suite: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let bound = bind_message(suite, msg, ctx);
        let ed_sig = ed25519_dalek::Signer::sign(&ed25519_dalek::SigningKey::from_bytes(&self.ed), &bound).to_bytes();
        let rnd = random_array::<32>()?;
        // FIPS 204 saf ML-DSA.Sign (bağlamlı, hedged): M' = 0 || |ctx| || ctx || bound.
        let keys = mldsa_keys(&self.mldsa);
        let ml_sig = mldsa::sign(&keys.0.signing_key, &bound, ctx, *rnd)
            .map_err(|_| Error::Crypto("ML-DSA signing failed".into()))?;
        Ok([&ed_sig[..], ml_sig.as_slice()].concat())
    }
}

impl HybridVerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.ed[..], &self.mldsa].concat()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != SIGN_PUBLIC_LEN {
            return Err(Error::Format("Invalid verifying key length".into()));
        }
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&b[..32]);
        ed25519_dalek::VerifyingKey::from_bytes(&ed)
            .map_err(|_| Error::Format("Invalid Ed25519 key".into()))?;
        Ok(Self { ed, mldsa: b[32..].to_vec() })
    }

    /// İmza **yalnızca** Ed25519 ve ML-DSA-87 imzalarının ikisi de geçerliyse kabul edilir.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        self.verify_suite(SUITE, msg, ctx, sig)
    }

    pub(crate) fn verify_suite(&self, suite: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIGNATURE_LEN || ctx.len() > 255 {
            return false;
        }
        let bound = bind_message(suite, msg, ctx);
        let ed_ok = (|| {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&self.ed).ok()?;
            let s = ed25519_dalek::Signature::from_slice(&sig[..64]).ok()?;
            vk.verify_strict(&bound, &s).ok()
        })()
        .is_some();
        let ml_ok = (|| {
            let vk = mldsa::MLDSA87VerificationKey::new(self.mldsa[..].try_into().ok()?);
            let s = mldsa::MLDSA87Signature::new(sig[64..].try_into().ok()?);
            mldsa::verify(&vk, &bound, ctx, &s).ok()
        })()
        .is_some();
        ed_ok & ml_ok
    }
}

/// İmzalanan mesajı suite ve bağlamla bağlar; iki imza da aynı bayt dizisini kapsar.
fn bind_message(suite: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    [suite, &[ctx.len() as u8], ctx, msg].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// parite(u) açık anahtardan belli olmamalı: J'li ve J'siz kapsüller aynı sıklıkta, ikisi de açılır.
    /// J'siz olan (eski v5 dosyaları) bayt bayt değişmeden açılır.
    #[test]
    fn hqc_u_parity_is_hidden_and_both_kinds_open() {
        let sk = HybridKemSecretKey::from_master_seed(&[3u8; 32]);
        let pk = sk.public_key();
        let s_par = hqc_vec_parity(&pk.hqc_bytes().unwrap()[HQC_S_START..]);
        let (mut same, mut flipped) = (0, 0);
        for _ in 0..64 {
            let (ct, ss_h, ss) = pk.encapsulate_stealth3().unwrap();
            let q = &ct[STEALTH_CT_LEN..];
            if hqc_vec_parity(q) == s_par {
                same += 1;
            } else {
                flipped += 1;
            }
            assert!(sk.decapsulate_hqc3(&ss_h, &ct[..STEALTH_CT_LEN], q).unwrap() == ss);
            // Diğer türü de dene: J'yi elle eklemek/çıkarmak aynı sırrı verir (çözücü düzeltir).
            let mut other = q.to_vec();
            hqc_flip_u(&mut other);
            assert!(sk.decapsulate_hqc3(&ss_h, &ct[..STEALTH_CT_LEN], &other).unwrap() == ss);
        }
        // 64 denemede iki türden biri 8 ya da daha az çıkarsa (rastlantıyla olasılığı ≈ 2⁻³⁰) çevirme bozuktur.
        assert!(same > 8 && flipped > 8, "same {same}, flipped {flipped}");
        // J tam 57637 bit: dolgu bitlerine dokunmaz, pariteyi çevirir.
        let mut z = vec![0u8; HQC_CT_LEN];
        hqc_flip_u(&mut z);
        assert_eq!((z[HQC_U_LAST] & HQC_PAD_MASK, hqc_vec_parity(&z), z[HQC_U_LAST + 1]), (0, 1, 0));
        assert_eq!(z[..=HQC_U_LAST].iter().map(|b| b.count_ones()).sum::<u32>(), 57637);
    }

    #[test]
    fn hqc_three_family_roundtrip_and_pad_bits() {
        let sk = HybridKemSecretKey::from_master_seed(&[7u8; 32]);
        assert!(sk.has_hqc());
        let pk = sk.public_key();
        let q = pk.hqc_bytes().unwrap();
        assert_eq!(q.len(), HQC_PUBLIC_LEN);
        assert_eq!(q[HQC_PUBLIC_LEN - 1] & HQC_PAD_MASK, 0, "s vector pad bits");
        // Aynı tohum → aynı HQC anahtarı; kimlik (to_bytes) HQC'yi kapsamaz.
        assert!(HybridKemSecretKey::from_master_seed(&[7u8; 32]).public_key() == pk);
        assert_eq!(pk.to_bytes().len(), KEM_PUBLIC_LEN);
        let mut pad_or = 0u8;
        let mut pad_and = 0xFFu8;
        for _ in 0..24 {
            let (ct, ss_h, ss) = pk.encapsulate_stealth3().unwrap();
            assert_eq!(ct.len(), STEALTH3_CT_LEN);
            assert_eq!(*sk.decapsulate_stealth(&ct[..STEALTH_CT_LEN]).unwrap(), *ss_h);
            assert_eq!(*sk.decapsulate_hqc3(&ss_h, &ct[..STEALTH_CT_LEN], &ct[STEALTH_CT_LEN..]).unwrap(), *ss);
            pad_or |= ct[STEALTH_CT_LEN + HQC_U_LAST];
            pad_and &= ct[STEALTH_CT_LEN + HQC_U_LAST];
            assert_eq!(*sk.decapsulate_stealth3(&ct).unwrap(), *ss);
            // Hibrit kısmın tek başına sırrı farklıdır (HQC sırrı karışır).
            assert_ne!(*sk.decapsulate_stealth(&ct[..STEALTH_CT_LEN]).unwrap(), *ss);
            // Her bölgedeki bir bit değişimi sırrı değiştirir (HQC örtük ret / bağlama).
            for at in [0, 40, STEALTH_CT_LEN, STEALTH_CT_LEN + 7300, STEALTH3_CT_LEN - 1] {
                let mut bad = ct.clone();
                bad[at] ^= 1;
                assert!(sk.decapsulate_stealth3(&bad).map_or(true, |s| *s != *ss), "flip at {at}");
            }
        }
        // Dolgu bitleri gerçekten rastgele (24 örnekte hepsi 0 ya da hepsi 1 olmamalı).
        assert_eq!(pad_or & HQC_PAD_MASK, HQC_PAD_MASK);
        assert_eq!(pad_and & HQC_PAD_MASK, 0);
        // Yanlış alıcı / HQC'siz anahtar / yanlış uzunluk.
        let (ct, _, ss) = pk.encapsulate_stealth3().unwrap();
        let other = HybridKemSecretKey::from_master_seed(&[8u8; 32]);
        assert!(other.decapsulate_stealth3(&ct).map_or(true, |s| *s != *ss));
        assert!(HybridKemSecretKey::generate().unwrap().decapsulate_stealth3(&ct).is_err());
        assert!(sk.decapsulate_stealth3(&ct[1..]).is_err());
        assert!(HybridKemSecretKey::generate().unwrap().public_key().encapsulate_stealth3().is_err());
        assert!(HybridKemSecretKey::from_bytes(&sk.to_bytes()).unwrap().public_key().hqc_bytes().is_none());
    }

    #[test]
    fn hqc_bytes_look_uniform() {
        // u, v ve tuz baytlarının ortalaması ~127.5; dolgu bitleri temizlenmiş u son baytı hariç.
        let pk = HybridKemSecretKey::from_master_seed(&[9u8; 32]).public_key();
        let mut counts = [0u64; 256];
        for _ in 0..8 {
            let (ct, _, _) = pk.encapsulate_stealth3().unwrap();
            for &b in &ct[STEALTH_CT_LEN..] {
                counts[b as usize] += 1;
            }
        }
        let total: u64 = counts.iter().sum();
        let e = total as f64 / 256.0;
        let chi: f64 = counts.iter().map(|&c| (c as f64 - e).powi(2) / e).sum();
        assert!(chi < 255.0 + 6.0 * (2.0f64 * 255.0).sqrt(), "chi2 {chi}");
    }

    #[test]
    fn hqc_public_key_validation() {
        let pk = HybridKemSecretKey::from_master_seed(&[1u8; 32]).public_key();
        let q = pk.hqc_bytes().unwrap().to_vec();
        let base = HybridKemPublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert!(!base.has_hqc());
        assert!(base.clone().with_hqc(&q).unwrap() == pk);
        assert!(base.clone().with_hqc(&q[1..]).is_err());
        let mut bad = q.clone();
        bad[HQC_PUBLIC_LEN - 1] |= 0x20;
        assert!(base.with_hqc(&bad).is_err());
    }

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let k = generate_key().unwrap();
        let c = seal(&k, b"merhaba", b"chat:42").unwrap();
        assert_eq!(&open(&k, &c, b"chat:42").unwrap()[..], b"merhaba");
        assert!(open(&k, &c, b"chat:43").is_err());
        let mut t = c.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(open(&k, &t, b"chat:42").is_err());
        let k2 = generate_key().unwrap();
        assert!(open(&k2, &c, b"chat:42").is_err());
    }

    #[test]
    fn kem_roundtrip_and_serialization() {
        let sk = HybridKemSecretKey::generate().unwrap();
        let pk = HybridKemPublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        let (ct, ss1) = pk.encapsulate().unwrap();
        assert_eq!(ct.len(), KEM_CIPHERTEXT_LEN);
        let sk2 = HybridKemSecretKey::from_bytes(&sk.to_bytes()).unwrap();
        let ss2 = sk2.decapsulate(&ct).unwrap();
        assert_eq!(*ss1, *ss2);
        // Tampered ciphertext → farklı sır (ML-KEM implicit rejection)
        let mut bad = ct.clone();
        bad[100] ^= 1;
        assert_ne!(*sk.decapsulate(&bad).unwrap(), *ss1);
    }

    #[test]
    fn seal_to_open_from() {
        let sk = HybridKemSecretKey::generate().unwrap();
        let c = seal_to(&sk.public_key(), b"gizli", b"").unwrap();
        assert_eq!(&open_from(&sk, &c, b"").unwrap()[..], b"gizli");
        let other = HybridKemSecretKey::generate().unwrap();
        assert!(open_from(&other, &c, b"").is_err());
    }

    #[test]
    fn hybrid_signature() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = HybridVerifyingKey::from_bytes(&sk.verifying_key().to_bytes()).unwrap();
        let sig = sk.sign(b"mesaj", b"chat").unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(vk.verify(b"mesaj", b"chat", &sig));
        assert!(!vk.verify(b"mesaj!", b"chat", &sig));
        assert!(!vk.verify(b"mesaj", b"other", &sig));
        // Tek bileşenin bozulması yeterli olmalı
        let mut s1 = sig.clone();
        s1[0] ^= 1;
        assert!(!vk.verify(b"mesaj", b"chat", &s1));
        let mut s2 = sig.clone();
        s2[100] ^= 1;
        assert!(!vk.verify(b"mesaj", b"chat", &s2));
        let sk2 = HybridSigningKey::from_bytes(&sk.to_bytes()).unwrap();
        assert!(vk.verify(b"x", b"", &sk2.sign(b"x", b"").unwrap()));
    }

    /// Sınırlar tam: boş düz metin (tam SEAL_OVERHEAD / KEM_CIPHERTEXT_LEN + SEAL_OVERHEAD) açılır,
    /// bir bayt kısası panik değil hata verir; 255 baytlık bağlam geçerli, 256 reddedilir;
    /// yanlış uzunluktaki imza panik değil `false`; ana tohumsuz anahtarda HQC yoktur.
    #[test]
    fn length_boundaries_are_exact() {
        let key = generate_key().unwrap();
        let e = seal(&key, b"", b"a").unwrap();
        assert_eq!(e.len(), SEAL_OVERHEAD);
        assert!(open(&key, &e, b"a").unwrap().is_empty());
        for n in 0..SEAL_OVERHEAD {
            assert!(open(&key, &e[..n], b"a").is_err());
        }
        let mut short = e[..SEAL_OVERHEAD - 1].to_vec();
        short[0] = SEAL_VERSION;
        assert!(open(&key, &short, b"a").is_err());

        let sk = HybridKemSecretKey::from_master_seed(&[3u8; 32]);
        let st = seal_to(&sk.public_key(), b"", b"b").unwrap();
        assert_eq!(st.len(), KEM_CIPHERTEXT_LEN + SEAL_OVERHEAD);
        assert!(open_from(&sk, &st, b"b").unwrap().is_empty());
        for n in [0, 1, KEM_CIPHERTEXT_LEN - SEAL_OVERHEAD, KEM_CIPHERTEXT_LEN - 1, KEM_CIPHERTEXT_LEN, st.len() - 1] {
            assert!(open_from(&sk, &st[..n], b"b").is_err(), "len {n}");
        }
        assert!(!HybridKemSecretKey::generate().unwrap().has_hqc());

        let sg = HybridSigningKey::generate().unwrap();
        let vk = sg.verifying_key();
        let ctx = [9u8; 255];
        let sig = sg.sign(b"m", &ctx).unwrap();
        assert!(vk.verify(b"m", &ctx, &sig));
        assert!(sg.sign(b"m", &[9u8; 256]).is_err());
        assert!(!vk.verify(b"m", &[9u8; 256], &sig));
        for n in [0, 10, 63, 64, SIGNATURE_LEN - 1] {
            assert!(!vk.verify(b"m", &ctx, &sig[..n]), "sig len {n}");
        }
        let mut long = sig.clone();
        long.push(0);
        assert!(!vk.verify(b"m", &ctx, &long));
    }
}
