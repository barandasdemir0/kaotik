//! Kripto ilkelleri: PBKDF2, Argon2id, HKDF, AES-256-GCM, nonce/salt üretimi, secure_zero.
use crate::error::{Error, Result};

const PBKDF2_ITERATIONS: u32 = 500_000;
pub const SALT_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// KDF türü: 0 = PBKDF2 (eski), 1 = Argon2id (önerilen)
pub const KDF_PBKDF2: u8 = 0;
pub const KDF_ARGON2: u8 = 1;

pub fn derive_key_pbkdf2(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key);
    Ok(key)
}

/// Argon2id ile anahtar türetme: 64 MiB bellek, 3 geçiş, 1 şerit (OWASP alt sınırının üstünde).
pub fn derive_key_argon2(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    argon2id(password, salt, 65536, 3, 1)
}

fn argon2id(password: &str, salt: &[u8], m_kib: u32, t: u32, p: u32) -> Result<[u8; KEY_LEN]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(m_kib, t, p, None).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut key = [0u8; KEY_LEN];
    argon2id_into(&Argon2::new(Algorithm::Argon2id, Version::V0x13, params), password.as_bytes(), salt, &mut key)?;
    Ok(key)
}

/// Argon2id; çalışma belleği (m_cost KiB, paroladan türetilmiş ara bloklar) bizim tarafımızdan
/// ayrılır ve iş bitince **sıfırlanır** (crate'in kendi `hash_password_into`'su sıfırlamadan bırakır).
pub(crate) fn argon2id_into(a: &argon2::Argon2<'_>, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
    // Büyük profillerde (GiB) bellek yetmezse süreç çökmesin, hata dönsün.
    let n = a.params().block_count();
    let mut v = Vec::new();
    v.try_reserve_exact(n)
        .map_err(|_| Error::Crypto(format!("Not enough memory for Argon2id ({} MiB)", n / 1024)))?;
    v.resize(n, argon2::Block::default());
    let mut blocks = zeroize::Zeroizing::new(v);
    clean_stack(|| a.hash_password_into_with_memory(password, salt, out, &mut blocks[..]))
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// Güçlü profil: RFC 9106 §4'ün birinci önerisi (Argon2id, 2 GiB, t = 1, p = 4). Her parola
/// tahmini 2 GiB bellek ister; standart profilin (64 MiB) 32 katı.
pub const STRONG_M_KIB: u32 = 2 * 1024 * 1024;

/// Güçlü profille anahtar türetme ([`STRONG_M_KIB`]).
pub fn derive_key_argon2_strong(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    argon2id(password, salt, STRONG_M_KIB, 1, 4)
}

/// kdf: 0 = PBKDF2, 1 = Argon2id. Eski dosyalar için geri uyumlu.
/// Bilinmeyen KDF kimliği reddedilir (sessizce PBKDF2'ye düşülmez).
pub fn derive_key(password: &str, salt: &[u8], kdf: u8) -> Result<[u8; KEY_LEN]> {
    match kdf {
        KDF_ARGON2 => derive_key_argon2(password, salt),
        KDF_PBKDF2 => derive_key_pbkdf2(password, salt),
        _ => Err(Error::Format("Unknown KDF".into())),
    }
}

/// Salt ile daha güçlü PRK; salt yoksa None (geri uyumlu).
pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize, salt: Option<&[u8]>) -> Result<Vec<u8>> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(salt, prk);
    let mut okm = vec![0u8; length];
    hk.expand(info, &mut okm).map_err(|_| Error::Crypto("HKDF expand failed".into()))?;
    Ok(okm)
}

pub fn aes_gcm_encrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
    aes_gcm_encrypt_aad(key, nonce, plaintext, &[])
}

pub fn aes_gcm_decrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
    aes_gcm_decrypt_aad(key, nonce, ciphertext, &[])
}

/// AES-256-GCM, ek doğrulanmış veri (AAD) ile.
pub fn aes_gcm_encrypt_aad(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm,
    };
    clean_stack(|| Aes256Gcm::new(key.into()).encrypt(nonce.into(), Payload { msg: plaintext, aad }))
        .map_err(|e| Error::Crypto(e.to_string()))
}

pub fn aes_gcm_decrypt_aad(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm,
    };
    clean_stack(|| Aes256Gcm::new(key.into()).decrypt(nonce.into(), Payload { msg: ciphertext, aad }))
        .map_err(|_| Error::Crypto("Decryption failed".into()))
}

/// Tüm anahtar, tuz ve nonce'ların kaynağı: işletim sistemi + CPU donanım üreteci + kaotik
/// zamanlama gürültüsü karıştırılır (bkz. [`crate::entropy`]); biri bozuk ya da arka kapılı olsa
/// bile diğerleri çıktıyı korur.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    clean_stack(|| crate::entropy::fill(buf))?;
    #[cfg(all(test, target_arch = "x86_64", target_os = "linux"))]
    crate::ctgrind::on_random(buf);
    Ok(())
}

pub fn gen_salt() -> Result<[u8; SALT_LEN]> {
    let mut s = [0u8; SALT_LEN];
    random_bytes(&mut s)?;
    Ok(s)
}

pub fn gen_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut n = [0u8; NONCE_LEN];
    random_bytes(&mut n)?;
    Ok(n)
}

/// Chunk index ile benzersiz nonce: base_nonce'ın son 4 byte'ı ^ index (LE). GCM için her şifreleme farklı nonce.
pub fn nonce_for_chunk(base_nonce: &[u8; NONCE_LEN], chunk_index: u32) -> [u8; NONCE_LEN] {
    let mut n = *base_nonce;
    let idx_bytes = chunk_index.to_le_bytes();
    for i in 0..4 {
        n[8 + i] ^= idx_bytes[i];
    }
    n
}

/// Sıfırlar hassas bellek; derleyici bu yazımı eleyemez (`zeroize`).
pub fn secure_zero(buf: &mut [u8]) {
    zeroize::Zeroize::zeroize(buf);
}

/// [`clean_stack`]'in sıfırladığı derinlik: simetrik işler (Argon2, AES, kaotik katmanlar) buraya sığar.
const STACK_WIPE: usize = 64 * 1024;
/// ML-KEM'in indiği derinlik; daha sığ silinirse gizli polinomlar yığında kalır.
pub(crate) const KEM_STACK: usize = 96 * 1024;
/// SLH-DSA anahtar üretimi ve imza.
pub(crate) const SLH_STACK: usize = 192 * 1024;
/// ML-DSA ve HQC (`y`, `s1`, `s2` ve seyrek vektörler anahtarı ele verir).
pub(crate) const DEEP_STACK: usize = 320 * 1024;

/// `f`'yi çalıştırır; kullandığı yığın bölgesini önce ve sonra sıfırlar. Bir anahtar değer olarak
/// döndürüldükçe ya da yazmaçlar taştıkça derleyici yığında kopyalar bırakır; `Zeroizing` yalnızca
/// son sahibini siler, bu kopyaları göremez (libsodium'daki karşılığı `sodium_stackzero`).
/// Önceden silinmesi öbek içindir: yığında kurulup öbeğe taşınan bir yapı (std kanalı, `Vec` öğesi)
/// dolgu boşluklarında çağıranın artığını da taşır ve onu orada kimse silmez.
pub(crate) fn clean_stack<T>(f: impl FnOnce() -> T) -> T {
    clean_depth::<STACK_WIPE, T>(f)
}

/// Bilinen derinlikle [`clean_stack`]: `N`, `f`'nin kullandığı yığından az olmamalıdır.
pub(crate) fn clean_depth<const N: usize, T>(f: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn run<T>(f: impl FnOnce() -> T) -> T {
        f()
    }
    /// `run` ile aynı yerden çağrılır: çerçeveleri üst üste oturur.
    #[inline(never)]
    fn wipe<const N: usize>() {
        core::hint::black_box(&mut [0u8; N]);
    }
    wipe::<N>();
    let r = run(f);
    wipe::<N>();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hashsig, hybrid};

    /// `f` döndükten sonra yığında sıfırlanmadan kalan bayt sayısı. Altındaki 1 MiB önce 0xa5 ile
    /// boyanır: dokunulmayan yer boya, silinen yer sıfırdır. Dönüşteki sığ çerçeveler (4 KiB) sayılmaz.
    fn left_on_stack<T>(f: impl FnOnce() -> T) -> usize {
        const DEPTH: usize = 1 << 20;
        #[inline(never)]
        fn here() -> usize {
            let x = 0u8;
            std::hint::black_box(&x) as *const u8 as usize
        }
        #[inline(never)]
        fn run<T>(f: impl FnOnce() -> T) -> T {
            f()
        }
        let area = (here() - DEPTH)..(here() - 4096);
        // SAFETY: aşağıdaki yığın bu iş parçacığının (8 MiB) ve kullanılmıyor. Yukarıdan aşağı: Windows
        // yığını ancak sırayla dokunulunca büyütür.
        area.clone().rev().for_each(|p| unsafe { (p as *mut u8).write_volatile(0xa5) });
        std::hint::black_box(run(f));
        area.filter(|&p| !matches!(unsafe { (p as *const u8).read_volatile() }, 0xa5 | 0)).count()
    }

    /// ML-DSA'nın `y`, `s1`, `s2` ya da HQC'nin seyrek vektörleri yığında kalırsa imza ya da dosya
    /// anahtarını ele verir: her gizli işlem indiği derinliğin tamamını siler.
    #[test]
    fn secret_operations_wipe_all_the_stack_they_used() {
        let job = || {
            let sk = hybrid::HybridKemSecretKey::from_master_seed(&[1; 32]);
            let pk = sk.public_key();
            let sig = hybrid::HybridSigningKey::generate().unwrap();
            let slh = hashsig::SlhSigningKey::generate().unwrap();
            let slh_bytes = slh.to_bytes();
            let ct = pk.encapsulate().unwrap().0;
            let ct3 = pk.encapsulate_stealth3().unwrap().0;
            let fresh = hybrid::HybridKemSecretKey::from_master_seed(&[1; 32]);
            assert!(left_on_stack(|| std::hint::black_box([7u8; 9000]).len()) > 4000, "the probe sees leftovers");
            let left = [
                ("KEM public key", left_on_stack(|| fresh.public_key())),
                ("encapsulate", left_on_stack(|| pk.encapsulate().unwrap())),
                ("decapsulate", left_on_stack(|| sk.decapsulate(&ct).unwrap())),
                ("HQC encapsulate", left_on_stack(|| pk.encapsulate_stealth3().unwrap())),
                ("HQC decapsulate", left_on_stack(|| sk.decapsulate_stealth3(&ct3).unwrap())),
                ("verifying key", left_on_stack(|| sig.verifying_key())),
                ("sign", left_on_stack(|| sig.sign(b"m", b"").unwrap())),
                ("SLH key", left_on_stack(|| hashsig::SlhSigningKey::generate().unwrap())),
                ("SLH parse", left_on_stack(|| hashsig::SlhSigningKey::from_bytes(&slh_bytes).unwrap())),
                ("SLH sign", left_on_stack(|| slh.sign(b"m", b"").unwrap())),
                ("Argon2id", left_on_stack(|| derive_key_argon2("x", &[0; 32]).unwrap())),
                ("AES-GCM", left_on_stack(|| aes_gcm_encrypt(&[1; 32], &[0; 12], b"x").unwrap())),
                ("seal", left_on_stack(|| hybrid::seal(&[1; 32], b"x", b"").unwrap())),
            ];
            let dirty: Vec<_> = left.iter().filter(|l| l.1 > 64).collect(); // silmenin kendi dönüş adresleri
            assert!(dirty.is_empty(), "bytes left on the stack: {dirty:?}");
        };
        std::thread::Builder::new().stack_size(8 << 20).spawn(job).unwrap().join().unwrap();
    }

    /// Her dosya kendi tuzunu ve nonce'unu alır: aynı parola aynı anahtarı vermez.
    #[test]
    fn salts_and_nonces_are_fresh() {
        let salts: Vec<_> = (0..4).map(|_| gen_salt().unwrap()).collect();
        let nonces: Vec<_> = (0..4).map(|_| gen_nonce().unwrap()).collect();
        for i in 0..4 {
            assert!(salts[i].iter().any(|&b| b != salts[i][0]) && nonces[i].iter().any(|&b| b != nonces[i][0]));
            for j in 0..i {
                assert!(salts[i] != salts[j] && nonces[i] != nonces[j]);
            }
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Eski (v2/v3 PBKDF2) dosyaların anahtarı: PBKDF2-HMAC-SHA512, 500 000 tur (bağımsız hesap).
    #[test]
    fn pbkdf2_known_answer() {
        let salt: Vec<u8> = (0..32).collect();
        let want = hex("c4b908415530655fe3797f90fb5f28e8881e50e9014741c90b0aed96b9bb93f6");
        assert_eq!(derive_key("kaotik", &salt, KDF_PBKDF2).unwrap().to_vec(), want);
        assert!(matches!(derive_key("kaotik", &salt, 2), Err(Error::Format(_))));
    }

    /// RFC 5869 A.1 ve aynı girdiyle tuzsuz hâl.
    #[test]
    fn hkdf_rfc5869() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        assert_eq!(
            hkdf_expand(&ikm, &info, 42, Some(&salt)).unwrap(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
        assert_eq!(
            hkdf_expand(&ikm, &info, 42, None).unwrap(),
            hex("abbafb13f5c1bc489d4203135817956dd521b39e3bd61d1cc85cef884d1f8e2e2ca9c19f23df620dd394")
        );
    }

    #[test]
    fn strong_profile_is_two_gib() {
        assert_eq!(STRONG_M_KIB, 2_097_152);
    }

    /// Başvuru Argon2 kütüphanesi (C) ve OpenSSL'den bağımsız yanıtlar.
    #[test]
    fn argon2id_and_aes_gcm_known_answers() {
        let salt: Vec<u8> = (0..32).collect();
        let normal = hex("7d79a88d5638d46b80a1575abb817fbd63103e04715cfab956091506b290677d");
        assert_eq!(derive_key("kaotik", &salt, KDF_ARGON2).unwrap().to_vec(), normal);
        let strong = hex("435906e79b927276794972d45faba857e26b4878f1a25f38ebecb69eccd4d18d");
        match derive_key_argon2_strong("kaotik", &salt) {
            Ok(k) => assert_eq!(k.to_vec(), strong),
            // 32 bit süreç 2 GiB ayıramaz: çökmeden hata döner.
            Err(e) => assert!(cfg!(target_pointer_width = "32") && e.to_string().contains("2048 MiB"), "{e}"),
        }
        let (k, n) = ([7u8; KEY_LEN], [9u8; NONCE_LEN]);
        let ct = hex("4ee9e1e0d7167bb5a8e69068c22739f09fd3a05f3d");
        assert_eq!(aes_gcm_encrypt(&k, &n, b"ileti").unwrap(), ct);
        assert_eq!(aes_gcm_decrypt(&k, &n, &ct).unwrap(), b"ileti");
        assert!(aes_gcm_decrypt(&k, &n, &ct[1..]).is_err());
    }

    #[test]
    fn aes_gcm_aad_roundtrip_and_binding() {
        let (k, n) = ([7u8; KEY_LEN], [9u8; NONCE_LEN]);
        let ct = aes_gcm_encrypt_aad(&k, &n, b"ileti", b"baslik").unwrap();
        assert_eq!(ct.len(), 5 + TAG_LEN);
        assert_eq!(aes_gcm_decrypt_aad(&k, &n, &ct, b"baslik").unwrap(), b"ileti");
        assert!(aes_gcm_decrypt_aad(&k, &n, &ct, b"baslij").is_err());
        assert_ne!(ct, aes_gcm_encrypt_aad(&k, &n, b"ileti", b"").unwrap());
    }

    #[test]
    fn nonces_are_fresh_and_chunk_nonces_xor_the_index() {
        assert_ne!(gen_nonce().unwrap(), gen_nonce().unwrap());
        let base = [0xaa; NONCE_LEN];
        let n = nonce_for_chunk(&base, 0x0102_0304);
        assert_eq!(n[..8], [0xaa; 8]);
        assert_eq!(n[8..], [0xaa ^ 4, 0xaa ^ 3, 0xaa ^ 2, 0xaa ^ 1]);
        assert_eq!(nonce_for_chunk(&base, 0), base);
    }

    #[test]
    fn secure_zero_clears() {
        let mut b = [0x5a; 33];
        secure_zero(&mut b);
        assert_eq!(b, [0; 33]);
    }
}
