//! Uygulama giriş parolaları için **hash** (şifreleme değil). Veritabanında yalnızca
//! PHC dizesi (`$argon2id$v=19$m=...`) saklanır; parola geri elde edilemez.
use crate::error::{Error, Result};
use argon2::password_hash::{PasswordHash, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// Argon2id: 64 MiB bellek, 3 iterasyon, 1 paralellik (OWASP/RFC 9106 ile uyumlu).
fn hasher() -> Result<Argon2<'static>> {
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Parolayı hash'ler; dönen PHC dizesi tuz ve parametreleri içerir. Argon2 çalışma belleği
/// iş bitince sıfırlanır (`crypto::argon2id_into`).
pub fn hash_password(password: &str) -> Result<String> {
    use argon2::password_hash::Output;
    // Tuz, öteki tuzlar gibi karıştırıcıdan (`crypto::random_bytes`: OS + donanım + titreşim).
    let mut raw = [0u8; 16];
    crate::crypto::random_bytes(&mut raw)?;
    let salt = SaltString::encode_b64(&raw).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut salt_buf = [0u8; 64];
    let salt_bytes = salt.decode_b64(&mut salt_buf).map_err(|e| Error::Crypto(e.to_string()))?;
    let a = hasher()?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    crate::crypto::argon2id_into(&a, password.as_bytes(), salt_bytes, &mut out[..])?;
    let phc = PasswordHash {
        algorithm: argon2::ARGON2ID_IDENT,
        version: Some(Version::V0x13.into()),
        params: a.params().try_into().map_err(|e: argon2::password_hash::Error| Error::Crypto(e.to_string()))?,
        salt: Some(salt.as_salt()),
        hash: Some(Output::new(&out[..]).map_err(|e| Error::Crypto(e.to_string()))?),
    };
    Ok(phc.to_string())
}

/// Sabit zamanlı doğrulama. Bozuk/yabancı hash → `false`. Hash'teki parametreler sınırlanır
/// (zararlı bir kayıt aşırı bellek/süre isteyemez); çalışma belleği sıfırlanır.
pub fn verify_password(password: &str, phc: &str) -> bool {
    use subtle::ConstantTimeEq;
    let Ok(parsed) = PasswordHash::new(phc) else { return false };
    if parsed.algorithm != argon2::ARGON2ID_IDENT || parsed.version.is_some_and(|v| v != 0x13) {
        return false;
    }
    let (Ok(params), Some(salt), Some(expected)) = (Params::try_from(&parsed), parsed.salt, parsed.hash) else {
        return false;
    };
    if !within_limits(params.m_cost(), params.t_cost(), params.p_cost()) {
        return false;
    }
    let mut salt_buf = [0u8; 64];
    let Ok(salt_bytes) = salt.decode_b64(&mut salt_buf) else { return false };
    let mut out = zeroize::Zeroizing::new(vec![0u8; expected.len()]);
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    crate::crypto::argon2id_into(&a, password.as_bytes(), salt_bytes, &mut out).is_ok()
        && bool::from(out.as_slice().ct_eq(expected.as_bytes()))
}

/// Doğrulamanın kabul ettiği en yüksek maliyet: 1 GiB, 64 geçiş, 16 kulvar.
fn within_limits(m_kib: u32, t: u32, p: u32) -> bool {
    m_kib <= 1024 * 1024 && t <= 64 && p <= 16
}

/// Kayıtlı hash eski/zayıf parametrelerle mi üretilmiş? (girişte yeniden hash'lemek için)
pub fn needs_rehash(phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else { return true };
    let Ok(p) = Params::try_from(&parsed) else { return true };
    parsed.algorithm.as_str() != "argon2id" || p.m_cost() < 65536 || p.t_cost() < 3
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hash_and_verify() {
        let h = hash_password("dogru parola").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("dogru parola", &h));
        assert!(!verify_password("yanlis", &h));
        assert!(!verify_password("x", "garbage"));
        assert!(!needs_rehash(&h));
    }

    /// Crate'in kendi yoluyla üretilen (eski) hash'ler doğrulanır, yeni hash'leri de crate doğrular.
    #[test]
    fn compatible_with_argon2_crate_both_ways() {
        use argon2::password_hash::{PasswordHasher, PasswordVerifier};
        let old = hasher().unwrap().hash_password(b"eski kayit", &SaltString::encode_b64(&[5u8; 16]).unwrap()).unwrap().to_string();
        assert!(verify_password("eski kayit", &old));
        assert!(!verify_password("eski kayiT", &old));
        let new = hash_password("yeni kayit").unwrap();
        assert!(Argon2::default().verify_password(b"yeni kayit", &PasswordHash::new(&new).unwrap()).is_ok());
    }

    fn crate_hash(pw: &str, m: u32, t: u32, p: u32) -> String {
        use argon2::password_hash::PasswordHasher;
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(m, t, p, Some(32)).unwrap());
        a.hash_password(pw.as_bytes(), &SaltString::encode_b64(&[6u8; 16]).unwrap()).unwrap().to_string()
    }

    /// Başka algoritma veya sürüm etiketi taşıyan kayıt, bayt bayt argon2id-v19 çıktısı olsa da reddedilir.
    #[test]
    fn foreign_algorithm_or_version_label_rejected() {
        let h = crate_hash("etiket", 64, 1, 1);
        assert!(verify_password("etiket", &h));
        assert!(!verify_password("etiket", &h.replacen("$argon2id$", "$argon2i$", 1)));
        assert!(!verify_password("etiket", &h.replacen("$argon2id$", "$argon2d$", 1)));
        assert!(!verify_password("etiket", &h.replacen("$v=19$", "$v=16$", 1)));
    }

    /// Zaman ve paralellik sınırları: sınırda kabul, bir fazlası (doğru parolayla bile) red.
    #[test]
    fn cost_limits_are_enforced_at_the_boundary() {
        assert!(verify_password("sinir", &crate_hash("sinir", 8, 64, 1)));
        assert!(!verify_password("sinir", &crate_hash("sinir", 8, 65, 1)));
        assert!(verify_password("sinir", &crate_hash("sinir", 128, 1, 16)));
        assert!(!verify_password("sinir", &crate_hash("sinir", 136, 1, 17)));
        // Bellek: sınırı 1 GiB'lık hash üretmeden sına.
        assert!(within_limits(1024 * 1024, 64, 16));
        assert!(!within_limits(1024 * 1024 + 1, 1, 1));
        assert!(!within_limits(8, 65, 1) && !within_limits(8, 1, 17));
    }

    #[test]
    fn weak_or_foreign_hashes_need_rehash() {
        let h = hash_password("yenile").unwrap();
        assert!(h.contains("$m=65536,t=3,p=1$"));
        assert!(!needs_rehash(&h));
        assert!(!needs_rehash(&h.replacen("m=65536,t=3", "m=131072,t=4", 1)));
        assert!(needs_rehash(&h.replacen("m=65536", "m=32768", 1)));
        assert!(needs_rehash(&h.replacen("t=3", "t=2", 1)));
        assert!(needs_rehash(&h.replacen("$argon2id$", "$argon2i$", 1)));
        assert!(needs_rehash("garbage"));
    }
}
