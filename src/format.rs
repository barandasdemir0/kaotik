//! Dosya formatı: KAOS magic, sürüm, format byte; kaotik/Kyber/AES payload layout.
use crate::error::{Error, Result};
use std::io::{Read, Write};

pub use crate::crypto::{NONCE_LEN, SALT_LEN};

/// `buf` dolana ya da akış bitene kadar okur (kısa ve kesilen okumalara dayanıklı); okunan bayt sayısı.
pub(crate) fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Tam `N` bayt okur.
pub(crate) fn read_array<const N: usize, R: Read + ?Sized>(r: &mut R) -> std::io::Result<[u8; N]> {
    let mut b = [0u8; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn read_rest<R: Read + ?Sized>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut v = Vec::new();
    r.read_to_end(&mut v)?;
    Ok(v)
}

/// Boyu bilinmeyen **gizli** girdinin tamamı. `read_to_end`, tamponu büyütürken eski kopyaları
/// silmeden bırakır; burada her büyüme yeni bir tampona geçer ve eskisi silinir.
#[cfg(not(target_arch = "wasm32"))] // tek kullanan: Kyber kipi
pub(crate) fn read_secret<R: Read>(r: &mut R) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 1 << 16]);
    let mut len = 0;
    loop {
        len += fill(r, &mut buf[len..])?;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(buf);
        }
        let mut bigger = zeroize::Zeroizing::new(vec![0u8; len * 2]);
        bigger[..len].copy_from_slice(&buf);
        buf = bigger;
    }
}

pub const MAGIC: &[u8; 4] = b"KAOS";

/// Gizli (stealth, v12) kaotik biçim: dosyada sürüm yazmaz; bu değer yalnızca anahtar
/// etiketlerine ve AAD'ye bağlanır (biçim düşürme imkânsız).
pub const VERSION_KAOTIK_STEALTH: u16 = 12;

/// Kaotik'in bilinen tüm dosya etiketleri. Gizli biçimler rastgele başlangıçları bunlardan biriyle
/// başlarsa yeniden üretilir (olasılık ~2⁻²⁸; dağılıma etkisi ölçülemez), böylece okuyucu hiçbir
/// zaman bir gizli dosyayı eski bir biçimle karıştırmaz.
pub const KNOWN_MAGICS: [&[u8; 4]; 22] = [
    b"KAOS", b"KAOT", b"KCRT", b"KDIR", b"KKEY", b"KPQF", b"KPQP", b"KPQS", b"KPRT", b"KREP", b"KREV",
    b"KSGP", b"KSGS", b"KSHR", b"KSIG", b"KSPW", b"KSTR", b"KTLK", b"KTPM", b"KYBK",
    // Dead-man zarfı: CLI bu etiketle başlayan girdinin ilk baytlarını (DMS1: 29, DMS2: 45) zarf sayıp soyar.
    b"DMS1", b"DMS2",
];

/// `b` bilinen bir Kaotik etiketiyle mi başlıyor?
pub fn starts_with_known_magic(b: &[u8]) -> bool {
    b.len() >= 4 && KNOWN_MAGICS.iter().any(|m| &b[..4] == *m)
}
/// Eski format: KDF byte yok, PBKDF2 kullanılır.
pub const VERSION_LEGACY: u16 = 2;
/// v3 (eski): Kaotik payload'da KDF byte (Argon2id önerilir).
pub const VERSION_CURRENT: u16 = 3;
/// AES chunked streaming (büyük dosyalar).
pub const VERSION_AES_CHUNKED: u16 = 4;
/// Kaotik payload + rastgele dolgu (boyut gizleme).
pub const VERSION_KAOTIK_PADDED: u16 = 5;
/// AES chunked v2: başlık + parça sırası + son-parça bayrağı AAD ile doğrulanır
/// (kesme / ekleme / başlık değiştirme tespit edilir).
pub const VERSION_AES_STREAM: u16 = 8;
/// Kaotik v9: bağımsız anahtarlı kaskad (kaotik + XChaCha20-Poly1305 + AES-256-GCM), tek Argon2id.
pub const VERSION_KAOTIK_CASCADE: u16 = 9;
/// Kaotik v10: v9 kaskadı 1 MiB'lık bağımsız parçalarda (akışlı, paralel, boyut sınırı yok).
pub const VERSION_KAOTIK_STREAM: u16 = 10;
/// Kaotik v11: v10 parçaları; düz metin çerçevelidir (PADMÉ dolgusu, isteğe bağlı gönderen imzası,
/// üst bilgi, açık bitiş işareti — bkz. `frame`).
pub const VERSION_KAOTIK_FRAMED: u16 = 11;

pub const FORMAT_KAOTIK: u8 = 0x01;
pub const FORMAT_KYBER: u8 = 0x02;
pub const FORMAT_AES: u8 = 0x03;

pub type KaotikPayload = ([u8; SALT_LEN], u8, [u8; NONCE_LEN], Vec<u8>);
pub type EncryptedSecretKeyPayload = (u8, [u8; SALT_LEN], u8, [u8; NONCE_LEN], Vec<u8>);

pub fn write_header<W: Write>(w: &mut W, version: u16, format_byte: u8) -> Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(&version.to_le_bytes())?;
    w.write_all(&[format_byte])?;
    Ok(())
}

/// (version, format_byte) döner. Etiketli biçimler içindir (v12 etiketsizdir).
pub fn read_header<R: Read>(r: &mut R) -> Result<(u16, u8)> {
    if &read_array(r)? != MAGIC {
        return Err(Error::Format("Invalid magic".into()));
    }
    let version = u16::from_le_bytes(read_array(r)?);
    let [format_byte] = read_array(r)?;
    Ok((version, format_byte))
}

/// v3: salt(32) + kdf(1) + nonce(12) + ciphertext. v2: salt + nonce + ct (kdf=PBKDF2).
pub fn write_kaotik_payload<W: Write>(
    w: &mut W,
    salt: &[u8; SALT_LEN],
    kdf: u8,
    nonce: &[u8; NONCE_LEN],
    ciphertext_with_tag: &[u8],
) -> Result<()> {
    write_aes_chunked_start(w, salt, kdf, nonce)?;
    Ok(w.write_all(ciphertext_with_tag)?)
}

/// `salt(32) || [sürüm ≥ 3: kdf(1)] || nonce(12)`; eski sürümde kdf = 0 (PBKDF2).
pub(crate) fn read_start<R: Read + ?Sized>(r: &mut R, version: u16) -> Result<([u8; SALT_LEN], u8, [u8; NONCE_LEN])> {
    let salt = read_array(r)?;
    let [kdf] = if version >= VERSION_CURRENT { read_array(r)? } else { [0] };
    Ok((salt, kdf, read_array(r)?))
}

pub fn read_kaotik_payload<R: Read>(r: &mut R, version: u16) -> Result<KaotikPayload> {
    let (salt, kdf, nonce) = read_start(r, version)?;
    Ok((salt, kdf, nonce, read_rest(r)?))
}

// NIST Kyber-768: ct (değişken) + nonce (12) + aes_gcm_ciphertext
pub fn write_kyber_payload<W: Write>(
    w: &mut W,
    kem_ct: &[u8],
    nonce: &[u8; NONCE_LEN],
    ciphertext_with_tag: &[u8],
) -> Result<()> {
    w.write_all(&(kem_ct.len() as u32).to_le_bytes())?;
    w.write_all(kem_ct)?;
    w.write_all(nonce)?;
    w.write_all(ciphertext_with_tag)?;
    Ok(())
}

/// Kyber-768 KEM ciphertext sabit 1088 byte; üst sınır sahtecilik/DoS önlemi.
const MAX_KEM_CT_LEN: usize = 2048;

pub fn read_kyber_payload<R: Read>(
    r: &mut R,
) -> Result<(Vec<u8>, [u8; NONCE_LEN], Vec<u8>)> {
    let ct_len = u32::from_le_bytes(read_array(r)?) as usize;
    if ct_len > MAX_KEM_CT_LEN {
        return Err(Error::Format("Invalid Kyber ciphertext length".into()));
    }
    let mut kem_ct = vec![0u8; ct_len];
    r.read_exact(&mut kem_ct)?;
    Ok((kem_ct, read_array(r)?, read_rest(r)?))
}

/// AES chunked: salt(32) + kdf(1) + base_nonce(12); sonra her blok için len(4 LE) + ciphertext.
pub fn write_aes_chunked_start<W: Write>(
    w: &mut W,
    salt: &[u8; SALT_LEN],
    kdf: u8,
    base_nonce: &[u8; NONCE_LEN],
) -> Result<()> {
    w.write_all(salt)?;
    w.write_all(&[kdf])?;
    w.write_all(base_nonce)?;
    Ok(())
}

pub fn read_aes_chunked_start<R: Read>(
    r: &mut R,
) -> Result<([u8; SALT_LEN], u8, [u8; NONCE_LEN])> {
    read_start(r, VERSION_AES_CHUNKED)
}

/// Gizli anahtar dosyası. v2: salt(32)+nonce(12)+ct. v3: version(1)=3 + salt(32)+kdf(1)+nonce(12)+ct.
pub fn write_encrypted_secret_key<W: Write + ?Sized>(
    w: &mut W,
    version: u8,
    salt: &[u8; SALT_LEN],
    kdf: u8,
    nonce: &[u8; NONCE_LEN],
    encrypted_sk: &[u8],
) -> Result<()> {
    if version >= 3 {
        w.write_all(&[3u8])?;
        w.write_all(salt)?;
        w.write_all(&[kdf])?;
        w.write_all(nonce)?;
    } else {
        w.write_all(salt)?;
        w.write_all(nonce)?;
    }
    w.write_all(encrypted_sk)?;
    Ok(())
}

/// İlk bayt 3 ise yeni biçim (salt, kdf, nonce, ct); değilse eskidir ve o bayt tuzun ilk baytıdır.
pub fn read_encrypted_secret_key<R: Read + ?Sized>(r: &mut R) -> Result<EncryptedSecretKeyPayload> {
    let [first] = read_array(r)?;
    let (version, (salt, kdf, nonce)) = match first {
        3 => (3, read_start(r, VERSION_CURRENT)?),
        _ => (2, read_start(&mut (&[first][..]).chain(&mut *r), VERSION_LEGACY)?),
    };
    Ok((version, salt, kdf, nonce, read_rest(r)?))
}

/// v2 gizli anahtar dosyası (sürüm baytı yok): tuz, nonce, ct. İlk baytı 3 olan bir v2 dosyayı
/// [`read_encrypted_secret_key`] yeni biçim sanar; çağıran bu durumda bunu da dener.
pub fn read_encrypted_secret_key_v2<R: Read + ?Sized>(r: &mut R) -> Result<EncryptedSecretKeyPayload> {
    let (salt, kdf, nonce) = read_start(r, VERSION_LEGACY)?;
    Ok((2, salt, kdf, nonce, read_rest(r)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Her uzunlukta (büyüme sınırlarının iki yanı dahil) girdinin tamamı, bölük pörçük okumayla da.
    #[test]
    fn read_secret_returns_everything() {
        for n in [0usize, 1, 65_535, 65_536, 65_537, 131_071, 131_072, 131_073, 300_000] {
            let d: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let (a, b) = d.split_at(n / 3);
            assert!(read_secret(&mut a.chain(b)).unwrap()[..] == d[..], "{n}");
        }
    }

    #[test]
    fn fill_retries_interrupts_and_reports_errors() {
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
        let mut buf = [0u8; 8];
        assert_eq!(fill(&mut R(0, std::io::ErrorKind::Interrupted), &mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");
        assert!(fill(&mut R(0, std::io::ErrorKind::Other), &mut buf).is_err());
    }

    /// KEM ciphertext uzunluk sınırı: 2048 kabul, 2049 bellek ayrılmadan reddedilir.
    #[test]
    fn kyber_ct_len_limit_is_inclusive() {
        for (n, ok) in [(2048usize, true), (2049, false)] {
            let mut b = (n as u32).to_le_bytes().to_vec();
            b.resize(4 + n + NONCE_LEN + 16, 7);
            let r = read_kyber_payload(&mut &b[..]);
            assert_eq!(r.is_ok(), ok, "{n}");
            if ok {
                let (ct, _, rest) = r.unwrap();
                assert_eq!((ct.len(), rest.len()), (n, 16));
            } else {
                assert!(matches!(r, Err(Error::Format(_))));
            }
        }
    }
}
