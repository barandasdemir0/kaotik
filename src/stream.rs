//! Büyük dosyalar / akışlar için parçalı kimlik doğrulamalı şifreleme (STREAM yapısı,
//! Hoang–Reyhanitabar–Rogaway–Vizár). Bellek kullanımı sabittir (~64 KiB).
//!
//! Biçim: `"KSTR" || ver(1) || nonce_prefix(19) || { u32 len || chunk_ct }*`
//! Her parça nonce'u = prefix(19) || sayaç(4, BE) || son_bayrağı(1). Son parça bayrağı sayesinde
//! **kesme (truncation)**, parça **sırasını değiştirme** ve **ekleme** saldırıları tespit edilir.
//! Çözme sırasında doğrulanmamış veri yazılmaz; ancak son parça doğrulanmadan önceki parçalar
//! yazılmış olabilir → çağıran, `Ok` dönmeden çıktıyı kesin kabul etmemelidir.
use crate::crypto::random_bytes;
use crate::error::{Error, Result};
use crate::format::fill;
use crate::hybrid::{self, HybridKemPublicKey, HybridKemSecretKey, KEM_CIPHERTEXT_LEN};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"KSTR";
const VERSION: u8 = 1;
const PREFIX_LEN: usize = 19;
pub const CHUNK_SIZE: usize = 64 * 1024;
const TAG_LEN: usize = 16;

fn nonce(prefix: &[u8; PREFIX_LEN], counter: u32, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..PREFIX_LEN].copy_from_slice(prefix);
    n[PREFIX_LEN..23].copy_from_slice(&counter.to_be_bytes());
    n[23] = last as u8;
    XNonce::from(n)
}

fn header_aad(prefix: &[u8; PREFIX_LEN], aad: &[u8]) -> Vec<u8> {
    [&MAGIC[..], &[VERSION], prefix, aad].concat()
}

/// Bir parça: tampon (düz metin + etiket yeri), uzunluk, sayaç, son-parça bayrağı.
/// Tamponlar toplu işler arasında yeniden kullanılır ve bırakılırken sıfırlanır.
struct Chunk {
    buf: Zeroizing<Vec<u8>>,
    len: usize,
    counter: u32,
    last: bool,
}

fn chunks(n: usize) -> Vec<Chunk> {
    (0..n)
        .map(|_| Chunk { buf: Zeroizing::new(vec![0u8; CHUNK_SIZE + TAG_LEN]), len: 0, counter: 0, last: false })
        .collect()
}

/// 32 baytlık anahtarla akışı şifreler. Parçalar toplu olarak okunur, çekirdeklere dağıtılıp
/// yerinde şifrelenir ve sırayla yazılır (çıktı tek çekirdekli sürümle aynı biçimdedir).
pub fn seal_stream<R: Read, W: Write>(key: &[u8; 32], aad: &[u8], mut r: R, mut w: W) -> Result<()> {
    let mut prefix = [0u8; PREFIX_LEN];
    random_bytes(&mut prefix)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let base_aad = header_aad(&prefix, aad);
    w.write_all(MAGIC)?;
    w.write_all(&[VERSION])?;
    w.write_all(&prefix)?;
    let mut batch = chunks(crate::par::batch_len());
    // İleri okuma tamponu: bir parçanın son parça olup olmadığı bir sonrakinin boşluğundan anlaşılır.
    let mut look = Zeroizing::new(vec![0u8; CHUNK_SIZE + TAG_LEN]);
    let mut look_len = fill(&mut r, &mut look[..CHUNK_SIZE])?;
    let mut counter: u32 = 0;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() {
            let c = &mut batch[n];
            std::mem::swap(&mut c.buf, &mut look);
            c.len = look_len;
            look_len = if c.len == CHUNK_SIZE { fill(&mut r, &mut look[..CHUNK_SIZE])? } else { 0 };
            c.last = look_len == 0;
            c.counter = counter;
            n += 1;
            if c.last {
                done = true;
                break;
            }
            counter = counter.checked_add(1).ok_or_else(|| Error::Crypto("Stream too long".into()))?;
        }
        crate::par::for_each_mut(&mut batch[..n], |c| {
            let (msg, tag_slot) = c.buf.split_at_mut(c.len);
            let tag = cipher
                .encrypt_inout_detached(&nonce(&prefix, c.counter, c.last), &base_aad, msg.into())
                .map_err(|_| Error::Crypto("Encryption failed".into()))?;
            tag_slot[..TAG_LEN].copy_from_slice(&tag);
            Ok(())
        })?;
        for c in &batch[..n] {
            w.write_all(&((c.len + TAG_LEN) as u32).to_be_bytes())?;
            w.write_all(&c.buf[..c.len + TAG_LEN])?;
        }
        if done {
            break;
        }
    }
    w.flush()?;
    Ok(())
}

/// Parça uzunluk alanını okur: temiz dosya sonu → `None`, yarım alan → hata.
fn read_len<R: Read>(r: &mut R) -> Result<Option<usize>> {
    let mut b = [0u8; 4];
    match fill(r, &mut b)? {
        0 => Ok(None),
        4 => Ok(Some(u32::from_be_bytes(b) as usize)),
        _ => Err(Error::Crypto("Decryption failed".into())),
    }
}

/// `seal_stream` çıktısını çözer. Son parça, arkasından dosya sonu gelen parçadır; yalnızca
/// "son" bayrağıyla doğrulanabilir. Böylece kesme, ekleme ve sıra değişikliği reddedilir.
pub fn open_stream<R: Read, W: Write>(key: &[u8; 32], aad: &[u8], mut r: R, mut w: W) -> Result<()> {
    let bad = || Error::Crypto("Decryption failed".into());
    let mut hdr = [0u8; 4 + 1 + PREFIX_LEN];
    if fill(&mut r, &mut hdr)? != hdr.len() || &hdr[..4] != MAGIC || hdr[4] != VERSION {
        return Err(bad());
    }
    let prefix: [u8; PREFIX_LEN] = hdr[5..].try_into().expect("19");
    let cipher = XChaCha20Poly1305::new(key.into());
    let base_aad = header_aad(&prefix, aad);
    let mut batch = chunks(crate::par::batch_len());
    let mut next = read_len(&mut r)?;
    let mut counter: u32 = 0;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() {
            let len = next.ok_or_else(bad)?;
            if !(TAG_LEN..=CHUNK_SIZE + TAG_LEN).contains(&len) {
                return Err(bad());
            }
            let c = &mut batch[n];
            if fill(&mut r, &mut c.buf[..len])? != len {
                return Err(bad());
            }
            next = read_len(&mut r)?;
            c.len = len;
            c.last = next.is_none();
            c.counter = counter;
            // Son olmayan her parça tam boyutlu olmalı.
            if !c.last && len != CHUNK_SIZE + TAG_LEN {
                return Err(bad());
            }
            n += 1;
            if c.last {
                done = true;
                break;
            }
            counter = counter.checked_add(1).ok_or_else(bad)?;
        }
        crate::par::for_each_mut(&mut batch[..n], |c| {
            let (msg, tag) = c.buf[..c.len].split_at_mut(c.len - TAG_LEN);
            let tag = <&chacha20poly1305::Tag>::try_from(&*tag).map_err(|_| bad())?;
            cipher
                .decrypt_inout_detached(&nonce(&prefix, c.counter, c.last), &base_aad, msg.into(), tag)
                .map_err(|_| bad())
        })?;
        for c in &batch[..n] {
            w.write_all(&c.buf[..c.len - TAG_LEN])?;
        }
        if done {
            w.flush()?;
            return Ok(());
        }
    }
}

const STEALTH_LABEL: &[u8] = b"kaotik stealth stream v1";
const STEALTH_RECORD: usize = CHUNK_SIZE + TAG_LEN;

/// Gizli akış: `nonce_prefix(19) || kayıtlar`. Etiket, sürüm ve uzunluk alanı yoktur; son olmayan
/// her kayıt tam boydadır, son kayıt her zaman daha kısadır (veri parça boyunun katıysa son parça
/// boştur). Sürüm etikete ve AAD'ye bağlıdır.
pub fn seal_stream_stealth<R: Read, W: Write>(key: &[u8; 32], aad: &[u8], mut r: R, mut w: W) -> Result<()> {
    let mut prefix = [0u8; PREFIX_LEN];
    random_bytes(&mut prefix)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let base_aad = [STEALTH_LABEL, &prefix, aad].concat();
    w.write_all(&prefix)?;
    let mut batch = chunks(crate::par::batch_len());
    let mut counter: u32 = 0;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() && !done {
            let c = &mut batch[n];
            c.len = fill(&mut r, &mut c.buf[..CHUNK_SIZE])?;
            c.last = c.len < CHUNK_SIZE;
            c.counter = counter;
            done = c.last;
            n += 1;
            if !done {
                counter = counter.checked_add(1).ok_or_else(|| Error::Crypto("Stream too long".into()))?;
            }
        }
        crate::par::for_each_mut(&mut batch[..n], |c| {
            let (msg, tag_slot) = c.buf.split_at_mut(c.len);
            let tag = cipher
                .encrypt_inout_detached(&nonce(&prefix, c.counter, c.last), &base_aad, msg.into())
                .map_err(|_| Error::Crypto("Encryption failed".into()))?;
            tag_slot[..TAG_LEN].copy_from_slice(&tag);
            Ok(())
        })?;
        for c in &batch[..n] {
            w.write_all(&c.buf[..c.len + TAG_LEN])?;
        }
        if done {
            w.flush()?;
            return Ok(());
        }
    }
}

/// [`seal_stream_stealth`] çıktısını çözer.
pub fn open_stream_stealth<R: Read, W: Write>(key: &[u8; 32], aad: &[u8], mut r: R, mut w: W) -> Result<()> {
    let bad = || Error::Crypto("Decryption failed".into());
    let mut prefix = [0u8; PREFIX_LEN];
    if fill(&mut r, &mut prefix)? != PREFIX_LEN {
        return Err(bad());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let base_aad = [STEALTH_LABEL, &prefix, aad].concat();
    let mut batch = chunks(crate::par::batch_len());
    let mut counter: u32 = 0;
    loop {
        let mut n = 0;
        let mut done = false;
        while n < batch.len() && !done {
            let c = &mut batch[n];
            let len = fill(&mut r, &mut c.buf[..STEALTH_RECORD])?;
            if len < TAG_LEN {
                return Err(bad());
            }
            c.len = len;
            c.last = len < STEALTH_RECORD;
            c.counter = counter;
            done = c.last;
            n += 1;
            if !done {
                counter = counter.checked_add(1).ok_or_else(bad)?;
            }
        }
        crate::par::for_each_mut(&mut batch[..n], |c| {
            let (msg, tag) = c.buf[..c.len].split_at_mut(c.len - TAG_LEN);
            let tag = <&chacha20poly1305::Tag>::try_from(&*tag).map_err(|_| bad())?;
            cipher
                .decrypt_inout_detached(&nonce(&prefix, c.counter, c.last), &base_aad, msg.into(), tag)
                .map_err(|_| bad())
        })?;
        for c in &batch[..n] {
            w.write_all(&c.buf[..c.len - TAG_LEN])?;
        }
        if done {
            w.flush()?;
            return Ok(());
        }
    }
}

/// Alıcının hibrit açık anahtarına akış şifreleme: `kem_ct || seal_stream(...)`.
pub fn seal_stream_to<R: Read, W: Write>(recipient: &HybridKemPublicKey, aad: &[u8], r: R, mut w: W) -> Result<()> {
    let (ct, ss) = recipient.encapsulate()?;
    let key = hybrid::derive_subkey(&ss[..], b"stream_to", &ct);
    w.write_all(&ct)?;
    seal_stream(&key, &[&ct[..], aad].concat(), r, w)
}

pub fn open_stream_from<R: Read, W: Write>(sk: &HybridKemSecretKey, aad: &[u8], mut r: R, w: W) -> Result<()> {
    let mut ct = vec![0u8; KEM_CIPHERTEXT_LEN];
    if fill(&mut r, &mut ct)? != ct.len() {
        return Err(Error::Crypto("Decryption failed".into()));
    }
    let ss = sk.decapsulate(&ct)?;
    let key = hybrid::derive_subkey(&ss[..], b"stream_to", &ct);
    open_stream(&key, &[&ct[..], aad].concat(), r, w)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sinyalle kesilen (`Interrupted`) ve bayt bayt gelen okumalar akışı bozmaz.
    #[test]
    fn interrupted_and_short_reads_are_tolerated() {
        struct Choppy<'a>(&'a [u8], bool);
        impl Read for Choppy<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let n = buf.len().min(777);
                self.0.read(&mut buf[..n])
            }
        }
        let (key, data) = ([9u8; 32], vec![5u8; CHUNK_SIZE + 10]);
        let (mut ct, mut pt) = (Vec::new(), Vec::new());
        seal_stream(&key, b"f", Choppy(&data, false), &mut ct).unwrap();
        open_stream(&key, b"f", Choppy(&ct, false), &mut pt).unwrap();
        assert_eq!(pt, data);

        let sk = crate::hybrid::HybridKemSecretKey::from_master_seed(&[1; 32]);
        let (mut ct, mut pt) = (Vec::new(), Vec::new());
        crate::keyfile::seal(&sk.public_key(), Choppy(&data, false), &mut ct).unwrap();
        crate::keyfile::open(&sk, Choppy(&ct, false), &mut pt).unwrap();
        assert_eq!(pt, data);
    }

    fn roundtrip(len: usize) {
        let key = hybrid::generate_key().unwrap();
        let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let mut ct = Vec::new();
        seal_stream(&key, b"f", &data[..], &mut ct).unwrap();
        let mut pt = Vec::new();
        open_stream(&key, b"f", &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data, "len {len}");
        // Kesme: son parçayı at
        if len > CHUNK_SIZE {
            let cut = 4 + 1 + PREFIX_LEN + 4 + CHUNK_SIZE + TAG_LEN;
            assert!(open_stream(&key, b"f", &ct[..cut], &mut Vec::new()).is_err());
        }
        // Ekleme
        let mut ext = ct.clone();
        ext.push(0);
        assert!(open_stream(&key, b"f", &ext[..], &mut Vec::new()).is_err());
        assert!(open_stream(&key, b"g", &ct[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn stream_sizes() {
        let per_batch = crate::par::batch_len() * CHUNK_SIZE;
        for len in [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 5, 2 * per_batch, 2 * per_batch + 5] {
            roundtrip(len);
        }
    }

    /// Başlıktaki etiket ve sürüm baytları AAD'ye girmez (sabitler girer), bu yüzden ayrıca
    /// denetlenir: değiştirilmiş başlık reddedilir. Sınırı aşan parça uzunluğu panik değil hatadır.
    #[test]
    fn stream_header_and_chunk_len_checked() {
        let key = hybrid::generate_key().unwrap();
        let mut ct = Vec::new();
        seal_stream(&key, b"f", &b"header check"[..], &mut ct).unwrap();
        open_stream(&key, b"f", &ct[..], &mut Vec::new()).unwrap();
        for i in [0, 4] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(open_stream(&key, b"f", &bad[..], &mut Vec::new()).is_err(), "bayt {i}");
        }
        let mut big = ct[..4 + 1 + PREFIX_LEN].to_vec();
        big.extend_from_slice(&((CHUNK_SIZE + TAG_LEN + 1) as u32).to_be_bytes());
        big.extend_from_slice(&vec![0u8; CHUNK_SIZE + TAG_LEN + 1]);
        assert!(open_stream(&key, b"f", &big[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn stealth_stream_sizes_and_tamper() {
        let key = hybrid::generate_key().unwrap();
        let per_batch = crate::par::batch_len() * CHUNK_SIZE;
        for len in [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, 3 * CHUNK_SIZE + 5, 2 * per_batch, 2 * per_batch + 5] {
            let data: Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
            let mut ct = Vec::new();
            seal_stream_stealth(&key, b"f", &data[..], &mut ct).unwrap();
            let body = ct.len() - PREFIX_LEN;
            assert!(body % STEALTH_RECORD >= TAG_LEN && body % STEALTH_RECORD < STEALTH_RECORD);
            let mut pt = Vec::new();
            open_stream_stealth(&key, b"f", &ct[..], &mut pt).unwrap();
            assert_eq!(pt, data, "len {len}");
            assert!(open_stream_stealth(&key, b"g", &ct[..], &mut Vec::new()).is_err());
            let mut ext = ct.clone();
            ext.push(0);
            assert!(open_stream_stealth(&key, b"f", &ext[..], &mut Vec::new()).is_err());
            if len > CHUNK_SIZE {
                let cut = PREFIX_LEN + STEALTH_RECORD;
                assert!(open_stream_stealth(&key, b"f", &ct[..cut], &mut Vec::new()).is_err());
            }
        }
    }

    #[test]
    fn stream_to_recipient() {
        let sk = HybridKemSecretKey::generate().unwrap();
        let data = vec![9u8; 200_000];
        let mut ct = Vec::new();
        seal_stream_to(&sk.public_key(), b"", &data[..], &mut ct).unwrap();
        let mut pt = Vec::new();
        open_stream_from(&sk, b"", &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
    }
}
