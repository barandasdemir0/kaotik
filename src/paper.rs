//! Kâğıt yedek: anahtarı **kelimelerle** yazmak (BIP-39 İngilizce kelime listesi, 2048 kelime).
//!
//! Kodlama BIP-39 ile aynıdır: veri bitleri + SHA-256'nın ilk `bit/32` biti sağlama → 11'er bitlik
//! kelimeler. Her kelimenin ilk 4 harfi tektir: yazım hatasında 4 harf yeter, sağlama yanlış
//! kelimeyi yakalar. Uzunluk türü belirler (Bitcoin cüzdan kelimeleriyle karışmaz):
//! - **27 kelime**: tam anahtar (32 bayt ana tohum + 4 bayt son kullanma günü; üst bit 0x80000000
//!   v3 anahtarı işaretler).
//! - **33 kelime**: Shamir payı (SLIP-39 fikri): eşik(1) || x(1) || takım(2) || pay(40); paylanan
//!   değer = tohum || son kullanma || 4 baytlık sağlama, böylece yanlış birleştirme fark edilir.
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// BIP-39 İngilizce listesi; parola tahmincisi de sözlük olarak kullanır.
pub(crate) const LIST: &str = include_str!("wordlist_en.txt");
/// Gizli anahtarın kâğıda yazılan kısmı: tohum(32) || son_kullanma_günü(u32 BE; üst bit = v3 anahtar).
pub const PAYLOAD_LEN: usize = 36;
const SHARE_HDR: usize = 4;
const SHARE_SECRET: usize = PAYLOAD_LEN + 4;
const SHARE_LEN: usize = SHARE_HDR + SHARE_SECRET;

fn words() -> Vec<&'static str> {
    LIST.lines().collect()
}

/// Parmak izini (`XXXX-XXXX-…`, 16 bayt) 12 kelimeye çevirir: sesli okuyup karşılaştırmak
/// onaltılık rakamlardan kolaydır. Aynı BIP-39 kodlaması: 128 bit + 4 bit sağlama.
pub fn fingerprint_words(fp: &str) -> Result<String> {
    let hex: String = fp.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.is_ascii() {
        return Err(Error::Format("Invalid fingerprint".into()));
    }
    let bytes = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|_| Error::Format("Invalid fingerprint".into()))?;
    Ok(encode(&bytes)?.join(" "))
}

/// Veriyi (uzunluğu 4'ün katı) kelimelere çevirir.
pub fn encode(data: &[u8]) -> Result<Vec<&'static str>> {
    if data.is_empty() || !data.len().is_multiple_of(4) || data.len() > 64 {
        return Err(Error::Format("Paper encoding needs 4..64 bytes in steps of 4".into()));
    }
    let list = words();
    let cs_bits = data.len() * 8 / 32;
    let hash = Sha256::digest(data);
    let mut bits = Zeroizing::new(Vec::with_capacity(data.len() * 8 + cs_bits));
    for b in data.iter().chain(hash.iter()).take(data.len() + cs_bits.div_ceil(8)) {
        for i in (0..8).rev() {
            bits.push((b >> i) & 1);
        }
    }
    bits.truncate(data.len() * 8 + cs_bits);
    Ok(bits.chunks(11).map(|c| list[c.iter().fold(0usize, |a, &b| (a << 1) | b as usize)]).collect())
}

/// Kelimeleri veriye çevirir; sağlama tutmazsa ya da kelime bilinmiyorsa hata. Kelimeler tam ya da
/// ilk 4 harf (en az 4) olarak verilebilir; büyük/küçük harf önemsiz.
pub fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let list = words();
    // Sözcük sıra numaraları ve küçük harfe çevrilmiş sözcükler anahtarın kendisidir: sıfırlanır.
    let mut idx = Zeroizing::new(Vec::new());
    for w in text.split_whitespace() {
        // "1." gibi numaraları atla (yazdırılan listeden kopyalama kolaylığı).
        if w.trim_end_matches(['.', ')', ':']).chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let w = Zeroizing::new(w.to_ascii_lowercase());
        let found = list.iter().position(|x| *x == w.as_str()).or_else(|| {
            let m: Vec<_> = (0..list.len()).filter(|&i| w.len() >= 4 && list[i].starts_with(w.as_str())).collect();
            (m.len() == 1).then(|| m[0])
        });
        idx.push(found.ok_or_else(|| Error::Format(format!("Unknown word: {}", w.as_str())))?);
    }
    let total = idx.len() * 11;
    // total = ENT + ENT/32 → ENT = total * 32 / 33
    if idx.is_empty() || total % 33 != 0 {
        return Err(Error::Format("Wrong number of words".into()));
    }
    let ent = total * 32 / 33;
    let mut bits = Zeroizing::new(Vec::with_capacity(total));
    for &i in idx.iter() {
        for s in (0..11).rev() {
            bits.push(((i >> s) & 1) as u8);
        }
    }
    let mut data = Zeroizing::new(vec![0u8; ent / 8]);
    for (i, b) in bits[..ent].iter().enumerate() {
        data[i / 8] |= b << (7 - i % 8);
    }
    let hash = Sha256::digest(&data[..]);
    let ok = bits[ent..].iter().enumerate().all(|(i, &b)| (hash[i / 8] >> (7 - i % 8)) & 1 == b);
    if !ok {
        return Err(Error::Format("Checksum mismatch: a word is wrong or missing".into()));
    }
    Ok(data)
}

fn share_check(payload: &[u8]) -> [u8; 4] {
    let d = Sha256::new().chain_update(b"kaotik-paper-share-v1").chain_update(payload).finalize();
    [d[0], d[1], d[2], d[3]]
}

/// Yükü `n` kâğıt payına böler; herhangi `k` tanesi yeter. Her pay ayrı bir kelime satırıdır.
pub fn split(payload: &[u8; PAYLOAD_LEN], k: u8, n: u8) -> Result<Vec<String>> {
    let check = share_check(payload);
    let mut secret = Zeroizing::new(Vec::with_capacity(PAYLOAD_LEN + check.len()));
    secret.extend_from_slice(payload);
    secret.extend_from_slice(&check);
    let mut set = [0u8; 2];
    crate::crypto::random_bytes(&mut set)?;
    crate::shamir::split(&secret, k, n)?
        .into_iter()
        .map(|(x, y)| {
            let mut v = Zeroizing::new(vec![k, x, set[0], set[1]]);
            v.extend_from_slice(&y);
            Ok(encode(&v)?.join(" "))
        })
        .collect()
}

/// Kelime satırlarından (tam anahtar ya da paylar) yükü kurar.
pub fn restore(lines: &[String]) -> Result<Zeroizing<[u8; PAYLOAD_LEN]>> {
    let datas = lines.iter().filter(|l| !l.trim().is_empty()).map(|l| decode(l)).collect::<Result<Vec<_>>>()?;
    let bad = |m: &str| Error::Format(format!("Paper backup: {m}"));
    let mut out = Zeroizing::new([0u8; PAYLOAD_LEN]);
    match datas.as_slice() {
        [one] if one.len() == PAYLOAD_LEN => {
            out.copy_from_slice(one);
            return Ok(out);
        }
        [] => return Err(bad("no words given")),
        _ => {}
    }
    if datas.iter().any(|d| d.len() != SHARE_LEN) {
        return Err(bad("mixed full key and share lines"));
    }
    let (k, set) = (datas[0][0], &datas[0][2..4]);
    if datas.iter().any(|d| d[0] != k || &d[2..4] != set) {
        return Err(bad("shares belong to different backups"));
    }
    let mut picked: Vec<(u8, &[u8])> = Vec::new();
    for d in &datas {
        if !picked.iter().any(|(x, _)| *x == d[1]) {
            picked.push((d[1], &d[SHARE_HDR..]));
        }
    }
    if picked.len() < k as usize {
        return Err(bad(&format!("need {k} different shares, got {}", picked.len())));
    }
    picked.truncate(k as usize);
    let joined = crate::shamir::combine(&picked)?;
    let (payload, check) = joined.split_at(PAYLOAD_LEN);
    if share_check(payload) != check {
        return Err(bad("shares are corrupted"));
    }
    out.copy_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_test_vector() {
        // BIP-39 resmi test vektörü (Trezor): 0x7f × 16.
        let w = encode(&[0x7f; 16]).unwrap().join(" ");
        assert_eq!(w, "legal winner thank year wave sausage worth useful legal winner thank yellow");
        assert_eq!(&decode(&w).unwrap()[..], &[0x7f; 16]);
        let w = encode(&[0u8; 32]).unwrap();
        assert_eq!(w.len(), 24);
        assert_eq!(w[23], "art");
    }

    #[test]
    fn full_key_and_typos() {
        let p: [u8; PAYLOAD_LEN] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let w = encode(&p).unwrap();
        assert_eq!(w.len(), 27);
        // Numaralı, 4 harfe kısaltılmış, büyük harfli giriş.
        let typed: Vec<String> =
            w.iter().enumerate().map(|(i, x)| format!("{}. {}", i + 1, x[..x.len().min(4)].to_uppercase())).collect();
        assert_eq!(&restore(&[typed.join(" ")]).unwrap()[..], &p[..]);
        // Bir kelime değişirse sağlama yakalar; eksik kelime → hata.
        let mut bad = w.clone();
        bad[5] = if bad[5] == "zoo" { "abandon" } else { "zoo" };
        assert!(restore(&[bad.join(" ")]).is_err());
        assert!(restore(&[w[..26].join(" ")]).is_err());
    }

    #[test]
    fn paper_shares() {
        let p: [u8; PAYLOAD_LEN] = core::array::from_fn(|i| (255 - i) as u8);
        let s = split(&p, 2, 3).unwrap();
        assert!(s.iter().all(|l| l.split(' ').count() == 33));
        assert_eq!(&restore(&[s[2].clone(), s[0].clone()]).unwrap()[..], &p[..]);
        assert!(restore(&[s[1].clone()]).is_err());
        assert!(restore(&[s[1].clone(), s[1].clone()]).is_err());
        let other = split(&p, 2, 3).unwrap();
        assert!(restore(&[s[0].clone(), other[1].clone()]).is_err());
        // Her ret kendi nedeniyle (son savunma olan sağlamaya kalmadan) yakalanmalı.
        let msg = |l: &[String]| restore(l).unwrap_err().to_string();
        assert!(msg(&[s[1].clone()]).contains("need 2"));
        assert!(msg(&[s[1].clone(), s[1].clone()]).contains("need 2"));
        let mut o = decode(&other[1]).unwrap();
        let set = decode(&s[0]).unwrap();
        o[2..4].copy_from_slice(&set[2..4]);
        o[3] ^= 1; // aynı k, farklı set
        let o = encode(&o).unwrap().join(" ");
        assert!(msg(&[s[0].clone(), o]).contains("different backups"));
        assert!(msg(&[]).contains("no words"));
        assert!(msg(&["  ".into(), String::new()]).contains("no words"));
        assert_eq!(share_check(b"abc"), [0x91, 0xc5, 0x43, 0xd7]);
    }

    #[test]
    fn fingerprint_words_and_lengths() {
        let zero = "0000-0000-0000-0000-0000-0000-0000-0000";
        let w = fingerprint_words(zero).unwrap();
        assert_eq!(w, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        assert_eq!(
            fingerprint_words(&"7f".repeat(16)).unwrap(),
            "legal winner thank year wave sausage worth useful legal winner thank yellow"
        );
        let fp: String = (0..16).map(|i| format!("{:02x}", i * 17)).collect();
        assert_eq!(&decode(&fingerprint_words(&fp).unwrap()).unwrap()[..], &(0..16).map(|i| i * 17).collect::<Vec<u8>>()[..]);
        for bad in ["", &"0".repeat(30), &"0".repeat(34), &"g".repeat(32), &format!("{}é", "0".repeat(30))] {
            assert!(fingerprint_words(bad).is_err(), "{bad:?}");
        }
        for n in [4usize, 8, 60, 64] {
            assert_eq!(encode(&vec![1; n]).unwrap().len(), (n * 8 + n / 4).div_ceil(11));
        }
        for n in [0usize, 3, 5, 65, 68] {
            assert!(encode(&vec![1; n]).is_err(), "{n}");
        }
    }
}
