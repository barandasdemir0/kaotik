//! Parola politikası ve **kalıp farkındalıklı güç ölçümü**.
//!
//! Yapay zekâ destekli parola tahmincileri (PassGAN ve benzeri dil modelleri) sızdırılmış
//! milyarlarca paroladan insan alışkanlıklarını öğrenir: "Kelime + yıl + !", leetspeak
//! (`P@ssw0rd`), klavye dizileri (`qwerty`, `!@#`), tekrarlar. Bu yüzden "büyük harf + rakam +
//! sembol" gibi bileşim kuralları güvenlik sağlamaz (NIST SP 800-63B de önermez); `TestPassword123!@#`
//! bu kuralları geçer ama ilk denenenler arasındadır.
//!
//! [`estimate_bits`] parolayı bu kalıplara ayırıp, saldırganın onu bulmak için yapması gereken
//! tahmin sayısının log2'sini kabaca hesaplar (zxcvbn yaklaşımının sade bir sürümü). Yeni şifreleme
//! için en az [`MIN_STRENGTH_BITS`] istenir; Argon2id ile birlikte bu, büyük ölçekli GPU/yapay zekâ
//! saldırılarını ekonomik olmaktan çıkarır.
use crate::error::{Error, Result};

/// En kısa parola uzunluğu (karakter).
pub const MIN_LENGTH: usize = 16;
/// Yeni şifrelemede istenen en düşük tahmini güç (bit).
pub const MIN_STRENGTH_BITS: f64 = 64.0;

/// Yaygın parola parçaları ve kelimeler (küçük harf, leetspeak çözülmüş hâlleriyle eşleşir).
/// Yapay zekâ tahmincilerinin ilk denediği kökler. En az 4 harf.
static COMMON_WORDS: &[&str] = &[
    // İngilizce parola kökleri
    "password", "passwd", "pass", "admin", "administrator", "welcome", "letmein", "login", "qwerty",
    "azerty", "dragon", "monkey", "master", "iloveyou", "love", "sunshine", "princess", "football",
    "baseball", "soccer", "shadow", "superman", "batman", "hello", "secret", "test", "user", "root",
    "guest", "summer", "winter", "spring", "autumn", "change", "changeme", "default", "company",
    "google", "facebook", "apple", "microsoft", "freedom", "whatever", "trustno", "access", "matrix",
    "starwars", "pokemon", "killer", "hunter", "charlie", "michael", "jordan", "computer", "internet",
    "bitcoin", "crypto", "wallet", "money", "secure", "security", "private", "strong", "super",
    "january", "february", "march", "april", "june", "july", "august", "september", "october",
    "november", "december", "monday", "friday", "sunday", "abcd", "asdf", "zxcv", "hesoyam",
    // Türkçe kökler
    "sifre", "parola", "guclu", "gizli", "merhaba", "seni", "seviyorum", "askim", "canim", "bebegim",
    "sevgilim", "galatasaray", "fenerbahce", "besiktas", "trabzonspor", "istanbul", "ankara", "izmir",
    "turkiye", "turkey", "allah", "kaotik", "anahtar", "kullanici", "yonetici", "deneme", "ornek",
    "mehmet", "ahmet", "mustafa", "ayse", "fatma", "emine", "hatice", "zeynep", "elif", "yusuf",
];

/// Klavye ve alfabe dizileri (artan/azalan alt dizgeler kalıp sayılır).
static SEQUENCES: &[&str] = &[
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qwertzuiop",
    "azertyuiop",
    "1qaz2wsx3edc4rfv5tgb",
    "!@#$%^&*()_+",
];

/// Kesin olarak reddedilen yaygın parolalar (küçük harf).
static WEAK_PASSWORDS: &[&str] = &[
    "password123", "password123!", "admin123", "admin123!", "12345678", "1234567890123456",
    "qwerty123", "welcome123", "letmein123", "changeme123",
];

fn deleet(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | '!' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        '8' => 'b',
        '9' => 'g',
        'ı' => 'i',
        'ş' => 's',
        'ğ' => 'g',
        'ü' => 'u',
        'ö' => 'o',
        'ç' => 'c',
        _ => c,
    }
}

fn char_pool_bits(c: char) -> f64 {
    let pool: f64 = if c.is_ascii_digit() {
        10.0
    } else if c.is_ascii_alphabetic() {
        26.0
    } else if c.is_ascii() {
        33.0
    } else {
        // ASCII dışı (Türkçe harfler vb.): saldırgan alfabeyi genişletmek zorunda.
        64.0
    };
    pool.log2()
}

/// `s[i..]` başındaki en uzun sözlük kelimesi (leetspeak çözülmüş); (uzunluk, leet_kullanıldı).
fn match_word(raw: &[char], norm: &[char], i: usize) -> Option<(usize, bool)> {
    let mut best: Option<(usize, bool)> = None;
    for w in COMMON_WORDS {
        let wl: Vec<char> = w.chars().collect();
        if i + wl.len() <= norm.len() && norm[i..i + wl.len()] == wl[..] {
            let leet = raw[i..i + wl.len()].iter().any(|c| !c.is_alphabetic());
            if best.is_none_or(|(l, _)| wl.len() > l) {
                best = Some((wl.len(), leet));
            }
        }
    }
    best
}

/// `s[i..]` başında 19xx / 20xx yılı.
fn match_year(raw: &[char], i: usize) -> bool {
    if i + 4 > raw.len() || !raw[i..i + 4].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let y: u32 = raw[i..i + 4].iter().collect::<String>().parse().unwrap_or(0);
    (1900..=2099).contains(&y)
}

/// `s[i..]` başında (≥3) klavye/alfabe dizisi, ileri veya geri; uzunluk.
fn match_sequence(lower: &[char], i: usize) -> usize {
    let mut best = 0;
    for seq in SEQUENCES {
        let fwd: Vec<char> = seq.chars().collect();
        let rev: Vec<char> = fwd.iter().rev().copied().collect();
        for s in [&fwd, &rev] {
            for start in 0..s.len() {
                let mut n = 0;
                while i + n < lower.len() && start + n < s.len() && lower[i + n] == s[start + n] {
                    n += 1;
                }
                if n >= 3 && n > best {
                    best = n;
                }
            }
        }
    }
    best
}

/// `s[i..]` başında aynı karakterin tekrarı (≥3); uzunluk.
fn match_repeat(chars: &[char], i: usize) -> usize {
    let mut n = 1;
    while i + n < chars.len() && chars[i + n] == chars[i] {
        n += 1;
    }
    if n >= 3 {
        n
    } else {
        0
    }
}

/// Parolanın tahmini gücü (bit). Kalıplar ucuz, rastgele karakterler pahalı sayılır.
pub fn estimate_bits(password: &str) -> f64 {
    let raw: Vec<char> = password.chars().collect();
    if raw.is_empty() {
        return 0.0;
    }
    // Tümüyle tekrar eden blok: "abcabcabc" ≈ "abc" + log2(tekrar).
    for block in 1..=raw.len() / 2 {
        if raw.len().is_multiple_of(block) && raw.chunks(block).all(|c| c == &raw[..block]) {
            let reps = (raw.len() / block) as f64;
            return estimate_bits(&raw[..block].iter().collect::<String>()) + reps.log2();
        }
    }
    let lower: Vec<char> = raw.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
    let norm: Vec<char> = lower.iter().map(|&c| deleet(c)).collect();

    let mut bits = 0.0;
    let mut i = 0;
    let mut seen_tokens: Vec<Vec<char>> = Vec::new();
    while i < raw.len() {
        let caps = |len: usize| -> f64 {
            let up = raw[i..i + len].iter().filter(|c| c.is_uppercase()).count();
            match up {
                0 => 0.0,
                1 if raw[i].is_uppercase() => 1.0, // yalnızca baş harf: çok yaygın
                n if n == len => 1.0,              // TAMAMEN BÜYÜK
                n => (n as f64 + 1.0).log2() + 1.0,
            }
        };
        let (len, cost) = if let Some((len, leet)) = match_word(&raw, &norm, i) {
            (len, 11.0 + caps(len) + if leet { 1.0 } else { 0.0 })
        } else if match_year(&raw, i) {
            (4, 7.0)
        } else {
            let seq = match_sequence(&lower, i);
            let rep = match_repeat(&lower, i);
            if seq >= rep && seq >= 3 {
                (seq, 4.0 + (seq as f64).log2() + caps(seq))
            } else if rep >= 3 {
                (rep, char_pool_bits(raw[i]) + (rep as f64).log2())
            } else {
                (1, char_pool_bits(raw[i]))
            }
        };
        // Aynı parçayı ikinci kez kullanmak neredeyse bedavadır ("Kedi123Kedi123").
        let token: Vec<char> = lower[i..i + len].to_vec();
        if len >= 3 && seen_tokens.contains(&token) {
            bits += 2.0;
        } else {
            bits += cost;
            if len >= 3 {
                seen_tokens.push(token);
            }
        }
        i += len;
    }
    bits
}

/// **Yeni** şifreleme için parola politikası: en az 16 karakter, yaygın parola değil ve
/// kalıp farkındalıklı güç en az [`MIN_STRENGTH_BITS`].
///
/// Çözme tarafında bu politika uygulanmaz (eski kurallarla oluşturulmuş dosyalar açılabilsin).
pub fn validate_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_LENGTH {
        return Err(Error::Password("Password must be at least 16 characters".into()));
    }
    let lowered = password.to_lowercase();
    if WEAK_PASSWORDS.contains(&lowered.as_str()) {
        return Err(Error::Password("Password is in weak password list".into()));
    }
    let bits = estimate_bits(password);
    if bits < MIN_STRENGTH_BITS {
        return Err(Error::Password(format!(
            "Password too predictable (~{bits:.0} bits, need {MIN_STRENGTH_BITS:.0}). Avoid words, years, \
             keyboard runs and leetspeak; use 5+ random words or a password manager."
        )));
    }
    Ok(())
}

/// Çözme için: yalnızca boş olmamalı. Yanlış parola zaten AEAD doğrulamasında reddedilir.
pub(crate) fn check_decrypt_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(Error::Password("Empty password".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predictable_patterns_are_rejected() {
        for p in [
            "TestPassword123!@#",
            "GucluParola16!xyz",
            "P@ssw0rdP@ssw0rd2026",
            "Galatasaray1905!!!",
            "qwertyuiop1234567890",
            "aaaaaaaaaaaaaaaaaaaa",
            "abcabcabcabcabcabcabc",
            "Fenerbahce2026Fenerbahce2026",
            "Istanbul34Ankara06!",
            "password123password123",
        ] {
            assert!(validate_password(p).is_err(), "{p} ~{:.0} bits", estimate_bits(p));
        }
    }

    #[test]
    fn random_and_passphrases_are_accepted() {
        for p in [
            "kX9#vL2qT!m8Rz4$wP7n",
            "mavi-kedi-yagmur-kalem-orman",
            "tR7&nQ2!zB8@kW4^",
            "çınar yağmur köprü defne lale",
        ] {
            assert!(validate_password(p).is_ok(), "{p} ~{:.0} bits", estimate_bits(p));
        }
    }

    fn bits_eq(p: &str, want: f64) {
        let got = estimate_bits(p);
        assert!((got - want).abs() < 1e-9, "{p}: {got} != {want}");
    }

    #[test]
    fn pattern_costs_are_exact() {
        let l26 = 26f64.log2();
        // Kelime: 11 bit; baş harf / tamamen büyük +1; karışık büyük harf log2(n+1)+1; leet +1.
        bits_eq("pass", 11.0);
        bits_eq("Pass", 12.0);
        bits_eq("PASS", 12.0);
        bits_eq("paSs", 13.0);
        bits_eq("PaSs", 12.0 + 3f64.log2());
        bits_eq("p4ss", 12.0);
        // En uzun kelime seçilir ("admin" değil).
        bits_eq("administrator", 11.0);
        bits_eq("1999", 7.0);
        // Dizi: 4 + log2(uzunluk) (+ büyük harf); ileri ve geri.
        bits_eq("bcdefg", 4.0 + 6f64.log2());
        bits_eq("gfedcb", 4.0 + 6f64.log2());
        bits_eq("Bcdefg", 5.0 + 6f64.log2());
        // Tekrar: havuz + log2(tekrar); iki harf dizi sayılmaz.
        bits_eq("aaab", l26 + 3f64.log2() + l26);
        bits_eq("ab", 2.0 * l26);
        // Tümüyle tekrar eden blok.
        bits_eq("abab", 2.0 * l26 + 1.0);
        // Aynı parçanın ikinci kullanımı 2 bit.
        bits_eq("abcqabc", 4.0 + 3f64.log2() + l26 + 2.0);
    }

    #[test]
    fn every_leet_and_turkish_substitution_is_undone() {
        for (leet, plain) in [
            ("l0ve", "love"),
            ("adm1n", "admin"),
            ("adm!n", "admin"),
            ("s3cret", "secret"),
            ("pa55", "pass"),
            ("pa$$", "pass"),
            ("7est", "test"),
            ("8atman", "batman"),
            ("9oogle", "google"),
        ] {
            bits_eq(leet, estimate_bits(plain) + 1.0);
        }
        for (tr, plain) in [
            ("gızli", "gizli"),
            ("şifre", "sifre"),
            ("ğuclu", "guclu"),
            ("güclu", "guclu"),
            ("yönetici", "yonetici"),
            ("guçlu", "guclu"),
        ] {
            bits_eq(tr, estimate_bits(plain));
        }
    }

    #[test]
    fn strength_threshold_is_inclusive() {
        // 5 kelime (55) + 2 baş harf (2) + yıl (7) = tam 64 bit; bir baş harf eksik: 63.
        let p = "DragonMonkeyhellosecretwinter1999";
        bits_eq(p, MIN_STRENGTH_BITS);
        assert!(validate_password(p).is_ok());
        let q = "Dragonmonkeyhellosecretwinter1999";
        assert!(estimate_bits(q) < MIN_STRENGTH_BITS);
        assert!(validate_password(q).is_err());
    }

    #[test]
    fn short_or_empty_rejected() {
        assert!(validate_password("kX9#vL2qT!m8").is_err());
        assert!(check_decrypt_password("").is_err());
        assert!(check_decrypt_password("eski-zayif").is_ok());
    }
}
