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
    "1q2w3e4r5t6y7u8i9o0p",
    // Türkçe Q ve F klavye satırları
    "qwertyuıopğü",
    "asdfghjklşi",
    "zxcvbnmöç",
    "fgğıodrnhpqw",
    "uieaütkmlyşx",
    "jövcçzsb",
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

/// Önceki karaktere eklenen birleştirici işaret ya da görünmez biçim karakteri: neredeyse bilgisiz
/// (parolayı "uzatmak" için kullanılabilir).
fn is_mark_or_format(c: char) -> bool {
    matches!(c as u32,
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE00..=0xFE0F | 0xFE20..=0xFE2F
        | 0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064
        | 0x2066..=0x206F | 0xFEFF | 0xE0100..=0xE01EF)
}

fn char_pool_bits(c: char) -> f64 {
    if is_mark_or_format(c) {
        return 1.0;
    }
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

const COPY_WINDOW: usize = 256;
const MAX_ESTIMATED: usize = 1024;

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

/// `i`'den başlayan ve son [`COPY_WINDOW`] karakter içinde de geçen en uzun dizgenin uzunluğu.
/// Pencere, çok uzun parolada (ör. `--password-file` ile verilen büyük dosya) süreyi doğrusal tutar.
fn longest_earlier_copy(s: &[char], i: usize) -> Option<usize> {
    (i.saturating_sub(COPY_WINDOW)..i)
        .map(|j| (0..s.len() - i).take_while(|&k| j + k < i && s[j + k] == s[i + k]).count())
        .max()
}

/// Parolanın tahmini gücü (bit). Kalıplar ucuz, rastgele karakterler pahalı sayılır.
///
/// Soldan sağa ayrıştırmanın göremediği iki dönüşüm de denenir, en ucuzu alınır: her karakteri aynı
/// sayıda yinelenmiş parola ("AaBbCc", "112233") ve iç içe geçmiş iki dizi ("a1b2c3").
///
/// Yalnızca ilk [`MAX_ESTIMATED`] karakter değerlendirilir (sonuç yaklaşıktır: kesim, uzun bir
/// tekrarı bölüp tanınmasını engelleyebilir); çok uzun girdide (`--password-file` ile büyük dosya)
/// süre sabit kalır. 1024 karakterlik parolanın gücü pratikte eşiğin çok üstündedir.
pub fn estimate_bits(password: &str) -> f64 {
    let raw: Vec<char> = password.chars().take(MAX_ESTIMATED).collect();
    let password = &raw.iter().collect::<String>();
    let mut best = estimate_core(password);
    let lower: Vec<char> = raw.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
    // Eşit uzunlukta yinelemeler: ilk karakterler + log2(k) + (büyük/küçük değişiyorsa) 1 bit.
    let runs: Vec<(usize, usize)> = lower.chunk_by(|a, b| a == b).scan(0, |at, r| {
        let s = *at;
        *at += r.len();
        Some((s, r.len()))
    })
    .collect();
    if let Some(&(_, k)) = runs.first() {
        if k >= 2 && runs.len() >= 3 && runs.iter().all(|&(_, n)| n == k) {
            let head: String = runs.iter().map(|&(s, _)| raw[s]).collect();
            let case_mix = runs.iter().any(|&(s, n)| raw[s..s + n].iter().any(|&c| c != raw[s]));
            best = best.min(estimate_core(&head) + (k as f64).log2() + if case_mix { 1.0 } else { 0.0 });
        }
    }
    // İç içe iki dizi: çift ve tek konumlar ayrı ayrı + 1 bit. Yarılardan biri açıkça kalıpsa
    // (rastgele maliyetinin yarısından ucuz): rastgele yarı tam bedelini öder; ikisi de rastgeleyse
    // bölmek sahte kalıplar doğuracağından denenmez.
    if raw.len() >= 6 {
        let even: String = raw.iter().step_by(2).collect();
        let odd: String = raw.iter().skip(1).step_by(2).collect();
        let random = |h: &str| h.chars().map(char_pool_bits).sum::<f64>();
        let (e, o) = (estimate_core(&even), estimate_core(&odd));
        if e < random(&even) / 2.0 || o < random(&odd) / 2.0 {
            best = best.min(e + o + 1.0);
        }
    }
    // Ters çevrilmiş parola ("drowssaP"): sözlük kurallarının ilk denediklerinden.
    let reversed: String = raw.iter().rev().collect();
    best = best.min(estimate_core(&reversed) + 1.0);
    // Üst sınır: bulunan karakter sınıflarının birleşimi kadar alfabeden rastgele seçim. Küçük bir
    // alfabeyle ("çğıöşü" ya da birkaç emoji) yazılmış parolayı karakter başına 6 bit saymasın.
    best.min(raw.len() as f64 * alphabet_size(&raw).log2())
}

/// Parolada görülen karakter sınıflarının toplam büyüklüğü. ASCII dışı ve Türkçe olmayan
/// karakterler için yalnızca parolada geçen farklı karakterler sayılır (saldırgan da onları dener).
fn alphabet_size(raw: &[char]) -> f64 {
    const TR: &str = "çğıöşüÇĞİÖŞÜ";
    let has = |f: &dyn Fn(char) -> bool| raw.iter().any(|&c| f(c));
    let mut n = 0.0;
    for (present, size) in [
        (has(&|c| c.is_ascii_digit()), 10.0),
        (has(&|c| c.is_ascii_lowercase()), 26.0),
        (has(&|c| c.is_ascii_uppercase()), 26.0),
        (has(&|c| c.is_ascii() && !c.is_ascii_alphanumeric()), 33.0),
        (has(&|c| TR.contains(c)), 12.0),
    ] {
        if present {
            n += size;
        }
    }
    let mut other: Vec<char> = raw.iter().copied().filter(|&c| !c.is_ascii() && !TR.contains(c)).collect();
    other.sort_unstable();
    other.dedup();
    (n + other.len() as f64).max(2.0)
}

fn estimate_core(password: &str) -> f64 {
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
        // Kelime, aynı yerden başlayan daha uzun klavye/alfabe dizisinin önüne geçmez ("qwertyui").
        let (len, cost) = if let Some((len, leet)) = match_word(&raw, &norm, i).filter(|&(wl, _)| wl >= match_sequence(&lower, i)) {
            (len, 11.0 + caps(len) + if leet { 1.0 } else { 0.0 })
        } else if match_year(&raw, i) {
            (4, 7.0)
        } else {
            let seq = match_sequence(&lower, i);
            // Tekrar büyük/küçük harfe duyarlı: "VvV" rastgele parolada tekrar sayılmaz.
            let rep = match_repeat(&raw, i);
            if seq >= rep && seq >= 3 {
                (seq, 4.0 + (seq as f64).log2() + caps(seq))
            } else if rep >= 3 {
                (rep, char_pool_bits(raw[i]) + (rep as f64).log2())
            } else {
                (1, char_pool_bits(raw[i]))
            }
        };
        // Daha önce geçen ≥3 karakterlik dizgenin tekrarı neredeyse bedavadır ("x7Qkx7Qk1"): en uzun
        // eşleşme tek parça sayılır (LZ77 gibi), kalıp olarak tanınmasa da.
        let (len, cost) = match longest_earlier_copy(&lower, i) {
            Some(l) if l >= 3 && l > len => (l, 2.0),
            _ => (len, cost),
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
            // Denetimde ≥ 64 bit alan kalıplar: klavye zikzakı, Türkçe Q satırları, blok tekrarı + ek.
            "1q2w3e4r5t6y7u8i9o0p",
            "qwertyuıopğüasdfghjklşi",
            "ğüşiöçğüşiöçğüşiöç1",
            "x7Qk#x7Qk#x7Qk#x7Qk#9",
            // Görünmez / birleştirici karakterle uzatılmış kısa parola.
            "q\u{301}m\u{301}z\u{301}r\u{301}k\u{301}v\u{301}t\u{301}x\u{301}",
            "q\u{200d}m\u{200d}z\u{200d}r\u{200d}k\u{200d}v\u{200d}t\u{200d}x\u{200d}",
            // Yinelenmiş ve iç içe diziler; tek karakter eklemek puanı kurtarmaz.
            "AaBbCcDdEeFfGgHh",
            "AaBbCcDdEeFfGgHhX",
            "11223344556677889900",
            "A1b2c3d4e5f6g7h8",
            "A1b2c3d4e5f6g7h8~",
            "q1w2e3r4t5y6u7i8",
            // Ters çevrilmiş kelimeler, küçük alfabe.
            "drowssaP_emocleW_2024",
            "şçıüöüöüöçşğöüğü",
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
            "VvVqE1SkHbn88Hxj",
        ] {
            assert!(validate_password(p).is_ok(), "{p} ~{:.0} bits", estimate_bits(p));
        }
    }

    #[test]
    fn long_password_is_estimated_quickly() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let p: String = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                char::from(b'!' + (x % 90) as u8)
            })
            .collect();
        let t = std::time::Instant::now();
        assert!(validate_password(&p).is_ok());
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[test]
    fn short_or_empty_rejected() {
        assert!(validate_password("kX9#vL2qT!m8").is_err());
        assert!(check_decrypt_password("").is_err());
        assert!(check_decrypt_password("eski-zayif").is_ok());
    }
}
