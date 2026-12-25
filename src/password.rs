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
use std::sync::LazyLock;
use zeroize::Zeroizing;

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
    // Türkçe parolalarda sık geçen sözcükler (yabancı sözlükte yok; rastgele harf sayılmasınlar)
    "dogum", "gunum", "gunu", "hayat", "hayatim", "annem", "babam", "ailem", "kardesim", "kizim",
    "oglum", "sevgi", "mutlu", "mutluluk", "yildiz", "deniz", "gunes", "kalem", "kitap", "masa",
    "kahve", "cicek", "defter", "orman", "bahce", "kedi", "kedim", "kopek", "araba", "okul",
    "sehir", "dunya", "umut", "huzur", "zaman", "yaz", "kis", "bahar", "sonbahar", "kalbim",
    "tatlim", "prenses", "aslan", "kartal", "ozgur", "ozgurluk", "vatan", "bayrak", "ataturk",
];

/// Sözlük: yaygın parola kökleri ve kâğıt yedeğin BIP-39 listesi (2048 sözcük; rastgele sözcükten
/// parola üretenlerin en çok kullandığı liste). Her sözcük 11 bit sayılır.
static DICTIONARY: LazyLock<Vec<Vec<char>>> = LazyLock::new(|| {
    COMMON_WORDS.iter().copied().chain(crate::paper::LIST.lines()).map(|w| w.chars().collect()).collect()
});

/// Ayırıcıyla yazılmış sözcük parolasında sözlükte olmayan bir sözcüğün en yüksek değeri (bit):
/// zar listesi (7776 ≈ 2^12,9 sözcük) büyüklüğünde bir sözlükten seçilmiş sayılır.
const WORD_BITS: f64 = 13.0;

/// İyi bilinen sabitlerin basamakları (π, e, √2, φ, Fibonacci dizisi); baştan eşleşen ≥ 6 basamak
/// kalıp sayılır.
static CONSTANT_DIGITS: &[&str] = &[
    "112358132134558914423337761098715972584418167651094617711286574636875025",
    "314159265358979323846264338327950288419716939937510582097494",
    "271828182845904523536028747135266249775724709369995957496696",
    "141421356237309504880168872420969807856967187537694807317667",
    "161803398874989484820458683436563811772030917980576286213544",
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

/// `norm` (leetspeak çözülmüş) başındaki en uzun sözlük kelimesinin uzunluğu.
fn match_word(norm: &[char]) -> Option<usize> {
    DICTIONARY.iter().filter(|w| norm.starts_with(w)).map(Vec::len).max()
}

/// Baştaki 19xx / 20xx yılı.
fn match_year(raw: &[char]) -> bool {
    matches!(raw, ['1', '9', a, b, ..] | ['2', '0', a, b, ..] if a.is_ascii_digit() && b.is_ascii_digit())
}

/// Baştaki klavye/alfabe dizisinin (ileri veya geri) uzunluğu.
fn match_sequence(lower: &[char]) -> usize {
    let mut best = 0;
    for seq in SEQUENCES {
        let fwd: Vec<char> = seq.chars().collect();
        let rev: Vec<char> = seq.chars().rev().collect();
        for s in [fwd, rev] {
            for start in 0..s.len() {
                best = best.max(s[start..].iter().zip(lower).take_while(|(a, b)| a == b).count());
            }
        }
    }
    best
}

/// `s[i..]` başında (≥4) sabit adımlı dizi ("acegik", "13579", "zwtq"); uzunluk. Adım 1 olanları
/// [`match_sequence`] da bulur; burada alfabe dışı karakterler ve büyük adımlar da yakalanır.
fn match_step(lower: &[char], i: usize) -> usize {
    if i + 2 > lower.len() {
        return 0;
    }
    let d = lower[i + 1] as i64 - lower[i] as i64;
    if d == 0 || d.abs() > 25 {
        return 0;
    }
    let mut n = 2;
    while i + n < lower.len() && lower[i + n] as i64 - lower[i + n - 1] as i64 == d {
        n += 1;
    }
    if n >= 4 {
        n
    } else {
        0
    }
}

/// `s[i..]` başında art arda yazılmış sayılardan oluşan sabit adımlı dizi ("2468101214",
/// "5101520"); en az üç terim ve 6 karakter. Uzunluk (karakter).
fn match_counting(raw: &[char], i: usize) -> usize {
    let mut best = 0;
    for first_len in 1..=3 {
        if i + first_len > raw.len() || !raw[i..i + first_len].iter().all(|c| c.is_ascii_digit()) {
            break;
        }
        let a: u64 = raw[i..i + first_len].iter().fold(0, |v, c| v * 10 + u64::from(*c as u8 - b'0'));
        for d in 1..=10u64 {
            let (mut k, mut terms, mut v) = (i, 0, a);
            loop {
                let t: Vec<char> = v.to_string().chars().collect();
                if k + t.len() > raw.len() || raw[k..k + t.len()] != t[..] {
                    break;
                }
                k += t.len();
                terms += 1;
                v += d;
            }
            if terms >= 3 && k - i >= 6 {
                best = best.max(k - i);
            }
        }
    }
    best
}

/// `s[i..]` başında bir tarih: `GGAAYYYY`, `YYYYAAGG` ya da `GG.AA.YYYY` / `GG-AA-YYYY` / `GG/AA/YYYY`
/// (yıl 1900–2099, gün ve ay geçerli). Uzunluk (karakter).
fn match_date(raw: &[char], i: usize) -> usize {
    let num = |a: usize, n: usize| -> Option<u32> {
        let s = raw.get(i + a..i + a + n)?;
        s.iter().all(|c| c.is_ascii_digit()).then(|| s.iter().fold(0, |v, c| v * 10 + (*c as u32 - '0' as u32)))
    };
    // `date` modülü `extras` özelliğine bağlı; tahmin her yapılandırmada aynı olmalı.
    let ok = |y: u32, m: u32, d: u32| {
        let leap = y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
        let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        (1900..=2099).contains(&y) && (1..=12).contains(&m) && d >= 1 && d <= dim[(m - 1) as usize]
    };
    // Ayırıcılı: GG?AA?YYYY ya da YYYY?AA?GG (ayırıcılar aynı).
    let sep = |a: usize, b: usize| raw[i + a] == raw[i + b] && matches!(raw[i + a], '.' | '-' | '/');
    if let (Some(d), Some(m), Some(y)) = (num(0, 2), num(3, 2), num(6, 4)) {
        if sep(2, 5) && ok(y, m, d) {
            return 10;
        }
    }
    if let (Some(y), Some(m), Some(d)) = (num(0, 4), num(5, 2), num(8, 2)) {
        if sep(4, 7) && ok(y, m, d) {
            return 10;
        }
    }
    match (num(0, 8), num(0, 2), num(2, 2), num(4, 4), num(0, 4), num(4, 2), num(6, 2)) {
        (Some(_), Some(d), Some(m), Some(y), _, _, _) if ok(y, m, d) => 8,
        (Some(_), _, _, _, Some(y), Some(m), Some(d)) if ok(y, m, d) => 8,
        _ => 0,
    }
}

/// `s[i..]` başında Türkiye cep telefonu numarası: `050`, `053`–`056` + 8 rakam (önünde `+90` / `90`
/// olabilir).
fn match_phone(raw: &[char], i: usize) -> usize {
    for prefix in ["+905", "905", "05"] {
        let p: Vec<char> = prefix.chars().collect();
        let n = p.len() + 9;
        if raw[i..].starts_with(&p)
            && i + n <= raw.len()
            && matches!(raw[i + p.len()], '0' | '3'..='6')
            && raw[i + p.len()..i + n].iter().all(|c| c.is_ascii_digit())
        {
            return n;
        }
    }
    0
}

/// `s[i..]` başında bir sabitin (π, e, √2, φ) baştan ≥ 6 basamağı; ilk basamaktan sonra nokta ya da
/// virgül olabilir ("3.14159…"). Uzunluk (karakter).
fn match_constant(raw: &[char], i: usize) -> usize {
    let mut best = 0;
    for c in CONSTANT_DIGITS {
        let digits: Vec<char> = c.chars().collect();
        let mut k = 0;
        let mut d = 0;
        while i + k < raw.len() && d < digits.len() {
            if raw[i + k] == digits[d] {
                d += 1;
            } else if !(k == 1 && matches!(raw[i + k], '.' | ',')) {
                break;
            }
            k += 1;
        }
        if d >= 6 {
            best = best.max(k);
        }
    }
    best
}

/// `b`, `a`'dan basit bir dönüşümle elde ediliyorsa dönüşümün bedeli (bit): ayna ("abccba"),
/// büyük/küçük harf ya da leetspeak farkı, Shift tuşu ("abc123ABC!@#") ya da sabit kaydırma
/// ("abcd" → "bcde").
fn derived_cost(a: &[char], b: &[char]) -> Option<f64> {
    if a.len() != b.len() || a.len() < 4 {
        return None;
    }
    let norm = |c: &char| deleet(c.to_lowercase().next().unwrap_or(*c));
    if a.iter().eq(b.iter().rev()) {
        return Some(1.0);
    }
    if a.iter().map(norm).eq(b.iter().rev().map(norm)) {
        return Some(2.0);
    }
    if a.iter().map(norm).eq(b.iter().map(norm)) {
        return Some(2.0);
    }
    const PLAIN: &str = "`1234567890-=[]\\;',./";
    const SHIFTED: &str = "~!@#$%^&*()_+{}|:\"<>?";
    let shift = |c: char| match PLAIN.chars().position(|p| p == c) {
        Some(k) => SHIFTED.chars().nth(k).unwrap_or(c),
        None => c.to_ascii_uppercase(),
    };
    if a.iter().zip(b).all(|(&x, &y)| x == y || y == shift(x) || x == shift(y)) {
        return Some(2.0);
    }
    let d = b[0] as i64 - a[0] as i64;
    if d != 0 && d.abs() <= 64 && a.iter().zip(b).all(|(&x, &y)| y as i64 - x as i64 == d) {
        return Some(7.0);
    }
    // Sezar kaydırması (harfler alfabede döner: "xyz" → "yza").
    let rot = |x: char, y: char| match (x.is_ascii_lowercase(), y.is_ascii_lowercase()) {
        (true, true) => Some((y as u8 + 26 - x as u8) % 26),
        _ => None,
    };
    let r = rot(a[0], b[0])?;
    (r != 0 && a.iter().zip(b).all(|(&x, &y)| rot(x, y) == Some(r))).then_some(6.0)
}

/// Tek bir ayırıcıyla yazılmış sözcük parolası ("mavi-kedi-yagmur-kalem"): her sözcük en çok
/// [`WORD_BITS`] (baş harfi ya da tümü büyükse +1) sayılır. Sözcük biçimine uymayan parolada `None`.
fn passphrase_bits(raw: &[char]) -> Option<f64> {
    let sep = *raw.iter().find(|c| !c.is_alphabetic())?;
    if sep.is_alphanumeric() || is_mark_or_format(sep) {
        return None;
    }
    let words: Vec<&[char]> = raw.split(|&c| c == sep).collect();
    if words.len() < 3 {
        return None;
    }
    let mut bits = char_pool_bits(sep);
    for w in words {
        if w.is_empty() || !w.iter().all(|c| c.is_alphabetic()) {
            return None;
        }
        let up = w.iter().filter(|c| c.is_uppercase()).count();
        let caps = match up {
            0 => 0.0,
            1 if w[0].is_uppercase() => 1.0,
            n if n == w.len() => 1.0,
            _ => return None,
        };
        bits += estimate_core(w).min(WORD_BITS + caps);
    }
    Some(bits)
}

const COPY_WINDOW: usize = 256;
const MAX_ESTIMATED: usize = 1024;

/// Baştaki karakterin art arda kaç kez geçtiği.
fn match_repeat(chars: &[char]) -> usize {
    chars.iter().take_while(|c| **c == chars[0]).count()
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
/// Yalnızca ilk `MAX_ESTIMATED` (1024) karakter değerlendirilir (sonuç yaklaşıktır: kesim, uzun bir
/// tekrarı bölüp tanınmasını engelleyebilir); çok uzun girdide (`--password-file` ile büyük dosya)
/// süre sabit kalır. 1024 karakterlik parolanın gücü pratikte eşiğin çok üstündedir.
pub fn estimate_bits(password: &str) -> f64 {
    estimate_chars(&copy(password.len().min(MAX_ESTIMATED), password.chars().take(MAX_ESTIMATED)))
}

/// Parolanın (dönüştürülmüş) kopyası: düşerken silinir, tek ayırma olduğu için büyürken iz bırakmaz.
fn copy(max: usize, chars: impl Iterator<Item = char>) -> Zeroizing<Vec<char>> {
    let mut v = Zeroizing::new(Vec::with_capacity(max));
    v.extend(chars.take(max));
    v
}

fn lowercase(raw: &[char]) -> Zeroizing<Vec<char>> {
    copy(raw.len(), raw.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)))
}

fn estimate_chars(raw: &[char]) -> f64 {
    let mut best = estimate_core(raw);
    let lower = lowercase(raw);
    // Eşit uzunlukta yinelemeler: ilk karakterler + log2(k) + (büyük/küçük değişiyorsa) 1 bit.
    let runs: Vec<(usize, usize)> = lower.chunk_by(|a, b| a == b).scan(0, |at, r| {
        let s = *at;
        *at += r.len();
        Some((s, r.len()))
    })
    .collect();
    if let Some(&(_, k)) = runs.first() {
        if k >= 2 && runs.len() >= 3 && runs.iter().all(|&(_, n)| n == k) {
            let head = copy(runs.len(), runs.iter().map(|&(s, _)| raw[s]));
            let case_mix = runs.iter().any(|&(s, n)| raw[s..s + n].iter().any(|&c| c != raw[s]));
            best = best.min(estimate_core(&head) + (k as f64).log2() + if case_mix { 1.0 } else { 0.0 });
        }
    }
    // İç içe iki dizi: çift ve tek konumlar ayrı ayrı + 1 bit. Yarılardan biri açıkça kalıpsa
    // (rastgele maliyetinin yarısından ucuz): rastgele yarı tam bedelini öder; ikisi de rastgeleyse
    // bölmek sahte kalıplar doğuracağından denenmez.
    if raw.len() >= 6 {
        let every_other = |from: usize| copy(raw.len(), raw.iter().copied().skip(from).step_by(2));
        let (even, odd) = (every_other(0), every_other(1));
        let random = |h: &[char]| h.iter().copied().map(char_pool_bits).sum::<f64>();
        let (e, o) = (estimate_core(&even), estimate_core(&odd));
        if e < random(&even) / 2.0 || o < random(&odd) / 2.0 {
            best = best.min(e + o + 1.0);
        }
    }
    // İkinci yarı ilkinden türetilmiş ("kedi1234" + ayna / Shift / kaydırma); tek uzunlukta ortada
    // bir karakter olabilir.
    let n = raw.len();
    if n >= 8 {
        let h = n / 2;
        let (second, middle) = if n.is_multiple_of(2) { (&raw[h..], 0.0) } else { (&raw[h + 1..], char_pool_bits(raw[h])) };
        if let Some(c) = derived_cost(&raw[..h], second) {
            best = best.min(estimate_core(&raw[..h]) + c + middle);
        }
    }
    if let Some(b) = passphrase_bits(raw) {
        best = best.min(b);
    }
    // Ters çevrilmiş parola ("drowssaP"): sözlük kurallarının ilk denediklerinden.
    let reversed = copy(raw.len(), raw.iter().rev().copied());
    best = best.min(estimate_core(&reversed) + 1.0);
    // Üst sınır: bulunan karakter sınıflarının birleşimi kadar alfabeden rastgele seçim. Küçük bir
    // alfabeyle ("çğıöşü" ya da birkaç emoji) yazılmış parolayı karakter başına 6 bit saymasın.
    best.min(raw.len() as f64 * alphabet_size(raw).log2())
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
    let mut other = copy(raw.len(), raw.iter().copied().filter(|&c| !c.is_ascii() && !TR.contains(c)));
    other.sort_unstable();
    other.dedup();
    (n + other.len() as f64).max(2.0)
}

fn estimate_core(raw: &[char]) -> f64 {
    if raw.is_empty() {
        return 0.0;
    }
    // Tümüyle tekrar eden blok: "abcabcabc" ≈ "abc" + log2(tekrar).
    for block in 1..=raw.len() / 2 {
        if raw.len().is_multiple_of(block) && raw.chunks(block).all(|c| c == &raw[..block]) {
            let reps = (raw.len() / block) as f64;
            return estimate_chars(&raw[..block]) + reps.log2();
        }
    }
    let lower = lowercase(raw);
    let norm = copy(raw.len(), lower.iter().map(|&c| deleet(c)));

    let mixed_case = raw.iter().any(|c| c.is_ascii_lowercase());
    let mut bits = 0.0;
    let mut i = 0;
    let mut seen_tokens: Vec<&[char]> = Vec::new();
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
        let cst = match_constant(raw, i).max(match_counting(raw, i));
        let phone = match_phone(raw, i);
        let date = match_date(raw, i);
        let (len, cost) = if cst > 0 && cst >= phone && cst >= date {
            (cst, 4.0 + (cst as f64).log2())
        } else if date > 0 && date >= phone {
            // Gün × ay × yıl (200 yıl) ≈ 16 bit, sıra/ayırıcı seçimi 2 bit.
            (date, 18.0)
        } else if phone > 0 {
            // Operatör kodu (~6 bit) + 7 rakam.
            (phone, 6.0 + 7.0 * 10f64.log2())
        } else if let Some(len) = match_word(&norm[i..]).filter(|&n| n >= match_sequence(&lower[i..])) {
            let leet = raw[i..i + len].iter().any(|c| !c.is_alphabetic());
            (len, 11.0 + caps(len) + if leet { 1.0 } else { 0.0 })
        } else if match_year(&raw[i..]) {
            (4, 7.0)
        } else {
            let seq = match_sequence(&lower[i..]);
            // Tekrar büyük/küçük harfe duyarlı: "VvV" rastgele parolada tekrar sayılmaz.
            let rep = match_repeat(&raw[i..]);
            let step = match_step(&lower, i);
            if seq >= rep && seq >= step && seq >= 3 {
                (seq, 4.0 + (seq as f64).log2() + caps(seq))
            } else if step >= rep && step >= 4 {
                (step, 6.0 + (step as f64).log2() + caps(step))
            } else if rep >= 3 {
                (rep, char_pool_bits(raw[i]) + (rep as f64).log2())
            } else if raw[i].is_ascii_uppercase() && i > 0 && raw[i - 1].is_ascii_alphabetic() && mixed_case {
                // Sözcük içinde rastgele büyük harf: büyük/küçük seçimi 1 bit daha.
                (1, char_pool_bits(raw[i]) + 1.0)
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
        let token = &lower[i..i + len];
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
    let lowered = Zeroizing::new(password.to_lowercase());
    if WEAK_PASSWORDS.contains(&lowered.as_str()) {
        return Err(Error::Password("Password is in weak password list".into()));
    }
    let bits = estimate_bits(password);
    if bits < MIN_STRENGTH_BITS {
        return Err(Error::Password(format!(
            "Password too predictable (~{bits:.0} bits, need {MIN_STRENGTH_BITS:.0}). Avoid words, years, \
             keyboard runs and leetspeak; use 6+ random words or a password manager."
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

    /// Tarih kalıpları: biçimler, takvim sınırları (artık yıl, ay sonu), yıl aralığı, ayırıcı tutarlılığı.
    #[test]
    fn dates_are_matched_exactly() {
        let m = |s: &str, i: usize| match_date(&s.chars().collect::<Vec<_>>(), i);
        for (s, n) in [
            ("15.08.1990", 10),
            ("15-08-1990x", 10),
            ("15/08/2099", 10),
            ("1990.08.15", 10),
            ("1900/01/01", 10),
            ("15081990", 8),
            ("19900815", 8),
            ("29022000", 8),
            ("29021904", 8),
            ("31122099", 8),
            ("01011900", 8),
            ("2000-02-29", 10),
            ("29022001", 0),
            ("29021900", 0),
            ("31041990", 0),
            ("32081990", 0),
            ("00081990", 0),
            ("15001990", 0),
            ("15131990", 0),
            ("15081899", 0),
            ("15082100", 0),
            ("15.08-1990", 0),
            ("15_08_1990", 0),
            ("1990.08-15", 0),
            ("1508199", 0),
            ("15.08.199", 0),
            ("1508a990", 0),
        ] {
            assert_eq!(m(s, 0), n, "{s}");
        }
        assert_eq!(m("ab15.08.1990", 2), 10);
        assert_eq!(m("ab15.08.1990", 1), 0);
        // Tarih ucuzdur: tek başına tarih + kısa ek, aynı uzunlukta rastgele rakamlardan çok daha zayıf.
        assert!(estimate_bits("kQ15.08.1990") + 10.0 < estimate_bits("kQ47.39.6218"));
        assert!(estimate_bits("kQ19900815") + 6.0 < estimate_bits("kQ47396218"));
    }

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
            // BIP-39 listesinden 3–5 rastgele sözcük (33–55 bit), sözlükte olmayan 4 sözcük.
            "fringe news depend",
            "fringenewsdepend",
            "fringe news depend later",
            "absorb-lunar-guitar-maple-oxygen",
            "AbsorbLunarGuitarMapleOxygen",
            "mavi-kedi-yagmur-kalem",
            // Ayna, Shift, kaydırma, leet ile türetilmiş ikinci yarı.
            "neitherfancyycnafrehtien",
            "qmzrkvtxpxtvkrzmq",
            "kedi1905xqKEDI!()%XQ",
            "qmyrkvtxrnzslwuy",
            "x7qkzm2wX7QKZM2W",
            // Sabit adımlı diziler ve iyi bilinen sabitler.
            "acegikmoqsuwy13579",
            "3.14159265358979323846",
            "2718281828459045235360",
            "11235813213455891442333776",
            "2468101214161820222426283032",
            "05321234567x05449876543",
            "bzjdcqnmqcakedronr",
            "dogumgunum15081990ankara",
            "ankara1990.08.15xQ15.08.1990",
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
            // BIP-39 listesinden 6 rastgele sözcük (66 bit).
            "absorb lunar guitar maple oxygen thrive",
            "mavi-kedi-yagmur-kalem-orman",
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
    fn whole_password_transforms_cost_exactly() {
        let l26 = 26f64.log2();
        // Her karakter aynı sayıda yinelenmiş: ilk karakterler + log2(k), harf boyu değişiyorsa +1.
        bits_eq("qqmmzz", 3.0 * l26 + 1.0);
        bits_eq("QqMmZz", 3.0 * l26 + 2.0);
        // İki öbek yetmez: iki ayrı tekrar sayılır.
        bits_eq("qqqmmm", 2.0 * (l26 + 3f64.log2()));
        // Ayna: ilk yarı + 1; tek uzunlukta ortadaki karakter de ödenir.
        bits_eq("qmzrkvtxxtvkrzmq", 8.0 * l26 + 1.0);
        bits_eq("qmzrkvtxpxtvkrzmq", 9.0 * l26 + 1.0);
        // Sezar kaydırması alfabenin sonunda başa sarar ("xyz" → "bcd"): ilk yarı + 6. Kaydırma 4: başa
        // saran ve sarmayan çiftlerin farkı 26 ayrıdır, yalnızca mod 26 aynı değeri verir.
        let half: Vec<char> = "xyzqmrkw".chars().collect();
        bits_eq("xyzqmrkwbcduqvoa", estimate_core(&half) + 6.0);
        // Sabitin listedeki basamaklarının tamamı ve ötesi: liste sonunda durulur.
        for c in CONSTANT_DIGITS {
            let digits: Vec<char> = format!("{c}{c}").chars().collect();
            assert_eq!(match_constant(&digits, 0), c.len(), "{c}");
        }
        // Telefon: işletmeci kodu 6 bit + 7 rakam.
        bits_eq("05327391846", 6.0 + 7.0 * 10f64.log2());
        // Ayırıcılı sözcükler: her biri en çok WORD_BITS, büyük harfle +1.
        let words: Vec<char> = "Qmzrkv-xtqwzp-VKRZMQ".chars().collect();
        assert!((passphrase_bits(&words).unwrap() - (33f64.log2() + 3.0 * WORD_BITS + 2.0)).abs() < 1e-9);
        // Alfabe: Türkçe harfler tek sınıf; diğer ASCII dışı karakterlerin yalnızca farklı olanları.
        assert_eq!(alphabet_size(&['a', 'é', 'ß', 'é']), 28.0);
        assert_eq!(alphabet_size(&['a', 'ç', 'ş']), 38.0);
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

    /// Kalıp üreten belirlenimci derlem (tarih, telefon, sabit, sayma, adım, klavye dizisi, sözcük,
    /// leet, ayırıcılı sözcükler, ayna, Shift, kaydırma, Sezar, yineleme, iç içe geçme, birleştirici
    /// işaret; sınırların iki yanı) ve tahminlerin özeti. Tahmin politikanın kendisidir: bir kuralın
    /// sınırı ya da bedeli sessizce değişemez. Kasıtlı değişiklikte özet bilerek güncellenir.
    #[test]
    fn estimates_of_a_pattern_corpus_are_pinned() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut r = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n) as usize
        };
        let pick = |r: &mut dyn FnMut(u64) -> usize, s: &str| -> char {
            let v: Vec<char> = s.chars().collect();
            v[r(v.len() as u64)]
        };
        const CLASSES: [&str; 6] = [
            "abcdefghijklmnopqrstuvwxyz",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "0123456789",
            "!@#$%^&*()_+-=[];',./~`{}|:<>?",
            "çğıöşüÇĞİÖŞÜéßж😀",
            "\u{301}\u{200b}\u{200d}\u{fe0f}\u{ad}\u{e0101}",
        ];
        let words: Vec<&str> = COMMON_WORDS.iter().copied().chain(crate::paper::LIST.lines().take(64)).collect();
        let seg = |r: &mut dyn FnMut(u64) -> usize| -> String {
            let d2 = |v: usize| format!("{v:02}");
            match r(11) {
                0 => (0..1 + r(6))
                    .map(|_| {
                        let class = CLASSES[r(6)];
                        pick(r, class)
                    })
                    .collect(),
                1 => {
                    let w = words[r(words.len() as u64)];
                    let caps = r(4);
                    w.chars()
                        .enumerate()
                        .map(|(i, c)| {
                            let c = match (r(5), c) {
                                (0, 'a') => '4',
                                (0, 'e') => '3',
                                (0, 'i') => '!',
                                (0, 'o') => '0',
                                (0, 's') => '$',
                                (0, 't') => '7',
                                _ => c,
                            };
                            if caps == 1 && i == 0 || caps == 2 || caps == 3 && r(2) == 0 { c.to_ascii_uppercase() } else { c }
                        })
                        .collect()
                }
                2 => format!("{}", 1898 + r(204)),
                3 => {
                    let (d, m, y) = (r(33), r(14), 1898 + r(204));
                    let sep = pick(r, ".-/_");
                    let sep2 = if r(4) == 0 { pick(r, ".-/") } else { sep };
                    match r(4) {
                        0 => format!("{}{sep}{}{sep2}{y}", d2(d), d2(m)),
                        1 => format!("{y}{sep}{}{sep2}{}", d2(m), d2(d)),
                        2 => format!("{}{}{y}", d2(d), d2(m)),
                        _ => format!("{y}{}{}", d2(m), d2(d)),
                    }
                }
                4 => {
                    let pre = ["+905", "905", "05", "5", "+90", "06"][r(6)];
                    let tail: String = (0..7 + r(4)).map(|_| pick(r, "0123456789")).collect();
                    format!("{pre}{}{tail}", r(10))
                }
                5 => {
                    let c: Vec<char> = CONSTANT_DIGITS[r(5)].chars().take(3 + r(10)).collect();
                    let mut s: String = c.iter().collect();
                    if r(2) == 0 {
                        s.insert(1 + r(2), pick(r, ".,;"));
                    }
                    if r(4) == 0 {
                        s.push(pick(r, "0123456789"));
                    }
                    s
                }
                6 => {
                    let (a, d) = ([r(10), r(100), r(1000), r(10000)][r(4)], r(13));
                    (0..2 + r(4)).map(|k| (a + k * d).to_string()).collect()
                }
                7 => {
                    let c0 = pick(r, "acegkmqtwz0259!A{");
                    let d = r(57) as i64 - 28;
                    (0..2 + r(6) as i64).filter_map(|k| char::from_u32((c0 as i64 + k * d).clamp(0, 0x10ffff) as u32)).collect()
                }
                8 => {
                    let q: Vec<char> = SEQUENCES[r(SEQUENCES.len() as u64)].chars().collect();
                    let (a, n) = (r(q.len() as u64), 2 + r(8));
                    let mut s: Vec<char> = q[a..(a + n).min(q.len())].to_vec();
                    if r(2) == 0 {
                        s.reverse();
                    }
                    if r(3) == 0 {
                        s[0] = s[0].to_ascii_uppercase();
                    }
                    s.into_iter().collect()
                }
                9 => {
                    let class = CLASSES[r(5)];
                    std::iter::repeat_n(pick(r, class), 1 + r(5)).collect()
                }
                _ => {
                    let sep = pick(r, " -._1é\u{200b}#");
                    let n = 2 + r(4);
                    let ws: Vec<String> = (0..n)
                        .map(|_| {
                            let w: String = if r(2) == 0 {
                                words[r(words.len() as u64)].into()
                            } else {
                                (0..r(8)).map(|_| pick(r, "qmzrkvtxpwyçş")).collect()
                            };
                            match r(5) {
                                0 => w.to_uppercase(),
                                1 => w.chars().enumerate().map(|(i, c)| if i == 0 { c.to_ascii_uppercase() } else { c }).collect(),
                                2 => w.chars().enumerate().map(|(i, c)| if i == 1 { c.to_ascii_uppercase() } else { c }).collect(),
                                3 => format!("{w}{}", r(10)),
                                _ => w,
                            }
                        })
                        .collect();
                    ws.join(&sep.to_string())
                }
            }
        };
        let shift = |c: char| {
            const PLAIN: &str = "`1234567890-=[]\\;',./";
            const SHIFTED: &str = "~!@#$%^&*()_+{}|:\"<>?";
            match PLAIN.chars().position(|p| p == c) {
                Some(k) => SHIFTED.chars().nth(k).unwrap_or(c),
                None => c.to_ascii_uppercase(),
            }
        };
        let mut digest = 0u64;
        let mut samples = 0;
        for _ in 0..2500 {
            let base: String = (0..1 + r(3)).map(|_| seg(&mut r)).collect();
            let b: Vec<char> = base.chars().collect();
            let middle = if r(3) == 0 { pick(&mut r, "x5!ç") .to_string() } else { String::new() };
            let p: String = match r(12) {
                0 => format!("{base}{middle}{}", b.iter().rev().collect::<String>()),
                1 => format!("{base}{middle}{}", b.iter().rev().map(|c| c.to_ascii_uppercase()).collect::<String>()),
                2 => format!("{base}{middle}{}", b.iter().map(|&c| shift(c)).collect::<String>()),
                3 => {
                    let d = r(131) as i64 - 65;
                    let t: String = b.iter().filter_map(|&c| char::from_u32((c as i64 + d).clamp(0, 0x10ffff) as u32)).collect();
                    format!("{base}{middle}{t}")
                }
                4 => {
                    let d = 1 + r(25) as u8;
                    let t: String = b.iter().map(|&c| if c.is_ascii_lowercase() { (b'a' + (c as u8 - b'a' + d) % 26) as char } else { c }).collect();
                    format!("{base}{middle}{t}")
                }
                5 => {
                    let k = 1 + r(3);
                    let mix = r(2) == 0;
                    b.iter().flat_map(|&c| (0..k).map(move |j| if mix && j == 1 { c.to_ascii_uppercase() } else { c })).collect()
                }
                6 => {
                    let o: Vec<char> = seg(&mut r).chars().collect();
                    (0..b.len().max(o.len())).flat_map(|i| [b.get(i), o.get(i)]).flatten().collect()
                }
                7 => b.iter().rev().collect(),
                8 => format!("{}{}", base.repeat(2 + r(3)), if r(2) == 0 { seg(&mut r) } else { String::new() }),
                9 => format!("{base}{}{base}", seg(&mut r)),
                _ => base,
            };
            let bits = estimate_bits(&p);
            assert!(bits.is_finite() && bits >= 0.0, "{p:?}");
            digest = digest.rotate_left(9) ^ (bits * 1e4).round() as u64 ^ (p.chars().count() as u64) << 48;
            samples += usize::from(bits < MIN_STRENGTH_BITS);
        }
        assert_eq!((digest, samples), (2861425388057089202, 1834));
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
