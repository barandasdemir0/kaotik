//! CLI ek katmanları (chaff: CHFF1/2/3, stego, dead-man, polymorphic, entropy-poison, quantum-canary).
//!
//! **Güvenlik notu (v2 biçimleri):** v1 biçimleri dosyaya parolanın *hızlı* SHA-256 özetinden
//! türetilmiş etiket/anahtar yazıyordu. Bu, dosyayı ele geçirenin parola tahminlerini Argon2id
//! yerine SHA-256 hızında (milyonlarca kat hızlı) denemesine izin veriyordu. v2 biçimlerinde tüm
//! parola bağımlı değerler dosya başına rastgele tuzla Argon2id + HKDF'den türetilir ve etiketler
//! HMAC-SHA256 ile sabit zamanlı karşılaştırılır. v1 dosyaları yalnızca okunabilir (geri uyum).
use hmac::{Hmac, Mac};
use kaotik::{crypto, decrypt_kaotik};
use crate::stego_image;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CHAFF_MAGIC: &[u8; 5] = b"CHFF1";
const CHAFF_MAGIC_V2: &[u8; 5] = b"CHFF2";
/// v3: yük AES-256-GCM ile şifrelidir; sahte paketler gerçeklerle aynı sıra numarası ve uzunluktadır.
/// v1/v2'de yük düz metindi ve sahte paketler sıra numarasından ayırt ediliyordu (yalnızca okunur).
const CHAFF_MAGIC_V3: &[u8; 5] = b"CHFF3";
const DEADMAN_MAGIC: &[u8; 4] = b"DMS1";
const DEADMAN_MAGIC_V2: &[u8; 4] = b"DMS2";
const PLAUSIBLE_MAGIC: &[u8; 4] = b"PDN1";
const ENTROPY_MAGIC: &[u8; 4] = b"ENP1";
const ENTROPY_MAGIC_V2: &[u8; 4] = b"ENP2";
const QCAN_MAGIC: &[u8; 4] = b"QCN1";
const QCAN_MAGIC_V2: &[u8; 4] = b"QCN2";
const STEGO_LEN_BYTES: usize = 8;
const STEGO_SALT_LEN: usize = 16;
const MUTATION_STATE_FILE: &str = ".kaotik_mutation_state";

/// Paroladan (Argon2id, dosyaya özgü tuz) amaç-ayrık 32 baytlık anahtar.
fn wrap_key(password: &str, salt: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let master = Zeroizing::new(crypto::derive_key_argon2(password, salt).map_err(|e| e.to_string())?);
    let okm = Zeroizing::new(
        crypto::hkdf_expand(&master[..], label, 32, Some(b"kaotik-cli-wrap-v2")).map_err(|e| e.to_string())?,
    );
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&okm);
    Ok(k)
}

fn hmac256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(&(p.len() as u64).to_be_bytes());
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn seed_from_key(k: &[u8; 32]) -> u64 {
    u64::from_le_bytes(k[..8].try_into().expect("8"))
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

/// Anahtarlı karıştırma (Fisher–Yates).
fn shuffle<T>(items: &mut [T], mut seed: u64) {
    for i in (1..items.len()).rev() {
        // Mod u64'te alınır: 32 ve 64 bit sistemler aynı sırayı üretir (64 bitte sonuç değişmez).
        let j = (splitmix64(&mut seed) % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

/// Parçaların art arda dizilişinin SHA-256'sı (v1 biçimlerinin tüm etiket ve anahtarları).
fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    parts.iter().fold(Sha256::new(), |h, p| h.chain_update(p)).finalize().into()
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    crypto::random_bytes(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// `b`'nin başından `N` baytlık alanı alır ve `b`'yi ilerletir.
fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = b.split_first_chunk::<N>()?;
    *b = rest;
    Some(*head)
}

pub fn derive_context_password(
    password: &str,
    gps: Option<&str>,
    time_slot: Option<&str>,
    mutation_seed: Option<&[u8; 32]>,
) -> Zeroizing<String> {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    if let Some(g) = gps {
        h.update(b"|gps|");
        h.update(g.as_bytes());
    }
    if let Some(t) = time_slot {
        h.update(b"|time|");
        h.update(t.as_bytes());
    }
    if let Some(m) = mutation_seed {
        h.update(b"|mut|");
        h.update(m);
    }
    let hex = Zeroizing::new(format!("{:x}", h.finalize()));
    Zeroizing::new(format!("{password}|CTX:{}A1!", &hex[..16]))
}

/// Durum dosyası: `--mutating` ile üretilen şifreli çıktıların SHA-256 özetleri, eskiden yeniye.
/// Her dosyanın tohumu bir önceki çıktının özetidir (gizli değildir; ek güvenlik sağlamaz).
/// Okunamayan geçmiş hatadır: boş sayılsaydı yeni dosyanın tohumu sonradan bulunamazdı.
fn mutation_history(base_dir: &Path) -> std::io::Result<Vec<[u8; 32]>> {
    let mut data = Vec::new();
    match open_state(fs::OpenOptions::new().read(true), base_dir) {
        Ok(mut f) => f.read_to_end(&mut data)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    // Sondaki yarım kayıt (disk doldu, süreç öldü) sayılmaz.
    Ok(data.as_chunks::<32>().0.to_vec())
}

/// Durum dosyasını açar. Çalışma dizinine bırakılmış sembolik bağ izlenmez, FIFO beklenmez; yalnızca
/// normal dosya kabul edilir (bağın gösterdiği dosya ezilemez, `/dev/zero` belleği tüketemez).
fn open_state(o: &mut fs::OpenOptions, base_dir: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = o
        .open(base_dir.join(MUTATION_STATE_FILE))
        .map_err(|e| std::io::Error::new(e.kind(), format!("{MUTATION_STATE_FILE}: {e}")))?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other(format!("{MUTATION_STATE_FILE} is not a regular file")));
    }
    Ok(f)
}

/// Tohumsuz ilk dosyanın "önceki kaydı".
const NO_SEED: [u8; 32] = [0; 32];

fn last_seed(history: &[[u8; 32]]) -> Option<[u8; 32]> {
    history.last().copied().filter(|h| *h != NO_SEED)
}

/// Sıradaki şifrelemenin tohumu.
pub fn read_mutation_seed(base_dir: &Path) -> std::io::Result<Option<[u8; 32]>> {
    Ok(last_seed(&mutation_history(base_dir)?))
}

/// Özeti verilen şifreli dosyanın üretildiği tohum: geçmişte ondan (ilk geçişinden) önce gelen
/// kayıt. Dosya geçmişte yoksa (ör. elle geri yüklenmiş eski durum dosyası) son kayıt.
pub fn mutation_seed_for(base_dir: &Path, file_hash: &[u8; 32]) -> std::io::Result<Option<[u8; 32]>> {
    let history = mutation_history(base_dir)?;
    let end = history.iter().position(|h| h == file_hash).unwrap_or(history.len());
    Ok(last_seed(&history[..end]))
}

/// `seed` ile üretilmiş şifreli çıktının özetini geçmişin sonuna ekler; var olan kayıtlara dokunmaz.
/// Araya eşzamanlı başka bir şifreleme girmişse önce kullanılan tohum yinelenir: her kaydın
/// öncülü hep kendi tohumudur.
pub fn record_mutation(base_dir: &Path, file_hash: &[u8; 32], seed: Option<&[u8; 32]>) -> std::io::Result<()> {
    let mut f = open_state(fs::OpenOptions::new().read(true).write(true).create(true).truncate(false), base_dir)?;
    f.lock()?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let history = data.as_chunks::<32>().0;
    let seed = seed.unwrap_or(&NO_SEED);
    let mut add = Vec::new();
    if history.last().unwrap_or(&NO_SEED) != seed {
        add.extend_from_slice(seed);
    }
    add.extend_from_slice(file_hash);
    // Yarım kalmış son kaydın üstüne yazılır: sonrakilerin hizası kaymaz.
    f.seek(SeekFrom::Start(history.len() as u64 * 32))?;
    f.write_all(&add)?;
    f.sync_all()
}

/// Şifreli çıktının geçmişte tutulan özeti.
pub fn file_hash<R: Read>(mut r: R) -> std::io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    std::io::copy(&mut r, &mut h)?;
    Ok(h.finalize().into())
}

/// Çözülemeyen dosyanın yerine yazılan sahte metin: aynı dosya ve parola hep aynı metni verir. Parola
/// Argon2id'den geçer: dosya bozuksa doğru parola da buraya düşer, yazılan metin onu hızlı denemeye yaramamalı.
pub fn generate_honey_decoy(ciphertext: &[u8], password: &str, mode: &str) -> Result<Vec<u8>, String> {
    let seed = wrap_key(password, &sha256(&[mode.as_bytes(), ciphertext]), b"honey")?;
    let mut body = String::new();
    body.push_str("=== SYSTEM MEMO ===\n");
    body.push_str("classification: internal\n");
    body.push_str("status: operational\n");
    body.push_str("notes:\n");
    for i in 0..8 {
        body.push_str(&format!("- node-{} token: {:02x}{:02x}{:02x}{:02x}\n", i + 1, seed[i], seed[8 + i], seed[16 + i], seed[24 + i]));
    }
    Ok(body.into_bytes())
}

/// `"CHFF3" || tuz(16) || nonce(12) || gerçek_sayı u32 LE || toplam u32 LE || paketler`;
/// paket = `sıra u32 LE || uzunluk u32 LE || etiket(16) || veri`. Gerçek paketler
/// `AES-256-GCM(yük, AAD = başlık)` şifreli metninin 512 baytlık parçaları, etiket
/// `HMAC-SHA256(k, sıra || veri)[..16]`; sahte paketler rastgele bir gerçek paketin sırasını ve
/// uzunluğunu taşır, içerik ve etiket rastgeledir. Parolasız gözlemci paketleri ayıramaz.
pub fn chaff_pack(payload: &[u8], password: &str, fake_packets: u32) -> Result<Vec<u8>, String> {
    let (salt, nonce) = (random::<16>()?, random::<12>()?);
    let key = wrap_key(password, &salt, b"chaff3")?;
    let chunk = 512usize;
    let real_count =
        u32::try_from((payload.len() + crypto::TAG_LEN).div_ceil(chunk)).map_err(|_| "Payload too large".to_string())?;
    let total = real_count.checked_add(fake_packets).ok_or("Too many packets")?;
    let header = [&CHAFF_MAGIC_V3[..], &salt, &nonce, &real_count.to_le_bytes(), &total.to_le_bytes()].concat();
    let ct = crypto::aes_gcm_encrypt_aad(&*chaff3_enc_key(&key)?, &nonce, payload, &header).map_err(|e| e.to_string())?;

    let mut packets: Vec<(u32, Vec<u8>, [u8; 16])> = Vec::new();
    for (idx, c) in (0u32..).zip(ct.chunks(chunk)) {
        let tag = hmac256(&key, &[&idx.to_le_bytes(), c]);
        packets.push((idx, c.to_vec(), tag[..16].try_into().expect("16")));
    }
    for _ in 0..fake_packets {
        let idx = (u64::from_le_bytes(random()?) % u64::from(real_count)) as u32;
        let mut data = vec![0u8; packets[idx as usize].1.len()];
        crypto::random_bytes(&mut data).map_err(|e| e.to_string())?;
        packets.push((idx, data, random()?));
    }
    // Karıştırma rastgele (parolaya bağlı değil): sıra hiçbir şey taşımaz.
    for i in (1..packets.len()).rev() {
        packets.swap(i, (u64::from_le_bytes(random()?) % (i as u64 + 1)) as usize);
    }

    let mut out = header;
    for (idx, data, tag) in packets {
        out.extend_from_slice(&idx.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(&data);
    }
    Ok(out)
}

fn chaff3_enc_key(key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let okm = Zeroizing::new(crypto::hkdf_expand(key, b"chaff3 enc", 32, None).map_err(|e| e.to_string())?);
    Ok(Zeroizing::new(okm[..].try_into().expect("32")))
}

pub fn chaff_unpack(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut r = blob;
    let (Some(magic), Some(salt)) = (take::<5>(&mut r), take::<16>(&mut r)) else {
        return Err("Invalid chaff blob".into());
    };
    let label = match &magic {
        CHAFF_MAGIC_V3 => Some(&b"chaff3"[..]),
        CHAFF_MAGIC_V2 => Some(&b"chaff"[..]),
        CHAFF_MAGIC => None,
        _ => return Err("Invalid chaff magic".into()),
    };
    let v3 = &magic == CHAFF_MAGIC_V3;
    let nonce = if v3 { take::<12>(&mut r) } else { Some([0; 12]) };
    let (Some(nonce), Some(real_count), Some(total)) =
        (nonce, take(&mut r).map(u32::from_le_bytes), take(&mut r).map(u32::from_le_bytes))
    else {
        return Err("Invalid chaff blob".into());
    };
    let header = &blob[..blob.len() - r.len()];
    // Zararlı başlıkla devasa bellek ayırmayı engelle: her paket en az 24 bayt.
    if real_count > total || (total as usize).saturating_mul(24) > r.len() {
        return Err("Malformed chaff header".into());
    }
    let key = label.map(|l| wrap_key(password, &salt, l)).transpose()?;

    let mut real: Vec<Option<&[u8]>> = vec![None; real_count as usize];
    for _ in 0..total {
        let (Some(idx), Some(len), Some(tag)) = (take::<4>(&mut r), take(&mut r).map(u32::from_le_bytes), take::<16>(&mut r))
        else {
            return Err("Malformed chaff packet header".into());
        };
        let (data, rest) = r.split_at_checked(len as usize).ok_or("Malformed chaff packet body")?;
        r = rest;
        let expected = match &key {
            Some(k) => hmac256(k, &[&idx, data]),
            None => sha256(&[password.as_bytes(), &salt, &idx, data]),
        };
        if ct_eq(&expected[..16], &tag) {
            // Etiketi geçerli ama sayının dışında kalan paket: başlıktaki sayı küçültülmüş.
            *real.get_mut(u32::from_le_bytes(idx) as usize).ok_or("Chaff header was modified")? = Some(data);
        }
    }
    let real: Option<Vec<&[u8]>> = real.into_iter().collect();
    let body = real.ok_or("Unable to recover all real packets")?.concat();
    match &key {
        Some(k) if v3 => crypto::aes_gcm_decrypt_aad(&*chaff3_enc_key(k)?, &nonce, &body, header)
            .map_err(|_| "Unable to decrypt chaff payload".to_string()),
        _ => Ok(body),
    }
}

/// Dead-man switch zarfı.
///
/// **Uyarı:** Bu bir *kriptografik zaman kilidi değildir*. Son kullanma tarihi düz metin
/// başlıktadır ve sistem saatine göre denetlenir; saati geri almak veya başlığı silmek kilidi
/// aşar. Gerçek koruma içteki parola şifrelemesidir. Acil durum anahtarı v2'de Argon2id ile
/// tuzlanarak saklanır (v1'deki tuzsuz SHA-256 özetinin aksine kaba kuvvete dayanıklıdır).
pub fn deadman_wrap(payload: &[u8], expires_unix: u64, emergency_key: Option<&str>) -> Result<Vec<u8>, String> {
    let salt = random::<16>()?;
    let mut hash = [0u8; 16];
    if let Some(k) = emergency_key {
        hash.copy_from_slice(&wrap_key(k, &salt, b"deadman-emergency")?[..16]);
    }
    let flag = [emergency_key.is_some() as u8];
    Ok([&DEADMAN_MAGIC_V2[..], &expires_unix.to_le_bytes(), &flag, &salt, &hash, payload].concat())
}

pub fn deadman_unwrap(blob: &[u8], emergency_key: Option<&str>) -> Result<Vec<u8>, String> {
    let v2 = blob.starts_with(DEADMAN_MAGIC_V2);
    if !v2 && !blob.starts_with(DEADMAN_MAGIC) {
        return Ok(blob.to_vec());
    }
    let salt_len = if v2 { 16 } else { 0 };
    let mut r = &blob[4..];
    let (Some(expires), Some([has_emergency]), Some((salt, rest))) =
        (take(&mut r).map(u64::from_le_bytes), take::<1>(&mut r), r.split_at_checked(salt_len))
    else {
        return Err("Invalid dead-man blob".into());
    };
    let (hash, payload) = rest.split_at_checked(16).ok_or("Invalid dead-man blob")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    let unlocked = now <= expires
        || match emergency_key {
            Some(key) if has_emergency == 1 => {
                let expected = if v2 { *wrap_key(key, salt, b"deadman-emergency")? } else { sha256(&[key.as_bytes()]) };
                ct_eq(&expected[..16], hash)
            }
            _ => false,
        };
    if !unlocked {
        return Err("Dead-man switch active: data locked".into());
    }
    Ok(payload.to_vec())
}

/// Anahtardan türetilmiş karıştırmayla `0..len` konumlarının permütasyonu.
fn keyed_positions(len: usize, seed: u64) -> Vec<usize> {
    let mut p: Vec<usize> = (0..len).collect();
    shuffle(&mut p, seed);
    p
}

/// LSB'lere bit yazar/okur; bit `i`, `at(i)` konumundadır.
fn put_bits(out: &mut [u8], data: &[u8], at: impl Fn(usize) -> usize) {
    for i in 0..data.len() * 8 {
        let b = &mut out[at(i)];
        *b = (*b & 0xFE) | ((data[i / 8] >> (i % 8)) & 1);
    }
}

fn get_bits(from: &[u8], data: &mut [u8], at: impl Fn(usize) -> usize) {
    for i in 0..data.len() * 8 {
        data[i / 8] |= (from[at(i)] & 1) << (i % 8);
    }
}

/// Resim taşıyıcı (stego v3). Gizli bitler renk örneklerinin LSB'lerindedir (örnek sırası
/// [`stego_image`]'da):
///
/// - örnek 0..128: 16 baytlık rastgele tuz (bayt bayt, her baytın en düşük biti önce);
/// - anahtar = Argon2id(parola, tuz) → HKDF(`kaotik-cli-wrap-v2`, `stego-image`) (32 bayt), ondan
///   HKDF-Expand ile şifre anahtarı, 8 baytlık uzunluk maskesi ve 8 baytlık konum tohumu;
/// - kalan örnekler tohumla seyrek Fisher–Yates (splitmix64, `% (n − i)`) ile sıralanır; ilk
///   64 konumda `u64 LE uzunluk ⊕ maske`, ardından ChaCha20-Poly1305(şifre anahtarı, sıfır nonce)
///   ile şifrelenmiş yük ve 16 baytlık etiket.
///
/// Gömülen her şey rastgeleden ayırt edilemez (uzunluk dahil); yanlış parola etiket denetiminde
/// kalır. Bit değişimi ±1 (LSB eşleme, yön rastgele): LSB değiştirmenin bıraktığı çift değer
/// izine (ki-kare, RS çözümlemesi) karşı. Yalnızca bit değişecek örneklere dokunulur.
fn stego_image_embed(mut img: stego_image::Image, secret: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let n = img.samples();
    let salt_bits = STEGO_SALT_LEN * 8;
    let needed = secret.len().checked_add(STEGO_LEN_BYTES + 16).and_then(|b| b.checked_mul(8)).ok_or("Payload too large")?;
    if needed > n.saturating_sub(salt_bits) {
        let room = n.saturating_sub(salt_bits) / 8;
        return Err(format!(
            "Carrier image too small: {} bytes fit, {} needed",
            room.saturating_sub(STEGO_LEN_BYTES + 16),
            secret.len()
        ));
    }
    let salt = random::<STEGO_SALT_LEN>()?;
    let keys = StegoImageKeys::derive(password, &salt)?;
    let mut data = Zeroizing::new(Vec::with_capacity(needed / 8));
    data.extend_from_slice(&(secret.len() as u64 ^ keys.len_mask).to_le_bytes());
    data.extend_from_slice(&keys.seal(secret)?);
    let mut dirs = vec![0u8; (salt_bits + needed).div_ceil(8)];
    crypto::random_bytes(&mut dirs).map_err(|e| e.to_string())?;
    for i in 0..salt_bits {
        img.set(i, bit_at(&salt, i), bit_at(&dirs, i));
    }
    let mut pick = SparseShuffle::new(n - salt_bits, keys.seed);
    for i in 0..needed {
        img.set(salt_bits + pick.next(), bit_at(&data, i), bit_at(&dirs, salt_bits + i));
    }
    Ok(img.encode())
}

/// `None`: bu parolayla gömülmüş resim yükü yok (eski biçimler denenebilir).
fn stego_image_extract(img: &stego_image::Image, password: &str) -> Result<Option<Vec<u8>>, String> {
    let n = img.samples();
    let salt_bits = STEGO_SALT_LEN * 8;
    // Uzunluk ve etiketten sonra kalan bayt; tuza ya da bunlara yetmeyen resimde yük yok.
    let Some(room) = (n.saturating_sub(salt_bits) / 8).checked_sub(STEGO_LEN_BYTES + 16) else {
        return Ok(None);
    };
    let read = |pick: &mut dyn FnMut() -> usize, out: &mut [u8]| {
        for i in 0..out.len() * 8 {
            out[i / 8] |= img.bit(pick()) << (i % 8);
        }
    };
    let mut salt = [0u8; STEGO_SALT_LEN];
    let mut seq = 0..salt_bits;
    read(&mut || seq.next().expect("salt"), &mut salt);
    let keys = StegoImageKeys::derive(password, &salt)?;
    let mut shuffle = SparseShuffle::new(n - salt_bits, keys.seed);
    let mut pick = || salt_bits + shuffle.next();
    let mut len = [0u8; STEGO_LEN_BYTES];
    read(&mut pick, &mut len);
    let len = u64::from_le_bytes(len) ^ keys.len_mask;
    if len > room as u64 {
        return Ok(None);
    }
    let mut sealed = vec![0u8; len as usize + 16];
    read(&mut pick, &mut sealed);
    Ok(keys.open(&sealed))
}

/// `b`'nin `i`. biti (her baytın en düşük biti önce).
fn bit_at(b: &[u8], i: usize) -> u8 {
    b[i / 8] >> (i % 8) & 1
}

struct StegoImageKeys {
    aead: Zeroizing<[u8; 32]>,
    len_mask: u64,
    seed: u64,
}

impl StegoImageKeys {
    fn derive(password: &str, salt: &[u8]) -> Result<Self, String> {
        let k = wrap_key(password, salt, b"stego-image")?;
        let okm = Zeroizing::new(crypto::hkdf_expand(&k[..], b"kaotik-stego-image-v3", 48, None).map_err(|e| e.to_string())?);
        let mut aead = Zeroizing::new([0u8; 32]);
        aead.copy_from_slice(&okm[..32]);
        let word = |at: usize| u64::from_le_bytes(okm[at..at + 8].try_into().expect("8"));
        Ok(Self { aead, len_mask: word(32), seed: word(40) })
    }

    fn cipher(&self) -> chacha20poly1305::ChaCha20Poly1305 {
        use chacha20poly1305::aead::KeyInit;
        chacha20poly1305::ChaCha20Poly1305::new((&*self.aead).into())
    }

    /// Anahtar dosya başına (rastgele tuz) tek kullanımlık: sıfır nonce güvenli.
    fn seal(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        use chacha20poly1305::aead::AeadInOut;
        let mut buf = msg.to_vec();
        let tag = self
            .cipher()
            .encrypt_inout_detached(&Default::default(), b"", buf.as_mut_slice().into())
            .map_err(|_| "Stego encryption failed")?;
        buf.extend_from_slice(&tag);
        Ok(buf)
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        use chacha20poly1305::aead::AeadInOut;
        let (body, tag) = sealed.split_at(sealed.len().checked_sub(16)?);
        let mut buf = body.to_vec();
        let tag = <&chacha20poly1305::Tag>::try_from(tag).ok()?;
        self.cipher().decrypt_inout_detached(&Default::default(), b"", buf.as_mut_slice().into(), tag).ok()?;
        Some(buf)
    }
}

/// `0..n`'nin anahtarlı rastgele sırasından ilk birkaç öğe; bellek kullanılan öğe sayısıyla orantılı
/// (büyük resimlerde bütün permütasyon kurulmaz). Fisher–Yates'in baştan yürüyen biçimi.
struct SparseShuffle {
    n: usize,
    i: usize,
    seed: u64,
    moved: std::collections::HashMap<usize, usize>,
}

impl SparseShuffle {
    fn new(n: usize, seed: u64) -> Self {
        Self { n, i: 0, seed, moved: Default::default() }
    }

    fn next(&mut self) -> usize {
        assert!(self.i < self.n, "shuffle exhausted");
        let j = self.i + (splitmix64(&mut self.seed) % (self.n - self.i) as u64) as usize;
        let at = |m: &std::collections::HashMap<usize, usize>, k: usize| *m.get(&k).unwrap_or(&k);
        let (vi, vj) = (at(&self.moved, self.i), at(&self.moved, j));
        self.moved.insert(j, vi);
        self.moved.remove(&self.i);
        self.i += 1;
        vj
    }
}

/// Taşıyıcı desteklenen bir resimse (PNG, BMP, PPM/PGM) yük yalnızca piksellere gömülür ve çıktı
/// yine açılan bir resimdir ([`stego_image_embed`]). JPEG, GIF ve WebP reddedilir (yeniden
/// sıkıştırma bitleri siler, bozuk dosya gizlemeyi ele verir). Diğer dosyalarda v2 bayt biçimi:
/// ilk 128 taşıyıcı baytın LSB'lerinde rastgele tuz; kalan konumlar Argon2id ile türetilmiş
/// anahtarla karıştırılır (v1'deki SHA-256(parola) tohumunun aksine kaba kuvvete dayanıklı).
pub fn stego_embed(carrier: &[u8], secret: &[u8], password: &str) -> Result<Vec<u8>, String> {
    match stego_image::open(carrier)? {
        Some(img) => stego_image_embed(img, secret, password),
        None => stego_embed_bytes(carrier, secret, password),
    }
}

fn stego_embed_bytes(carrier: &[u8], secret: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let salt_bits = STEGO_SALT_LEN * 8;
    let payload = [&(secret.len() as u64).to_le_bytes()[..], secret].concat();
    let needed_bits = payload.len().checked_mul(8).ok_or("Payload too large")?;
    if needed_bits > carrier.len().saturating_sub(salt_bits) {
        return Err("Carrier file too small for payload".into());
    }

    let salt = random::<STEGO_SALT_LEN>()?;
    let key = wrap_key(password, &salt, b"stego")?;
    let pos = keyed_positions(carrier.len() - salt_bits, seed_from_key(&key));

    let mut out = carrier.to_vec();
    put_bits(&mut out, &salt, |i| i);
    put_bits(&mut out, &payload, |i| salt_bits + pos[i]);
    Ok(out)
}

/// Verilen konum dizisinden (en az 64 konum; uzunluk önekli) yükü okur; tüm uzunluklar taşma denetimli.
fn stego_read(bits: &[u8], pos: &[usize], base: usize) -> Option<Vec<u8>> {
    let mut len_bytes = [0u8; STEGO_LEN_BYTES];
    get_bits(bits, &mut len_bytes, |i| base + pos[i]);
    let payload_len = usize::try_from(u64::from_le_bytes(len_bytes)).ok()?;
    let needed_bits = STEGO_LEN_BYTES.checked_add(payload_len)?.checked_mul(8)?;
    if needed_bits > pos.len() {
        return None;
    }
    let mut payload = vec![0u8; payload_len];
    get_bits(bits, &mut payload, |i| base + pos[STEGO_LEN_BYTES * 8 + i]);
    Some(payload)
}

/// Önce resim biçimi denenir (doğrulanmış: yanlış parola ya da resim olmayan dosya buradan geçemez),
/// sonra eski bayt biçimleri (v2, v1).
pub fn stego_extract(stego: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if let Ok(Some(img)) = stego_image::open(stego) {
        if let Some(p) = stego_image_extract(&img, password)? {
            return Ok(p);
        }
    }
    let salt_bits = STEGO_SALT_LEN * 8;
    if stego.len() < STEGO_LEN_BYTES * 8 {
        return Err("Stego file too small".into());
    }
    // v2
    if stego.len() >= salt_bits + STEGO_LEN_BYTES * 8 {
        let mut salt = [0u8; STEGO_SALT_LEN];
        get_bits(stego, &mut salt, |i| i);
        let key = wrap_key(password, &salt, b"stego")?;
        let pos = keyed_positions(stego.len() - salt_bits, seed_from_key(&key));
        if let Some(p) = stego_read(stego, &pos, salt_bits) {
            return Ok(p);
        }
    }
    // v1 (eski dosyalar)
    let salt = sha256(&[password.as_bytes()]);
    let pos = keyed_positions(stego.len(), seed_from_key(&sha256(&[password.as_bytes(), &salt[..16]])));
    stego_read(stego, &pos, 0).ok_or_else(|| "Stego payload length invalid".into())
}

fn runtime_entropy_hash() -> [u8; 32] {
    let mut h = Sha256::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    h.update(now.as_secs().to_le_bytes());
    h.update(now.subsec_nanos().to_le_bytes());
    h.update(process::id().to_le_bytes());
    h.update(format!("{:?}", std::thread::current().id()).as_bytes());
    if let Ok(user) = std::env::var("USERNAME") {
        h.update(user.as_bytes());
    }
    if let Ok(host) = std::env::var("COMPUTERNAME") {
        h.update(host.as_bytes());
    }
    let p = (&h as *const Sha256 as usize).to_le_bytes();
    h.update(p);
    h.finalize().into()
}

fn xor_stream(input: &[u8], key: &[u8; 32]) -> Vec<u8> {
    input.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k).collect()
}

pub fn entropy_poison_wrap(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let ticket = xor_stream(&random::<32>()?, &runtime_entropy_hash());
    let key = wrap_key(password, &ticket, b"entropy-poison")?;
    let aad = [&ENTROPY_MAGIC_V2[..], &ticket].concat();
    let sealed = kaotik::hybrid::seal(&key, payload, &aad).map_err(|e| e.to_string())?;
    Ok([aad, sealed].concat())
}

pub fn entropy_poison_unwrap(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if blob.len() < 4 + 32 {
        return Err("Invalid entropy-poison blob".into());
    }
    if &blob[..4] == ENTROPY_MAGIC_V2 {
        let ticket = &blob[4..36];
        let key = wrap_key(password, ticket, b"entropy-poison")?;
        let aad = [&ENTROPY_MAGIC_V2[..], ticket].concat();
        return kaotik::hybrid::open(&key, &blob[36..], &aad)
            .map(|p| p.to_vec())
            .map_err(|_| "Entropy-poison layer: wrong password or corrupted".into());
    }
    if &blob[..4] != ENTROPY_MAGIC {
        return Ok(blob.to_vec());
    }
    let ticket = &blob[4..36];
    Ok(xor_stream(&blob[36..], &sha256(&[password.as_bytes(), ticket])))
}

pub fn polymorphic_wrap(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let salt = random::<32>()?;
    let key = wrap_key(password, &salt, b"polymorphic")?;
    let len32 = u32::try_from(payload.len()).map_err(|_| "Payload too large".to_string())?;

    let r = random::<2>()?;
    let prefix = 64 + (r[0] as usize % 192);
    let suffix = 64 + (r[1] as usize % 192);
    let total = 32 + prefix + payload.len() + suffix;

    let mut out = vec![0u8; total];
    crypto::random_bytes(&mut out).map_err(|e| e.to_string())?;
    out[..32].copy_from_slice(&salt);
    let start = 32 + prefix;
    let end = start + payload.len();
    out[start..end].copy_from_slice(payload);

    let meta_pos = 40 + (key[0] as usize % 24);
    let mut meta = [0u8; 8];
    meta[..4].copy_from_slice(&(prefix as u32).to_le_bytes());
    meta[4..].copy_from_slice(&len32.to_le_bytes());
    for i in 0..8 {
        out[meta_pos + i] = meta[i] ^ key[i];
    }
    let canary = hmac256(&key, &[b"canary", &meta, payload]);
    out[meta_pos + 8..meta_pos + 16].copy_from_slice(&canary[..8]);
    Ok(out)
}

fn polymorphic_parse(blob: &[u8], key: &[u8; 32]) -> Option<(usize, usize, usize, [u8; 8])> {
    let meta_pos = 40 + (key[0] as usize % 24);
    if meta_pos + 16 > blob.len() {
        return None;
    }
    let mut meta = [0u8; 8];
    for i in 0..8 {
        meta[i] = blob[meta_pos + i] ^ key[i];
    }
    let prefix = u32::from_le_bytes(meta[..4].try_into().ok()?) as usize;
    let len = u32::from_le_bytes(meta[4..].try_into().ok()?) as usize;
    let start = 32usize.checked_add(prefix)?;
    let end = start.checked_add(len)?;
    if end > blob.len() {
        return None;
    }
    Some((meta_pos, start, end, meta))
}

pub fn polymorphic_unwrap(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if blob.len() < 32 + 64 {
        return Err("Invalid polymorphic blob".into());
    }
    let salt = &blob[..32];

    // v2 (Argon2id + HMAC)
    let key = wrap_key(password, salt, b"polymorphic")?;
    if let Some((meta_pos, start, end, meta)) = polymorphic_parse(blob, &key) {
        let canary = hmac256(&key, &[b"canary", &meta, &blob[start..end]]);
        if ct_eq(&canary[..8], &blob[meta_pos + 8..meta_pos + 16]) {
            return Ok(blob[start..end].to_vec());
        }
    }

    // v1 (eski dosyalar)
    let key = sha256(&[password.as_bytes(), salt]);
    let (meta_pos, start, end, _) = polymorphic_parse(blob, &key).ok_or("Invalid polymorphic payload bounds")?;
    let payload = &blob[start..end];
    let canary = sha256(&[password.as_bytes(), payload, salt]);
    let expect: [u8; 8] = std::array::from_fn(|i| canary[i] ^ key[8 + i]);
    if !ct_eq(&expect, &blob[meta_pos + 8..meta_pos + 16]) {
        return Err("Invalid polymorphic canary".into());
    }
    Ok(payload.to_vec())
}

pub fn quantum_canary_wrap(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let salt = random::<32>()?;
    let key = wrap_key(password, &salt, b"quantum-canary")?;
    let tag = hmac256(&key, &[payload]);
    Ok([&QCAN_MAGIC_V2[..], &salt, &tag[..16], payload].concat())
}

/// `--quantum-canary` istendiğinde katmanın varlığı zorunludur: başlığın silinmesi
/// (eskiden sessizce kabul ediliyordu) artık hata verir.
pub fn quantum_canary_unwrap(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if blob.len() >= 4 + 32 + 16 && &blob[..4] == QCAN_MAGIC_V2 {
        let salt = &blob[4..36];
        let tag = &blob[36..52];
        let payload = &blob[52..];
        let key = wrap_key(password, salt, b"quantum-canary")?;
        if !ct_eq(&hmac256(&key, &[payload])[..16], tag) {
            return Err("Quantum canary tripped".into());
        }
        return Ok(payload.to_vec());
    }
    if blob.len() >= 4 + 16 && &blob[..4] == QCAN_MAGIC {
        let tag = &blob[4..20];
        let payload = &blob[20..];
        if !ct_eq(&sha256(&[password.as_bytes(), b"|quantum-canary|", payload])[..16], tag) {
            return Err("Quantum canary tripped".into());
        }
        return Ok(payload.to_vec());
    }
    Err("Quantum canary layer missing".into())
}

/// Eski PDN1 kapsayıcılarını açar (yalnızca okunur). Yeni dosyalar `kaotik::encrypt_deniable` ile
/// etiketsiz yazılır: PDN1 etiketi ve iki uzunluk alanı "burada gizli katman var" diyordu.
pub fn plausible_open(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut r = blob;
    let (Some(magic), Some(a_len), Some(b_len)) =
        (take::<4>(&mut r), take(&mut r).map(u32::from_le_bytes), take(&mut r).map(u32::from_le_bytes))
    else {
        return Err("Invalid plausible container".into());
    };
    if &magic != PLAUSIBLE_MAGIC {
        return Err("Invalid plausible magic".into());
    }
    let (a, rest) = r.split_at_checked(a_len as usize).ok_or("Malformed plausible container")?;
    let b = rest.get(..b_len as usize).ok_or("Malformed plausible container")?;

    for part in [a, b] {
        let mut out = Vec::new();
        if decrypt_kaotik(Cursor::new(part), &mut out, password).is_ok() {
            return Ok(out);
        }
    }
    Err("No plausible layer matched the password".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "CokGucluParola!2026xyz";
    const BAD: &str = "YanlisParola!2026xyzabc";

    #[test]
    fn v2_layers_roundtrip_and_reject_wrong_password() {
        let data: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();

        let q = quantum_canary_wrap(&data, PW).unwrap();
        assert_eq!(&q[..4], QCAN_MAGIC_V2);
        assert_eq!(quantum_canary_unwrap(&q, PW).unwrap(), data);
        assert!(quantum_canary_unwrap(&q, BAD).is_err());
        assert!(quantum_canary_unwrap(&q[52..], PW).is_err(), "stripped canary must not pass");

        let e = entropy_poison_wrap(&data, PW).unwrap();
        assert_eq!(&e[..4], ENTROPY_MAGIC_V2);
        assert_eq!(entropy_poison_unwrap(&e, PW).unwrap(), data);
        assert!(entropy_poison_unwrap(&e, BAD).is_err());

        let p = polymorphic_wrap(&data, PW).unwrap();
        assert_eq!(polymorphic_unwrap(&p, PW).unwrap(), data);
        assert!(polymorphic_unwrap(&p, BAD).is_err());

        let c = chaff_pack(&data, PW, 16).unwrap();
        assert_eq!(&c[..5], CHAFF_MAGIC_V3);
        assert_eq!(chaff_unpack(&c, PW).unwrap(), data);
        assert!(chaff_unpack(&c, BAD).is_err());
        // Gerçek paket sayısını küçültmek yükün sonunu sessizce kesemez.
        assert_eq!(c[33..37], 6u32.to_le_bytes());
        let mut cut = c.clone();
        cut[33] = 5;
        assert_eq!(chaff_unpack(&cut, PW).unwrap_err(), "Chaff header was modified");

        let carrier = vec![0x55u8; 40_000];
        let s = stego_embed(&carrier, &data, PW).unwrap();
        assert_eq!(stego_extract(&s, PW).unwrap(), data);
        assert_ne!(stego_extract(&s, BAD).ok(), Some(data.clone()));

        let d = deadman_wrap(&data, 0, Some("acil-anahtar")).unwrap();
        assert_eq!(&d[..4], DEADMAN_MAGIC_V2);
        assert!(deadman_unwrap(&d, None).is_err());
        assert!(deadman_unwrap(&d, Some("yanlis")).is_err());
        assert_eq!(deadman_unwrap(&d, Some("acil-anahtar")).unwrap(), data);
        let live = deadman_wrap(&data, u64::MAX, None).unwrap();
        assert_eq!(deadman_unwrap(&live, None).unwrap(), data);
    }

    #[test]
    fn v1_files_still_open() {
        let data = b"eski format".to_vec();
        // quantum canary v1
        let mut h = Sha256::new();
        h.update(PW.as_bytes());
        h.update(b"|quantum-canary|");
        h.update(&data);
        let q1 = [&QCAN_MAGIC[..], &h.finalize()[..16], &data].concat();
        assert_eq!(quantum_canary_unwrap(&q1, PW).unwrap(), data);
        // dead-man v1 with emergency key
        let mut h = Sha256::new();
        h.update(b"acil");
        let d1 = [&DEADMAN_MAGIC[..], &0u64.to_le_bytes(), &[1u8], &h.finalize()[..16], &data].concat();
        assert_eq!(deadman_unwrap(&d1, Some("acil")).unwrap(), data);
        // entropy poison v1
        let ticket = [9u8; 32];
        let mut h = Sha256::new();
        h.update(PW.as_bytes());
        h.update(ticket);
        let k: [u8; 32] = h.finalize().into();
        let e1 = [&ENTROPY_MAGIC[..], &ticket, &xor_stream(&data, &k)].concat();
        assert_eq!(entropy_poison_unwrap(&e1, PW).unwrap(), data);
    }

    #[test]
    fn malformed_inputs_do_not_panic_or_overallocate() {
        // chaff: devasa real_count
        let mut c = CHAFF_MAGIC.to_vec();
        c.extend_from_slice(&[0u8; 16]);
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(chaff_unpack(&c, PW).is_err());
        // stego: uzunluk alanı taşma üretecek kadar büyük (tüm LSB'ler 1)
        let s = vec![0xFFu8; 4096];
        assert!(stego_extract(&s, PW).is_err());
        // plausible: taşan uzunluklar
        let mut pd = PLAUSIBLE_MAGIC.to_vec();
        pd.extend_from_slice(&u32::MAX.to_le_bytes());
        pd.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(plausible_open(&pd, PW).is_err());
    }

    /// v1 kapsayıcıları, bağımsız bir Python üreticisinden (yalnızca SHA-256 + splitmix64).
    #[test]
    fn v1_containers_known_answers() {
        let unhex = |h: &str| -> Vec<u8> {
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
        };
        let chaff = unhex("4348464631000102030405060708090a0b0c0d0e0f020000000300000001000000040000000befd19c6c90e000b58e38f12438173165736b6900000000060000000000000000000000000000000000000079616e6c69730000000004000000ef692a6c20b23c0d806cf4f7c53fad72696c6b2d");
        assert_eq!(chaff_unpack(&chaff, PW).unwrap(), b"ilk-eski");
        assert!(chaff_unpack(&chaff, BAD).is_err());
        let stego = unhex("404040404040404140414040404040404040404040404140414041404040404040414040404040404041404040414040404140404040404040404041404040404040404140404040404141404041404040404040404041404140404040404140404040404040404041404040404140404040404040404040");
        assert_eq!(stego_extract(&stego, PW).unwrap(), b"eski");
        let poly = unhex("0707070707070707070707070707070707070707070707070707070707070707aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac47676df89a5a1ecd9ede26293fd6b16aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa65736b69bbbbbbbbbbbbbbbbbbbb");
        assert_eq!(polymorphic_unwrap(&poly, PW).unwrap(), b"eski");
        assert!(polymorphic_unwrap(&poly, BAD).is_err());
        // Her kesim hata verir, çökmez.
        for n in 0..chaff.len() {
            assert!(chaff_unpack(&chaff[..n], PW).is_err(), "chaff {n}");
        }
        assert!(polymorphic_unwrap(&poly[..95], PW).is_err());
    }

    fn ppm(w: usize, h: usize) -> Vec<u8> {
        let mut f = format!("P6\n{w} {h}\n255\n").into_bytes();
        f.extend((0..w * h * 3).map(|i| (i * 31 % 251) as u8));
        f
    }

    fn vector(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/vectors/stego/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// Resim taşıyıcı: çıktı yine aynı resim (aynı örnek sayısı, her örnek en çok ±1), yük geri gelir.
    #[test]
    fn stego_in_images_keeps_the_picture() {
        const MSG: &[u8] = b"resim icinde yazi";
        for carrier in [ppm(40, 30), vector("pil_rgb8.png"), vector("rgb16.png"), vector("ga8.png")] {
            let before = stego_image::open(&carrier).unwrap().unwrap();
            let s = stego_embed(&carrier, MSG, PW).unwrap();
            let after = stego_image::open(&s).unwrap().unwrap();
            assert_eq!(after.samples(), before.samples());
            let changed = (0..before.samples()).filter(|&i| before.value(i) != after.value(i)).count();
            assert!((0..before.samples()).all(|i| before.value(i).abs_diff(after.value(i)) <= 1));
            // Değişen örnek, yazılan bit sayısından (128 tuz + 8·(8 + 17 + 16)) fazla olamaz.
            assert!(changed <= 128 + 8 * (8 + MSG.len() + 16), "{changed}");
            assert!(changed > 0);
            assert_eq!(stego_extract(&s, PW).unwrap(), MSG);
            assert_eq!(stego_image_extract(&after, BAD).unwrap(), None);
            assert_ne!(stego_extract(&s, BAD).ok().as_deref(), Some(MSG));
            // Tuz ve ±1 yönleri rastgele: iki gömme aynı çıkmaz.
            assert_ne!(stego_embed(&carrier, MSG, PW).unwrap(), s);
        }
    }

    #[test]
    fn stego_image_capacity_is_exact() {
        // 16×8×3 = 384 örnek: 128 tuz, kalan 32 bayt; 8 uzunluk + 16 etiket → 8 bayt yük.
        let c = ppm(16, 8);
        for n in 0..=8 {
            let data = vec![0xA5; n];
            assert_eq!(stego_extract(&stego_embed(&c, &data, PW).unwrap(), PW).unwrap(), data);
        }
        assert!(stego_embed(&c, &[0; 9], PW).unwrap_err().contains("8 bytes fit, 9 needed"));
        // Tuza bile yetmeyen resim.
        assert!(stego_embed(&ppm(4, 4), b"", PW).unwrap_err().contains("0 bytes fit"));
        // En küçük resim: 128 + 8·(8 + 16) = 320 örnek.
        assert!(stego_embed(&ppm(4, 26), b"", PW).is_err());
        assert!(stego_embed(&ppm(4, 27), b"", PW).is_ok());
        // Okurken de: yük alanı olmayan resim bu biçimde okunmaz (eski biçimlere düşer).
        assert_eq!(stego_image_extract(&stego_image::open(&ppm(4, 26)).unwrap().unwrap(), PW).unwrap(), None);
    }

    /// Yükün tek biti değişirse resim yolu reddeder (etiket); uzunluk ya da tuz değişirse de.
    #[test]
    fn stego_image_payload_is_authenticated() {
        let s = stego_embed(&ppm(20, 10), b"dogrulanan yuk", PW).unwrap();
        let img = stego_image::open(&s).unwrap().unwrap();
        let mut salt = [0u8; STEGO_SALT_LEN];
        for i in 0..128 {
            salt[i / 8] |= img.bit(i) << (i % 8);
        }
        let keys = StegoImageKeys::derive(PW, &salt).unwrap();
        let mut shuffle = SparseShuffle::new(img.samples() - 128, keys.seed);
        let pos: Vec<usize> = (0..8 * (8 + 14 + 16)).map(|_| 128 + shuffle.next()).collect();
        assert_eq!(stego_image_extract(&img, PW).unwrap().unwrap(), b"dogrulanan yuk");
        for &at in [0, 63, 64, 64 + 8 * 14 - 1, 64 + 8 * 14, pos.len() - 1].iter().map(|&k| &pos[k]).chain(&[5]) {
            let mut bad = stego_image::open(&s).unwrap().unwrap();
            bad.set(at, bad.bit(at) ^ 1, 1);
            assert_eq!(stego_image_extract(&bad, PW).unwrap(), None, "{at}");
        }
    }

    /// Uzunluk alanı resme sığmayan bir değer gösterirse (bozuk ya da kötü niyetli dosya) okuma
    /// sınırda durur; tam sınırdaki resim ve yük okunur.
    #[test]
    fn stego_image_length_is_bounded() {
        // 320 örnek: tuz + uzunluk + etiket, yük alanı 0.
        let mut exact = b"P5 320 1 255\n".to_vec();
        exact.extend((0..320).map(|i| (i * 7 % 256) as u8));
        assert_eq!(stego_extract(&stego_embed(&exact, b"", PW).unwrap(), PW).unwrap(), b"");
        let c = ppm(16, 8);
        let s = stego_embed(&c, &[1; 8], PW).unwrap();
        let img = stego_image::open(&s).unwrap().unwrap();
        let salt: Vec<u8> = (0..STEGO_SALT_LEN).map(|k| (0..8).map(|b| img.bit(k * 8 + b) << b).sum()).collect();
        let keys = StegoImageKeys::derive(PW, &salt).unwrap();
        let mut shuffle = SparseShuffle::new(img.samples() - 128, keys.seed);
        let pos: Vec<usize> = (0..64).map(|_| 128 + shuffle.next()).collect();
        for (len, ok) in [(8u64, true), (9, false), (40, false), (u64::MAX, false)] {
            let mut bad = stego_image::open(&s).unwrap().unwrap();
            let masked = (len ^ keys.len_mask).to_le_bytes();
            for (i, &at) in pos.iter().enumerate() {
                bad.set(at, bit_at(&masked, i), 0);
            }
            assert_eq!(stego_image_extract(&bad, PW).unwrap().is_some(), ok, "{len}");
        }
    }

    /// ±1 yönleri rastgele: artan ve azalan değer sayıları dengeli, yerleri gömmeden gömmeye değişir.
    #[test]
    fn stego_image_directions_are_random() {
        // Orta değerli taşıyıcı (0 ve 255 sınırı yok): her değişen örnek yönünü gösterir.
        let mut c = b"P5 200 100 255\n".to_vec();
        c.extend((0..20_000).map(|i| 100 + (i * 13 % 50) as u8));
        let base = stego_image::open(&c).unwrap().unwrap();
        let ups = |s: &[u8]| -> Vec<bool> {
            let img = stego_image::open(s).unwrap().unwrap();
            (0..base.samples()).filter(|&i| img.value(i) != base.value(i)).map(|i| img.value(i) > base.value(i)).collect()
        };
        let a = ups(&stego_embed(&c, &[0x5A; 2000], PW).unwrap());
        let up = a.iter().filter(|&&u| u).count();
        assert!(a.len() > 7000 && (a.len() * 2 / 5..a.len() * 3 / 5).contains(&up), "{up}/{}", a.len());
        // Ardışık değişikliklerin yönleri birbirinden bağımsız: aynı yönlü komşu oranı da ≈ ½.
        let same = a.windows(2).filter(|w| w[0] == w[1]).count();
        assert!((a.len() * 2 / 5..a.len() * 3 / 5).contains(&same), "{same}/{}", a.len());
    }

    /// Eski (bayt) biçimde resme gömülmüş dosyalar açılmaya devam eder; resim olmayan taşıyıcılar
    /// eskisi gibi bayt biçimini kullanır.
    #[test]
    fn stego_old_byte_format_still_opens() {
        for carrier in [ppm(40, 30), vector("rgb8.png"), [&[0xFF, 0xD8, 0xFF, 0xE0][..], &[7; 2000]].concat()] {
            let s = stego_embed_bytes(&carrier, b"eski bicim", PW).unwrap();
            assert_eq!(stego_extract(&s, PW).unwrap(), b"eski bicim");
        }
        let raw = stego_embed(&[0x55; 300], b"x", PW).unwrap();
        assert_eq!(raw.len(), 300);
        assert!(stego_image::open(&raw).unwrap().is_none());
        // Kayıplı biçimler reddedilir: bitler yeniden sıkıştırmada kaybolur, bozuk dosya gizlemeyi ele verir.
        for lossy in [&[0xFF, 0xD8, 0xFF, 0xE0][..], b"GIF89a"] {
            let c = [lossy, &[0x55; 3000][..]].concat();
            assert!(stego_embed(&c, b"x", PW).unwrap_err().contains("not supported"));
        }
    }

    #[test]
    fn sparse_shuffle_is_a_keyed_permutation() {
        for n in [1, 2, 10, 1000] {
            let mut a = SparseShuffle::new(n, 42);
            let mut got: Vec<usize> = (0..n).map(|_| a.next()).collect();
            assert!(a.moved.is_empty());
            let first = got.clone();
            got.sort_unstable();
            assert_eq!(got, (0..n).collect::<Vec<_>>());
            let mut b = SparseShuffle::new(n, 42);
            assert!(first.iter().all(|&v| v == b.next()));
            if n >= 10 {
                let mut c = SparseShuffle::new(n, 43);
                assert_ne!(first, (0..n).map(|_| c.next()).collect::<Vec<_>>());
                assert_ne!(first, (0..n).collect::<Vec<_>>());
            }
        }
        // Bellek çekilen öğe sayısıyla orantılı.
        let mut big = SparseShuffle::new(usize::MAX / 2, 7);
        for _ in 0..100 {
            assert!(big.next() < usize::MAX / 2);
        }
        assert!(big.moved.len() <= 100);
        let mut done = SparseShuffle::new(1, 0);
        done.next();
        assert!(std::panic::catch_unwind(move || done.next()).is_err());
    }

    #[test]
    fn stego_accepts_every_carrier_size() {
        for n in 0..260 {
            // LSB'leri sıfır taşıyıcı: uzunluk 0 → boş yük; 64 bayttan kısası taşıyamaz.
            assert_eq!(stego_extract(&vec![0u8; n], PW).ok(), (n >= 64).then(Vec::new), "{n}");
        }
        // Tam sığan yük: 128 tuz + 64 uzunluk + 8 veri biti.
        let s = stego_embed(&[0x55; 200], b"x", PW).unwrap();
        assert_eq!(stego_extract(&s, PW).unwrap(), b"x");
        assert!(stego_embed(&[0x55; 199], b"x", PW).is_err());
    }

    #[test]
    fn chaff_without_fakes_and_empty_payload() {
        for data in [&b""[..], b"tek", &[7; 1025]] {
            let c = chaff_pack(data, PW, 0).unwrap();
            assert_eq!(chaff_unpack(&c, PW).unwrap(), data);
        }
        // Gerçek sayısı toplamdan büyük olamaz.
        let mut c = chaff_pack(b"tek", PW, 0).unwrap();
        c[33] = 2;
        assert_eq!(chaff_unpack(&c, PW).unwrap_err(), "Malformed chaff header");
    }

    /// CHFF2 dosyası (sürüm 3 öncesi, yük şifresiz) yalnızca kendi parolasıyla açılır.
    #[test]
    fn chaff_v2_file_still_opens() {
        let old = include_bytes!("../tests/fixtures/msg.chff2");
        assert_eq!(chaff_unpack(old, "kX9#vL2qT!m8Rz4$wP7n").unwrap(), include_bytes!("../tests/fixtures/msg.bin"));
        assert!(chaff_unpack(old, BAD).is_err());
    }

    /// Yükün anahtarı parola anahtarından türer (beklenen değer Python `hmac` ile hesaplandı).
    #[test]
    fn chaff_payload_key_known_answer() {
        let hex: String = chaff3_enc_key(&[7; 32]).unwrap().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "e85edca9587327b099fdff4247fa4772d34654516365d878a4d820e412cf93f8");
    }

    /// Karıştırma her sırayı üretebilmeli (paket yerinde de kalabilir): iki gerçek paket iki sırada da görülür.
    #[test]
    fn chaff_packets_are_shuffled_uniformly() {
        let mut seen = [false; 2];
        for _ in 0..40 {
            let c = chaff_pack(&[1; 600], PW, 0).unwrap();
            seen[usize::from(c[41])] = true;
            if seen == [true; 2] {
                return;
            }
        }
        panic!("only one order in 40 runs: {seen:?}");
    }

    /// Eşzamanlı iki şifreleme aynı tohumu kullandıysa her dosya kendi tohumunu bulur; okunamayan
    /// geçmiş "tohum yok" sayılmaz.
    #[test]
    fn mutation_history_keeps_every_seed() {
        let dir = std::env::temp_dir().join(format!("kaotik-mutstate-{}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert_eq!(read_mutation_seed(&dir).unwrap(), None);
        record_mutation(&dir, &a, None).unwrap();
        assert_eq!(fs::read(dir.join(MUTATION_STATE_FILE)).unwrap(), a);
        record_mutation(&dir, &b, Some(&a)).unwrap();
        assert_eq!(fs::read(dir.join(MUTATION_STATE_FILE)).unwrap(), [a, b].concat());
        record_mutation(&dir, &c, Some(&a)).unwrap();
        for (file, seed) in [(a, None), (b, Some(a)), (c, Some(a))] {
            assert_eq!(mutation_seed_for(&dir, &file).unwrap(), seed);
        }
        assert_eq!(read_mutation_seed(&dir).unwrap(), Some(c));
        fs::remove_file(dir.join(MUTATION_STATE_FILE)).unwrap();
        fs::create_dir(dir.join(MUTATION_STATE_FILE)).unwrap();
        assert!(read_mutation_seed(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Acil durum anahtarı bayrağı kapalıysa saklı özet doğru olsa bile açılmaz.
    #[test]
    fn deadman_flag_disables_the_emergency_key() {
        let mut d = deadman_wrap(b"veri", 0, Some("acil")).unwrap();
        assert_eq!(d[12], 1);
        d[12] = 0;
        assert!(deadman_unwrap(&d, Some("acil")).is_err());
    }

    #[test]
    fn salts_are_random_and_decoys_look_like_memos() {
        assert_ne!(random::<16>().unwrap(), random::<16>().unwrap());
        let decoy = |ct: &[u8], pw| String::from_utf8(generate_honey_decoy(ct, pw, "kaotik").unwrap()).unwrap();
        let d = decoy(b"ct", PW);
        assert!(d.starts_with("=== SYSTEM MEMO ===\n") && d.lines().count() == 12, "{d}");
        // Metin sahte olduğunu söylemez ve parolanın hızlı bir özetini taşımaz.
        assert!(!d.to_lowercase().contains("decoy"), "{d}");
        let key = wrap_key(PW, &sha256(&[b"kaotik", b"ct"]), b"honey").unwrap();
        assert!(d.contains(&format!("node-1 token: {:02x}{:02x}{:02x}{:02x}\n", key[0], key[8], key[16], key[24])), "{d}");
        // Aynı deneme hep aynı metni verir; başka parola ya da dosya başka metin.
        assert_eq!(d, decoy(b"ct", PW));
        assert!(d != decoy(b"ct", BAD) && d != decoy(b"cu", PW));
    }

    #[test]
    fn pdn1_opens_either_layer() {
        const A: &str = "Zor-Parola-91!kestane.Lamba";
        const B: &str = "mavi7Kestane!Lamba.vurgun-83";
        let enc = |m: &[u8], pw: &str| {
            let mut v = Vec::new();
            kaotik::encrypt_kaotik(m, &mut v, pw).unwrap();
            v
        };
        let (a, b) = (enc(b"yem", A), enc(b"gizli", B));
        let len = |v: &[u8]| (v.len() as u32).to_le_bytes();
        let mut c = [&PLAUSIBLE_MAGIC[..], &len(&a), &len(&b), &a, &b].concat();
        assert_eq!(plausible_open(&c, A).unwrap(), b"yem");
        assert_eq!(plausible_open(&c, B).unwrap(), b"gizli");
        assert!(plausible_open(&c, "BaskaParola!2026xyz").is_err());
        assert!(plausible_open(&c[..c.len() - 1], B).is_err());
        c[0] = b'X';
        assert_eq!(plausible_open(&c, B).unwrap_err(), "Invalid plausible magic");
    }
}
