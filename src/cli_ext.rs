//! CLI ek katmanları (chaff: CHFF1/2/3, stego, dead-man, polymorphic, entropy-poison, quantum-canary).
//!
//! **Güvenlik notu (v2 biçimleri):** v1 biçimleri dosyaya parolanın *hızlı* SHA-256 özetinden
//! türetilmiş etiket/anahtar yazıyordu. Bu, dosyayı ele geçirenin parola tahminlerini Argon2id
//! yerine SHA-256 hızında (milyonlarca kat hızlı) denemesine izin veriyordu. v2 biçimlerinde tüm
//! parola bağımlı değerler dosya başına rastgele tuzla Argon2id + HKDF'den türetilir ve etiketler
//! HMAC-SHA256 ile sabit zamanlı karşılaştırılır. v1 dosyaları yalnızca okunabilir (geri uyum).
use hmac::{Hmac, Mac};
use kaotik::{crypto, decrypt_kaotik};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read, Write};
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
/// Kayıtlar: `SHA-256(şifreli çıktı) || şifrelemede kullanılan tohum` (tohumsuz ilk dosyada sıfır).
const MUTATION_HISTORY_FILE: &str = ".kaotik_mutation_history";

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

fn derive_seed(password: &str, salt: &[u8]) -> u64 {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(salt);
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_le_bytes(b)
}

pub fn derive_context_password(
    password: &str,
    gps: Option<&str>,
    time_slot: Option<&str>,
    mutation_seed: Option<&[u8; 32]>,
) -> String {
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
    let d = h.finalize();
    let hex = format!("{:x}", d);
    format!("{}|CTX:{}A1!", password, &hex[..16])
}

/// Not: tohum, önceki şifreli çıktının SHA-256 özetidir (gizli değildir); ek güvenlik sağlamaz.
pub fn read_mutation_seed(base_dir: &Path) -> Option<[u8; 32]> {
    let data = read_state_file(&base_dir.join(MUTATION_STATE_FILE), 32).ok()?;
    if data.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&data);
    Some(out)
}

/// `--mutating` ile üretilmiş bir dosyanın tohumu: geçmişte dosyanın özetiyle aranır. Kayıt yoksa
/// (geçmiş tutulmadan önce yazılmış dosya) güncel durum tohumu kullanılır.
pub fn mutation_seed_for<R: Read>(base_dir: &Path, ciphertext: R) -> Result<Option<[u8; 32]>, String> {
    let digest = sha256_reader(ciphertext)?;
    // Geçmiş kayıt kayıt akışla okunur: boyu sınırsız büyüyebilir, belleğe alınmaz.
    let f = match open_state_read(&base_dir.join(MUTATION_HISTORY_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(read_mutation_seed(base_dir)),
        Err(e) => return Err(e.to_string()),
    };
    let mut r = std::io::BufReader::new(f);
    let mut rec = [0u8; 64];
    loop {
        match r.read_exact(&mut rec) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.to_string()),
        }
        if rec[..32] == digest {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&rec[32..]);
            return Ok((seed != [0u8; 32]).then_some(seed));
        }
    }
    Ok(read_mutation_seed(base_dir))
}

/// Çıktıyı kullanılan tohumla geçmişe ekler; tohum böylece durum ilerledikten sonra da bulunur.
/// Döndürdüğü özet, sonraki şifrelemenin tohumudur (bkz. [`update_mutation_seed`]).
pub fn record_mutation<R: Read>(base_dir: &Path, ciphertext: R, seed: Option<&[u8; 32]>) -> Result<[u8; 32], String> {
    let digest = sha256_reader(ciphertext)?;
    let mut rec = [0u8; 64];
    rec[..32].copy_from_slice(&digest);
    if let Some(s) = seed {
        rec[32..].copy_from_slice(s);
    }
    // Unix'te O_APPEND (eşzamanlı eklemeler birbirini ezmez). Windows'ta yalnızca-ekleme tutamacı
    // `set_len` yapamaz: orada yazma kipinde açılıp sona gidilir.
    let mut o = private_opts();
    o.create(true);
    if cfg!(windows) {
        o.write(true);
    } else {
        o.append(true);
    }
    let mut f = open_state_file(&o, &base_dir.join(MUTATION_HISTORY_FILE))?;
    // Yarım kalmış bir önceki kayıt (disk doldu, süreç öldü) hizayı kaydırmasın: sıfırla tamamlanır.
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    if len % 64 != 0 {
        f.set_len(len.next_multiple_of(64)).map_err(|e| e.to_string())?;
    }
    if cfg!(windows) {
        use std::io::Seek;
        f.seek(std::io::SeekFrom::End(0)).map_err(|e| e.to_string())?;
    }
    f.write_all(&rec).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
    Ok(digest)
}

pub fn update_mutation_seed(base_dir: &Path, digest: &[u8; 32]) -> Result<(), String> {
    let mut f = open_state_file(private_opts().create(true).truncate(true), &base_dir.join(MUTATION_STATE_FILE))?;
    f.write_all(digest).map_err(|e| e.to_string())
}

/// Durum/geçmiş dosyasını okumak için açar: sembolik bağ izlenmez, FIFO beklenmez, yalnızca normal
/// dosya (çalışma dizinine bırakılmış `/dev/zero` bağı belleği tüketemesin).
fn open_state_read(path: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = o.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other(format!("{} is not a regular file", path.display())));
    }
    Ok(f)
}

/// Durum dosyasını en çok `max` bayt okur.
fn read_state_file(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let f = open_state_read(path)?;
    let mut data = Vec::new();
    f.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(std::io::Error::other(format!("{} is too large", path.display())));
    }
    Ok(data)
}

/// Yazmak için açar ve normal dosya olduğunu doğrular (FIFO / aygıt reddedilir).
fn open_state_file(o: &fs::OpenOptions, path: &Path) -> Result<fs::File, String> {
    let f = o.open(path).map_err(|e| e.to_string())?;
    if !f.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(f)
}

/// Durum ve geçmiş dosyaları yalnızca sahibine açık (0600) oluşturulur. Çalışma dizininde başkasının
/// bıraktığı sembolik bağ izlenmez (O_NOFOLLOW): bağın gösterdiği dosya ezilemez.
fn private_opts() -> fs::OpenOptions {
    let mut o = fs::OpenOptions::new();
    o.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    o
}

fn sha256_reader<R: Read>(mut r: R) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(h.finalize().into()),
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

pub fn generate_honey_decoy(ciphertext: &[u8], password: &str, mode: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(mode.as_bytes());
    h.update(ciphertext);
    let seed = h.finalize();
    let mut body = String::new();
    body.push_str("=== SYSTEM MEMO (DECOY) ===\n");
    body.push_str("classification: internal\n");
    body.push_str("status: operational\n");
    body.push_str("notes:\n");
    for i in 0..8 {
        body.push_str(&format!("- node-{} token: {:02x}{:02x}{:02x}{:02x}\n", i + 1, seed[i], seed[8 + i], seed[16 + i], seed[24 + i]));
    }
    body.into_bytes()
}

fn make_tag(password: &str, idx: u32, data: &[u8], salt: &[u8; 16]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(salt);
    h.update(idx.to_le_bytes());
    h.update(data);
    let d = h.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&d[..16]);
    tag
}

/// `"CHFF3" || tuz(16) || nonce(12) || gerçek_sayı u32 LE || toplam u32 LE || paketler`;
/// paket = `sıra u32 LE || uzunluk u32 LE || etiket(16) || veri`. Gerçek paketler
/// `AES-256-GCM(yük, AAD = başlık)` şifreli metninin 512 baytlık parçaları, etiket
/// `HMAC-SHA256(k, sıra || veri)[..16]`; sahte paketler rastgele bir gerçek paketin sırasını ve
/// uzunluğunu taşır, içerik ve etiket rastgeledir. Parolasız gözlemci paketleri ayıramaz.
pub fn chaff_pack(payload: &[u8], password: &str, fake_packets: u32) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    crypto::random_bytes(&mut salt).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 12];
    crypto::random_bytes(&mut nonce).map_err(|e| e.to_string())?;
    let key = wrap_key(password, &salt, b"chaff3")?;
    let enc = chaff3_enc_key(&key)?;

    let chunk = 512usize;
    let real_count = u32::try_from((payload.len() + 16).div_ceil(chunk)).map_err(|_| "Payload too large".to_string())?;
    let total = real_count.checked_add(fake_packets).ok_or("Too many packets")?;
    let mut header = Vec::with_capacity(5 + 16 + 12 + 8);
    header.extend_from_slice(CHAFF_MAGIC_V3);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&real_count.to_le_bytes());
    header.extend_from_slice(&total.to_le_bytes());
    let ct = crypto::aes_gcm_encrypt_aad(&enc, &nonce, payload, &header).map_err(|e| e.to_string())?;

    let mut packets: Vec<(u32, Vec<u8>, [u8; 16])> = Vec::new();
    for (i, c) in ct.chunks(chunk).enumerate() {
        let idx = i as u32;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&hmac256(&key, &[&idx.to_le_bytes(), c])[..16]);
        packets.push((idx, c.to_vec(), tag));
    }
    let mut pick = [0u8; 8];
    for _ in 0..fake_packets {
        crypto::random_bytes(&mut pick).map_err(|e| e.to_string())?;
        let idx = (u64::from_le_bytes(pick) % u64::from(real_count)) as u32;
        let mut data = vec![0u8; packets[idx as usize].1.len()];
        crypto::random_bytes(&mut data).map_err(|e| e.to_string())?;
        let mut tag = [0u8; 16];
        crypto::random_bytes(&mut tag).map_err(|e| e.to_string())?;
        packets.push((idx, data, tag));
    }
    // Karıştırma rastgele (parolaya bağlı değil): sıra hiçbir şey taşımaz.
    for i in (1..packets.len()).rev() {
        crypto::random_bytes(&mut pick).map_err(|e| e.to_string())?;
        let j = (u64::from_le_bytes(pick) % (i as u64 + 1)) as usize;
        packets.swap(i, j);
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
    let okm = Zeroizing::new(crypto::hkdf_expand(&key[..], b"chaff3 enc", 32, None).map_err(|e| e.to_string())?);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&okm);
    Ok(k)
}

pub fn chaff_unpack(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if blob.len() < 5 + 16 + 4 + 4 {
        return Err("Invalid chaff blob".into());
    }
    let v3 = &blob[..5] == CHAFF_MAGIC_V3;
    let v2 = v3 || &blob[..5] == CHAFF_MAGIC_V2;
    if !v2 && &blob[..5] != CHAFF_MAGIC {
        return Err("Invalid chaff magic".into());
    }
    let mut off = 5usize;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[off..off + 16]);
    off += 16;
    let mut nonce = [0u8; 12];
    if v3 {
        if blob.len() < off + 12 + 8 {
            return Err("Invalid chaff blob".into());
        }
        nonce.copy_from_slice(&blob[off..off + 12]);
        off += 12;
    }
    let mut rc = [0u8; 4];
    rc.copy_from_slice(&blob[off..off + 4]);
    off += 4;
    let real_count = u32::from_le_bytes(rc);
    let mut tc = [0u8; 4];
    tc.copy_from_slice(&blob[off..off + 4]);
    off += 4;
    let total = u32::from_le_bytes(tc);
    // Zararlı başlıkla devasa bellek ayırmayı engelle: her paket en az 24 bayt.
    if real_count > total || (total as usize).saturating_mul(24) > blob.len() - off {
        return Err("Malformed chaff header".into());
    }
    let header_end = off;
    let key = if v3 {
        Some(wrap_key(password, &salt, b"chaff3")?)
    } else if v2 {
        Some(wrap_key(password, &salt, b"chaff")?)
    } else {
        None
    };

    let mut real: Vec<Option<Vec<u8>>> = vec![None; real_count as usize];
    for _ in 0..total {
        if off + 4 + 4 + 16 > blob.len() {
            return Err("Malformed chaff packet header".into());
        }
        let mut idxb = [0u8; 4];
        idxb.copy_from_slice(&blob[off..off + 4]);
        off += 4;
        let idx = u32::from_le_bytes(idxb);

        let mut lb = [0u8; 4];
        lb.copy_from_slice(&blob[off..off + 4]);
        off += 4;
        let len = u32::from_le_bytes(lb) as usize;

        let mut tag = [0u8; 16];
        tag.copy_from_slice(&blob[off..off + 16]);
        off += 16;

        if len > blob.len() - off {
            return Err("Malformed chaff packet body".into());
        }
        let data = &blob[off..off + len];
        off += len;

        if idx < real_count {
            let ok = match &key {
                Some(k) => ct_eq(&hmac256(k, &[&idx.to_le_bytes(), data])[..16], &tag),
                None => ct_eq(&make_tag(password, idx, data, &salt), &tag),
            };
            if ok {
                real[idx as usize] = Some(data.to_vec());
            }
        }
    }

    if real.iter().any(|x| x.is_none()) {
        return Err("Unable to recover all real packets".into());
    }

    let mut out = Vec::new();
    for p in real {
        out.extend_from_slice(&p.expect("checked above"));
    }
    if v3 {
        let enc = chaff3_enc_key(key.as_ref().expect("v3 has a key"))?;
        return crypto::aes_gcm_decrypt_aad(&enc, &nonce, &out, &blob[..header_end])
            .map_err(|_| "Unable to decrypt chaff payload".to_string());
    }
    Ok(out)
}

/// Dead-man switch zarfı.
///
/// **Uyarı:** Bu bir *kriptografik zaman kilidi değildir*. Son kullanma tarihi düz metin
/// başlıktadır ve sistem saatine göre denetlenir; saati geri almak veya başlığı silmek kilidi
/// aşar. Gerçek koruma içteki parola şifrelemesidir. Acil durum anahtarı v2'de Argon2id ile
/// tuzlanarak saklanır (v1'deki tuzsuz SHA-256 özetinin aksine kaba kuvvete dayanıklıdır).
pub fn deadman_wrap(payload: &[u8], expires_unix: u64, emergency_key: Option<&str>) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(4 + 8 + 1 + 32 + payload.len());
    out.extend_from_slice(DEADMAN_MAGIC_V2);
    out.extend_from_slice(&expires_unix.to_le_bytes());
    let mut salt = [0u8; 16];
    crypto::random_bytes(&mut salt).map_err(|e| e.to_string())?;
    if let Some(k) = emergency_key {
        let h = wrap_key(k, &salt, b"deadman-emergency")?;
        out.push(1);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&h[..16]);
    } else {
        out.push(0);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&[0u8; 16]);
    }
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn deadman_unwrap(blob: &[u8], emergency_key: Option<&str>) -> Result<Vec<u8>, String> {
    let v2 = blob.len() >= 4 && &blob[..4] == DEADMAN_MAGIC_V2;
    if !v2 && (blob.len() < 4 || &blob[..4] != DEADMAN_MAGIC) {
        return Ok(blob.to_vec());
    }
    let salt_len = if v2 { 16 } else { 0 };
    if blob.len() < 4 + 8 + 1 + salt_len + 16 {
        return Err("Invalid dead-man blob".into());
    }
    let mut off = 4usize;
    let mut ts = [0u8; 8];
    ts.copy_from_slice(&blob[off..off + 8]);
    off += 8;
    let expires = u64::from_le_bytes(ts);
    let has_emergency = blob[off];
    off += 1;
    let salt = &blob[off..off + salt_len];
    off += salt_len;
    let hash = &blob[off..off + 16];
    off += 16;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    if now <= expires {
        return Ok(blob[off..].to_vec());
    }

    if has_emergency == 1 {
        if let Some(key) = emergency_key {
            let ok = if v2 {
                ct_eq(&wrap_key(key, salt, b"deadman-emergency")?[..16], hash)
            } else {
                let mut h = Sha256::new();
                h.update(key.as_bytes());
                ct_eq(&h.finalize()[..16], hash)
            };
            if ok {
                return Ok(blob[off..].to_vec());
            }
        }
    }

    Err("Dead-man switch active: data locked".into())
}

fn permuted_positions(len: usize, password: &str) -> Vec<usize> {
    let mut salt = [0u8; 16];
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    let d = h.finalize();
    salt.copy_from_slice(&d[..16]);
    let mut seed = derive_seed(password, &salt);
    let mut p: Vec<usize> = (0..len).collect();
    for i in (1..len).rev() {
        // Mod u64'te alınır: 32 ve 64 bit sistemler aynı permütasyonu üretir (64 bitte sonuç değişmez).
        let j = (splitmix64(&mut seed) % (i as u64 + 1)) as usize;
        p.swap(i, j);
    }
    p
}

/// Anahtardan türetilmiş karıştırmayla `0..len` konumlarının permütasyonu.
fn keyed_positions(len: usize, seed: u64) -> Vec<usize> {
    let mut seed = seed;
    let mut p: Vec<usize> = (0..len).collect();
    for i in (1..len).rev() {
        // Mod u64'te alınır: 32 ve 64 bit sistemler aynı permütasyonu üretir (64 bitte sonuç değişmez).
        let j = (splitmix64(&mut seed) % (i as u64 + 1)) as usize;
        p.swap(i, j);
    }
    p
}

/// v2: ilk 128 taşıyıcı baytın LSB'lerinde rastgele tuz; kalan konumlar Argon2id ile
/// türetilmiş anahtarla karıştırılır (v1'deki SHA-256(parola) tohumunun aksine kaba kuvvete dayanıklı).
pub fn stego_embed(carrier: &[u8], secret: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let salt_bits = STEGO_SALT_LEN * 8;
    let mut payload = Vec::with_capacity(STEGO_LEN_BYTES + secret.len());
    payload.extend_from_slice(&(secret.len() as u64).to_le_bytes());
    payload.extend_from_slice(secret);

    let needed_bits = payload.len().checked_mul(8).ok_or("Payload too large")?;
    if carrier.len() < salt_bits || needed_bits > carrier.len() - salt_bits {
        return Err("Carrier file too small for payload".into());
    }

    let mut salt = [0u8; STEGO_SALT_LEN];
    crypto::random_bytes(&mut salt).map_err(|e| e.to_string())?;
    let key = wrap_key(password, &salt, b"stego")?;
    let pos = keyed_positions(carrier.len() - salt_bits, seed_from_key(&key));

    let mut out = carrier.to_vec();
    for bit_idx in 0..salt_bits {
        let bit = (salt[bit_idx / 8] >> (bit_idx % 8)) & 1;
        out[bit_idx] = (out[bit_idx] & 0xFE) | bit;
    }
    for bit_idx in 0..needed_bits {
        let byte = payload[bit_idx / 8];
        let bit = (byte >> (bit_idx % 8)) & 1;
        let at = salt_bits + pos[bit_idx];
        out[at] = (out[at] & 0xFE) | bit;
    }
    Ok(out)
}

/// Verilen konum dizisinden (uzunluk önekli) yükü okur; tüm uzunluklar taşma denetimli.
fn stego_read(bits: &[u8], pos: &[usize], base: usize) -> Option<Vec<u8>> {
    let read_bit = |i: usize| bits[base + pos[i]] & 1;
    if pos.len() < STEGO_LEN_BYTES * 8 {
        return None;
    }
    let mut len_bytes = [0u8; STEGO_LEN_BYTES];
    for bit_idx in 0..(STEGO_LEN_BYTES * 8) {
        len_bytes[bit_idx / 8] |= read_bit(bit_idx) << (bit_idx % 8);
    }
    let payload_len = usize::try_from(u64::from_le_bytes(len_bytes)).ok()?;
    let needed_bits = STEGO_LEN_BYTES.checked_add(payload_len)?.checked_mul(8)?;
    if needed_bits > pos.len() {
        return None;
    }
    let mut payload = vec![0u8; payload_len];
    for bit_idx in 0..(payload_len * 8) {
        payload[bit_idx / 8] |= read_bit(STEGO_LEN_BYTES * 8 + bit_idx) << (bit_idx % 8);
    }
    Some(payload)
}

pub fn stego_extract(stego: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let salt_bits = STEGO_SALT_LEN * 8;
    if stego.len() < STEGO_LEN_BYTES * 8 {
        return Err("Stego file too small".into());
    }
    // v2
    if stego.len() >= salt_bits + STEGO_LEN_BYTES * 8 {
        let mut salt = [0u8; STEGO_SALT_LEN];
        for bit_idx in 0..salt_bits {
            salt[bit_idx / 8] |= (stego[bit_idx] & 1) << (bit_idx % 8);
        }
        let key = wrap_key(password, &salt, b"stego")?;
        let pos = keyed_positions(stego.len() - salt_bits, seed_from_key(&key));
        if let Some(p) = stego_read(stego, &pos, salt_bits) {
            return Ok(p);
        }
    }
    // v1 (eski dosyalar)
    let pos = permuted_positions(stego.len(), password);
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
    let mut out = vec![0u8; input.len()];
    for (i, b) in input.iter().enumerate() {
        out[i] = *b ^ key[i % key.len()];
    }
    out
}

pub fn entropy_poison_wrap(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 32];
    crypto::random_bytes(&mut salt).map_err(|e| e.to_string())?;
    let entropy = runtime_entropy_hash();
    let mut ticket = [0u8; 32];
    for i in 0..32 {
        ticket[i] = salt[i] ^ entropy[i];
    }
    let key = wrap_key(password, &ticket, b"entropy-poison")?;
    let aad = [&ENTROPY_MAGIC_V2[..], &ticket].concat();
    let sealed = kaotik::hybrid::seal(&key, payload, &aad).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(4 + 32 + sealed.len());
    out.extend_from_slice(ENTROPY_MAGIC_V2);
    out.extend_from_slice(&ticket);
    out.extend_from_slice(&sealed);
    Ok(out)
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
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(ticket);
    let key: [u8; 32] = h.finalize().into();
    Ok(xor_stream(&blob[36..], &key))
}

pub fn polymorphic_wrap(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 32];
    crypto::random_bytes(&mut salt).map_err(|e| e.to_string())?;
    let key = wrap_key(password, &salt, b"polymorphic")?;
    let len32 = u32::try_from(payload.len()).map_err(|_| "Payload too large".to_string())?;

    let mut r = [0u8; 2];
    crypto::random_bytes(&mut r).map_err(|e| e.to_string())?;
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
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(salt);
    let key: [u8; 32] = h.finalize().into();
    let (meta_pos, start, end, _) = polymorphic_parse(blob, &key).ok_or("Invalid polymorphic payload bounds")?;
    let payload = &blob[start..end];
    let mut c = Sha256::new();
    c.update(password.as_bytes());
    c.update(payload);
    c.update(salt);
    let canary = c.finalize();
    let mut expect = [0u8; 8];
    for i in 0..8 {
        expect[i] = canary[i] ^ key[8 + i];
    }
    if !ct_eq(&expect, &blob[meta_pos + 8..meta_pos + 16]) {
        return Err("Invalid polymorphic canary".into());
    }
    Ok(payload.to_vec())
}

pub fn quantum_canary_wrap(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 32];
    crypto::random_bytes(&mut salt).map_err(|e| e.to_string())?;
    let key = wrap_key(password, &salt, b"quantum-canary")?;
    let tag = hmac256(&key, &[payload]);
    let mut out = Vec::with_capacity(4 + 32 + 16 + payload.len());
    out.extend_from_slice(QCAN_MAGIC_V2);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&tag[..16]);
    out.extend_from_slice(payload);
    Ok(out)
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
        let mut h = Sha256::new();
        h.update(password.as_bytes());
        h.update(b"|quantum-canary|");
        h.update(payload);
        if !ct_eq(&h.finalize()[..16], tag) {
            return Err("Quantum canary tripped".into());
        }
        return Ok(payload.to_vec());
    }
    Err("Quantum canary layer missing".into())
}

/// Eski PDN1 kapsayıcılarını açar (yalnızca okunur). Yeni dosyalar `kaotik::encrypt_deniable` ile
/// etiketsiz yazılır: PDN1 etiketi ve iki uzunluk alanı "burada gizli katman var" diyordu.
pub fn plausible_open(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if blob.len() < 4 + 4 + 4 {
        return Err("Invalid plausible container".into());
    }
    if &blob[..4] != PLAUSIBLE_MAGIC {
        return Err("Invalid plausible magic".into());
    }
    let mut a_len_b = [0u8; 4];
    a_len_b.copy_from_slice(&blob[4..8]);
    let a_len = u32::from_le_bytes(a_len_b) as usize;
    let mut b_len_b = [0u8; 4];
    b_len_b.copy_from_slice(&blob[8..12]);
    let b_len = u32::from_le_bytes(b_len_b) as usize;
    if a_len.checked_add(b_len).and_then(|n| n.checked_add(12)).is_none_or(|n| blob.len() < n) {
        return Err("Malformed plausible container".into());
    }
    let a = &blob[12..12 + a_len];
    let b = &blob[12 + a_len..12 + a_len + b_len];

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
}
