#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Yeni dosyayı yalnızca sahibinin okuyabileceği izinlerle (unix: 0600) ve
/// mevcut bir dosyanın üzerine yazmadan (`create_new`) oluşturur.
fn create_private_new(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// İki yol aynı dosyayı gösteriyorsa hata döndürür (girdinin çıktıyla ezilmesini önler).
fn ensure_distinct(a: &Path, b: &Path, what: &str) -> Result<(), String> {
    let same = match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    };
    if same {
        return Err(format!("{} ayni dosya olamaz.", what));
    }
    Ok(())
}

/// Hedefle aynı dizinde geçici dosya. İşlem başarılı olursa `commit` ile
/// hedefin yerine atomik olarak taşınır; aksi halde Drop'ta silinir. Böylece
/// doğrulanmamış / yarım düz metin veya bozuk anahtar diskte kalmaz.
struct AtomicOutput {
    tmp: PathBuf,
    target: PathBuf,
    done: bool,
}

impl AtomicOutput {
    fn create(target: &Path) -> Result<(Self, File), String> {
        let dir = target.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let name = target
            .file_name()
            .ok_or_else(|| "Gecersiz cikti yolu.".to_string())?
            .to_string_lossy()
            .into_owned();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        for i in 0..16u32 {
            let tmp = dir.join(format!(".{}.{}-{}-{}.kaotik-tmp", name, std::process::id(), nanos, i));
            match create_private_new(&tmp) {
                Ok(f) => return Ok((Self { tmp, target: target.to_path_buf(), done: false }, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("Gecici dosya olusturulamadi.".to_string())
    }

    fn commit(mut self) -> Result<(), String> {
        fs::rename(&self.tmp, &self.target).map_err(|e| e.to_string())?;
        self.done = true;
        Ok(())
    }
}

impl Drop for AtomicOutput {
    fn drop(&mut self) {
        if !self.done {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// Yazıcıyı boşaltır ve diske senkronlar (rename öncesi veri kalıcı olsun).
fn finish(w: BufWriter<File>) -> Result<(), String> {
    let f = w.into_inner().map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

fn normalize_mode(mode: &str) -> Result<&'static str, String> {
    match mode.to_lowercase().as_str() {
        "kaotik" => Ok("kaotik"),
        "aes" => Ok("aes"),
        "kyber" => Ok("kyber"),
        "pq" => Ok("pq"),
        _ => Err("Invalid mode. Use pq, kaotik, aes, or kyber.".to_string()),
    }
}

#[tauri::command]
fn validate_password_cmd(password: String) -> Result<String, String> {
    kaotik::validate_password(&password).map_err(|e| e.to_string())?;
    Ok("Parola politikasi gecerli.".to_string())
}

#[tauri::command]
fn verify_file(input_path: String) -> Result<String, String> {
    let reader = File::open(&input_path).map_err(|e| e.to_string())?;
    kaotik::verify_file(reader).map_err(|e| e.to_string())?;
    Ok("OK: file structure valid.".to_string())
}

fn encrypt_inner(
    input_path: &str,
    output_path: &str,
    pwd: &str,
    mode: &str,
    key_path: Option<&str>,
) -> Result<&'static str, String> {
    let mode = normalize_mode(mode)?;
    let input = Path::new(input_path);
    let output = Path::new(output_path);
    ensure_distinct(input, output, "Girdi ve cikti")?;
    let reader = File::open(input).map_err(|e| e.to_string())?;
    let (out_guard, out_file) = AtomicOutput::create(output)?;
    let mut writer = BufWriter::new(out_file);

    match mode {
        "kaotik" => kaotik::encrypt_kaotik(reader, &mut writer, pwd).map_err(|e| e.to_string())?,
        "aes" => kaotik::encrypt_aes(reader, &mut writer, pwd).map_err(|e| e.to_string())?,
        "pq" => kaotik::validate_password(pwd)
            .and_then(|_| kaotik::keystore::lock_stream(pwd, kaotik::keystore::KdfParams::default(), reader, &mut writer))
            .map_err(|e| e.to_string())?,
        "kyber" => {
            let key_path = key_path.filter(|k| !k.is_empty()).ok_or_else(|| "Kyber mode requires key_path".to_string())?;
            let key_path = Path::new(key_path);
            ensure_distinct(key_path, input, "Anahtar ve girdi")?;
            ensure_distinct(key_path, output, "Anahtar ve cikti")?;
            let (key_guard, key_file) = AtomicOutput::create(key_path)?;
            let mut key_out = BufWriter::new(key_file);
            kaotik::encrypt_kyber(reader, &mut writer, pwd, &mut key_out).map_err(|e| e.to_string())?;
            finish(key_out)?;
            finish(writer)?;
            key_guard.commit()?;
            out_guard.commit()?;
            return Ok(mode);
        }
        _ => unreachable!(),
    }
    finish(writer)?;
    out_guard.commit()?;
    Ok(mode)
}

fn decrypt_inner(
    input_path: &str,
    output_path: &str,
    pwd: &str,
    mode: &str,
    key_path: Option<&str>,
) -> Result<&'static str, String> {
    let mode = normalize_mode(mode)?;
    let input = Path::new(input_path);
    let output = Path::new(output_path);
    ensure_distinct(input, output, "Girdi ve cikti")?;
    let reader = File::open(input).map_err(|e| e.to_string())?;
    let (out_guard, out_file) = AtomicOutput::create(output)?;
    let mut writer = BufWriter::new(out_file);

    let result = match mode {
        "kaotik" => kaotik::decrypt_kaotik(reader, &mut writer, pwd),
        "aes" => kaotik::decrypt_aes(reader, &mut writer, pwd),
        "pq" => kaotik::keystore::unlock_stream(pwd, reader, &mut writer),
        "kyber" => {
            let key_path = key_path.filter(|k| !k.is_empty()).ok_or_else(|| "Kyber mode requires key_path".to_string())?;
            let key_path = Path::new(key_path);
            ensure_distinct(key_path, output, "Anahtar ve cikti")?;
            let mut key_reader = File::open(key_path).map_err(|e| e.to_string())?;
            kaotik::decrypt_kyber(reader, &mut writer, pwd, &mut key_reader)
        }
        _ => unreachable!(),
    };
    // Hata durumunda geçici dosya (yarım/doğrulanmamış düz metin) Drop'ta silinir.
    result.map_err(|e| e.to_string())?;
    finish(writer)?;
    out_guard.commit()?;
    Ok(mode)
}

#[tauri::command]
fn encrypt_file(
    input_path: String,
    output_path: String,
    password: String,
    mode: String,
    key_path: Option<String>,
) -> Result<String, String> {
    let mut pwd = password;
    let result = encrypt_inner(&input_path, &output_path, &pwd, &mode, key_path.as_deref());
    pwd.zeroize();
    let mode = result?;

    Ok(format!("Encrypt tamamlandi. mode={} output={}", mode, output_path))
}

#[tauri::command]
fn decrypt_file(
    input_path: String,
    output_path: String,
    password: String,
    mode: String,
    key_path: Option<String>,
) -> Result<String, String> {
    let mut pwd = password;
    let result = decrypt_inner(&input_path, &output_path, &pwd, &mode, key_path.as_deref());
    pwd.zeroize();
    let mode = result?;

    Ok(format!("Decrypt tamamlandi. mode={} output={}", mode, output_path))
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            validate_password_cmd,
            verify_file,
            encrypt_file,
            decrypt_file
        ])
        .run(tauri::generate_context!())
        .expect("error while running kaotik tauri application");
}
