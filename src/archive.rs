//! Klasör şifreleme için basit, akışlı arşiv. **Dosya adları, klasör yapısı ve dosya boyutları
//! şifrenin içindedir**: dışarıdan yalnızca toplam (PADMÉ ile yuvarlanmış) boyut görünür.
//!
//! Biçim: `"KDIR" || sürüm || kayıt* || 0`. Kayıt: `tür(1: klasör, 2: dosya) || yol_uz(u16 BE) ||
//! yol || izin(u32 BE) || [v2: değişiklik zamanı(i64 BE, Unix saniyesi)] || [dosyada: boyut(u64 BE)
//! || içerik]`. Yol `/` ayraçlı, göreli, UTF-8'dir. Yazılan sürüm 2'dir (zamanlar korunur); sürüm 1
//! arşivleri okunmaya devam eder.
//!
//! Açarken (bkz. [`extract`]) kötü niyetli arşive karşı: mutlak yol, `..`, `.`, boş bileşen, `\`,
//! `:`, NUL, aynı yolun iki kez yazılması reddedilir; sembolik bağ hiç oluşturulmaz; izinlerden
//! setuid/setgid/sticky bitleri atılır. Hedef klasör önceden var olmamalıdır.
use crate::error::{Error, Result};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Çerçeve katmanındaki üst bilgi: "içerik bir klasör arşividir".
pub const DIR_META: &[u8] = b"kaotik-dir-v1";
const MAGIC_V1: &[u8; 5] = b"KDIR\x01";
const MAGIC: &[u8; 5] = b"KDIR\x02";
const TAG_END: u8 = 0;
const TAG_DIR: u8 = 1;
const TAG_FILE: u8 = 2;
const MAX_PATH: usize = 4096;
const MAX_COMPONENT: usize = 255;

struct Entry {
    rel: String,
    abs: PathBuf,
    is_dir: bool,
    mode: u32,
    mtime: i64,
    size: u64,
}

fn mtime_of(md: &std::fs::Metadata) -> i64 {
    match md.modified().map(|t| t.duration_since(std::time::UNIX_EPOCH)) {
        Ok(Ok(d)) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Ok(Err(e)) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn system_time(secs: i64) -> std::time::SystemTime {
    let d = std::time::Duration::from_secs(secs.unsigned_abs());
    let e = std::time::UNIX_EPOCH;
    if secs >= 0 { e.checked_add(d) } else { e.checked_sub(d) }.unwrap_or(e)
}

fn mode_of(md: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        if md.is_dir() {
            0o755
        } else if md.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

fn walk(root: &Path, rel: &str, out: &mut Vec<Entry>) -> Result<()> {
    let mut items: Vec<_> = std::fs::read_dir(root.join(rel))?.collect::<io::Result<_>>()?;
    items.sort_by_key(|e| e.file_name());
    for it in items {
        let name = it
            .file_name()
            .into_string()
            .map_err(|n| Error::Format(format!("File name is not UTF-8: {}", n.to_string_lossy())))?;
        let rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        if safe_rel_path(&rel).is_none() {
            return Err(Error::Format(format!("Unsupported file name: {rel}")));
        }
        let md = std::fs::symlink_metadata(it.path())?;
        let ft = md.file_type();
        if ft.is_dir() {
            let (mode, mtime) = (mode_of(&md), mtime_of(&md));
            out.push(Entry { rel: rel.clone(), abs: it.path(), is_dir: true, mode, mtime, size: 0 });
            walk(root, &rel, out)?;
        } else if ft.is_file() {
            let (mode, mtime) = (mode_of(&md), mtime_of(&md));
            out.push(Entry { rel, abs: it.path(), is_dir: false, mode, mtime, size: md.len() });
        } else {
            // Sembolik bağlar ve özel dosyalar: sessizce atlamak veri kaybı olur, izlemek klasör
            // dışına çıkabilir → açıkça reddet.
            return Err(Error::Format(format!("Symlinks and special files are not supported: {rel}")));
        }
    }
    Ok(())
}

/// Klasörü arşiv akışı olarak okuyan `Read` (dosyalar sırayla, sabit bellekle okunur).
pub struct DirReader {
    entries: std::vec::IntoIter<Entry>,
    buf: Vec<u8>,
    pos: usize,
    file: Option<(File, u64, String)>,
    finished: bool,
}

impl DirReader {
    pub fn new(root: &Path) -> Result<Self> {
        if !std::fs::symlink_metadata(root)?.is_dir() {
            return Err(Error::Format("Not a directory".into()));
        }
        let mut entries = Vec::new();
        walk(root, "", &mut entries)?;
        Ok(Self { entries: entries.into_iter(), buf: MAGIC.to_vec(), pos: 0, file: None, finished: false })
    }

    /// Sonraki kaydın başlığını `buf`'a koyar.
    fn next_header(&mut self) -> io::Result<()> {
        self.buf.clear();
        self.pos = 0;
        match self.entries.next() {
            None => {
                self.buf.push(TAG_END);
                self.finished = true;
            }
            Some(e) => {
                self.buf.push(if e.is_dir { TAG_DIR } else { TAG_FILE });
                self.buf.extend_from_slice(&(e.rel.len() as u16).to_be_bytes());
                self.buf.extend_from_slice(e.rel.as_bytes());
                self.buf.extend_from_slice(&e.mode.to_be_bytes());
                self.buf.extend_from_slice(&e.mtime.to_be_bytes());
                if !e.is_dir {
                    self.buf.extend_from_slice(&e.size.to_be_bytes());
                    // Tarama ile açma arasında dosya sembolik bağla değiştirilmiş olabilir: bağ
                    // izlenmez, açılan şeyin hâlâ aynı boyda normal dosya olduğu doğrulanır.
                    let mut o = std::fs::OpenOptions::new();
                    o.read(true);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW | libc::O_NONBLOCK);
                    let f = o.open(&e.abs)?;
                    let md = f.metadata()?;
                    if !md.is_file() || md.len() != e.size {
                        return Err(io::Error::other(format!("File changed while reading: {}", e.rel)));
                    }
                    self.file = Some((f, e.size, e.rel));
                }
            }
        }
        Ok(())
    }
}

impl Read for DirReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.buf.len() {
                let n = out.len().min(self.buf.len() - self.pos);
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if let Some((f, left, rel)) = &mut self.file {
                if *left == 0 {
                    // Dosya okunurken büyüdüyse sessizce kesilmesin.
                    let mut extra = [0u8; 1];
                    if f.read(&mut extra)? != 0 {
                        return Err(io::Error::other(format!("File changed while reading: {rel}")));
                    }
                    self.file = None;
                    continue;
                }
                let want = out.len().min(usize::try_from(*left).unwrap_or(usize::MAX));
                let n = f.read(&mut out[..want])?;
                if n == 0 {
                    // Dosya okunurken küçüldü: arşiv tutarsız olurdu.
                    return Err(io::Error::other(format!("File changed while reading: {rel}")));
                }
                *left -= n as u64;
                return Ok(n);
            }
            if self.finished {
                return Ok(0);
            }
            self.next_header()?;
        }
    }
}

/// Arşivdeki yolu güvenli bir göreli yola çevirir; tehlikeli her biçimde `None`.
/// Windows'un ayrılmış aygıt adı mı (`NUL`, `CON`, `COM1.txt`, `lpt²` …)? Bu adlar her klasörde
/// aygıtı gösterir: yazılan veri dosyaya değil aygıta gider.
pub fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split(['.', ':']).next().unwrap_or("").trim_end().to_ascii_uppercase();
    let port = |pre: &str| {
        stem.strip_prefix(pre)
            .is_some_and(|d| matches!(d, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
    };
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || port("COM") || port("LPT")
}

/// Arşivdeki göreli yol güvenli mi: mutlak yol, `..`, ayırıcı, denetim karakteri ve (Windows'ta)
/// aygıt adı reddedilir. Aygıt adları yalnızca Windows'ta reddedilir: başka sistemlerde sıradan
/// dosya adıdır ve oralarda yazılmış arşivler açılmaya devam eder.
pub fn safe_rel_path(p: &str) -> Option<PathBuf> {
    if p.is_empty() || p.len() > MAX_PATH {
        return None;
    }
    let mut out = PathBuf::new();
    for c in p.split('/') {
        let bad = c.is_empty()
            || c == "."
            || c == ".."
            || c.len() > MAX_COMPONENT
            || c.contains(['\\', ':', '\0'])
            || c.chars().any(|ch| ch.is_control())
            || (cfg!(windows) && is_windows_device_name(c));
        if bad {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

/// Arşivi `dest` klasörüne açar (`dest` var olmamalı). Dönen değer: (klasör, dosya) sayısı.
/// Hata olursa yarım açılmış `dest` silinir. `dest` önce oluşturulur (varsa hata): yalnızca bu
/// çağrının oluşturduğu klasör silinir, aynı ada yarışan başka bir işinki değil.
pub fn extract<R: Read>(r: R, dest: &Path) -> Result<(u64, u64)> {
    // İzinler açma sürerken de dar tutulur: kökün izni arşivde yoktur ve dosyaların kendi izinleri
    // ancak tamamlanınca verilir; tek dosya çıktısı gibi başkalarına kapalı başlar.
    private_dir(dest)?;
    let res = extract_inner(r, dest);
    if res.is_err() {
        let _ = std::fs::remove_dir_all(dest);
    }
    res
}

fn extract_inner<R: Read>(mut r: R, dest: &Path) -> Result<(u64, u64)> {
    let bad = |m: &str| Error::Format(format!("Invalid folder archive: {m}"));
    let mut magic = [0u8; 5];
    r.read_exact(&mut magic).map_err(|_| bad("header"))?;
    let has_time = match &magic {
        m if m == MAGIC => true,
        m if m == MAGIC_V1 => false,
        _ => return Err(bad("header")),
    };
    // Klasör zamanları en sonda, içten dışa ayarlanır (içine dosya yazmak zamanı değiştirir).
    let mut dir_times: Vec<(PathBuf, i64)> = Vec::new();
    let (mut dirs, mut files) = (0u64, 0u64);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let mut tag = [0u8; 1];
        r.read_exact(&mut tag).map_err(|_| bad("truncated"))?;
        if tag[0] == TAG_END {
            break;
        }
        if tag[0] != TAG_DIR && tag[0] != TAG_FILE {
            return Err(bad("unknown entry"));
        }
        let mut l = [0u8; 2];
        r.read_exact(&mut l).map_err(|_| bad("truncated"))?;
        let mut name = vec![0u8; u16::from_be_bytes(l) as usize];
        r.read_exact(&mut name).map_err(|_| bad("truncated"))?;
        let name = String::from_utf8(name).map_err(|_| bad("path is not UTF-8"))?;
        let rel = safe_rel_path(&name).ok_or_else(|| bad(&format!("unsafe path {name:?}")))?;
        let mut m = [0u8; 4];
        r.read_exact(&mut m).map_err(|_| bad("truncated"))?;
        let mode = u32::from_be_bytes(m) & 0o777;
        let mtime = if has_time {
            let mut t = [0u8; 8];
            r.read_exact(&mut t).map_err(|_| bad("truncated"))?;
            Some(i64::from_be_bytes(t))
        } else {
            None
        };
        let path = dest.join(&rel);
        // Üst klasör arşivde önceden oluşturulmuş olmalı (dest içinde, bizim oluşturduğumuz;
        // sembolik bağ oluşturulmadığından dışarı çıkılamaz).
        let parent_ok = rel.parent().is_none_or(|p| p.as_os_str().is_empty() || dest.join(p).is_dir());
        if !parent_ok {
            return Err(bad(&format!("missing parent folder for {name:?}")));
        }
        if tag[0] == TAG_DIR {
            private_dir(&path).map_err(|_| bad(&format!("duplicate or invalid folder {name:?}")))?;
            set_mode(&path, mode | 0o700)?;
            if let Some(t) = mtime {
                dir_times.push((path.clone(), t));
            }
            dirs += 1;
            continue;
        }
        let mut s = [0u8; 8];
        r.read_exact(&mut s).map_err(|_| bad("truncated"))?;
        let mut left = u64::from_be_bytes(s);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts
            .open(&path)
            .map_err(|_| bad(&format!("duplicate or invalid file {name:?}")))?;
        while left > 0 {
            let n = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            r.read_exact(&mut buf[..n]).map_err(|_| bad("truncated"))?;
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
        if let Some(t) = mtime {
            // Zaman korunamazsa (ör. dosya sistemi desteklemiyor) veri yine de tamdır.
            let _ = f.set_modified(system_time(t));
        }
        drop(f);
        set_mode(&path, mode)?;
        files += 1;
    }
    let mut extra = [0u8; 1];
    if crate::stream::fill(&mut r, &mut extra)? != 0 {
        return Err(bad("trailing data"));
    }
    for (p, t) in dir_times.iter().rev() {
        set_dir_mtime(p, *t);
    }
    Ok((dirs, files))
}

fn private_dir(p: &Path) -> std::io::Result<()> {
    #[allow(unused_mut)]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p)
}

fn set_dir_mtime(p: &Path, t: i64) {
    // Windows'ta std ile klasör açılamaz; orada klasör zamanı korunmaz (dosyalarınki korunur).
    #[cfg(unix)]
    if let Ok(f) = File::open(p) {
        let _ = f.set_modified(system_time(t));
    }
    #[cfg(not(unix))]
    let _ = (p, t);
}

fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        if mode & 0o200 == 0 {
            let mut perm = std::fs::metadata(p)?.permissions();
            perm.set_readonly(true);
            std::fs::set_permissions(p, perm)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let mut r = [0u8; 8];
        crate::crypto::random_bytes(&mut r).unwrap();
        std::env::temp_dir().join(format!("kaotik-{name}-{}", u64::from_le_bytes(r)))
    }

    fn archive(entries: &[(u8, &str, &[u8])]) -> Vec<u8> {
        let mut v = MAGIC_V1.to_vec(); // eski biçim: v1 hâlâ okunmalı
        for (t, p, c) in entries {
            v.push(*t);
            v.extend_from_slice(&(p.len() as u16).to_be_bytes());
            v.extend_from_slice(p.as_bytes());
            v.extend_from_slice(&0o644u32.to_be_bytes());
            if *t == TAG_FILE {
                v.extend_from_slice(&(c.len() as u64).to_be_bytes());
                v.extend_from_slice(c);
            }
        }
        v.push(TAG_END);
        v
    }

    #[test]
    fn path_limits_and_time_conversion() {
        assert!(safe_rel_path("").is_none());
        for n in ["CON", "nul", "Com1.txt", "LPT²", "aux .log", "CONIN$"] {
            assert!(is_windows_device_name(n), "{n}");
            assert_eq!(safe_rel_path(&format!("d/{n}")).is_none(), cfg!(windows), "{n}");
        }
        for n in ["CONSOLE", "COM10", "nul_", "a.con", "LPT"] {
            assert!(!is_windows_device_name(n), "{n}");
        }
        let comp = "a".repeat(MAX_COMPONENT);
        assert!(safe_rel_path(&comp).is_some());
        assert!(safe_rel_path(&format!("{comp}a")).is_none());
        // Toplam uzunluk sınırı: tam MAX_PATH kabul, bir fazlası ret.
        let mut p = String::new();
        while p.len() + 101 <= MAX_PATH {
            p.push_str(&"b".repeat(100));
            p.push('/');
        }
        p.push_str(&"c".repeat(MAX_PATH - p.len()));
        assert_eq!(p.len(), MAX_PATH);
        assert!(safe_rel_path(&p).is_some());
        assert!(safe_rel_path(&format!("{p}c")).is_none());
        let e = std::time::UNIX_EPOCH;
        let s = std::time::Duration::from_secs(5);
        assert_eq!(system_time(5), e + s);
        assert_eq!(system_time(-5), e - s);
        assert_eq!(system_time(0), e);
    }

    #[cfg(unix)]
    #[test]
    fn file_modes_survive_roundtrip() {
        use std::os::unix::fs::PermissionsExt;
        let src = tmp("mode");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("x"), b"x").unwrap();
        std::fs::set_permissions(src.join("x"), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(mode_of(&std::fs::metadata(src.join("x")).unwrap()), 0o640);
        let mut ar = Vec::new();
        DirReader::new(&src).unwrap().read_to_end(&mut ar).unwrap();
        let dst = tmp("mode-dst");
        extract(&ar[..], &dst).unwrap();
        let m = std::fs::metadata(dst.join("x")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o640);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn roundtrip_tree() {
        let src = tmp("src");
        std::fs::create_dir_all(src.join("a/b")).unwrap();
        std::fs::create_dir(src.join("empty")).unwrap();
        std::fs::write(src.join("kök.txt"), b"root").unwrap();
        std::fs::write(src.join("a/b/big.bin"), vec![7u8; 200_000]).unwrap();
        std::fs::write(src.join("a/zero"), b"").unwrap();
        let old = system_time(1_000_000_000); // 2001-09-09
        let f = std::fs::OpenOptions::new().write(true).open(src.join("kök.txt")).unwrap();
        f.set_modified(old).unwrap();
        drop(f);
        #[cfg(unix)]
        File::open(src.join("a")).unwrap().set_modified(system_time(-86_400)).unwrap();
        let mut ar = Vec::new();
        DirReader::new(&src).unwrap().read_to_end(&mut ar).unwrap();
        let dst = tmp("dst");
        assert_eq!(extract(&ar[..], &dst).unwrap(), (3, 3));
        assert_eq!(std::fs::read(dst.join("kök.txt")).unwrap(), b"root");
        assert_eq!(std::fs::read(dst.join("a/b/big.bin")).unwrap(), vec![7u8; 200_000]);
        assert!(std::fs::read(dst.join("a/zero")).unwrap().is_empty());
        assert!(dst.join("empty").is_dir());
        let mt = |p: &str| mtime_of(&std::fs::metadata(dst.join(p)).unwrap());
        assert_eq!(mt("kök.txt"), 1_000_000_000);
        #[cfg(unix)]
        assert_eq!(mt("a"), -86_400); // klasör, içine dosya yazıldıktan sonra da korunur
        // Hedef zaten varsa üzerine yazılmaz.
        assert!(extract(&ar[..], &dst).is_err());
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn rejects_malicious_archives() {
        let evil: &[&[(u8, &str, &[u8])]] = &[
            &[(TAG_FILE, "../escape", b"x")],
            &[(TAG_FILE, "/etc/passwd", b"x")],
            &[(TAG_DIR, "a", b""), (TAG_FILE, "a/../../x", b"x")],
            &[(TAG_FILE, "a\\..\\x", b"x")],
            &[(TAG_FILE, "C:x", b"x")],
            &[(TAG_FILE, "./x", b"x")],
            &[(TAG_FILE, "x//y", b"x")],
            &[(TAG_FILE, "x", b"1"), (TAG_FILE, "x", b"2")],
            &[(TAG_FILE, "nodir/x", b"x")],
            &[(TAG_FILE, "", b"x")],
        ];
        for (i, e) in evil.iter().enumerate() {
            let dst = tmp("evil");
            assert!(extract(&archive(e)[..], &dst).is_err(), "case {i}");
            let _ = std::fs::remove_dir_all(&dst);
        }
        // Kesik ve fazlalıklı arşiv.
        let good = archive(&[(TAG_FILE, "ok", b"data")]);
        for bad in [&good[..good.len() - 1], &[&good[..], b"z"].concat()[..]] {
            let dst = tmp("trunc");
            assert!(extract(bad, &dst).is_err());
            let _ = std::fs::remove_dir_all(&dst);
        }
    }

    #[test]
    fn headers_cleanup_and_mode_bits() {
        // v1 (zamansız) okunur; bilinmeyen sürüm reddedilir.
        let good = archive(&[(TAG_DIR, "d", b""), (TAG_FILE, "d/ok", b"data")]);
        let dst = tmp("v1");
        assert_eq!(extract(&good[..], &dst).unwrap(), (1, 1));
        assert_eq!(std::fs::read(dst.join("d/ok")).unwrap(), b"data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = |p: &str| std::fs::metadata(dst.join(p)).unwrap().permissions().mode() & 0o7777;
            assert_eq!(m("d/ok"), 0o644);
            assert_eq!(m("d"), 0o744); // klasöre sahibi her zaman girebilir
        }
        // Var olan hedef: hata verir ama içine dokunulmaz.
        assert!(extract(&good[..], &dst).is_err());
        assert_eq!(std::fs::read(dst.join("d/ok")).unwrap(), b"data");
        let _ = std::fs::remove_dir_all(&dst);
        let mut wrong = good.clone();
        wrong[4] = 3;
        let dst = tmp("v3");
        assert!(extract(&wrong[..], &dst).is_err());
        assert!(!dst.exists());
        // Yarıda kalan açma: yeni oluşturulan hedef silinir.
        let dst = tmp("half");
        assert!(extract(&good[..good.len() - 1], &dst).is_err());
        assert!(!dst.exists());
        // Mod alanındaki fazladan bitler yok sayılır.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut v = MAGIC_V1.to_vec();
            v.push(TAG_FILE);
            v.extend_from_slice(&1u16.to_be_bytes());
            v.push(b'f');
            v.extend_from_slice(&0o104_600u32.to_be_bytes());
            v.extend_from_slice(&0u64.to_be_bytes());
            v.push(TAG_END);
            let dst = tmp("modebits");
            extract(&v[..], &dst).unwrap();
            assert_eq!(std::fs::metadata(dst.join("f")).unwrap().permissions().mode() & 0o7777, 0o600);
            let _ = std::fs::remove_dir_all(&dst);
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused_when_packing() {
        let src = tmp("link");
        std::fs::create_dir(&src).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("l")).unwrap();
        assert!(DirReader::new(&src).is_err());
        let _ = std::fs::remove_dir_all(&src);
    }
}
