//! Gizli baytlar için kilitli bellek (en iyi çaba): `mlock` (Unix) / `VirtualLock` (Windows) ile
//! sayfalar takas alanına (swap / pagefile / hazırda bekletme dosyası) yazılmaz; bırakılırken önce
//! sıfırlanır, sonra kilit kaldırılır. Kilit sınırı (RLIMIT_MEMLOCK) aşılırsa sessizce kilitsiz
//! devam eder: güvenlik kazancı ek bir katmandır, çalışma şartı değildir.
use std::collections::BTreeMap;
use std::io::Read;
use std::ops::Deref;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

/// Boyutu bilinmeyen kaynaklardan (boru, FIFO) okunabilecek en fazla bayt.
const STREAM_MAX: usize = 1 << 20;

/// Kilitli, büyümeyen gizli tampon.
pub struct Locked {
    buf: Zeroizing<Vec<u8>>,
    locked: bool,
}

impl Locked {
    /// `v` yeniden ayrılmadan kilitlenir (kapasite olduğu gibi kalır).
    pub fn new(v: Zeroizing<Vec<u8>>) -> Self {
        let locked = !v.is_empty() && lock(v.as_ptr(), v.capacity());
        Self { buf: v, locked }
    }

    /// Dosyayı tek ayırmayla okur: okuma sırasında yeniden ayırma olmaz, yani serbest bırakılmış
    /// bellekte sıfırlanmamış kopya kalmaz.
    pub fn read_file(path: &str) -> std::io::Result<Self> {
        let mut f = std::fs::File::open(path)?;
        let meta = f.metadata()?;
        // Normal dosyada boyut bilinir. Boru / FIFO / süreç ikamesi (`<(...)`) boyut bildirmez
        // (0 görünür): onlar için sabit bir üst sınır ayrılır.
        let len = if meta.is_file() { usize::try_from(meta.len()).unwrap_or(usize::MAX) } else { STREAM_MAX };
        if len > 1 << 24 {
            return Err(std::io::Error::other("Key file too large"));
        }
        let mut v = Zeroizing::new(Vec::with_capacity(len + 1));
        let cap = v.capacity();
        // Kapasite len+1: dosya tam okunurken ve EOF denenirken büyüme gerekmez.
        (&mut f).take(len as u64 + 1).read_to_end(&mut v)?;
        debug_assert_eq!(v.capacity(), cap, "no reallocation");
        if !meta.is_file() && v.len() > STREAM_MAX {
            return Err(std::io::Error::other("Key file too large"));
        }
        Ok(Self::new(v))
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Deref for Locked {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        let (ptr, cap) = (self.buf.as_ptr(), self.buf.capacity());
        // Kapasitenin tamamı (len ötesi dahil) sıfırlanır, sonra kilit kalkar.
        self.buf.zeroize();
        if self.locked {
            unlock(ptr, cap);
        }
    }
}

/// Kilit sayfa başınadır ve iç içe sayılmaz: aynı sayfadaki iki tampondan biri bırakılınca
/// `munlock` ötekinin kilidini de kaldırırdı. Sayfa başına sayaç tutulur; yalnızca son kullanan açar.
static PAGES: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

fn pages(p: *const u8, n: usize, size: usize) -> std::ops::RangeInclusive<usize> {
    let a = p as usize;
    a / size..=(a + n - 1) / size
}

/// `n > 0` olmalıdır.
fn lock(p: *const u8, n: usize) -> bool {
    let mut held = PAGES.lock().unwrap_or_else(|e| e.into_inner());
    if !sys::lock(p, n) {
        return false;
    }
    for pg in pages(p, n, sys::page_size()) {
        *held.entry(pg).or_insert(0) += 1;
    }
    true
}

/// Yalnızca [`lock`] başarılıysa, aynı aralıkla ve bellek hâlâ ayrılmışken çağrılır.
fn unlock(p: *const u8, n: usize) {
    let size = sys::page_size();
    let mut held = PAGES.lock().unwrap_or_else(|e| e.into_inner());
    for pg in pages(p, n, size) {
        if let Some(c) = held.get_mut(&pg) {
            *c -= 1;
            if *c == 0 {
                held.remove(&pg);
                sys::unlock((pg * size) as *const u8, size);
            }
        }
    }
}

#[cfg(all(unix, not(miri)))]
mod sys {
    pub fn page_size() -> usize {
        // SAFETY: yan etkisiz sorgu.
        usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096)
    }
    pub fn lock(p: *const u8, n: usize) -> bool {
        // SAFETY: p..p+n çağıranın sahip olduğu canlı bir ayırmadır.
        unsafe { libc::mlock(p.cast(), n) == 0 }
    }
    pub fn unlock(p: *const u8, n: usize) {
        // SAFETY: kilitlediğimiz, hâlâ eşlenmiş tam bir sayfa; munlock içeriğe dokunmaz.
        unsafe {
            libc::munlock(p.cast(), n);
        }
    }
}

#[cfg(all(windows, not(miri)))]
mod sys {
    /// Windows'un desteklediği tüm mimarilerde (x86, x64, ARM64) sayfa 4 KiB'dir.
    pub fn page_size() -> usize {
        4096
    }
    pub fn lock(p: *const u8, n: usize) -> bool {
        // SAFETY: p..p+n çağıranın sahip olduğu canlı bir ayırmadır.
        unsafe { windows_sys::Win32::System::Memory::VirtualLock(p.cast(), n) != 0 }
    }
    pub fn unlock(p: *const u8, n: usize) {
        // SAFETY: kilitlediğimiz, hâlâ eşlenmiş tam bir sayfa.
        unsafe {
            windows_sys::Win32::System::Memory::VirtualUnlock(p.cast(), n);
        }
    }
}

// Miri `mlock` / `VirtualLock` bilmez: orada kilit yok sayılır, sıfırlama ve sayaçlar yine sınanır.
#[cfg(any(miri, not(any(unix, windows))))]
mod sys {
    pub fn page_size() -> usize {
        4096
    }
    pub fn lock(_: *const u8, _: usize) -> bool {
        false
    }
    pub fn unlock(_: *const u8, _: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_buffer_reads_and_locks() {
        let path = std::env::temp_dir().join(format!("kaotik-memlock-{}", std::process::id()));
        std::fs::write(&path, b"gizli anahtar").unwrap();
        let b = Locked::read_file(path.to_str().unwrap()).unwrap();
        assert_eq!(&b[..], b"gizli anahtar");
        // Küçük tampon RLIMIT_MEMLOCK içinde kalır (Linux varsayılanı ≥ 64 KiB).
        #[cfg(all(target_os = "linux", not(miri)))]
        assert!(b.is_locked());
        drop(b);
        std::fs::remove_file(path).unwrap();
    }

    /// Aynı sayfadaki tamponlardan biri bırakılınca diğerleri kilitli kalmalı.
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_one_buffer_keeps_neighbours_locked() {
        let size = sys::page_size();
        let count = |b: &Locked| {
            let pg = b.as_ptr() as usize / size;
            PAGES.lock().unwrap().get(&pg).copied().unwrap_or(0)
        };
        // Çekirdeğin gözünden: adresi içeren eşlemenin kilitli boyutu.
        let kernel_locked = |b: &Locked| {
            let addr = b.as_ptr() as usize;
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            let mut inside = false;
            for l in smaps.lines() {
                if let Some((a, z)) = l.split(' ').next().and_then(|r| r.split_once('-')) {
                    if let (Ok(a), Ok(z)) = (usize::from_str_radix(a, 16), usize::from_str_radix(z, 16)) {
                        inside = (a..z).contains(&addr);
                    }
                }
                if inside && l.starts_with("Locked:") {
                    return !l.contains(" 0 kB");
                }
            }
            false
        };
        // 16 baytlık 64 tampon: çoğu aynı sayfayı paylaşır. RLIMIT_MEMLOCK çok düşükse sınanamaz.
        let mut v: Vec<_> = (0..64).map(|_| Locked::new(Zeroizing::new(vec![1u8; 16]))).collect();
        if !v.iter().all(Locked::is_locked) {
            eprintln!("skipped: RLIMIT_MEMLOCK too low");
            return;
        }
        let i = v.iter().position(|b| count(b) > 1).expect("two buffers share a page");
        let pg = v[i].as_ptr() as usize / size;
        let mut same: Vec<Locked> = Vec::new();
        while let Some(j) = v.iter().position(|b| b.as_ptr() as usize / size == pg) {
            same.push(v.swap_remove(j));
        }
        drop(v);
        let last = same.pop().unwrap();
        drop(same);
        assert!(count(&last) >= 1 && kernel_locked(&last), "neighbour lost its lock");
    }

    /// Boyut bildirmeyen kaynak (FIFO, `<(...)` gibi): tamamı okunur, sınır aşılırsa hata.
    #[cfg(unix)]
    #[test]
    fn reads_fifo_fully_and_bounds_it() {
        let dir = std::env::temp_dir().join(format!("kaotik-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, data) in [("small", vec![7u8; 5000]), ("big", vec![1u8; STREAM_MAX + 1])] {
            let path = dir.join(name);
            let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: geçerli, NUL ile biten yol.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            let (p2, d2) = (path.clone(), data.clone());
            let w = std::thread::spawn(move || {
                use std::io::Write;
                // Okuyucu erken kapanırsa (sınır aşımı) yazma hatası beklenir.
                let _ = std::fs::OpenOptions::new().write(true).open(&p2).and_then(|mut f| f.write_all(&d2));
            });
            let r = Locked::read_file(path.to_str().unwrap());
            if data.len() <= STREAM_MAX {
                assert_eq!(&r.unwrap()[..], &data[..]);
            } else {
                assert!(r.is_err(), "over-limit stream must be refused");
            }
            w.join().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
