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

/// Kilitli sayfa → onu kullanan canlı tampon sayısı. İşletim sistemi kilitleri **saymaz**: aynı
/// sayfayı paylaşan iki tampondan (küçük anahtarlar hep öyledir) biri bırakılınca sayfanın kilidi
/// tümüyle kalkar ve diğeri takasa açılırdı. Sayfa ancak son kullanıcısıyla birlikte çözülür.
static PAGES: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

fn pages(p: *const u8, n: usize) -> std::ops::RangeInclusive<usize> {
    let size = sys::page_size();
    p as usize / size..=(p as usize + n - 1) / size
}

/// `n` > 0.
fn lock(p: *const u8, n: usize) -> bool {
    let mut held = PAGES.lock().unwrap_or_else(|e| e.into_inner());
    let ok = sys::lock(p, n);
    if ok {
        pages(p, n).for_each(|page| *held.entry(page).or_default() += 1);
    }
    ok
}

/// Yalnızca başarılı bir [`lock`] ile aynı aralık için.
fn unlock(p: *const u8, n: usize) {
    let mut held = PAGES.lock().unwrap_or_else(|e| e.into_inner());
    for page in pages(p, n) {
        let users = held.get_mut(&page).expect("page was counted by lock");
        *users -= 1;
        if *users == 0 {
            held.remove(&page);
            sys::unlock_page(page * sys::page_size());
        }
    }
}

#[cfg(all(unix, not(miri)))]
mod sys {
    pub fn page_size() -> usize {
        // SAFETY: yan etkisiz sorgu.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }
    pub fn lock(p: *const u8, n: usize) -> bool {
        // SAFETY: p..p+n çağıranın sahip olduğu canlı bir ayırmadır.
        unsafe { libc::mlock(p.cast(), n) == 0 }
    }
    pub fn unlock_page(addr: usize) {
        // SAFETY: munlock belleğe dokunmaz; adres daha önce kilitlenmiş bir sayfadır.
        unsafe {
            libc::munlock(addr as *const _, 1);
        }
    }
}

#[cfg(all(windows, not(miri)))]
mod sys {
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    /// Windows'un desteklenen tüm mimarilerinde 4 KiB.
    pub fn page_size() -> usize {
        4096
    }
    pub fn lock(p: *const u8, n: usize) -> bool {
        // SAFETY: p..p+n çağıranın sahip olduğu canlı bir ayırmadır.
        unsafe { VirtualLock(p.cast(), n) != 0 }
    }
    pub fn unlock_page(addr: usize) {
        // SAFETY: VirtualUnlock belleğe dokunmaz; adres daha önce kilitlenmiş bir sayfadır.
        unsafe {
            VirtualUnlock(addr as *const _, 1);
        }
    }
}

// Miri `mlock` / `VirtualLock` bilmez: orada kilit yok sayılır, sıfırlama ve sayaçlar yine sınanır.
#[cfg(any(miri, not(any(unix, windows))))]
mod sys {
    pub fn page_size() -> usize {
        1 << 16
    }
    pub fn lock(_: *const u8, _: usize) -> bool {
        false
    }
    pub fn unlock_page(_: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Çekirdeğe göre bu adresin sayfası kilitli mi (`/proc/self/smaps`, VmFlags `lo`)?
    #[cfg(target_os = "linux")]
    fn kernel_says_locked(addr: usize) -> bool {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        for line in smaps.lines() {
            let range = line.split(' ').next().and_then(|r| r.split_once('-'));
            let hex = |s: &str| usize::from_str_radix(s, 16).ok();
            if let Some((Some(a), Some(b))) = range.map(|(a, b)| (hex(a), hex(b))) {
                inside = (a..b).contains(&addr);
            } else if let (true, Some(flags)) = (inside, line.strip_prefix("VmFlags:")) {
                return flags.split(' ').any(|f| f == "lo");
            }
        }
        panic!("address not mapped");
    }

    /// Aynı sayfadaki iki anahtardan biri bırakılınca diğeri kilitli kalmalı; sonuncuyla kilit kalkmalı.
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_one_buffer_keeps_its_page_neighbour_locked() {
        // Başka testlerin tamponlarıyla paylaşılmayan, sayfaya hizalı üç sayfa.
        let size = sys::page_size();
        let layout = std::alloc::Layout::from_size_align(3 * size, size).unwrap();
        // SAFETY: boyu sıfır olmayan geçerli düzen; sonda aynı düzenle bırakılır.
        let base = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!base.is_null());
        let at = |ofs: usize| (base as usize + ofs) as *const u8;
        let state = || [0, 1, 2].map(|i| kernel_says_locked(base as usize + i * size));

        assert!(lock(at(100), 64) && lock(at(200), 64), "same page");
        // İlk sayfanın son baytından üçüncünün ilk baytına kadar.
        assert!(lock(at(size - 1), size + 2));
        assert_eq!(state(), [true; 3]);
        unlock(at(100), 64);
        assert_eq!(state(), [true; 3]);
        unlock(at(size - 1), size + 2);
        assert_eq!(state(), [true, false, false], "the neighbour is still locked");
        unlock(at(200), 64);
        assert_eq!(state(), [false; 3]);
        // Tam sayfa sonunda biten tampon sonraki sayfayı saymaz: oradaki komşu bırakılınca çözülür.
        assert!(lock(at(size - 64), 64) && lock(at(size), 64));
        unlock(at(size), 64);
        assert_eq!(state(), [true, false, false]);
        unlock(at(size - 64), 64);
        assert_eq!(state(), [false; 3]);
        // SAFETY: yukarıdaki ayırma.
        unsafe { std::alloc::dealloc(base, layout) };
    }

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

    /// Normal dosyada sınır tam 16 MiB; boş tampon kilitlenmez.
    #[test]
    fn regular_file_limit_is_exact_and_empty_is_unlocked() {
        let path = std::env::temp_dir().join(format!("kaotik-memlock-big-{}", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(1 << 24).unwrap();
        assert_eq!(Locked::read_file(path.to_str().unwrap()).unwrap().len(), 1 << 24);
        f.set_len((1 << 24) + 1).unwrap();
        assert!(Locked::read_file(path.to_str().unwrap()).is_err());
        drop(f);
        std::fs::remove_file(path).unwrap();
        assert!(!Locked::new(Zeroizing::new(Vec::new())).is_locked());
    }

    /// Bırakılan tampon sayfa sayacından düşer (kilit kalkar). 1 MiB'lik tampon ayrıcı tarafından ayrı
    /// eşlenir: sayfalarını başka testin tamponu paylaşmaz.
    #[cfg(all(unix, not(miri)))]
    #[test]
    fn dropping_the_only_user_unlocks_its_pages() {
        let b = Locked::new(Zeroizing::new(vec![3u8; 1 << 20]));
        if !b.is_locked() {
            eprintln!("skipped: RLIMIT_MEMLOCK too low");
            return;
        }
        let size = sys::page_size();
        let (first, last) = (b.as_ptr() as usize / size, (b.as_ptr() as usize + (1 << 20) - 1) / size);
        let held = |pg| PAGES.lock().unwrap().get(&pg).copied();
        // Çekirdeğin gördüğü kilit üstteki testlerde; burada sayaç (ASan `mlock`'u yutar ama sayaç yine işler).
        assert_eq!((held(first), held(last)), (Some(1), Some(1)));
        drop(b);
        assert_eq!((held(first), held(last)), (None, None));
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
        assert_eq!(STREAM_MAX, 1 << 20);
        for (name, data, ok) in [("small", vec![7u8; 5000], true), ("limit", vec![2u8; STREAM_MAX], true), ("big", vec![1u8; STREAM_MAX + 1], false)] {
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
            if ok {
                assert_eq!(&r.unwrap()[..], &data[..]);
            } else {
                assert!(r.is_err(), "over-limit stream must be refused");
            }
            w.join().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
