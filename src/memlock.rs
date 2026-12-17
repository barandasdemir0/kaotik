//! Gizli baytlar için kilitli bellek (en iyi çaba): `mlock` (Unix) / `VirtualLock` (Windows) ile
//! sayfalar takas alanına (swap / pagefile / hazırda bekletme dosyası) yazılmaz; bırakılırken önce
//! sıfırlanır, sonra kilit kaldırılır. Kilit sınırı (RLIMIT_MEMLOCK) aşılırsa sessizce kilitsiz
//! devam eder: güvenlik kazancı ek bir katmandır, çalışma şartı değildir.
use std::io::Read;
use std::ops::Deref;
use zeroize::{Zeroize, Zeroizing};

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
        let len = usize::try_from(f.metadata()?.len()).unwrap_or(usize::MAX);
        if len > 1 << 24 {
            return Err(std::io::Error::other("Key file too large"));
        }
        let mut v = Zeroizing::new(Vec::with_capacity(len + 1));
        // Kapasite len+1: dosya tam okunurken ve EOF denenirken büyüme gerekmez.
        (&mut f).take(len as u64 + 1).read_to_end(&mut v)?;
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

#[cfg(unix)]
fn lock(p: *const u8, n: usize) -> bool {
    // SAFETY: p..p+n bu nesnenin sahip olduğu canlı bir ayırmadır.
    unsafe { libc::mlock(p.cast(), n) == 0 }
}
#[cfg(unix)]
fn unlock(p: *const u8, n: usize) {
    // SAFETY: aynı aralık, hâlâ ayrılmış (Vec henüz düşmedi).
    unsafe {
        libc::munlock(p.cast(), n);
    }
}

#[cfg(windows)]
fn lock(p: *const u8, n: usize) -> bool {
    // SAFETY: p..p+n bu nesnenin sahip olduğu canlı bir ayırmadır.
    unsafe { windows_sys::Win32::System::Memory::VirtualLock(p.cast(), n) != 0 }
}
#[cfg(windows)]
fn unlock(p: *const u8, n: usize) {
    // SAFETY: aynı aralık, hâlâ ayrılmış.
    unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(p.cast(), n);
    }
}

#[cfg(not(any(unix, windows)))]
fn lock(_: *const u8, _: usize) -> bool {
    false
}
#[cfg(not(any(unix, windows)))]
fn unlock(_: *const u8, _: usize) {}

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
        #[cfg(target_os = "linux")]
        assert!(b.is_locked());
        drop(b);
        std::fs::remove_file(path).unwrap();
    }
}
