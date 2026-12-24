//! Çipin sağladığı rastgelelik ve yığın temizliği.
use crate::error::{Error, Result};

extern "C" {
    /// **Program tanımlar:** `len` baytı çipin donanım üretecinden (TRNG) doldurur, başarıda 0 döner.
    /// Bütün anahtarların güvenliği buna dayanır: sabit tohumlu bir sözde rastgele üreteç (Arduino
    /// `random()`) anahtarları tahmin edilebilir yapar.
    pub fn kaotik_random(buf: *mut u8, len: usize) -> i32;
}

pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    // SAFETY: `buf` geçerli ve yazılabilir `len` bayttır.
    if unsafe { kaotik_random(buf.as_mut_ptr(), buf.len()) } != 0 {
        return Err(Error::Crypto("Hardware random generator failed".into()));
    }
    // Bozuk ya da başlatılmamış üreteç: hep aynı baytı veren kaynak reddedilir.
    if buf.len() >= 16 && buf.iter().all(|b| *b == buf[0]) {
        return Err(Error::Crypto("Hardware random generator is stuck".into()));
    }
    Ok(())
}

/// Sıfırlar hassas bellek; derleyici bu yazımı eleyemez (`zeroize`).
pub fn secure_zero(buf: &mut [u8]) {
    zeroize::Zeroize::zeroize(buf);
}

// Silinen derinlikler (bkz. ana kütüphane). Çipte RAM az: her biri işlemin ölçülen kullanımı kadardır
// (`chip_test`), böylece silme en yüksek yığın gereksinimini artırmaz.
const STACK_WIPE: usize = 4 * 1024;
pub(crate) const KEM_STACK: usize = 56 * 1024;
pub(crate) const SLH_STACK: usize = 160 * 1024;
pub(crate) const DEEP_STACK: usize = 288 * 1024;

pub(crate) fn clean_stack<T>(f: impl FnOnce() -> T) -> T {
    clean_depth::<STACK_WIPE, T>(f)
}

/// `f`'yi çalıştırır, kullandığı yığın bölgesini önce ve sonra sıfırlar (bkz. ana kütüphane).
pub(crate) fn clean_depth<const N: usize, T>(f: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn run<T>(f: impl FnOnce() -> T) -> T {
        f()
    }
    #[inline(never)]
    fn wipe<const N: usize>() {
        core::hint::black_box(&mut [0u8; N]);
    }
    wipe::<N>();
    let r = run(f);
    wipe::<N>();
    r
}
