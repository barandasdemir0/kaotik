//! Bağımlılıksız veri paralelliği (`std::thread::scope`).
//!
//! Parça (chunk) tabanlı şifrelemelerde her parça bağımsızdır (nonce = sayaç): parçalar
//! çekirdeklere dağıtılır, çıktı yine **sırayla** yazılır; sonuç tek çekirdekli işlemle bayt
//! bayt aynıdır. Veri yarışı derleyici tarafından engellenir (`Send`/`Sync`), `unsafe` yoktur.
//! wasm32 gibi iş parçacığı olmayan hedeflerde otomatik olarak tek çekirdeğe düşer.
use crate::error::{Error, Result};

/// Kullanılacak iş parçacığı sayısı (en fazla 16).
pub(crate) fn workers() -> usize {
    #[cfg(target_arch = "wasm32")]
    {
        1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(16)
    }
}

/// Bir toplu işte (batch) okunacak parça sayısı: iş parçacığı başlatma maliyeti iş yükünün
/// ~%1'inin altında kalsın diye çekirdek başına 32 parça (64 KiB parçalarla ~2 MiB/çekirdek).
pub(crate) fn batch_len() -> usize {
    let w = workers();
    if w <= 1 {
        1
    } else {
        w * 32
    }
}

/// `f`'yi öğeler üzerinde paralel çalıştırır (bitişik bölümlere ayırarak). İlk hatayı döndürür.
pub(crate) fn for_each_mut<T, F>(items: &mut [T], f: F) -> Result<()>
where
    T: Send,
    F: Fn(&mut T) -> Result<()> + Sync,
{
    let w = workers().min(items.len());
    if w <= 1 {
        return items.iter_mut().try_for_each(&f);
    }
    let per = items.len().div_ceil(w);
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks_mut(per)
            .map(|part| s.spawn(move || part.iter_mut().try_for_each(f)))
            .collect();
        let mut result = Ok(());
        for h in handles {
            let r = h.join().unwrap_or_else(|_| Err(Error::Crypto("worker thread panicked".into())));
            if result.is_ok() {
                result = r;
            }
        }
        result
    })
}

/// `a` ile `b`'yi eşzamanlı çalıştırır (`a` ayrı iş parçacığında). Tek çekirdekte sırayla.
/// `a`'daki panik çağırana aynen iletilir.
pub(crate) fn join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
where
    A: FnOnce() -> RA + Send,
    RA: Send,
    B: FnOnce() -> RB,
{
    if workers() <= 1 {
        let ra = a();
        return (ra, b());
    }
    std::thread::scope(|s| {
        let h = s.spawn(a);
        let rb = b();
        let ra = h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        (ra, rb)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn parallel_matches_serial_and_reports_errors() {
        let mut v: Vec<u64> = (0..10_000).collect();
        super::for_each_mut(&mut v, |x| {
            *x = x.wrapping_mul(31) ^ 7;
            Ok(())
        })
        .unwrap();
        assert!(v.iter().enumerate().all(|(i, &x)| x == (i as u64).wrapping_mul(31) ^ 7));
        let r = super::for_each_mut(&mut v, |x| {
            if *x == 7 {
                Err(crate::Error::Crypto("x".into()))
            } else {
                Ok(())
            }
        });
        assert!(r.is_err());
    }
}
