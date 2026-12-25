//! Bağımlılıksız veri paralelliği (`std::thread::scope`).
//!
//! Parça (chunk) tabanlı şifrelemelerde her parça bağımsızdır (nonce = sayaç): parçalar
//! çekirdeklere dağıtılır, çıktı yine **sırayla** yazılır; sonuç tek çekirdekli işlemle bayt
//! bayt aynıdır. Veri yarışı derleyici tarafından engellenir (`Send`/`Sync`), `unsafe` yoktur.
//! wasm32 gibi iş parçacığı olmayan hedeflerde otomatik olarak tek çekirdeğe düşer.
use crate::crypto::clean_stack;
use crate::error::{Error, Result};
use crate::format::fill;
use std::io::Read;
use zeroize::Zeroizing;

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
/// İşçilerin yığını temizlenir: işletim sistemi kütüphanesi onu yeniden kullanmak üzere saklar.
pub(crate) fn for_each_mut<T, F>(items: &mut [T], f: F) -> Result<()>
where
    T: Send,
    F: Fn(&mut T) -> Result<()> + Sync,
{
    let w = workers().min(items.len());
    if w <= 1 {
        return clean_stack(|| items.iter_mut().try_for_each(&f));
    }
    let per = items.len().div_ceil(w);
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks_mut(per)
            .map(|part| s.spawn(move || clean_stack(|| part.iter_mut().try_for_each(f))))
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

/// Yerinde şifrelenen/çözülen parça. Tampon toplu işler arasında yeniden kullanılır, bırakılırken
/// sıfırlanır.
pub(crate) struct Chunk {
    pub buf: Zeroizing<Vec<u8>>,
    pub len: usize,
    pub index: u64,
    pub last: bool,
}

impl Chunk {
    pub fn new(size: usize) -> Self {
        Self { buf: Zeroizing::new(vec![0u8; size]), len: 0, index: 0, last: false }
    }
}

/// Tüm parçalı biçimlerin ortak döngüsü. `read` sıradaki parçayı doldurur (`len`, `last`; `index`
/// hazırdır), `work` en çok `count` parçalık toplu işi yapar, `write` sırayla yazar. `last`
/// işaretli parçadan sonra durur; son olmayan bir parça `max_index`'e ulaşırsa hata verir
/// (nonce sayacı taşamaz).
pub(crate) fn run_chunks(
    (count, size, max_index): (usize, usize, u64),
    mut read: impl FnMut(&mut Chunk) -> Result<()>,
    work: impl Fn(&mut [Chunk]) -> Result<()>,
    mut write: impl FnMut(&Chunk) -> Result<()>,
) -> Result<()> {
    let mut batch: Vec<Chunk> = (0..count).map(|_| Chunk::new(size)).collect();
    let mut index = 0u64;
    let mut done = false;
    while !done {
        let mut n = 0;
        while n < batch.len() && !done {
            let c = &mut batch[n];
            c.index = index;
            read(c)?;
            done = c.last;
            if !done && index == max_index {
                return Err(Error::Format("Too many chunks".into()));
            }
            index = index.wrapping_add(1);
            n += 1;
        }
        work(&mut batch[..n])?;
        batch[..n].iter().try_for_each(&mut write)?;
    }
    Ok(())
}

/// [`run_chunks`] için `size` baytlık düz metin parçaları okuyan `read`. Son parça ileri okumayla
/// anlaşılır; boş girdi tek boş parçadır. `room`: parça tamponlarının boyu.
pub(crate) fn read_ahead<R: Read>(mut r: R, size: usize, room: usize) -> Result<impl FnMut(&mut Chunk) -> Result<()>> {
    let mut look = Zeroizing::new(vec![0u8; room]);
    let mut look_len = fill(&mut r, &mut look[..size])?;
    Ok(move |c: &mut Chunk| {
        std::mem::swap(&mut c.buf, &mut look);
        c.len = look_len;
        look_len = if c.len == size { fill(&mut r, &mut look[..size])? } else { 0 };
        c.last = look_len == 0;
        Ok(())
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
        let h = s.spawn(|| clean_stack(a));
        let rb = b();
        let ra = h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        (ra, rb)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Son parça sınırdaki numarayı kullanabilir; ondan sonrası reddedilir. Toplu iş boyu sonucu değiştirmez.
    #[test]
    fn run_chunks_stops_at_the_index_limit() {
        for count in 1..5 {
            let run = |total: usize, max: u64| {
                let mut seen = Vec::new();
                let data = vec![7u8; total];
                let read = read_ahead(&data[..], 2, 3)?;
                run_chunks((count, 3, max), read, |b| {
                    b.iter_mut().for_each(|c| c.buf[0] += 1);
                    Ok(())
                }, |c| {
                    seen.push((c.index, c.buf[..c.len].to_vec(), c.last));
                    Ok(())
                })
                .map(|()| seen)
            };
            let want = vec![(0, vec![8, 7], false), (1, vec![8, 7], false), (2, vec![8], true)];
            assert_eq!(run(5, 2).unwrap(), want, "count {count}");
            assert_eq!(run(5, 9).unwrap(), want, "count {count}");
            assert_eq!(run(4, 9).unwrap()[1], (1, vec![8, 7], true));
            assert_eq!(run(0, 0).unwrap(), vec![(0, vec![], true)]);
            assert!(matches!(run(5, 1), Err(Error::Format(_))));
        }
    }

    /// Çok öğe birden çok iş parçacığına dağılır; tek öğe ve boş dizi çağıranda kalır.
    #[test]
    fn work_is_spread_only_when_it_pays() {
        let threads = |n: usize| {
            let mut v = vec![None; n];
            for_each_mut(&mut v, |x| {
                *x = Some(std::thread::current().id());
                Ok(())
            })
            .unwrap();
            v.into_iter().map(Option::unwrap).collect::<Vec<_>>()
        };
        let me = std::thread::current().id();
        assert_eq!(threads(0), []);
        assert_eq!(threads(1), [me]);
        let many = threads(64);
        assert_eq!(many.iter().any(|&id| id != many[0]), workers() > 1);
    }

    /// İş parçacığı sayısı makineden gelir (en çok 16), toplu iş çekirdek başına 32 parçadır; `join`
    /// çok çekirdekte `a`'yı ayrı iş parçacığında çalıştırır.
    #[test]
    fn parallelism_follows_the_machine() {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        assert_eq!(workers(), cores.min(16));
        assert_eq!(batch_len(), if cores > 1 { cores.min(16) * 32 } else { 1 });
        let me = std::thread::current().id();
        let (a, b) = join(|| std::thread::current().id(), || std::thread::current().id());
        assert_eq!((a != me, b == me), (cores > 1, true));
    }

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
