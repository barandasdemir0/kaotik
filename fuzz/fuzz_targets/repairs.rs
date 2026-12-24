//! Onarım ve zaman kilidi: geçerli dosya + `.krep` yapısal bozulur. `repair` ya özgün dosyayı verir
//! ya hata döner; `check` sağlam dediyse veri özgündür. Zaman kilidinde yanlış içerik açılmaz.
#![no_main]
mod common;
use common::{mutate, Src};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::OnceLock;

type Pair = (Vec<u8>, Vec<u8>);

fuzz_target!(|data: &[u8]| {
    static P: OnceLock<(Vec<Pair>, Vec<u8>)> = OnceLock::new();
    let (pairs, locked) = P.get_or_init(|| {
        let mk = |n: usize, pct: u8| {
            let d: Vec<u8> = (0..n).map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(9) as u8).collect();
            let mut sc = Vec::new();
            kaotik::repair::create(&d[..], n as u64, pct, &mut sc).unwrap();
            (d, sc)
        };
        let mut l = Vec::new();
        kaotik::timelock::lock(40, &b"zaman"[..], &mut l).unwrap();
        (vec![mk(0, 5), mk(1, 5), mk(5000, 100), mk(60_000, 10), mk(200_000, 5)], l)
    });
    let mut s = Src(data);
    let sel = usize::from(s.u8()) % (pairs.len() + 1);
    if sel == pairs.len() {
        let bad = mutate(locked, &mut s);
        let mut r = &bad[..];
        if let Ok((t, n)) = kaotik::timelock::read_header(&mut r) {
            if t <= 200 {
                let mut sol = kaotik::timelock::Solver::new(&n, t);
                sol.step(u64::MAX);
                let mut out = Vec::new();
                if kaotik::timelock::open_body(&sol, r, &mut out).is_ok() {
                    assert_eq!(out, b"zaman");
                    assert!(bad == *locked, "bozuk dosya açıldı");
                }
            }
        }
        return;
    }
    let (d, sc) = &pairs[sel];
    let bad_d = if s.u8() & 1 == 0 { d.clone() } else { mutate(d, &mut s) };
    let bad_sc = mutate(sc, &mut s);
    if let Ok(rep) = kaotik::repair::check(&bad_d[..], Cursor::new(&bad_sc)) {
        // Özet alanı değiştirilmiş başlık kendi sağlamasından geçemez: "sağlam" yalnızca özgün veri içindir.
        assert!(!rep.intact || bad_d == *d, "bozuk veri sağlam sayıldı");
    }
    let mut out = Vec::new();
    if kaotik::repair::repair(Cursor::new(&bad_d), Cursor::new(&bad_sc), &mut out).is_ok() {
        assert!(out == *d, "onarım yanlış içerik verdi");
    }
});
