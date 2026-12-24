//! C ABI: rastgele işlev dizileri, rastgele (geçerli / bozuk / boş / NULL) argümanlarla, C'nin
//! kullandığı gibi çağrılır. AddressSanitizer altında: taşma, çift serbest bırakma, sızıntı yok;
//! dönüş kodu asla `KAOTIK_ERR_PANIC` değildir; hata dönünce çıktılar boştur.
#![no_main]
mod common;
use common::{mutate, Src};
use kaotik::ffi::*;
use libfuzzer_sys::fuzz_target;
use std::ptr::null_mut;

struct Pool {
    bufs: Vec<Vec<u8>>,
    ses: Vec<*mut KaotikSession>,
    tx: Vec<*mut KaotikGroupSender>,
    rx: Vec<*mut KaotikGroupReceiver>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        unsafe {
            self.ses.iter().for_each(|&p| kaotik_session_free(p));
            self.tx.iter().for_each(|&p| kaotik_group_sender_free(p));
            self.rx.iter().for_each(|&p| kaotik_group_receiver_free(p));
            kaotik_session_free(null_mut());
            kaotik_group_sender_free(null_mut());
            kaotik_group_receiver_free(null_mut());
            kaotik_buf_free(null_mut());
        }
    }
}

const fn empty() -> KaotikBuf {
    KaotikBuf { ptr: null_mut(), len: 0 }
}

/// Dönüş kodunu denetler; başarıda tamponun kopyasını havuza koyar, her durumda serbest bırakır.
fn take(p: &mut Pool, rc: i32, out: &mut KaotikBuf) {
    assert_ne!(rc, KAOTIK_ERR_PANIC);
    if rc == KAOTIK_OK {
        if out.len > 0 {
            p.bufs.push(unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec());
        }
    } else {
        assert!(out.ptr.is_null() && out.len == 0, "hatada çıktı boş olmalı");
    }
    unsafe {
        kaotik_buf_free(out);
        kaotik_buf_free(out); // ikinci çağrı güvenli
    }
    assert!(out.ptr.is_null());
}

fn pick<T: Copy>(v: &[T], s: &mut Src) -> Option<T> {
    (!v.is_empty()).then(|| v[usize::from(s.u8()) % v.len()])
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let mut p = Pool { bufs: vec![vec![7; 32], b"p".to_vec()], ses: vec![], tx: vec![], rx: vec![] };
    for _ in 0..14 {
        if s.is_empty() {
            break;
        }
        let op = s.u8();
        // Üç argüman: havuzdan (son eklenenler dahil), bozuk kopya, boş ya da NULL + uzunluk.
        let mut args: Vec<(Vec<u8>, bool)> = Vec::new();
        for _ in 0..3 {
            let c = s.u8();
            let n = p.bufs.len();
            let b = p.bufs[n - 1 - usize::from(c & 0x1f) % n].clone();
            args.push(match c >> 5 {
                5 => (mutate(&b, &mut s), false),
                6 => (Vec::new(), false),
                7 => (Vec::new(), true),
                _ => (b, false),
            });
        }
        let a = |i: usize| -> (*const u8, usize) {
            let (v, null) = &args[i];
            if *null { (std::ptr::null(), 32) } else { (v.as_ptr(), v.len()) }
        };
        let ((k, kl), (m, ml), (x, xl)) = (a(0), a(1), a(2));
        let (mut o, mut o2) = (empty(), empty());
        unsafe {
            match op % 32 {
                0 => { let r = kaotik_generate_key(&mut o); take(&mut p, r, &mut o) }
                1 => { let r = kaotik_seal(k, kl, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                2 => { let r = kaotik_open(k, kl, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                3 => { let r = kaotik_verify_file(m, ml); assert_ne!(r, KAOTIK_ERR_PANIC) }
                4 => { let r = kaotik_kem_keypair(&mut o, &mut o2); take(&mut p, r, &mut o); take(&mut p, r, &mut o2) }
                5 => { let r = kaotik_kem_encapsulate(k, kl, &mut o, &mut o2); take(&mut p, r, &mut o); take(&mut p, r, &mut o2) }
                6 => { let r = kaotik_kem_decapsulate(k, kl, m, ml, &mut o); take(&mut p, r, &mut o) }
                7 => { let r = kaotik_seal_to(k, kl, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                8 => { let r = kaotik_open_from(k, kl, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                9 => { let r = kaotik_sign_keypair(&mut o, &mut o2); take(&mut p, r, &mut o); take(&mut p, r, &mut o2) }
                10 => { let r = kaotik_sign(k, kl, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                11 => { let r = kaotik_verify(k, kl, m, ml, b"c".as_ptr(), 1, x, xl); assert!(r == 0 || r == 1) }
                12 => { let r = kaotik_prekey_bundle(k, kl, &mut o, &mut o2); take(&mut p, r, &mut o); take(&mut p, r, &mut o2) }
                13 => { let r = kaotik_prekey_bundle_identity(m, ml, &mut o); take(&mut p, r, &mut o) }
                14 | 15 => {
                    let mut h = null_mut();
                    let r = kaotik_session_initiate(k, kl, m, ml, &mut h, &mut o);
                    assert_eq!(r == KAOTIK_OK, !h.is_null());
                    if !h.is_null() { p.ses.push(h) }
                    take(&mut p, r, &mut o)
                }
                16 | 17 => {
                    let mut h = null_mut();
                    let r = kaotik_session_respond(k, kl, m, ml, x, xl, &mut h, &mut o);
                    assert_eq!(r == KAOTIK_OK, !h.is_null());
                    if !h.is_null() { p.ses.push(h) }
                    take(&mut p, r, &mut o)
                }
                18 => { let h = pick(&p.ses, &mut s).unwrap_or(null_mut()); let r = kaotik_session_encrypt(h, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                19 => { let h = pick(&p.ses, &mut s).unwrap_or(null_mut()); let r = kaotik_session_decrypt(h, m, ml, x, xl, &mut o); take(&mut p, r, &mut o) }
                20 => { let h = pick(&p.ses, &mut s).unwrap_or(null_mut()); let r = kaotik_session_export(h, k, kl, &mut o); take(&mut p, r, &mut o) }
                21 => {
                    let mut h = null_mut();
                    let r = kaotik_session_import(k, kl, m, ml, &mut h);
                    assert_ne!(r, KAOTIK_ERR_PANIC);
                    if !h.is_null() { p.ses.push(h) }
                }
                22 => {
                    let mut h = null_mut();
                    let r = kaotik_group_sender_new(m, ml, &mut h);
                    assert_ne!(r, KAOTIK_ERR_PANIC);
                    if !h.is_null() { p.tx.push(h) }
                }
                23 => { let h = pick(&p.tx, &mut s).unwrap_or(null_mut()); let r = kaotik_group_sender_distribution(h, &mut o); take(&mut p, r, &mut o) }
                24 => { let h = pick(&p.tx, &mut s).unwrap_or(null_mut()); let r = kaotik_group_encrypt(h, m, ml, &mut o); take(&mut p, r, &mut o) }
                25 => { let h = pick(&p.tx, &mut s).unwrap_or(null_mut()); let r = kaotik_group_sender_export(h, k, kl, &mut o); take(&mut p, r, &mut o) }
                26 => {
                    let mut h = null_mut();
                    let r = kaotik_group_sender_import(k, kl, m, ml, &mut h);
                    assert_ne!(r, KAOTIK_ERR_PANIC);
                    if !h.is_null() { p.tx.push(h) }
                }
                27 => {
                    let mut h = null_mut();
                    let r = kaotik_group_receiver_new(m, ml, &mut h);
                    assert_ne!(r, KAOTIK_ERR_PANIC);
                    if !h.is_null() { p.rx.push(h) }
                }
                28 => { let h = pick(&p.rx, &mut s).unwrap_or(null_mut()); let r = kaotik_group_decrypt(h, m, ml, &mut o); take(&mut p, r, &mut o) }
                29 => { let h = pick(&p.rx, &mut s).unwrap_or(null_mut()); let r = kaotik_group_receiver_export(h, k, kl, &mut o); take(&mut p, r, &mut o) }
                30 => {
                    let mut h = null_mut();
                    let r = kaotik_group_receiver_import(k, kl, m, ml, &mut h);
                    assert_ne!(r, KAOTIK_ERR_PANIC);
                    if !h.is_null() { p.rx.push(h) }
                }
                _ => {
                    // NULL çıktı ve iki çıktıda aynı tampon: ERR_ARG.
                    assert_eq!(kaotik_generate_key(null_mut()), KAOTIK_ERR_ARG);
                    let q: *mut KaotikBuf = &mut o;
                    assert_eq!(kaotik_kem_keypair(q, q), KAOTIK_ERR_ARG);
                    assert_eq!(kaotik_sign_keypair(q, null_mut()), KAOTIK_ERR_ARG);
                    assert_eq!(kaotik_session_import(k, kl, m, ml, null_mut()), KAOTIK_ERR_ARG);
                }
            }
        }
    }
});
