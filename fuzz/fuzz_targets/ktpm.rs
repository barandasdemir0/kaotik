//! TPM'e mühürlü anahtar dosyası: ayrıştırıcı rastgele ve yapısal bozulmuş baytlarda panik yapmaz;
//! kabul ettiği dosyayı eksiksiz okur (alanlar yeniden dizilince aynı bayt dizisi çıkar).
#![no_main]
mod common;
#[path = "../../src/ktpm.rs"]
mod ktpm;
use common::{mutate, Src};
use ktpm::{parse, FLAG_PIN};
use libfuzzer_sys::fuzz_target;

fn field(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

fn check(b: &[u8]) {
    let Some(p) = parse(b) else { return };
    let mut again = [&ktpm::MAGIC[..], &[1 + u8::from(p.v2)]].concat();
    if p.v2 {
        again.push(p.flags);
        again.extend_from_slice(&p.mask.to_be_bytes());
        // PIN'siz dosyada tuz ve parametreler kullanılmaz ama AAD'dedir.
        again.extend_from_slice(&b[10..ktpm::V2_FIXED]);
        assert_eq!(p.kdf.is_some(), p.flags & FLAG_PIN != 0);
    }
    if let Some((salt, k)) = &p.kdf {
        assert_eq!(*salt, &b[10..42]);
        assert_eq!([k.m_cost_kib, k.t_cost, k.p_cost].map(u32::to_be_bytes).concat(), b[42..54]);
    }
    again.extend([field(p.public), field(p.private)].concat());
    assert_eq!(p.aad, &again[..]);
    again.extend_from_slice(p.body);
    assert_eq!(b, &again[..]);
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut s = Src(data);
    let sel = s.u8();
    let mut good = b"KTPM".to_vec();
    if sel & 1 == 0 {
        good.push(1);
    } else {
        let flags = sel >> 1 & 3;
        good.extend_from_slice(&[2, flags, 0, 0, 0, if flags & 2 != 0 { 0x81 } else { 0 }]);
        good.extend_from_slice(&[7; ktpm::V2_FIXED - 10]);
    }
    good.extend([field(&[1; 78]), field(&[2; 160])].concat());
    if sel & 1 != 0 {
        good.extend_from_slice(&[3; 100]);
    }
    assert!(parse(&good).is_some());
    check(&mutate(&good, &mut s));
});
