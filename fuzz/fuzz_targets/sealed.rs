//! Geçerli anahtarlı dosyalar (v3–v7, eşikli, imzalı) yapısal olarak bozulur: değişen dosya ya
//! reddedilir ya da özgün içeriği verir (v3'te başka alıcının sarması değişebilir); `rekey`
//! bozuk gövdeyi geçerli kılmaz.
#![no_main]
mod common;
use common::{mutate, Src};
use kaotik::hybrid::HybridKemSecretKey;
use kaotik::keyfile::{open_part, open_with, rekey, seal_with, SealOptions};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

struct File {
    keys: Vec<HybridKemSecretKey>,
    /// Açmak için birlikte gereken anahtar sayısı.
    need: usize,
    raw: Vec<u8>,
}

const MSG: &[u8] = b"kaotik fuzz: anahtarli dosyanin icerigi";

fn files() -> &'static [File] {
    static F: OnceLock<Vec<File>> = OnceLock::new();
    F.get_or_init(|| {
        let plain = |s: u8| HybridKemSecretKey::from_master_seed(&[s; 32]);
        let bound = |s: u8| plain(s).with_commitment();
        // HQC'siz (v1) anahtar: v4 / v6 biçimleri.
        let old = || kaotik::keyfile::generate().unwrap();
        let sig = kaotik::signfile::SigningKey::generate().unwrap();
        let mk = |keys: Vec<HybridKemSecretKey>, threshold: Option<u8>, labeled: bool, signed: bool| {
            let pks: Vec<_> = keys.iter().map(HybridKemSecretKey::public_key).collect();
            let mut raw = Vec::new();
            let o = SealOptions { threshold, labeled, pad: true, signer: signed.then_some(&sig), ..Default::default() };
            seal_with(&pks, o, MSG, &mut raw).unwrap();
            File { keys, need: threshold.map_or(1, usize::from), raw }
        };
        vec![
            mk(vec![old()], None, false, false),
            mk(vec![plain(1)], None, false, false),
            mk(vec![old(), bound(2)], None, false, false),
            mk(vec![bound(3)], None, false, true),
            mk(vec![bound(4), bound(5), bound(6)], Some(2), false, false),
            mk(vec![plain(7), old()], None, true, false),
        ]
    })
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let sel = s.u8();
    let f = &files()[usize::from(sel & 0x3f) % files().len()];
    let bad = mutate(&f.raw, &mut s);
    let keys: Vec<&HybridKemSecretKey> = f.keys.iter().take(f.need).collect();
    let mut out = Vec::new();
    let r = open_with(&keys, &[], &bad[..], &mut out);
    if bad == f.raw {
        r.unwrap();
        assert_eq!(out, MSG);
        return;
    }
    if r.is_ok() {
        // Yalnızca açan anahtara ait olmayan sarma (çok alıcılı, bağlama özeti kapsamayan) değişmiş olabilir.
        assert!(f.keys.len() > f.need, "bozuk dosya açıldı");
        assert_eq!(out, MSG);
    }
    if f.need > 1 {
        // Bozuk dosyadan çıkarılan pay da panik yaratmamalı, yanlış içerik açmamalı.
        if let Ok(p) = open_part(&f.keys[1], &bad[..]) {
            let mut out = Vec::new();
            if open_with(&[&f.keys[0]], &[&p[..]], &bad[..], &mut out).is_ok() {
                assert_eq!(out, MSG);
            }
        }
    } else if sel & 0x40 != 0 {
        let to = &f.keys[f.keys.len() - 1];
        let mut re = Vec::new();
        if rekey(&f.keys[0], &[to.public_key()], &bad[..], &mut re).is_ok() {
            let mut out = Vec::new();
            if open_with(&[to], &[], &re[..], &mut out).is_ok() {
                assert_eq!(out, MSG);
            }
        }
    }
});
