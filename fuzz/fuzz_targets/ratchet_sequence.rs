//! Ratchet: iki tarafın rastgele sırada gönderdiği mesajlar karışık, eksik, yinelenmiş ve bozuk
//! teslim edilir. Her mesaj tam bir kez, doğru içerikle açılır; oturum kaydet-yükle ile sürer.
#![no_main]
mod common;
use common::{mutate, Src};
use kaotik::hybrid::HybridSigningKey;
use kaotik::ratchet::{PrekeyBundle, Session};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const K: [u8; 32] = [4; 32];

struct Msg {
    from: usize,
    wire: Vec<u8>,
    body: Vec<u8>,
    seen: bool,
}

fuzz_target!(|data: &[u8]| {
    static PAIR: OnceLock<(Session, Session)> = OnceLock::new();
    let (a, b) = PAIR.get_or_init(|| {
        let ai = HybridSigningKey::generate().unwrap();
        let bi = HybridSigningKey::generate().unwrap();
        let (bundle, pk) = PrekeyBundle::new(&bi).unwrap();
        let (a, init) = Session::initiate(&ai, &bundle).unwrap();
        let (b, _) = Session::respond(&bi, &pk, &init).unwrap();
        (a, b)
    });
    let mut side = [a.clone(), b.clone()];
    let mut heard = [false, false];
    let mut msgs: Vec<Msg> = Vec::new();
    let mut s = Src(data);
    for i in 0..16u8 {
        if s.is_empty() {
            break;
        }
        let c = s.u8();
        let who = usize::from(c >> 7);
        match c % 6 {
            0 | 1 => {
                let body = vec![i; usize::from(c & 0x1f)];
                // Bob ilk mesajı almadan da yanıtlayabilir (başlatanın KEM anahtarı `init` içindedir).
                let wire = side[who].encrypt(&body, b"ad").unwrap();
                msgs.push(Msg { from: who, wire, body, seen: false });
            }
            2 | 3 if !msgs.is_empty() => {
                let n = usize::from(s.u8()) % msgs.len();
                let m = &mut msgs[n];
                let r = side[1 - m.from].decrypt(&m.wire, b"ad");
                assert_eq!(r.is_ok(), !m.seen, "her mesaj tam bir kez açılır");
                if let Ok(p) = r {
                    assert_eq!(p[..], m.body[..]);
                }
                m.seen = true;
                heard[1 - m.from] = true;
                // Yanlış ek veri ve kendi mesajı reddedilir.
                assert!(side[m.from].decrypt(&m.wire, b"ad").is_err());
            }
            4 if !msgs.is_empty() => {
                let n = usize::from(s.u8()) % msgs.len();
                let bad = mutate(&msgs[n].wire, &mut s);
                let to = 1 - msgs[n].from;
                assert!(msgs[n].seen || side[to].decrypt(&msgs[n].wire, b"baska").is_err());
                if !msgs.iter().any(|m| m.wire == bad) {
                    assert!(side[to].decrypt(&bad, b"ad").is_err());
                }
            }
            _ => {
                let blob = side[who].export(&K).unwrap();
                side[who] = Session::import(&K, &blob).unwrap();
            }
        }
    }
    for m in &msgs {
        assert_eq!(side[1 - m.from].decrypt(&m.wire, b"ad").is_ok(), !m.seen, "gecikmeli teslim");
    }
});
