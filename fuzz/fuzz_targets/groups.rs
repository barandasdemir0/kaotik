//! Grup sohbeti: rastgele gönder / teslim et / tekrar oynat / boz / kaydet-yükle dizileri, basit bir
//! modelle karşılaştırılır. Her mesaj tam bir kez, doğru içerikle açılır; hata durumu bozmaz.
#![no_main]
mod common;
use common::{mutate, Src};
use kaotik::group::{GroupReceiver, GroupSender};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const K: [u8; 32] = [9; 32];

fuzz_target!(|data: &[u8]| {
    static BLOB: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    let (blob, dist) = BLOB.get_or_init(|| {
        let s = GroupSender::new(b"grup").unwrap();
        (s.export(&K).unwrap(), s.distribution().to_vec())
    });
    let mut s = Src(data);
    if s.u8() & 1 == 1 {
        // Bozuk dağıtım / dışa aktarma: panik yok. Kötü niyetli üyenin sayacı (ör. 2³² − 1) dahil.
        let d = mutate(dist, &mut s);
        if let Ok(mut r) = GroupReceiver::from_distribution(&d) {
            let mut tx = GroupSender::import(&K, blob).unwrap();
            let _ = r.decrypt(&tx.encrypt(b"x").unwrap());
        }
        let _ = GroupReceiver::import(&K, &mutate(blob, &mut s));
        return;
    }
    let mut tx = GroupSender::import(&K, blob).unwrap();
    let mut rx = GroupReceiver::from_distribution(dist).unwrap();
    let mut sent: Vec<(Vec<u8>, bool)> = Vec::new();
    for i in 0..12u8 {
        if s.is_empty() {
            break;
        }
        match s.u8() % 6 {
            0 | 1 => sent.push((tx.encrypt(&[i; 3]).unwrap(), false)),
            2 | 3 if !sent.is_empty() => {
                let n = usize::from(s.u8()) % sent.len();
                let first = n;
                let r = rx.decrypt(&sent[first].0);
                assert_eq!(r.is_ok(), !sent[first].1, "her mesaj tam bir kez");
                sent[first].1 = true;
            }
            4 if !sent.is_empty() => {
                let n = usize::from(s.u8()) % sent.len();
                let bad = mutate(&sent[n].0, &mut s);
                if bad != sent[n].0 && !sent.iter().any(|m| m.0 == bad) {
                    assert!(rx.decrypt(&bad).is_err());
                }
            }
            _ => {
                rx = GroupReceiver::import(&K, &rx.export(&K).unwrap()).unwrap();
                tx = GroupSender::import(&K, &tx.export(&K).unwrap()).unwrap();
            }
        }
    }
    for (m, seen) in &sent {
        assert_eq!(rx.decrypt(m).is_ok(), !seen);
    }
});
