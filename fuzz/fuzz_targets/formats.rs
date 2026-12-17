//! Bu sürümün yeni ayrıştırıcıları: çerçeve katmanı, klasör arşivi, kâğıt yedek, v2 anahtar kartı,
//! gizli (etiketsiz) v4 dosyalar, eşik parçaları ve gizli KEM çözücüsü. Rastgele baytlarda panik
//! yok, kimliği doğrulanmamış hiçbir şey kabul edilmez.
#![no_main]
use kaotik::hybrid::HybridKemSecretKey;
use libfuzzer_sys::fuzz_target;
use std::io::Write;
use std::sync::OnceLock;

fn key() -> &'static HybridKemSecretKey {
    static K: OnceLock<HybridKemSecretKey> = OnceLock::new();
    K.get_or_init(|| kaotik::keyfile::generate().unwrap())
}

fuzz_target!(|data: &[u8]| {
    let sel = data.first().copied().unwrap_or(0) % 9;
    let body = data.get(1..).unwrap_or(&[]);
    match sel {
        // Çerçeve okuyucu: yapı kuralları, imza ayrıştırma, dolgu sınırları.
        0 => {
            let mut fw = kaotik::frame::FrameWriter::new(std::io::sink());
            if fw.write_all(body).is_ok() {
                let _ = fw.finish();
            }
        }
        // Klasör arşivi: yol geçişi, yinelenen girdiler, kesik veri → panik yok, hedef dışına yazma yok.
        1 => {
            let dest = std::env::temp_dir().join(format!("kaotik-fuzz-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dest);
            let _ = kaotik::archive::extract(body, &dest);
            let _ = std::fs::remove_dir_all(&dest);
        }
        // Kâğıt yedek ve paylar.
        2 => {
            let text = String::from_utf8_lossy(body);
            let _ = kaotik::paper::decode(&text);
            let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
            let _ = kaotik::paper::restore(&lines);
        }
        // v2 açık anahtar kartı ve iptal kontrolü.
        3 => {
            if let Ok(card) = kaotik::keyfile::PublicCard::parse(body) {
                let _ = card.fingerprint();
                let _ = card.is_revoked_by(body);
            }
        }
        // Gizli KEM çözücü: her girdi geçerli bir şifreli metne döner, panik yok.
        4 => {
            let mut ct = body.to_vec();
            ct.resize(kaotik::hybrid::STEALTH_CT_LEN, 0);
            let _ = key().decapsulate_stealth(&ct);
        }
        // Onarım dosyası (.krep): bozuk/sahte başlık, taşan boyutlar → panik yok.
        5 => {
            let _ = kaotik::repair::check(body, std::io::Cursor::new(body));
            let _ = kaotik::repair::repair(std::io::Cursor::new(body), std::io::Cursor::new(body), std::io::sink());
        }
        // Zaman kilidi başlığı + kontrol noktası: sahte N, taşan x → reddedilir, panik yok.
        6 => {
            let mut r = body;
            if let Ok((t, n)) = kaotik::timelock::read_header(&mut r) {
                let mut s = kaotik::timelock::Solver::new(&n, t);
                let _ = s.resume(r);
                s.step(2);
                let _ = s.checkpoint();
            }
        }
        // Kart sertifikası: kesik/taşan uzunluk alanları → panik yok; rastgele veri asla doğrulanmaz.
        7 => {
            if let Ok(c) = kaotik::cert::Certificate::parse(body) {
                assert!(c.verify(body).is_err());
            }
        }
        // Etiketsiz v4 dosya / eşik parçası: rastgele veri asla açılmaz.
        _ => {
            assert!(kaotik::keyfile::open(key(), body, std::io::sink()).is_err());
            assert!(kaotik::keyfile::open_part(key(), body).is_err());
            let _ = kaotik::keyfile::open_with(&[key()], &[body], body, std::io::sink());
        }
    }
});
