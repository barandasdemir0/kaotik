//! Rastgele işlem dizileri: `seal → rekey → migrate → boz → repair-fix → open …` zincirleri gerçek
//! ikiliyle koşturulur ve basit bir modelle karşılaştırılır. Her adımdan sonra: izinli her anahtar
//! dosyayı özgün içerikle açar, izinsizler açamaz, imza ve klasör bilgisi kaybolmaz, başarısız komut
//! hiçbir dosyayı değiştirmez, geçici dosya kalmaz.
//!
//! Uzun koşu: `KAOTIK_SEQ=200 KAOTIK_SEQ_SEED=7 cargo test --release --test cli_sequences`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const PWS: [&str; 2] = ["kX9#vL2qT!m8Rz4$wP7n", "hB3@wN8c?Yp5jD6s+Lq"];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
    /// 1..=n elemanlı rastgele alt küme (sıralı).
    fn subset(&mut self, n: usize) -> Vec<usize> {
        loop {
            let v: Vec<usize> = (0..n).filter(|_| self.chance(45)).collect();
            if !v.is_empty() {
                return v;
            }
        }
    }
}

/// Anahtarlar: (gizli, kart, v3 mü). v3 anahtar bağsız (v3–v5) dosyayı açmaz.
const KEYS: [(&str, &str, bool); 4] =
    [("a.key", "a.pub", true), ("b.key", "b.pub", true), ("t.key", "t.pub", false), ("q.key", "q.pub", false)];

/// `rekey`'in belgelenmiş retleri.
const REFUSALS: [&str; 2] = ["Every recipient needs a v3 or v4 key card", "A v4 card accepts only bound files"];

struct World {
    dir: PathBuf,
    rng: Rng,
    log: Vec<String>,
}

enum Lock {
    /// Açabilen anahtarlar ve gereken sayı.
    Keys(Vec<usize>, usize),
    /// Kip, parola, güncel biçim mi.
    Password(&'static str, usize),
}

struct State {
    lock: Lock,
    folder: bool,
    signed: bool,
    data: Vec<u8>,
    /// Güncel onarım verisi var.
    krep: bool,
}

fn snapshot(d: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap()))
        .collect()
}

impl World {
    fn run(&mut self, pw: usize, args: &[String]) -> Result<(), String> {
        self.log.push(args.join(" "));
        let o = Command::new(env!("CARGO_BIN_EXE_kaotik"))
            .current_dir(&self.dir)
            .env("KAOTIK_PASSWORD", PWS[pw])
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!err.contains("panicked"), "{:#?}\n{err}", self.log);
        if o.status.success() { Ok(()) } else { Err(err) }
    }

    fn ok(&mut self, pw: usize, args: &[String]) {
        if let Err(e) = self.run(pw, args) {
            panic!("başarılı olmalıydı: {e}\n{:#?}", self.log);
        }
    }

    /// Başarısız olmalı ve hiçbir dosyayı değiştirmemeli.
    fn fails(&mut self, pw: usize, args: &[String]) {
        let before = snapshot(&self.dir);
        if self.run(pw, args).is_ok() {
            panic!("başarısız olmalıydı\n{:#?}", self.log);
        }
        assert!(before == snapshot(&self.dir), "başarısız komut dosya değiştirdi\n{:#?}", self.log);
    }

    fn open_args(&self, s: &State, keys: &[usize], out: &str) -> Vec<String> {
        let mut a = args(&["open", "-i", "f", "-o", out, "--key", KEYS[keys[0]].0]);
        for &k in &keys[1..] {
            a.extend(args(&["--also-key", KEYS[k].0]));
        }
        if s.signed {
            a.extend(args(&["--from", "s.sigpub"]));
        }
        a
    }

    fn read_out(&self, s: &State) -> Vec<u8> {
        let p = self.dir.join("out");
        if s.folder {
            let v = std::fs::read(p.join("alt/x")).unwrap();
            std::fs::remove_dir_all(&p).unwrap();
            v
        } else {
            let v = std::fs::read(&p).unwrap();
            std::fs::remove_file(&p).unwrap();
            v
        }
    }

    fn check(&mut self, s: &State) {
        match &s.lock {
            Lock::Keys(who, need) => {
                // Rastgele yeterli bir küme açar; eksik ya da yabancı anahtar açmaz.
                let start = self.rng.below(who.len());
                let set: Vec<usize> = (0..*need).map(|i| who[(start + i) % who.len()]).collect();
                self.ok(0, &self.open_args(s, &set, "out"));
                assert!(self.read_out(s) == s.data, "içerik değişti\n{:#?}", self.log);
                if *need > 1 {
                    self.fails(0, &self.open_args(s, &set[1..], "out"));
                }
                if let Some(bad) = (0..KEYS.len()).find(|k| !who.contains(k)) {
                    self.fails(0, &self.open_args(s, &[bad], "out"));
                }
            }
            Lock::Password(mode, pw) => {
                let mut a = args(&["decrypt", "-i", "f", "-o", "out", "-m", mode]);
                if s.signed {
                    a.extend(args(&["--from", "s.sigpub"]));
                }
                self.ok(*pw, &a);
                assert!(self.read_out(s) == s.data, "içerik değişti\n{:#?}", self.log);
                self.fails(1 - pw, &a);
            }
        }
        let left: Vec<String> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.') || n == "out" || n == "g")
            .collect();
        assert!(left.is_empty(), "artık dosya {left:?}\n{:#?}", self.log);
    }

    fn to_args(who: &[usize], cmd: &[&str]) -> Vec<String> {
        let mut a = args(cmd);
        for &k in who {
            a.extend(args(&["--to", KEYS[k].1]));
        }
        a
    }

    /// Yeni içeriği (dosya ya da klasör) rastgele bir yolla şifreler.
    fn create(&mut self) -> State {
        let n = [0, 1, 300, 65_536, 65_537, 200_000][self.rng.below(6)];
        let data: Vec<u8> = (0..n).map(|_| self.rng.next() as u8).collect();
        let folder = self.rng.chance(35);
        let _ = std::fs::remove_dir_all(self.dir.join("src"));
        let _ = std::fs::remove_file(self.dir.join("src"));
        if folder {
            std::fs::create_dir_all(self.dir.join("src/alt")).unwrap();
            std::fs::write(self.dir.join("src/alt/x"), &data).unwrap();
        } else {
            std::fs::write(self.dir.join("src"), &data).unwrap();
        }
        let _ = std::fs::remove_file(self.dir.join("f.krep"));
        let mut s = State { lock: Lock::Password("kaotik", 0), folder, signed: self.rng.chance(30), data, krep: false };
        if self.rng.chance(65) {
            let who = self.rng.subset(KEYS.len());
            let mut a = Self::to_args(&who, &["seal", "-i", "src", "-o", "f"]);
            let mut need = 1;
            if who.len() > 1 && self.rng.chance(35) {
                need = 2 + self.rng.below(who.len() - 1);
                a.extend(args(&["--threshold", &need.to_string()]));
            } else if self.rng.chance(20) && who.iter().all(|&k| !KEYS[k].2) {
                a.push("--labeled".into());
            }
            self.shape(&mut a, s.signed);
            if self.rng.chance(30) {
                a.extend(args(&["--repair", "20"]));
                s.krep = true;
            }
            self.ok(0, &a);
            s.lock = Lock::Keys(who, need);
        } else {
            // AES kipi klasörü ve imzayı taşımaz.
            let mode = if s.folder || s.signed || self.rng.chance(60) { "kaotik" } else { "aes" };
            let pw = self.rng.below(2);
            let mut a = args(&["encrypt", "-i", "src", "-o", "f", "-m", mode]);
            if mode == "kaotik" {
                self.shape(&mut a, s.signed);
            }
            self.ok(pw, &a);
            s.lock = Lock::Password(mode, pw);
        }
        s
    }

    fn shape(&mut self, a: &mut Vec<String>, signed: bool) {
        if signed {
            a.extend(args(&["--sign-with", "s.sigkey"]));
        }
        match self.rng.below(5) {
            0 if a[0] == "seal" => a.push("--no-pad".into()),
            1 => a.extend(args(&["--size-class", "pow2"])),
            _ => {}
        }
    }

    fn step(&mut self, s: &mut State) {
        match self.rng.below(5) {
            // Alıcı listesini / parolayı değiştir (yarısında aynı dosyanın üstüne).
            0 | 1 => {
                let out = if self.rng.chance(50) { "f" } else { "g" };
                match &s.lock {
                    Lock::Keys(who, need) => {
                        let (by, need) = (who[self.rng.below(who.len())], *need);
                        let new = self.rng.subset(KEYS.len());
                        let stranger = (0..KEYS.len()).find(|k| !who.contains(k));
                        let a = Self::to_args(&new, &["rekey", "-i", "f", "-o", out, "--key", KEYS[by].0]);
                        if need > 1 {
                            self.fails(0, &a);
                            return;
                        }
                        if let Some(k) = stranger {
                            let mut bad = a.clone();
                            bad[6] = KEYS[k].0.into();
                            self.fails(0, &bad);
                        }
                        let before = snapshot(&self.dir);
                        match self.run(0, &a) {
                            Ok(()) => {
                                s.lock = Lock::Keys(new, 1);
                                s.krep = false;
                            }
                            // Gövde değişmeden sürüm düşürülemez: açıkça reddedilir, dosya aynen kalır.
                            Err(e) => {
                                assert!(REFUSALS.iter().any(|r| e.contains(r)), "rekey: {e}\n{:#?}", self.log);
                                assert!(before == snapshot(&self.dir), "{:#?}", self.log);
                                return;
                            }
                        }
                    }
                    Lock::Password(_, pw) => {
                        let pw = *pw;
                        let to = if s.folder || s.signed || self.rng.chance(50) { "kaotik" } else { "aes" };
                        let new = self.rng.below(2);
                        let mut a = args(&["migrate", "-i", "f", "-o", out, "--to", to, "--new-password", PWS[new]]);
                        if s.signed {
                            // İmzayı düşürecek taşıma reddedilir.
                            self.fails(pw, &a);
                            a.extend(args(&["--sign-with", "s.sigkey"]));
                        }
                        self.ok(pw, &a);
                        s.lock = Lock::Password(to, new);
                        s.krep = false;
                    }
                }
                // Yerinde yazımda önceki dosyanın onarım verisi kalmamalı: `repair-fix` onunla eski alıcı
                // listesini geri getirirdi. Kullanıcının kendi `mv`'sini program göremez.
                if out == "g" {
                    std::fs::rename(self.dir.join("g"), self.dir.join("f")).unwrap();
                    let _ = std::fs::remove_file(self.dir.join("f.krep"));
                }
                assert!(!self.dir.join("f.krep").exists(), "eski onarım verisi kaldı\n{:#?}", self.log);
            }
            2 => {
                self.ok(0, &args(&["repair-create", "-i", "f", "--percent", "20"]));
                s.krep = true;
            }
            // Boz → açılmaz → onar → bayt bayt aynı.
            _ => {
                let path = self.dir.join("f");
                let good = std::fs::read(&path).unwrap();
                if !s.krep {
                    self.ok(0, &args(&["repair-create", "-i", "f", "--percent", "20"]));
                    s.krep = true;
                }
                let mut bad = good.clone();
                let n = 1 + self.rng.below(good.len() / 20 + 1);
                let at = self.rng.below(good.len() - n + 1);
                match self.rng.below(3) {
                    0 => bad[at..at + n].iter_mut().for_each(|b| *b ^= 0x5a),
                    1 => bad.truncate(good.len() - n),
                    _ => bad[at] ^= 1,
                }
                std::fs::write(&path, &bad).unwrap();
                let a = match &s.lock {
                    Lock::Keys(who, need) => self.open_args(s, &who[..*need], "out"),
                    Lock::Password(m, _) => args(&["decrypt", "-i", "f", "-o", "out", "-m", m]),
                };
                let pw = if let Lock::Password(_, pw) = &s.lock { *pw } else { 0 };
                // Çok alıcılı dosyada bozulan yer başka alıcının kapsülü olabilir: o zaman açılır.
                let before = snapshot(&self.dir);
                if self.run(pw, &a).is_ok() {
                    assert!(matches!(&s.lock, Lock::Keys(w, _) if w.len() > 1), "bozuk dosya açıldı\n{:#?}", self.log);
                    assert!(self.read_out(s) == s.data, "bozuk dosya yanlış içerik verdi\n{:#?}", self.log);
                }
                assert!(before == snapshot(&self.dir), "{:#?}", self.log);
                self.ok(0, &args(&["repair-fix", "-i", "f"]));
                assert!(std::fs::read(&path).unwrap() == good, "onarım farklı\n{:#?}", self.log);
                // Bozuk özgün saklanır; ikinci onarım onun üstüne yazmayı reddeder.
                assert!(std::fs::read(self.dir.join("f.damaged")).unwrap() == bad, "{:#?}", self.log);
                std::fs::remove_file(self.dir.join("f.damaged")).unwrap();
            }
        }
    }
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn sequence(seed: u64) {
    let dir = std::env::temp_dir().join(format!("kaotik-seq-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (from, to) in [
        ("test.key", "t.key"),
        ("test.pub", "t.pub"),
        ("test4.key", "q.key"),
        ("test4.v3.pub", "q.pub"),
        ("test.sigkey", "s.sigkey"),
        ("test.sigpub", "s.sigpub"),
    ] {
        std::fs::copy(fx.join(from), dir.join(to)).unwrap();
    }
    let mut w = World { dir, rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1), log: vec![format!("tohum {seed}")] };
    for k in ["a", "b"] {
        w.ok(0, &args(&["keygen", "-o", k]));
    }
    let mut s = w.create();
    w.check(&s);
    for _ in 0..5 {
        w.step(&mut s);
        w.check(&s);
    }
    std::fs::remove_dir_all(&w.dir).unwrap();
}

#[test]
fn random_command_sequences_never_lose_data() {
    let get = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let (n, base) = (get("KAOTIK_SEQ", 8), get("KAOTIK_SEQ_SEED", 1));
    let next = std::sync::atomic::AtomicU64::new(0);
    std::thread::scope(|sc| {
        for _ in 0..3 {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= n {
                    break;
                }
                sequence(base * 1000 + i);
            });
        }
    });
}
