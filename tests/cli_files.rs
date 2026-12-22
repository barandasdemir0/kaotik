//! CLI'nin dosya davranışı: yazılan her dosya yeniden açılabilmeli, var olan anahtarın üzerine
//! yazılmamalı, reddedilen seçenek geride çıktı bırakmamalı.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PW: &str = "Zor-Parola-91!kestane.Lamba";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kaotik-cli-files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kaotik"));
        c.args(args).current_dir(&self.0).env("KAOTIK_PASSWORD", PW).stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) {
        let o = self.run(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    }

    fn fails(&self, args: &[&str], text: &str) {
        let o = self.run(args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && err.contains(text), "{args:?}: {err}");
    }

    fn path(&self, f: &str) -> PathBuf {
        self.0.join(f)
    }

    fn write(&self, f: &str, data: &str) {
        std::fs::write(self.path(f), data).unwrap();
    }

    fn read(&self, f: &str) -> String {
        std::fs::read_to_string(self.path(f)).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn exists(p: impl AsRef<Path>) -> bool {
    p.as_ref().exists()
}

/// Durum her şifrelemede ilerler; yine de bütün eski dosyalar, istenen sırayla açılır.
#[test]
fn every_mutating_file_stays_readable() {
    let d = Dir::new("mutating");
    for i in ["1", "2", "3"] {
        d.write(i, &format!("icerik {i}"));
        // 2. dosya katmanlı (bellekte işlenen) yoldan geçer.
        let layer: &[&str] = if i == "2" { &["--polymorphic"] } else { &[] };
        d.ok(&[&["encrypt", "--mutating", "-i", i, "-o", &format!("{i}.enc")][..], layer].concat());
    }
    for i in ["2", "1", "3"] {
        let layer: &[&str] = if i == "2" { &["--polymorphic"] } else { &[] };
        d.ok(&[&["decrypt", "--mutating", "-i", &format!("{i}.enc"), "-o", &format!("{i}.dec")][..], layer].concat());
        assert_eq!(d.read(&format!("{i}.dec")), format!("icerik {i}"));
    }
    // Tohum gerçekten kullanılıyor: ilk dosya dışındakiler bayraksız açılmaz.
    d.ok(&["decrypt", "-i", "1.enc", "-o", "plain"]);
    d.fails(&["decrypt", "-i", "3.enc", "-o", "plain3"], "Decryption failed");
}

/// Borudan yazılan ve okunan çıktı da geçmişe girer.
#[test]
fn mutating_works_through_pipes() {
    let d = Dir::new("mutating-pipe");
    d.write("a", "ilk");
    d.write("b", "ikinci");
    let first = d.run(&["encrypt", "--mutating", "-i", "a", "-o", "-"]);
    assert!(first.status.success());
    d.ok(&["encrypt", "--mutating", "-i", "b", "-o", "b.enc"]);
    d.ok(&["decrypt", "--mutating", "-i", "b.enc", "-o", "b.dec"]);
    assert_eq!(d.read("b.dec"), "ikinci");
    let mut c = d.cmd(&["decrypt", "--mutating", "-i", "-", "-o", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(&first.stdout).unwrap();
    assert_eq!(c.wait_with_output().unwrap().stdout, b"ilk");
}

/// Eski sürümün tek özetlik durum dosyası (elle geri yüklenmiş tohum) çalışmaya devam eder.
#[test]
fn restored_single_seed_state_still_opens_old_files() {
    let d = Dir::new("mutating-old");
    d.write("a", "eski");
    std::fs::write(d.path(".kaotik_mutation_state"), [0x42; 32]).unwrap();
    d.ok(&["encrypt", "--mutating", "-i", "a", "-o", "a.enc"]);
    std::fs::write(d.path(".kaotik_mutation_state"), [0x42; 32]).unwrap();
    d.ok(&["decrypt", "--mutating", "-i", "a.enc", "-o", "a.dec"]);
    assert_eq!(d.read("a.dec"), "eski");
}

#[test]
fn kyber_never_overwrites_an_existing_key() {
    let d = Dir::new("kyber");
    d.write("a", "bir");
    d.ok(&["encrypt", "--mode", "kyber", "--key-out", "k", "-i", "a", "-o", "a.enc"]);
    let key = std::fs::read(d.path("k")).unwrap();
    for layer in [&[][..], &["--polymorphic"][..]] {
        d.fails(&[&["encrypt", "--mode", "kyber", "--key-out", "k", "-i", "a", "-o", "b.enc"][..], layer].concat(), "refusing to overwrite a key");
        assert!(!exists(d.path("b.enc")));
    }
    assert_eq!(std::fs::read(d.path("k")).unwrap(), key);
    d.ok(&["decrypt", "--mode", "kyber", "--key-file", "k", "-i", "a.enc", "-o", "a.dec"]);
    assert_eq!(d.read("a.dec"), "bir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(d.path("k")).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn migrate_keeps_folders() {
    let d = Dir::new("migrate");
    std::fs::create_dir(d.path("in")).unwrap();
    d.write("in/a.txt", "selam");
    d.ok(&["encrypt", "-i", "in", "-o", "a.enc"]);
    // AES biçimi klasör taşıyamaz: bozuk çıktı yerine hata.
    d.fails(&["migrate", "-i", "a.enc", "-o", "aes.enc"], "--to kaotik");
    assert!(!exists(d.path("aes.enc")));
    d.ok(&["migrate", "--to", "kaotik", "-i", "a.enc", "-o", "b.enc"]);
    d.ok(&["decrypt", "-i", "b.enc", "-o", "out"]);
    assert_eq!(d.read("out/a.txt"), "selam");
    // Tek dosyalar iki hedefe de taşınır.
    d.write("f", "dosya");
    d.ok(&["encrypt", "-i", "f", "-o", "f.enc"]);
    for to in ["aes", "kaotik"] {
        d.ok(&["migrate", "--to", to, "-i", "f.enc", "-o", &format!("f.{to}")]);
        d.ok(&["decrypt", "--mode", to, "-i", &format!("f.{to}"), "-o", &format!("f.{to}.dec")]);
        assert_eq!(d.read(&format!("f.{to}.dec")), "dosya");
    }
}

#[test]
fn repair_fix_reports_removed_trailing_bytes() {
    let d = Dir::new("trailing");
    d.write("a", "veri");
    d.ok(&["repair-create", "-i", "a"]);
    let fix = || String::from_utf8(d.run(&["repair-fix", "-i", "a"]).stderr).unwrap();
    assert!(fix().contains("was intact"));
    d.write("a", "veri+++");
    assert!(fix().contains("Removed 3 extra byte(s)"));
    assert_eq!(d.read("a"), "veri");
}

#[test]
fn invalid_repair_options_leave_no_output() {
    let d = Dir::new("repair");
    d.write("a", "x");
    for pct in ["0", "101", "200"] {
        d.fails(&["encrypt", "-i", "a", "-o", "a.enc", "--repair", pct], "Repair percentage must be 1..100");
        assert!(!exists(d.path("a.enc")));
    }
    let o = d.run(&["encrypt", "-i", "a", "-o", "-", "--repair", "5"]);
    assert!(!o.status.success() && o.stdout.is_empty());
    for pct in ["1", "100"] {
        d.ok(&["encrypt", "-i", "a", "-o", &format!("{pct}.enc"), "--repair", pct]);
        d.ok(&["repair-check", "-i", &format!("{pct}.enc")]);
    }
}

/// Hedefi olmayan sembolik bağ da "dolu" sayılır: ne klasör açma ne anahtar üretme onu ezer.
#[cfg(unix)]
#[test]
fn dangling_symlinks_are_not_replaced() {
    let d = Dir::new("symlink");
    std::fs::create_dir(d.path("in")).unwrap();
    d.write("in/a", "selam");
    d.ok(&["encrypt", "-i", "in", "-o", "a.enc"]);
    for name in ["out", "k.key", "s.sigpub"] {
        std::os::unix::fs::symlink("yok", d.path(name)).unwrap();
    }
    d.fails(&["decrypt", "-i", "a.enc", "-o", "out"], "already exists");
    d.fails(&["keygen", "-o", "k"], "already exists");
    d.fails(&["sign-keygen", "-o", "s"], "already exists");
    for name in ["out", "k.key", "s.sigpub"] {
        assert!(std::fs::symlink_metadata(d.path(name)).unwrap().is_symlink());
    }
    assert!(!exists(d.path("k.pub")) && !exists(d.path("s.sigkey")));
}

#[test]
fn migrate_reports_a_dropped_signature() {
    let d = Dir::new("migrate-signed");
    let sk = kaotik::signfile::SigningKey::generate().unwrap();
    let opts = kaotik::frame::FrameOptions { signer: Some(&sk), ..Default::default() };
    let mut ct = Vec::new();
    kaotik::encrypt_kaotik_with(&b"imzali"[..], &mut ct, PW, opts).unwrap();
    std::fs::write(d.path("a"), ct).unwrap();
    let err = String::from_utf8(d.run(&["migrate", "-i", "a", "-o", "b"]).stderr).unwrap();
    assert!(err.contains(&sk.verifying_key().fingerprint()) && err.contains("not carried over"), "{err}");
    d.ok(&["decrypt", "--mode", "aes", "-i", "b", "-o", "c"]);
    assert_eq!(d.read("c"), "imzali");
}
