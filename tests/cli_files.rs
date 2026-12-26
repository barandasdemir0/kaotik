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
    // `plausible-open` da klasörü açar: her v12 dosyasını okur.
    d.ok(&["plausible-open", "-i", "b.enc", "-o", "out2"]);
    assert_eq!(d.read("out2/a.txt"), "selam");
    // Tek dosyalar iki hedefe de taşınır.
    d.write("f", "dosya");
    d.ok(&["encrypt", "-i", "f", "-o", "f.enc"]);
    for to in ["aes", "kaotik"] {
        d.ok(&["migrate", "--to", to, "-i", "f.enc", "-o", &format!("f.{to}")]);
        d.ok(&["decrypt", "--mode", to, "-i", &format!("f.{to}"), "-o", &format!("f.{to}.dec")]);
        assert_eq!(d.read(&format!("f.{to}.dec")), "dosya");
    }
}

/// Kütüphaneyle yazılmış imzalı bağlam (ör. alıcı listesi) aynı imzacıda korunur, yenisinde düşer.
#[test]
fn migrate_keeps_the_signed_context_of_the_same_signer() {
    use sha2::{Digest, Sha256};
    let d = Dir::new("migrate-ctx");
    d.ok(&["sign-keygen", "-o", "s"]);
    d.ok(&["sign-keygen", "-o", "t"]);
    let sk = kaotik::signfile::SigningKey::from_bytes(&std::fs::read(d.path("s.sigkey")).unwrap(), None).unwrap();
    let opts = kaotik::frame::FrameOptions { signer: Some(&sk), pad: true, ctx: b"alice,bob".to_vec(), ..Default::default() };
    let mut f = Vec::new();
    kaotik::encrypt_kaotik_with(&b"selam"[..], &mut f, PW, opts).unwrap();
    std::fs::write(d.path("a"), &f).unwrap();
    d.ok(&["migrate", "--to", "kaotik", "-i", "a", "-o", "b", "--sign-with", "s.sigkey"]);
    d.ok(&["migrate", "--to", "kaotik", "-i", "a", "-o", "c", "--sign-with", "t.sigkey", "--new-signer"]);
    // CLI'nın bağlam parolası (seçeneksiz).
    let hash = format!("{:x}", Sha256::digest(PW));
    let pw = format!("{PW}|CTX:{}A1!", &hash[..16]);
    for (file, want) in [("b", &b"alice,bob"[..]), ("c", b"")] {
        let mut out = Vec::new();
        let r = std::fs::File::open(d.path(file)).unwrap();
        let info = kaotik::decrypt_kaotik_seekable(r, &mut out, &pw).unwrap().unwrap();
        assert_eq!((&out[..], &info.ctx[..]), (&b"selam"[..], want), "{file}");
    }
}

/// `--protect` anahtarı gerçekten verilen parolayla kilitler; zayıf ya da eksik parola reddedilir.
#[test]
fn protected_keys_use_the_given_password() {
    let d = Dir::new("protect");
    let mut none = d.cmd(&["keygen", "-o", "a", "--protect"]);
    let o = none.env_remove("KAOTIK_PASSWORD").output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("Missing --password-file or KAOTIK_PASSWORD"));
    let o = d.cmd(&["keygen", "-o", "a", "--protect"]).env("KAOTIK_PASSWORD", "password123password").output().unwrap();
    assert!(!o.status.success() && !exists(d.path("a.key")) && !exists(d.path("a.pub")));
    d.ok(&["keygen", "-o", "a", "--protect"]);
    d.write("m", "selam");
    d.ok(&["seal", "-i", "m", "-o", "c", "--to", "a.pub"]);
    d.ok(&["open", "-i", "c", "-o", "x", "--key", "a.key"]);
    assert_eq!(d.read("x"), "selam");
    let o = d.cmd(&["open", "-i", "c", "-o", "y", "--key", "a.key"]).env("KAOTIK_PASSWORD", "Zq8!mW3#rT6@yP1$kL4n").output().unwrap();
    assert!(!o.status.success() && !exists(d.path("y")));
}

/// Eksik parola iletisi doğru değişkeni ve seçeneği söyler.
#[test]
fn missing_deniable_passwords_are_named() {
    let d = Dir::new("deniable-names");
    d.write("a", "x");
    let args = ["plausible-create", "--decoy-input", "a", "--hidden-input", "a", "-o", "o"];
    d.fails(&args, "Missing KAOTIK_DECOY_PASSWORD or --decoy-password");
    let o = d.cmd(&args).env("KAOTIK_DECOY_PASSWORD", PW).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && err.contains("Missing KAOTIK_HIDDEN_PASSWORD or --hidden-password"), "{err}");
}

#[test]
fn repair_fix_says_what_it_did_with_a_copy() {
    let d = Dir::new("fix-copy");
    let text = "0123456789".repeat(1000);
    d.write("a", &text);
    d.ok(&["repair-create", "-i", "a"]);
    let fix = |out: &str| String::from_utf8(d.run(&["repair-fix", "-i", "a", "--with", "a.krep", "-o", out]).stderr).unwrap();
    let e = fix("b");
    assert!(e.contains("a was intact; copied to b"), "{e}");
    d.write("a", &format!("{text}++"));
    let e = fix("c");
    assert!(e.contains("Removed 2 extra byte(s)"), "{e}");
    // Hem hasar hem fazladan bayt: onarılan parça bildirilir.
    d.write("a", &format!("X{}++", &text[1..]));
    let e = fix("e");
    assert!(e.contains("Repaired 1 shard(s)"), "{e}");
    for f in ["b", "c", "e"] {
        assert!(d.read(f) == text, "{f}");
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
    d.fails(&["decrypt", "-i", "a.enc", "-o", "out"], "broken symbolic link");
    d.fails(&["keygen", "-o", "k"], "already exists");
    d.fails(&["sign-keygen", "-o", "s"], "already exists");
    for name in ["out", "k.key", "s.sigpub"] {
        assert!(std::fs::symlink_metadata(d.path(name)).unwrap().is_symlink());
    }
    assert!(!exists(d.path("k.pub")) && !exists(d.path("s.sigkey")));
}

/// Yalnızca kaotik modda anlamlı seçenekler başka modda reddedilir; mod adı harf boyuna duyarsızdır.
#[test]
fn options_that_need_kaotik_mode_are_refused_elsewhere() {
    let d = Dir::new("modes");
    d.write("a", "x");
    std::fs::create_dir(d.path("dir")).unwrap();
    d.ok(&["sign-keygen", "-o", "s"]);
    let aes = ["encrypt", "--mode", "aes", "-o", "e"];
    d.fails(&[&aes[..], &["-i", "a", "--size-class", "pow2"]].concat(), "--size-class works with kaotik mode");
    d.fails(&[&aes[..], &["-i", "a", "--strong-kdf"]].concat(), "--strong-kdf works with kaotik mode");
    d.fails(&[&aes[..], &["-i", "a", "--sign-with", "s.sigkey"]].concat(), "--sign-with works with kaotik mode");
    d.fails(&[&aes[..], &["-i", "dir"]].concat(), "Folders can be encrypted in kaotik mode");
    d.fails(&["encrypt", "--mode", "rot13", "-i", "a", "-o", "e"], "Invalid mode");
    assert!(!exists(d.path("e")));
    d.ok(&["encrypt", "--mode", "KAOTIK", "--sign-with", "s.sigkey", "-i", "a", "-o", "e"]);
    d.fails(&["decrypt", "--mode", "aes", "--from", "s.sigpub", "-i", "e", "-o", "b"], "--from works with kaotik mode only");
    d.fails(&["decrypt", "--mode", "rot13", "-i", "e", "-o", "b"], "Invalid mode");
    assert!(!exists(d.path("b")));
    d.ok(&["decrypt", "--mode", "Kaotik", "--from", "s.sigpub", "-i", "e", "-o", "b"]);
    assert_eq!(d.read("b"), "x");
}

/// `--from`: yanlış imzacı ya da imzasız dosya reddedilir ve çıktı bırakılmaz.
#[test]
fn the_expected_signer_is_enforced() {
    let d = Dir::new("from");
    d.write("a", "x");
    d.ok(&["sign-keygen", "-o", "s"]);
    d.ok(&["sign-keygen", "-o", "t"]);
    d.ok(&["keygen", "-o", "k"]);
    d.ok(&["encrypt", "--sign-with", "s.sigkey", "-i", "a", "-o", "signed"]);
    d.ok(&["encrypt", "-i", "a", "-o", "plain"]);
    d.fails(&["decrypt", "--from", "t.sigpub", "-i", "signed", "-o", "b"], "File is not signed by");
    d.fails(&["decrypt", "--from", "s.sigpub", "-i", "plain", "-o", "b"], "File is not signed by");
    d.ok(&["seal", "--to", "k.pub", "--sign-with", "s.sigkey", "-i", "a", "-o", "sealed"]);
    d.ok(&["seal", "--to", "k.pub", "-i", "a", "-o", "unsigned"]);
    d.fails(&["open", "--key", "k.key", "--from", "t.sigpub", "-i", "sealed", "-o", "b"], "File is not signed by");
    d.fails(&["open", "--key", "k.key", "--from", "s.sigpub", "-i", "unsigned", "-o", "b"], "File is not signed by");
    assert!(!exists(d.path("b")));
    d.ok(&["open", "--key", "k.key", "--from", "s.sigpub", "-i", "sealed", "-o", "b"]);
}

/// Anahtarın saklanacağı yer tek olmalı; reddedilen seçim geride dosya bırakmaz.
#[test]
fn keygen_storage_options_are_exclusive() {
    let d = Dir::new("stores");
    let stores: [&[&str]; 4] = [&["--tpm"], &["--yubikey", "1"], &["--split", "2/3"], &["--keyring", "x"]];
    for (i, a) in stores.iter().enumerate() {
        for b in &stores[i + 1..] {
            d.fails(&[&["keygen", "-o", "k"][..], a, b].concat(), "cannot be combined");
        }
    }
    // --protect yalnızca --tpm (PIN) ve --keyring (parolalı yedek) ile anlamlıdır.
    for a in &stores[1..3] {
        d.fails(&[&["keygen", "-o", "k", "--protect"][..], a].concat(), "cannot be combined");
    }
    assert_eq!(std::fs::read_dir(d.path(".")).unwrap().count(), 0);
    d.write("k.share2", "");
    d.fails(&["keygen", "-o", "k", "--split", "2/3"], "k.share2 already exists");
    assert!(!exists(d.path("k.share1")) && !exists(d.path("k.pub")));
}

/// Dört parola değişkeni de ne alt sürece geçer ne de ortam bloğunda kalır (blok yalnızca okunabildiği
/// yerde denetlenir: süreç kendini diğer kullanıcılara kapatır).
#[cfg(target_os = "linux")]
#[test]
fn password_variables_are_removed_from_the_environment() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new("environ");
    d.write("ykman", "#!/bin/sh\nenv > seen\ncat /proc/$PPID/environ >> seen 2>/dev/null\nexit 1\n");
    std::fs::set_permissions(d.path("ykman"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut c = d.cmd(&["keygen", "-o", "k", "--yubikey", "1"]);
    for name in ["NEW", "DECOY", "HIDDEN"] {
        c.env(format!("KAOTIK_{name}_PASSWORD"), format!("{PW}-{name}"));
    }
    let o = c.env("KAOTIK_YKMAN", d.path("ykman")).env("KAOTIK_MARK", "1").output().unwrap();
    assert!(!o.status.success());
    let seen = String::from_utf8_lossy(&std::fs::read(d.path("seen")).unwrap()).into_owned();
    assert!(seen.contains("KAOTIK_MARK") && !seen.contains("PASSWORD") && !seen.contains(PW), "{seen}");
}

/// `info` her dosya türünü tanır. Bütün türlerde çıktı denetlenir: tanınmayan etiket "gizli biçim
/// olabilir" metnine düşer ve kullanıcıyı yanıltır.
#[test]
fn info_names_every_file_kind() {
    let d = Dir::new("info");
    let info = |f: &str| {
        let o = d.run(&["info", f]);
        assert!(o.status.success(), "{f}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for f in std::fs::read_dir(&fixtures).unwrap().map(Result::unwrap) {
        std::fs::copy(f.path(), d.path("").join(f.file_name())).unwrap();
    }
    std::fs::copy(d.path("test4.revoke.cert"), d.path("test4.revoke")).unwrap();
    d.ok(&["sign", "--key", "test.sigkey", "-i", "msg.bin", "-o", "msg.sig"]);
    for (name, label) in [
        ("yubi", "KYBK"),
        ("tpm", "KTPM"),
        ("aes9", "KAOS\x08\0\x03yarim"),
        ("v9", "KAOS\x09\0\x01"),
        ("kyber", "KAOS\x03\0\x02"),
        ("short-kaos", "KAOS\x03\0"),
        ("short-share", "KSHR\x01\x02"),
    ] {
        d.write(name, label);
    }
    for (name, day) in [("past.pub", 20_000), ("future.pub", 60_000)] {
        let card = kaotik::keyfile::KeyMaterial::from_seed(&[7; 32], day).public_card();
        std::fs::write(d.path(name), card).unwrap();
    }
    let unlabeled = "no recognizable label";
    let table: &[(&str, &[&str])] = &[
        ("msg.v5.kao", &["kaotik (legacy) (format version 5), 5956 bytes", "migrate", "valid (not decrypted)"]),
        ("msg.v10.kao", &["kaotik v10 (format version 10), 4940 bytes", "Argon2id", "valid (not decrypted)"]),
        ("msg.v11.kao", &["kaotik v11 (format version 11), 43084 bytes", "size hiding", "valid (not decrypted)"]),
        ("msg.v8.aes", &["AES-256-GCM stream (format version 8), 4175 bytes", "valid (not decrypted)"]),
        ("aes9", &["format version 8", "INVALID"]),
        ("v9", &["kaotik v9 (format version 9), 7 bytes", "read-only", "INVALID"]),
        ("kyber", &["Kyber (legacy mode) (format version 3)", "--key-out"]),
        ("short-kaos", &[unlabeled, "(6 bytes)"]),
        ("short-share", &[unlabeled, "(6 bytes)"]),
        ("past.pub", &["expires: 2024-10-04 (EXPIRED)"]),
        ("future.pub", &["expires: 2134-04-11\n"]),
        ("msg.v1.kpq", &["(seal) v1, 1 recipient(s), 5748 bytes", "older format", "not identified"]),
        ("msg.v2.kpq", &["(seal) v2, 3 recipient(s)", "older format"]),
        ("msg.v3.kpq", &["(seal) v3, 2 recipient(s)", "inside the encryption", "not identified"]),
        ("msg.v4.kpq", &[unlabeled, "(46991 bytes)"]),
        ("msg.v12.kao", &[unlabeled]),
        ("empty.bin", &[unlabeled, "(0 bytes)"]),
        ("test.key", &["SECRET key v1 — keep private"]),
        ("test4.key", &["SECRET key v2 (seed; paper backup possible)"]),
        ("test4.strong.key", &["SECRET key, password-locked"]),
        ("yubi", &["SECRET key, bound to a YubiKey"]),
        ("tpm", &["SECRET key, sealed to a TPM"]),
        ("test3.share2", &["key share #2 (any 2 shares"]),
        ("test.pub", &["card v1 (X25519 + ML-KEM-1024)", "older card", "29D4-60C9", "E642-F025-F841-BC9C", "town bleak annual", "expires: never"]),
        ("test4.v3.pub", &["card v3 (X25519 + ML-KEM-1024 + HQC-256", "AB2A-D151-4F6D-9D40"]),
        ("test4.pub", &["card v2", "REVOKED"]),
        ("test.sigpub", &["signing public key", "29D4-60C9-DC5A-6C27", "clap perfect crash"]),
        ("test.sigkey", &["SECRET signing key"]),
        ("test.pub.cert", &["card certificate", "29D4-60C9-DC5A-6C27", "(Test Fixture)", "issued: 2026-12-17"]),
        ("test4.revoke", &["revocation certificate"]),
        ("msg.sig", &["detached signature"]),
    ];
    for (f, want) in table {
        let out = info(f);
        assert!(want.iter().all(|w| out.contains(w)), "{f}: {want:?}\n{out}");
        assert_eq!(out.contains(unlabeled), want[0] == unlabeled, "{f}: {out}");
        assert_eq!(out.contains("REVOKED"), *f == "test4.pub", "{f}: {out}");
        assert_eq!(out.contains("older card"), matches!(*f, "test.pub" | "test4.pub"), "{f}: {out}");
    }
}

/// `open` göndereni doğru anlatır: imzasız, bu alıcıya imzalı ve başkasınca yeniden şifrelenmiş.
#[test]
fn open_tells_who_the_sender_wrote_to() {
    let d = Dir::new("sender");
    d.write("a", "x");
    d.ok(&["sign-keygen", "-o", "s"]);
    d.ok(&["keygen", "-o", "k"]);
    d.ok(&["keygen", "-o", "m"]);
    d.ok(&["seal", "--to", "k.pub", "-i", "a", "-o", "unsigned"]);
    d.ok(&["seal", "--to", "k.pub", "--sign-with", "s.sigkey", "-i", "a", "-o", "mine"]);
    d.ok(&["rekey", "--key", "k.key", "--to", "m.pub", "-i", "mine", "-o", "moved"]);
    for (key, file, unsigned, moved) in
        [("k.key", "unsigned", true, false), ("k.key", "mine", false, false), ("m.key", "moved", false, true)]
    {
        let o = d.run(&["open", "--key", key, "-i", file, "-o", &format!("{file}.out")]);
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(o.status.success() && d.read(&format!("{file}.out")) == "x", "{file}: {err}");
        assert_eq!(err.contains("Not signed"), unsigned, "{file}: {err}");
        assert_eq!(err.contains("did not encrypt this file for your key"), moved, "{file}: {err}");
    }
}

/// Her katman tek başına uygulanır ve yalnızca kendi seçeneğiyle açılır: dosyadan ve borudan,
/// tek dosyada ve klasörde.
#[test]
fn every_layer_works_alone() {
    let d = Dir::new("layers");
    d.write("a", "katmanli");
    std::fs::create_dir(d.path("in")).unwrap();
    d.write("in/a", "klasorde");
    for layer in ["--polymorphic", "--entropy-poison", "--quantum-canary"] {
        d.ok(&["encrypt", layer, "-i", "a", "-o", "e"]);
        d.fails(&["decrypt", "-i", "e", "-o", "yok"], "");
        assert!(!exists(d.path("yok")), "{layer}");
        d.ok(&["decrypt", layer, "-i", "e", "-o", &layer[2..]]);
        assert_eq!(d.read(&layer[2..]), "katmanli");
        let piped = d.run(&["decrypt", layer, "-i", "e", "-o", "-"]);
        assert!(piped.status.success() && piped.stdout == b"katmanli", "{layer}");
    }
    d.ok(&["encrypt", "--polymorphic", "-i", "in", "-o", "e"]);
    d.fails(&["decrypt", "--polymorphic", "-i", "e", "-o", "-"], "holds a folder");
    d.ok(&["decrypt", "--polymorphic", "-i", "e", "-o", "out"]);
    assert_eq!(d.read("out/a"), "klasorde");
}

/// Süresi dolmamış dead-man zarfı bayraksız açılır; süresi dolanı yalnızca acil durum anahtarı açar.
#[test]
fn deadman_files_open_until_they_expire() {
    let d = Dir::new("deadman");
    d.write("a", "zarfli");
    let seal = |until: &str| d.ok(&["encrypt", "--not-after-unix", until, "--emergency-key", "Acil-91!Lamba.Deniz", "-i", "a", "-o", "e"]);
    seal("99999999999");
    d.ok(&["decrypt", "-i", "e", "-o", "b"]);
    assert_eq!(d.read("b"), "zarfli");
    seal("1");
    d.fails(&["decrypt", "-i", "e", "-o", "c"], "");
    assert!(!exists(d.path("c")));
    d.ok(&["decrypt", "--emergency-key", "Acil-91!Lamba.Deniz", "-i", "e", "-o", "c"]);
    assert_eq!(d.read("c"), "zarfli");
}

/// `--honey`: yanlış parolada hata yerine sahte içerik; doğru parolada gerçek içerik. Seçenek yoksa hata.
#[test]
fn honey_answers_a_wrong_password() {
    let d = Dir::new("honey");
    d.write("a", "gercek");
    d.ok(&["encrypt", "-i", "a", "-o", "e"]);
    let wrong = |args: &[&str]| d.cmd(args).env("KAOTIK_PASSWORD", format!("{PW}-yanlis")).output().unwrap();
    assert!(!wrong(&["decrypt", "-i", "e", "-o", "-"]).status.success());
    let decoy = wrong(&["decrypt", "--honey", "-i", "e", "-o", "-"]);
    assert!(decoy.status.success() && decoy.stdout.len() > 100);
    assert!(!String::from_utf8_lossy(&decoy.stdout).to_lowercase().contains("decoy"));
    assert!(wrong(&["decrypt", "--honey", "-i", "e", "-o", "b"]).status.success());
    assert_eq!(std::fs::read(d.path("b")).unwrap(), decoy.stdout, "the same password always gets the same answer");
    d.ok(&["decrypt", "--honey", "-i", "e", "-o", "c"]);
    assert_eq!(d.read("c"), "gercek");
}

/// Seçilen kip ve KDF gücü gerçekten uygulanır: `--strong-kdf` sessizce olağan ayara düşemez.
#[test]
fn the_chosen_mode_and_kdf_are_used() {
    let d = Dir::new("mode-used");
    d.write("a", "x");
    d.ok(&["encrypt", "--mode", "AES", "-i", "a", "-o", "e"]);
    assert!(std::fs::read(d.path("e")).unwrap().starts_with(b"KAOS\x08\0\x03"), "AES v8");
    d.ok(&["decrypt", "--mode", "aes", "-i", "e", "-o", "b"]);
    assert_eq!(d.read("b"), "x");
    d.ok(&["encrypt", "--strong-kdf", "-i", "a", "-o", "strong"]);
    d.fails(&["decrypt", "-i", "strong", "-o", "c"], "Decryption failed");
    d.ok(&["decrypt", "--strong-kdf", "-i", "strong", "-o", "c"]);
    assert_eq!(d.read("c"), "x");
}

/// `fingerprint` iki açık anahtar türünü de tanır; `card` yalnızca tohumsuz (v1) anahtarda uyarır.
#[test]
fn fingerprints_and_card_notes_fit_the_key() {
    let d = Dir::new("fingerprint");
    let fixture = |f: &str| format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"));
    for (f, want) in [("test.sigpub", "29D4-60C9-DC5A-6C27"), ("test.pub", "E642-F025-F841-BC9C")] {
        let o = d.run(&["fingerprint", &fixture(f)]);
        let all = [o.stdout, o.stderr].concat();
        assert!(o.status.success() && String::from_utf8_lossy(&all).contains(want), "{f}");
    }
    for (f, old) in [("test.key", true), ("test4.key", false)] {
        let o = d.run(&["card", "--key", &fixture(f), "-o", &format!("{f}.pub")]);
        assert!(o.status.success(), "{f}");
        assert_eq!(String::from_utf8_lossy(&o.stderr).contains("old (v1) key"), old, "{f}");
    }
}

/// Eski AES ve Kyber dosyaları da taşınır; `--to kaotik` boyutu `encrypt` gibi gizler.
#[test]
fn migrate_reads_every_old_mode() {
    let d = Dir::new("migrate-modes");
    let text = "eski kip ".repeat(12_345);
    d.write("a", &text);
    d.ok(&["encrypt", "-i", "a", "-o", "kaotik.enc"]);
    d.ok(&["encrypt", "--mode", "aes", "-i", "a", "-o", "aes.enc"]);
    d.ok(&["encrypt", "--mode", "kyber", "--key-out", "k", "-i", "a", "-o", "kyber.enc"]);
    d.fails(&["migrate", "--to", "kaotik", "-i", "kyber.enc", "-o", "x"], "need --key-file");
    assert!(!exists(d.path("x")));
    let len = |f: &str| std::fs::metadata(d.path(f)).unwrap().len();
    for from in ["kaotik", "aes", "kyber"] {
        let key: &[&str] = if from == "kyber" { &["--key-file", "k"] } else { &[] };
        d.ok(&[&["migrate", "--to", "kaotik", "-i", &format!("{from}.enc"), "-o", "new"][..], key].concat());
        assert_eq!(len("new"), len("kaotik.enc"), "{from}");
        d.ok(&["decrypt", "-i", "new", "-o", "b"]);
        assert!(d.read("b") == text, "{from}");
    }
}

/// Girdi ve çıktı birbirinden bağımsız olarak boru olabilir.
#[test]
fn input_and_output_can_be_pipes_separately() {
    let d = Dir::new("one-pipe");
    d.write("a", "boru");
    d.ok(&["encrypt", "-i", "a", "-o", "e"]);
    let o = d.run(&["decrypt", "-i", "e", "-o", "-"]);
    assert!(o.status.success() && o.stdout == b"boru" && !exists(d.path("-")));
    let e = std::fs::File::open(d.path("e")).unwrap();
    assert!(d.cmd(&["decrypt", "-i", "-", "-o", "b"]).stdin(e).status().unwrap().success());
    assert_eq!(d.read("b"), "boru");
    // `verify` etiketli dosyayı iki yoldan da denetler; kesik dosyayı ikisinde de reddeder.
    d.ok(&["encrypt", "--mode", "aes", "-i", "a", "-o", "whole"]);
    let whole = std::fs::read(d.path("whole")).unwrap();
    std::fs::write(d.path("cut"), &whole[..whole.len() - 20]).unwrap();
    for (f, good) in [("whole", true), ("cut", false)] {
        assert_eq!(d.run(&["verify", "-i", f]).status.success(), good, "{f}");
        let pipe = std::fs::File::open(d.path(f)).unwrap();
        assert_eq!(d.cmd(&["verify", "-i", "-"]).stdin(pipe).status().unwrap().success(), good, "{f}");
    }
}

/// `seal` boyutu gizler; yalnızca `--no-pad` gizlemez.
#[test]
fn seal_pads_unless_told_not_to() {
    let d = Dir::new("pad");
    d.ok(&["keygen", "-o", "k"]);
    d.write("a", &"x".repeat(100_000));
    d.write("b", &"x".repeat(100_001));
    let len = |args: &[&str]| {
        d.ok(&[&["seal", "--to", "k.pub", "-o", "e"][..], args].concat());
        std::fs::metadata(d.path("e")).unwrap().len()
    };
    assert_eq!(len(&["-i", "a"]), len(&["-i", "b"]));
    assert_eq!(len(&["--no-pad", "-i", "a"]) + 1, len(&["--no-pad", "-i", "b"]));
}

/// Eşikli dosya düz payla da şifreli payla da açılır; bozuk pay adıyla bildirilir.
#[test]
fn threshold_parts_work_plain_and_encrypted() {
    let d = Dir::new("parts");
    d.write("a", "esik");
    d.ok(&["keygen", "-o", "k"]);
    d.ok(&["keygen", "-o", "m"]);
    d.ok(&["seal", "--threshold", "2", "--to", "k.pub", "--to", "m.pub", "-i", "a", "-o", "e"]);
    d.ok(&["share-open", "--key", "m.key", "-i", "e", "-o", "plain"]);
    d.ok(&["share-open", "--key", "m.key", "--to", "k.pub", "-i", "e", "-o", "locked"]);
    for part in ["plain", "locked"] {
        let out = format!("{part}.out");
        d.ok(&["open", "--key", "k.key", "--part", part, "-i", "e", "-o", &out]);
        assert_eq!(d.read(&out), "esik");
    }
    let whole = std::fs::read(d.path("plain")).unwrap();
    std::fs::write(d.path("cut"), &whole[..whole.len() - 1]).unwrap();
    d.fails(&["open", "--key", "k.key", "--part", "cut", "-i", "e", "-o", "x"], "cut: not a part");
    assert!(!exists(d.path("x")));
}

/// Basılan kelimeler olduğu gibi geri okunur; "Share N:" başlığı yalnızca bölünmüş yedekte vardır.
#[test]
fn printed_paper_backups_restore() {
    let d = Dir::new("paper");
    d.ok(&["keygen", "-o", "k"]);
    let restore = |words: &str, out: &str| {
        // Baskıdaki sıra numaraları kâğıtta kalır: yalnızca kelimeler yazılır.
        let typed = words.lines().map(|l| match l.starts_with("Share") {
            true => format!("{l}\n"),
            false => l.split_whitespace().filter(|w| !w.ends_with('.')).collect::<Vec<_>>().join(" ") + "\n",
        });
        d.write("typed", &typed.collect::<String>());
        let stdin = std::fs::File::open(d.path("typed")).unwrap();
        assert!(d.cmd(&["paper-restore", "-o", out]).stdin(stdin).status().unwrap().success(), "{out}");
        assert!(std::fs::read(d.path(&format!("{out}.key"))).unwrap() == std::fs::read(d.path("k.key")).unwrap(), "{out}");
    };
    let print = |args: &[&str]| {
        let o = d.run(&[&["paper-backup", "--key", "k.key"][..], args].concat());
        assert!(o.status.success());
        String::from_utf8(o.stdout).unwrap()
    };
    let whole = print(&[]);
    assert!(!whole.contains("Share"));
    restore(&whole, "whole");
    let split = print(&["--split", "2/3"]);
    let third = split.find("Share 3:").unwrap();
    assert!(split.starts_with("Share 1:") && split.contains("\nShare 2:"));
    restore(&split[..third], "split");
}

/// `repair-check` yalnızca sağlam dosyada başarı döndürür; çıktısı hasarın onarılabilirliğini söyler.
#[test]
fn repair_check_tells_if_the_damage_can_be_fixed() {
    let d = Dir::new("damage");
    let data = "0123456789abcdef".repeat(20_000);
    d.write("a", &data);
    d.ok(&["repair-create", "--percent", "5", "-i", "a"]);
    let check = || {
        let o = d.run(&["repair-check", "-i", "a"]);
        (o.status.success(), String::from_utf8([o.stdout, o.stderr].concat()).unwrap())
    };
    let (ok, out) = check();
    assert!(ok && out.contains("is intact"), "{out}");
    d.write("a", &data.replacen('5', "!", 1));
    let (ok, out) = check();
    assert!(!ok && out.contains("DAMAGED") && out.contains("Repairable"), "{out}");
    d.ok(&["repair-fix", "-i", "a"]);
    assert!(d.read("a") == data);
    d.write("a", &data.replace('5', "!"));
    let (ok, out) = check();
    assert!(!ok && out.contains("Not repairable"), "{out}");
}

/// Zaman kilidi kayıttan sürer ve kaydı sonunda siler; kısa hesap hiç kayıt yazmaz.
#[test]
fn timelock_resumes_from_its_checkpoint() {
    let d = Dir::new("timelock");
    let steps = 200_500;
    let mut file = Vec::new();
    kaotik::timelock::lock(steps, &b"sabir"[..], &mut file).unwrap();
    std::fs::write(d.path("a"), &file).unwrap();
    // Olmayan klasör: kayıt yazılmaya kalkılsaydı hata verirdi.
    d.ok(&["timelock-open", "--checkpoint", "yok/kayit", "-i", "a", "-o", "b"]);
    assert_eq!(d.read("b"), "sabir");
    let (t, n) = kaotik::timelock::read_header(&mut &file[..]).unwrap();
    let mut solver = kaotik::timelock::Solver::new(&n, t);
    solver.step(steps - 10);
    std::fs::write(d.path("a.progress"), solver.checkpoint()).unwrap();
    let o = d.run(&["timelock-open", "-i", "a", "-o", "c"]);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success() && err.contains("a.progress: 200490/200500"), "{err}");
    assert_eq!(d.read("c"), "sabir");
    assert!(!exists(d.path("a.progress")));
}

/// Resmin içine resim: çıktı yine PNG'dir (imza, IHDR ve öteki parçalar aynı), içteki dosya bayt
/// bayt geri gelir; JPEG taşıyıcı reddedilir ve geride çıktı bırakmaz.
#[test]
fn stego_hides_a_picture_inside_a_picture() {
    let d = Dir::new("stego");
    let v = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/stego");
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::copy(fx.join("msg.stego.png"), d.path("dis.png")).unwrap();
    std::fs::copy(v.join("ga8.png"), d.path("ic.png")).unwrap();
    d.ok(&["stego-embed", "--carrier", "dis.png", "-i", "ic.png", "-o", "yeni.png"]);
    let (old, new) = (std::fs::read(d.path("dis.png")).unwrap(), std::fs::read(d.path("yeni.png")).unwrap());
    assert_eq!(new[..33], old[..33], "PNG signature and IHDR are kept");
    assert_ne!(new, old);
    d.ok(&["stego-extract", "-i", "yeni.png", "-o", "geri.png"]);
    assert_eq!(std::fs::read(d.path("geri.png")).unwrap(), std::fs::read(d.path("ic.png")).unwrap());
    let wrong = d.cmd(&["stego-extract", "-i", "yeni.png", "-o", "yanlis"]).env("KAOTIK_PASSWORD", format!("{PW}-yanlis")).output().unwrap();
    assert!(!wrong.status.success() || std::fs::read(d.path("yanlis")).unwrap() != std::fs::read(d.path("ic.png")).unwrap());
    std::fs::write(d.path("foto.jpg"), [&[0xFF, 0xD8, 0xFF, 0xE0][..], &[0x40; 5000]].concat()).unwrap();
    d.fails(&["stego-embed", "--carrier", "foto.jpg", "-i", "ic.png", "-o", "x.jpg"], "JPEG carriers are not supported");
    assert!(!exists(d.path("x.jpg")));
    d.fails(&["stego-embed", "--carrier", "ic.png", "-i", "dis.png", "-o", "y.png"], "Carrier image too small");
}
