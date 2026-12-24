//! CLI: hiçbir akış veriyi ya da üst veriyi sessizce kaybetmemeli.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PW: &str = "kX9#vL2qT!m8Rz4$wP7n";
/// CLI'nin `PW` için kullandığı parola: PW ‖ "|CTX:" ‖ SHA-256(PW) ilk 16 hane ‖ "A1!".
const CLI_PW: &str = "kX9#vL2qT!m8Rz4$wP7n|CTX:ec30c4b10ef6294eA1!";

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kaotik-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kaotik")).current_dir(dir).env("KAOTIK_PASSWORD", PW).args(args).output().unwrap()
}
fn ok(dir: &Path, args: &[&str]) -> Output {
    let o = run(dir, args);
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    o
}
fn fails(dir: &Path, args: &[&str], why: &str) {
    let o = run(dir, args);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success() && err.contains(why), "{args:?}: {err}");
}

#[test]
fn every_mutating_file_opens_later() {
    let t = Tmp::new("mutating");
    let d = &t.0;
    for i in 0..3 {
        std::fs::write(d.join(format!("{i}")), format!("içerik {i}")).unwrap();
        ok(d, &["encrypt", "-i", &format!("{i}"), "-o", &format!("{i}.kao"), "--mutating"]);
    }
    // stdout çıktısı durumu ilerletmez, ama tohumu kaydedilir.
    let piped = ok(d, &["encrypt", "-i", "0", "-o", "-", "--mutating"]).stdout;
    std::fs::write(d.join("piped.kao"), piped).unwrap();
    // Araya giren şifreleme durumu ilerletir; öncekiler yine açılmalı.
    ok(d, &["encrypt", "-i", "0", "-o", "son.kao", "--mutating"]);
    // Şifreli dosyanın adı önemsizdir ve önceki dosya silinmiş olabilir.
    std::fs::rename(d.join("2.kao"), d.join("tasindi.kao")).unwrap();
    std::fs::remove_file(d.join("1.kao")).unwrap();
    for (f, want) in [("0.kao", 0), ("tasindi.kao", 2), ("piped.kao", 0), ("son.kao", 0)] {
        ok(d, &["decrypt", "-i", f, "-o", "out", "--mutating"]);
        assert_eq!(std::fs::read_to_string(d.join("out")).unwrap(), format!("içerik {want}"), "{f}");
    }
    // Tohum gerçekten bağlamın parçası: bayraksız açılmaz.
    fails(d, &["decrypt", "-i", "tasindi.kao", "-o", "x"], "Decryption failed");
}

#[test]
fn migrate_keeps_folder_and_never_drops_signature() {
    let t = Tmp::new("migrate");
    let d = &t.0;
    std::fs::create_dir(d.join("klasor")).unwrap();
    std::fs::write(d.join("klasor/a"), "x").unwrap();
    ok(d, &["encrypt", "-i", "klasor", "-o", "k.kao"]);
    fails(d, &["migrate", "-i", "k.kao", "-o", "k.aes"], "holds a folder");
    assert!(!d.join("k.aes").exists());
    // Girdi = çıktı da güvenlidir.
    ok(d, &["migrate", "-i", "k.kao", "-o", "k.kao", "--to", "kaotik"]);
    ok(d, &["decrypt", "-i", "k.kao", "-o", "geri"]);
    assert_eq!(std::fs::read_to_string(d.join("geri/a")).unwrap(), "x");

    ok(d, &["sign-keygen", "-o", "s"]);
    ok(d, &["encrypt", "-i", "klasor/a", "-o", "i.kao", "--sign-with", "s.sigkey"]);
    fails(d, &["migrate", "-i", "i.kao", "-o", "y.kao", "--to", "kaotik"], "drop the signature");
    fails(d, &["migrate", "-i", "i.kao", "-o", "y.kao"], "drop the signature");
    fails(d, &["migrate", "-i", "i.kao", "-o", "y.kao", "--sign-with", "s.sigkey"], "needs --to kaotik");
    assert!(!d.join("y.kao").exists());
    ok(d, &["migrate", "-i", "i.kao", "-o", "y.kao", "--to", "kaotik", "--sign-with", "s.sigkey"]);
    ok(d, &["decrypt", "-i", "y.kao", "-o", "a2", "--from", "s.sigpub"]);
    assert_eq!(std::fs::read_to_string(d.join("a2")).unwrap(), "x");
    // Gönderen kimliği de sessizce değişmez.
    ok(d, &["sign-keygen", "-o", "t"]);
    fails(d, &["migrate", "-i", "i.kao", "-o", "z.kao", "--to", "kaotik", "--sign-with", "t.sigkey"], "--new-signer");
    assert!(!d.join("z.kao").exists());
    ok(d, &["migrate", "-i", "i.kao", "-o", "z.kao", "--to", "kaotik", "--sign-with", "t.sigkey", "--new-signer"]);
    ok(d, &["decrypt", "-i", "z.kao", "-o", "a3", "--from", "t.sigpub"]);
    // --strong-kdf yalnızca kaotik girdide anlamlıdır.
    ok(d, &["encrypt", "-m", "aes", "-i", "klasor/a", "-o", "a.aes"]);
    fails(d, &["migrate", "-i", "a.aes", "-o", "b.aes", "--strong-kdf"], "kaotik files only");
}

#[test]
fn chaff_hides_the_payload_and_deniable_files_are_not_migrated() {
    let t = Tmp::new("chaff");
    let d = &t.0;
    let secret = "GIZLI: banka hesabi 1234-5678, PIN 4321";
    std::fs::write(d.join("s"), secret.repeat(40)).unwrap();
    ok(d, &["chaff-pack", "--input", "s", "--output", "s.chaff", "--fake-packets", "16"]);
    let blob = std::fs::read(d.join("s.chaff")).unwrap();
    assert!(blob.starts_with(b"CHFF3") && !blob.windows(6).any(|w| w == b"GIZLI:"));
    ok(d, &["chaff-unpack", "--input", "s.chaff", "--output", "s2"]);
    assert_eq!(std::fs::read_to_string(d.join("s2")).unwrap(), secret.repeat(40));
    let o = Command::new(env!("CARGO_BIN_EXE_kaotik"))
        .current_dir(d)
        .env("KAOTIK_PASSWORD", "baska-bir-parola-123")
        .args(["chaff-unpack", "--input", "s.chaff", "--output", "s3"])
        .output()
        .unwrap();
    assert!(!o.status.success() && !d.join("s3").exists());

    std::fs::write(d.join("gor"), "gorunen").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_kaotik"))
        .current_dir(d)
        .env("KAOTIK_DECOY_PASSWORD", PW)
        .args(["plausible-create", "--decoy-input", "gor", "-o", "kasa.kao"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    fails(d, &["migrate", "-i", "kasa.kao", "-o", "kasa2.kao", "--to", "kaotik"], "deniable");
    assert!(!d.join("kasa2.kao").exists());
    // Sıradan v12 dosya taşınabilir.
    ok(d, &["encrypt", "-i", "gor", "-o", "g.kao"]);
    ok(d, &["migrate", "-i", "g.kao", "-o", "g2.kao", "--to", "kaotik"]);
}

#[test]
fn kyber_key_file_is_never_overwritten() {
    let t = Tmp::new("keyout");
    let d = &t.0;
    std::fs::write(d.join("a"), "x").unwrap();
    let enc = |i: &str, o: &str, k: &str| run(d, &["encrypt", "-m", "kyber", "-i", i, "-o", o, "--key-out", k]);
    assert!(enc("a", "1.kao", "k.sk").status.success());
    let key = std::fs::read(d.join("k.sk")).unwrap();
    for extra in [&[][..], &["--quantum-canary"][..]] {
        let args = [&["encrypt", "-m", "kyber", "-i", "a", "-o", "2.kao", "--key-out", "k.sk"][..], extra].concat();
        fails(d, &args, "refusing to overwrite a key");
        assert_eq!(std::fs::read(d.join("k.sk")).unwrap(), key);
        assert!(!d.join("2.kao").exists());
        // Çıktı ile anahtar aynı dosya olamaz.
        let args = [&["encrypt", "-m", "kyber", "-i", "a", "-o", "ayni", "--key-out", "./ayni"][..], extra].concat();
        fails(d, &args, "must be different files");
        assert!(!d.join("ayni").exists());
        // Başarısız şifreleme geride anahtar bırakmaz.
        let args = [&["encrypt", "-m", "kyber", "-i", "a", "-o", "yok/2.kao", "--key-out", "yeni.sk"][..], extra].concat();
        assert!(!run(d, &args).status.success());
        assert!(!d.join("yeni.sk").exists());
        let args = [&["encrypt", "-m", "kyber", "-i", "a", "-o", "ok.kao", "--key-out", "ok.sk"][..], extra].concat();
        ok(d, &args);
        std::fs::remove_file(d.join("ok.kao")).unwrap();
        std::fs::remove_file(d.join("ok.sk")).unwrap();
    }
    ok(d, &["decrypt", "-m", "kyber", "-i", "1.kao", "-o", "a2", "--key-file", "k.sk"]);
    assert_eq!(std::fs::read(d.join("a2")).unwrap(), b"x");
}

/// Dosyanın eski sürümüne ait `.krep` yerinde uygulanmaz: yeni içerik silinmez, `.damaged` oluşmaz.
#[test]
fn stale_repair_data_is_not_applied_in_place() {
    let t = Tmp::new("stalekrep");
    let d = &t.0;
    let f = d.join("v.bin");
    let old: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&f, &old).unwrap();
    ok(d, &["repair-create", "-i", "v.bin"]);
    let new: Vec<u8> = old.iter().map(|b| b ^ 0x5a).collect();
    std::fs::write(&f, &new).unwrap();
    fails(d, &["repair-fix", "-i", "v.bin"], "older version");
    assert!(std::fs::read(&f).unwrap() == new, "new content untouched");
    assert!(!d.join("v.bin.damaged").exists());
}

/// İki parçalık dosya (4097–8192 bayt): parça sınırına düşen küçük bozulma ya da sonun kesilmesi iki
/// parçayı da bozar; bu, eski sürümün onarım verisi sanılmaz, yerinde onarılır.
#[test]
fn two_shard_file_damaged_in_both_shards_is_repaired_in_place() {
    let t = Tmp::new("twoshard");
    let d = &t.0;
    let f = d.join("k.bin");
    let good: Vec<u8> = (0..4300u32).map(|i| (i * 7 % 253) as u8).collect();
    for bad in [
        [&good[..4090], &[0u8; 12][..], &good[4102..]].concat(), // sınırın iki yanı
        good[..4050].to_vec(),                                    // ikinci parça tümüyle ve birincinin sonu kesik
    ] {
        std::fs::write(&f, &good).unwrap();
        ok(d, &["repair-create", "-i", "k.bin"]);
        std::fs::write(&f, &bad).unwrap();
        ok(d, &["repair-fix", "-i", "k.bin"]);
        assert!(std::fs::read(&f).unwrap() == good);
        assert!(std::fs::read(d.join("k.bin.damaged")).unwrap() == bad);
        for x in ["k.bin.damaged", "k.bin.krep"] {
            std::fs::remove_file(d.join(x)).unwrap();
        }
    }
}

#[test]
fn ignored_options_are_refused_before_any_output() {
    let t = Tmp::new("opts");
    let d = &t.0;
    std::fs::write(d.join("a"), "x").unwrap();
    fails(d, &["encrypt", "-i", "a", "-o", "o", "--key-out", "k"], "kyber mode only");
    fails(d, &["encrypt", "-i", "a", "-o", "o", "--emergency-key", "k"], "needs --not-after-unix");
    fails(d, &["decrypt", "-m", "aes", "-i", "a", "-o", "o", "--strong-kdf"], "works with kaotik mode");
    let o = run(d, &["encrypt", "-i", "a", "-o", "-", "--repair", "5"]);
    assert!(!o.status.success() && o.stdout.is_empty(), "nothing may be written before the refusal");
    assert!(String::from_utf8_lossy(&o.stderr).contains("--repair"), "{o:?}");
    fails(d, &["repair-create", "-i", "a", "-o", "-"], "cannot write to stdout");
    assert_eq!(std::fs::read_dir(d).unwrap().count(), 1);
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }
    fn mkfifo(p: &Path) {
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: geçerli, NUL ile biten yol.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    /// Yazma ortasında hata (dosya boyu sınırı): yerinde işlemde özgün dosya olduğu gibi kalır.
    #[test]
    fn failed_write_keeps_the_original() {
        let t = Tmp::new("atomic");
        let d = &t.0;
        std::fs::write(d.join("f"), vec![7u8; 200_000]).unwrap();
        ok(d, &["encrypt", "-m", "aes", "-i", "f", "-o", "old.kao"]);
        for (file, args) in [
            ("f", &["encrypt", "-m", "aes", "--quantum-canary", "-i", "f", "-o", "f"][..]),
            ("old.kao", &["migrate", "-i", "old.kao", "-o", "old.kao", "--to", "aes"][..]),
        ] {
            let before = std::fs::read(d.join(file)).unwrap();
            // SIGXFSZ yok sayılınca aşan yazma EFBIG döndürür.
            let o = Command::new("sh")
                .current_dir(d)
                .env("KAOTIK_PASSWORD", PW)
                .args(["-c", "trap '' XFSZ; ulimit -f 100; exec \"$0\" \"$@\"", env!("CARGO_BIN_EXE_kaotik")])
                .args(args)
                .output()
                .unwrap();
            assert!(!o.status.success(), "{args:?}");
            assert!(std::fs::read(d.join(file)).unwrap() == before, "{file} was damaged");
        }
        assert_eq!(std::fs::read_dir(d).unwrap().count(), 2, "no temporary file left");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stdout_write_error_is_reported() {
        let t = Tmp::new("full");
        let d = &t.0;
        std::fs::write(d.join("a"), "satirsonuyok").unwrap();
        ok(d, &["encrypt", "-i", "a", "-o", "a.kao"]);
        // Veri de metin çıktısı da (ör. anahtar yazıldıktan sonraki parmak izi) panik değil, olağan hatadır.
        for args in [&["decrypt", "-i", "a.kao", "-o", "-"][..], &["keygen", "-o", "k"], &["selftest"]] {
            let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
            let s = Command::new(env!("CARGO_BIN_EXE_kaotik"))
                .current_dir(d)
                .env("KAOTIK_PASSWORD", PW)
                .args(args)
                .stdout(full)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&s.stderr);
            assert!(s.status.code() == Some(1) && err.contains("No space left") && !err.contains("panicked"), "{s:?}");
        }
        assert!(d.join("k.key").exists() && d.join("k.pub").exists());
    }

    #[test]
    fn mutation_files_do_not_follow_planted_links() {
        let t = Tmp::new("mutlink");
        let d = &t.0;
        std::fs::write(d.join("a"), "x").unwrap();
        std::fs::write(d.join("v1"), "kurbanin dosyasi").unwrap();
        std::os::unix::fs::symlink("v1", d.join(".kaotik_mutation_state")).unwrap();
        fails(d, &["encrypt", "-i", "a", "-o", "a.kao", "--mutating"], ".kaotik_mutation_state");
        assert!(!d.join("a.kao").exists());
        assert_eq!(std::fs::read_to_string(d.join("v1")).unwrap(), "kurbanin dosyasi");
    }

    #[test]
    fn output_targets_keys_and_pipes() {
        use std::io::Write;
        let t = Tmp::new("targets");
        let d = &t.0;
        std::fs::write(d.join("a"), "gizli").unwrap();
        // Sembolik bağ hedefi: gösterdiği dosya güncellenir, bağ yerinde kalır.
        std::fs::write(d.join("gercek"), "eski").unwrap();
        std::os::unix::fs::symlink("gercek", d.join("bag")).unwrap();
        ok(d, &["encrypt", "-i", "a", "-o", "bag"]);
        assert!(std::fs::symlink_metadata(d.join("bag")).unwrap().file_type().is_symlink());
        ok(d, &["decrypt", "-i", "gercek", "-o", "c"]);
        assert_eq!(std::fs::read_to_string(d.join("c")).unwrap(), "gizli");
        // Kırık bağ reddedilir.
        std::os::unix::fs::symlink("yok", d.join("kirik")).unwrap();
        fails(d, &["encrypt", "-i", "a", "-o", "kirik"], "broken symbolic link");
        // Anahtar dosyası, adı ya da sabit bağı çıktı olarak verilemez.
        ok(d, &["encrypt", "-m", "kyber", "-i", "a", "-o", "k.enc", "--key-out", "k.key"]);
        fails(d, &["decrypt", "-m", "kyber", "--key-file", "k.key", "-i", "k.enc", "-o", "k.key"], "different files");
        std::fs::hard_link(d.join("k.key"), d.join("k2.key")).unwrap();
        fails(d, &["decrypt", "-m", "kyber", "--key-file", "k.key", "-i", "k.enc", "-o", "k2.key"], "different files");
        // Boru girdisi: belleğe okunup çözülür.
        let enc = std::fs::read(d.join("gercek")).unwrap();
        let mut ch = Command::new(env!("CARGO_BIN_EXE_kaotik"))
            .current_dir(d)
            .env("KAOTIK_PASSWORD", PW)
            .args(["decrypt", "-i", "/dev/stdin", "-o", "p"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(&enc).unwrap();
        assert!(ch.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(d.join("p")).unwrap(), "gizli");
    }

    #[test]
    fn read_only_target_is_refused_for_other_users() {
        // root `access(W_OK)`'ı her zaman geçer; sınama yalnızca sıradan kullanıcıda anlamlıdır.
        // SAFETY: yan etkisiz sistem çağrısı.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let t = Tmp::new("readonly");
        let d = &t.0;
        std::fs::write(d.join("a"), "x").unwrap();
        std::fs::write(d.join("ro"), "dokunma").unwrap();
        std::fs::set_permissions(d.join("ro"), std::fs::Permissions::from_mode(0o444)).unwrap();
        fails(d, &["encrypt", "-i", "a", "-o", "ro"], "permission denied");
        assert_eq!(std::fs::read_to_string(d.join("ro")).unwrap(), "dokunma");
    }

    #[test]
    fn mutation_state_links_to_devices_are_not_read() {
        let t = Tmp::new("mutzero");
        let d = &t.0;
        std::fs::write(d.join("a"), "x").unwrap();
        std::os::unix::fs::symlink("/dev/zero", d.join(".kaotik_mutation_state")).unwrap();
        let t0 = std::time::Instant::now();
        let _ = run(d, &["encrypt", "-i", "a", "-o", "a.kao", "--mutating"]);
        let _ = run(d, &["decrypt", "-i", "a.kao", "-o", "b", "--mutating"]);
        assert!(t0.elapsed() < std::time::Duration::from_secs(60), "{:?}", t0.elapsed());
    }

    #[test]
    fn interrupted_run_leaves_no_temporary_file() {
        let t = Tmp::new("signal");
        let d = &t.0;
        mkfifo(&d.join("in"));
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let mut c = Command::new(env!("CARGO_BIN_EXE_kaotik"));
            c.current_dir(d).env("KAOTIK_PASSWORD", PW).args(["encrypt", "-m", "aes", "-i", "in", "-o", "out"]);
            // Testler arka planda (`&`, nohup) koşuyorsa sinyal yok sayılmış miras kalır; program buna uyar.
            // SAFETY: exec'ten önce yalnızca async-signal-safe `signal` çağrılır.
            unsafe {
                c.pre_exec(move || {
                    libc::signal(sig, libc::SIG_DFL);
                    Ok(())
                })
            };
            let mut c = c.spawn().unwrap();
            // Yazma ucu açık kalır: süreç, geçici dosyası açıkken girdi bekler.
            let _w = std::fs::OpenOptions::new().write(true).open(d.join("in")).unwrap();
            let tmp = || std::fs::read_dir(d).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".kaotik-tmp"));
            let start = std::time::Instant::now();
            while !tmp() {
                assert!(start.elapsed().as_secs() < 30, "temporary file never appeared");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // SAFETY: kendi başlattığımız çocuk süreç.
            unsafe { libc::kill(c.id() as i32, sig) };
            assert_eq!(c.wait().unwrap().signal(), Some(sig));
            assert!(!tmp(), "temporary file left after signal {sig}");
        }
    }

    #[test]
    fn special_files_and_long_names() {
        let t = Tmp::new("special");
        let d = &t.0;
        std::fs::write(d.join("a"), "x").unwrap();
        mkfifo(&d.join("fifo"));
        fails(d, &["encrypt", "-m", "aes", "-i", "a", "-o", "fifo"], "not a regular file");
        assert!(std::fs::metadata(d.join("fifo")).unwrap().file_type().is_fifo());
        ok(d, &["encrypt", "-m", "aes", "-i", "a", "-o", &"u".repeat(255)]);
    }

    #[test]
    fn restored_folder_and_repair_permissions() {
        let t = Tmp::new("perm");
        let d = &t.0;
        std::fs::create_dir(d.join("k")).unwrap();
        std::fs::write(d.join("k/a"), "x").unwrap();
        std::fs::set_permissions(d.join("k/a"), std::fs::Permissions::from_mode(0o640)).unwrap();
        ok(d, &["encrypt", "-i", "k", "-o", "k.kao"]);
        ok(d, &["decrypt", "-i", "k.kao", "-o", "geri"]);
        assert_eq!((mode(&d.join("geri")), mode(&d.join("geri/a"))), (0o700, 0o640));

        let f = d.join("k.kao");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        ok(d, &["repair-create", "-i", "k.kao"]);
        ok(d, &["repair-fix", "-i", "k.kao"]);
        assert_eq!(mode(&f), 0o644, "intact file untouched");
        let good = std::fs::read(&f).unwrap();
        let mut bad = good.clone();
        bad[10] ^= 1;
        std::fs::write(&f, bad).unwrap();
        ok(d, &["repair-fix", "-i", "k.kao"]);
        assert_eq!((std::fs::read(&f).unwrap() == good, mode(&f)), (true, 0o644));
        // Sağlam dosyada farklı hedef verilirse kopya yine yazılır.
        ok(d, &["repair-fix", "-i", "k.kao", "-o", "kopya"]);
        assert!(std::fs::read(d.join("kopya")).unwrap() == good);
    }
}

/// Bir dosyanın üzerine yeni sürümü yazan her komut yanındaki eski `.krep`'i de kaldırmalı: yoksa
/// `repair-fix` sağlam dosyayı "bozuk" görüp eskisine çevirirdi (`rekey`'de çıkarılan alıcı geri gelirdi).
#[test]
fn rewriting_a_file_drops_its_old_repair_data() {
    let t = Tmp::new("stale-krep");
    let d = &t.0;
    let krep = d.join("f.krep");
    std::fs::write(d.join("src"), b"icerik").unwrap();
    for n in ["a", "b"] {
        ok(d, &["keygen", "-o", n]);
    }
    ok(d, &["seal", "-i", "src", "-o", "f", "--to", "a.pub", "--repair", "50"]);
    assert!(krep.exists());
    ok(d, &["rekey", "-i", "f", "-o", "f", "--key", "a.key", "--to", "b.pub"]);
    assert!(!krep.exists());
    fails(d, &["open", "-i", "f", "-o", "x", "--key", "a.key"], "");
    ok(d, &["open", "-i", "f", "-o", "x", "--key", "b.key"]);

    // `migrate`: yerinde yazar. Başka bir dosyaya yazan komut girdinin onarım verisine dokunmaz.
    std::fs::copy(d.join("src"), &krep).unwrap();
    ok(d, &["encrypt", "-i", "src", "-o", "g", "--mode", "aes"]);
    assert!(krep.exists());
    std::fs::copy(d.join("g"), d.join("f")).unwrap();
    ok(d, &["migrate", "-i", "f", "-o", "f"]);
    assert!(!krep.exists());
}

#[test]
fn an_existing_certificate_is_not_overwritten() {
    let t = Tmp::new("cert-exists");
    let d = &t.0;
    ok(d, &["keygen", "-o", "k"]);
    ok(d, &["sign-keygen", "-o", "s"]);
    let certify = ["certify", "--card", "k.pub", "--with", "s.sigkey"];
    ok(d, &certify);
    let before = std::fs::read(d.join("k.pub.cert")).unwrap();
    fails(d, &certify, "k.pub.cert already exists; refusing to overwrite");
    assert_eq!(std::fs::read(d.join("k.pub.cert")).unwrap(), before);
}

/// `migrate` aynı imzacıda kütüphaneyle yazılmış imzalı bağlamı korur ve yeni dosyayı da doldurur
/// (PADMÉ: 1000 ve 1001 baytlık içerik aynı boyda dosya verir).
#[test]
fn migrate_keeps_the_signed_context_and_pads() {
    let t = Tmp::new("migrate-ctx");
    let d = &t.0;
    ok(d, &["sign-keygen", "-o", "s"]);
    let sk = kaotik::signfile::SigningKey::from_bytes(&std::fs::read(d.join("s.sigkey")).unwrap(), None).unwrap();
    let mut sizes = Vec::new();
    for n in [1000, 1001] {
        let opts = kaotik::frame::FrameOptions { signer: Some(&sk), ctx: b"alicilar".to_vec(), ..Default::default() };
        let mut f = Vec::new();
        kaotik::encrypt_kaotik_with(&vec![7u8; n][..], &mut f, CLI_PW, opts).unwrap();
        std::fs::write(d.join("f"), f).unwrap();
        ok(d, &["migrate", "-i", "f", "-o", "g", "--to", "kaotik", "--sign-with", "s.sigkey"]);
        let g = std::fs::read(d.join("g")).unwrap();
        let mut plain = Vec::new();
        let info = kaotik::decrypt_kaotik_full(&g[..], &mut plain, CLI_PW).unwrap().unwrap();
        assert_eq!((plain.len(), &info.ctx[..]), (n, &b"alicilar"[..]));
        sizes.push(g.len());
    }
    assert_eq!(sizes[0], sizes[1]);
}
