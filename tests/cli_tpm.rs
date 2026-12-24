//! TPM 2.0 mühürleme, yazılım TPM'i (swtpm) ile gerçek `tpm2-tools` üzerinden sınanır.
//! swtpm / tpm2-tools kurulu değilse test atlanır (CI'da kurulur).
#![cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};

struct Swtpm(Child, std::path::PathBuf);
impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn start_swtpm(port: u16) -> Option<Swtpm> {
    let dir = std::env::temp_dir().join(format!("kaotik-swtpm-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg("--tpmstate")
        .arg(format!("dir={}", dir.display()))
        .args(["--server", &format!("type=tcp,port={port}"), "--ctrl", &format!("type=tcp,port={}", port + 1)])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let t = Swtpm(child, dir);
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Some(t);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    None
}

fn kaotik(dir: &std::path::Path, port: u16, args: &[&str]) -> bool {
    Command::new(env!("CARGO_BIN_EXE_kaotik"))
        .current_dir(dir)
        .args(args)
        .env("TPM2TOOLS_TCTI", format!("swtpm:port={port}"))
        .env_remove("KAOTIK_PASSWORD")
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn tpm_sealed_key_opens_only_on_its_tpm() {
    let have = |p: &str| Command::new(p).arg("--version").output().is_ok();
    if !have("swtpm") || !have("tpm2_createprimary") {
        // CI'de (KAOTIK_REQUIRE_TPM=1) kurulum bozulursa test sessizce geçmesin.
        assert!(std::env::var("KAOTIK_REQUIRE_TPM").as_deref() != Ok("1"), "swtpm / tpm2-tools not installed");
        eprintln!("swtpm / tpm2-tools not installed; skipping");
        return;
    }
    let base = 20000 + (std::process::id() % 20000) as u16;
    let (Some(_a), Some(_b)) = (start_swtpm(base), start_swtpm(base + 10)) else {
        assert!(std::env::var("KAOTIK_REQUIRE_TPM").as_deref() != Ok("1"), "could not start swtpm");
        eprintln!("could not start swtpm; skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("kaotik-tpm-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("m"), b"tpm-bound secret message").unwrap();
    assert!(kaotik(&dir, base, &["keygen", "-o", "t", "--tpm"]));
    assert!(std::fs::read(dir.join("t.key")).unwrap().starts_with(b"KTPM"));
    assert!(kaotik(&dir, base, &["seal", "-i", "m", "-o", "m.kpq", "--to", "t.pub"]));
    assert!(kaotik(&dir, base, &["open", "-i", "m.kpq", "-o", "out", "--key", "t.key"]));
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), b"tpm-bound secret message");
    // Başka bir TPM (başka makine) anahtarı açamaz.
    assert!(!kaotik(&dir, base + 10, &["open", "-i", "m.kpq", "-o", "out2", "--key", "t.key"]));
    assert!(!dir.join("out2").exists());
    // Kâğıt yedek TPM'siz kurtarmayı sağlar.
    let words = Command::new(env!("CARGO_BIN_EXE_kaotik"))
        .current_dir(&dir)
        .args(["paper-backup", "--key", "t.key"])
        .env("TPM2TOOLS_TCTI", format!("swtpm:port={base}"))
        .output()
        .unwrap();
    assert!(words.status.success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_kaotik"))
        .current_dir(&dir)
        .args(["paper-restore", "-o", "r"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(&words.stdout).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(kaotik(&dir, base + 10, &["open", "-i", "m.kpq", "-o", "out3", "--key", "r.key"]));
    let _ = std::fs::remove_dir_all(&dir);
}
