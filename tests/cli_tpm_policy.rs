//! TPM 2.0 mühürleme (PIN ve PCR): yazılım TPM'i (swtpm) ve tpm2-tools kuruluysa çalışır,
//! değilse atlanır.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

const PIN: &str = "Xq7#vLp2!mZr9@Tk";

struct Tpm {
    child: Child,
    dir: PathBuf,
    tcti: String,
}

impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

fn start() -> Option<Tpm> {
    if !have("swtpm") || !have("tpm2_createprimary") {
        // CI'de (KAOTIK_REQUIRE_TPM=1) kurulum bozulursa test sessizce geçmesin.
        assert!(std::env::var("KAOTIK_REQUIRE_TPM").as_deref() != Ok("1"), "swtpm / tpm2-tools yok");
        eprintln!("swtpm / tpm2-tools yok: TPM testi atlandı");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("kaotik-swtpm-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let port = 20000 + (std::process::id() % 20000) as u16;
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg("--tpmstate")
        .arg(format!("dir={}", dir.join("state").display()))
        .args(["--server", &format!("type=tcp,port={port}"), "--ctrl", &format!("type=tcp,port={}", port + 1)])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let tcti = format!("swtpm:port={port}");
    let t = Tpm { child, dir, tcti };
    for _ in 0..100 {
        if tool(&t, &["tpm2_getrandom", "4"]).status.success() {
            return Some(t);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("swtpm did not start");
}

fn tool(t: &Tpm, args: &[&str]) -> Output {
    Command::new(args[0]).args(&args[1..]).env("TPM2TOOLS_TCTI", &t.tcti).output().unwrap()
}

fn kaotik(t: &Tpm, d: &Path, pw: Option<&str>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_kaotik"));
    c.current_dir(d).env("TPM2TOOLS_TCTI", &t.tcti).env_remove("KAOTIK_PASSWORD").args(args);
    if let Some(p) = pw {
        c.env("KAOTIK_PASSWORD", p);
    }
    c.output().unwrap()
}

fn ok(t: &Tpm, d: &Path, pw: Option<&str>, args: &[&str]) {
    let o = kaotik(t, d, pw, args);
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
}

fn fails(t: &Tpm, d: &Path, pw: Option<&str>, args: &[&str], why: &str) {
    let o = kaotik(t, d, pw, args);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && err.contains(why), "{args:?}: expected \"{why}\", got: {err}");
}

#[test]
fn tpm_pin_and_pcr_policies() {
    let Some(t) = start() else { return };
    let d = t.dir.join("w");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("m"), "gizli").unwrap();
    let opened = |name: &str| std::fs::read_to_string(d.join(name)).unwrap() == "gizli";

    ok(&t, &d, None, &["keygen", "-o", "plain", "--tpm"]);
    ok(&t, &d, Some(PIN), &["keygen", "-o", "pin", "--tpm", "--protect"]);
    ok(&t, &d, None, &["keygen", "-o", "pcr", "--tpm", "--tpm-pcr", "7"]);
    ok(&t, &d, Some(PIN), &["keygen", "-o", "both", "--tpm", "--protect", "--tpm-pcr", "0,7"]);
    fails(&t, &d, None, &["keygen", "-o", "bad", "--tpm", "--tpm-pcr", "24"], "does not exist");
    for k in ["plain", "pin", "pcr", "both"] {
        ok(&t, &d, None, &["seal", "-i", "m", "-o", &format!("{k}.kpq"), "--to", &format!("{k}.pub")]);
        ok(&t, &d, Some(PIN), &["open", "-i", &format!("{k}.kpq"), "-o", &format!("{k}.out"), "--key", &format!("{k}.key")]);
        assert!(opened(&format!("{k}.out")), "{k}");
    }
    // Biçim: v1 düz, v2 bayraklı; PIN'li dosyada anahtar düz metin olarak durmaz.
    assert_eq!(std::fs::read(d.join("plain.key")).unwrap()[4], 1);
    let pin_key = std::fs::read(d.join("pin.key")).unwrap();
    assert_eq!(&pin_key[4..6], &[2, 1]);
    assert_eq!(&std::fs::read(d.join("both.key")).unwrap()[4..10], &[2, 3, 0, 0, 0, 0x81]);
    let info = String::from_utf8_lossy(&kaotik(&t, &d, None, &["info", "both.key"]).stdout).into_owned();
    assert!(info.contains("PIN required") && info.contains("PCR 0,7"), "{info}");

    // PIN: eksik ya da yanlış PIN reddedilir (TPM deneme sayacı artar).
    fails(&t, &d, None, &["open", "-i", "pin.kpq", "-o", "x", "--key", "pin.key"], "needs its PIN");
    fails(&t, &d, Some("YanlisPin#2024xx"), &["open", "-i", "pin.kpq", "-o", "x", "--key", "pin.key"], "refused the PIN");
    // Dosyanın gövdesi değiştirilirse açılmaz.
    let mut bad = pin_key.clone();
    *bad.last_mut().unwrap() ^= 1;
    std::fs::write(d.join("bad.key"), &bad).unwrap();
    fails(&t, &d, Some(PIN), &["open", "-i", "pin.kpq", "-o", "x", "--key", "bad.key"], "corrupted");

    // PCR 7 değişince PCR'e bağlı anahtarlar açılmaz, diğerleri açılır.
    let ext = format!("7:sha256={}", "1".repeat(64));
    assert!(tool(&t, &["tpm2_pcrextend", &ext]).status.success());
    fails(&t, &d, None, &["open", "-i", "pcr.kpq", "-o", "x", "--key", "pcr.key"], "PCR 7 changed");
    fails(&t, &d, Some(PIN), &["open", "-i", "both.kpq", "-o", "x", "--key", "both.key"], "TPM refused");
    ok(&t, &d, Some(PIN), &["open", "-i", "pin.kpq", "-o", "pin2.out", "--key", "pin.key"]);
    ok(&t, &d, None, &["open", "-i", "plain.kpq", "-o", "plain2.out", "--key", "plain.key"]);
    assert!(opened("pin2.out") && opened("plain2.out"));
    // TPM'de geçici nesne ya da oturum kalmaz (kaynak yöneticisiz swtpm'de birikirdi).
    for cap in ["handles-transient", "handles-loaded-session"] {
        assert!(tool(&t, &["tpm2_getcap", cap]).stdout.is_empty(), "{cap}");
    }
}
