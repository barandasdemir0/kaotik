//! YubiKey bağlama, gerçek cihaz yerine aynı HMAC-SHA1'i hesaplayan sahte `ykman` ile sınanır.
#![cfg(unix)]
use std::process::Command;

const PW: &str = "kX9#vL2qT!m8Rz4$wP7n";

fn fake_ykman(dir: &std::path::Path, secret: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("ykman");
    std::fs::write(
        &p,
        format!(
            "#!/usr/bin/env python3\nimport sys,hmac,hashlib\nassert sys.argv[1:3]==['otp','calculate'] and sys.argv[3] in ('1','2')\n\
             print(hmac.new(b'{secret}'+sys.argv[3].encode(), bytes.fromhex(sys.argv[4]), hashlib.sha1).hexdigest())\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn kaotik(dir: &std::path::Path, ykman: &std::path::Path, password: Option<&str>, args: &[&str]) -> bool {
    let mut c = Command::new(env!("CARGO_BIN_EXE_kaotik"));
    c.current_dir(dir).args(args).env("KAOTIK_YKMAN", ykman).env_remove("KAOTIK_PASSWORD");
    if let Some(p) = password {
        c.env("KAOTIK_PASSWORD", p);
    }
    c.output().unwrap().status.success()
}

#[test]
fn yubikey_bound_key_needs_the_device() {
    if Command::new("python3").arg("-c").arg("1").output().is_err() {
        return; // sahte cihaz için python3 yok
    }
    let dir = std::env::temp_dir().join(format!("kaotik-yk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let right = fake_ykman(&dir, "device-A");
    let other_dir = dir.join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let wrong = fake_ykman(&other_dir, "device-B");
    std::fs::write(dir.join("m.txt"), b"yubikey test").unwrap();

    // Yalnızca cihaz
    assert!(kaotik(&dir, &right, None, &["keygen", "-o", "a", "--yubikey", "2"]));
    assert!(kaotik(&dir, &right, None, &["seal", "-i", "m.txt", "-o", "m.kpq", "--to", "a.pub"]));
    assert!(kaotik(&dir, &right, None, &["open", "-i", "m.kpq", "-o", "out1", "--key", "a.key"]));
    assert_eq!(std::fs::read(dir.join("out1")).unwrap(), b"yubikey test");
    assert!(!kaotik(&dir, &wrong, None, &["open", "-i", "m.kpq", "-o", "out2", "--key", "a.key"]), "other device");
    let missing = dir.join("no-such-ykman");
    assert!(!kaotik(&dir, &missing, None, &["open", "-i", "m.kpq", "-o", "out3", "--key", "a.key"]), "no device");

    // Cihaz + parola (iki faktör)
    assert!(kaotik(&dir, &right, Some(PW), &["keygen", "-o", "b", "--yubikey", "1"]));
    assert!(kaotik(&dir, &right, None, &["seal", "-i", "m.txt", "-o", "n.kpq", "--to", "b.pub"]));
    assert!(!kaotik(&dir, &right, None, &["open", "-i", "n.kpq", "-o", "o1", "--key", "b.key"]), "password missing");
    assert!(!kaotik(&dir, &right, Some("Zq8!mW3#rT6@yP1$kL4n"), &["open", "-i", "n.kpq", "-o", "o2", "--key", "b.key"]));
    assert!(kaotik(&dir, &right, Some(PW), &["open", "-i", "n.kpq", "-o", "o3", "--key", "b.key"]));
    let _ = std::fs::remove_dir_all(&dir);
}
