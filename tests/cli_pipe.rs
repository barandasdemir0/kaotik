//! Çıktı kapanmış bir boruya giderse (`kaotik ... | head -1`) CLI panik mesajı basmamalı;
//! olağan Unix davranışıyla (SIGPIPE) sessizce sonlanmalı.
#![cfg(unix)]

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

#[test]
fn closed_stdout_pipe_does_not_panic() {
    // ~80 KB çıktı: boru tamponunu (64 KiB) aşar, yazma kapanmış boruya çarpar.
    let mut child = Command::new(env!("CARGO_BIN_EXE_kaotik"))
        .args(["completions", "bash"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    drop(child.stdout.take()); // okuyucu hemen kapanır
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    let status = child.wait().unwrap();
    assert!(!err.contains("panicked"), "stderr: {err}");
    assert_eq!(status.signal(), Some(libc::SIGPIPE), "status: {status:?}");
}

/// Kapanan borudan başka her yazma hatası bildirilir: dolu diskte yarım kalan çıktı başarı sayılmaz.
#[cfg(target_os = "linux")]
#[test]
fn other_write_errors_are_reported() {
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_kaotik"));
    assert!(!c.args(["completions", "bash"]).stdout(full).stderr(Stdio::null()).status().unwrap().success());
}
