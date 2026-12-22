//! Bellek artığı testlerinin ortak parçaları: kendisi kopya bırakmayan düz metin üreteci ve denetçisi.
use std::io::{Read, Write};
use std::sync::Mutex;

/// Bellek süreç geneldir: testler sırayla çalışır.
static TURN: Mutex<()> = Mutex::new(());

/// 16 baytlık tanınabilir desen; düz metin bunun tekrarıdır.
pub const MARK: &[u8; 16] = b"<<gizli-metin!>>";
pub const PASSWORD: &str = "Zor-Parola-91!kestane.Lamba.Deniz";

/// Deseni `left` bayt boyunca üretir (testin kendi tamponu yoktur).
pub struct Plain {
    left: usize,
    pos: usize,
}

pub fn plain(len: usize) -> Plain {
    Plain { left: len, pos: 0 }
}

impl Read for Plain {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.left);
        for x in &mut b[..n] {
            *x = MARK[self.pos % 16];
            self.pos += 1;
        }
        self.left -= n;
        Ok(n)
    }
}

/// Çözülen düz metni saklamadan denetler.
#[derive(Default)]
pub struct Check(pub usize);

impl Write for Check {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        for x in b {
            assert_eq!(*x, MARK[self.0 % 16]);
            self.0 += 1;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}
