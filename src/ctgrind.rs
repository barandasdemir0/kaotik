//! Sır izi (ctgrind yöntemi; Langley 2010): gizli baytlar valgrind'e "tanımsız" diye bildirilir.
//! Bir **dallanma** ya da **bellek adresi** onlara (ya da onlardan türeyen bir değere) bağlıysa
//! valgrind o satırı gösterir. Zaman ölçümünden (dudect, `timing.rs`) farklı olarak gürültüsüzdür ve
//! bağımlılıkların derlenmiş kodunu da kapsar.
//!
//! `scripts/ctgrind.sh` çalıştırır. Valgrind dışında istek dizisi hiçbir şey yapmaz; testler
//! `#[ignore]`'dur ve yalnızca x86-64 Linux'ta vardır. Dışarıya zaten açılan sonuçlar (açık anahtar,
//! şifreli metin, "çözme başarısız") [`public`] ile açıkça tanımlı ilan edilir.
#![cfg(all(test, target_arch = "x86_64", target_os = "linux"))]

use crate::hybrid::{HybridKemPublicKey, HybridKemSecretKey, HybridSigningKey};
use std::cell::Cell;
use zeroize::Zeroizing;

const MAKE_UNDEFINED: u64 = 0x4d43_0001; // VG_USERREQ_TOOL_BASE('M','C') + 1
const MAKE_DEFINED: u64 = 0x4d43_0002;
const RUNNING_ON_VALGRIND: u64 = 0x1001;

/// Valgrind istemci isteği (`valgrind.h`, amd64-linux).
fn request(code: u64, p: *const u8, n: usize) -> u64 {
    let args: [u64; 6] = [code, p as u64, n as u64, 0, 0, 0];
    let mut res = 0u64;
    // SAFETY: gerçek işlemcide dizi `rdi`'yi 128 bit döndürür (kimlik) ve etkisiz bir `xchg` yapar;
    // valgrind yalnızca `args`'ı okur ve [p, p + n)'nin tanımlılık bitlerini değiştirir.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") res,
            inout("rdi") 0u64 => _,
        );
    }
    std::hint::black_box(&args);
    res
}

fn secret(b: &mut [u8]) {
    request(MAKE_UNDEFINED, b.as_ptr(), b.len());
}

/// Bu bayt dizisi açıktır: ona bağlı dallanma sızıntı değildir.
pub(crate) fn public<T: ?Sized>(v: &T) {
    request(MAKE_DEFINED, std::ptr::from_ref(v).cast(), size_of_val(v));
}

thread_local!(static RANDOM_IS_SECRET: Cell<bool> = const { Cell::new(false) });

/// `crypto::random_bytes`'ın test kancası: geçici anahtarlar, Shamir katsayıları, HQC iletisi.
pub(crate) fn on_random(b: &mut [u8]) {
    if RANDOM_IS_SECRET.get() {
        secret(b);
    }
}

fn with_secret_random<T>(f: impl FnOnce() -> T) -> T {
    RANDOM_IS_SECRET.set(true);
    let r = f();
    RANDOM_IS_SECRET.set(false);
    r
}

fn start() {
    assert_ne!(request(RUNNING_ON_VALGRIND, std::ptr::null(), 0), 0, "scripts/ctgrind.sh ile çalıştırın");
}

fn sk(seed: u8) -> HybridKemSecretKey {
    let mut s = Zeroizing::new([seed; 32]);
    secret(&mut s[..]);
    HybridKemSecretKey::from_master_seed(&s)
}

fn pk(k: &HybridKemSecretKey) -> HybridKemPublicKey {
    let b = k.public_key();
    let (h, q) = (b.to_bytes(), b.hqc_bytes().map(<[u8]>::to_vec));
    public(&h[..]);
    let p = HybridKemPublicKey::from_bytes(&h).unwrap();
    match q {
        Some(q) => {
            public(&q[..]);
            p.with_hqc(&q).unwrap()
        }
        None => p,
    }
}

/// Aracın kendisi çalışıyor mu: gizliye bağlı dal MUTLAKA yakalanmalı (betik hata bekler).
#[test]
#[ignore]
fn ctgrind_detects_a_leak() {
    start();
    let mut b = [3u8; 16];
    secret(&mut b);
    if std::hint::black_box(b[5]) > 7 {
        std::hint::black_box(1);
    }
}

#[test]
#[ignore]
fn ctgrind_hybrid_kem() {
    start();
    let k = sk(1);
    let p = pk(&k);
    let (ct, mut ss) = with_secret_random(|| p.encapsulate()).unwrap();
    public(&ct[..]);
    secret(&mut ss[..]);
    let got = k.decapsulate(&ct).unwrap();
    public(&got[..]);
    public(&ss[..]);
    assert_eq!(got[..], ss[..]);
    // Bozuk şifreli metin: örtük ret yolu da aynı.
    let mut bad = ct;
    bad[700] ^= 1;
    let _ = std::hint::black_box(k.decapsulate(&bad));
}

#[test]
#[ignore]
fn ctgrind_stealth_kem_with_hqc() {
    start();
    let k = sk(2);
    let p = pk(&k);
    let (ct, _, _) = with_secret_random(|| p.encapsulate_stealth3()).unwrap();
    public(&ct[..]);
    let _ = std::hint::black_box(k.decapsulate_stealth3(&ct).unwrap());
    let mut bad = ct;
    let n = bad.len();
    bad[n - 5000] ^= 1;
    let _ = std::hint::black_box(k.decapsulate_stealth3(&bad));
}

#[test]
#[ignore]
fn ctgrind_chaotic_layers() {
    start();
    for n in [1usize, 31, 700, 5000] {
        let (mut key, salt) = ([5u8; 32], [6u8; 41]);
        let mut data = vec![7u8; n];
        secret(&mut key);
        secret(&mut data);
        crate::chaotic::apply_layers(&mut data, &key, &salt, false).unwrap();
        public(&data[..]);
        crate::chaotic::reverse_layers(&mut data, &key, &salt, false).unwrap();
        public(&data[..]);
        assert_eq!(data, vec![7u8; n]);
    }
}

#[test]
#[ignore]
fn ctgrind_aead_and_kdf() {
    start();
    let mut key = [8u8; 32];
    let mut msg = vec![9u8; 1000];
    secret(&mut key);
    secret(&mut msg);
    let ct = crate::hybrid::seal(&key, &msg, b"ad").unwrap();
    public(&ct[..]);
    let _ = std::hint::black_box(crate::hybrid::open(&key, &ct, b"ad").unwrap());
    let nonce = [1u8; 12];
    let ct = crate::crypto::aes_gcm_encrypt(&key, &nonce, &msg).unwrap();
    public(&ct[..]);
    let _ = std::hint::black_box(crate::crypto::aes_gcm_decrypt(&key, &nonce, &ct).unwrap());
    let _ = std::hint::black_box(crate::hybrid::derive_subkey(&key, b"x", b"y"));
    let _ = std::hint::black_box(crate::crypto::hkdf_expand(&key, b"x", 96, Some(b"tuz")).unwrap());
}

#[test]
#[ignore]
fn ctgrind_shamir() {
    start();
    let mut s = [11u8; 40];
    secret(&mut s);
    let sh = with_secret_random(|| crate::shamir::split(&s, 3, 5)).unwrap();
    let pts: Vec<(u8, &[u8])> = sh[1..4].iter().map(|(x, y)| (*x, &y[..])).collect();
    let got = crate::shamir::combine(&pts).unwrap();
    public(&got[..]);
    assert_eq!(got[..], [11u8; 40]);
}

#[test]
#[ignore]
fn ctgrind_signatures() {
    start();
    let k = with_secret_random(HybridSigningKey::generate).unwrap();
    let _ = std::hint::black_box(k.sign(b"ileti", b"ctx").unwrap());
}
