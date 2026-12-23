//! Bellek artığı testi: serbest bırakılan **her** yığın bloğu, silinmemiş gizli veri için taranır.
//!
//! Bellek dökümü, takas dosyası ya da başka bir hatayla okunan boş bellekte saldırganın arayacağı
//! şey budur: düz metin, parola, anahtar. Test ayırıcısı bir bloğu serbest bırakmadan önce kayıtlı
//! gizli desenleri arar; bulursa bırakıldığı yeri (çağrı yığınını) kaydeder. `realloc` bilerek
//! "ayır, kopyala, bırak" yoludur: büyüyen her tampon eski kopyasını taratır.
mod residue;

use residue::{plain, Check, MARK, PASSWORD};
use kaotik::hybrid::{HybridKemSecretKey, HybridSigningKey};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;
use zeroize::Zeroizing;

const MAX: usize = 64;
static PATTERNS: [[AtomicU64; 2]; MAX] = [const { [const { AtomicU64::new(0) }; 2] }; MAX];
static COUNT: AtomicUsize = AtomicUsize::new(0);
static LEAKS: Mutex<Vec<String>> = Mutex::new(Vec::new());
thread_local!(static BUSY: Cell<bool> = const { Cell::new(false) });

/// Desenler ve kayıtlar süreç geneldir: testler sırayla çalışır.
fn turn() -> std::sync::MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

struct Scanner;

unsafe impl GlobalAlloc for Scanner {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc_zeroed(l)
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let n = COUNT.load(SeqCst);
        if n > 0 && l.size() >= 16 && !BUSY.replace(true) {
            if holds_secret(p, l.size(), n) {
                let at = std::backtrace::Backtrace::force_capture().to_string();
                p.write_bytes(0, l.size());
                LEAKS.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{} byte block\n{at}", l.size()));
            }
            BUSY.set(false);
        }
        System.dealloc(p, l)
    }
}

unsafe fn holds_secret(p: *const u8, len: usize, n: usize) -> bool {
    let mut pats = [[0u64; 2]; MAX];
    for (d, s) in pats.iter_mut().zip(&PATTERNS).take(n) {
        *d = [s[0].load(SeqCst), s[1].load(SeqCst)];
    }
    (0..=len - 16).any(|i| {
        let word = |i| p.add(i).cast::<u64>().read_unaligned();
        let a = word(i);
        a != 0 && pats[..n].iter().any(|q| q[0] == a && q[1] == word(i + 8))
    })
}

#[global_allocator]
static ALLOC: Scanner = Scanner;

/// `secrets`'ın her 16 baytlık parçasını arayarak `f`'yi çalıştırır; artık kaldıysa yerini basar.
fn no_residue(what: &str, secrets: &[&[u8]], f: impl FnOnce()) {
    let mut n = 0;
    for part in secrets.iter().flat_map(|s| s.as_chunks::<16>().0) {
        for (d, s) in PATTERNS[n].iter().zip(part.as_chunks::<8>().0) {
            d.store(u64::from_ne_bytes(*s), SeqCst);
        }
        n += 1;
    }
    assert!(n > 0);
    COUNT.store(n, SeqCst);
    f();
    COUNT.store(0, SeqCst);
    let leaks = std::mem::take(&mut *LEAKS.lock().unwrap_or_else(|e| e.into_inner()));
    let ours = |l: &String| {
        let near = |x: &&str| !x.contains("/rustc/") && !x.contains("secret_residue") && !x.contains("rust_alloc");
        l.lines().map(str::trim).filter(near).take(16).collect::<Vec<_>>().join("\n    ")
    };
    assert!(leaks.is_empty(), "{what}: {} unwiped block(s); first:\n    {}", leaks.len(), ours(&leaks[0]));
}

/// Tarayıcının kendisi çalışıyor mu: silinmeden bırakılan blok yakalanmalı, silinen yakalanmamalı.
#[test]
fn the_scanner_sees_an_unwiped_block() {
    let _t = turn();
    no_residue("wiped", &[MARK], || drop(Zeroizing::new(MARK.to_vec())));
    let r = std::panic::catch_unwind(|| no_residue("unwiped", &[MARK], || drop(MARK.to_vec())));
    assert!(r.is_err());
}

const N: usize = 200_000;

/// İş parçacığı kanalı ve katman listesi yığında kurulup öbeğe taşınır: dolgu boşlukları çağıranın
/// yığın artığını (okuduğu düz metni) taşımamalı.
#[test]
fn moved_structs_do_not_carry_stack_leftovers() {
    #[inline(never)]
    fn dirty() {
        std::hint::black_box(&mut [*MARK; 4096]);
    }
    let _t = turn();
    let mut data = vec![0; 100_000];
    no_residue("layers", &[MARK], || {
        dirty();
        kaotik::chaotic::apply_chaotic_xor_layers(&mut data, b"secret", b"salt").unwrap();
        dirty();
        kaotik::chaotic::reverse_chaotic_xor_layers(&mut data, b"secret", b"salt").unwrap();
    });
    assert!(data.iter().all(|b| *b == 0));
}

#[test]
fn password_files_leave_nothing() {
    let _t = turn();
    let secrets: &[&[u8]] = &[MARK, PASSWORD.as_bytes()];
    no_residue("aes", secrets, || {
        let (mut f, mut out) = (Vec::new(), Check::default());
        kaotik::encrypt_aes(plain(N), &mut f, PASSWORD).unwrap();
        kaotik::decrypt_aes(&f[..], &mut out, PASSWORD).unwrap();
        assert_eq!(out.0, N);
    });
    no_residue("kaotik", secrets, || {
        let (mut f, mut out) = (Vec::new(), Check::default());
        kaotik::encrypt_kaotik(plain(N), &mut f, PASSWORD).unwrap();
        kaotik::decrypt_kaotik_seekable(Cursor::new(&f), &mut out, PASSWORD).unwrap();
        assert_eq!(out.0, N);
    });
    no_residue("kyber", secrets, || {
        let (mut f, mut k, mut out) = (Vec::new(), Vec::new(), Check::default());
        kaotik::encrypt_kyber(plain(N), &mut f, PASSWORD, &mut k).unwrap();
        kaotik::decrypt_kyber(&f[..], &mut out, PASSWORD, &mut &k[..]).unwrap();
        assert_eq!(out.0, N);
    });
    no_residue("keystore", secrets, || {
        use kaotik::keystore::{lock, lock_stream, unlock, unlock_stream, KdfParams};
        let p = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        assert_eq!(&unlock(PASSWORD, &lock(PASSWORD, MARK, p).unwrap()).unwrap()[..], MARK);
        let (mut f, mut out) = (Vec::new(), Check::default());
        lock_stream(PASSWORD, p, plain(N), &mut f).unwrap();
        unlock_stream(PASSWORD, &f[..], &mut out).unwrap();
        assert_eq!(out.0, N);
    });
    no_residue("password hash", &[PASSWORD.as_bytes()], || {
        let h = kaotik::passhash::hash_password(PASSWORD).unwrap();
        assert!(kaotik::passhash::verify_password(PASSWORD, &h));
    });
}

/// Şifre nesnesi düşerken anahtarını silmeli: AES'in ilk iki tur anahtarı ham anahtarın kendisidir.
#[test]
fn cipher_objects_wipe_their_key() {
    use chacha20poly1305::aead::KeyInit as _;
    let _t = turn();
    let key = kaotik::hybrid::generate_key().unwrap();
    no_residue("AES-256-GCM object", &[&key[..]], || {
        use aes_gcm::aead::KeyInit;
        drop(Box::new(aes_gcm::Aes256Gcm::new((&**key).into())));
    });
    no_residue("XChaCha20-Poly1305 object", &[&key[..]], || {
        drop(Box::new(chacha20poly1305::XChaCha20Poly1305::new((&**key).into())));
    });
}

#[test]
fn keys_and_messages_leave_nothing() {
    use kaotik::hybrid;
    let _t = turn();
    let key = hybrid::generate_key().unwrap();
    let sk = HybridKemSecretKey::generate().unwrap();
    let sk_bytes = sk.to_bytes();
    no_residue("seal/open", &[MARK, &key[..], &sk_bytes[..]], || {
        let ct = hybrid::seal(&key, MARK, b"ad").unwrap();
        assert_eq!(&hybrid::open(&key, &ct, b"ad").unwrap()[..], MARK);
        let sk = HybridKemSecretKey::from_bytes(&sk_bytes).unwrap();
        let ct = hybrid::seal_to(&sk.public_key(), MARK, b"ad").unwrap();
        assert_eq!(&hybrid::open_from(&sk, &ct, b"ad").unwrap()[..], MARK);
    });
    let id = HybridSigningKey::generate().unwrap();
    let id_bytes = id.to_bytes();
    no_residue("hybrid signature", &[&id_bytes[..]], || {
        let id = HybridSigningKey::from_bytes(&id_bytes).unwrap();
        let sig = id.sign(b"m", b"c").unwrap();
        assert!(id.verifying_key().verify(b"m", b"c", &sig));
    });
    let fs = kaotik::signfile::SigningKey::generate().unwrap();
    let fs_bytes = fs.to_bytes();
    // Son 64 bayt (PK.seed || PK.root) açık anahtardır; gizli değildir.
    no_residue("file signature", &[&fs_bytes[..fs_bytes.len() - 64]], || {
        let k = kaotik::signfile::SigningKey::from_bytes(&fs_bytes, None).unwrap();
        k.verifying_key().verify(&b"x"[..], &k.sign(&b"x"[..]).unwrap()).unwrap();
    });
}

#[test]
fn key_files_leave_nothing() {
    use kaotik::keyfile::{self, KeyMaterial, PublicCard, SealOptions};
    let _t = turn();
    let seed = kaotik::hybrid::generate_key().unwrap();
    let raw = KeyMaterial::from_seed(&seed, 0).to_bytes();
    let kem = KeyMaterial::from_seed(&seed, 0).kem().to_bytes();
    no_residue("key file", &[MARK, &seed[..], &kem[..]], || {
        let km = KeyMaterial::from_bytes(&raw, None).unwrap();
        let pk = PublicCard::parse(&km.public_card()).unwrap().pk;
        let (mut f, mut out) = (Vec::new(), Check::default());
        let opts = SealOptions { pad: true, ..Default::default() };
        keyfile::seal_with(&[pk.clone(), pk], opts, plain(N), &mut f).unwrap();
        keyfile::open_full(km.kem(), &f[..], &mut out).unwrap();
        assert_eq!(out.0, N);
        let shares = keyfile::split_key(&km, 2, 3).unwrap();
        let refs: Vec<&[u8]> = shares[1..].iter().map(|s| &s[..]).collect();
        assert_eq!(keyfile::combine_key(&refs).unwrap().to_bytes(), raw);
    });
}

/// Kâğıt yedek: kelimeler anahtarın kendisidir.
#[test]
fn paper_words_leave_nothing() {
    use kaotik::paper;
    let _t = turn();
    let payload: [u8; paper::PAYLOAD_LEN] = std::array::from_fn(|i| (i * 7 + 3) as u8);
    let words = Zeroizing::new(paper::encode(&payload).unwrap().join(" "));
    no_residue("paper key", &[words.as_bytes(), &payload], || {
        assert_eq!(*paper::restore(std::slice::from_ref(&words)).unwrap(), payload);
    });
    // Paylaştırırken yükün kendisi (bölünen değer: yük || sağlama) kopya bırakmamalı.
    let mut shares = Vec::new();
    no_residue("paper split", &[&payload], || shares = paper::split(&payload, 2, 3).unwrap());
    no_residue("paper shares", &[shares[0].as_bytes(), &payload], || {
        assert_eq!(*paper::restore(&shares[..2]).unwrap(), payload);
    });
}

#[cfg(feature = "extras")]
#[test]
fn chats_and_time_locks_leave_nothing() {
    use kaotik::group::{GroupReceiver, GroupSender};
    use kaotik::ratchet::{PrekeyBundle, Session};
    let _t = turn();
    let (a, b) = (HybridSigningKey::generate().unwrap(), HybridSigningKey::generate().unwrap());
    let store = kaotik::hybrid::generate_key().unwrap();
    no_residue("ratchet", &[MARK, &store[..], &a.to_bytes()[..]], || {
        let (bundle, pre) = PrekeyBundle::new(&b).unwrap();
        let (mut x, init) = Session::initiate(&a, &bundle).unwrap();
        let (mut y, _) = Session::respond(&b, &pre, &init).unwrap();
        let (m0, m1) = (x.encrypt(MARK, b"").unwrap(), x.encrypt(MARK, b"").unwrap());
        assert_eq!(&y.decrypt(&m1, b"").unwrap()[..], MARK);
        let mut y = Session::import(&store, &y.export(&store).unwrap()).unwrap();
        assert_eq!(&y.decrypt(&m0, b"").unwrap()[..], MARK);
    });
    let mut s = GroupSender::new(b"g").unwrap();
    let dist = s.distribution();
    // Zincir anahtarı: sürüm(1) + boy(4) + ad(1) + zincir no(16) + konum(4) sonrası.
    no_residue("group", &[MARK, &store[..], &dist[26..58]], || {
        let mut r = GroupReceiver::from_distribution(&dist).unwrap();
        let (m0, m1) = (s.encrypt(MARK).unwrap(), s.encrypt(MARK).unwrap());
        assert_eq!(&r.decrypt(&m1).unwrap()[..], MARK);
        let mut r = GroupReceiver::import(&store, &r.export(&store).unwrap()).unwrap();
        assert_eq!(&r.decrypt(&m0).unwrap()[..], MARK);
        GroupSender::import(&store, &s.export(&store).unwrap()).unwrap();
    });
    no_residue("time lock", &[MARK], || {
        let mut f = Vec::new();
        kaotik::timelock::lock(100, plain(N), &mut f).unwrap();
        let mut r = &f[..];
        let (t, n) = kaotik::timelock::read_header(&mut r).unwrap();
        let mut solver = kaotik::timelock::Solver::new(&n, t);
        while !solver.step(1000) {}
        let mut out = Check::default();
        kaotik::timelock::open_body(&solver, r, &mut out).unwrap();
        assert_eq!(out.0, N);
    });
}

/// C arayüzü: hem çıktı tamponu hem de çözülürken büyüyen ara tampon.
#[cfg(feature = "ffi")]
#[test]
fn ffi_decryption_leaves_nothing() {
    use kaotik::ffi::*;
    let _t = turn();
    let mut f = Vec::new();
    kaotik::encrypt_aes(plain(N), &mut f, PASSWORD).unwrap();
    no_residue("kaotik_decrypt_aes", &[MARK, PASSWORD.as_bytes()], || unsafe {
        let mut out = KaotikBuf { ptr: std::ptr::null_mut(), len: 0 };
        assert_eq!(kaotik_decrypt_aes(f.as_ptr(), f.len(), PASSWORD.as_ptr(), PASSWORD.len(), &mut out), KAOTIK_OK);
        assert_eq!(out.len, N);
        kaotik_buf_free(&mut out);
    });
}
