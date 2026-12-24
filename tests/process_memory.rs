//! Bütün süreç belleği testi: iş bittikten sonra yazılabilir **her** bölgede (öbek, tüm iş
//! parçacıklarının yığınları, statik alanlar) sır aranır. `secret_residue.rs`'teki ayırıcı yalnızca
//! öbeği görür; burada yığındaki taşıma artıkları da yakalanır. Ayrı süreçtir: oradaki hata yığını
//! kaydı standart kütüphanenin önbelleğine yığın artığı taşır.
#![cfg(all(target_os = "linux", target_endian = "little"))]
mod residue;

use kaotik::hybrid::{HybridKemSecretKey, HybridSigningKey};
use residue::{plain, Check, MARK, PASSWORD};
use std::io::Cursor;
use std::os::unix::fs::FileExt;
use zeroize::Zeroizing;

/// En küçük sayfa boyu; daha büyük sayfalar bunun katıdır.
const PAGE: usize = 4096;

/// Aranan sırlar maskeli tutulur: testin kendi kopyaları aramaya takılmasın.
const MASK: u64 = 0x5ac3_96f1_0e7b_d248;

struct Secret {
    name: &'static str,
    masked: Vec<[u64; 2]>,
}

fn secret(name: &'static str, b: &[u8]) -> Secret {
    let word = |w: &[u8; 8]| u64::from_ne_bytes(*w) ^ MASK;
    let masked = b.as_chunks::<16>().0.iter().map(|p| {
        let (w, _) = p.as_chunks::<8>();
        [word(&w[0]), word(&w[1])]
    });
    Secret { name, masked: masked.collect() }
}

/// Yazılabilir bölgelerde bulunan artıklar: `ad+konum @ bölge`.
fn search(secrets: &[Secret]) -> Vec<String> {
    let mut found = Vec::new();
    let mem = std::fs::File::open("/proc/self/mem").unwrap();
    for line in std::fs::read_to_string("/proc/self/maps").unwrap().lines() {
        let mut f = line.split_whitespace();
        let (range, perms) = (f.next().unwrap(), f.next().unwrap());
        if !perms.starts_with("rw") || line.ends_with("[vvar]") {
            continue;
        }
        let (a, b) = range.split_once('-').unwrap();
        let (a, b) = (usize::from_str_radix(a, 16).unwrap(), usize::from_str_radix(b, 16).unwrap());
        // Haritada `rw` görünen sayfa yine de yasak olabilir (koruma sayfası): önce çekirdeğe sorulur,
        // okunamayan sayfa sıfır sayılır.
        let mut readable = false;
        // Hizalı, tekil okumalar: arama kendi yığınını da okur; blok kopyalama çakışırdı.
        let mut load = |at: usize| {
            if at.is_multiple_of(PAGE) {
                readable = mem.read_at(&mut [0], at as u64).is_ok_and(|n| n == 1);
            }
            // SAFETY: sayfa eşli ve okunabilir; başka iş parçacığı çalışmıyor.
            if readable { unsafe { (at as *const u64).read_volatile() } } else { 0 }
        };
        let (mut x, mut y) = (load(a), load(a + 8));
        for at in (a + 16..b).step_by(8) {
            let z = load(at);
            for k in (0..64).step_by(8) {
                // Küçük uçlu: `k / 8` bayt kaydırılmış 16 baytlık pencere.
                let pair = |lo: u64, hi: u64| if k == 0 { lo } else { lo >> k | hi << (64 - k) };
                let first = pair(x, y) ^ MASK;
                if first == MASK {
                    continue; // sıfır bellek
                }
                for s in secrets {
                    for (i, p) in s.masked.iter().enumerate() {
                        if p[0] == first && p[1] == pair(y, z) ^ MASK {
                            found.push(format!("{}+{} @ {line} (end-{})", s.name, i * 16, b - at + 16 - k / 8));
                        }
                    }
                }
            }
            (x, y) = (y, z);
        }
    }
    found
}

/// Tek test: ayrı testler ayrı iş parçacıklarında koşar, biten birinin yığını tam taranırken
/// eşlemden kalkar ve arama çöker.
#[test]
fn nothing_secret_stays_in_the_process() {
    search_finds_a_leftover();
    guard_pages_are_skipped();
    nothing_is_left_in_the_whole_process();
    #[cfg(feature = "extras")]
    past_chat_keys_are_gone();
    file_keys_are_gone();
}

/// `f` kendi iş parçacığında çalışır (yığını sonra da eşli kalır), sonra tüm bellek aranır.
fn hunt(what: &str, secrets: &[Secret], f: impl FnOnce() + Send) {
    std::thread::scope(|s| s.spawn(f).join().unwrap());
    let found = search(secrets);
    assert!(found.is_empty(), "{what}: {} leftover(s)\n{}", found.len(), found[..found.len().min(12)].join("\n"));
}

fn password() -> Zeroizing<String> {
    // Sabit bir dize ikilinin salt okunur bölümünde durur; aranan yazılabilir kopyadır.
    Zeroizing::new(PASSWORD.to_string())
}

fn search_finds_a_leftover() {
    let key: [u8; 16] = std::array::from_fn(|i| (i * 31 + 5) as u8);
    let secrets = [secret("key", &key[..])];
    let kept = std::hint::black_box(Box::new(key));
    assert!(!search(&secrets).is_empty());
    drop(kept);
}

/// Yeni glibc yığın koruma sayfasını `MADV_GUARD_INSTALL` ile koyar: bölge haritada tek parça ve
/// `rw` görünür ama o sayfaya dokunmak çöktürür. Arama sayfayı atlar, ardını yine tarar.
fn guard_pages_are_skipped() {
    // SAFETY: yeni, başka kimsenin kullanmadığı üç sayfa; `key` üçüncü sayfanın içindedir.
    unsafe {
        let (rw, anon) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        let p = libc::mmap(std::ptr::null_mut(), 3 * PAGE, rw, anon, -1, 0);
        assert!(p != libc::MAP_FAILED);
        // Eski çekirdek (< 6.13) isteği tanımaz; o zaman üç sayfa da olağan kalır.
        libc::madvise(p.byte_add(PAGE), PAGE, 102);
        // Anahtar doğrudan sayfaya yazılır: tek kopyası oradadır.
        let key = std::slice::from_raw_parts_mut(p.byte_add(2 * PAGE).cast::<u8>(), 16);
        (0..).zip(key.iter_mut()).for_each(|(i, b)| *b = i * 13 + 3);
        let secrets = [secret("key", key)];
        assert!(!search(&secrets).is_empty());
        key.fill(0);
        assert!(search(&secrets).is_empty());
        libc::munmap(p, 3 * PAGE);
    }
}

fn nothing_is_left_in_the_whole_process() {
    // Güç ölçümü parolayı karakter (4 bayt) dizileri olarak işler: o biçimi de aranır. Yalnızca ilk 16
    // karakter: sonrası ("stan") bellekteki sözlükte de geçer.
    let mut wide = Zeroizing::new(Vec::with_capacity(64));
    wide.extend(PASSWORD.chars().take(16).flat_map(|c| u32::from(c).to_ne_bytes()));
    let files = [secret("password", PASSWORD.as_bytes()), secret("password chars", &wide), secret("plaintext", MARK)];
    drop(wide);
    // Tek parça ve çok parça: parçalar başka iş parçacıklarında işlenir.
    for n in [64usize, 3_000_000] {
        hunt("aes", &files, || {
            let (mut f, mut out, pw) = (Vec::new(), Check::default(), password());
            kaotik::encrypt_aes(plain(n), &mut f, &pw).unwrap();
            kaotik::decrypt_aes(&f[..], &mut out, &pw).unwrap();
        });
        hunt("kaotik", &files, || {
            let (mut f, mut out, pw) = (Vec::new(), Check::default(), password());
            kaotik::encrypt_kaotik(plain(n), &mut f, &pw).unwrap();
            kaotik::decrypt_kaotik_seekable(Cursor::new(&f), &mut out, &pw).unwrap();
        });
    }

    hunt("keystore", &files, || {
        use kaotik::keystore::{lock, lock_stream, unlock, unlock_stream, KdfParams};
        let p = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let (pw, msg, mut f, mut out) = (password(), Zeroizing::new(MARK.repeat(4)), Vec::new(), Check::default());
        assert!(*unlock(&pw, &lock(&pw, &msg, p).unwrap()).unwrap() == *msg);
        lock_stream(&pw, p, plain(200_000), &mut f).unwrap();
        unlock_stream(&pw, &f[..], &mut out).unwrap();
    });

    let key = kaotik::hybrid::generate_key().unwrap();
    let s = [secret("key", &key[..]), secret("plaintext", MARK)];
    hunt("seal", &s, move || {
        let k = &key;
        let msg = Zeroizing::new(MARK.repeat(4));
        let c = kaotik::hybrid::seal(k, &msg, b"").unwrap();
        assert!(*kaotik::hybrid::open(k, &c, b"").unwrap() == *msg);
        let c = kaotik::crypto::aes_gcm_encrypt(k, &[1; 12], &msg).unwrap();
        assert!(*Zeroizing::new(kaotik::crypto::aes_gcm_decrypt(k, &[1; 12], &c).unwrap()) == *msg);
    });

    let raw = HybridKemSecretKey::generate().unwrap().to_bytes();
    let s = [secret("kem secret", &raw)];
    hunt("kem", &s, move || {
        let sk = HybridKemSecretKey::from_bytes(&raw).unwrap();
        let (ct, a) = sk.public_key().encapsulate().unwrap();
        assert!(a == sk.decapsulate(&ct).unwrap());
    });

    let raw = HybridSigningKey::generate().unwrap().to_bytes();
    let s = [secret("identity", &raw)];
    hunt("sign", &s, move || {
        HybridSigningKey::from_bytes(&raw).unwrap().sign(b"m", b"c").unwrap();
    });

    let raw = kaotik::signfile::SigningKey::generate().unwrap().to_bytes();
    let s = [secret("file signing key", &raw[..raw.len() - 64])];
    hunt("file signature", &s, move || {
        kaotik::signfile::SigningKey::from_bytes(&raw, None).unwrap().sign(&b"m"[..]).unwrap();
    });

    let raw = kaotik::keyfile::KeyMaterial::generate(0).unwrap().to_bytes();
    let s = [secret("master seed", &raw[5..37])];
    hunt("key file", &s, move || {
        let km = kaotik::keyfile::KeyMaterial::from_bytes(&raw, None).unwrap();
        let pk = kaotik::keyfile::PublicCard::parse(&km.public_card()).unwrap().pk;
        let (mut f, mut out) = (Vec::new(), Vec::new());
        kaotik::keyfile::seal(&pk, &b"x"[..], &mut f).unwrap();
        kaotik::keyfile::open(km.kem(), &f[..], &mut out).unwrap();
        kaotik::keyfile::split_key(&km, 2, 3).unwrap();
        km.paper_payload().unwrap();
    });
}

/// İleri gizlilik: oturum ilerledikten sonra **eski** kök, KEM ve zincir anahtarları bellekte
/// kalmamalı; kalırsa o anki bellek dökümü geçmiş mesajları açar.
#[cfg(feature = "extras")]
fn past_chat_keys_are_gone() {
    use kaotik::group::{GroupReceiver, GroupSender};
    use kaotik::hybrid;
    use kaotik::ratchet::{PrekeyBundle, Session};
    let (a, b) = (HybridSigningKey::generate().unwrap(), HybridSigningKey::generate().unwrap());
    let store = hybrid::generate_key().unwrap();
    // Kaydedilmiş durum: sürüm(1) || ad(32) || kök(32) || KEM gizli anahtarı(96) || ...
    std::thread::scope(|s| {
        let worker = s.spawn(|| {
            let (bundle, pre) = PrekeyBundle::new(&b).unwrap();
            let (mut x, init) = Session::initiate(&a, &bundle).unwrap();
            let (mut y, _) = Session::respond(&b, &pre, &init).unwrap();
            y.decrypt(&x.encrypt(b"1", b"").unwrap(), b"").unwrap();
            let blobs = [x.export(&store).unwrap(), y.export(&store).unwrap()];
            // İki tam tur: her iki tarafın KEM anahtarı ve kökü yenilenir.
            for _ in 0..2 {
                x.decrypt(&y.encrypt(b"2", b"").unwrap(), b"").unwrap();
                y.decrypt(&x.encrypt(b"3", b"").unwrap(), b"").unwrap();
            }
            (x, y, blobs)
        });
        let live = worker.join().unwrap();
        let old = live.2.each_ref().map(|blob| {
            let raw = hybrid::open(&store, blob, b"kaotik-ratchet-state").unwrap();
            secret("old root + KEM key", &raw[33..161])
        });
        let found = search(&old);
        assert!(found.is_empty(), "{} leftover(s)\n{}", found.len(), found[..found.len().min(12)].join("\n"));
        drop(live);
    });

    let mut tx = GroupSender::new(b"g").unwrap();
    let dist = tx.distribution();
    let ck = [secret("old group chain key", &dist[26..58])];
    hunt("group", &ck, move || {
        let mut rx = GroupReceiver::from_distribution(&dist).unwrap();
        drop(dist);
        rx.decrypt(&tx.encrypt(b"1").unwrap()).unwrap();
    });
}

/// Dosya anahtarı ve onu kuran paylar: ikisinden biri kalırsa bellek dökümü dosyayı açar.
fn file_keys_are_gone() {
    use kaotik::keyfile::{open_part, open_with, rekey, seal_with, KeyMaterial, PublicCard, SealOptions};
    let km: [_; 2] = std::array::from_fn(|_| KeyMaterial::generate(0).unwrap());
    let pk = km.each_ref().map(|k| PublicCard::parse(&k.public_card()).unwrap().pk);
    let (secrets, parts) = std::thread::scope(|s| {
        let run = s.spawn(|| {
            let mut f = Vec::new();
            seal_with(&pk, SealOptions { threshold: Some(2), ..Default::default() }, &b"x"[..], &mut f).unwrap();
            let parts = km.each_ref().map(|k| open_part(k.kem(), &f[..]).unwrap());
            let mut out = Vec::new();
            open_with(&[km[0].kem()], &[&parts[1]], &f[..], &mut out).unwrap();
            assert_eq!(out, b"x");
            // Aynı dosya anahtarı yeni başlığa sarılır.
            let (mut one, mut two) = (Vec::new(), Vec::new());
            seal_with(&pk[..1], SealOptions::default(), &b"x"[..], &mut one).unwrap();
            rekey(km[0].kem(), &pk[1..], &one[..], &mut two).unwrap();
            parts
        });
        let parts = run.join().unwrap();
        // Pay dosyasında x 40. bayt, pay sonrasıdır; ikisi birden dosya anahtarını verir.
        let dek = kaotik::shamir::combine(&parts.each_ref().map(|p| (p[40], &p[41..]))).unwrap();
        let s = [secret("file key", &dek), secret("share 1", &parts[0][41..]), secret("share 2", &parts[1][41..])];
        (s, parts)
    });
    drop(parts);
    let found = search(&secrets);
    assert!(found.is_empty(), "{} leftover(s)\n{}", found.len(), found[..found.len().min(12)].join("\n"));
}
