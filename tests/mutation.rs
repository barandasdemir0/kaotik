//! Mutasyon testi: geçerli şifreli dosyalar rastgele bozulur (bit çevirme, kesme, ekleme, silme,
//! uzunluk alanına uç değer yazma). Özellik: **hiçbir bozuk dosya farklı bir içerikle açılmaz**
//! (ya hata, ya birebir özgün düz metin) ve hiçbir girdi panik yaptırmaz.
//! Daha uzun koşu: `KAOTIK_MUTATIONS=5000 cargo test --release --test mutation`.
use kaotik::{decrypt_aes, decrypt_kaotik, encrypt_aes, encrypt_kaotik};
use std::io::Cursor;

const PW: &str = "kX9#vL2qT!m8Rz4$wP7n";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: deterministik, yeniden üretilebilir hata ayıklama için.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545f4914f6cdd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut v = src.to_vec();
    for _ in 0..1 + rng.below(3) {
        let len = v.len();
        match rng.below(6) {
            0 if len > 0 => {
                let i = rng.below(len);
                v[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => v.truncate(rng.below(len)),
            2 => {
                let i = rng.below(len + 1);
                v.insert(i, rng.next() as u8);
            }
            3 if len > 0 => {
                v.remove(rng.below(len));
            }
            4 if len >= 4 => {
                // Uzunluk/sayaç alanlarına uç değerler.
                let i = rng.below(len - 3);
                let x: u32 = [0, 1, u32::MAX, 1 << 20, (1 << 20) + 32, 0x7fff_ffff][rng.below(6)];
                v[i..i + 4].copy_from_slice(&x.to_le_bytes());
            }
            _ => v.extend((0..1 + rng.below(64)).map(|_| rng.next() as u8)),
        }
    }
    v
}

fn iterations(default: usize) -> usize {
    std::env::var("KAOTIK_MUTATIONS").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

type Dec = fn(Cursor<&[u8]>, &mut Vec<u8>) -> kaotik::Result<()>;

fn run(name: &str, ct: &[u8], plain: &[u8], dec: Dec, n: usize, seed: u64) {
    let mut rng = Rng(seed);
    for i in 0..n {
        let m = mutate(&mut rng, ct);
        if m == ct {
            continue;
        }
        let mut out = Vec::new();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dec(Cursor::new(&m), &mut out)));
        match r {
            Err(_) => panic!("{name}: panic on mutation #{i}"),
            Ok(Ok(())) => assert_eq!(out, plain, "{name}: mutation #{i} decrypted to DIFFERENT content"),
            Ok(Err(_)) => {}
        }
    }
}

#[test]
fn password_formats_never_accept_modified_files() {
    // Parolalı çözme her denemede Argon2id + 120 ms alt süre: varsayılan az, CI'da yeterli.
    let n = iterations(25);
    let plain: Vec<u8> = (0..70_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    let mut k = Vec::new();
    encrypt_kaotik(Cursor::new(&plain[..]), &mut k, PW).unwrap();
    run("kaotik v12", &k, &plain, |c, o| decrypt_kaotik(c, o, PW), n, 1);
    let mut a = Vec::new();
    encrypt_aes(Cursor::new(&plain[..]), &mut a, PW).unwrap();
    run("aes v8", &a, &plain, |c, o| decrypt_aes(c, o, PW), n, 2);
}

#[test]
fn key_formats_never_accept_modified_files() {
    // Anahtarlı biçimler hızlıdır: çok sayıda mutasyon.
    let n = iterations(400) * 8;
    let plain: Vec<u8> = (0..150_000u32).map(|i| (i ^ (i >> 7)) as u8).collect();
    let keys: Vec<_> = (0..2).map(|_| kaotik::keyfile::generate().unwrap()).collect();
    let pks: Vec<_> = keys.iter().map(|k| k.public_key()).collect();
    let mut one = Vec::new();
    kaotik::keyfile::seal(&pks[0], &plain[..], &mut one).unwrap();
    let mut many = Vec::new();
    kaotik::keyfile::seal_to_many(&pks, &plain[..], &mut many).unwrap();
    // `Dec` bir fn işaretçisidir (yakalama yapamaz): anahtar iş parçacığı yerel değişkende durur.
    thread_local!(static K: std::cell::RefCell<Option<kaotik::hybrid::HybridKemSecretKey>> = const { std::cell::RefCell::new(None) });
    K.with(|k| *k.borrow_mut() = Some(kaotik::keyfile::secret_from_bytes(&kaotik::keyfile::secret_to_bytes(&keys[1]), None).unwrap()));
    let dec: Dec = |c, o| K.with(|k| kaotik::keyfile::open(k.borrow().as_ref().unwrap(), c, o));
    run("seal v4 (wrong key)", &one, &plain, dec, n / 4, 3);
    run("seal v4 multi-recipient", &many, &plain, dec, n, 4);
    // v5 (HQC): iki alıcının da kartı HQC'li; ikinci alıcı açar.
    let five: Vec<_> = [8u8, 9].map(|b| kaotik::hybrid::HybridKemSecretKey::from_master_seed(&[b; 32])).into();
    let pks: Vec<_> = five.iter().map(|k| k.public_key()).collect();
    let mut v5 = Vec::new();
    kaotik::keyfile::seal_to_many(&pks, &plain[..], &mut v5).unwrap();
    let mut back = Vec::new();
    let info = kaotik::keyfile::open_full(&five[1], &v5[..], &mut back).unwrap();
    assert_eq!((info.version, back == plain), (kaotik::keyfile::VERSION_V5, true));
    thread_local!(static K5: kaotik::hybrid::HybridKemSecretKey = kaotik::hybrid::HybridKemSecretKey::from_master_seed(&[9; 32]));
    run("seal v5 multi-recipient", &v5, &plain, |c, o| K5.with(|k| kaotik::keyfile::open(k, c, o)), n / 4, 6);
}

#[test]
fn key_shares_never_combine_to_a_different_key() {
    let n = iterations(400) * 5;
    let sk = kaotik::keyfile::generate().unwrap();
    let want = kaotik::keyfile::secret_to_bytes(&sk);
    let shares = kaotik::keyfile::split_secret(&sk, 2, 3).unwrap();
    let mut rng = Rng(5);
    for i in 0..n {
        let a = mutate(&mut rng, &shares[0]);
        if a[..] == shares[0][..] {
            continue;
        }
        if let Ok(got) = kaotik::keyfile::combine_shares(&[&a, &shares[2]]) {
            assert_eq!(&kaotik::keyfile::secret_to_bytes(&got)[..], &want[..], "mutation #{i} produced a different key");
        }
    }
}
