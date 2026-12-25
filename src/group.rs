//! Grup sohbeti: **Sender Keys** (Signal/WhatsApp grup modeli), kuantum sonrası imzalarla.
//!
//! - Her üye kendi `GroupSender`'ını oluşturur ve `distribution()` çıktısını diğer her üyeye
//!   **birebir ratchet oturumu üzerinden** (`ratchet::Session::encrypt`) gönderir.
//! - Mesajlar tek kez şifrelenir, herkese aynı şifreli metin yayınlanır (O(1) gönderim).
//! - Zincir anahtarı her mesajda ileri sarılır → **ileri gizlilik**.
//! - Her mesaj göndericinin hibrit imzasıyla (Ed25519 + ML-DSA-87) imzalanır → grup üyeleri
//!   bile birbirinin adına mesaj üretemez.
//! - Üye çıkarıldığında kalan herkes `GroupSender::new` ile **yeni** anahtar üretip dağıtmalıdır
//!   (çıkarılan üyenin gelecekteki mesajları okumasını engeller).
//!
//! Sınır: MLS (RFC 9420) gibi otomatik ele geçirme sonrası iyileşme yoktur; düzenli
//! (ör. haftalık veya N mesajda bir) yeniden anahtarlama önerilir.
use crate::crypto::clean_stack;
use crate::error::{Error, Result};
use crate::hybrid::{self, derive_subkey, HybridSigningKey, HybridVerifyingKey, SIGNATURE_LEN, SIGN_PUBLIC_LEN, SIGN_SECRET_LEN};
use crate::ratchet::{Key, Reader};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const CHAIN_ID_LEN: usize = 16;
const CTX_GROUP: &[u8] = b"kaotik-group-msg";
/// Tek mesajda ileri sarılabilecek en fazla adım.
pub const MAX_SKIP: u32 = 2000;
const MAX_CACHED: usize = 2000;
/// Saklanan zincir durumunun grup adı dışındaki boyu.
const STATE_FIXED: usize = 5 + CHAIN_ID_LEN + 4 + 32 + SIGN_PUBLIC_LEN;

/// `ver || |grup| || grup || zincir_id || konum || zincir_anahtarı || imza_açık_anahtarı`.
/// Tek ayırma: büyüyen tampon, zincir anahtarının silinmemiş kopyalarını bırakırdı.
fn state_bytes(group_id: &[u8], chain_id: &[u8], iteration: u32, ck: &[u8; 32], vk: &HybridVerifyingKey) -> Zeroizing<Vec<u8>> {
    let len = (group_id.len() as u32).to_be_bytes();
    Zeroizing::new([&[VERSION][..], &len, group_id, chain_id, &iteration.to_be_bytes(), ck, &vk.to_bytes()].concat())
}

fn err() -> Error {
    Error::Crypto("Decryption failed".into())
}

fn step(ck: &[u8; 32]) -> (Key, Key) {
    (derive_subkey(ck, b"group-mk", &[]), derive_subkey(ck, b"group-ck", &[]))
}

fn msg_aad(group_id: &[u8], chain_id: &[u8], iteration: u32) -> Vec<u8> {
    [&(group_id.len() as u32).to_be_bytes()[..], group_id, chain_id, &iteration.to_be_bytes()].concat()
}

/// Gönderen tarafı (kendi zinciri).
pub struct GroupSender {
    group_id: Vec<u8>,
    chain_id: [u8; CHAIN_ID_LEN],
    iteration: u32,
    ck: Key,
    signer: HybridSigningKey,
}

impl GroupSender {
    pub fn new(group_id: &[u8]) -> Result<Self> {
        let mut chain_id = [0u8; CHAIN_ID_LEN];
        crate::crypto::random_bytes(&mut chain_id)?;
        Ok(Self {
            group_id: group_id.to_vec(),
            chain_id,
            iteration: 0,
            ck: hybrid::generate_key()?,
            signer: HybridSigningKey::generate()?,
        })
    }

    /// Diğer üyelere (birebir şifreli kanaldan!) gönderilecek dağıtım mesajı. Gizlidir.
    pub fn distribution(&self) -> Zeroizing<Vec<u8>> {
        state_bytes(&self.group_id, &self.chain_id, self.iteration, &self.ck, &self.signer.verifying_key())
    }

    /// Mesajı şifreler ve imzalar: `ver || chain_id || iteration || seal || imza`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        clean_stack(|| self.encrypt_inner(plaintext))
    }

    fn encrypt_inner(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (mk, next) = step(&self.ck);
        let it = self.iteration;
        self.ck = next;
        self.iteration = self.iteration.checked_add(1).ok_or_else(err)?;
        let aad = msg_aad(&self.group_id, &self.chain_id, it);
        let body = hybrid::seal(&mk, plaintext, &aad)?;
        let mut out = [&[VERSION][..], &self.chain_id, &it.to_be_bytes(), &body].concat();
        let sig = self.signer.sign(&[&self.group_id[..], &out].concat(), CTX_GROUP)?;
        out.extend_from_slice(&sig);
        Ok(out)
    }

    pub fn export(&self, storage_key: &[u8; 32]) -> Result<Vec<u8>> {
        let raw = Zeroizing::new([&self.distribution()[..], &self.signer.to_bytes()].concat());
        hybrid::seal(storage_key, &raw, b"kaotik-group-sender")
    }

    pub fn import(storage_key: &[u8; 32], blob: &[u8]) -> Result<Self> {
        let raw = hybrid::open(storage_key, blob, b"kaotik-group-sender")?;
        if raw.len() < SIGN_SECRET_LEN {
            return Err(err());
        }
        let (dist, sk) = raw.split_at(raw.len() - SIGN_SECRET_LEN);
        let r = GroupReceiver::from_distribution(dist)?;
        Ok(Self {
            group_id: r.group_id,
            chain_id: r.chain_id,
            iteration: r.iteration,
            ck: r.ck,
            signer: HybridSigningKey::from_bytes(sk)?,
        })
    }
}

/// Bir üyenin zincirini takip eden alıcı tarafı.
#[derive(Clone)]
pub struct GroupReceiver {
    group_id: Vec<u8>,
    chain_id: [u8; CHAIN_ID_LEN],
    iteration: u32,
    ck: Key,
    vk: HybridVerifyingKey,
    cached: Vec<(u32, Key)>,
}

impl GroupReceiver {
    pub fn from_distribution(d: &[u8]) -> Result<Self> {
        let bad = |_| Error::Format("Invalid group distribution message".into());
        let mut r = Reader(d);
        if r.array().map_err(bad)? != [VERSION] {
            return Err(bad(err()));
        }
        let group_len = r.u32().map_err(bad)? as usize;
        let group_id = r.take(group_len).map_err(bad)?.to_vec();
        let chain_id = r.array().map_err(bad)?;
        let iteration = r.u32().map_err(bad)?;
        let ck = r.key().map_err(bad)?;
        // Boy denetimi `from_bytes` içindedir: fazla ya da eksik bayt reddedilir.
        let vk = HybridVerifyingKey::from_bytes(r.0)?;
        Ok(Self { group_id, chain_id, iteration, ck, vk, cached: Vec::new() })
    }

    pub fn export(&self, storage_key: &[u8; 32]) -> Result<Vec<u8>> {
        let state = state_bytes(&self.group_id, &self.chain_id, self.iteration, &self.ck, &self.vk);
        let mut v = Zeroizing::new(Vec::with_capacity(state.len() + self.cached.len() * 36));
        v.extend_from_slice(&state);
        for (n, mk) in &self.cached {
            v.extend_from_slice(&n.to_be_bytes());
            v.extend_from_slice(&mk[..]);
        }
        hybrid::seal(storage_key, &v, b"kaotik-group-receiver")
    }

    pub fn import(storage_key: &[u8; 32], blob: &[u8]) -> Result<Self> {
        let raw = hybrid::open(storage_key, blob, b"kaotik-group-receiver")?;
        if raw.len() < 5 {
            return Err(err());
        }
        let gl = u32::from_be_bytes(raw[1..5].try_into().expect("4")) as usize;
        let base = STATE_FIXED.saturating_add(gl);
        if raw.len() < base || !(raw.len() - base).is_multiple_of(36) || (raw.len() - base) / 36 > MAX_CACHED {
            return Err(err());
        }
        let mut r = Self::from_distribution(&raw[..base])?;
        for c in raw[base..].chunks(36) {
            let mut c = Reader(c);
            r.cached.push((c.u32()?, c.key()?));
        }
        Ok(r)
    }

    /// Göndericinin imza anahtarı (kimliğe bağlamak için uygulama bunu kullanabilir).
    pub fn sender_key(&self) -> &HybridVerifyingKey {
        &self.vk
    }

    /// İmzayı doğrular, mesajı çözer. Hata durumunda alıcı durumu değişmez.
    pub fn decrypt(&mut self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        clean_stack(|| self.decrypt_inner(msg))
    }

    fn decrypt_inner(&mut self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let min = 1 + CHAIN_ID_LEN + 4 + hybrid::SEAL_OVERHEAD + SIGNATURE_LEN;
        if msg.len() < min || msg[0] != VERSION || msg[1..1 + CHAIN_ID_LEN] != self.chain_id {
            return Err(err());
        }
        let (signed, sig) = msg.split_at(msg.len() - SIGNATURE_LEN);
        if !self.vk.verify(&[&self.group_id[..], signed].concat(), CTX_GROUP, sig) {
            return Err(err());
        }
        let it = u32::from_be_bytes(signed[1 + CHAIN_ID_LEN..5 + CHAIN_ID_LEN].try_into().expect("4"));
        let body = &signed[5 + CHAIN_ID_LEN..];
        let aad = msg_aad(&self.group_id, &self.chain_id, it);

        let mut s = self.clone();
        let mk = if it < s.iteration {
            let i = s.cached.iter().position(|e| e.0 == it).ok_or_else(err)?;
            s.cached.remove(i).1
        } else {
            if it - s.iteration > MAX_SKIP {
                return Err(err());
            }
            while s.iteration < it {
                let (mk, next) = step(&s.ck);
                s.cached.push((s.iteration, mk));
                s.ck = next;
                s.iteration += 1;
            }
            let (mk, next) = step(&s.ck);
            s.ck = next;
            s.iteration = s.iteration.checked_add(1).ok_or_else(err)?;
            if s.cached.len() > MAX_CACHED {
                let excess = s.cached.len() - MAX_CACHED;
                s.cached.drain(..excess);
            }
            mk
        };
        let pt = hybrid::open(&mk, body, &aad)?;
        *self = s;
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_roundtrip_out_of_order_and_forgery() {
        let mut alice = GroupSender::new(b"aile").unwrap();
        let dist = alice.distribution();
        let mut bob = GroupReceiver::from_distribution(&dist).unwrap();
        let mut carol = GroupReceiver::from_distribution(&dist).unwrap();
        let m0 = alice.encrypt(b"selam").unwrap();
        let m1 = alice.encrypt(b"nasilsiniz").unwrap();
        assert_eq!(&bob.decrypt(&m1).unwrap()[..], b"nasilsiniz");
        assert_eq!(&bob.decrypt(&m0).unwrap()[..], b"selam");
        assert!(bob.decrypt(&m0).is_err()); // replay
        assert_eq!(&carol.decrypt(&m0).unwrap()[..], b"selam");

        // Carol zincir anahtarını bilse de Alice adına imza atamaz.
        let mut forged = m1.clone();
        let n = forged.len();
        forged[n - 1] ^= 1;
        assert!(carol.decrypt(&forged).is_err());
        assert_eq!(&carol.decrypt(&m1).unwrap()[..], b"nasilsiniz");

        // Kalıcı saklama
        let m3 = alice.encrypt(b"gecikmeli").unwrap();
        let m4 = alice.encrypt(b"once").unwrap();
        assert_eq!(&carol.decrypt(&m4).unwrap()[..], b"once");
        let k2 = hybrid::generate_key().unwrap();
        let mut carol2 = GroupReceiver::import(&k2, &carol.export(&k2).unwrap()).unwrap();
        assert_eq!(&carol2.decrypt(&m3).unwrap()[..], b"gecikmeli");
        let key = hybrid::generate_key().unwrap();
        let mut alice2 = GroupSender::import(&key, &alice.export(&key).unwrap()).unwrap();
        let m2 = alice2.encrypt(b"geri geldim").unwrap();
        assert_eq!(&bob.decrypt(&m2).unwrap()[..], b"geri geldim");
        assert_eq!(&carol2.decrypt(&m2).unwrap()[..], b"geri geldim");

        // Yeniden anahtarlama: eski alıcı yeni zinciri okuyamaz.
        let mut rekeyed = GroupSender::new(b"aile").unwrap();
        assert!(bob.decrypt(&rekeyed.encrypt(b"yeni").unwrap()).is_err());
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Göndericiyi mesaj üretmeden ilerletir (imza maliyeti olmadan atlama testleri).
    fn advance(s: &mut GroupSender, n: u32) {
        for _ in 0..n {
            s.ck = step(&s.ck).1;
        }
        s.iteration += n;
    }

    /// Alanları istenen, imzası **geçerli** mesaj: yalnızca alıcının başlık denetimi reddedebilir.
    fn forge(s: &GroupSender, ver: u8, chain_id: &[u8]) -> Vec<u8> {
        let body = hybrid::seal(&step(&s.ck).0, b"x", &msg_aad(&s.group_id, &s.chain_id, s.iteration)).unwrap();
        let mut m = [&[ver][..], chain_id, &s.iteration.to_be_bytes(), &body].concat();
        let sig = s.signer.sign(&[&s.group_id[..], &m].concat(), CTX_GROUP).unwrap();
        m.extend_from_slice(&sig);
        m
    }

    #[test]
    fn chain_step_and_aad_known_answers() {
        // Bağımsız HKDF-SHA512 hesabıyla (Python) doğrulandı.
        let (mk, ck) = step(&[7; 32]);
        assert_eq!(hex(&mk[..]), "e5e68fdf1a1c9c8ca5ea1de175e197459177071fa22a7cad48bc995f72e51b35");
        assert_eq!(hex(&ck[..]), "0b0ae964d4cd5e9c63b45ca987703d097c90ee628cd99fa821c78f53d2e6fb67");
        assert_eq!(msg_aad(b"ab", &[9, 8], 0x01020304), [0, 0, 0, 2, b'a', b'b', 9, 8, 1, 2, 3, 4]);
    }

    #[test]
    fn decrypt_checks_length_version_and_chain() {
        let mut a = GroupSender::new(b"g").unwrap();
        let bob = GroupReceiver::from_distribution(&a.distribution()).unwrap();
        let ok = |m: &[u8]| bob.clone().decrypt(m).is_ok();
        assert!(ok(&forge(&a, VERSION, &a.chain_id)));
        assert!(!ok(&forge(&a, VERSION + 1, &a.chain_id)));
        assert!(!ok(&forge(&a, VERSION, &[0x55; CHAIN_ID_LEN])));
        // Boş mesaj tam alt sınırdadır.
        let empty = a.encrypt(b"").unwrap();
        assert!(bob.clone().decrypt(&empty).unwrap().is_empty());
        for n in [0, 1, 16, 17, 21, SIGNATURE_LEN - 1, SIGNATURE_LEN, SIGNATURE_LEN + 20, empty.len() - 1] {
            assert!(!ok(&empty[..n]), "len {n}");
        }
        // İmzası geçerli (gönderenin kendisi üretebilir) ama başlıktan ya da AEAD ekinden kısa: panik yok, ret.
        for keep in [1 + CHAIN_ID_LEN, 5 + CHAIN_ID_LEN, 5 + CHAIN_ID_LEN + hybrid::SEAL_OVERHEAD - 1] {
            let m = [&[VERSION][..], &a.chain_id, &[0; 4 + hybrid::SEAL_OVERHEAD]].concat()[..keep].to_vec();
            let sig = a.signer.sign(&[&a.group_id[..], &m].concat(), CTX_GROUP).unwrap();
            assert!(!ok(&[m, sig].concat()), "keep {keep}");
        }
    }

    #[test]
    fn skip_limit_and_key_cache_cap() {
        let mut a = GroupSender::new(b"g").unwrap();
        let mut bob = GroupReceiver::from_distribution(&a.distribution()).unwrap();
        advance(&mut a, 5);
        bob.decrypt(&a.encrypt(b"5").unwrap()).unwrap();
        assert_eq!((bob.iteration, bob.cached.len()), (6, 5));
        // Sınır alıcının konumundan sayılır ve dahildir.
        let far = {
            let mut s = GroupSender::import(&[1; 32], &a.export(&[1; 32]).unwrap()).unwrap();
            advance(&mut s, MAX_SKIP + 1);
            s.encrypt(b"far").unwrap()
        };
        assert!(bob.decrypt(&far).is_err());
        assert_eq!((bob.iteration, bob.cached.len()), (6, 5));
        let old = a.encrypt(b"old").unwrap(); // 6
        let kept = a.encrypt(b"kept").unwrap(); // 7
        advance(&mut a, MAX_SKIP - 2);
        assert_eq!(&bob.decrypt(&a.encrypt(b"edge").unwrap()).unwrap()[..], b"edge");
        // 5 + 2000 anahtar → en eski 5'i atılır, kalanlar sıralı.
        assert_eq!(bob.cached.len(), MAX_CACHED);
        assert_eq!((bob.cached[0].0, bob.cached[MAX_CACHED - 1].0), (6, 5 + MAX_SKIP));
        // Bir anahtar daha: 6 atılır, 7 kalır.
        advance(&mut a, 1);
        bob.decrypt(&a.encrypt(b"next").unwrap()).unwrap();
        assert_eq!((bob.cached.len(), bob.cached[0].0), (MAX_CACHED, 7));
        assert!(bob.decrypt(&old).is_err());
        assert_eq!(&bob.decrypt(&kept).unwrap()[..], b"kept");
    }

    #[test]
    fn stored_state_and_distribution_are_length_checked() {
        let k = [3u8; 32];
        let a = GroupSender::new(b"grup").unwrap();
        let dist = a.distribution();
        let base = dist.len();
        for n in (0..64).chain([base - 1]) {
            assert!(GroupReceiver::from_distribution(&dist[..n]).is_err(), "len {n}");
        }
        assert!(GroupReceiver::from_distribution(&[&dist[..], &[0]].concat()).is_err());
        let mut ver = dist.to_vec();
        ver[0] ^= 1;
        assert!(GroupReceiver::from_distribution(&ver).is_err());

        let sender = |raw: &[u8]| GroupSender::import(&k, &hybrid::seal(&k, raw, b"kaotik-group-sender").unwrap());
        for n in [0, 1, SIGN_SECRET_LEN - 1, SIGN_SECRET_LEN, SIGN_SECRET_LEN + 5] {
            assert!(sender(&vec![VERSION; n]).is_err(), "sender len {n}");
        }

        let receiver = |raw: &[u8]| GroupReceiver::import(&k, &hybrid::seal(&k, raw, b"kaotik-group-receiver").unwrap());
        // base − 16: `raw.len() − base` taşsaydı 36'nın katı olurdu (2⁶⁴ ≡ 16 mod 36).
        for n in (0..10).chain([base - 52, base - 36, base - 16, base - 1]) {
            assert!(receiver(&dist[..n]).is_err(), "receiver len {n}");
        }
        assert!(receiver(&dist).unwrap().cached.is_empty());
        let with = |extra: usize| [&dist[..], &vec![5u8; extra]].concat();
        assert_eq!(receiver(&with(2 * 36)).unwrap().cached.len(), 2);
        assert!(receiver(&with(35)).is_err());
        assert!(receiver(&with(37)).is_err());
        assert_eq!(receiver(&with(MAX_CACHED * 36)).unwrap().cached.len(), MAX_CACHED);
        assert!(receiver(&with((MAX_CACHED + 1) * 36)).is_err());
    }
}
