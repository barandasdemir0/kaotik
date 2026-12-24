//! Toplu imza: çok sayıda mesaj **tek** hibrit imzayla (Ed25519 + ML-DSA-87) imzalanır.
//!
//! Mesajlar bir SHA-512 Merkle ağacının yapraklarıdır; yalnızca kök imzalanır. Her mesaj, kökün
//! imzasını taşıyan ortak **başlıkla** (bir kez saklanır ya da gönderilir) ve kendi **kanıtıyla**
//! doğrulanır. Kanıt en çok `4 + 64 × ⌈log2 n⌉` bayttır: 1.024 mesajda 644, 1.048.576 mesajda 1.284 bayt
//! (tek hibrit imza 4.691 bayt).
//!
//! Güvenlik hibrit imzanınkinden aşağı inmez. Sahtecilik ya hibrit imzayı kırmayı ya da SHA-512'de
//! çakışma veya ikinci ön görüntü bulmayı gerektirir: düğümler 64 bayttır, çakışma direnci 2^256
//! (ML-DSA-87'nin mesaj özeti μ de 64 bayttır). Kötü niyetli imzacı bile aynı yaprağa düşen iki mesaj
//! bulamaz. Her toplu işin rastgele tuzu ve her düğümün katman/sıra numarası özete girer: farklı
//! toplu işler ya da ağaç konumları arasında çoklu hedef saldırısı işe yaramaz.
//!
//! Kök, sıradan imzadan ayrı bir suite ile imzalanır ([`ROOT_SUITE`]): sıradan bir imza toplu imza
//! başlığı yerine, başlık da sıradan imza yerine geçemez. Biçim: `FORMAT.md`, bölüm "Toplu imza".
use crate::error::{Error, Result};
use crate::hybrid::{HybridSigningKey, HybridVerifyingKey, SIGNATURE_LEN};
use crate::prelude::*;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

/// Kök imzasının suite'i. Sıradan imzanınkiyle (`hybrid::SUITE`) 7. baytta ayrılır: ikisi de
/// birbirinin öneki değildir.
pub const ROOT_SUITE: &[u8] = b"KAOTIK-BATCH-v1/Ed25519+MLDSA87/SHA512-Merkle";
/// Yaprak ve düğüm özetlerinin alan etiketi.
const TREE_TAG: &[u8; 15] = b"kaotik-batch-v1";
const VERSION: u8 = 1;
pub const NODE_LEN: usize = 64;
const SALT_LEN: usize = 32;
/// Başlık: sürüm ‖ n (u32, büyük sonlu) ‖ tuz ‖ kök ‖ hibrit imza.
pub const HEADER_LEN: usize = 1 + 4 + SALT_LEN + NODE_LEN + SIGNATURE_LEN;
/// En çok 2^20 mesaj (`sign`in hata iletisindeki sayı da budur): ağaç ~128 MiB, kanıt en çok 1.284 bayt.
pub const MAX_BATCH: usize = 1 << 20;

type Node = [u8; NODE_LEN];

fn size_ok(n: usize) -> bool {
    (1..=MAX_BATCH).contains(&n)
}

fn leaf(salt: &[u8; SALT_LEN], index: u32, msg: &[u8]) -> Node {
    Sha512::new()
        .chain_update([0u8])
        .chain_update(TREE_TAG)
        .chain_update(salt)
        .chain_update(index.to_be_bytes())
        .chain_update(msg)
        .finalize()
        .into()
}

/// `level`: oluşan düğümün yüksekliği (yapraklar 0), `pos`: o katmandaki sırası.
fn node(salt: &[u8; SALT_LEN], level: u8, pos: u32, left: &Node, right: &Node) -> Node {
    Sha512::new()
        .chain_update([1u8])
        .chain_update(TREE_TAG)
        .chain_update(salt)
        .chain_update([level])
        .chain_update(pos.to_be_bytes())
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Katmanlar, yapraklardan köke. Tek kalan düğüm özetlenmeden bir üst katmana geçer.
fn layers(salt: &[u8; SALT_LEN], leaves: Vec<Node>) -> Vec<Vec<Node>> {
    let mut out = vec![leaves];
    while out[out.len() - 1].len() > 1 {
        let level = out.len() as u8;
        let cur = &out[out.len() - 1];
        let next = cur
            .chunks(2)
            .enumerate()
            .map(|(j, pair)| match pair {
                [l, r] => node(salt, level, j as u32, l, r),
                [only] => *only,
                _ => unreachable!(),
            })
            .collect();
        out.push(next);
    }
    out
}

/// `index`. yaprağın kanıtı: sürüm yok, sıra numarası ‖ kardeş düğümler (aşağıdan yukarı).
fn proof(layers: &[Vec<Node>], index: usize) -> Vec<u8> {
    let mut out = (index as u32).to_be_bytes().to_vec();
    let mut i = index;
    // Kök katmanında kardeş yoktur: döngü orada bir şey eklemez.
    for layer in layers {
        if let Some(sib) = layer.get(i ^ 1) {
            out.extend_from_slice(sib);
        }
        i >>= 1;
    }
    out
}

/// Kanıttan kökü yeniden kurar. Kanıtın uzunluğu `n` ve sıra numarasından kesin olarak bellidir:
/// eksik ya da fazla bayt reddedilir.
fn root_from_proof(salt: &[u8; SALT_LEN], n: usize, msg: &[u8], proof: &[u8]) -> Option<Node> {
    let index = u32::from_be_bytes(proof.get(..4)?.try_into().ok()?);
    root_from_leaf(salt, n, &leaf(salt, index, msg), proof)
}

fn root_from_leaf(salt: &[u8; SALT_LEN], n: usize, leaf: &Node, proof: &[u8]) -> Option<Node> {
    let index = u32::from_be_bytes(proof.get(..4)?.try_into().ok()?) as usize;
    if index >= n {
        return None;
    }
    let (path, extra) = proof[4..].as_chunks::<NODE_LEN>();
    if !extra.is_empty() {
        return None;
    }
    let mut path = path.iter();
    let mut h = *leaf;
    let (mut i, mut len, mut level) = (index, n, 0u8);
    while len > 1 {
        level += 1;
        let pos = (i >> 1) as u32;
        if i & 1 == 1 {
            h = node(salt, level, pos, path.next()?, &h);
        } else if i + 1 < len {
            h = node(salt, level, pos, &h, path.next()?);
        }
        i >>= 1;
        len = len.div_ceil(2);
    }
    path.next().is_none().then_some(h)
}

fn root_message(salt: &[u8; SALT_LEN], n: u32, root: &Node) -> Vec<u8> {
    [&[VERSION][..], &n.to_be_bytes(), salt, root].concat()
}

/// İmzalanmış toplu iş: başlık ve ağaç. Kanıtlar istendikçe üretilir (bir milyon mesajın bütün
/// kanıtları ~1,3 GB tutardı; ağaç ~128 MiB).
pub struct SignedBatch {
    salt: [u8; SALT_LEN],
    tree: Vec<Vec<Node>>,
    header: Vec<u8>,
}

/// Mesajları tek imzayla imzalar. `ctx` (≤ 255 bayt) bütün toplu işi bir amaca bağlar; doğrulamada
/// aynısı verilmeli.
pub fn sign(key: &HybridSigningKey, msgs: &[&[u8]], ctx: &[u8]) -> Result<SignedBatch> {
    if !size_ok(msgs.len()) {
        return Err(Error::Format("Batch must hold 1 to 1048576 messages".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    crate::crypto::random_bytes(&mut salt)?;
    let leaves = msgs.iter().enumerate().map(|(i, m)| leaf(&salt, i as u32, m)).collect();
    let tree = layers(&salt, leaves);
    let msg = root_message(&salt, msgs.len() as u32, &tree[tree.len() - 1][0]);
    let sig = key.sign_suite(ROOT_SUITE, &msg, ctx)?;
    Ok(SignedBatch { salt, tree, header: [msg, sig].concat() })
}

impl SignedBatch {
    /// Bütün toplu işin ortak başlığı ([`HEADER_LEN`] bayt).
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    /// Toplu işteki mesaj sayısı (en az 1).
    pub fn messages(&self) -> usize {
        self.tree[0].len()
    }

    /// `index`. mesajın kanıtı. Dışarı vermeden önce yaprağın köke vardığı denetlenir: bellek ya da
    /// işlemci hatasıyla bozulmuş bir kanıt çıkmaz.
    pub fn proof(&self, index: usize) -> Result<Vec<u8>> {
        if index >= self.messages() {
            return Err(Error::Format("Batch index out of range".into()));
        }
        let p = proof(&self.tree, index);
        let root = &self.tree[self.tree.len() - 1][0];
        match root_from_leaf(&self.salt, self.messages(), &self.tree[0][index], &p) {
            Some(r) if r == *root => Ok(p),
            _ => Err(Error::Crypto("Batch proof self-check failed (possible hardware fault)".into())),
        }
    }
}

/// İmzası doğrulanmış başlık: aynı toplu işin bütün mesajları bununla hızlıca (yalnızca SHA-512)
/// doğrulanır.
pub struct VerifiedBatch {
    n: usize,
    salt: [u8; SALT_LEN],
    root: Node,
}

impl VerifiedBatch {
    /// Başlığın biçimini ve hibrit imzasını denetler (pahalı kısım; toplu iş başına bir kez).
    pub fn open(key: &HybridVerifyingKey, ctx: &[u8], header: &[u8]) -> Option<Self> {
        if header.len() != HEADER_LEN || header[0] != VERSION {
            return None;
        }
        let (msg, sig) = header.split_at(HEADER_LEN - SIGNATURE_LEN);
        let n = u32::from_be_bytes(msg[1..5].try_into().ok()?) as usize;
        if !size_ok(n) || !key.verify_suite(ROOT_SUITE, msg, ctx, sig) {
            return None;
        }
        Some(Self { n, salt: msg[5..5 + SALT_LEN].try_into().ok()?, root: msg[5 + SALT_LEN..].try_into().ok()? })
    }

    /// Toplu işteki mesaj sayısı.
    pub fn messages(&self) -> usize {
        self.n
    }

    /// Mesaj bu toplu işte, kanıttaki sırada imzalanmış mı.
    pub fn verify(&self, msg: &[u8], proof: &[u8]) -> bool {
        root_from_proof(&self.salt, self.n, msg, proof).is_some_and(|r| bool::from(r.ct_eq(&self.root)))
    }
}

/// Tek mesaj için: başlığı ve kanıtı birlikte doğrular.
pub fn verify(key: &HybridVerifyingKey, msg: &[u8], ctx: &[u8], header: &[u8], proof: &[u8]) -> bool {
    VerifiedBatch::open(key, ctx, header).is_some_and(|b| b.verify(msg, proof))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("mesaj {i}").into_bytes()).collect()
    }

    fn refs(m: &[Vec<u8>]) -> Vec<&[u8]> {
        m.iter().map(|v| &v[..]).collect()
    }

    /// Her boyutta (2'nin kuvveti olan ve olmayan) her mesaj doğrulanır, kanıt boyu ⌈log2 n⌉ düğüm.
    #[test]
    fn every_message_of_every_batch_size_verifies() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33] {
            let m = msgs(n);
            let s = sign(&sk, &refs(&m), b"ctx").unwrap();
            let (header, proofs) = (s.header(), (0..n).map(|i| s.proof(i).unwrap()).collect::<Vec<_>>());
            assert_eq!((header.len(), s.messages()), (HEADER_LEN, n));
            assert!(s.proof(n).is_err());
            let b = VerifiedBatch::open(&vk, b"ctx", header).unwrap();
            assert_eq!(b.messages(), n);
            let depth = n.next_power_of_two().trailing_zeros() as usize;
            for (i, p) in proofs.iter().enumerate() {
                assert!(b.verify(&m[i], p), "n={n} i={i}");
                assert!(p.len() <= 4 + NODE_LEN * depth && p.len() >= 4);
                if n.is_power_of_two() {
                    assert_eq!(p.len(), 4 + NODE_LEN * depth);
                }
                assert!(verify(&vk, &m[i], b"ctx", header, p));
            }
        }
    }

    #[test]
    fn wrong_message_position_proof_key_or_context_is_refused() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let m = msgs(6);
        let s = sign(&sk, &refs(&m), b"ctx").unwrap();
        let (header, proofs) = (s.header().to_vec(), (0..6).map(|i| s.proof(i).unwrap()).collect::<Vec<_>>());
        let b = VerifiedBatch::open(&vk, b"ctx", &header).unwrap();
        // Başka mesaj, başkasının kanıtı.
        assert!(!b.verify(b"mesaj 9", &proofs[0]));
        assert!(!b.verify(&m[1], &proofs[0]));
        // Sıra numarası değiştirilmiş kanıt.
        for i in 0..6u32 {
            let mut p = proofs[0].clone();
            p[..4].copy_from_slice(&i.to_be_bytes());
            assert_eq!(b.verify(&m[0], &p), i == 0);
        }
        let mut p = proofs[0].clone();
        p[..4].copy_from_slice(&6u32.to_be_bytes());
        assert!(!b.verify(&m[0], &p));
        // Her bayt, kısaltma ve uzatma.
        for k in 0..proofs[3].len() {
            let mut p = proofs[3].clone();
            p[k] ^= 1;
            assert!(!b.verify(&m[3], &p));
        }
        for p in [&proofs[3][..proofs[3].len() - 1], &proofs[3][..proofs[3].len() - NODE_LEN], &proofs[3][..3]] {
            assert!(!b.verify(&m[3], p));
        }
        assert!(!b.verify(&m[3], &[&proofs[3][..], &[0u8; NODE_LEN]].concat()));
        // Başlık: başka anahtar, başka bağlam, bozulmuş her bölüm, yanlış boy.
        let other = HybridSigningKey::generate().unwrap().verifying_key();
        assert!(VerifiedBatch::open(&other, b"ctx", &header).is_none());
        assert!(VerifiedBatch::open(&vk, b"ctY", &header).is_none());
        for k in [0, 1, 4, 5, 36, 37, 100, HEADER_LEN - 1] {
            let mut h = header.clone();
            h[k] ^= 1;
            assert!(VerifiedBatch::open(&vk, b"ctx", &h).is_none(), "byte {k}");
        }
        assert!(VerifiedBatch::open(&vk, b"ctx", &header[..HEADER_LEN - 1]).is_none());
        // Sürüm baytı doğru ama başlık kısa: imza bölümüne varmadan reddedilir.
        assert!(VerifiedBatch::open(&vk, b"ctx", &header[..50]).is_none());
        assert!(VerifiedBatch::open(&vk, b"ctx", &[&header[..], &[0]].concat()).is_none());
    }

    /// Başlıktaki imza ile sıradan imza birbirinin yerine geçmez (ayrı suite).
    #[test]
    fn root_signature_and_ordinary_signature_are_not_interchangeable() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let s = sign(&sk, &[b"a"], b"").unwrap();
        let (msg, sig) = s.header().split_at(HEADER_LEN - SIGNATURE_LEN);
        assert!(!vk.verify(msg, b"", sig));
        let forged = [msg, &sk.sign(msg, b"").unwrap()].concat();
        assert!(VerifiedBatch::open(&vk, b"", &forged).is_none());
        assert!(!crate::hybrid::SUITE.starts_with(ROOT_SUITE) && !ROOT_SUITE.starts_with(crate::hybrid::SUITE));
    }

    /// İmzacının kendi yazdığı (geçerli imzalı) ama kurala aykırı başlıklar da reddedilir:
    /// sürüm 1 değil, mesaj sayısı 0 ya da 2^20'den çok.
    #[test]
    fn validly_signed_but_malformed_headers_are_refused() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let header = |version: u8, n: u32| {
            let mut msg = root_message(&[1; SALT_LEN], n, &[2; NODE_LEN]);
            msg[0] = version;
            let sig = sk.sign_suite(ROOT_SUITE, &msg, b"").unwrap();
            [msg, sig].concat()
        };
        assert!(VerifiedBatch::open(&vk, b"", &header(1, 3)).is_some());
        for (v, n) in [(2, 3), (0, 3), (1, 0), (1, MAX_BATCH as u32 + 1), (1, u32::MAX)] {
            assert!(VerifiedBatch::open(&vk, b"", &header(v, n)).is_none(), "v={v} n={n}");
        }
        assert!(VerifiedBatch::open(&vk, b"", &header(1, MAX_BATCH as u32)).is_some());
        assert!(size_ok(1) && size_ok(MAX_BATCH) && !size_ok(0) && !size_ok(MAX_BATCH + 1));
    }

    /// Bellekte bozulmuş ağaç (ör. bit çevrilmesi) dışarıya geçersiz kanıt vermez.
    #[test]
    fn corrupted_tree_yields_no_proof() {
        let sk = HybridSigningKey::generate().unwrap();
        let mut s = sign(&sk, &[b"a", b"b", b"c"], b"").unwrap();
        assert!(s.proof(0).is_ok());
        s.tree[0][1][0] ^= 1;
        assert!(s.proof(0).is_err() && s.proof(1).is_err());
        assert!(s.proof(2).is_ok());
    }

    /// Aynı mesajlar iki kez imzalanınca tuz farklıdır: biri ötekinin kanıtıyla doğrulanmaz.
    #[test]
    fn batches_are_independent() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let m = msgs(4);
        let (s1, s2) = (sign(&sk, &refs(&m), b"").unwrap(), sign(&sk, &refs(&m), b"").unwrap());
        let (h1, h2, p1, p2) = (s1.header(), s2.header(), s1.proof(2).unwrap(), s2.proof(2).unwrap());
        assert_ne!(h1[5..37], h2[5..37]);
        assert!(verify(&vk, &m[2], b"", h1, &p1) && verify(&vk, &m[2], b"", h2, &p2));
        assert!(!verify(&vk, &m[2], b"", h1, &p2));
    }

    #[test]
    fn empty_oversized_and_bad_context_batches_are_refused() {
        let sk = HybridSigningKey::generate().unwrap();
        assert!(sign(&sk, &[], b"").is_err());
        assert!(sign(&sk, &[b"a"], &[0u8; 256]).is_err());
        let big = vec![&b""[..]; MAX_BATCH + 1];
        assert!(sign(&sk, &big, b"").is_err());
        // Boş mesaj da bir mesajdır.
        let s = sign(&sk, &[b"", b"x"], b"").unwrap();
        assert!(verify(&sk.verifying_key(), b"", b"", s.header(), &s.proof(0).unwrap()));
        assert!(!verify(&sk.verifying_key(), b"x", b"", s.header(), &s.proof(0).unwrap()));
    }

    /// Ağaç baytları sabittir: başka bir uygulama `FORMAT.md`'den aynı kökü kurabilmeli.
    #[test]
    fn tree_bytes_are_fixed() {
        let salt = [7u8; SALT_LEN];
        let leaves: Vec<Node> = (0..3u32).map(|i| leaf(&salt, i, &[i as u8])).collect();
        let tree = layers(&salt, leaves.clone());
        let n01 = node(&salt, 1, 0, &leaves[0], &leaves[1]);
        assert_eq!(tree[1], vec![n01, leaves[2]]);
        let root = node(&salt, 2, 0, &n01, &leaves[2]);
        assert_eq!(tree[2], vec![root]);
        let expect: Node = Sha512::new()
            .chain_update([[0u8].as_slice(), b"kaotik-batch-v1", &salt, &2u32.to_be_bytes(), &[2]].concat())
            .finalize()
            .into();
        assert_eq!(leaves[2], expect);
        assert_eq!(proof(&tree, 2), [&2u32.to_be_bytes()[..], &n01].concat());
        assert_eq!(root_from_proof(&salt, 3, &[2], &proof(&tree, 2)), Some(root));
    }
}
