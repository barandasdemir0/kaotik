//! Toplu imza: çok sayıda mesaj **tek** hibrit imzayla (Ed25519 + ML-DSA-87) imzalanır.
//!
//! Mesajlar bir SHA-512 Merkle ağacının yapraklarıdır; yalnızca kök imzalanır. Ortak **başlık**
//! (4.728 bayt) bir kez saklanır ya da gönderilir; kök başlıkta yoktur, mesajlardan ve kanıttan
//! yeniden kurulur. Mesajların hangileri elde ise ona göre:
//!
//! - **hepsi** (blok, güncelleme paketi): kanıt gerekmez, mesaj başına 0 bayt ([`VerifiedBatch::open_all`]);
//! - **biri**: kanıt en çok `4 + 64 × ⌈log2 n⌉` bayt (1.024 mesajda 643, 1.048.576'da 1.284);
//! - **birkaçı**: tek kanıt; ortak kardeş düğümler bir kez yazılır, birbirinden hesaplanabilenler
//!   hiç yazılmaz ([`SignedBatch::proof_for`], tek kanıtlardan [`merge_proofs`]).
//!
//! Güvenlik hibrit imzanınkinden aşağı inmez. Sahtecilik ya hibrit imzayı kırmayı ya da SHA-512'de
//! çakışma veya ikinci ön görüntü bulmayı gerektirir: düğümler 64 bayttır, çakışma direnci 2^256
//! (ML-DSA-87'nin mesaj özeti μ de 64 bayttır). Kötü niyetli imzacı bile aynı yaprağa düşen iki mesaj
//! bulamaz. Her toplu işin rastgele tuzu ve her düğümün katman/sıra numarası özete girer: farklı
//! toplu işler ya da ağaç konumları arasında çoklu hedef saldırısı işe yaramaz. Kanıtın biçimi
//! (sıra numaraları, düğüm sayısı) tek anlamlıdır: aynı mesajlar için ikinci bir geçerli kanıt yazılamaz.
//!
//! Kök, sıradan imzadan ayrı bir suite ile imzalanır ([`ROOT_SUITE`]): sıradan bir imza toplu imza
//! başlığı yerine, başlık da sıradan imza yerine geçemez. Biçim: `FORMAT.md` §6c.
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
/// Başlık: sürüm ‖ n (u32, büyük sonlu) ‖ tuz ‖ hibrit imza.
pub const HEADER_LEN: usize = 1 + 4 + SALT_LEN + SIGNATURE_LEN;
/// En çok 2^20 mesaj (`sign`in hata iletisindeki sayı da budur): ağaç ~128 MiB, tek kanıt en çok 1.284 bayt.
pub const MAX_BATCH: usize = 1 << 20;

type Node = [u8; NODE_LEN];
type Salt = [u8; SALT_LEN];

fn size_ok(n: usize) -> bool {
    (1..=MAX_BATCH).contains(&n)
}

fn leaf(salt: &Salt, index: usize, msg: &[u8]) -> Node {
    Sha512::new()
        .chain_update([0u8])
        .chain_update(TREE_TAG)
        .chain_update(salt)
        .chain_update((index as u32).to_be_bytes())
        .chain_update(msg)
        .finalize()
        .into()
}

/// `level`: oluşan düğümün yüksekliği (yapraklar 0), `pos`: o katmandaki sırası.
fn node(salt: &Salt, level: u8, pos: usize, left: &Node, right: &Node) -> Node {
    Sha512::new()
        .chain_update([1u8])
        .chain_update(TREE_TAG)
        .chain_update(salt)
        .chain_update([level])
        .chain_update((pos as u32).to_be_bytes())
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Katmanlar, yapraklardan köke. Tek kalan düğüm özetlenmeden bir üst katmana geçer.
fn layers(salt: &Salt, leaves: Vec<Node>) -> Vec<Vec<Node>> {
    let mut out = vec![leaves];
    while out[out.len() - 1].len() > 1 {
        let level = out.len() as u8;
        let cur = &out[out.len() - 1];
        let next = cur
            .chunks(2)
            .enumerate()
            .map(|(j, pair)| match pair {
                [l, r] => node(salt, level, j, l, r),
                [only] => *only,
                _ => unreachable!(),
            })
            .collect();
        out.push(next);
    }
    out
}

/// Bilinen düğümlerden (sıralı, tekrarsız konumlar) köke çıkar. Bilinmeyen kardeşler `sibling`'den
/// (katman, konum) sırasıyla, aşağıdan yukarı ve soldan sağa istenir: kanıttaki düğümlerin sırası
/// budur. `None`: kardeş eksik.
fn climb(salt: &Salt, n: usize, mut known: Vec<(usize, Node)>, mut sibling: impl FnMut(usize, usize) -> Option<Node>) -> Option<Node> {
    let (mut len, mut level) = (n, 0usize);
    while len > 1 {
        let mut next = Vec::with_capacity(known.len());
        let mut j = 0;
        while j < known.len() {
            let (p, h) = known[j];
            let up = (level + 1) as u8;
            if p & 1 == 1 {
                next.push((p >> 1, node(salt, up, p >> 1, &sibling(level, p - 1)?, &h)));
            } else if known.get(j + 1).is_some_and(|k| k.0 == p + 1) {
                next.push((p >> 1, node(salt, up, p >> 1, &h, &known[j + 1].1)));
                j += 1;
            } else if p + 1 < len {
                next.push((p >> 1, node(salt, up, p >> 1, &h, &sibling(level, p + 1)?)));
            } else {
                next.push((p >> 1, h));
            }
            j += 1;
        }
        known = next;
        len = len.div_ceil(2);
        level += 1;
    }
    known.first().map(|k| k.1)
}

// --- Kanıt biçimi: varint k ‖ varint i₀ ‖ varint (iⱼ − iⱼ₋₁ − 1)… ‖ düğümler -------------------

fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// En kısa yazımlı LEB128, en çok 3 bayt (2^21 > 2^20 = `MAX_BATCH`); başka yazım reddedilir.
fn get_varint(b: &mut &[u8]) -> Option<usize> {
    let mut v = 0usize;
    for i in 0..3 {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        v |= ((x & 0x7f) as usize) << (7 * i);
        if x & 0x80 == 0 {
            return (i == 0 || x != 0).then_some(v);
        }
    }
    None
}

/// Kanıtın sıra numaralarını ve düğümlerini ayırır. Numaralar artan, `n`'den küçük, en az bir tane.
fn parse_proof(n: usize, proof: &[u8]) -> Option<(Vec<usize>, &[Node])> {
    let mut b = proof;
    let k = get_varint(&mut b)?;
    if k == 0 || k > n {
        return None;
    }
    // Her sıra numarası en az bir bayt: saldırganın yazdığı büyük k, kanıttan büyük bellek ayırtamaz.
    let mut idx = Vec::with_capacity(k.min(b.len()));
    let mut next = 0;
    for _ in 0..k {
        let i = next + get_varint(&mut b)?;
        if i >= n {
            return None;
        }
        idx.push(i);
        next = i + 1;
    }
    let (nodes, extra) = b.as_chunks::<NODE_LEN>();
    extra.is_empty().then_some((idx, nodes))
}

/// Mesajlardan ve kanıttan kök. Kanıttaki her düğüm kullanılmalı: fazlası da eksiği de reddedilir.
fn root_from_proof(salt: &Salt, n: usize, msgs: &[&[u8]], proof: &[u8]) -> Option<Node> {
    let (idx, nodes) = parse_proof(n, proof)?;
    if idx.len() != msgs.len() {
        return None;
    }
    let known = idx.iter().zip(msgs).map(|(&i, m)| (i, leaf(salt, i, m))).collect();
    let mut it = nodes.iter();
    let root = climb(salt, n, known, |_, _| it.next().copied())?;
    it.next().is_none().then_some(root)
}

fn root_message(salt: &Salt, n: usize, root: &Node) -> Vec<u8> {
    [&[VERSION][..], &(n as u32).to_be_bytes(), salt, root].concat()
}

/// Başlığın imzasız alanları: (n, tuz, imza). Uzunluk, sürüm ve mesaj sayısı denetlenir.
fn parse_header(header: &[u8]) -> Option<(usize, Salt, &[u8])> {
    if header.len() != HEADER_LEN || header[0] != VERSION {
        return None;
    }
    let n = u32::from_be_bytes(header[1..5].try_into().ok()?) as usize;
    size_ok(n).then_some((n, header[5..5 + SALT_LEN].try_into().ok()?, &header[5 + SALT_LEN..]))
}

fn indices_ok(n: usize, indices: &[usize]) -> bool {
    !indices.is_empty() && indices.windows(2).all(|w| w[0] < w[1]) && indices[indices.len() - 1] < n
}

/// Sıra numaraları ve `sibling`'in verdiği düğümlerle kanıtı yazar.
fn write_proof(salt: &Salt, n: usize, indices: &[usize], mut sibling: impl FnMut(usize, usize) -> Option<Node>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    put_varint(&mut out, indices.len());
    let mut next = 0;
    for &i in indices {
        put_varint(&mut out, i - next);
        next = i + 1;
    }
    // Yapraklar yalnızca konum için: kök burada önemsiz, düğümlerin sırası önemli.
    climb(salt, n, indices.iter().map(|&i| (i, [0; NODE_LEN])).collect(), |l, p| {
        let s = sibling(l, p)?;
        out.extend_from_slice(&s);
        Some(s)
    })?;
    Some(out)
}

/// İmzalanmış toplu iş: başlık ve ağaç. Kanıtlar istendikçe üretilir (bir milyon mesajın bütün
/// kanıtları ~1,3 GB tutardı; ağaç ~128 MiB).
pub struct SignedBatch {
    salt: Salt,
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
    let leaves = msgs.iter().enumerate().map(|(i, m)| leaf(&salt, i, m)).collect();
    let tree = layers(&salt, leaves);
    let msg = root_message(&salt, msgs.len(), &tree[tree.len() - 1][0]);
    let sig = key.sign_suite(ROOT_SUITE, &msg, ctx)?;
    Ok(SignedBatch { salt, tree, header: [&msg[..5 + SALT_LEN], &sig].concat() })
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

    /// `index`. mesajın kanıtı.
    pub fn proof(&self, index: usize) -> Result<Vec<u8>> {
        self.proof_for(&[index])
    }

    /// Artan sıradaki `indices` mesajlarının ortak kanıtı. Bütün mesajlar için düğümsüzdür.
    /// Dışarı vermeden önce kanıtın köke vardığı denetlenir: bellek ya da işlemci hatasıyla bozulmuş
    /// bir kanıt çıkmaz.
    pub fn proof_for(&self, indices: &[usize]) -> Result<Vec<u8>> {
        let n = self.messages();
        if !indices_ok(n, indices) {
            return Err(Error::Format("Batch indices must be increasing and in range".into()));
        }
        let p = write_proof(&self.salt, n, indices, |l, pos| Some(self.tree[l][pos])).unwrap_or_default();
        let known = indices.iter().map(|&i| (i, self.tree[0][i])).collect();
        let (_, nodes) = parse_proof(n, &p).unwrap_or_default();
        let mut it = nodes.iter();
        let root = &self.tree[self.tree.len() - 1][0];
        match climb(&self.salt, n, known, |_, _| it.next().copied()) {
            Some(r) if r == *root && it.next().is_none() => Ok(p),
            _ => Err(Error::Crypto("Batch proof self-check failed (possible hardware fault)".into())),
        }
    }
}

/// Aynı toplu işin kanıtlarını tek kanıtta birleştirir (anahtar ya da mesaj gerekmez; ör. bir
/// sunucu, istemcinin istediği mesajlar için). Kanıtlar birbiriyle çelişirse ya da eksikse hata.
pub fn merge_proofs(header: &[u8], proofs: &[&[u8]]) -> Result<Vec<u8>> {
    let bad = || Error::Format("Batch proofs do not fit together".into());
    let (n, salt, _) = parse_header(header).ok_or_else(bad)?;
    let mut nodes: BTreeMap<(usize, usize), Node> = BTreeMap::new();
    let mut all = Vec::new();
    for p in proofs {
        let (idx, list) = parse_proof(n, p).ok_or_else(bad)?;
        let mut it = list.iter();
        let mut clash = false;
        climb(&salt, n, idx.iter().map(|&i| (i, [0; NODE_LEN])).collect(), |l, pos| {
            let s = *it.next()?;
            clash |= *nodes.entry((l, pos)).or_insert(s) != s;
            Some(s)
        })
        .ok_or_else(bad)?;
        if clash || it.next().is_some() {
            return Err(bad());
        }
        all.extend(idx);
    }
    all.sort_unstable();
    all.dedup();
    write_proof(&salt, n, &all, |l, pos| nodes.get(&(l, pos)).copied()).ok_or_else(bad)
}

/// İmzası doğrulanmış toplu iş: aynı toplu işin başka mesajları bununla hızlıca (yalnızca
/// SHA-512) doğrulanır.
pub struct VerifiedBatch {
    n: usize,
    salt: Salt,
    root: Node,
}

impl VerifiedBatch {
    fn check(key: &HybridVerifyingKey, ctx: &[u8], header: &[u8], root: impl FnOnce(usize, &Salt) -> Option<Node>) -> Option<Self> {
        let (n, salt, sig) = parse_header(header)?;
        let root = root(n, &salt)?;
        key.verify_suite(ROOT_SUITE, &root_message(&salt, n, &root), ctx, sig).then_some(Self { n, salt, root })
    }

    /// Başlığı, kanıtın kapsadığı mesajlarla (kanıttaki sırayla) doğrular. Hibrit imza burada bir kez
    /// denetlenir; aynı toplu işin sonraki kanıtları [`VerifiedBatch::verify`] ile.
    pub fn open(key: &HybridVerifyingKey, ctx: &[u8], header: &[u8], msgs: &[&[u8]], proof: &[u8]) -> Option<Self> {
        Self::check(key, ctx, header, |n, salt| root_from_proof(salt, n, msgs, proof))
    }

    /// Toplu işin **bütün** mesajları (imzalandıkları sırayla) elde ise: kanıt gerekmez.
    pub fn open_all(key: &HybridVerifyingKey, ctx: &[u8], header: &[u8], msgs: &[&[u8]]) -> Option<Self> {
        Self::check(key, ctx, header, |n, salt| {
            (msgs.len() == n).then(|| {
                let tree = layers(salt, msgs.iter().enumerate().map(|(i, m)| leaf(salt, i, m)).collect());
                tree[tree.len() - 1][0]
            })
        })
    }

    /// Toplu işteki mesaj sayısı.
    pub fn messages(&self) -> usize {
        self.n
    }

    /// Mesajlar bu toplu işte, kanıttaki sıralarda imzalanmış mı.
    pub fn verify(&self, msgs: &[&[u8]], proof: &[u8]) -> bool {
        root_from_proof(&self.salt, self.n, msgs, proof).is_some_and(|r| bool::from(r.ct_eq(&self.root)))
    }
}

/// Tek mesaj için: başlığı ve kanıtı birlikte doğrular.
pub fn verify(key: &HybridVerifyingKey, msg: &[u8], ctx: &[u8], header: &[u8], proof: &[u8]) -> bool {
    VerifiedBatch::open(key, ctx, header, &[msg], proof).is_some()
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

    fn pick<'a>(m: &'a [Vec<u8>], idx: &[usize]) -> Vec<&'a [u8]> {
        idx.iter().map(|&i| &m[i][..]).collect()
    }

    /// Her boyutta (2'nin kuvveti olan ve olmayan) her mesaj tek başına, hepsi kanıtsız doğrulanır.
    #[test]
    fn every_message_of_every_batch_size_verifies() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33, 128, 130] {
            let m = msgs(n);
            let s = sign(&sk, &refs(&m), b"ctx").unwrap();
            assert_eq!((s.header().len(), s.messages()), (HEADER_LEN, n));
            assert!(s.proof(n).is_err());
            let depth = n.next_power_of_two().trailing_zeros() as usize;
            let b = VerifiedBatch::open(&vk, b"ctx", s.header(), &[&m[0]], &s.proof(0).unwrap()).unwrap();
            assert_eq!(b.messages(), n);
            for (i, mi) in m.iter().enumerate() {
                let p = s.proof(i).unwrap();
                assert!(b.verify(&[mi], &p), "n={n} i={i}");
                assert!(verify(&vk, mi, b"ctx", s.header(), &p));
                let idx_len = 1 + if i < 128 { 1 } else { 2 };
                assert!(p.len() <= idx_len + NODE_LEN * depth && (p.len() - idx_len).is_multiple_of(NODE_LEN));
                if n.is_power_of_two() {
                    assert_eq!(p.len(), idx_len + NODE_LEN * depth);
                }
            }
            assert!(VerifiedBatch::open_all(&vk, b"ctx", s.header(), &refs(&m)).is_some());
            // Bütün mesajların kanıtı düğümsüzdür.
            let all: Vec<usize> = (0..n).collect();
            let p = s.proof_for(&all).unwrap();
            assert!(parse_proof(n, &p).unwrap().1.is_empty());
            assert!(b.verify(&refs(&m), &p));
        }
    }

    #[test]
    fn full_batch_needs_every_message_in_order() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let m = msgs(9);
        let s = sign(&sk, &refs(&m), b"").unwrap();
        let mut r = refs(&m);
        assert!(VerifiedBatch::open_all(&vk, b"", s.header(), &r[..8]).is_none());
        r.swap(2, 3);
        assert!(VerifiedBatch::open_all(&vk, b"", s.header(), &r).is_none());
        r.swap(2, 3);
        r[8] = b"baska";
        assert!(VerifiedBatch::open_all(&vk, b"", s.header(), &r).is_none());
        assert!(VerifiedBatch::open_all(&vk, b"x", s.header(), &refs(&m)).is_none());
    }

    /// Birkaç mesajın ortak kanıtı: tek kanıtların toplamından küçük, birleştirmeyle bayt bayt aynı.
    #[test]
    fn multi_proofs_are_smaller_and_merge_to_the_same_bytes() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let m = msgs(1024);
        let s = sign(&sk, &refs(&m), b"").unwrap();
        let b = VerifiedBatch::open_all(&vk, b"", s.header(), &refs(&m)).unwrap();
        let cases: [&[usize]; 6] = [&[5], &[0, 1], &[3, 900], &[100, 101, 102, 103, 104, 105, 106, 107], &[0, 511, 512, 1023], &[7, 8, 9, 10, 200, 201, 1000]];
        for idx in cases {
            let p = s.proof_for(idx).unwrap();
            assert!(b.verify(&pick(&m, idx), &p), "{idx:?}");
            let singles: Vec<Vec<u8>> = idx.iter().map(|&i| s.proof(i).unwrap()).collect();
            assert!(p.len() <= singles.iter().map(Vec::len).sum::<usize>());
            let merged = merge_proofs(s.header(), &singles.iter().map(|v| &v[..]).collect::<Vec<_>>()).unwrap();
            assert_eq!(merged, p, "{idx:?}");
            // Sıra, mesaj ya da düğüm değişirse reddedilir.
            let mut bad = pick(&m, idx);
            bad[0] = b"baska";
            assert!(!b.verify(&bad, &p));
            if idx.len() > 1 {
                let mut sw = pick(&m, idx);
                sw.swap(0, 1);
                assert!(!b.verify(&sw, &p));
                assert!(!b.verify(&pick(&m, &idx[1..]), &p));
            }
            let mut q = p.clone();
            let last = q.len() - 1;
            q[last] ^= 1;
            assert!(!b.verify(&pick(&m, idx), &q));
        }
        // 8 ardışık mesaj: 8 düğüm (8 tek kanıtta 80 düğüm).
        let p8 = s.proof_for(&[100, 101, 102, 103, 104, 105, 106, 107]).unwrap();
        assert_eq!((parse_proof(1024, &p8).unwrap().1.len(), p8.len()), (8, 9 + 8 * NODE_LEN));
        // Birleştirme: tekrarlanan kanıt, birleşmiş kanıtla tek kanıt da birleşir.
        let (p3, p4) = (s.proof(3).unwrap(), s.proof(4).unwrap());
        let p34 = merge_proofs(s.header(), &[&p3, &p4]).unwrap();
        assert_eq!(merge_proofs(s.header(), &[&p3, &p3, &p4]).unwrap(), p34);
        assert_eq!(merge_proofs(s.header(), &[&p34, &p4]).unwrap(), p34);
        // Çelişen ya da başka toplu işin kanıtı birleşmez ya da doğrulanmaz.
        let mut x = p4.clone();
        let k = x.len() - 1;
        x[k] ^= 1;
        let r = merge_proofs(s.header(), &[&p3, &x]);
        assert!(r.is_err() || !b.verify(&pick(&m, &[3, 4]), &r.unwrap()));
        assert!(merge_proofs(&s.header()[1..], &[&p3]).is_err());
        assert!(merge_proofs(s.header(), &[]).is_err());
        assert!(merge_proofs(s.header(), &[&p3[..p3.len() - 1]]).is_err());
        assert!(s.proof_for(&[]).is_err() && s.proof_for(&[4, 3]).is_err() && s.proof_for(&[3, 3]).is_err());
        assert!(s.proof_for(&[1023, 1024]).is_err());
    }

    #[test]
    fn proof_encoding_is_canonical() {
        let mut b: &[u8] = &[0x80, 0x01];
        assert_eq!(get_varint(&mut b), Some(128));
        // En kısa olmayan yazım, yarım sayı, 3 bayttan uzun, boş.
        for bad in [&[0x80, 0x00][..], &[0x80], &[0x80, 0x80, 0x80, 0x01], &[]] {
            let mut b = bad;
            assert!(get_varint(&mut b).is_none(), "{bad:?}");
        }
        let mut b: &[u8] = &[0xff, 0xff, 0x7f];
        assert_eq!(get_varint(&mut b), Some((1 << 21) - 1));
        for v in [0, 1, 127, 128, 16383, 16384, MAX_BATCH] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            let mut b = &out[..];
            assert_eq!((get_varint(&mut b), b.len()), (Some(v), 0));
        }
        // k = 0, k > n, sıra numarası taşması, yarım düğüm.
        assert!(parse_proof(4, &[0]).is_none());
        assert!(parse_proof(4, &[5, 0, 0, 0, 0, 0]).is_none());
        assert!(parse_proof(4, &[2, 3, 0]).is_none());
        assert!(parse_proof(4, &[1, 4]).is_none());
        assert!(parse_proof(4, &[1, 3, 9]).is_none());
        assert_eq!(parse_proof(4, &[2, 1, 1]).unwrap().0, [1, 3]);
    }

    #[test]
    fn wrong_message_position_proof_key_or_context_is_refused() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let m = msgs(6);
        let s = sign(&sk, &refs(&m), b"ctx").unwrap();
        let header = s.header().to_vec();
        let proofs: Vec<Vec<u8>> = (0..6).map(|i| s.proof(i).unwrap()).collect();
        let b = VerifiedBatch::open(&vk, b"ctx", &header, &[&m[0]], &proofs[0]).unwrap();
        assert!(!b.verify(&[b"mesaj 9"], &proofs[0]));
        assert!(!b.verify(&[&m[1]], &proofs[0]));
        assert!(!b.verify(&[], &proofs[0]) && !b.verify(&[&m[0], &m[0]], &proofs[0]));
        // Sıra numarası değiştirilmiş kanıt.
        for i in 0..6u8 {
            let mut p = proofs[0].clone();
            p[1] = i;
            assert_eq!(b.verify(&[&m[0]], &p), i == 0);
        }
        // Her bayt, kısaltma ve uzatma.
        for k in 0..proofs[3].len() {
            let mut p = proofs[3].clone();
            p[k] ^= 1;
            assert!(!b.verify(&[&m[3]], &p));
        }
        let p3 = &proofs[3];
        for p in [&p3[..p3.len() - 1], &p3[..p3.len() - NODE_LEN], &p3[..1], &[][..]] {
            assert!(!b.verify(&[&m[3]], p));
        }
        assert!(!b.verify(&[&m[3]], &[&p3[..], &[0u8; NODE_LEN]].concat()));
        // Başlık: başka anahtar, başka bağlam, bozulmuş her bölüm, yanlış boy.
        let other = HybridSigningKey::generate().unwrap().verifying_key();
        assert!(!verify(&other, &m[0], b"ctx", &header, &proofs[0]));
        assert!(!verify(&vk, &m[0], b"ctY", &header, &proofs[0]));
        for k in [0, 1, 4, 5, 36, 37, 100, HEADER_LEN - 1] {
            let mut h = header.clone();
            h[k] ^= 1;
            assert!(!verify(&vk, &m[0], b"ctx", &h, &proofs[0]), "byte {k}");
        }
        assert!(!verify(&vk, &m[0], b"ctx", &header[..HEADER_LEN - 1], &proofs[0]));
        assert!(!verify(&vk, &m[0], b"ctx", &[&header[..], &[0]].concat(), &proofs[0]));
        // Sürüm baytı doğru ama başlık kısa: imza bölümüne varmadan reddedilir.
        assert!(!verify(&vk, &m[0], b"ctx", &header[..50], &proofs[0]));
    }

    /// Başlıktaki imza ile sıradan imza birbirinin yerine geçmez (ayrı suite).
    #[test]
    fn root_signature_and_ordinary_signature_are_not_interchangeable() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let s = sign(&sk, &[b"a"], b"").unwrap();
        let root = leaf(&s.salt, 0, b"a");
        let msg = root_message(&s.salt, 1, &root);
        assert!(!vk.verify(&msg, b"", &s.header()[5 + SALT_LEN..]));
        let forged = [&msg[..5 + SALT_LEN], &sk.sign(&msg, b"").unwrap()].concat();
        assert!(VerifiedBatch::open_all(&vk, b"", &forged, &[b"a"]).is_none());
        assert!(VerifiedBatch::open_all(&vk, b"", s.header(), &[b"a"]).is_some());
        assert!(!crate::hybrid::SUITE.starts_with(ROOT_SUITE) && !ROOT_SUITE.starts_with(crate::hybrid::SUITE));
    }

    /// İmzacının kendi yazdığı (geçerli imzalı) ama kurala aykırı başlıklar da reddedilir:
    /// sürüm 1 değil, mesaj sayısı 0 ya da 2^20'den çok.
    #[test]
    fn validly_signed_but_malformed_headers_are_refused() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let salt = [1; SALT_LEN];
        let root = leaf(&salt, 0, b"m");
        let header = |version: u8, n: u32| {
            let mut msg = [&[version][..], &n.to_be_bytes(), &salt, &root].concat();
            msg[0] = version;
            let sig = sk.sign_suite(ROOT_SUITE, &msg, b"").unwrap();
            [&msg[..5 + SALT_LEN], &sig].concat()
        };
        assert!(VerifiedBatch::open_all(&vk, b"", &header(1, 1), &[b"m"]).is_some());
        for (v, n) in [(2, 1), (0, 1), (1, 0), (1, MAX_BATCH as u32 + 1), (1, u32::MAX)] {
            assert!(parse_header(&header(v, n)).is_none(), "v={v} n={n}");
        }
        assert!(parse_header(&header(1, MAX_BATCH as u32)).is_some());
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
        assert!(merge_proofs(h1, &[&p1, &p2]).is_err());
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
        let leaves: Vec<Node> = (0..3).map(|i| leaf(&salt, i, &[i as u8])).collect();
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
        let s = SignedBatch { salt, tree, header: Vec::new() };
        assert_eq!(s.proof(2).unwrap(), [&[1u8, 2][..], &n01].concat());
        assert_eq!(s.proof_for(&[0, 2]).unwrap(), [&[2u8, 0, 1][..], &leaves[1]].concat());
        assert_eq!(root_from_proof(&salt, 3, &[&[2]], &s.proof(2).unwrap()), Some(root));
    }
}
