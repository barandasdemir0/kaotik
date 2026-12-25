//! C arayüzünün işletim sistemi istemeyen yarısı: tampon kuralı ve şifreleme / imza işlevleri.
//! `ffi` (masaüstü, telefon) ile `embedded/` (çipler) aynı dosyayı derler.
// Safety: bkz. `ffi`.
#![allow(clippy::missing_safety_doc)]

use crate::hashsig::{SlhSigningKey, SlhVerifyingKey};
use crate::hybrid::{self, HybridKemPublicKey, HybridKemSecretKey, HybridSigningKey, HybridVerifyingKey};
use crate::prelude::*;
use core::{ptr, slice};
use zeroize::Zeroizing;

pub const KAOTIK_OK: i32 = 0;
pub const KAOTIK_ERR_ARG: i32 = 1;
pub const KAOTIK_ERR_CRYPTO: i32 = 2;
pub const KAOTIK_ERR_PANIC: i32 = 3;

/// Kütüphanenin ayırdığı bayt tamponu.
#[repr(C)]
pub struct KaotikBuf {
    pub ptr: *mut u8,
    pub len: usize,
}

pub(crate) unsafe fn input<'a>(p: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(KAOTIK_ERR_ARG);
    }
    Ok(slice::from_raw_parts(p, len))
}

pub(crate) unsafe fn key32(p: *const u8, len: usize) -> Result<Zeroizing<[u8; 32]>, i32> {
    input(p, len)?.try_into().map(Zeroizing::new).map_err(|_| KAOTIK_ERR_ARG)
}

pub(crate) fn crypto<T>(r: crate::Result<T>) -> Result<T, i32> {
    r.map_err(|_| KAOTIK_ERR_CRYPTO)
}

pub(crate) unsafe fn emit(out: *mut KaotikBuf, mut data: Vec<u8>) {
    // `into_boxed_slice` kapasite > uzunluk ise yeniden ayırır ve eski tamponu SIFIRLAMADAN
    // serbest bırakır (düz metin/anahtar heap'te kalır). Önce tam boyutlu kopya al, eskisini sil.
    let boxed: Box<[u8]> = if data.capacity() == data.len() {
        data.into_boxed_slice()
    } else {
        let exact: Box<[u8]> = data.as_slice().into();
        let cap = data.capacity();
        data.resize(cap, 0);
        crate::crypto::secure_zero(&mut data);
        exact
    };
    let len = boxed.len();
    (*out).ptr = Box::into_raw(boxed) as *mut u8;
    (*out).len = len;
}

/// Tüm giriş noktalarının gövdesi: panik C'ye taşmaz, hata kodu döner.
pub(crate) fn guard(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    catch(f).unwrap_or(Err(KAOTIK_ERR_PANIC)).unwrap_or_else(|code| code)
}

/// Doğrulama sonucu: yalnızca kesin geçerlide 1. Hatalı argüman ve panik de 0'dır: sonucu
/// `if (kaotik_verify(...))` diye sınayan C kodu bir hata kodunu "geçerli" sanamaz.
pub(crate) fn verdict(f: impl FnOnce() -> Result<bool, i32>) -> i32 {
    matches!(catch(f), Some(Ok(true))) as i32
}

/// `f`'nin ürettiği tamponları `outs`'a verir. Çıktılar önce boşaltılır: hata durumunda hepsi
/// `{NULL, 0}` kalır.
pub(crate) unsafe fn produce<const N: usize>(outs: [*mut KaotikBuf; N], f: impl FnOnce() -> Result<[Vec<u8>; N], i32>) -> i32 {
    guard(|| {
        // Kısa devre yok: biri NULL olsa da diğerleri boşaltılır (çağıran çöp göstericiyi bırakmasın).
        // Aynı tampon iki kez verilirse ilk çıktı (gizli anahtar olabilir) silinmeden kaybolurdu.
        let same = outs.iter().enumerate().any(|(i, o)| outs[..i].contains(o));
        if !outs.iter().fold(true, |ok, &o| reset(o) & ok) || same {
            return Err(KAOTIK_ERR_ARG);
        }
        for (out, data) in outs.into_iter().zip(f()?) {
            emit(out, data);
        }
        Ok(KAOTIK_OK)
    })
}

pub(crate) unsafe fn reset(out: *mut KaotikBuf) -> bool {
    if out.is_null() {
        return false;
    }
    (*out).ptr = ptr::null_mut();
    (*out).len = 0;
    true
}

/// `KaotikBuf` içeriğini sıfırlar ve serbest bırakır. NULL veya boş tampon güvenlidir.
#[no_mangle]
pub unsafe extern "C" fn kaotik_buf_free(buf: *mut KaotikBuf) {
    if buf.is_null() || (*buf).ptr.is_null() {
        return;
    }
    let mut b = Box::from_raw(ptr::slice_from_raw_parts_mut((*buf).ptr, (*buf).len));
    crate::crypto::secure_zero(&mut b);
    drop(b);
    (*buf).ptr = ptr::null_mut();
    (*buf).len = 0;
}

// --- Simetrik ------------------------------------------------------------------

/// 32 baytlık rastgele anahtar üretir.
#[no_mangle]
pub unsafe extern "C" fn kaotik_generate_key(out: *mut KaotikBuf) -> i32 {
    produce([out], || Ok([crypto(hybrid::generate_key())?.to_vec()]))
}

/// XChaCha20-Poly1305 ile şifreler (anahtar tam 32 bayt).
#[no_mangle]
pub unsafe extern "C" fn kaotik_seal(
    key: *const u8, key_len: usize,
    msg: *const u8, msg_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let k = key32(key, key_len)?;
        Ok([crypto(hybrid::seal(&k, input(msg, msg_len)?, input(aad, aad_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_open(
    key: *const u8, key_len: usize,
    sealed: *const u8, sealed_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let k = key32(key, key_len)?;
        Ok([crypto(hybrid::open(&k, input(sealed, sealed_len)?, input(aad, aad_len)?))?.to_vec()])
    })
}

// --- Hibrit KEM / açık anahtarla şifreleme --------------------------------------

#[no_mangle]
pub unsafe extern "C" fn kaotik_kem_keypair(secret_out: *mut KaotikBuf, public_out: *mut KaotikBuf) -> i32 {
    produce([public_out, secret_out], || {
        let sk = crypto(HybridKemSecretKey::generate())?;
        Ok([sk.public_key().to_bytes(), sk.to_bytes().to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_kem_encapsulate(
    public_key: *const u8, public_len: usize,
    ciphertext_out: *mut KaotikBuf,
    shared_out: *mut KaotikBuf,
) -> i32 {
    produce([ciphertext_out, shared_out], || {
        let pk = crypto(HybridKemPublicKey::from_bytes(input(public_key, public_len)?))?;
        let (ct, ss) = crypto(pk.encapsulate())?;
        Ok([ct, ss.to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_kem_decapsulate(
    secret_key: *const u8, secret_len: usize,
    ciphertext: *const u8, ciphertext_len: usize,
    shared_out: *mut KaotikBuf,
) -> i32 {
    produce([shared_out], || {
        let sk = crypto(HybridKemSecretKey::from_bytes(input(secret_key, secret_len)?))?;
        Ok([crypto(sk.decapsulate(input(ciphertext, ciphertext_len)?))?.to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_seal_to(
    public_key: *const u8, public_len: usize,
    msg: *const u8, msg_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let pk = crypto(HybridKemPublicKey::from_bytes(input(public_key, public_len)?))?;
        Ok([crypto(hybrid::seal_to(&pk, input(msg, msg_len)?, input(aad, aad_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_open_from(
    secret_key: *const u8, secret_len: usize,
    sealed: *const u8, sealed_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let sk = crypto(HybridKemSecretKey::from_bytes(input(secret_key, secret_len)?))?;
        Ok([crypto(hybrid::open_from(&sk, input(sealed, sealed_len)?, input(aad, aad_len)?))?.to_vec()])
    })
}

// --- Hibrit imza ----------------------------------------------------------------

/// Kullanıcının imza bağlamı. Kütüphanenin kendi bağlamları (ratchet ön anahtarı, dosya imzası …)
/// dışarıdan imzalatılamaz.
unsafe fn sign_ctx<'a>(p: *const u8, len: usize) -> Result<&'a [u8], i32> {
    input(p, len).and_then(|c| if hybrid::is_internal_context(c) { Err(KAOTIK_ERR_ARG) } else { Ok(c) })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_sign_keypair(secret_out: *mut KaotikBuf, public_out: *mut KaotikBuf) -> i32 {
    produce([public_out, secret_out], || {
        let sk = crypto(HybridSigningKey::generate())?;
        Ok([sk.verifying_key().to_bytes(), sk.to_bytes().to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_sign(
    secret_key: *const u8, secret_len: usize,
    msg: *const u8, msg_len: usize,
    ctx: *const u8, ctx_len: usize,
    sig_out: *mut KaotikBuf,
) -> i32 {
    produce([sig_out], || {
        let ctx = sign_ctx(ctx, ctx_len)?;
        let sk = crypto(HybridSigningKey::from_bytes(input(secret_key, secret_len)?))?;
        Ok([crypto(sk.sign(input(msg, msg_len)?, ctx))?])
    })
}

/// 1 = imza geçerli (Ed25519 **ve** ML-DSA-87), 0 = geçersiz.
#[no_mangle]
pub unsafe extern "C" fn kaotik_verify(
    public_key: *const u8, public_len: usize,
    msg: *const u8, msg_len: usize,
    ctx: *const u8, ctx_len: usize,
    sig: *const u8, sig_len: usize,
) -> i32 {
    verdict(|| {
        let vk = crypto(HybridVerifyingKey::from_bytes(input(public_key, public_len)?))?;
        Ok(vk.verify(input(msg, msg_len)?, input(ctx, ctx_len)?, input(sig, sig_len)?))
    })
}

// --- Toplu imza (bir hibrit imza, mesaj başına Merkle kanıtı) --------------------

/// C'nin (gösterici, uzunluk) dizileri: `count` tane girdi.
unsafe fn inputs<'a>(ptrs: *const *const u8, lens: *const usize, count: usize) -> Result<Vec<&'a [u8]>, i32> {
    if count == 0 || count > crate::batchsig::MAX_BATCH || ptrs.is_null() || lens.is_null() {
        return Err(KAOTIK_ERR_ARG);
    }
    let (p, l) = (slice::from_raw_parts(ptrs, count), slice::from_raw_parts(lens, count));
    p.iter().zip(l).map(|(&p, &l)| input(p, l)).collect()
}

/// `count` mesajı tek imzayla imzalar. `header_out`: ortak başlık. `proofs_out`: mesajların sırasıyla
/// kanıtları, her biri 4 baytlık büyük sonlu uzunluk ve kanıtın kendisi.
#[no_mangle]
pub unsafe extern "C" fn kaotik_batch_sign(
    secret_key: *const u8, secret_len: usize,
    msgs: *const *const u8, msg_lens: *const usize, count: usize,
    ctx: *const u8, ctx_len: usize,
    header_out: *mut KaotikBuf, proofs_out: *mut KaotikBuf,
) -> i32 {
    produce([header_out, proofs_out], || {
        let ctx = sign_ctx(ctx, ctx_len)?;
        let sk = crypto(HybridSigningKey::from_bytes(input(secret_key, secret_len)?))?;
        let batch = crypto(crate::batchsig::sign(&sk, &inputs(msgs, msg_lens, count)?, ctx))?;
        let mut proofs = Vec::new();
        for i in 0..count {
            let p = crypto(batch.proof(i))?;
            proofs.extend_from_slice(&(p.len() as u32).to_be_bytes());
            proofs.extend_from_slice(&p);
        }
        Ok([batch.header().to_vec(), proofs])
    })
}

/// 1 = mesaj bu başlığın toplu işinde, bu kanıtla imzalanmış; 0 = değil.
#[no_mangle]
pub unsafe extern "C" fn kaotik_batch_verify(
    public_key: *const u8, public_len: usize,
    msg: *const u8, msg_len: usize,
    ctx: *const u8, ctx_len: usize,
    header: *const u8, header_len: usize,
    proof: *const u8, proof_len: usize,
) -> i32 {
    verdict(|| {
        let vk = crypto(HybridVerifyingKey::from_bytes(input(public_key, public_len)?))?;
        let (m, c) = (input(msg, msg_len)?, input(ctx, ctx_len)?);
        Ok(crate::batchsig::verify(&vk, m, c, input(header, header_len)?, input(proof, proof_len)?))
    })
}

/// Birkaç mesajı tek kanıtla (`kaotik_batch_merge`), ya da `proof_len` 0 ise toplu işin **bütün**
/// mesajlarını imzalandıkları sırayla kanıtsız doğrular. 1 = geçerli, 0 = değil.
#[no_mangle]
pub unsafe extern "C" fn kaotik_batch_verify_many(
    public_key: *const u8, public_len: usize,
    msgs: *const *const u8, msg_lens: *const usize, count: usize,
    ctx: *const u8, ctx_len: usize,
    header: *const u8, header_len: usize,
    proof: *const u8, proof_len: usize,
) -> i32 {
    use crate::batchsig::VerifiedBatch;
    verdict(|| {
        let vk = crypto(HybridVerifyingKey::from_bytes(input(public_key, public_len)?))?;
        let (m, c, h) = (inputs(msgs, msg_lens, count)?, input(ctx, ctx_len)?, input(header, header_len)?);
        Ok(if proof_len == 0 {
            VerifiedBatch::open_all(&vk, c, h, &m).is_some()
        } else {
            VerifiedBatch::open(&vk, c, h, &m, input(proof, proof_len)?).is_some()
        })
    })
}

/// Aynı toplu işin kanıtlarını tek kanıtta birleştirir: ortak kardeş düğümler bir kez yazılır.
#[no_mangle]
pub unsafe extern "C" fn kaotik_batch_merge(
    header: *const u8, header_len: usize,
    proofs: *const *const u8, proof_lens: *const usize, count: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let list = inputs(proofs, proof_lens, count)?;
        Ok([crate::batchsig::merge_proofs(input(header, header_len)?, &list).map_err(|_| KAOTIK_ERR_ARG)?])
    })
}

// --- SLH-DSA (yalnızca hash tabanlı imza) ---------------------------------------

#[no_mangle]
pub unsafe extern "C" fn kaotik_slh_keypair(secret_out: *mut KaotikBuf, public_out: *mut KaotikBuf) -> i32 {
    produce([public_out, secret_out], || {
        let sk = crypto(SlhSigningKey::generate())?;
        Ok([sk.verifying_key().to_bytes(), sk.to_bytes().to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_slh_sign(
    secret_key: *const u8, secret_len: usize,
    msg: *const u8, msg_len: usize,
    ctx: *const u8, ctx_len: usize,
    sig_out: *mut KaotikBuf,
) -> i32 {
    produce([sig_out], || {
        let ctx = sign_ctx(ctx, ctx_len)?;
        let sk = crypto(SlhSigningKey::from_bytes(input(secret_key, secret_len)?))?;
        Ok([crypto(sk.sign(input(msg, msg_len)?, ctx))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_slh_verify(
    public_key: *const u8, public_len: usize,
    msg: *const u8, msg_len: usize,
    ctx: *const u8, ctx_len: usize,
    sig: *const u8, sig_len: usize,
) -> i32 {
    verdict(|| {
        let vk = crypto(SlhVerifyingKey::from_bytes(input(public_key, public_len)?))?;
        Ok(vk.verify(input(msg, msg_len)?, input(ctx, ctx_len)?, input(sig, sig_len)?))
    })
}
