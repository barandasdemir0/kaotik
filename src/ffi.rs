//! C ABI: `cargo build --release --features ffi` → `libkaotik.so` / `kaotik.dll` / `libkaotik.dylib`
//! ve statik `libkaotik.a`. Başlık dosyası: `include/kaotik.h`.
//!
//! Bellek kuralı: çıktı tamponlarını **kütüphane ayırır** (`KaotikBuf`), çağıran taraf işi bitince
//! `kaotik_buf_free` ile serbest bırakır (içerik önce sıfırlanır). Böylece tampon taşması olamaz.
//!
//! Dönüş kodları: `KAOTIK_OK` (0), `KAOTIK_ERR_ARG` (1), `KAOTIK_ERR_CRYPTO` (2), `KAOTIK_ERR_PANIC` (3).
//! `kaotik_verify`, `kaotik_slh_verify` ve `kaotik_verify_password` yalnızca 1 = geçerli, 0 = geçersiz
//! döndürür. `kaotik_verify_file` bunlardan değildir: dosya biçimini denetler, olağan kodları verir
//! (içeriği yalnızca çözme doğrular).
#![cfg(feature = "ffi")]
// Safety (tüm `unsafe extern "C"` fonksiyonlar için): işaretçiler NULL olabilir (len=0 ise) ya da
// `len` bayt okunabilir belleği göstermelidir; `KaotikBuf*` çıktılar yazılabilir olmalıdır.
#![allow(clippy::missing_safety_doc)]

use crate::hybrid::{self, HybridKemPublicKey, HybridKemSecretKey, HybridSigningKey, HybridVerifyingKey};
use crate::group::{GroupReceiver, GroupSender};
use crate::hashsig::{SlhSigningKey, SlhVerifyingKey};
use crate::ratchet::{PrekeyBundle, Session};
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::{ptr, slice};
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

unsafe fn input<'a>(p: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return Err(KAOTIK_ERR_ARG);
    }
    Ok(slice::from_raw_parts(p, len))
}

unsafe fn input_str<'a>(p: *const u8, len: usize) -> Result<&'a str, i32> {
    std::str::from_utf8(input(p, len)?).map_err(|_| KAOTIK_ERR_ARG)
}

unsafe fn key32(p: *const u8, len: usize) -> Result<Zeroizing<[u8; 32]>, i32> {
    input(p, len)?.try_into().map(Zeroizing::new).map_err(|_| KAOTIK_ERR_ARG)
}

fn crypto<T>(r: crate::Result<T>) -> Result<T, i32> {
    r.map_err(|_| KAOTIK_ERR_CRYPTO)
}

unsafe fn emit(out: *mut KaotikBuf, mut data: Vec<u8>) {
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
fn guard(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(KAOTIK_ERR_PANIC)).unwrap_or_else(|code| code)
}

/// Doğrulama sonucu: yalnızca kesin geçerlide 1. Hatalı argüman ve panik de 0'dır: sonucu
/// `if (kaotik_verify(...))` diye sınayan C kodu bir hata kodunu "geçerli" sanamaz.
fn verdict(f: impl FnOnce() -> Result<bool, i32>) -> i32 {
    matches!(catch_unwind(AssertUnwindSafe(f)), Ok(Ok(true))) as i32
}

/// `f`'nin ürettiği tamponları `outs`'a verir. Çıktılar önce boşaltılır: hata durumunda hepsi
/// `{NULL, 0}` kalır.
unsafe fn produce<const N: usize>(outs: [*mut KaotikBuf; N], f: impl FnOnce() -> Result<[Vec<u8>; N], i32>) -> i32 {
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

/// `f`'nin ürettiği nesneyi opak tutamaç olarak `out`'a verir; hata durumunda `*out` NULL kalır.
unsafe fn make_handle<T>(out: *mut *mut T, f: impl FnOnce() -> Result<T, i32>) -> i32 {
    guard(|| {
        if out.is_null() {
            return Err(KAOTIK_ERR_ARG);
        }
        *out = ptr::null_mut();
        *out = Box::into_raw(Box::new(f()?));
        Ok(KAOTIK_OK)
    })
}

/// `f`'nin kurduğu oturumu ve yanındaki tamponu verir; hata durumunda ikisi de boş kalır.
unsafe fn make_session(
    session_out: *mut *mut KaotikSession,
    buf_out: *mut KaotikBuf,
    f: impl FnOnce() -> Result<(Session, Vec<u8>), i32>,
) -> i32 {
    let ready = reset(buf_out);
    let mut data = Vec::new();
    let code = make_handle(session_out, || {
        if !ready {
            return Err(KAOTIK_ERR_ARG);
        }
        let (s, d) = f()?;
        data = d;
        Ok(KaotikSession(s))
    });
    if code == KAOTIK_OK {
        emit(buf_out, data);
    }
    code
}

unsafe fn free_handle<T>(handle: *mut T) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

unsafe fn reset(out: *mut KaotikBuf) -> bool {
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

// --- Parola tabanlı dosya/veri şifreleme (AES-256-GCM + Argon2id) -------------

#[no_mangle]
pub unsafe extern "C" fn kaotik_encrypt_aes(
    plain: *const u8, plain_len: usize,
    password: *const u8, password_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let pw = input_str(password, password_len)?;
        let mut cipher = Vec::new();
        crypto(crate::encrypt_aes(Cursor::new(input(plain, plain_len)?), &mut cipher, pw))?;
        Ok([cipher])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_decrypt_aes(
    cipher: *const u8, cipher_len: usize,
    password: *const u8, password_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let pw = input_str(password, password_len)?;
        // Hata durumunda o ana dek çözülen düz metin silinir.
        let cipher = input(cipher, cipher_len)?;
        // Düz metin şifreliden kısadır: tampon hiç büyümez, büyürken kopya bırakmaz.
        let mut plain = Zeroizing::new(Vec::with_capacity(cipher.len()));
        crypto(crate::decrypt_aes(Cursor::new(cipher), &mut *plain, pw))?;
        Ok([std::mem::take(&mut *plain)])
    })
}

/// Kaotik formatı mı? 0 = evet, 2 = hayır.
#[no_mangle]
pub unsafe extern "C" fn kaotik_verify_file(data: *const u8, data_len: usize) -> i32 {
    guard(|| crypto(crate::verify_file(Cursor::new(input(data, data_len)?))).map(|()| KAOTIK_OK))
}

// --- Parola hash ----------------------------------------------------------------

/// Argon2id PHC dizesi (NUL sonlandırmasız UTF-8) üretir.
#[no_mangle]
pub unsafe extern "C" fn kaotik_hash_password(
    password: *const u8, password_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || Ok([crypto(crate::passhash::hash_password(input_str(password, password_len)?))?.into_bytes()]))
}

/// 1 = parola doğru, 0 = yanlış/geçersiz.
#[no_mangle]
pub unsafe extern "C" fn kaotik_verify_password(
    password: *const u8, password_len: usize,
    phc: *const u8, phc_len: usize,
) -> i32 {
    verdict(|| Ok(crate::passhash::verify_password(input_str(password, password_len)?, input_str(phc, phc_len)?)))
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

// --- Double Ratchet oturumu (opak tutamaç) ---------------------------------------

/// Opak oturum tutamacı; `kaotik_session_free` ile serbest bırakılır.
pub struct KaotikSession(Session);

/// İmzalı ön anahtar paketi: `bundle_out` sunucuya yayınlanır, `prekey_secret_out` cihazda saklanır.
#[no_mangle]
pub unsafe extern "C" fn kaotik_prekey_bundle(
    identity_secret: *const u8, identity_len: usize,
    bundle_out: *mut KaotikBuf,
    prekey_secret_out: *mut KaotikBuf,
) -> i32 {
    produce([bundle_out, prekey_secret_out], || {
        let id = crypto(HybridSigningKey::from_bytes(input(identity_secret, identity_len)?))?;
        let (bundle, sk) = crypto(PrekeyBundle::new(&id))?;
        Ok([bundle.to_bytes(), sk.to_bytes().to_vec()])
    })
}

/// Paketin sahibinin hibrit doğrulama anahtarı (`kaotik_sign_keypair`'in `public_out` biçimi).
/// `kaotik_session_initiate` paketin **kendi içindeki** kimlikle imzalandığını denetler, kime ait
/// olduğunu değil: başlatmadan önce bunu kişi rehberindeki anahtarla karşılaştırın; yoksa paketi
/// veren sunucu araya girebilir.
#[no_mangle]
pub unsafe extern "C" fn kaotik_prekey_bundle_identity(
    bundle: *const u8, bundle_len: usize,
    identity_out: *mut KaotikBuf,
) -> i32 {
    produce([identity_out], || {
        let b = crypto(PrekeyBundle::from_bytes(input(bundle, bundle_len)?))?;
        if !b.verify() {
            return Err(KAOTIK_ERR_CRYPTO);
        }
        Ok([b.identity.to_bytes()])
    })
}

/// Paketin sahibini önce [`kaotik_prekey_bundle_identity`] ile rehberle karşılaştırın.
#[no_mangle]
pub unsafe extern "C" fn kaotik_session_initiate(
    identity_secret: *const u8, identity_len: usize,
    bundle: *const u8, bundle_len: usize,
    session_out: *mut *mut KaotikSession,
    init_out: *mut KaotikBuf,
) -> i32 {
    make_session(session_out, init_out, || {
        let id = crypto(HybridSigningKey::from_bytes(input(identity_secret, identity_len)?))?;
        let b = crypto(PrekeyBundle::from_bytes(input(bundle, bundle_len)?))?;
        crypto(Session::initiate(&id, &b))
    })
}

/// `peer_identity_out`: başlatanın hibrit doğrulama anahtarı — uygulama bunu kişi rehberiyle karşılaştırmalı.
#[no_mangle]
pub unsafe extern "C" fn kaotik_session_respond(
    identity_secret: *const u8, identity_len: usize,
    prekey_secret: *const u8, prekey_len: usize,
    init: *const u8, init_len: usize,
    session_out: *mut *mut KaotikSession,
    peer_identity_out: *mut KaotikBuf,
) -> i32 {
    make_session(session_out, peer_identity_out, || {
        let id = crypto(HybridSigningKey::from_bytes(input(identity_secret, identity_len)?))?;
        let pk = crypto(HybridKemSecretKey::from_bytes(input(prekey_secret, prekey_len)?))?;
        let (s, peer) = crypto(Session::respond(&id, &pk, input(init, init_len)?))?;
        Ok((s, peer.to_bytes()))
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_session_encrypt(
    session: *mut KaotikSession,
    msg: *const u8, msg_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let s = session.as_mut().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(s.0.encrypt(input(msg, msg_len)?, input(aad, aad_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_session_decrypt(
    session: *mut KaotikSession,
    msg: *const u8, msg_len: usize,
    aad: *const u8, aad_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let s = session.as_mut().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(s.0.decrypt(input(msg, msg_len)?, input(aad, aad_len)?))?.to_vec()])
    })
}

/// Oturumu 32 baytlık depolama anahtarıyla şifreli dışa aktarır (her mesajdan sonra kaydedin).
#[no_mangle]
pub unsafe extern "C" fn kaotik_session_export(
    session: *const KaotikSession,
    storage_key: *const u8, key_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let h = session.as_ref().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(h.0.export(&*key32(storage_key, key_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_session_import(
    storage_key: *const u8, key_len: usize,
    blob: *const u8, blob_len: usize,
    session_out: *mut *mut KaotikSession,
) -> i32 {
    make_handle(session_out, || {
        let k = key32(storage_key, key_len)?;
        crypto(Session::import(&k, input(blob, blob_len)?)).map(KaotikSession)
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_session_free(session: *mut KaotikSession) {
    free_handle(session)
}

// --- Grup sohbeti (Sender Keys) ---------------------------------------------------

pub struct KaotikGroupSender(GroupSender);
pub struct KaotikGroupReceiver(GroupReceiver);

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_sender_new(
    group_id: *const u8, group_id_len: usize,
    sender_out: *mut *mut KaotikGroupSender,
) -> i32 {
    make_handle(sender_out, || crypto(GroupSender::new(input(group_id, group_id_len)?)).map(KaotikGroupSender))
}

/// Gizli dağıtım mesajı — her üyeye birebir ratchet oturumuyla şifreleyerek gönderin.
#[no_mangle]
pub unsafe extern "C" fn kaotik_group_sender_distribution(sender: *const KaotikGroupSender, out: *mut KaotikBuf) -> i32 {
    produce([out], || {
        let s = sender.as_ref().ok_or(KAOTIK_ERR_ARG)?;
        Ok([s.0.distribution().to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_encrypt(
    sender: *mut KaotikGroupSender,
    msg: *const u8, msg_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let s = sender.as_mut().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(s.0.encrypt(input(msg, msg_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_sender_export(
    sender: *const KaotikGroupSender,
    storage_key: *const u8, key_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let h = sender.as_ref().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(h.0.export(&*key32(storage_key, key_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_sender_import(
    storage_key: *const u8, key_len: usize,
    blob: *const u8, blob_len: usize,
    sender_out: *mut *mut KaotikGroupSender,
) -> i32 {
    make_handle(sender_out, || {
        let k = key32(storage_key, key_len)?;
        crypto(GroupSender::import(&k, input(blob, blob_len)?)).map(KaotikGroupSender)
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_sender_free(sender: *mut KaotikGroupSender) {
    free_handle(sender)
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_receiver_new(
    distribution: *const u8, distribution_len: usize,
    receiver_out: *mut *mut KaotikGroupReceiver,
) -> i32 {
    make_handle(receiver_out, || {
        let d = input(distribution, distribution_len)?;
        crypto(GroupReceiver::from_distribution(d)).map(KaotikGroupReceiver)
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_decrypt(
    receiver: *mut KaotikGroupReceiver,
    msg: *const u8, msg_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let r = receiver.as_mut().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(r.0.decrypt(input(msg, msg_len)?))?.to_vec()])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_receiver_export(
    receiver: *const KaotikGroupReceiver,
    storage_key: *const u8, key_len: usize,
    out: *mut KaotikBuf,
) -> i32 {
    produce([out], || {
        let h = receiver.as_ref().ok_or(KAOTIK_ERR_ARG)?;
        Ok([crypto(h.0.export(&*key32(storage_key, key_len)?))?])
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_receiver_import(
    storage_key: *const u8, key_len: usize,
    blob: *const u8, blob_len: usize,
    receiver_out: *mut *mut KaotikGroupReceiver,
) -> i32 {
    make_handle(receiver_out, || {
        let k = key32(storage_key, key_len)?;
        crypto(GroupReceiver::import(&k, input(blob, blob_len)?)).map(KaotikGroupReceiver)
    })
}

#[no_mangle]
pub unsafe extern "C" fn kaotik_group_receiver_free(receiver: *mut KaotikGroupReceiver) {
    free_handle(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> KaotikBuf {
        KaotikBuf { ptr: ptr::null_mut(), len: 0 }
    }

    unsafe fn bytes(b: &KaotikBuf) -> Vec<u8> {
        slice::from_raw_parts(b.ptr, b.len).to_vec()
    }

    #[test]
    fn ffi_seal_to_and_sign_roundtrip() {
        unsafe {
            let (mut sk, mut pk, mut ct, mut pt) = (empty(), empty(), empty(), empty());
            assert_eq!(kaotik_kem_keypair(&mut sk, &mut pk), KAOTIK_OK);
            let msg = b"selam";
            assert_eq!(kaotik_seal_to(pk.ptr, pk.len, msg.as_ptr(), msg.len(), ptr::null(), 0, &mut ct), KAOTIK_OK);
            assert_eq!(kaotik_open_from(sk.ptr, sk.len, ct.ptr, ct.len, ptr::null(), 0, &mut pt), KAOTIK_OK);
            assert_eq!(bytes(&pt), msg);
            kaotik_buf_free(&mut pt); // çağrı, dolu tamponu boşaltmadan üzerine yazar
            // Kısa anahtar → argüman hatası, taşma yok
            assert_eq!(kaotik_seal(msg.as_ptr(), 5, msg.as_ptr(), 5, ptr::null(), 0, &mut pt), KAOTIK_ERR_ARG);
            for b in [&mut sk, &mut pk, &mut ct, &mut pt] {
                kaotik_buf_free(b);
            }

            let (mut ssk, mut spk, mut sig) = (empty(), empty(), empty());
            assert_eq!(kaotik_sign_keypair(&mut ssk, &mut spk), KAOTIK_OK);
            assert_eq!(kaotik_sign(ssk.ptr, ssk.len, msg.as_ptr(), msg.len(), ptr::null(), 0, &mut sig), KAOTIK_OK);
            assert_eq!(kaotik_verify(spk.ptr, spk.len, msg.as_ptr(), msg.len(), ptr::null(), 0, sig.ptr, sig.len), 1);
            assert_eq!(kaotik_verify(spk.ptr, spk.len, msg.as_ptr(), 4, ptr::null(), 0, sig.ptr, sig.len), 0);
            for b in [&mut ssk, &mut spk, &mut sig] {
                kaotik_buf_free(b);
            }
        }
    }

    #[test]
    fn ffi_group() {
        unsafe {
            let mut snd: *mut KaotikGroupSender = ptr::null_mut();
            assert_eq!(kaotik_group_sender_new(b"g".as_ptr(), 1, &mut snd), KAOTIK_OK);
            let (mut dist, mut ct, mut pt) = (empty(), empty(), empty());
            kaotik_group_sender_distribution(snd, &mut dist);
            let mut rcv: *mut KaotikGroupReceiver = ptr::null_mut();
            assert_eq!(kaotik_group_receiver_new(dist.ptr, dist.len, &mut rcv), KAOTIK_OK);
            assert_eq!(kaotik_group_encrypt(snd, b"hi".as_ptr(), 2, &mut ct), KAOTIK_OK);
            assert_eq!(kaotik_group_decrypt(rcv, ct.ptr, ct.len, &mut pt), KAOTIK_OK);
            assert_eq!(bytes(&pt), b"hi");
            kaotik_group_sender_free(snd);
            kaotik_group_receiver_free(rcv);
            for b in [&mut dist, &mut ct, &mut pt] {
                kaotik_buf_free(b);
            }
        }
    }

    #[test]
    fn ffi_ratchet_session() {
        unsafe {
            let (mut a_id, mut a_pub, mut b_id, mut b_pub) = (empty(), empty(), empty(), empty());
            kaotik_sign_keypair(&mut a_id, &mut a_pub);
            kaotik_sign_keypair(&mut b_id, &mut b_pub);
            let (mut bundle, mut pre) = (empty(), empty());
            assert_eq!(kaotik_prekey_bundle(b_id.ptr, b_id.len, &mut bundle, &mut pre), KAOTIK_OK);
            let (mut a, mut b): (*mut KaotikSession, *mut KaotikSession) = (ptr::null_mut(), ptr::null_mut());
            let (mut init, mut who) = (empty(), empty());
            let owner = |b: &[u8]| call(|[o]| kaotik_prekey_bundle_identity(b.as_ptr(), b.len(), o));
            let mut raw = bytes(&bundle);
            assert_eq!(owner(&raw), (KAOTIK_OK, [bytes(&b_pub)]));
            *raw.last_mut().unwrap() ^= 1;
            assert_eq!(owner(&raw).0, KAOTIK_ERR_CRYPTO);
            assert_eq!(kaotik_session_initiate(a_id.ptr, a_id.len, bundle.ptr, bundle.len, &mut a, &mut init), KAOTIK_OK);
            assert_eq!(kaotik_session_respond(b_id.ptr, b_id.len, pre.ptr, pre.len, init.ptr, init.len, &mut b, &mut who), KAOTIK_OK);
            assert_eq!(bytes(&who), bytes(&a_pub));
            let (mut ct, mut pt) = (empty(), empty());
            assert_eq!(kaotik_session_encrypt(a, b"hey".as_ptr(), 3, ptr::null(), 0, &mut ct), KAOTIK_OK);
            let key = [3u8; 32];
            let mut blob = empty();
            assert_eq!(kaotik_session_export(b, key.as_ptr(), 32, &mut blob), KAOTIK_OK);
            kaotik_session_free(b);
            assert_eq!(kaotik_session_import(key.as_ptr(), 32, blob.ptr, blob.len, &mut b), KAOTIK_OK);
            assert_eq!(kaotik_session_decrypt(b, ct.ptr, ct.len, ptr::null(), 0, &mut pt), KAOTIK_OK);
            assert_eq!(bytes(&pt), b"hey");
            kaotik_session_free(a);
            kaotik_session_free(b);
            for x in [&mut a_id, &mut a_pub, &mut b_id, &mut b_pub, &mut bundle, &mut pre, &mut init, &mut who, &mut ct, &mut pt, &mut blob] {
                kaotik_buf_free(x);
            }
        }
    }

    /// Değer alan çağrıyı yapar; kodu ve çıktıları döndürür, tamponları serbest bırakır. Çıktılar
    /// çöp değerle başlar: her çağrı onları önce sıfırlamalıdır.
    unsafe fn call<const N: usize>(f: impl FnOnce([*mut KaotikBuf; N]) -> i32) -> (i32, [Vec<u8>; N]) {
        let mut outs: [KaotikBuf; N] = std::array::from_fn(|_| KaotikBuf { ptr: ptr::dangling_mut(), len: 77 });
        let base = outs.as_mut_ptr();
        let code = f(std::array::from_fn(|i| base.add(i)));
        let data = std::array::from_fn(|i| {
            let b = &mut *base.add(i);
            assert_eq!(b.ptr.is_null(), code != KAOTIK_OK, "code {code}");
            let v = if b.ptr.is_null() { Vec::new() } else { bytes(b) };
            kaotik_buf_free(b);
            assert!(b.ptr.is_null() && b.len == 0);
            v
        });
        (code, data)
    }

    #[test]
    fn ffi_password_files_and_hashes() {
        unsafe {
            let (pw, msg) = (b"Zor-Parola-91!kestane.Lamba", b"veri");
            let (c, [ct]) = call(|[o]| kaotik_encrypt_aes(msg.as_ptr(), 4, pw.as_ptr(), pw.len(), o));
            assert_eq!((c, kaotik_verify_file(ct.as_ptr(), ct.len())), (KAOTIK_OK, KAOTIK_OK));
            assert_eq!(kaotik_verify_file(msg.as_ptr(), 4), KAOTIK_ERR_CRYPTO);
            assert_eq!(kaotik_verify_file(ptr::null(), 4), KAOTIK_ERR_ARG);
            let dec = |ct: &[u8], pw: &[u8]| call(|[o]| kaotik_decrypt_aes(ct.as_ptr(), ct.len(), pw.as_ptr(), pw.len(), o));
            assert_eq!(dec(&ct, pw), (KAOTIK_OK, [msg.to_vec()]));
            assert_eq!(dec(&ct, b"yanlis parola").0, KAOTIK_ERR_CRYPTO);
            assert_eq!(dec(&ct, &[0xff; 8]).0, KAOTIK_ERR_ARG); // UTF-8 değil
            assert_eq!(call(|[o]| kaotik_encrypt_aes(ptr::null(), 4, pw.as_ptr(), pw.len(), o)).0, KAOTIK_ERR_ARG);

            let (c, [phc]) = call(|[o]| kaotik_hash_password(pw.as_ptr(), pw.len(), o));
            assert!(c == KAOTIK_OK && phc.starts_with(b"$argon2id$"));
            let ver = |p: &[u8], h: &[u8]| kaotik_verify_password(p.as_ptr(), p.len(), h.as_ptr(), h.len());
            assert_eq!((ver(pw, &phc), ver(b"x", &phc), ver(pw, b"x"), ver(&[0xff], &phc)), (1, 0, 0, 0));
        }
    }

    #[test]
    fn ffi_symmetric_and_kem() {
        unsafe {
            let (c, [k]) = call(|[o]| kaotik_generate_key(o));
            assert_eq!((c, k.len()), (KAOTIK_OK, 32));
            let (c, [ct]) = call(|[o]| kaotik_seal(k.as_ptr(), 32, b"abc".as_ptr(), 3, b"ek".as_ptr(), 2, o));
            assert_eq!(c, KAOTIK_OK);
            let open = |aad: &[u8]| call(|[o]| kaotik_open(k.as_ptr(), 32, ct.as_ptr(), ct.len(), aad.as_ptr(), aad.len(), o));
            assert_eq!(open(b"ek"), (KAOTIK_OK, [b"abc".to_vec()]));
            assert_eq!(open(b"eK").0, KAOTIK_ERR_CRYPTO);
            assert_eq!(call(|[o]| kaotik_seal(k.as_ptr(), 32, ptr::null(), 3, ptr::null(), 0, o)).0, KAOTIK_ERR_ARG);
            assert_eq!(kaotik_generate_key(ptr::null_mut()), KAOTIK_ERR_ARG);

            // Çıktı sırası: gizli anahtar ilk parametrededir.
            let (_, [sk, pk]) = call(|[s, p]| kaotik_kem_keypair(s, p));
            assert_eq!((sk.len(), pk.len()), (hybrid::KEM_SECRET_LEN, hybrid::KEM_PUBLIC_LEN));
            let (c, [ct, ss]) = call(|[a, b]| kaotik_kem_encapsulate(pk.as_ptr(), pk.len(), a, b));
            assert_eq!((c, ct.len(), ss.len()), (KAOTIK_OK, hybrid::KEM_CIPHERTEXT_LEN, 32));
            let dec = |n| call(|[o]| kaotik_kem_decapsulate(sk.as_ptr(), n, ct.as_ptr(), ct.len(), o));
            assert_eq!(dec(sk.len()), (KAOTIK_OK, [ss]));
            assert_eq!(dec(sk.len() - 1).0, KAOTIK_ERR_CRYPTO);
        }
    }

    #[test]
    fn ffi_signature_families() {
        unsafe {
            type Pair = unsafe extern "C" fn(*mut KaotikBuf, *mut KaotikBuf) -> i32;
            type Sign = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize, *mut KaotikBuf) -> i32;
            type Verify =
                unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize, *const u8, usize) -> i32;
            let families: [(Pair, Sign, Verify); 2] = [
                (kaotik_sign_keypair, kaotik_sign, kaotik_verify),
                (kaotik_slh_keypair, kaotik_slh_sign, kaotik_slh_verify),
            ];
            for (pair, sign, verify) in families {
                let (c, [sk, pk]) = call(|[s, p]| pair(s, p));
                assert_eq!(c, KAOTIK_OK);
                let (c, [sig]) = call(|[o]| sign(sk.as_ptr(), sk.len(), b"m".as_ptr(), 1, b"c".as_ptr(), 1, o));
                assert_eq!(c, KAOTIK_OK);
                let ok = |pk: &[u8], m: &[u8], ctx: &[u8]| {
                    verify(pk.as_ptr(), pk.len(), m.as_ptr(), m.len(), ctx.as_ptr(), ctx.len(), sig.as_ptr(), sig.len())
                };
                assert_eq!((ok(&pk, b"m", b"c"), ok(&pk, b"n", b"c"), ok(&pk, b"m", b"d")), (1, 0, 0));
                assert_eq!(ok(&pk[1..], b"m", b"c"), 0);
                assert_eq!(verify(ptr::null(), 32, ptr::null(), 0, ptr::null(), 0, ptr::null(), 0), 0);
                // Kütüphanenin kendi bağlamları dışarıdan imzalatılamaz.
                let own = b"kaotik-x";
                assert_eq!(call(|[o]| sign(sk.as_ptr(), sk.len(), b"m".as_ptr(), 1, own.as_ptr(), own.len(), o)).0, KAOTIK_ERR_ARG);
                // Aynı tampon iki çıktı olamaz (gizli anahtar kaybolurdu).
                let mut b = empty();
                let p: *mut KaotikBuf = &mut b;
                assert_eq!(pair(p, p), KAOTIK_ERR_ARG);
                assert!(b.ptr.is_null());
            }
        }
    }

    #[test]
    fn ffi_group_state_and_bad_handles() {
        unsafe {
            let k = [4u8; 32];
            let (mut s, mut s2): (*mut KaotikGroupSender, *mut KaotikGroupSender) = (ptr::null_mut(), ptr::null_mut());
            assert_eq!(kaotik_group_sender_new(b"g".as_ptr(), 1, &mut s), KAOTIK_OK);
            let (_, [dist]) = call(|[o]| kaotik_group_sender_distribution(s, o));
            let (mut r, mut r2): (*mut KaotikGroupReceiver, *mut KaotikGroupReceiver) = (ptr::null_mut(), ptr::null_mut());
            assert_eq!(kaotik_group_receiver_new(dist.as_ptr(), dist.len(), &mut r), KAOTIK_OK);
            let (_, [sb]) = call(|[o]| kaotik_group_sender_export(s, k.as_ptr(), 32, o));
            let (_, [rb]) = call(|[o]| kaotik_group_receiver_export(r, k.as_ptr(), 32, o));
            assert_eq!(kaotik_group_sender_import(k.as_ptr(), 32, sb.as_ptr(), sb.len(), &mut s2), KAOTIK_OK);
            assert_eq!(kaotik_group_receiver_import(k.as_ptr(), 32, rb.as_ptr(), rb.len(), &mut r2), KAOTIK_OK);
            let (_, [ct]) = call(|[o]| kaotik_group_encrypt(s2, b"hi".as_ptr(), 2, o));
            assert_eq!(call(|[o]| kaotik_group_decrypt(r2, ct.as_ptr(), ct.len(), o)), (KAOTIK_OK, [b"hi".to_vec()]));
            // Tekrar oynatma reddedilir.
            assert_eq!(call(|[o]| kaotik_group_decrypt(r2, ct.as_ptr(), ct.len(), o)).0, KAOTIK_ERR_CRYPTO);

            // Başarısız kurucu tutamacı NULL bırakır; tür karıştırılamaz.
            let mut bad: *mut KaotikGroupReceiver = ptr::dangling_mut();
            assert_eq!(kaotik_group_receiver_import(k.as_ptr(), 32, sb.as_ptr(), sb.len(), &mut bad), KAOTIK_ERR_CRYPTO);
            assert!(bad.is_null());
            assert_eq!(kaotik_group_receiver_new(dist.as_ptr(), dist.len(), ptr::null_mut()), KAOTIK_ERR_ARG);
            // NULL tutamaç: hata kodu, çıktı boş; serbest bırakmak güvenli.
            assert_eq!(call(|[o]| kaotik_group_encrypt(ptr::null_mut(), b"x".as_ptr(), 1, o)).0, KAOTIK_ERR_ARG);
            assert_eq!(call(|[o]| kaotik_session_export(ptr::null(), k.as_ptr(), 32, o)).0, KAOTIK_ERR_ARG);
            assert_eq!(call(|[o]| kaotik_session_encrypt(ptr::null_mut(), ptr::null(), 0, ptr::null(), 0, o)).0, KAOTIK_ERR_ARG);
            kaotik_session_free(ptr::null_mut());
            for h in [s, s2] {
                kaotik_group_sender_free(h);
            }
            for h in [r, r2] {
                kaotik_group_receiver_free(h);
            }
        }
    }

    #[test]
    fn ffi_panic_becomes_error_code() {
        assert_eq!(guard(|| panic!("deneme")), KAOTIK_ERR_PANIC);
    }

    /// `if (kaotik_verify(...))` yazan C kodu hiçbir hata kodunu "geçerli" sanmamalı.
    #[test]
    fn ffi_verdict_is_one_only_for_valid() {
        assert_eq!(verdict(|| Ok(true)), 1);
        assert_eq!(verdict(|| Ok(false)), 0);
        assert_eq!(verdict(|| Err(KAOTIK_ERR_ARG)), 0);
        assert_eq!(verdict(|| panic!("deneme")), 0);
    }

    /// Çıktılardan biri NULL'sa diğeri çöp değerle bırakılmaz: hata sonrası `kaotik_buf_free`
    /// ilklenmemiş göstericiyi serbest bırakırdı.
    #[test]
    fn ffi_null_output_still_clears_the_others() {
        unsafe {
            let junk = || KaotikBuf { ptr: ptr::dangling_mut(), len: 77 };
            for null_first in [true, false] {
                let mut b = junk();
                let o: *mut KaotikBuf = &mut b;
                let (x, y) = if null_first { (ptr::null_mut(), o) } else { (o, ptr::null_mut()) };
                assert_eq!(kaotik_kem_keypair(x, y), KAOTIK_ERR_ARG);
                assert!(b.ptr.is_null() && b.len == 0, "{null_first}");
            }
            type Out = (*mut *mut KaotikSession, *mut KaotikBuf);
            let calls: [&dyn Fn(Out) -> i32; 2] = [
                &|(s, b)| kaotik_session_initiate(ptr::null(), 0, ptr::null(), 0, s, b),
                &|(s, b)| kaotik_session_respond(ptr::null(), 0, ptr::null(), 0, ptr::null(), 0, s, b),
            ];
            for call in calls {
                let mut b = junk();
                assert_eq!(call((ptr::null_mut(), &mut b)), KAOTIK_ERR_ARG);
                assert!(b.ptr.is_null() && b.len == 0);
                let mut s: *mut KaotikSession = ptr::dangling_mut();
                assert_eq!(call((&mut s, ptr::null_mut())), KAOTIK_ERR_ARG);
                assert!(s.is_null());
                // Her iki çıktı da var, girdi geçersiz.
                (b, s) = (junk(), ptr::dangling_mut());
                assert_eq!(call((&mut s, &mut b)), KAOTIK_ERR_CRYPTO);
                assert!(s.is_null() && b.ptr.is_null() && b.len == 0);
            }
        }
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// C'den gelen (işaretçi, uzunluk): NULL hiçbir uzunlukta okunmaz, uzunluk 0 ise işaretçiye hiç
    /// bakılmaz, geçerli tamponda dilim tam olarak verilen bölgedir.
    #[kani::proof]
    fn input_never_reads_outside() {
        let len: usize = kani::any();
        // SAFETY: `input` NULL'u ve 0 uzunluğu kendisi eler; kanıtlanan budur.
        assert!(unsafe { input(ptr::null(), len) }.ok().is_none_or(|s| s.is_empty() && len == 0));
        let dangling: *const u8 = ptr::without_provenance(kani::any());
        assert!(unsafe { input(dangling, 0) }.is_ok_and(<[u8]>::is_empty));
        let buf: [u8; 8] = kani::any();
        kani::assume(len <= buf.len());
        let s = unsafe { input(buf.as_ptr(), len) }.unwrap();
        assert!(s.len() == len && (len == 0 || s[len - 1] == buf[len - 1]));
    }
}
