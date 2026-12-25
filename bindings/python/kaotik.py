"""Kaotik Python bağlaması (ctypes, ek bağımlılık yok).

Kütüphaneyi derleyin:  cargo build --release --features ffi
Ardından KAOTIK_LIB ortam değişkeniyle .so/.dll/.dylib yolunu verin veya varsayılan
`target/release` konumunu kullanın.

    import kaotik
    key = kaotik.generate_key()
    ct = kaotik.seal(key, b"merhaba", aad=b"chat:1")
    assert kaotik.open(key, ct, aad=b"chat:1") == b"merhaba"
"""
import ctypes
import os
import sys
from pathlib import Path


class _Buf(ctypes.Structure):
    _fields_ = [("ptr", ctypes.POINTER(ctypes.c_uint8)), ("len", ctypes.c_size_t)]


def _load():
    if os.environ.get("KAOTIK_LIB"):
        return ctypes.CDLL(os.environ["KAOTIK_LIB"])
    name = {"win32": "kaotik.dll", "darwin": "libkaotik.dylib"}.get(sys.platform, "libkaotik.so")
    root = Path(__file__).resolve().parents[2]
    return ctypes.CDLL(str(root / "target" / "release" / name))


_lib = _load()
_P = ctypes.c_char_p
_N = ctypes.c_size_t
_B = ctypes.POINTER(_Buf)
for _name, _args in {
    "kaotik_generate_key": [_B],
    "kaotik_seal": [_P, _N, _P, _N, _P, _N, _B],
    "kaotik_open": [_P, _N, _P, _N, _P, _N, _B],
    "kaotik_encrypt_aes": [_P, _N, _P, _N, _B],
    "kaotik_decrypt_aes": [_P, _N, _P, _N, _B],
    "kaotik_hash_password": [_P, _N, _B],
    "kaotik_verify_password": [_P, _N, _P, _N],
    "kaotik_kem_keypair": [_B, _B],
    "kaotik_seal_to": [_P, _N, _P, _N, _P, _N, _B],
    "kaotik_open_from": [_P, _N, _P, _N, _P, _N, _B],
    "kaotik_sign_keypair": [_B, _B],
    "kaotik_sign": [_P, _N, _P, _N, _P, _N, _B],
    "kaotik_verify": [_P, _N, _P, _N, _P, _N, _P, _N],
    "kaotik_slh_keypair": [_B, _B],
    "kaotik_slh_sign": [_P, _N, _P, _N, _P, _N, _B],
    "kaotik_slh_verify": [_P, _N, _P, _N, _P, _N, _P, _N],
    "kaotik_batch_sign": [_P, _N, ctypes.POINTER(_P), ctypes.POINTER(_N), _N, _P, _N, _B, _B],
    "kaotik_batch_verify": [_P, _N, _P, _N, _P, _N, _P, _N, _P, _N],
    "kaotik_batch_verify_many": [_P, _N, ctypes.POINTER(_P), ctypes.POINTER(_N), _N, _P, _N, _P, _N, _P, _N],
    "kaotik_batch_merge": [_P, _N, ctypes.POINTER(_P), ctypes.POINTER(_N), _N, _B],
}.items():
    _f = getattr(_lib, _name)
    _f.argtypes = _args
    _f.restype = ctypes.c_int32
_lib.kaotik_buf_free.argtypes = [_B]
_lib.kaotik_buf_free.restype = None


class KaotikError(Exception):
    pass


def _call(fn, *args, outs=1):
    bufs = [_Buf() for _ in range(outs)]
    try:
        rc = fn(*args, *[ctypes.byref(b) for b in bufs])
        if rc != 0:
            raise KaotikError({1: "invalid argument", 2: "crypto/authentication failure", 3: "internal error"}.get(rc, rc))
        out = [ctypes.string_at(b.ptr, b.len) if b.len else b"" for b in bufs]
    finally:  # zeroes and frees every output, also when copying one of them fails
        for b in bufs:
            _lib.kaotik_buf_free(ctypes.byref(b))
    return out[0] if outs == 1 else tuple(out)


def _b(x):
    # Not bytes(x): bytes(1234) is 1234 zero bytes, so a number would silently become that password.
    if isinstance(x, str):
        return x.encode()
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    raise TypeError(f"expected str or bytes, not {type(x).__name__}")


def generate_key() -> bytes:
    return _call(_lib.kaotik_generate_key)


def seal(key: bytes, msg: bytes, aad: bytes = b"") -> bytes:
    return _call(_lib.kaotik_seal, key, len(key), msg, len(msg), aad, len(aad))


def open(key: bytes, sealed: bytes, aad: bytes = b"") -> bytes:  # noqa: A001
    return _call(_lib.kaotik_open, key, len(key), sealed, len(sealed), aad, len(aad))


def encrypt_with_password(data: bytes, password: str) -> bytes:
    """AES-256-GCM + Argon2id. Not interchangeable with `kaotik encrypt --mode aes` files: the CLI
    extends the password with a context suffix first (FORMAT.md section 1)."""
    pw = _b(password)
    return _call(_lib.kaotik_encrypt_aes, data, len(data), pw, len(pw))


def decrypt_with_password(data: bytes, password: str) -> bytes:
    pw = _b(password)
    return _call(_lib.kaotik_decrypt_aes, data, len(data), pw, len(pw))


def hash_password(password: str) -> str:
    pw = _b(password)
    return _call(_lib.kaotik_hash_password, pw, len(pw)).decode()


def verify_password(password: str, phc: str) -> bool:
    pw, h = _b(password), _b(phc)
    return _lib.kaotik_verify_password(pw, len(pw), h, len(h)) == 1


def kem_keypair():
    """(secret, public)"""
    return _call(_lib.kaotik_kem_keypair, outs=2)


def seal_to(public_key: bytes, msg: bytes, aad: bytes = b"") -> bytes:
    return _call(_lib.kaotik_seal_to, public_key, len(public_key), msg, len(msg), aad, len(aad))


def open_from(secret_key: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _call(_lib.kaotik_open_from, secret_key, len(secret_key), sealed, len(sealed), aad, len(aad))


def sign_keypair():
    """(secret, public)"""
    return _call(_lib.kaotik_sign_keypair, outs=2)


def sign(secret_key: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    return _call(_lib.kaotik_sign, secret_key, len(secret_key), msg, len(msg), ctx, len(ctx))


def verify(public_key: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    return _lib.kaotik_verify(public_key, len(public_key), msg, len(msg), ctx, len(ctx), sig, len(sig)) == 1


def slh_keypair():
    """(secret, public): SLH-DSA, relies on a hash function only; slow to sign."""
    return _call(_lib.kaotik_slh_keypair, outs=2)


def slh_sign(secret_key: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    return _call(_lib.kaotik_slh_sign, secret_key, len(secret_key), msg, len(msg), ctx, len(ctx))


def slh_verify(public_key: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    return _lib.kaotik_slh_verify(public_key, len(public_key), msg, len(msg), ctx, len(ctx), sig, len(sig)) == 1


def batch_sign(secret_key: bytes, msgs, ctx: bytes = b""):
    """Mesajları tek hibrit imzayla imzalar: (ortak başlık, mesaj sırasıyla kanıtlar)."""
    ptrs, lens, n = _array(msgs)
    header, blob = _call(_lib.kaotik_batch_sign, secret_key, len(secret_key), ptrs, lens, n, ctx, len(ctx), outs=2)
    proofs, i = [], 0
    while i < len(blob):
        k = int.from_bytes(blob[i:i + 4], "big")
        proofs.append(blob[i + 4:i + 4 + k])
        i += 4 + k
    return header, proofs


def batch_verify(public_key: bytes, msg: bytes, header: bytes, proof: bytes, ctx: bytes = b"") -> bool:
    return _lib.kaotik_batch_verify(public_key, len(public_key), msg, len(msg), ctx, len(ctx),
                                    header, len(header), proof, len(proof)) == 1


def batch_verify_many(public_key: bytes, msgs, header: bytes, proof: bytes = b"", ctx: bytes = b"") -> bool:
    """Birkaç mesajı birleşik kanıtla doğrular; `proof` boşsa toplu işin bütün mesajlarını
    (imzalandıkları sırayla) kanıtsız."""
    ptrs, lens, n = _array(msgs)
    return _lib.kaotik_batch_verify_many(public_key, len(public_key), ptrs, lens, n, ctx, len(ctx),
                                         header, len(header), proof, len(proof)) == 1


def batch_merge(header: bytes, proofs) -> bytes:
    """Aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez)."""
    ptrs, lens, n = _array(proofs)
    return _call(_lib.kaotik_batch_merge, header, len(header), ptrs, lens, n)


def _array(items):
    items = [bytes(x) for x in items]
    n = len(items)
    return (_P * n)(*items), (_N * n)(*map(len, items)), n
