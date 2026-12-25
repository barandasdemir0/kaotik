"""Run: python3 test_kaotik.py  (after cargo build --release --features ffi, or with KAOTIK_LIB)."""
import array
import threading

import kaotik
from kaotik import KaotikError

PW = "kX9#vL2qT!m8Rz4$wP7n"


def fails(exc, fn, *args):
    try:
        r = fn(*args)
    except exc:
        return
    raise SystemExit(f"{fn.__name__}{args!r:.80} returned {r!r:.80} instead of raising {exc}")


def damaged(b):
    """Bit flips at both ends and in the middle, truncation, extra bytes, empty."""
    for i in (0, 1, len(b) // 2, len(b) - 1):
        yield b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    yield from (b[:-1], b[1:], b + b"\0", b"")


# Symmetric
k = kaotik.generate_key()
assert len(k) == 32 and k != kaotik.generate_key()
for msg in (b"", b"merhaba", b"\0a\0", bytes(5_000_000)):
    c = kaotik.seal(k, msg, b"chat:1")
    assert kaotik.open(k, c, b"chat:1") == msg
c = kaotik.seal(k, b"merhaba", b"chat:1")
fails(KaotikError, kaotik.open, k, c, b"chat:2")
fails(KaotikError, kaotik.open, kaotik.generate_key(), c, b"chat:1")
for bad in damaged(c):
    fails(KaotikError, kaotik.open, k, bad, b"chat:1")
for bad in (b"", k[:-1], k + b"\0"):
    fails(KaotikError, kaotik.seal, bad, b"m")

# Hybrid KEM
sk, pk = kaotik.kem_keypair()
c = kaotik.seal_to(pk, b"gizli", b"a")
assert kaotik.open_from(sk, c, b"a") == b"gizli"
fails(KaotikError, kaotik.open_from, sk, c, b"b")
fails(KaotikError, kaotik.open_from, kaotik.kem_keypair()[0], c, b"a")
for bad in damaged(c):
    fails(KaotikError, kaotik.open_from, sk, bad, b"a")
for bad in (b"", pk[:-1], pk + b"\0", sk):
    fails(KaotikError, kaotik.seal_to, bad, b"m")

# Signatures
ssk, spk = kaotik.sign_keypair()
s = kaotik.sign(ssk, b"m", b"ctx")
assert kaotik.verify(spk, b"m", s, b"ctx") is True
for args in ((spk, b"x", s, b"ctx"), (spk, b"m", s, b""), (kaotik.sign_keypair()[1], b"m", s, b"ctx"), (b"", b"m", s, b"ctx")):
    assert kaotik.verify(*args) is False
for bad in damaged(s):
    assert kaotik.verify(spk, b"m", bad, b"ctx") is False
fails(KaotikError, kaotik.sign, ssk, b"m", bytes(256))
fails(KaotikError, kaotik.sign, ssk[:-1], b"m")

# Hash-based signatures (SLH-DSA)
hsk, hpk = kaotik.slh_keypair()
s = kaotik.slh_sign(hsk, b"m", b"ctx")
assert kaotik.slh_verify(hpk, b"m", s, b"ctx") is True
for args in ((hpk, b"x", s, b"ctx"), (hpk, b"m", s, b"xtc"), (kaotik.slh_keypair()[1], b"m", s, b"ctx"), (b"", b"m", s, b"ctx")):
    assert kaotik.slh_verify(*args) is False
for bad in damaged(s):
    assert kaotik.slh_verify(hpk, b"m", bad, b"ctx") is False
fails(KaotikError, kaotik.slh_sign, hsk[:-1], b"m")

# Passwords: str and its UTF-8 bytes are the same password, NUL does not end it, a number is an error
for pw in ("parola", "şifre ğüı 🔑", b"a\0b", bytearray(b"ab"), memoryview(b"ab")):
    h = kaotik.hash_password(pw)
    raw = pw.encode() if isinstance(pw, str) else bytes(pw)
    assert kaotik.verify_password(pw, h) and kaotik.verify_password(raw, h)
    assert not kaotik.verify_password(raw + b"x", h) and not kaotik.verify_password(raw[:-1], h)
assert not kaotik.verify_password("parola", "") and not kaotik.verify_password("parola", "$argon2id$bozuk")
for bad in (1234, None, 1.5, [1, 2], array.array("I", [1])):
    fails(TypeError, kaotik.hash_password, bad)
    fails(TypeError, kaotik.verify_password, bad, h)
    fails(TypeError, kaotik.encrypt_with_password, b"x", bad)
c = kaotik.encrypt_with_password(b"dosya", PW)
assert kaotik.decrypt_with_password(c, PW) == b"dosya"
fails(KaotikError, kaotik.decrypt_with_password, c, PW + "x")
fails(KaotikError, kaotik.decrypt_with_password, c[:-1], PW)
fails(KaotikError, kaotik.encrypt_with_password, b"x", "zayif")

# Wrong types never reach the library
for bad in ("text", None, 5, bytearray(32)):
    fails(Exception, kaotik.seal, bad, b"m")
    fails(Exception, kaotik.seal, k, bad if not isinstance(bad, bytearray) else [1])

# Independent calls from several threads (ctypes releases the GIL)
errors = []


def work(n):
    try:
        for i in range(200):
            m = bytes([n]) * (i * 7)
            assert kaotik.open(k, kaotik.seal(k, m, b"%d" % n), b"%d" % n) == m
            fails(KaotikError, kaotik.open, k, m[:40])
    except BaseException as e:
        errors.append(e)


threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
[t.start() for t in threads]
[t.join() for t in threads]
assert not errors, errors

# Every output buffer is freed, on success and on error (1 MiB outputs: a leak would show at once)
try:
    def rss():
        return int(open("/proc/self/statm").read().split()[1]) * 4096
    big = bytes(1 << 20)
    c = kaotik.seal(k, big)
    for _ in range(20):
        kaotik.open(k, kaotik.seal(k, big))
    before = rss()
    for _ in range(300):
        kaotik.open(k, c)
        fails(KaotikError, kaotik.open, k, c[:-1])
    grown = rss() - before
    assert grown < 50 << 20, f"leak: {grown >> 20} MiB"
except FileNotFoundError:  # not Linux
    pass
# Batch signatures: one hybrid signature for many messages
bsk, bpk = kaotik.sign_keypair()
msgs = [b"tx %d" % i for i in range(5)] + [b"", b"a\0b"]
header, proofs = kaotik.batch_sign(bsk, msgs, b"blok")
assert len(header) == 4728 and len(proofs) == len(msgs)
assert all(kaotik.batch_verify(bpk, m, header, p, b"blok") for m, p in zip(msgs, proofs))
assert not kaotik.batch_verify(bpk, msgs[1], header, proofs[0], b"blok")
assert not kaotik.batch_verify(bpk, msgs[0], header, proofs[0], b"blox")
assert not kaotik.batch_verify(bpk, msgs[0], header, proofs[0])
for bad in damaged(header):
    assert not kaotik.batch_verify(bpk, msgs[0], bad, proofs[0], b"blok")
for bad in damaged(proofs[0]):
    assert not kaotik.batch_verify(bpk, msgs[0], header, bad, b"blok")
assert kaotik.batch_verify_many(bpk, msgs, header, ctx=b"blok")
assert not kaotik.batch_verify_many(bpk, msgs[:-1], header, ctx=b"blok")
merged = kaotik.batch_merge(header, [proofs[1], proofs[2], proofs[3]])
assert len(merged) < len(proofs[1]) + len(proofs[2]) + len(proofs[3])
assert kaotik.batch_verify_many(bpk, msgs[1:4], header, merged, b"blok")
assert not kaotik.batch_verify_many(bpk, msgs[1:3], header, merged, b"blok")
fails(KaotikError, kaotik.batch_sign, bsk, [], b"blok")
fails(KaotikError, kaotik.batch_merge, header, [proofs[1][:-1]])

# Shared values: the other languages' bindings open these too (bindings/vectors/interop.txt)
from pathlib import Path
v = {n: bytes.fromhex(h) for n, h in (l.split(" ") for l in
     (Path(__file__).parent.parent / "vectors" / "interop.txt").read_text().splitlines() if l and l[0] != "#")}
msg, aad = v["message"], v["aad"]
assert kaotik.open(v["key"], v["sealed"], aad) == msg
assert kaotik.open_from(v["kem_secret"], v["sealed_to"], aad) == msg
assert kaotik.verify(v["sign_public"], msg, v["signature"], aad)
assert kaotik.slh_verify(v["slh_public"], msg, v["slh_signature"], aad)
assert kaotik.verify_password(v["password"].decode(), v["password_hash"].decode())
assert kaotik.decrypt_with_password(v["password_file"], v["password"].decode()) == msg
assert kaotik.batch_verify(v["batch_public"], v["batch_message"], v["batch_header"], v["batch_proof"], aad)
bm = [b"blok 7 islem %d" % i for i in range(3)]
assert kaotik.batch_verify_many(v["batch_public"], bm, v["batch_header"], ctx=aad)
assert kaotik.batch_verify_many(v["batch_public"], [bm[0], bm[2]], v["batch_header"], v["batch_merged"], aad)

print("python binding OK")
