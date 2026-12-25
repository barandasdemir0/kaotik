#!/usr/bin/env python3
"""FORMAT.md'nin ikinci, bağımsız uygulaması: `seal` v4–v7 (eşikli dâhil), KTPM, kâğıt yedek, kart
parmak izi ve sertifika özeti, .krep, .ktl.

Kaotik'in hiçbir kodu kullanılmaz; başka dil, başka kütüphaneler: X25519, ML-KEM-1024, Argon2id,
ChaCha20-Poly1305 OpenSSL'den (`cryptography`), HQC-256, Elligator 2, Kemeleon, Shamir, HKDF, HChaCha20
burada, belgeden ve HQC başvuru tanımından yazılmıştır. Belge, kod ya da bir bağımlılık ayrışırsa kırılır.

    scripts/spec_decode.py selftest                    tests/fixtures ve HQC resmî vektörü
    scripts/spec_decode.py live <kaotik ikilisi>       ikilinin şimdi yazdığı dosyalar (varsa swtpm ile KTPM)

Yavaştır ve sabit süreli değildir: gerçek anahtarlarla kullanmayın.
"""
import hashlib
import hmac
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

ROOT = Path(__file__).resolve().parent.parent
FX = ROOT / "tests" / "fixtures"
PASSWORD = "kX9#vL2qT!m8Rz4$wP7n"
SUITE = b"KAOTIK-HYBRID-v1/X25519+MLKEM1024/Ed25519+MLDSA87/XChaCha20Poly1305/HKDF-SHA512"


def u32(n):
    return n.to_bytes(4, "big")


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def sha512(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


# --- HKDF, XChaCha20-Poly1305 --------------------------------------------------------------


def expand(salt, ikm, info, n):
    prk = hmac.new(salt, ikm, "sha512").digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), "sha512").digest()
        out += t
        i += 1
    return out[:n]


def derive(secret, label, ctx=b""):
    return expand(SUITE, secret, u32(len(label)) + label + ctx, 32)


def hchacha20(key, nonce16):
    m = 0xFFFFFFFF
    le = lambda b: [int.from_bytes(b[i : i + 4], "little") for i in range(0, len(b), 4)]
    s = le(b"expand 32-byte k") + le(key) + le(nonce16)

    def qr(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & m
            v = s[z] ^ s[x]
            s[z] = ((v << r) | (v >> (32 - r))) & m

    for _ in range(10):
        for q in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            qr(*q)
        for q in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            qr(*q)
    return b"".join(w.to_bytes(4, "little") for w in s[:4] + s[12:])


def xchacha_open(key, nonce24, ct, aad):
    return ChaCha20Poly1305(hchacha20(key, nonce24[:16])).decrypt(b"\0" * 4 + nonce24[16:], ct, aad)


def box_open(key, blob, aad):
    """Tek parça kutu (§6c)."""
    assert blob[0] == 1, "kutu sürümü"
    return xchacha_open(key, blob[1:25], blob[25:], b"\1" + aad)


# --- Elligator 2 (RFC 9380 §6.7.1), Kemeleon (§5) ---------------------------------------------

P = 2**255 - 19
A = 486662


def elligator2(rep):
    r = int.from_bytes(rep, "little") & (2**254 - 1)
    d = 1 + 2 * r * r
    x1 = -A * pow(d, -1, P) % P if d % P else -A % P
    gx = (x1**3 + A * x1 * x1 + x1) % P
    x = x1 if pow(gx, (P - 1) // 2, P) in (0, 1) else (-x1 - A) % P
    return x.to_bytes(32, "little")


def unkemeleon(raw):
    y = int.from_bytes(raw, "little")
    bits, pos = 0, 0
    for i in range(1280):
        y, x = divmod(y, 3329)
        d = 11 if i < 1024 else 5
        bits |= (((x << d) + 1664) // 3329 % (1 << d)) << pos  # Compress_d (FIPS 203)
        pos += d
    return bits.to_bytes(1568, "little")


# --- HQC-256 (HQC belirtimi, 2025-08 + 2026-02 güncellemesi) ------------------------------------

N, N1, N2, K, DELTA, W, WE = 57637, 90, 640, 32, 29, 131, 149
MASK = (1 << N) - 1


def xof(seed):
    """Sırayla okunan SHAKE256(seed || 1)."""
    data, pos = hashlib.shake_256(seed + b"\1").digest(1 << 14), 0

    def read(n):
        nonlocal pos
        pos += n
        assert pos <= len(data)
        return data[pos - n : pos]

    return read


def weight_rej(read):
    limit, v, n = (1 << 24) // N * N, 0, 0
    while n < W:
        c = int.from_bytes(read(3), "little")
        if c < limit and not v >> (c % N) & 1:
            v |= 1 << (c % N)
            n += 1
    return v


def weight_mod(read, w):
    raw = read(4 * w)
    pos = [i + (int.from_bytes(raw[4 * i : 4 * i + 4], "little") * (N - i) >> 32) for i in range(w)]
    for i in reversed(range(w)):
        if pos[i] in pos[i + 1 :]:
            pos[i] = i
    v = 0
    for p in pos:
        v |= 1 << p
    return v


def mul(sparse, dense):
    """GF(2)[X]/(X^N − 1)."""
    r = 0
    while sparse:
        low = sparse & -sparse
        r ^= dense << (low.bit_length() - 1)
        sparse ^= low
    return (r & MASK) ^ (r >> N)


GEXP, GLOG = [0] * 510, [0] * 256
_x = 1
for _i in range(255):
    GEXP[_i] = GEXP[_i + 255] = _x
    GLOG[_x] = _i
    _x = (_x << 1) ^ (0x11D if _x & 0x80 else 0)


def gm(a, b):
    return GEXP[GLOG[a] + GLOG[b]] if a and b else 0


def rs_generator():
    g = [1]
    for i in range(1, 2 * DELTA + 1):  # g(x) = ∏ (x + α^i); g[j], x^j'nin katsayısı
        g = [a ^ gm(b, GEXP[i]) for a, b in zip([0] + g, g + [0])]
    return g


GEN = rs_generator()


def rs_encode(m):
    rem = [0] * (2 * DELTA) + list(m)
    for i in reversed(range(2 * DELTA, N1)):
        c = rem[i]
        if c:
            for j, g in enumerate(GEN):
                rem[i - 2 * DELTA + j] ^= gm(c, g)
    return bytes(rem[: 2 * DELTA]) + bytes(m)


def rs_decode(c):
    def ev(p, x):  # Horner; p[i], x^i'nin katsayısı
        r = 0
        for a in reversed(p):
            r = gm(r, x) ^ a
        return r

    syn = [ev(c, GEXP[i]) for i in range(1, 2 * DELTA + 1)]
    # Berlekamp–Massey, Chien araması, Forney (köklerin başı α¹ olduğundan e = Ω(1/X) / σ'(1/X)).
    sigma, b, l, m, bb = [1], [1], 0, 1, 1
    for n in range(2 * DELTA):
        d = syn[n]
        for i in range(1, l + 1):
            d ^= gm(sigma[i] if i < len(sigma) else 0, syn[n - i])
        if d:
            old, coef = sigma[:], gm(d, GEXP[255 - GLOG[bb]])
            sigma += [0] * (m + len(b) - len(sigma))
            for i, x in enumerate(b):
                sigma[i + m] ^= gm(coef, x)
            if 2 * l <= n:
                l, b, bb, m = n + 1 - l, old, d, 0
        m += 1
    omega = [0] * (2 * DELTA)
    for i, s in enumerate(sigma):
        for j in range(2 * DELTA - i):
            omega[i + j] ^= gm(s, syn[j])
    c = bytearray(c)
    for pos in range(N1):
        xi = GEXP[-pos % 255]
        if ev(sigma, xi) == 0:
            dsig = ev([a if i % 2 == 0 else 0 for i, a in enumerate(sigma[1:])], xi)
            c[pos] ^= gm(ev(omega, xi), GEXP[255 - GLOG[dsig]])
    return bytes(c[2 * DELTA :])


def rm_word(byte):
    """RM(1,7): bit j = b7 ⊕ ⟨b0..b6, j⟩."""
    v = 0
    for j in range(128):
        v |= ((byte >> 7) ^ ((byte & 0x7F & j).bit_count() & 1)) << j
    return v


RM = [rm_word(b) for b in range(256)]


def code_encode(m):
    v = 0
    for i, b in enumerate(rs_encode(m)):
        for r in range(5):
            v |= RM[b] << (N2 * i + 128 * r)
    return v


def code_decode(v):
    out = bytearray()
    for i in range(N1):
        parts = [(v >> (N2 * i + 128 * r)) & (2**128 - 1) for r in range(5)]
        out.append(min(range(256), key=lambda b: sum((p ^ RM[b]).bit_count() for p in parts)))
    return rs_decode(bytes(out))


class Hqc:
    def __init__(self, seed):
        kem = xof(seed)
        seed_pke, self.sigma = kem(32), kem(32)
        i = hashlib.sha3_512(seed_pke + b"\2").digest()
        dk = xof(i[:32])
        self.y, x = weight_rej(dk), weight_rej(dk)
        self.h = int.from_bytes(xof(i[32:])(7205), "little") & MASK
        self.s = x ^ mul(self.y, self.h)
        self.pk = i[32:] + self.s.to_bytes(7205, "little")

    def encrypt(self, m, theta):
        t = xof(theta)
        r2, e, r1 = weight_mod(t, WE), weight_mod(t, WE), weight_mod(t, WE)
        v = (code_encode(m) ^ mul(r2, self.s) ^ e) & ((1 << N1 * N2) - 1)
        return (r1 ^ mul(r2, self.h)).to_bytes(7205, "little") + v.to_bytes(7200, "little")

    def decaps(self, ct):
        u, v, salt = int.from_bytes(ct[:7205], "little"), int.from_bytes(ct[7205:14405], "little"), ct[14405:]
        m = code_decode((v ^ mul(self.y, u)) & ((1 << N1 * N2) - 1))
        h = hashlib.sha3_256(self.pk + b"\1").digest()
        g = hashlib.sha3_512(h + m + salt + b"\0").digest()
        if self.encrypt(m, g[32:]) != ct[:14405]:
            return hashlib.sha3_256(h + self.sigma + ct + b"\3").digest()
        return g[:32]


# --- Shamir, GF(2⁸)/0x11B -------------------------------------------------------------------


def aes_mul(a, b):
    r = 0
    while b:
        r ^= a if b & 1 else 0
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return r


AINV = [0] + [next(b for b in range(1, 256) if aes_mul(a, b) == 1) for a in range(1, 256)]


def shamir(points):
    out = bytearray(len(points[0][1]))
    for x, y in points:
        c = 1
        for z, _ in points:
            if z != x:
                c = aes_mul(c, aes_mul(z, AINV[x ^ z]))
        for i, b in enumerate(y):
            out[i] ^= aes_mul(c, b)
    return bytes(out)


# --- Anahtarlar, kartlar, kâğıt yedek (§6) ----------------------------------------------------


class Key:
    """v2 / v3 gizli anahtar (tohumlu)."""

    def __init__(self, seed, expires, version):
        self.seed, self.expires, self.version = seed, expires, version
        d = lambda info, n: expand(b"kaotik-kem-seed-v1", seed, info, n)
        self.x = X25519PrivateKey.from_private_bytes(d(b"x25519", 32))
        self.pk_x = self.x.public_key().public_bytes_raw()
        self.m = MLKEM1024PrivateKey.from_seed_bytes(d(b"ml-kem-1024", 64))
        self.pk_m = self.m.public_key().public_bytes_raw()
        self.q = Hqc(d(b"hqc-256", 32))
        self.revocation = expand(b"kaotik-revocation-v1", seed, b"revocation secret", 32)

    @classmethod
    def load(cls, raw):
        assert raw[:4] == b"KPQS" and raw[4] in (2, 3) and len(raw) == 41, "v2/v3 gizli anahtar değil"
        return cls(raw[5:37], int.from_bytes(raw[37:41], "big"), raw[4])

    @classmethod
    def from_paper(cls, payload):
        e = int.from_bytes(payload[32:], "big")
        return cls(payload[:32], e & 0x7FFFFFFF, 3 if e >> 31 else 2)

    def raw(self):
        return b"KPQS" + bytes([self.version]) + self.seed + u32(self.expires)

    def card(self, version):
        c = b"KPQP" + bytes([version]) + u32(self.expires)
        c += sha256(b"kaotik-revocation-hash-v1", self.revocation) + self.pk_x + self.pk_m
        return c + (self.q.pk if version >= 3 else b"")

    def recipient_ids(self):
        """İmza bağlamındaki alıcı kimliği: HQC'li ya da HQC'siz açık anahtar."""
        base = self.pk_x + self.pk_m
        return [sha256(b"kaotik-recipient-v1", base), sha256(b"kaotik-recipient-v1", base + self.q.pk)]


WORDS = (ROOT / "src" / "wordlist_en.txt").read_text().split()


def words_decode(text):
    idx = [WORDS.index(w) for w in text.split() if not w.rstrip('.').isdigit()]  # "1." numaraları
    total = 11 * len(idx)
    ent, cs = total * 32 // 33, total // 33
    n = 0
    for i in idx:
        n = n << 11 | i
    data = (n >> cs).to_bytes(ent // 8, "big")
    assert n & ((1 << cs) - 1) == int.from_bytes(sha256(data), "big") >> (256 - cs), "kelime sağlaması"
    return data


def paper_restore(lines):
    d = [words_decode(x) for x in lines]
    if len(d) == 1 and len(d[0]) == 36:
        return d[0]
    k = d[0][0]
    assert all(len(s) == 44 and s[0] == k and s[2:4] == d[0][2:4] for s in d) and len(d) >= k
    sec = shamir([(s[1], s[4:]) for s in d[:k]])
    assert sha256(b"kaotik-paper-share-v1", sec[:36])[:4] == sec[36:], "pay sağlaması"
    return sec[:36]


# --- Çerçeveler (§2) ve akış (§5) --------------------------------------------------------------


def padme(n):
    e = n.bit_length() - 1
    s = e.bit_length()
    return n + (-n % (1 << (e - s)))


def frames(f):
    pos, data, meta, ctx, stage = 0, b"", None, None, 0
    while True:
        kind, n = f[pos], int.from_bytes(f[pos + 1 : pos + 9], "big")
        body = f[pos + 9 : pos + 9 + n]
        assert len(body) == n
        pos += 9 + n
        rank = {4: 0, 0: 1, 1: 2, 2: 3, 3: 4}[kind]
        assert rank > stage or rank == 1 or (rank == 0 and pos == 9 + n), "çerçeve sırası"
        assert rank >= stage
        stage = rank
        if kind == 4:
            meta = body
        elif kind == 0:
            assert 0 < n <= 65536
            data += body
        elif kind == 1:
            a = int.from_bytes(body[:4], "big")
            c = int.from_bytes(body[4 + a : 8 + a], "big")
            ctx = body[8 + a : 8 + a + c]
        elif kind == 2:
            assert not any(body)
        else:
            assert n == 0 and pos == len(f), "END'den sonra veri"
            return data, meta, ctx


def stream_open(key, raw, label):
    prefix, raw = raw[:19], raw[19:]
    aad = b"kaotik stealth stream v1" + prefix + label
    out, i, rec = b"", 0, 65536 + 16
    while True:
        part, raw = raw[:rec], raw[rec:]
        last = len(part) < rec
        out += xchacha_open(key, prefix + u32(i) + bytes([last]), part, aad)
        i += 1
        if last:
            return out


# --- seal v4–v7 (§5, §5b, §5c) ------------------------------------------------------------------

ST, HQ = 1974, 14437


def hybrid_decaps(key, ct):
    u = elligator2(ct[:32])
    ct_m = unkemeleon(ct[32:])
    ss_x = key.x.exchange(X25519PublicKey.from_public_bytes(u))
    ss_m = key.m.decapsulate(ct_m)
    t = sha512(*(u32(len(x)) + x for x in (u, key.pk_x, ct_m, key.pk_m)))
    return expand(SUITE, ss_m + ss_x, t, 32)


def find_stanza(key, raw):
    for i in range(min(1024, len(raw) // ST)):
        st = raw[i * ST : (i + 1) * ST]
        ct, wrapped = st[:1921], st[1921:]
        ss = hybrid_decaps(key, ct)
        for v in (4, 5, 6, 7):
            try:
                p = xchacha_open(derive(ss, b"kpqf%d wrap" % v, ct), bytes(24), wrapped, ct)
            except InvalidTag:
                continue
            return i, v, st, ct, ss, p
    raise ValueError("hiçbir kapsül bu anahtarla açılmıyor")


def unseal(keys, raw):
    """(sürüm, alıcı sayısı, eşik, veri, üst bilgi, imza bağlamı)."""
    shares = {}
    for key in keys:
        i, v, st, ct, ss, p = find_stanza(key, raw)
        assert key.version == 2 or v >= 6, "v3 anahtar bağsız dosyayı açamaz"
        kind, n, k, x, value = p[0], int.from_bytes(p[1:3], "big"), p[3], p[4], p[5:]
        assert i < n
        off = n * ST
        if v in (5, 7):
            q = raw[off + i * HQ : off + (i + 1) * HQ]
            off += n * HQ
            wire, tag = q[:14421], q[14421:]
            u = int.from_bytes(wire[:7205], "little") & MASK
            if u.bit_count() % 2 != key.q.s.bit_count() % 2:
                u ^= MASK
            ct_q = u.to_bytes(7205, "little") + wire[7205:]
            t = sha512(*(u32(len(x_)) + x_ for x_ in (ct, ct_q, key.q.pk)))
            ss3 = derive(ss + key.q.decaps(ct_q), b"kaotik-kem3/x25519+mlkem1024+hqc256", t)
            check = derive(ss3, b"kpqf%d check" % v, ct)
            xchacha_open(check, bytes(24), tag, st + wire)
            mask = derive(ss3, b"kpqf%d mask" % v, ct)
            value = bytes(a ^ b for a, b in zip(value, mask))
        if kind == 1:
            assert (k, x) == (0, 0)
            dek = value
            break
        assert kind == 2 and 2 <= k <= n and 1 <= x <= n
        shares[x] = value
        if len(shares) == k:
            dek = shamir(list(shares.items()))
            break
    else:
        raise ValueError("eşik için yeterli pay yok")
    if v >= 6:
        assert raw[off : off + 32] == derive(dek, b"kaotik-file-key-commit-v1"), "dosya anahtarı özeti"
        off += 32
    framed = stream_open(dek, raw[off:], b"kaotik seal v5" if v in (5, 7) else b"kaotik seal v4")
    assert len(framed) == padme(max(len(framed), 256)), "PADMÉ boyu"
    return (v, n, k, *frames(framed))


# --- .krep (§8), .ktl (§9), KTPM (§6b) ------------------------------------------------------------


def check_krep(data, sc):
    assert sc[:5] == b"KREP\1"
    num = lambda a, n: int.from_bytes(sc[a : a + n], "big")
    size, s, k, m, g = num(5, 8), num(13, 4), num(17, 2), num(19, 2), num(21, 4)
    assert size == len(data) and sc[25:57] == sha256(data)
    t = -(-size // s)
    end = 57 + 16 * t + 16 * g * m
    head = sc[: end + 32]
    assert sha256(sc[:end]) == sc[end : end + 32]
    assert sc[-len(head) :] == head and len(sc) == 2 * len(head) + g * m * s
    shard = lambda i: data[i * s : (i + 1) * s].ljust(s, b"\0")
    digest = lambda kind, i, b: sha256(b"kaotik-repair-v1", bytes([kind]), i.to_bytes(8, "big"), b)[:16]
    for i in range(t):
        assert sc[57 + 16 * i : 73 + 16 * i] == digest(0, i, shard(i)), "parça özeti"
    for gi in range(g):
        for i in range(m):
            par = bytearray(s)
            for j in range(k):
                if j * g + gi < t:
                    c = AINV[i ^ (m + j)]
                    tab = bytes(aes_mul(c, b) for b in range(256))
                    row = shard(j * g + gi).translate(tab)
                    par = bytearray((int.from_bytes(par, "big") ^ int.from_bytes(row, "big")).to_bytes(s, "big"))
            n = gi * m + i
            off = len(head) + n * s
            assert sc[off : off + s] == par, "eşlik parçası"
            a = 57 + 16 * t + 16 * n
            assert sc[a : a + 16] == digest(1, n, par), "eşlik özeti"


def open_ktl(raw):
    assert raw[:5] == b"KTLK\1"
    t, n = int.from_bytes(raw[5:13], "big"), int.from_bytes(raw[13:269], "big")
    b = 2
    for _ in range(t):
        b = b * b % n
    key = sha512(b"kaotik-timelock-v1", raw[13:269], raw[5:13], b.to_bytes(256, "big"))[:32]
    out = stream_open(key, raw[269:], b"kaotik timelock v1" + raw[:269])
    return out


def open_ktpm(raw, unseal_tpm, pin=None):
    """`unseal_tpm(pub, priv, yetki, pcr_maskesi)` → TPM'in verdiği baytlar."""
    assert raw[:4] == b"KTPM"
    pos = 5

    def take(n):
        nonlocal pos
        pos += n
        return raw[pos - n : pos]

    field = lambda: take(int.from_bytes(take(4), "big"))
    if raw[4] == 1:
        pub, priv = field(), field()
        assert pos == len(raw)
        return unseal_tpm(pub, priv, None, 0)
    assert raw[4] == 2
    flags, mask, salt = take(1)[0], int.from_bytes(take(4), "big"), take(32)
    m, t, p = (int.from_bytes(take(4), "big") for _ in range(3))
    pub, priv = field(), field()
    a, auth = b"", None
    if flags & 1:
        a = Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(pin.encode())
        auth = derive(a, b"kaotik-tpm-auth-v1")[:16].hex()
    secret = unseal_tpm(pub, priv, auth, mask if flags & 2 else 0)
    assert len(secret) == 32
    body = raw[pos:]
    return box_open(derive(secret + a, b"kaotik-tpm-file-key-v1"), body, raw[:pos])


def unlock(raw, password=PASSWORD):
    """Parolalı gizli anahtar dosyası (KKEY, §6c)."""
    if raw[:4] != b"KKEY":
        return raw
    assert raw[4] == 1
    m, t, p = (int.from_bytes(raw[i : i + 4], "big") for i in (37, 41, 45))
    k = Argon2id(salt=raw[5:37], length=32, iterations=t, lanes=p, memory_cost=m).derive(password.encode())
    return box_open(k, raw[49:], raw[:49])


# --- Denemeler ------------------------------------------------------------------------------------


def ok(what):
    print(f"OK   {what}", flush=True)


def fixture(name):
    return (FX / name).read_bytes()


def selftest():
    kat = {}
    for line in (ROOT / "tests" / "vectors" / "hqc256_kat0.rsp").read_text().splitlines():
        if " = " in line:
            a, b = line.split(" = ")
            kat[a] = bytes.fromhex(b)
    # sk = pk || seed_dk || sigma || seed_kem
    q = Hqc(kat["sk"][-32:])
    assert q.pk == kat["pk"] and q.decaps(kat["ct"]) == kat["ss"]
    bad = bytearray(kat["ct"])
    bad[9000] ^= 1
    assert q.decaps(bytes(bad)) != kat["ss"]
    ok("HQC-256 resmî vektörü")

    k4, k5 = Key.load(unlock(fixture("test4.key"))), Key.load(unlock(fixture("test5.key")))
    assert Key.from_paper(paper_restore([(FX / "test4.words").read_text()])).raw() == k4.raw()
    assert k4.card(2) == fixture("test4.pub") and k4.card(3) == fixture("test4.v3.pub")
    assert k5.card(4) == fixture("test5.pub")
    ok("tohumdan anahtarlar, kâğıt yedek, kart v2/v3/v4")

    msg = fixture("msg.bin")
    for name, key, want in (
        ("msg.v5.kpq", k4, (5, 1)),
        ("msg.v5j.kpq", k4, (5, 1)),
        ("msg.v6.kpq", k5, (6, 2)),
        ("msg.v7.kpq", k5, (7, 2)),
        ("msg.v7.kpq", k4, (7, 2)),
    ):
        v, n, k, data, meta, ctx = unseal([key], fixture(name))
        assert (v, n) == want and k == 0 and data == msg and meta is None, name
        assert len(ctx) == 32 * n and any(i in ctx for i in key.recipient_ids()), "imza bağlamı"
        ok(name)
    try:
        unseal([k5], fixture("msg.v5down.kpq"))
    except AssertionError as e:
        assert "bağsız" in str(e)
        ok("msg.v5down.kpq reddedildi")
    else:
        raise AssertionError("sürüm düşürme kabul edildi")


def live(binary):
    env = {**os.environ, "KAOTIK_PASSWORD": PASSWORD}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)

        def run(*a):
            r = subprocess.run([binary, *map(str, a)], cwd=d, env=env, capture_output=True, text=True)
            assert r.returncode == 0, f"{a}: {r.stderr}"
            return r.stdout

        data = os.urandom(70_001)  # iki kayıt, iki DATA çerçevesi
        (d / "m").write_bytes(data)
        keys = {}
        for n in ("a", "b", "c"):
            run("keygen", "-o", n)
            keys[n] = Key.load(unlock((d / f"{n}.key").read_bytes()))
            assert keys[n].version == 3 and keys[n].card(4) == (d / f"{n}.pub").read_bytes()
        ok("yeni anahtar ve kart")

        run("seal", "-i", "m", "-o", "one", "--to", "a.pub")
        assert unseal([keys["a"]], (d / "one").read_bytes())[:4] == (7, 1, 0, data)
        run("seal", "-i", "m", "-o", "mix", "--to", "b.pub", "--to", FX / "test.pub")
        assert unseal([keys["b"]], (d / "mix").read_bytes())[:4] == (6, 2, 0, data)
        run("seal", "-i", "m", "-o", "v5", "--to", FX / "test4.v3.pub")
        k4 = Key.load(unlock(fixture("test4.key")))
        assert unseal([k4], (d / "v5").read_bytes())[:4] == (5, 1, 0, data)
        run("seal", "-i", "m", "-o", "v4", "--to", FX / "test4.pub")
        assert unseal([k4], (d / "v4").read_bytes())[:4] == (4, 1, 0, data)
        ok("yeni seal v4, v5, v6, v7")
        run("seal", "-i", "m", "-o", "thr", "--to", "a.pub", "--to", "b.pub", "--to", "c.pub", "--threshold", 2)
        assert unseal([keys["c"], keys["a"]], (d / "thr").read_bytes())[:4] == (7, 3, 2, data)
        ok("eşikli 2/3")
        run("rekey", "-i", "one", "-o", "re", "--key", "a.key", "--to", "c.pub")
        assert unseal([keys["c"]], (d / "re").read_bytes())[:4] == (7, 1, 0, data)
        ok("rekey")

        run("repair-create", "-i", "m", "-o", "m.krep")
        check_krep(data, (d / "m.krep").read_bytes())
        ok(".krep")

        run("timelock-lock", "-i", "m", "-o", "m.ktl", "--duration", "1s")
        assert open_ktl((d / "m.ktl").read_bytes()) == data  # çerçevesiz (§9)
        ok(".ktl")

        run("keygen", "-o", "pw", "--protect")
        kk = (d / "pw.key").read_bytes()
        assert kk[:4] == b"KKEY" and Key.load(unlock(kk)).card(4) == (d / "pw.pub").read_bytes()
        ok("KKEY")

        lines = re.split(r"Share \d+:", run("paper-backup", "--key", "a.key", "--split", "2/3"))[1:]
        assert len(lines) == 3
        for pair in (lines[:2], lines[1:], lines[::2]):
            assert Key.from_paper(paper_restore(pair)).raw() == keys["a"].raw()
        ok("kâğıt paylar 2/3")

        if all(map(shutil.which, ("swtpm", "tpm2_unseal", "tpm2_createprimary"))):
            live_tpm(d, env, run)
        else:
            assert os.environ.get("KAOTIK_REQUIRE_TPM") != "1", "swtpm / tpm2-tools yok"
            print("ATLANDI KTPM: swtpm / tpm2-tools yok")


def live_tpm(d, env, run):
    """KTPM v1/v2: mühür kaotik olmadan, tpm2-tools ile açılır."""
    port = 21000 + os.getpid() % 20000
    (d / "tpm").mkdir()
    srv = subprocess.Popen(
        ["swtpm", "socket", "--tpm2", "--flags", "not-need-init,startup-clear", "--tpmstate", f"dir={d / 'tpm'}",
         "--server", f"type=tcp,port={port}", "--ctrl", f"type=tcp,port={port + 1}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    env["TPM2TOOLS_TCTI"] = f"swtpm:port={port}"

    def t(*a, stdin=b""):
        r = subprocess.run([str(x) for x in a], cwd=d, env=env, input=stdin, capture_output=True)
        assert r.returncode == 0, f"{a}: {r.stderr.decode()}"
        return r.stdout

    def unseal_tpm(pub, priv, auth, mask):
        (d / "u").write_bytes(pub)
        (d / "r").write_bytes(priv)
        t("tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "ecc", "-c", "p.ctx", "-Q")
        t("tpm2_flushcontext", "-t")  # swtpm'de üç nesne yuvası var
        t("tpm2_load", "-C", "p.ctx", "-u", "u", "-r", "r", "-c", "s.ctx", "-Q")
        t("tpm2_flushcontext", "-t")
        if not mask:
            return t("tpm2_unseal", "-c", "s.ctx", *(["-p", auth] if auth else []))
        t("tpm2_startauthsession", "--policy-session", "-S", "ses")
        t("tpm2_policypcr", "-S", "ses", "-l", "sha256:" + ",".join(str(i) for i in range(24) if mask >> i & 1), "-Q")
        if auth:
            t("tpm2_policypassword", "-S", "ses", "-Q")
        out = t("tpm2_unseal", "-c", "s.ctx", "-p", "session:ses" + (f"+{auth}" if auth else ""))
        t("tpm2_flushcontext", "ses")
        return out

    try:
        for _ in range(100):
            if subprocess.run(["tpm2_getrandom", "4"], env=env, capture_output=True).returncode == 0:
                break
            time.sleep(0.05)
        for name, opts in (
            ("t1", []),
            ("t2", ["--protect"]),
            ("t3", ["--tpm-pcr", "0,7"]),
            ("t4", ["--tpm-pcr", "0,7", "--protect"]),
        ):
            run("keygen", "-o", name, "--tpm", *opts)
            raw = open_ktpm((d / f"{name}.key").read_bytes(), unseal_tpm, PASSWORD)
            assert Key.load(raw).card(4) == (d / f"{name}.pub").read_bytes()
            ok(f"KTPM {' '.join(opts) or 'v1'}")
    finally:
        srv.kill()
        srv.wait()


def main():
    t = time.time()
    if sys.argv[1:] == ["selftest"]:
        selftest()
    elif len(sys.argv) == 3 and sys.argv[1] == "live":
        live(Path(sys.argv[2]).resolve())
    else:
        sys.exit(__doc__)
    print(f"tamam ({time.time() - t:.0f} sn)")


if __name__ == "__main__":
    main()
