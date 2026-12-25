import kaotik

k = kaotik.generate_key()
c = kaotik.seal(k, b"merhaba", b"chat:1")
assert kaotik.open(k, c, b"chat:1") == b"merhaba"
try:
    kaotik.open(k, c, b"chat:2")
    raise SystemExit("aad not enforced")
except kaotik.KaotikError:
    pass
sk, pk = kaotik.kem_keypair()
assert kaotik.open_from(sk, kaotik.seal_to(pk, b"gizli")) == b"gizli"
ssk, spk = kaotik.sign_keypair()
s = kaotik.sign(ssk, b"m", b"ctx")
assert kaotik.verify(spk, b"m", s, b"ctx") and not kaotik.verify(spk, b"x", s, b"ctx")
hsk, hpk = kaotik.slh_keypair()
s = kaotik.slh_sign(hsk, b"m", b"ctx")
assert kaotik.slh_verify(hpk, b"m", s, b"ctx") and not kaotik.slh_verify(hpk, b"m", s, b"xtc")
msgs = [b"tx %d" % i for i in range(5)] + [b"", b"a\0b"]
header, proofs = kaotik.batch_sign(ssk, msgs, b"blok")
assert len(header) == 4728 and len(proofs) == len(msgs)
assert kaotik.batch_verify_many(spk, msgs, header, ctx=b"blok")
assert not kaotik.batch_verify_many(spk, msgs[:-1], header, ctx=b"blok")
merged = kaotik.batch_merge(header, [proofs[1], proofs[2], proofs[3]])
assert len(merged) < len(proofs[1]) + len(proofs[2]) + len(proofs[3])
assert kaotik.batch_verify_many(spk, msgs[1:4], header, merged, b"blok")
assert not kaotik.batch_verify_many(spk, msgs[1:3], header, merged, b"blok")
assert all(kaotik.batch_verify(spk, m, header, p, b"blok") for m, p in zip(msgs, proofs))
assert not kaotik.batch_verify(spk, msgs[1], header, proofs[0], b"blok")
assert not kaotik.batch_verify(spk, msgs[0], header, proofs[0], b"blox")
assert not kaotik.batch_verify(spk, msgs[0], header, proofs[0])
assert not kaotik.batch_verify(spk, msgs[0], header[:-1], proofs[0], b"blok")
try:
    kaotik.batch_sign(ssk, [], b"blok")
    raise SystemExit("empty batch accepted")
except kaotik.KaotikError:
    pass
h = kaotik.hash_password("parola")
assert kaotik.verify_password("parola", h) and not kaotik.verify_password("yanlis", h)
pw = "kX9#vL2qT!m8Rz4$wP7n"
assert kaotik.decrypt_with_password(kaotik.encrypt_with_password(b"dosya", pw), pw) == b"dosya"
# Ortak değerler: diğer dillerin bağlamaları da bunları açar (bindings/vectors/interop.txt).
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
