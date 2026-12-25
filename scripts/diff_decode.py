#!/usr/bin/env python3
"""Farklı çözücü karşılaştırması: kaotik ikilisinin yazdığı dosyalar rastgele ve yapıya göre
bozulur; her biri hem kaotik'e hem `spec_decode.py`'ye (FORMAT.md'den bağımsız Python çözücü) verilir.
İkisi aynı kararı (kabul / ret) ve kabulde aynı içeriği vermelidir.

    scripts/diff_decode.py <kaotik ikilisi> [süre_sn=60] [tohum]

Biçimler: seal v4, v5, v6, v7 (tek alıcı, iki alıcı, eşikli 2/3), .ktl, KKEY. (.krep yok: spec_decode
onu yazıcı denetimi olarak tam tutarlılıkla sınar, kaotik ise bozuk onarım verisine bilerek hoşgörülüdür.)
"""
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spec_decode as sd  # noqa: E402

ST, HQ = sd.ST, sd.HQ


def layout(raw, n, v):
    """Seal dosyasının bölge sınırları: [(ad, başlangıç, bitiş)]."""
    r, off = [], 0
    for i in range(n):
        r += [(f"temsilci{i}", off, off + 32), (f"kemeleon{i}", off + 32, off + 1921), (f"sarma{i}", off + 1921, off + ST)]
        off += ST
    if v in (5, 7):
        for i in range(n):
            r += [(f"hqc_u{i}", off, off + 7205), (f"hqc_v{i}", off + 7205, off + 14421), (f"hqc_etiket{i}", off + 14421, off + HQ)]
            off += HQ
    if v >= 6:
        r.append(("özet", off, off + 32))
        off += 32
    r += [("önek", off, off + 19), ("akış", off + 19, len(raw))]
    return r


def mutate(rng, raw, meta):
    """(ad, bozulmuş bayt dizisi). `meta`: seal için (n, v), diğerleri için None."""
    b = bytearray(raw)
    regions = layout(raw, *meta) if meta else [("tümü", 0, len(raw))]
    name, lo, hi = rng.choice(regions)
    op = rng.randrange(12 if meta else 6)
    if op == 0:
        i = rng.randrange(lo, hi)
        b[i] ^= 1 << rng.randrange(8)
        return f"bit {name}+{i - lo}", bytes(b)
    if op == 1:
        cut = rng.choice([lo, hi, rng.randrange(len(raw) + 1), len(raw) - rng.randrange(1, 40)])
        return f"kes @{cut} ({name})", bytes(b[: max(cut, 0)])
    if op == 2:
        extra = rng.choice([b"\0", os.urandom(rng.randrange(1, 70)), bytes(rng.choice([16, 32, 65552]))])
        at = rng.choice([len(raw), lo, hi])
        return f"ekle {len(extra)} @{at}", bytes(b[:at] + extra + b[at:])
    if op == 3:
        i = rng.randrange(lo, hi)
        n = rng.randrange(1, 9)
        b[i : i + n] = os.urandom(len(b[i : i + n]))
        return f"rastgele {n} {name}+{i - lo}", bytes(b)
    if op == 4:  # bir bölgeyi sil
        return f"sil {name}", bytes(b[:lo] + b[hi:])
    if op == 5:
        return "boş", b""
    n, v = meta
    stz = [bytes(b[i * ST : (i + 1) * ST]) for i in range(n)]
    off = n * ST
    hq = [bytes(b[off + i * HQ : off + (i + 1) * HQ]) for i in range(n)] if v in (5, 7) else []
    rest = bytes(b[off + len(hq) * HQ :])
    if op == 6:  # temsilcinin rastgele üst iki biti: anlamsızdır, ikisi de kabul etmeli
        i = rng.randrange(n)
        b[i * ST + 31] ^= rng.choice([0x40, 0x80, 0xC0])
        return f"temsilci üst bit {i}", bytes(b)
    if op == 7 and hq:  # HQC u: dolgu bitleri ya da tüm u'nun çevrilmesi (J)
        i = rng.randrange(n)
        q = bytearray(hq[i])
        if rng.random() < 0.5:
            q[7204] ^= rng.choice([0x20, 0x40, 0x80, 0xE0])
            what = "dolgu"
        else:
            u = int.from_bytes(q[:7205], "little") ^ sd.MASK
            q[:7205] = u.to_bytes(7205, "little")
            what = "J"
        hq[i] = bytes(q)
        return f"hqc u {what} {i}", b"".join(stz + hq) + rest
    if op == 8 and n > 1:
        i, j = rng.sample(range(n), 2)
        stz[i], stz[j] = stz[j], stz[i]
        if hq and rng.random() < 0.5:
            hq[i], hq[j] = hq[j], hq[i]
            return f"kapsül+hqc takas {i}<->{j}", b"".join(stz + hq) + rest
        return f"kapsül takas {i}<->{j}", b"".join(stz + hq) + rest
    if op == 9:
        i = rng.randrange(n)
        stz.insert(rng.randrange(n + 1), stz[i])
        return f"kapsül çoğalt {i}", b"".join(stz + hq) + rest
    if op == 10 and hq:
        i = rng.randrange(n)
        hq.insert(rng.randrange(n + 1), hq[i])
        return f"hqc çoğalt {i}", b"".join(stz + hq) + rest
    # Kemeleon: Y'ye 3329^1280'in katı eklenir; sınır aşılırsa iki çözücü de reddetmeli
    i = rng.randrange(n)
    y = int.from_bytes(stz[i][32:1921], "little") + rng.choice([-1, 1]) * 3329**1280 * rng.randrange(1, 4)
    if 0 <= y < 1 << 15112:
        stz[i] = stz[i][:32] + y.to_bytes(1889, "little") + stz[i][1921:]
    return f"kemeleon üst {i}", b"".join(stz + hq) + rest


def main():
    binary = Path(sys.argv[1]).resolve()
    budget = float(sys.argv[2]) if len(sys.argv) > 2 else 60
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else int.from_bytes(os.urandom(4), "big")
    rng = random.Random(seed)
    print(f"tohum {seed}", flush=True)
    env = {**os.environ, "KAOTIK_PASSWORD": sd.PASSWORD}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)

        def run(*a, ok=True):
            r = subprocess.run([str(binary), *map(str, a)], cwd=d, env=env, capture_output=True, timeout=600)
            assert not ok or r.returncode == 0, f"{a}: {r.stderr.decode()}"
            return r

        data = os.urandom(70_001)
        (d / "m").write_bytes(data)
        keys = {}
        for n in ("a", "b", "c"):
            run("keygen", "-o", n)
            keys[n] = sd.Key.load((d / f"{n}.key").read_bytes())
        (d / "t4.key").write_bytes(sd.fixture("test4.key"))
        keys["t4"] = sd.Key.load(sd.unlock(sd.fixture("test4.key")))
        fx = sd.FX
        cases = []  # (ad, dosya, (n, v), anahtar adları)
        for name, to, meta, ks in (
            ("v7", ["a.pub"], (1, 7), ["a"]),
            ("v7x2", ["a.pub", "b.pub"], (2, 7), ["b"]),
            ("v6", ["b.pub", fx / "test.pub"], (2, 6), ["b"]),
            ("v5", [fx / "test4.v3.pub"], (1, 5), ["t4"]),
            ("v4", [fx / "test4.pub", fx / "test.pub"], (2, 4), ["t4"]),
        ):
            run("seal", "-i", "m", "-o", name, *sum((["--to", t] for t in to), []))
            cases.append((name, (d / name).read_bytes(), meta, ks))
        run("seal", "-i", "m", "-o", "thr", "--to", "a.pub", "--to", "b.pub", "--to", "c.pub", "--threshold", 2)
        cases.append(("eşik", (d / "thr").read_bytes(), (3, 7), ["c", "a"]))
        run("timelock-lock", "-i", "m", "-o", "m.ktl", "--duration", "1s")
        ktl = (d / "m.ktl").read_bytes()
        run("keygen", "-o", "pw", "--protect")
        kkey = (d / "pw.key").read_bytes()

        def rust_seal(raw, ks):
            (d / "x").write_bytes(raw)
            (d / "x.out").unlink(missing_ok=True)
            extra = sum((["--also-key", f"{k}.key"] for k in ks[1:]), [])
            r = run("open", "-i", "x", "-o", "x.out", "--key", f"{ks[0]}.key", *extra, ok=False)
            return (d / "x.out").read_bytes() if r.returncode == 0 else None

        def py(fn):
            try:
                return fn()
            except Exception:  # noqa: BLE001 — her hata bir rettir
                return None

        def rust_ktl(raw):
            (d / "x.ktl").write_bytes(raw)
            (d / "x.out").unlink(missing_ok=True)
            r = run("timelock-open", "-i", "x.ktl", "-o", "x.out", ok=False)
            return (d / "x.out").read_bytes() if r.returncode == 0 else None

        def rust_kkey(raw):
            (d / "x.key").write_bytes(raw)
            (d / "x.card").unlink(missing_ok=True)
            r = run("card", "--key", "x.key", "-o", "x.card", ok=False)
            return (d / "x.card").read_bytes() if r.returncode == 0 else None

        def py_kkey(raw):
            return sd.Key.load(sd.unlock(raw)).card(4)

        # Bozulmamış dosyalar: ikisi de kabul etmeli ve aynı içeriği vermeli.
        for name, raw, meta, ks in cases:
            got = sd.unseal([keys[k] for k in ks], raw)[3]
            assert got == data and rust_seal(raw, ks) == data, name
        assert rust_ktl(ktl) == data == sd.open_ktl(ktl)
        assert rust_kkey(kkey) == py_kkey(kkey) == (d / "pw.pub").read_bytes()
        print("OK   bozulmamış dosyalar", flush=True)

        raw_of = {name: raw for name, raw, _, _ in cases} | {"ktl": ktl, "kkey": kkey}
        t0, count, agree_accept, diffs, accepted = time.time(), 0, 0, [], {}
        while time.time() - t0 < budget:
            pick = rng.randrange(10)
            if pick < 8:
                name, raw, meta, ks = rng.choice(cases)
                what, bad = mutate(rng, raw, meta)
                a = rust_seal(bad, ks)
                b = py(lambda: sd.unseal([keys[k] for k in ks], bad)[3])
            elif pick == 7:
                name = "ktl"
                what, bad = mutate(rng, ktl, None)
                if bad[5:13] != ktl[5:13] and int.from_bytes(bad[5:13].ljust(8, b"\0"), "big") > int.from_bytes(ktl[5:13], "big"):
                    continue  # adım sayısını büyüten bozulma: ikisi de uzun süre hesaplar
                a, b = rust_ktl(bad), py(lambda: sd.open_ktl(bad))
            else:
                name = "kkey"
                what, bad = mutate(rng, kkey, None)
                if bad[37:49] != kkey[37:49]:
                    continue  # Argon2 maliyetini değiştiren bozulma: ikisi de çok bellek ister
                a, b = rust_kkey(bad), py(lambda: py_kkey(bad))
            if bad == raw_of[name]:
                continue  # bozulma hiçbir şeyi değiştirmedi
            count += 1
            if a is not None and a == b:
                agree_accept += 1
                kinds = re.sub(r"[+@]\d+| \d+$", "", what)
                accepted[f"{name}: {kinds}"] = accepted.get(f"{name}: {kinds}", 0) + 1
            if a != b:
                state = lambda x: "ret" if x is None else f"kabul({len(x)})"
                diffs.append((name, what, state(a), state(b)))
                (Path(tmp).parent / f"diff_{seed}_{len(diffs)}.bin").write_bytes(bad)
                print(f"FARK {name} {what}: kaotik {state(a)}, spec {state(b)}", flush=True)
        for k, n in sorted(accepted.items()):
            print(f"     ikisi de kabul: {k} ×{n}")
        print(f"{count} bozuk dosya, {agree_accept} tanesini ikisi de aynı içerikle kabul etti, {len(diffs)} fark")
        sys.exit(1 if diffs else 0)


if __name__ == "__main__":
    main()
