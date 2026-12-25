#!/usr/bin/env python3
"""Arıza enjeksiyonu: her komut, yaptığı HER dosya sistemi çağrısında bir kez hataya (disk dolu, G/Ç
hatası, izin yok) ve bir kez de SIGKILL'e uğratılır (strace -e inject). Kurallar:

- Girdi ve önceki çıktı ya hiç değişmez ya da yerine tam, açılabilir yeni dosya gelir; yarım dosya yok.
- Hata çıkış koduna yansır: çıktı tam değilse komut "başarılı" demez, panik de yapmaz.
- Hatada geçici dosya kalmaz (SIGKILL'de kalabilir; silme çağrısının kendisi bozulduysa da).
- EINTR (sinyalle kesilme) sonucu değiştirmez.

    scripts/fault_inject.py <kaotik ikilisi> [senaryo...]       (Linux, strace gerekir)
"""
import hashlib
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PW = "kX9#vL2qT!m8Rz4$wP7n"
BIN = Path(sys.argv[1]).resolve()
ENV = {"KAOTIK_PASSWORD": PW, "PATH": os.environ["PATH"], "HOME": "/nonexistent"}
FAULTS = {
    "openat": ["EACCES", "EMFILE", "EINTR", "KILL"],
    "read": ["EIO", "EINTR"],
    "write": ["ENOSPC", "EIO", "EINTR", "KILL"],
    "fsync": ["EIO", "EINTR", "KILL"],
    "syncfs": ["EIO", "KILL"],
    "rename": ["EIO", "KILL"],
    "mkdir": ["ENOSPC", "KILL"],
    "unlink": ["EIO", "KILL"],
    "lseek": ["EIO"],
    "close": ["EIO"],
    "fchmod": ["EPERM"],
    "ftruncate": ["EIO"],
    "copy_file_range": ["EIO", "ENOSYS"],
    "getrandom": ["EIO", "EINTR"],
}
FUTURE = "4102444800"  # 2100
DATA = hashlib.shake_256(b"m").digest(150_000)


def kaotik(d, *a, stdin=None):
    return subprocess.run([BIN, *map(str, a)], cwd=d, env=ENV, capture_output=True, input=stdin)


def ok(d, *a, **k):
    r = kaotik(d, *a, **k)
    assert r.returncode == 0, f"{a}: {r.stderr.decode()}"
    return r


def template(d):
    (d / "m").write_bytes(DATA)
    (d / "old").write_bytes(b"onceki icerik")
    (d / "dir").mkdir()
    (d / "dir" / "alt").mkdir()
    (d / "dir" / "a").write_bytes(DATA[:9000])
    (d / "dir" / "alt" / "b").write_bytes(b"")
    ok(d, "keygen", "-o", "a")
    ok(d, "keygen", "-o", "b")
    ok(d, "sign-keygen", "-o", "s")
    ok(d, "seal", "-i", "m", "-o", "m.kpq", "--to", "a.pub")
    ok(d, "seal", "-i", "dir", "-o", "dir.kpq", "--to", "a.pub")
    ok(d, "encrypt", "-i", "m", "-o", "m.kao", "-m", "kaotik")
    ok(d, "encrypt", "-i", "m", "-o", "m.aes", "-m", "aes")
    ok(d, "repair-create", "-i", "m", "-o", "bad.krep")
    b = bytearray(DATA)
    b[70_000:70_100] = bytes(100)
    (d / "bad").write_bytes(b)
    ok(d, "split", "--key", "a.key", "-o", "p", "--split", "2/3")
    ok(d, "timelock-lock", "-i", "m", "-o", "m.ktl", "--duration", "1s")
    ok(d, "chaff-pack", "-i", "m", "-o", "m.chaff")
    (d / "small").write_bytes(DATA[:4000])
    ok(d, "stego-embed", "--carrier", "m", "-i", "small", "-o", "m.stego")
    ok(d, "seal-switch", "-i", "m", "-o", "m.dms", "--not-after-unix", FUTURE)
    ok(d, "seal", "-i", "m", "-o", "m.t", "--to", "a.pub", "--to", "b.pub", "--threshold", "2")
    ok(d, "plausible-create", "--decoy-input", "m", "-o", "m.den", "--decoy-password", PW)
    (d / "words").write_bytes(ok(d, "paper-backup", "--key", "a.key").stdout)


def opens(name, key="a.key", want=DATA):
    def f(d):
        r = kaotik(d, "open", "-i", name, "-o", "chk", "--key", key)
        good = r.returncode == 0 and (d / "chk").read_bytes() == want
        (d / "chk").unlink(missing_ok=True)
        return good

    return f


def decrypts(name, mode, *opts):
    def f(d):
        r = kaotik(d, "decrypt", "-i", name, "-o", "chk", "-m", mode, *opts)
        good = r.returncode == 0 and (d / "chk").read_bytes() == DATA
        (d / "chk").unlink(missing_ok=True)
        return good

    return f


def is_data(name, want=DATA):
    return lambda d: (d / name).read_bytes() == want


def undone(name, *cmd, want=DATA):
    """Ters komut (`-i name -o chk`) özgün veriyi verir."""

    def f(d):
        r = kaotik(d, *cmd, "-i", name, "-o", "chk")
        good = r.returncode == 0 and (d / "chk").read_bytes() == want
        for x in ("chk", name + ".progress"):
            (d / x).unlink(missing_ok=True)
        return good

    return f


def certified(d):
    r = kaotik(d, "seal", "-i", "small", "-o", "chk", "--to", "a.pub", "--trust", "s.sigpub")
    (d / "chk").unlink(missing_ok=True)
    return r.returncode == 0


def part_opens(d):
    r = kaotik(d, "open", "-i", "m.t", "-o", "chk", "--key", "b.key", "--part", "a.part")
    good = r.returncode == 0 and (d / "chk").read_bytes() == DATA
    (d / "chk").unlink(missing_ok=True)
    return good


def pair(name, card=True):
    """Gizli anahtar bütün; kart varsa ona ait."""

    def f(d):
        r = kaotik(d, "card", "--key", f"{name}.key", "-o", "chk.pub")
        good = r.returncode == 0
        if good and (d / f"{name}.pub").exists():
            good = (d / "chk.pub").read_bytes() == (d / f"{name}.pub").read_bytes()
        (d / "chk.pub").unlink(missing_ok=True)
        return good

    return f


def tree(name):
    def f(d):
        x = d / name
        return (x / "a").read_bytes() == DATA[:9000] and (x / "alt" / "b").read_bytes() == b""

    return f


# ad: (komut, {çıktı: tam mı denetimi}, başarıda bulunması gerekenler)
S = {
    "encrypt": (["encrypt", "-i", "m", "-o", "old", "-m", "kaotik"], {"old": decrypts("old", "kaotik")}),
    "encrypt-aes": (["encrypt", "-i", "m", "-o", "old", "-m", "aes"], {"old": decrypts("old", "aes")}),
    "decrypt": (["decrypt", "-i", "m.kao", "-o", "old", "-m", "kaotik"], {"old": is_data("old")}),
    "decrypt-aes": (["decrypt", "-i", "m.aes", "-o", "old", "-m", "aes"], {"old": is_data("old")}),
    "decrypt-in-place": (["decrypt", "-i", "m.kao", "-o", "m.kao", "-m", "kaotik"], {"m.kao": is_data("m.kao")}),
    "seal": (["seal", "-i", "m", "-o", "old", "--to", "a.pub"], {"old": opens("old")}),
    "seal-in-place": (["seal", "-i", "m", "-o", "m", "--to", "a.pub"], {"m": opens("m")}),
    "seal-repair": (["seal", "-i", "m", "-o", "new", "--to", "a.pub", "--repair", "5"],
                    {"new": opens("new"), "new.krep": lambda d: kaotik(d, "repair-check", "-i", "new").returncode == 0}),
    "open": (["open", "-i", "m.kpq", "-o", "old", "--key", "a.key"], {"old": is_data("old")}),
    "open-dir": (["open", "-i", "dir.kpq", "-o", "yeni", "--key", "a.key"], {"yeni": tree("yeni")}),
    "rekey": (["rekey", "-i", "m.kpq", "-o", "m.kpq", "--key", "a.key", "--to", "b.pub"],
              {"m.kpq": opens("m.kpq", "b.key")}),
    "migrate": (["migrate", "-i", "m.kao", "-o", "m.kao", "--to", "kaotik"], {"m.kao": decrypts("m.kao", "kaotik")}),
    "repair-create": (["repair-create", "-i", "m"],
                      {"m.krep": lambda d: kaotik(d, "repair-check", "-i", "m").returncode == 0}),
    "repair-fix": (["repair-fix", "-i", "bad"], {"bad": is_data("bad")}),
    "keygen": (["keygen", "-o", "k"], {"k.key": pair("k"), "k.pub": pair("k")}),
    "keygen-protect": (["keygen", "-o", "k", "--protect"], {"k.key": pair("k"), "k.pub": pair("k")}),
    "sign": (["sign", "-i", "m", "--key", "s.sigkey"],
             {"m.sig": lambda d: kaotik(d, "verify-sig", "-i", "m", "--pub", "s.sigpub").returncode == 0}),
    "sign-keygen": (["sign-keygen", "-o", "z"], {"z.sigkey": None, "z.sigpub": None}),
    "split": (["split", "--key", "a.key", "-o", "q", "--split", "2/3"],
              {f"q.share{i}": None for i in (1, 2, 3)}),
    "combine": (["combine", "--share", "p.share1", "--share", "p.share3", "-o", "k.key"], {"k.key": pair("k")}),
    "deniable": (["plausible-create", "--decoy-input", "m", "-o", "den", "--decoy-password", PW], {"den": decrypts("den", "kaotik")}),
    "deniable-open": (["plausible-open", "-i", "m.den", "-o", "old"], {"old": is_data("old")}),
    "timelock-lock": (["timelock-lock", "-i", "m", "-o", "old", "--duration", "1s"], {"old": undone("old", "timelock-open")}),
    "timelock-open": (["timelock-open", "-i", "m.ktl", "-o", "old"], {"old": is_data("old")}),
    "chaff-pack": (["chaff-pack", "-i", "m", "-o", "old"], {"old": undone("old", "chaff-unpack")}),
    "chaff-unpack": (["chaff-unpack", "-i", "m.chaff", "-o", "old"], {"old": is_data("old")}),
    "stego-embed": (["stego-embed", "--carrier", "m", "-i", "small", "-o", "old"],
                    {"old": undone("old", "stego-extract", want=DATA[:4000])}),
    "stego-extract": (["stego-extract", "-i", "m.stego", "-o", "old"], {"old": is_data("old", DATA[:4000])}),
    "seal-switch": (["seal-switch", "-i", "m", "-o", "old", "--not-after-unix", FUTURE, "--emergency-key", PW],
                    {"old": undone("old", "unseal-switch")}),
    "unseal-switch": (["unseal-switch", "-i", "m.dms", "-o", "old"], {"old": is_data("old")}),
    "certify": (["certify", "--card", "a.pub", "--with", "s.sigkey", "--label", "a"],
                {"a.pub.cert": certified}),
    "card": (["card", "--key", "a.key", "-o", "new.pub"], {"new.pub": lambda d: (d / "new.pub").read_bytes() == (d / "a.pub").read_bytes()}),
    "revoke": (["revoke", "--key", "a.key", "-o", "a.revoke"], {"a.revoke": None}),
    "paper-restore": (["paper-restore", "-o", "k"], {"k.key": pair("k"), "k.pub": pair("k")}),
    "share-open": (["share-open", "-i", "m.t", "-o", "a.part", "--key", "a.key"], {"a.part": part_opens}),
}


def snapshot(d):
    out = {}
    for p in sorted(d.rglob("*")):
        out[str(p.relative_to(d))] = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "dir"
    return out


def traced(d, cmd, opts):
    log = d.parent / (d.name + ".tr")
    r = subprocess.run(["strace", "-f", "-qq", "-o", log, *opts, BIN, *cmd], cwd=d, env=ENV, capture_output=True,
                       input=(d / "words").read_bytes() if cmd[0] == "paper-restore" else b"")
    return r, log.read_text(errors="replace")


def one(name, tpl, sc, when, fault):
    cmd, outs = S[name]
    what = f"{name}: {sc} #{when} {fault}"
    with tempfile.TemporaryDirectory(prefix="kaotik-fault-") as tmp:
        d = Path(tmp) / "w"
        shutil.copytree(tpl, d)
        before = snapshot(d)
        inj = "signal=KILL" if fault == "KILL" else f"error={fault}"
        r, log = traced(d, cmd, ["-e", f"trace={sc}", "-e", f"inject={sc}:{inj}:when={when}"])
        hit = re.search(r"(.*)\(INJECTED\)" if fault != "KILL" else r"(.*)\+\+\+ killed by SIGKILL", log)
        if not hit:
            return []  # çağrı sayısı koşudan koşuya değişebilir (iş parçacıkları)
        after = snapshot(d)
        bad = []
        err = r.stderr.decode(errors="replace")
        if "error while loading shared libraries" in err:
            return []  # arıza kaotik'e değil dinamik yükleyiciye denk geldi
        if r.returncode == 101 or "panicked" in err:
            bad.append("panik: " + err[:300])
        if fault == "EINTR" and r.returncode != 0:
            bad.append("EINTR hatası: " + err[:200])
        for f, h in before.items():
            if f not in outs and after.get(f) != h:
                bad.append(f"{f} değişti ya da silindi")
        complete = True
        for f, valid in outs.items():
            if after.get(f) == before.get(f):  # eski hâli (ya da hiç yok)
                complete &= False
            elif f not in after:
                bad.append(f"önceki {f} silindi")
            elif fault == "KILL" and f not in before and f.endswith((".key", ".pub", ".sigkey", ".sigpub", ".cert")):
                pass  # yeni ve henüz hiç kullanılmamış anahtar ya da sertifika: öldürülen süreç yarım bırakabilir
            elif valid and not valid(d):
                bad.append(f"{f} yarım ya da bozuk (çıkış {r.returncode})")
        if r.returncode == 0 and not complete:
            bad.append("çıktı yok ama komut başarılı dedi")
        extra = {"bad.damaged"} if name == "repair-fix" else set()  # yerinde onarım özgünü saklar
        left = [f for f in after if f not in before and f not in outs and f not in extra and not any(f.startswith(o + "/") for o in outs)]
        if left and fault != "KILL" and sc != "unlink":
            bad.append(f"artık dosya: {left}")
        call = (hit[1].splitlines() or [""])[-1][:150]
        return [f"{what}: {b}   [{call}]" for b in bad]


def main():
    if not shutil.which("strace"):
        sys.exit("strace gerekli")
    names = sys.argv[2:] or list(S)
    with tempfile.TemporaryDirectory(prefix="kaotik-fault-") as tmp:
        tpl = Path(tmp) / "tpl"
        tpl.mkdir()
        template(tpl)
        jobs = []
        for n in names:
            d = Path(tmp) / f"c-{n}"
            shutil.copytree(tpl, d)
            cmd, outs = S[n]
            r, log = traced(d, cmd, ["-e", "trace=" + ",".join(FAULTS)])
            assert r.returncode == 0, f"{n}: {r.stderr.decode()}"
            for f, valid in outs.items():
                assert (d / f).exists() and (valid is None or valid(d)), f"{n}: {f} hatasız koşuda da geçersiz"
            # Dayanıklılık: elektrik kesintisinde de kaybolmasın. Yeniden adlandırmadan önce içerik,
            # sonra klasör girdisi diske inmeli.
            calls = re.findall(r"^\d+ +(\w+)\(", log, re.M)
            if "rename" in calls:
                i = len(calls) - 1 - calls[::-1].index("rename")
                assert {"fsync", "syncfs"} & set(calls[:i]), f"{n}: içerik diske indirilmeden adlandırıldı"
                assert "fsync" in calls[i:], f"{n}: klasör girdisi diske indirilmedi"
            elif n != "split":
                assert calls.count("fsync") >= 2, f"{n}: yeni dosyanın klasör girdisi diske indirilmedi"
            count = {}
            for m in re.finditer(r"^\d+ +(\w+)\(", log, re.M):
                count[m[1]] = count.get(m[1], 0) + 1
            for sc, faults in FAULTS.items():
                c = count.get(sc, 0)
                # Çok yinelenen çağrılarda (gövde yazma) baş, orta ve son.
                whens = range(1, c + 1) if c <= 24 else [*range(1, 13), c // 2, *range(c - 10, c + 1)]
                jobs += [(n, tpl, sc, w, f) for w in whens for f in faults]
        # CI: her N'inci arıza (başlangıç her koşuda farklı; tohum yazdırılır).
        step = int(os.environ.get("SAMPLE", 1))
        start = int(os.environ.get("SAMPLE_START", random.randrange(step)))
        jobs = jobs[start::step]
        print(f"SAMPLE={step} SAMPLE_START={start}: {len(names)} komut, {len(jobs)} arıza", flush=True)
        with ThreadPoolExecutor(int(os.environ.get("JOBS", os.cpu_count()))) as ex:
            bad = [b for r in ex.map(lambda j: one(*j), jobs) for b in r]
    for b in bad:
        print("FAIL", b)
    print(f"{len(bad)} ihlal")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
