"""Çekirdeği sanal çipte çalıştırır ve PC kitaplığıyla iki yönlü karşılaştırır.

Gerekenler: target/release/libkaotik.so (--features ffi), qemu-system-arm / -riscv32, gcc-arm-none-eabi,
gcc-riscv64-unknown-elf + picolibc. Kullanım: python3 embedded/chip_test/run.py [cortex-m4] [riscv32]
"""
import os, re, secrets, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "bindings" / "python"))
import kaotik

CHIPS = {
    "cortex-m4": dict(  # STM32F4, nRF52, Cortex-M4F
        target="thumbv7em-none-eabihf",
        cc="arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16".split(),
        flash=0x0, ram=0x20000000,
        qemu="qemu-system-arm -M mps2-an386".split()),
    "riscv32": dict(  # ESP32-C3 komut kümesi (RV32IMC)
        target="riscv32imc-unknown-none-elf",
        cc="riscv64-unknown-elf-gcc -march=rv32imc_zicsr -mabi=ilp32 -mcmodel=medany -nostdlib".split(),
        libc="/usr/lib/picolibc/riscv64-unknown-elf",
        flash=0x80000000, ram=0x80400000,
        qemu="qemu-system-riscv32 -M virt -bios none".split()),
}
RAM_KB, HEAP_KB = 512, 128


def vectors():
    """PC'de üretilen anahtar, şifreli metin ve imzalar."""
    msg, aad = "merhaba çip".encode(), b"sensor:7"
    key = kaotik.generate_key()
    kem_sk, kem_pk = kaotik.kem_keypair()
    sign_sk, sign_pk = kaotik.sign_keypair()
    slh_sk, slh_pk = kaotik.slh_keypair()
    # Toplu imza: bilgisayar (ör. güncelleme sunucusu) dört parçayı tek imzayla imzalar; çip birini, ikisini
    # birleşik kanıtla ve dördünü kanıtsız doğrular.
    parts = [msg + bytes([i]) for i in range(4)]
    batch_header, batch_proofs = kaotik.batch_sign(sign_sk, parts, aad)
    return dict(BATCH_MSG=parts[2], BATCH_HEADER=batch_header, BATCH_PROOF=batch_proofs[2],
                BATCH_OTHER_PROOF=batch_proofs[1], BATCH_PART0=parts[0], BATCH_PART1=parts[1], BATCH_PART3=parts[3],
                BATCH_MERGED=kaotik.batch_merge(batch_header, [batch_proofs[1], batch_proofs[2]]),
        TEST_SEED=secrets.token_bytes(8), KEY=key, MSG=msg, AAD=aad, SEALED=kaotik.seal(key, msg, aad),
        KEM_SK=kem_sk, KEM_PK=kem_pk, SEALED_TO=kaotik.seal_to(kem_pk, msg, aad),
        SIGN_PK=sign_pk, SIG=kaotik.sign(sign_sk, msg, aad), SLH_PK=slh_pk, SLH_SIG=kaotik.slh_sign(slh_sk, msg, aad))


def run(name, v, work):
    c = CHIPS[name]
    subprocess.run(["cargo", "rustc", "-q", "--offline", "--release", "--features", "capi", "--crate-type", "staticlib",
                    "--target", c["target"]], cwd=HERE.parent, check=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", HERE.parent / "target"))
    elf = work / f"{name}.elf"
    libc = []
    if "libc" in c:  # picolibc'nin kendi bağlayıcı betiği yerine chip.ld
        multi = subprocess.run([*c["cc"], "-print-multi-directory"], check=True, capture_output=True, text=True).stdout.strip()
        libc = [f"-isystem{c['libc']}/include", f"-L{c['libc']}/lib/{multi}", "-lc", "-lgcc"]
    subprocess.run([*c["cc"], "-Os", "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-nostartfiles", f"-I{work}",
                    f"-I{ROOT / 'include'}", HERE / "main.c", target / c["target"] / "release" / "libkaotik_embedded.a", *libc,
                    "-Wl,--gc-sections,--wrap=malloc,--wrap=calloc,--wrap=free,--no-warn-rwx-segments", f"-Wl,-T,{HERE / 'chip.ld'}",
                    *(f"-Wl,--defsym={k}={n}" for k, n in
                      dict(FLASH_ORIGIN=c["flash"], RAM_ORIGIN=c["ram"], RAM_KB=RAM_KB, HEAP_KB=HEAP_KB).items()),
                    "-o", elf], check=True)
    size = subprocess.run(["size", elf], capture_output=True, text=True).stdout.splitlines()[-1].split()[0]
    p = subprocess.run([*c["qemu"], "-nographic", "-semihosting-config", "enable=on,target=native", "-kernel", elf],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    log = p.stdout + p.stderr
    values = {k: bytes.fromhex(h) for k, h in re.findall(r"^(\w+)=([0-9a-f]+)$", log, re.M)}
    print(f"== {name}: flash {int(size) // 1024} KiB")
    print("\n".join(line for line in log.splitlines() if "=" not in line))
    assert p.returncode == 0 and "\ndone" in log, f"{name}: chip test failed ({p.returncode})"
    # Çipin ürettikleri PC'de açılır ve doğrulanır.
    assert kaotik.open(v["KEY"], values["sealed"], v["AAD"]) == v["MSG"]
    assert kaotik.open_from(v["KEM_SK"], values["sealed_to"], v["AAD"]) == v["MSG"]
    assert kaotik.verify(values["sign_pk"], v["MSG"], values["sig"], v["AAD"])
    assert not kaotik.verify(values["sign_pk"], v["MSG"] + b"!", values["sig"], v["AAD"])


with tempfile.TemporaryDirectory() as d:
    v = vectors()
    Path(d, "vectors.h").write_text("".join(
        f"static const uint8_t {k}[] = {{{','.join(map(str, b))}}};\n" for k, b in v.items()))
    for chip in sys.argv[1:] or CHIPS:
        run(chip, v, Path(d))
print("chip test OK")
