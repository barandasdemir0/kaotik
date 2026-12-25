# Kaotik

Rust ile yazılmış, kuantum sonrası dosya şifreleme kütüphanesi ve komut satırı aracı.
Windows, Linux ve macOS'ta çalışır. Çöp toplayıcı yoktur; `unsafe` kod yalnızca SIMD komutlarında,
belleği güvenli sıfırlamada, işletim sistemi çağrılarında ve C arayüzünde (FFI) kullanılır.

> *Post-quantum file encryption library and CLI in Rust. Keys combine three independent math
> families (X25519 + ML-KEM-1024 + HQC-256); signatures combine Ed25519 + ML-DSA-87 + SLH-DSA.
> Output files carry no header and are indistinguishable from random bytes.*

## Ne yapar?

| Kullanım | Komutlar | Dayandığı matematik |
|---|---|---|
| **Anahtarla şifreleme** (önerilen, parolasız) | `keygen`, `seal`, `open` | X25519 (eliptik eğri) + ML-KEM-1024 (kafes, FIPS 203) + HQC-256 (hata düzelten kod; NIST seçimi, FIPS 207 olarak planlanıyor) |
| **Parolayla şifreleme** | `encrypt`, `decrypt` | Argon2id → üç bağımsız anahtar: 8 katman kaotik + XChaCha20-Poly1305 + AES-256-GCM |
| **İmzalama** | `sign-keygen`, `sign`, `verify-sig` | Ed25519 + ML-DSA-87 (FIPS 204) + SLH-DSA (FIPS 205) |

Her durumda bir saldırganın **birbirinden bağımsız problemlerin hepsini birden** çözmesi gerekir:
biri (örneğin kuantum bilgisayarla X25519) kırılsa bile diğerleri korur.

- **Etiketsiz dosyalar:** yeni `encrypt` (v12) ve `seal` (v4–v7) çıktılarında sihirli sözcük, sürüm
  ya da alıcı sayısı yoktur; ilk bayttan son bayta rastgele veriden ayırt edilemez (Elligator 2 +
  Kemeleon). Dışarıdan yalnızca boyut görünür, o da yuvarlanır (PADMÉ ya da `--size-class`).
- **Boyut sınırı yok:** büyük dosyalar sabit bellekle, tüm çekirdeklerde akış hâlinde işlenir.
- **Eski dosyalar her zaman açılır;** `kaotik migrate` eski biçimleri günceline taşır.

## Hızlı başlangıç

Derleme ([Rust](https://rustup.rs) 1.89 ya da yenisi gerekir; bağımlılıklar depoda, internet gerekmez):

```bash
cargo build --release
# ikili: target/release/kaotik  (Windows: target\release\kaotik.exe)
```

### Anahtarla (önerilen)

Tahmin edilecek bir parola yoktur; anahtar 256 bit rastgeledir.

```bash
kaotik keygen -o ben                                   # ben.key (gizli, 0600) + ben.pub (paylaşılır)
kaotik seal -i belge.pdf -o belge.kpq --to ben.pub     # birden çok --to verilebilir
kaotik open -i belge.kpq -o belge.pdf --key ben.key
```

Başkasına göndermek için onun `.pub` dosyasıyla `seal` edin ve `kaotik fingerprint onun.pub`
çıktısını (onaltılık + 12 kelime) onunla telefonda ya da yüz yüze karşılaştırın.

### Parolayla

```bash
export KAOTIK_PASSWORD='mavi-kedi-yagmur-kalem-orman'  # ya da: --password-file <dosya>
kaotik encrypt -i belge.txt -o belge.kao
kaotik decrypt -i belge.kao -o belge.txt
```

Parola kuralı: en az 16 karakter, yaygın parola listesinde olmamalı ve kalıp farkındalıklı tahmine
göre en az 64 bit güç (sözlük sözcükleri, yıllar, klavye dizileri ve leetspeak düşük puan alır).
`kaotik check-password` gücü gösterir. Rastgele seçilmiş 6 ya da daha çok sözcük en iyisidir (~66 bit ve üstü).
`--password` da kabul edilir, ama süreç listesinde görünebilir.

### İmzalama

```bash
kaotik sign-keygen -o yayin                            # yayin.sigkey (gizli) + yayin.sigpub
kaotik sign -i program.zip --key yayin.sigkey          # program.zip.sig
kaotik verify-sig -i program.zip --pub yayin.sigpub    # üç imzanın üçü de geçerli olmalı
```

Tüm komutlar ve seçenekler: [KULLANIM_KILAVUZU.md](KULLANIM_KILAVUZU.md) ve `kaotik <komut> --help`.

## Parola modları

`encrypt --mode` üç değer alır. Çözerken aynı `--mode` verilir (varsayılan `kaotik`).

| Mod | Ne yapar | Ne zaman |
|---|---|---|
| `kaotik` (varsayılan) | v12: Argon2id (64 MiB) + HKDF-SHA512 → kaotik katmanlar, XChaCha20-Poly1305 ve AES-256-GCM için üç bağımsız anahtar; 1 MiB'lık parçalar, etiketsiz | Genel kullanım |
| `aes` | AES v8: Argon2id + AES-256-GCM, 64 KiB'lık parçalar; başlık, parça sırası ve son parça doğrulanır | Hız öncelikliyse |
| `kyber` | Eski Kyber-768 modu (yalnızca kafes, hibrit değil); gizli anahtar ayrı dosyaya yazılır (`--key-out` / `--key-file`) | Yalnızca uyumluluk; yeni işlerde `seal` kullanın |

`--strong-kdf` (kaotik mod) Argon2id'yi 2 GiB belleğe çıkarır (RFC 9106 birinci öneri). Bu profil
dosyada iz bırakmaz, bu yüzden çözerken de `--strong-kdf` verilmelidir.

`kaotik verify -i dosya` etiketli parolalı dosyaların (AES, Kyber, eski kaotik v2–v11) yapısını
parola olmadan denetler. Etiketsiz dosyalar (`encrypt` v12, `seal` v4–v7) tasarım gereği tanınamaz;
onlar yalnızca doğru parola ya da anahtarla açılarak doğrulanır.

## Öne çıkanlar

- **Birden çok alıcı** (`--to` tekrarlanır), **eşikli açma** (`seal --threshold 2`: K alıcı birlikte açar).
- **Anahtar koruma:** Shamir payları (`keygen --split 3/5`), YubiKey (`--yubikey 2`), TPM 2.0 (`--tpm`),
  parola kilidi (`--protect`), işletim sistemi anahtar zinciri (`--features keyring`), 27 kelimelik kâğıt yedek.
- **Anahtar yaşam döngüsü:** son kullanma (`--expires`), iptal sertifikası (`revoke`), alıcı değiştirme
  (`rekey`), ana anahtarla onaylı kartlar (`certify`, `seal --trust`).
- **Gönderen imzası** şifrenin içinde (`--sign-with`, `--from`).
- **Toplu imza** (kütüphane ve C arayüzü): çok sayıda mesaj tek hibrit imzayla imzalanır, mesaj başına
  yalnızca SHA-512 Merkle kanıtı eklenir (1.024 mesajda en çok 643, bir milyonda 1.284 bayt; tek imza 4.691 bayt).
  Ortak başlık 4.728 bayttır. Mesajların hepsi elde ise (blok, güncelleme paketi) kanıt gerekmez; birkaçı
  için kanıtlar birleştirilir, ortak düğümler bir kez yazılır.
  Güvenlik tek imzanınkiyle aynıdır: [FORMAT.md §6d](FORMAT.md#6d-toplu-imza-bir-hibrit-imza-mesaj-başına-merkle-kanıtı).
- **Klasör şifreleme:** dosya adları ve yapı da gizli.
- **İnkâr edilebilir dosya** (iki parola, iki içerik), **Reed–Solomon onarım verisi** (`--repair 5`),
  **zaman kilidi** (`timelock-lock --duration 24h`).
- **Öz test:** her açılışta bilinen-cevap denetimi (ML-KEM, ML-DSA, HQC dahil).
- `completions` (bash/zsh/fish/powershell/elvish), `man`, `info`, ilerleme çubuğu.

## Güvenlik

Ayrıntılı tehdit modeli: [GUVENLIK_MODELI.md](GUVENLIK_MODELI.md). Bayt düzeyinde biçimler: [FORMAT.md](FORMAT.md).

- **Kriptografik çekirdek:** ML-KEM-1024 ve ML-DSA-87 Cryspen **libcrux** ile çalışır; ML-KEM kodu
  biçimsel olarak doğrulanmıştır (hax/F*). Testler libcrux'u RustCrypto uygulamasıyla rastgele
  girdilerde bayt bayt karşılaştırır; ilkeller NIST ACVP ve HQC resmî vektörleriyle sınanır.
- **Çekirdek / çevre ayrımı:** güvenlik iddiası yalnızca çekirdek modüllere dayanır; sınırı derleyici
  denetler (`cargo build --lib --no-default-features` yalnızca çekirdeği derler).
- **Yan kanallar:** sabit zamanlı S-kutusu ve karşılaştırmalar (dudect ölçümü CI'da); anahtarlar
  kullanımdan sonra sıfırlanır, kilitli bellekte tutulur, core dump kapalıdır.
- **Doğrulama:** Kani biçimsel kanıtları, libFuzzer hedefleri, mutasyon testi, eski biçimlerin sabit
  dosyalarla uyumluluk testi, tekrarlanabilir derleme.
- **Kaotik katman** standart bir şifre değildir ve güvenlik iddiası ona dayanmaz. En içtedir ve
  bağımsız anahtarlıdır: dışındaki iki standart AEAD'den biri sağlam olduğu sürece hiçbir şey sızmaz.
- **Sınırlar:** yazılım bağımsız bir güvenlik denetiminden geçmemiştir. `slh-dsa` ve `hqc-kem`
  bağımlılıkları sürüm adayıdır (sürümleri sabit); hibrit tasarım bu yüzden vardır.

## Performans

Hızlandırmalar biçimleri değiştirmez: eski dosyalar açılır, yeni dosyalar önceki sürümle açılır
(altın vektör testleri).

- Parçalar tüm çekirdeklerde **yerinde** (kopyasız) şifrelenir (`std::thread::scope`); çıktı sıralı yazılır.
- CLI akışlıdır: dosya belleğe alınmaz, geçici dosyaya yazılıp `fsync` + atomik `rename` ile yerine
  konur; hata ya da kurcalamada yarım çıktı kalmaz.
- Kaotik S-kutusu SIMD ile (`pshufb` SSSE3/AVX2, NEON `tbl`) sabit zamanlıdır; aynı çekirdekte 2–4
  kaydın kaotik üreteci iç içe koşar.
- Derleme profili: `lto = "fat"`, `codegen-units = 1`, `opt-level = 3`.

Ölçüm (`cargo run --release --example bench -- 256`, 4 çekirdekli sanal makine):

| İşlem | Hız |
|---|---|
| `seal` / `open` (anahtarla) | ~750–845 / ~690–820 MB/s |
| AES v8 şifrele / çöz | ~720–755 / ~755 MB/s |
| Kaotik v12 şifrele / çöz, 100 MB (CLI) | 22 s / 20,5 s (~5 MB/s) |

Parolalı küçük dosyalarda süreyi Argon2id belirler (64 MiB bellek); bu bilinçli olarak yavaştır.
Kaotik modu tasarım gereği seri bir üreteç sınırlar; çok büyük dosyalar için `seal` ya da `aes` kullanın.

## Geliştirme

```bash
cargo test --release                                   # tüm testler
cargo test --release --no-default-features             # yalnızca kriptografik çekirdek
cargo test --release --test kat                        # resmî NIST / HQC vektörleri
cargo test --release --lib timing -- --ignored --test-threads=1   # zamanlama (dudect)
scripts/compat_check.sh target/release/kaotik          # eski biçimler hâlâ açılıyor mu
scripts/spec_decode.py live target/release/kaotik      # FORMAT.md'den yazılmış ikinci çözücü (Python)
scripts/diff_decode.py target/release/kaotik 60        # bozuk dosyalarda iki çözücü aynı kararı veriyor mu
scripts/fault_inject.py target/release/kaotik          # her dosya çağrısında hata ve SIGKILL (strace)
scripts/ctgrind.sh                                     # sırra bağlı dal / adres var mı (valgrind)
scripts/proverif.sh                                    # protokol kanıtları (proofs/*.pv, ProVerif)
KAOTIK_SEQ=200 cargo test --release --test cli_sequences   # rastgele komut dizileri, veri kaybı arar
```

CI (`.github/workflows/ci.yml`) her değişiklikte şunları çalıştırır: Windows/macOS/Linux testleri,
ARM64 ve 32 bit ARM (qemu), sanal Android telefon ve iPhone, sanal Cortex-M4 ve RISC-V çip, SQLite ve
PostgreSQL eklentileri, yalnızca çekirdek derlemesi, en düşük Rust sürümü (msrv, 1.89), clippy, `cargo audit`, Kani, ProVerif, fuzz duman testi, zamanlama,
sır izi (valgrind), AddressSanitizer, Miri, bağımsız çözücü ve onunla fark karşılaştırması, arıza enjeksiyonu, rastgele komut dizileri,
wasm derlemesi, tekrarlanabilir derleme, vendor bütünlüğü ve sürüm iş akışının kuru koşusu.

Çevrimdışı derleme ve bağımlılık bütünlüğü: [OFFLINE_BUILD.md](OFFLINE_BUILD.md).

## Bağlamalar

| Platform | Nasıl |
|---|---|
| Rust | `kaotik::{hybrid, stream, keystore, passhash, hashsig, ratchet, group}` |
| C / C++ | `cargo build --release --features ffi` → `libkaotik` + [`include/kaotik.h`](include/kaotik.h) (simetrik ve hibrit şifreleme, KEM, imza, toplu imza, SLH-DSA, parola hash'i, Double Ratchet, grup sohbeti). Linux'ta `libkaotik.a` ile statik bağlarken `-Wl,-z,noexecstack` ekleyin |
| Python, C#, Java/Kotlin, Go, Swift, Ruby, PHP | Her biri tek dosya ve yalnızca dilin kendi araçları: [`bindings/README.md`](bindings/README.md). Hepsi CI'de aynı ortak değerleri açar |
| SQLite, PostgreSQL | Şifreli sütun ve parola özeti SQL içinden: [`bindings/sqlite`](bindings/sqlite/README.md), [`bindings/postgres`](bindings/postgres/README.md) |
| Android, iOS | `cargo build --release --features ffi --lib --target aarch64-linux-android` / `aarch64-apple-ios` → C arayüzü; testler sanal telefonda çalışır |
| ESP32-C3, Raspberry Pi Pico, STM32 … | İşletim sistemsiz çipler için çekirdek: [`embedded/README.md`](embedded/README.md) |
| WebAssembly | `--features wasm`, bkz. [`bindings/js/README.md`](bindings/js/README.md) |

## Belgeler

| Belge | İçerik |
|---|---|
| [KULLANIM_KILAVUZU.md](KULLANIM_KILAVUZU.md) | Tüm komutlar, adım adım |
| [GUVENLIK_MODELI.md](GUVENLIK_MODELI.md) | Tehdit modeli, katmanlı savunma, bilinen sınırlar |
| [FORMAT.md](FORMAT.md) | Bayt düzeyinde dosya biçimleri (başka dilde yeniden yazılabilecek kadar) |
| [WHITEPAPER.md](WHITEPAPER.md) | Tasarımın teknik özeti |
| [ROADMAP.md](ROADMAP.md) | Yapılanlar ve kalanlar |
| [OFFLINE_BUILD.md](OFFLINE_BUILD.md) | İnternetsiz derleme |
