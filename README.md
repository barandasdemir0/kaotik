# Kaotik — Rust crypto library and CLI

> **Yeni (uygulamalara gömmek için):** `kaotik::hybrid` (X25519+ML-KEM-1024, Ed25519+ML-DSA-87, XChaCha20-Poly1305), `kaotik::ratchet` (kuantum sonrası, başlığı şifreli Double Ratchet), `kaotik::group` (grup sohbeti), `kaotik::hashsig` (SLH-DSA), `kaotik::stream` (büyük dosyalar), `kaotik::keystore` (anahtar saklama, OS anahtar zinciri), `kaotik::passhash` (Argon2id). Bağlamalar: C (`include/kaotik.h`), Python (`bindings/python`), WebAssembly (`bindings/js`). Ayrıntılar: [GUVENLIK_MODELI.md](GUVENLIK_MODELI.md).

Platform-independent encryption. **Kyber:** NIST FIPS 203 ML-KEM (Kyber-768), kuantum direnci. **Kaotik modu (v9):** bağımsız anahtarlı kaskad — 8 katman hibrit kaotik (permütasyon + S-box) + XChaCha20-Poly1305 + AES-256-GCM. **AES modu:** yalnizca AES-256-GCM (NIST standart), yani kaotik katman bu modda bilincli olarak kapali. Paroladan anahtar: **Argon2id** (yeni dosyalar) veya PBKDF2 (eski dosyalar, geri uyumlu). Windows, Linux, macOS.

Kisa ozet: Kaotiklik bu projede vardir ve ana moddur; sadece `--mode aes` secilirse kaotik katman kullanilmaz.

---

## Programın çalışma mantığı

### Ne şifrelenir?

Program **dosya** (veya veri akışı) şifreler. Yani:

- **Dosya şifreleme:** `--input` ile verdiğin **herhangi bir dosyanın içeriği** şifrelenir. Dosya türü fark etmez: metin (.txt), resim (.jpg, .png), video (.mp4), PDF, zip, vs. Program dosyayı **byte byte** okuyup şifreleyip `--output` ile verdiğin yeni dosyaya yazar.
- **Sadece metin** şifrelemek istersen: metni bir `.txt` dosyasına kaydedip o dosyayı şifreleyebilirsin; veya metni komut satırından borulayıp stdin ile verebilirsin (`echo "gizli metin" | kaotik encrypt --input - --output - ...`).

Özet: **Girdi = bir dosya yolu veya stdin.** Program o girdinin **tüm içeriğini** (ne olursa olsun: metin, ikili veri) şifreler; çıktı da bir dosya veya stdout olur.

---

Program **komut satırı (CLI)** çalışır: `kaotik <komut> <seçenekler>`.

| Komut | Ne yapar |
|-------|----------|
| **encrypt** | Bir dosyayı (veya stdin) şifreler; çıktıyı dosyaya (veya stdout) yazar. Mod: `kaotik`, `aes` veya `kyber`. |
| **decrypt** | Şifreli dosyayı açar; aynı parola ve (Kyber’da) anahtar dosyası gerekir. |
| **verify** | Dosyanın Kaotik formatında olup olmadığını kontrol eder (parola gerekmez, içerik çözülmez). |

**Üç mod:**

1. **kaotik** — Parola → Argon2id → HKDF ile üç **bağımsız** anahtar: 8 katman kaotik (XOR, permütasyon, sabit zamanlı S-box) + XChaCha20-Poly1305 + AES-256-GCM. Gizliliği bozmak için üç katmanın üçü de kırılmalı. v10: 1 MiB'lık parçalar tüm çekirdeklerde, akışlı, boyut sınırı yok. Eski (v2–v9) kaotik dosyalar açılır; `kaotik migrate --to kaotik` ile taşınır.
2. **aes** — Sadece parola + AES-256-GCM, 64 KiB bloklarla (streaming). Büyük dosyalar için uygun.
3. **kyber** — NIST Kyber-768 (kuantum direnci). Şifrelerken bir **anahtar dosyası** (örn. `secret.key`) oluşturulur; bu dosya parola ile korunur. Çözerken hem parola hem bu anahtar dosyası gerekir.

Parola: En az 16 karakter, büyük harf + rakam + özel karakter. İstersen `KAOTIK_PASSWORD` ortam değişkeni ile verebilirsin (komut satırında görünmez).

---

## Nasıl çalıştırılır?

### 1. Derleme (bir kez)

Rust kurulu olmalı ([rustup.rs](https://rustup.rs)). Proje klasöründe:

```bash
cd kaotik
cargo build --release
```

- **Windows:** `kaotik\target\release\kaotik.exe`
- **Linux/macOS:** `kaotik/target/release/kaotik`

Bu dosyayı PATH’e ekleyebilir veya tam yolu ile çağırabilirsin.

### 2. Şifreleme

**Önerilen — parolasız, anahtarla:** `kaotik keygen -o ben`, `kaotik seal -i dosya -o dosya.kpq --to ben.pub`, `kaotik open -i dosya.kpq -o dosya --key ben.key` (yeni anahtarlarda **üç matematik ailesi**: X25519 eğri + ML-KEM-1024 kafes + HQC-256 kod; boyut sınırı yok). Eski bir v2 anahtar için `kaotik card --key ben.key -o ben.pub` üç aileli v3 kartı üretir. Ayrıntı: KULLANIM_KILAVUZU.md §2.0.

Parolalı modlar:

```bash
# Kaotik mod (varsayılan)
kaotik encrypt --input belge.txt --output belge.kaos --password "GüçlüParola16!"

# AES mod (büyük dosyalar)
kaotik encrypt --input video.mp4 --output video.kaos --mode aes --password "GüçlüParola16!"

# Kyber mod (anahtar dosyası oluşur)
kaotik encrypt --input gizli.txt --output gizli.kaos --mode kyber --password "GüçlüParola16!" --key-out benim.key
```

### 3. Çözme

```bash
# Kaotik veya AES
kaotik decrypt --input belge.kaos --output belge_acik.txt --password "GüçlüParola16!" --mode kaotik

# Kyber (anahtar dosyası gerekir)
kaotik decrypt --input gizli.kaos --output gizli_acik.txt --mode kyber --password "GüçlüParola16!" --key-file benim.key
```

### 4. Doğrulama ve yardım

```bash
kaotik verify --input belge.kaos
kaotik --version
kaotik --help
kaotik encrypt --help
```

**Stdin/stdout:** `--input -` ve `--output -` ile borulama yapılabilir (örn. `kaotik encrypt --input - --output - --mode aes --password "..." < dosya.txt > dosya.kaos`).

---

## Son adımlar — hazırlık ve sanal PC'de deneme

### Şu an (kendi bilgisayarında) yapacakların

1. **Proje klasörüne gir:** `cd c:\Users\Baran\Desktop\KaotikSifrelemeGUI\kaotik`
2. **Release derle:** `cargo build --release`  
   → Çıktı: `target\release\kaotik.exe` (Windows)
3. **İsteğe bağlı test:** `cargo test`  
   → Hata yoksa devam et.
4. **Sanal PC’ye taşınacaklar:**  
   - `kaotik.exe` → `target\release\kaotik.exe` dosyasını VM’e kopyala.  
   - İstersen bir test dosyası da hazırla (örn. `test.txt` içine birkaç satır yaz).

### Sanal PC’de (Windows) deneme

1. **kaotik.exe**’yi VM’de bir klasöre koy (örn. `Masaüstü\kaotik` veya `C:\kaotik`).
2. **PowerShell veya CMD** aç; o klasöre geç:  
   `cd Masaüstü\kaotik` (veya `cd C:\kaotik`).
3. **Test dosyası oluştur:**  
   `echo Merhaba bu sifreli olacak > test.txt`
4. **Şifrele:**  
   `.\kaotik.exe encrypt --input test.txt --output test.kaos --password "TestParola16!Ab"`
5. **Doğrula:**  
   `.\kaotik.exe verify --input test.kaos`  
   → "OK: file structure valid." görmelisin.
6. **Çöz:**  
   `.\kaotik.exe decrypt --input test.kaos --output test_acik.txt --password "TestParola16!Ab" --mode kaotik`
7. **Karşılaştır:**  
   `type test_acik.txt`  
   → "Merhaba bu sifreli olacak" (ve boş satır) görünmeli.

Sanal PC’de Rust kurmaya gerek yok; sadece **kaotik.exe** yeterli. Linux VM’de ise orada `cargo build --release` yapıp `target/release/kaotik` kullanırsın (veya Linux için kendi makinede cross-compile edebilirsin).

---

## Build (geliştirici)

Requires Rust (rustup). From the `kaotik` directory:

```bash
cargo build --release
```

Binary: `target/release/kaotik.exe` (Windows) or `target/release/kaotik` (Unix).

**Windows:** Varsayılan olarak MSVC toolchain kullanın (`rustup default stable-x86_64-pc-windows-msvc`). `pqcrypto-kyber` genelde saf Rust/assembly ile derlenir; sorun olursa Visual Studio Build Tools veya `cargo build` hata çıktısına göre ek bağımlılık gerekebilir.

## Offline / Sıfır bağımlılık

Tüm kaynakları projeye alıp internetsiz derlemek için:

1. İlk kez (internet açıkken): `.cargo/config.toml` içinde `offline = true` satırını geçici kapatın, `cargo vendor vendor/` çalıştırın, sonra config’i geri açın.
2. Sonrasında: `.\build_offline.ps1` ile offline derleme.
3. Vendor hash’leri ve tam adımlar: **[OFFLINE_BUILD.md](OFFLINE_BUILD.md)**.

## Usage (özet)

Tüm komut örnekleri yukarıdaki **Nasıl çalıştırılır?** bölümünde. Parola kuralları: en az 16 karakter, bir büyük harf, bir rakam, bir özel karakter; zayıf parola listesinde olmamalı.

**Güvenlik:** Parolayı mümkünse `KAOTIK_PASSWORD` ortam değişkeni ile verin; `--password` işlem listesinde görünebilir. Hassas bellek kullanım sonrası sıfırlanır; Kyber sabit-zamanlı karşılaştırma ve rejection sampling kullanır. Bozuk/zararlı dosyaya karşı: AES chunk boyutu en fazla 16 MiB, Kyber KEM ciphertext uzunluğu sınırlıdır. **Bu yazılım bağımsız bir güvenlik denetiminden geçmemiştir;** yüksek risk senaryolarında dikkatli kullanın. Bağımlılıkları (`cargo update`, güvenlik yamaları) güncel tutun.

### KDF ve nonce/salt politikası

1. Yeni dosyalarda varsayılan KDF `Argon2id` kullanılır: `m_cost=65536` (64 MiB), `t_cost=3`.
2. Eski dosyalar için geri uyumluluk amacıyla `PBKDF2-SHA512` (`500_000` iterasyon) desteklenir.
3. Her yeni şifrelemede rastgele `salt` ve `nonce` üretilir; aynı parola/girdi ile bile metadata tekrar etmez.
4. AES streaming modunda (format v8) her blok için `nonce_for_chunk` ile benzersiz nonce türetilir; başlık, blok sırası ve son-blok bayrağı AAD ile doğrulanır (dosya sonunun kesilmesi tespit edilir).

## Öne çıkanlar

* **Parolasız şifreleme** (`keygen` / `seal` / `open`), birden çok alıcı (`--to` tekrarlanır).
* **Shamir anahtar payları** (`keygen --split 3/5`, `open --share`): k−1 pay matematiksel olarak hiçbir şey söylemez.
* **YubiKey** (`keygen --yubikey 2`): anahtar fiziksel cihaz olmadan açılmaz.
* **Üçlü imza** (`sign-keygen` / `sign` / `verify-sig`): Ed25519 + ML-DSA-87 + SLH-DSA.
* **İmzalı, tekrarlanabilir sürümler** (`.github/workflows/release.yml`, `scripts/reproducible_build.sh`).
* **Gönderen imzası** (`seal/encrypt --sign-with`, `open/decrypt --from`), **PADMÉ boyut gizleme**, **rekey**.
* **Klasör şifreleme** (adlar ve yapı gizli), **son kullanma / iptal**, **kâğıt yedek** (27 kelime), **TPM 2.0**.
* **Üç matematik ailesi** (`seal` v5): alıcının kartı v3 ise dosya anahtarı X25519, ML-KEM-1024 ve HQC-256'ya (NIST FIPS 207, hata düzelten kodlar) birlikte bağlanır. Biri, hatta ikisi kırılsa bile üçüncüsü korur. Maliyet: alıcı başına ~16 KB başlık ve ~6 ms açma.
* **Güçlü Argon2id profili** (`encrypt/decrypt --strong-kdf`): 2 GiB bellek (RFC 9106 birinci öneri); her parola tahmini 32 kat pahalı, dosyada iz bırakmaz.
* **Etiketsiz dosyalar**: yeni `encrypt` (v12) ve `seal` (v4/v5) çıktıları rastgele veriden ayırt edilemez (Elligator 2 + Kemeleon); yalnızca boyut görünür.
* **İnkâr edilebilir dosya** (iki parola), **eşikli şifreleme** (`seal --threshold 2`), **Reed–Solomon onarım verisi** (`--repair 5`), **zaman kilidi** (`timelock-lock --duration 24h`).
* Parmak izi **12 kelime / QR**, klasör tarihleri korunur, ilerleme çubuğu, `completions` ve `man`.
* **Öz test** her açılışta; **Kani** biçimsel kanıtları; Windows/macOS/Linux imzalı sürümler + SBOM + SLSA kökeni.
* Ayrıntılar: [KULLANIM_KILAVUZU.md](KULLANIM_KILAVUZU.md), güvenlik: [GUVENLIK_MODELI.md](GUVENLIK_MODELI.md), bayt düzeyinde biçimler: [FORMAT.md](FORMAT.md).

## Performans

Rust'ta çöp toplayıcı (GC) yoktur: bellek sahiplik kurallarıyla derleme anında yönetilir, duraklama olmaz.
Gizli veri taşıyan tamponlar `Zeroizing` ile kapsam bitince sıfırlanır. Hızlandırmalar biçimleri **değiştirmez**:
eski dosyalar açılır, yeni dosyalar eski sürümle açılır (altın vektör testleri `src/chaotic.rs`).

* **Paralel parça şifreleme** (`src/par.rs`, yalnızca `std::thread::scope`, `unsafe` yok): AES v8, `seal/open`
  ve parola kilitli akış parçaları tüm çekirdeklerde, **yerinde** (kopyasız) şifrelenir; çıktı yine sıralı yazılır.
  wasm gibi tek iş parçacıklı hedeflerde otomatik olarak sırayla çalışır.
* **Akışlı CLI**: ek katman (canary/poison/polymorphic/deadman) yoksa dosya belleğe alınmadan akıtılır
  (sabit bellek), çıktı geçici dosyaya yazılıp `fsync` + atomik `rename` ile yerine konur; hata/kurcalamada yarım çıktı kalmaz.
* **Kaotik mod**: her katmanın dizisi bir kez üretilir (eskiden iki), 8n baytlık dizi hiç saklanmaz (yalnızca 4n
  baytlık Fisher–Yates seçimleri), permütasyon veri üzerinde yerinde uygulanır, üreteç/özetleme ayrı iş
  parçacıklarında ve bir sonraki katman bir öncekiyle eşzamanlı üretilir; çözmede saklanmayan katmanlar kontrol
  noktalarından paralel yeniden üretilir. `tent` adımı dalsızdır (veri-bağımlı zamanlama yok).
* **SIMD S-kutusu**: sabit zamanlı yerine koyma `pshufb` (SSSE3/AVX2) ve NEON `tbl` ile; tablo yazmaçlarda,
  her bayt için 16 alt tablonun hepsine bakılır. Tarama döngüsünden ~100× hızlı, hâlâ sabit zamanlı
  (dudect testi, ARM64 qemu altında CI'da).
* **İç içe üreteçler**: kaotik üreteç seri bir zincirdir; aynı çekirdekte 2–4 kaydın üreteci iç içe koşar
  (çekirdeğin boş çarpma birimleri kullanılır, ~1,6×). Çıktı bayt bayt aynıdır: önceki sürüm yeni dosyaları açar.
* **Derleme profili**: `lto = "fat"`, `codegen-units = 1`, `opt-level = 3`, sembolsüz.

Ölçüm (`cargo run --release --example bench -- 256`, 4 çekirdekli sanal makine, 256 MiB; kaotik 64 MiB):

| İşlem | Önce | Sonra |
|------|------|-------|
| `seal` / `open` (parolasız, ML-KEM-1024 + X25519) | 602 / 483 MB/s | ~750–845 / ~690–820 MB/s |
| AES v8 şifrele / çöz (+Argon2id) | 614 / 494 MB/s | ~720–755 / ~755 MB/s |
| Kaotik şifrele 64 MiB | 182 s | 31 s (v10, sabit zamanlı S-box dahil) |
| Kaotik çöz 64 MiB | ölçülemedi (>3 dk) | 29 s |
| Kaotik v12 şifrele / çöz 100 MB (CLI) | 33 s / ~33 s | 22 s / 20,5 s (SIMD S-kutusu + iç içe üreteçler) |

Parola kilitli PQ akışı (~210–240 MB/s) ve küçük dosyalar Argon2id (64–256 MiB bellek) ile sınırlıdır: bu bilinçli
olarak yavaştır (parola tahminini pahalı kılar). Kaotik modun kalan süresi tasarım gereği seri olan dizi üretecidir;
büyük dosyalar için `seal` veya `aes` kullanın.

## Tests

```bash
cargo test
cargo test --release -- --ignored   # kaotik boyut limiti testi (257 MiB)
```

## CI

GitHub Actions: `.github/workflows/ci.yml` — `cargo test --release --features ffi`, Python bağlama testi, `cargo audit` (haftalık da çalışır).

## C FFI

Python/Go/C gibi dillerden çağrı için:

```bash
cargo build --release --features ffi
```

Oluşan kütüphanede `kaotik_encrypt_aes`, `kaotik_decrypt_aes`, `kaotik_verify_file` export edilir. Header üretmek için `cbindgen` kullanılabilir.

## WASM

`wasm` feature ile (Kyber hariç) `wasm32-unknown-unknown` hedeflenebilir. Bazı bağımlılıklar WASM’de sınırlı olduğu için ayrı bir feature/alt crate ile denemeniz gerekebilir.

## Notlar ve sınırlamalar

| Konu | Açıklama |
|------|----------|
| **Integer kaotik çekirdek** | Kaotik modda f64 yerine tam sayı tabanlı durum geçişleri kullanılır. Bu, platformlar arası deterministik davranışı güçlendirir ve sayısal farklılık riskini düşürür. |
| **Kaotik + büyük dosya** | v10 akışlıdır (sabit bellek, sınır yok) ama kaotik üreteç yavaştır (~2 MB/s, 4 çekirdek). Çok büyük dosyalar için `seal` veya `aes` daha hızlıdır. |
| **S-box determinizm** | S-box sıralaması artık eşit `f64` değerlerde indeks ile kırılıyor; platformlar arası aynı girdi → aynı S-box. |
| **Zayıf parola listesi** | Yalnızca sınırlı sayıda yaygın parola engelleniyor. Yüksek güvenlik ortamlarında harici liste (örn. rockyou) veya parola gücü (zxcvbn) entegrasyonu düşünülebilir. |
| **cargo test (Windows)** | `pqcrypto-kyber` genelde ek C derleyici gerektirmez. Testler çalışmıyorsa MSVC toolchain ve güncel Rust sürümü kullanın. |
