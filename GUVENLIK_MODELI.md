# Kaotik Güvenlik Modeli ve Yol Haritası (uzun vadeli koruma)

## Dürüst çerçeve

Hiçbir sistem “100 yıl kesin kırılmaz” garantisi veremez — bunu vaat eden herkes yanılıyordur.
Ulaşılabilecek en iyi hedef şudur:

1. **Matematik:** Bilinen her saldırıya (kuantum dahil) karşı büyük güvenlik payı olan, kamuya açık
   ve on yıllardır analiz edilen algoritmalar kullanmak.
2. **Hibritlik:** Birbirinden bağımsız zor problemlere (iki ya da üç aile) aynı anda dayanmak; biri kırılırsa diğerleri korur.
3. **Çevikleştirme (crypto-agility):** Her biçimin sürümü anahtar türetme etiketlerine ve doğrulanan
   ek veriye bağlıdır (etiketsiz dosyalarda dışarıdan görünmez); yarın bir algoritma zayıflarsa
   veri `kaotik migrate` ile yeni biçime taşınabilir.
4. **Gerçekçi tehdit:** Pratikte saldırılar matematiği değil cihazı, parolayı, anahtar saklamayı ve
   insanı hedef alır. Uzun ömürlü güvenlik çoğunlukla burada kazanılır/kaybedilir.

> Yapay zekâ ile “tersine mühendislik” konusu: Modern kripto **gizliliğe değil anahtara** dayanır
> (Kerckhoffs ilkesi). Kaynak kodu herkes görebilir; anahtar yoksa çözülemez. Bu yüzden kodu
> gizlemek koruma sağlamaz; anahtarı ve cihazı korumak sağlar.

## Kütüphanede olanlar

| Modül | İşlev | Algoritma | Dayandığı varsayım |
|-------|-------|-----------|--------------------|
| `hybrid` | Simetrik `seal`/`open` | XChaCha20-Poly1305, 256-bit | Grover sonrası ~128 bit |
| `hybrid` | Anahtar anlaşması, `seal_to` | X25519 **+** ML-KEM-1024 (FIPS 203), X-Wing tarzı birleştirici | Eğri **ve** kafes |
| CLI `seal` v5/v7 | Dosya anahtarı sarma | X25519 + ML-KEM-1024 **+** HQC-256 (NIST seçimi, FIPS 207 olarak planlanıyor) | Eğri, kafes **ve** kod |
| `hybrid` | İmza | Ed25519 **+** ML-DSA-87 (FIPS 204); ikisi de doğrulanmalı | Eğri **ve** kafes |
| `batchsig` | Toplu imza: çok mesaja tek imza | Hibrit imza (ayrı suite) + SHA-512 Merkle ağacı, 64 baytlık düğüm, toplu iş tuzu ve konum etiketi | Hibrit imza **ve** SHA-512 çakışma direnci (2^256; kötü niyetli imzacı da iki mesajı aynı yaprağa düşüremez) |
| `hashsig` | Kök kimlik imzası | SLH-DSA-SHAKE-256s (FIPS 205) | Yalnızca hash (en muhafazakâr) |
| `ratchet` | Birebir sohbet | KEM tabanlı Double Ratchet + **başlık şifreleme** + imzalı ön anahtar + karşılıklı kimlik doğrulama | İleri gizlilik + ele geçirme sonrası iyileşme |
| `group` | Grup sohbeti | Sender Keys + hibrit imza (her mesaj imzalı), dağıtım birebir ratchet üzerinden | İleri gizlilik; çıkışta yeniden anahtarlama |
| `stream` | Büyük dosya/akış | STREAM (parça + son-parça bayrağı), `seal_stream_to` | Kesme/sıra değiştirme tespiti |
| `keystore` | Anahtar saklama | Argon2id (256 MiB) kutusu; `--features keyring` ile OS anahtar zinciri | Parola gücü / OS güvenliği |
| `passhash` | Giriş parolaları | Argon2id PHC, `needs_rehash` | Parola gücü |
| (eski) | Dosya modları | Kaotik / AES-GCM / Kyber-768 | Geri uyumluluk |

### Bağlamalar

| Platform | Nasıl |
|----------|-------|
| Rust | `kaotik::{hybrid, batchsig, ratchet, group, stream, keystore, passhash, hashsig}` |
| C / C++ | `cargo build --release --features ffi` → `libkaotik.{so,dylib,a}` / `kaotik.dll` + `include/kaotik.h` |
| Python, C#, Java/Kotlin, Go, Swift, Ruby, PHP | `bindings/` (her biri tek dosya, dilin kendi araçları; bkz. `bindings/README.md`) |
| Web / Node / Deno | `cargo build --target wasm32-unknown-unknown --features wasm --lib` + `wasm-bindgen` (bkz. `bindings/js/README.md`) |

### Çekirdek ve çevre

Güvenlik iddiası yalnızca **çekirdeğe** dayanır; geri kalan her şey çekirdeğin üstüne kurulur.

| | Modüller |
|---|---|
| Çekirdek | `crypto`, `entropy`, `hybrid`, `stealth`, `hashsig`, `signfile`, `frame`, `stream`, `format`, `cascade`, `chaotic`, `par`, `keyfile`, `keystore`, `paper`, `shamir`, `memlock`, `passhash`, `password`, `selftest`, eski biçim okuyucuları (`nist_kyber`) |
| Çevre (`extras`) | `archive`, `cert`, `date`, `group`, `qr`, `ratchet`, `repair`, `timelock`; ayrıca CLI (`main`, `cli_ext`), `ffi`, `wasm` |

- Sınırı **derleyici** denetler: `cargo build --lib --no-default-features` yalnızca çekirdeği derler.
  Çekirdekten bir çevre modülüne tek bir başvuru eklenirse bu derleme kırılır. CI'daki
  `core-only` işi çekirdeği bu hâliyle clippy'den geçirir ve tüm testlerini çalıştırır.
- Çevre çekirdeği kullanır, çekirdek çevreyi kullanmaz: örneğin onarım (`repair`) ya da timelock
  modülündeki bir hata, `seal` / `open` şifrelemesini değiştiremez.
- Varsayılan derleme (`extras` açık) önceki hâliyle aynıdır; CLI ve bağlamalar değişmedi.

## Uygulama türüne göre kullanım

- **Sohbet uygulaması:** Her kullanıcı bir KEM + imza anahtar çifti üretir; açık anahtarlar sunucuda
  yayınlanır. Oturum açılışında `kem_encapsulate` ile ortak sır → `derive_subkey` ile yön bazlı anahtarlar
  → her mesaj `seal(key, msg, aad = sohbet_id||gönderen||sıra_no)`. Kimlik doğrulama için `sign/verify`.
  Daha iyisi: `ratchet::Session` — her mesaj ayrı anahtar, her turda yeni KEM anahtarı.
  Oturum durumu `export(cihaz_anahtarı)` ile şifreli saklanır; cihaz anahtarı `keystore::os::device_key`
  (Linux keyutils yeniden başlatmada silinir: cihaz anahtarının `keystore::lock` ile parolalı yedeğini alın).
  Kullanıcılar birbirinin kimlik anahtarını bir kez yüz yüze/QR ile doğrulamalıdır (MITM'e karşı tek gerçek önlem).
  Başlatan taraf sunucudan gelen ön anahtar paketinin sahibini (`PrekeyBundle::identity`, C'de
  `kaotik_prekey_bundle_identity`, JS'de `prekeyBundleIdentity`) rehberle karşılaştırmalıdır:
  `initiate` yalnızca paketin kendi içindeki kimlikle imzalandığını denetler.
  Not: KEM tabanlı (şifreli) başlık her mesajda ~3,2 KiB ek yük getirir (kuantum güvenliğinin bedeli).
- **Grup sohbeti:** Her üye `group::GroupSender` oluşturur, `distribution()` çıktısını her üyeye birebir
  `ratchet::Session` ile gönderir; mesajlar bir kez şifrelenip herkese yayınlanır. Üye çıkınca herkes yeni
  `GroupSender` üretip dağıtır. Grup mesajı başına ~4,6 KiB hibrit imza vardır.
- **Giriş parolaları:** Sunucuda yalnızca `hash_password` çıktısı; `verify_password` ile kontrol.
- **Parola kasası / gizli notlar:** Ana parola → Argon2id → kasa anahtarı; kayıtlar `seal` ile.
- **Dosya:** `seal_to` (alıcı açık anahtarıyla) veya mevcut CLI modları.

## Adım adım yol haritası

- [x] 1. FFI bellek taşması kapatıldı; tamponlar kütüphane tarafından ayrılıyor, panic yakalanıyor.
- [x] 2. Ham anahtarla `seal/open` (parola kuralı ve yapay bekleme yok).
- [x] 3. Parola hash/doğrulama (Argon2id PHC).
- [x] 4. Hibrit KEM (X25519 + ML-KEM-1024) ve hibrit imza (Ed25519 + ML-DSA-87).
- [x] 5. Çevrimdışı vendor derlemesi onarıldı, `target/` git'ten çıkarıldı.
- [x] 6. PQ Double Ratchet (`ratchet`): imzalı ön anahtar, karşılıklı kimlik doğrulama, sırasız teslim, replay reddi, hatada durum geri alma, şifreli dışa aktarma.
- [x] 7. SLH-DSA-SHAKE-256s (`hashsig`) — kök kimlik anahtarları için.
- [x] 8. Bağlamalar: C ABI (ratchet dahil), Python, WebAssembly.
- [x] 9. Akış şifreleme (`stream`): sabit bellek, kesme/ekleme/sıra saldırılarına dayanıklı.
- [x] 10. Anahtar saklama (`keystore`): Argon2id kutusu + OS anahtar zinciri (Keychain / Credential Manager / keyutils).
- [x] 11. Fuzz hedefleri (`fuzz/`), CI: 3 işletim sistemi test, wasm derleme, `cargo audit`, fuzz duman testi.
- [x] 12. Ratchet başlık şifreleme (meta veri: tur ve mesaj numaraları, KEM anahtarları gizli).
- [x] 13. Grup sohbeti (`group`, Sender Keys + hibrit imza), FFI ve wasm dahil.
- [x] 14. Sabit-zaman duman testi: `cargo run --release --example ct_check` (dudect / Welch t-testi).
- [x] 15. Fuzz'lar gerçekten çalıştırıldı (cargo-fuzz, nightly); CI'da her PR'da tekrar koşar.
- [x] 16. `vendor_hashes.txt` taşınabilir biçimde yeniden üretildi; CI'da `scripts/vendor_hashes.sh --check`.
- [x] 17. Masaüstü arayüzü (Tauri) kaldırıldı: proje kriptografi çekirdeğine odaklanır; saldırı yüzeyi küçüldü.
- [x] 18. İç güvenlik taraması (Aralık 2026) — bkz. aşağıdaki "Kapatılan açıklar".
- [x] 19. Üç matematik ailesi (seal v5/v7: + HQC-256), etiketsiz biçimler (v12, seal v4–v7).
- [x] 20. ML-KEM / ML-DSA'nın biçimsel olarak doğrulanmış libcrux'a taşınması; çekirdek / çevre ayrımı.
- [x] 21. Mutasyon testiyle test boşluklarının kapatılması (sürüyor; bkz. ROADMAP.md).
- [ ] 22. Bağımsız güvenlik denetimi (henüz yapılmadı).

### Kapatılan açıklar (iç tarama, Aralık 2026)

Önem sırasına göre (aynı önemdekiler bulunma sırasıyla).

| Önem | Bulgu | Düzeltme |
|------|-------|----------|
| Kritik | CLI ek katmanları (`--quantum-canary`, `--polymorphic`, `--entropy-poison`, `chaff-*`, `stego-*`, dead-man acil anahtarı) dosyaya parolanın **tuzsuz/hızlı SHA-256** özetinden türetilmiş etiket yazıyordu → Argon2id atlanıp parola SHA-256 hızında kaba kuvvetle denenebiliyordu. | v2 biçimleri: dosya başına tuz + Argon2id + HKDF, HMAC-SHA256 etiket, sabit zamanlı karşılaştırma. v1 dosyalar yalnızca okunur. |
| Yüksek | AES modu (v4) parçaları birbirine ve başlığa bağlı değildi → **dosya sonu kesilerek** (son parçalar atılıp sonlandırıcı eklenerek) eksik veri "başarılı" çözülüyordu; KDF baytı doğrulanmıyordu. | Format v8: başlık + parça no + son-parça bayrağı AAD; kesme/ekleme/sıra/başlık değişikliği reddedilir. v4 okunmaya devam eder. |
| Yüksek | Kaotik modu ~8 KiB'den büyük her dosyada "HKDF expand failed" ile başarısız oluyordu (belgelenen sınır 256 MiB). | Bloklu türetme; küçük dosyalarda çıktı birebir aynı (geri uyumlu). |
| Yüksek | Kaotik mod (v5): kaotik katmanlar parolayla doğrudan (tuzlu ama **hızlı SHA-256**) anahtarlanıyordu; AES ve kaotik katmanın anahtarları aynı paroladan, bağımsız değil. AES kırılsaydı parola Argon2id atlanarak kaotik katman üzerinden denenebilirdi. | Kaotik v9: tek Argon2id + HKDF-SHA512 ile üç bağımsız anahtar; kaotik + XChaCha20-Poly1305 + AES-256-GCM kaskadı, başlık AAD. Gizlilik için üç katmanın üçü de kırılmalı. v2–v5 okunur, `migrate --to kaotik` ile taşınır. |
| Yüksek | `chaff-pack` yükü düz metin yazıyordu ve sahte paketler sıra numarasından ayırt ediliyordu: parolasız herkes yükü geri alıyordu. | CHFF3: yük AES-256-GCM ile şifreli, sahte paketler gerçeklerle aynı sıra ve uzunlukta. CHFF1/2 okunur. |
| Yüksek | Çok alıcılı ve eşikli seal dosyaları gövdeyi tek bir dosya anahtarına bağlamıyordu: kötü niyetli gönderen her alıcıya kendi stanzasında farklı anahtar verip **farklı içerik** gösterebiliyordu (v2/v3 ucuz, v4/v5 çerçeve yapısı yüzünden ≈ 2⁵⁶); eşikli dosyada sahte bir parça başka anahtar verdirebiliyordu. | v6/v7: başlığın sonunda dosya anahtarının özeti. Yeni anahtarlar (gizli anahtar v3, kart v4) yalnızca bağlı dosyaları açar: eski sürümler v4 karta yazamadığı için sürüm düşürme (kartın sürüm baytını değiştirip v5 yazmak) reddedilir. Fazladan paylar aynı polinomda olmalı. Eski anahtarlar ve dosyalar aynen açılır. |
| Yüksek | `stego-embed` taşıyıcının bütün baytlarına (resim başlığı, PNG sıkıştırması ve sağlama değerleri dahil) yazıyordu: çıktı resim olarak açılmıyor ve gizlemeyi ele veriyordu. Uzunluk alanı düz yazılıyordu (üst baytları sıfır: istatistik izi), yük doğrulanmıyordu ve en düşük bit doğrudan yazılıyordu (ki-kare / RS çözümlemesiyle bulunur). | Stego v3 (PNG, BMP, PPM/PGM): yalnızca renk değerlerinin LSB'leri, resim geçerli kalır; uzunluk maskeli, yük ChaCha20-Poly1305 ile şifreli ve doğrulanmış (Argon2id + HKDF anahtar); ±1 LSB eşleme, yön rastgele. JPEG/GIF/WebP reddedilir. Eski bayt biçimi okunur. |
| Orta | `--quantum-canary` ile çözerken katman başlığı silinirse kontrol sessizce atlanıyordu. | Katman zorunlu. |
| Orta | `chaff-unpack` / `stego-extract` / `plausible-open` zararlı başlıkla devasa bellek ayırma veya tamsayı taşması (panik). | Sınır ve taşma denetimleri. |
| Orta | Ratchet: atlanmış her anahtar için başlık çözme denemesi (≤2000 AEAD/mesaj) → sahte mesajla CPU DoS. | Her farklı başlık anahtarı bir kez denenir. |
| Orta | Kaotik / Kyber çözmede sınırsız `read_to_end` → bellek tüketimi. | Okuma sınırı. |
| Orta | Parola kuralı yalnızca bileşime bakıyordu; `TestPassword123!@#` gibi yapay zekâ tahmincilerinin ilk denediği parolalar kabul ediliyordu. | Kalıp farkındalıklı güç ölçümü (sözlük, leetspeak, yıl, klavye dizisi, tekrar); yeni şifrelemede ≥64 bit. Çözmede uygulanmaz (eski dosyalar açılır). |
| Orta | Kaotik S-box `sbox[gizli_bayt]` tablo okuması: aynı makinedeki süreç/VM önbellek zamanlamasıyla ara değerleri izleyebilirdi. | Sabit zamanlı S-box: her baytta tablonun tamamı taranır, seçim `subtle` maskesiyle. Çıktı birebir aynı. |
| Orta | Argon2id çalışma belleği (64–256 MiB, paroladan türetilmiş ara bloklar) crate tarafından **sıfırlanmadan** serbest bırakılıyordu (`crypto`, `keystore`, `passhash`). | Bellek bizim tarafımızdan ayrılıp kullanım sonrası sıfırlanıyor (`argon2` `zeroize` özelliği). |
| Orta | Seal v5: HQC `u` vektörünün paritesi her zaman açık anahtardaki `s`'ninkine eşitti → kartı bilen dosyanın kendisine şifrelendiğini rastgele bayttan ayırt edebiliyordu. | `u` yarı olasılıkla tüm-birler vektörüyle çevrilir; çözücü geri çevirir. Eski dosyalar aynen açılır. |
| Orta | Dosya imzası (`sign`) sertifika iletisiyle başlayan içeriği imzalayabiliyordu → sahte kart sertifikası; ters yönde sertifika imzası dosya imzası diye doğrulanıyordu. | İki yönde de reddedilir. |
| Orta | 885'ten fazla alıcılı imzalı seal dosyası yazılıyor ama SIG çerçeve sınırı (64 KiB) yüzünden açılamıyordu. | SIG sınırı 128 KiB (1024 alıcı); yazıcı sınırı aşan bağlamı reddeder. |
| Orta | `--mutating`: durum sonraki şifrelemeyle ilerlediği için eski dosyalar açılamıyordu; `migrate` klasör bilgisini ve imzayı düşürüyordu. | Tohum geçmişi (`.kaotik_mutation_state`); migrate klasörü korur, imzayı yalnızca aynı anahtarla (ya da `--new-signer`) yeniden atar. |
| Orta | `--mutating` durum/geçmiş dosyalarının okunması sembolik bağı izliyordu: `/dev/zero`'a bağ belleği tüketiyor, FIFO süreci asıyordu. | O_NOFOLLOW + O_NONBLOCK, yalnızca normal dosya, boyut sınırı. |
| Orta | Parola tahmincisi tek karakter eklenince zayıf kalıbı kabul ediyordu (`AaBbCcDdEeFfGgHhX`); ters kelimeleri ve küçük Unicode alfabelerini (`şçıüöü…`) tanımıyordu. | İç içe dizi koşulu, ters çevirme, alfabe büyüklüğü üst sınırı, kelime/dizi önceliği. |
| Orta | Zaman kilidi hızı duvar saatiyle ölçülüyordu: meşgul makinede kilit birkaç kat kısa kalıyordu. | İş parçacığı CPU zamanıyla ölçülür. |
| Orta | `migrate` inkâr edilebilir dosyanın diğer yarısını sessizce siliyordu. | Reddedilir (`plausible-create` ile yeniden kurun). |
| Orta | `keygen --tpm`: PIN ya da PCR politikası yoktu; bilgisayar çalınırsa TPM anahtarı açıyordu. | `--tpm --protect`: PIN (Argon2id; TPM yetkisi ve dosya anahtarı ondan türer, yanlış PIN TPM deneme kilidine sayılır); `--tpm-pcr`: önyükleme zinciri değişince açılmaz. v1 TPM dosyaları açılır. |
| Düşük | Bilinmeyen KDF baytı sessizce PBKDF2'ye düşüyordu. | Reddedilir. |
| Düşük | FFI `emit`: `into_boxed_slice` yeniden ayırınca düz metin heap'te sıfırlanmadan kalıyordu. | Kopyala + sıfırla. |
| Düşük | CLI: Kyber gizli anahtar ve çözülmüş çıktılar herkesçe okunur izinle yazılıyordu; chaff/stego/plausible parolayı yalnızca komut satırından alıyordu. | 0600 izin; `KAOTIK_PASSWORD` / `KAOTIK_DECOY_PASSWORD` / `KAOTIK_HIDDEN_PASSWORD`. |
| Düşük | `passhash::verify_password` kayıttaki parametreleri sınırsız kabul ediyordu (zararlı kayıt → aşırı bellek/süre). | m ≤ 1 GiB, t ≤ 64, p ≤ 16. |
| Düşük | CLI süreci çökerse bellek (anahtar/düz metin) core dump olarak diske yazılabilirdi; aynı kullanıcının süreçleri belleği okuyabilirdi. | Core dump kapalı; Linux'ta `PR_SET_DUMPABLE=0`. |
| Orta | Gizli veriden kopyalar bellekte kalıyordu: AES nesnesi ham anahtarı, Kyber kipi ve C arayüzü düz metni, anahtar bölme ana tohumu serbest bırakılan öbekte; ML-KEM/imza tohumları, dosya anahtarı ve küçük dosyanın düz metni yığında. | Uzun ömürlü anahtarlar kutuda taşınır, bağımlılıkların `zeroize` özelliği açık, her gizli işlemden sonra yığın sıfırlanır. `tests/secret_residue.rs` serbest bırakılan her öbeği, `tests/process_memory.rs` sürecin bütün yazılabilir belleğini tarar. |
| Orta | Yığın silmesi 64 KiB derindi; ML-DSA imzası ~210, HQC ~190, SLH-DSA ~150 KiB iniyor. Ara değerleri (`y`, `s1`, `s2`, seyrek vektörler) onun altında kalıyordu. | Her işlem indiği derinliğin tamamını siler (`crypto::clean_depth`). `secret_operations_wipe_all_the_stack_they_used` yığını önce boyar, sonra sıfırlanmamış bayt arar; aynı denetim sanal çiplerde de yapılır. |
| Orta | Kilitli iki anahtar aynı bellek sayfasındaysa birini bırakmak ötekinin kilidini de açıyordu (`munlock` sayaç tutmaz) → anahtar takas dosyasına yazılabilirdi. | Sayfa başına sayaç; kilit son anahtarla birlikte açılır. |
| Orta | C doğrulama işlevleri iç hatada 3 döndürüyordu: `if (kaotik_verify(...))` bunu "geçerli" sayardı. | Yalnızca kesin geçerlide 1, diğer her durumda 0. |
| Düşük | `--key-out`: çıktı yerine konduktan sonra gelen sinyal anahtarı siliyordu; aynı-dosya denetimi sabit bağla atlatılıyordu; FFI/wasm genel imza API'si kütüphane içi bağlamları (`kaotik…`) imzalayabiliyordu. | Sinyal kaydı yerine koymadan önce bırakılır; aygıt+inode karşılaştırması; iç bağlamlar reddedilir. |
| Düşük | Parola tahmincisi çok uzun girdide ikinci dereceden yavaşlıyordu (`--password-file` ile 120 KB ≈ 12 s); `--mutating` durum dosyaları çalışma dizinindeki sembolik bağı izleyip gösterdiği dosyayı eziyordu. | İlk 1024 karakter değerlendirilir; durum dosyaları O_NOFOLLOW ile açılır. |
| Düşük | CLI çıktıları yerinde yazılıyordu: hata ya da kesilmede yarım düz metin / bozuk hedef kalıyordu. | Geçici dosya + fsync + rename; sonlandırıcı sinyalde geçici dosya silinir, klasör açılırken sinyal bitişe ertelenir. |
| Bağımlılık | `curve25519-dalek` (RUSTSEC-2026-0620), `ctutils` (RUSTSEC-2026-0385). | Güncellendi. |

Kriptografik olmayan (yalnızca kolaylık) özellikler — güvenlik sağladıkları varsayılmamalı:
- **Dead-man switch:** son kullanma tarihi düz başlıkta ve sistem saatine bağlı; başlık silinerek veya saat
  geri alınarak aşılır.
- **`--mutating`:** tohum, önceki *şifreli* çıktının SHA-256 özetidir; o dosyayı gören herkes bilir.
  Çalışma dizinindeki `.kaotik_mutation_state` (0600), `--mutating` ile üretilen her dosyanın özetini
  ve sırasını tutar: ele geçirilirse hangi dosyanın bu makinede, kaçıncı sırada üretildiğini gösterir.
- **Zaman kilidi (`timelock-lock`):** RSW bulmacası 2048 bitlik RSA modülüne dayanır; kuantum
  bilgisayar (Shor) N'yi çarpanlarına ayırıp dosyayı hemen açar. Kuantum sonrası değildir.
- **`--gps` / `--time-slot`:** düşük entropili bağlam; parolanın yerine geçmez.
- Ratchet `init` mesajının tekrar oynatılmasını engellemek uygulamanın işidir (tek kullanımlık ön anahtar).

### Katmanlı savunma (bir şey kırılsa bile)

| Katman | Ne kırılırsa kırılsın ayakta kalan |
|---|---|
| Kaotik v12 | Kaotik + XChaCha20 + AES bağımsız anahtarlı: biri/ikisi kırılsa üçüncüsü korur. Parola her yoldan Argon2id. Düz metin çerçeveli (PADMÉ dolgu, isteğe bağlı gönderen imzası); dosya etiketsiz. |
| `seal` | X25519 + ML-KEM-1024 + HQC-256 (v5/v7): kuantum bilgisayar X25519'u kırsa ML-KEM ve HQC, kafes problemlerinde bir atılım olsa X25519 ve HQC korur. |
| İmza | Ed25519 + ML-DSA-87 + SLH-DSA: sahtecilik için üç ailenin üçü de kırılmalı. |
| Anahtar saklama | Shamir k-of-n (k−1 pay bilgi-kuramsal olarak hiçbir şey söylemez), YubiKey (anahtar cihazdan çıkmaz), parola kilidi. |
| Tedarik zinciri | Vendor hash denetimi, tekrarlanabilir derleme, üçlü imzalı sürümler. |
| Uygulama | Sabit dosyalarla uyumluluk, mutasyon testi, libFuzzer, istatistik testleri CI'da; Kani biçimsel kanıtları (Shamir doğruluğu ve tek payın bilgi sızdırmaması, çerçeve sıra kuralları, ayrıştırıcıların paniksizliği, PADMÉ sınırları); ProVerif protokol kanıtları (aşağıda). |
| Rastgelelik | İşletim sistemi + CPU donanım üreteci + kaotik zamanlama titreşimi; biri bozulsa diğerleri korur. |

### Aynı parola, her seferinde farklı anahtar (öngörülemezlik)

Aynı dosyayı aynı parolayla iki kez şifreleyin: iki çıktı tamamen farklıdır. Çünkü:
- Her şifrelemede **yeni 32 baytlık rastgele tuz** üretilir; Argon2id(parola, tuz) → her dosyanın ana
  anahtarı farklıdır. Kaotik, XChaCha20 ve AES anahtarları bundan HKDF ile ayrı ayrı türetilir;
  kaotik katmanın dizisi her 1 MiB parça için ayrıca tuz‖parça no ile değişir.
- `seal`'de her dosyaya yeni rastgele dosya anahtarı ve her alıcıya yeni kapsülleme (ML-KEM + X25519).
- **Saat hiçbir zaman anahtar değildir** (tahmin edilebilirdi). Zaman yalnızca titreşimi (nanosaniye
  düzeyindeki öngörülemez sapmaları) kadar, ek gürültü olarak kullanılır.
- Rastgelelik üç bağımsız kaynaktan karıştırılır (`src/entropy.rs`): işletim sistemi + CPU donanım
  üreteci (RDSEED/RDRAND) + kaotik eşlemin bellek gezintisindeki zamanlama titreşimi. Kaotik eşlem
  küçük zaman farklarını bir sonraki adımın adresine katarak büyütür. Kaynaklardan biri bozuk ya da
  arka kapılı olsa bile diğerleri çıktıyı korur. Böylece arka arkaya şifrelemelerde yakalanabilecek
  bir kural kalmaz: ardışık iki dosyanın anahtarları arasında matematiksel bağ yoktur.

Dürüst not: kaotik eşlem tek başına belirlenimcidir (aynı başlangıç → aynı dizi); öngörülemezliği
fiziksel gürültü ve işletim sistemi/donanım üreteci sağlar, kaotik yapı bunu dağıtır ve büyütür.

### Donanım saldırıları (ayrı konu)

| Saldırı | Karşılık |
|---|---|
| Önbellek / zamanlama yan kanalı (aynı makinede başka süreç) | Kaotik S-kutusu sabit süreli (`subtle`), Shamir alan işlemleri sabit süreli, AES-NI/ChaCha sabit süreli. |
| Hata enjeksiyonu (voltaj/saat oynatma, Rowhammer, lazer) | İmzalar dışarı verilmeden önce kendi açık anahtarla doğrulanır (bozuk Ed25519/ML-DSA imzası anahtarı sızdırabilirdi). ML-DSA rastgeleleştirilmiş (hedged) imzalar. Her açılışta bilinen-cevap öz testleri: kalıcı donanım hatası şifrelemeyi sessizce bozamaz. |
| Bellek dökümü, takas, hazırda bekletme, soğuk başlatma | Anahtarlar kullanım sonrası sıfırlanır (`zeroize`); anahtar dosyaları kilitli bellekte (`mlock`/`VirtualLock`) ve tek ayırmayla okunur; core dump kapalı, Linux `PR_SET_DUMPABLE=0`, macOS `PT_DENY_ATTACH`, Windows'ta hata raporu/döküm engeli. `KAOTIK_PASSWORD` açılışta bir kez okunur, ortam bloğundaki kaydı (ad dahil) sıfırlanır ve silinir: süreç boyunca `/proc/<pid>/environ`'da ya da dökümde kalmaz, alt süreçlere geçmez. `--password-file` ortamı hiç kullanmaz (dosya, FIFO ya da `<(...)`; kilitli bellekte okunur). |
| Disk/dosya çalınması | YubiKey (anahtar cihaz olmadan açılmaz), TPM 2.0 mühürleme (yalnızca o makinede açılır), Shamir payları. |
| Arka kapılı / bozuk donanım rastgele üreteci | Üç kaynaklı entropi karıştırıcı. |
| Kötü amaçlı DLL / kod enjeksiyonu (Windows) | DLL'ler yalnızca System32'den, dinamik kod yasak, uzak/düşük bütünlüklü görüntü yasak, eski uzantı noktaları kapalı. |
| Fiziksel güç/EM ölçümü (osiloskop, anten) | Kısmen: sabit süreli kod sızıntıyı azaltır; masaüstü yazılımı tam koruyamaz. Böyle tehditte anahtar YubiKey/TPM içinde kalmalıdır. |

### İleri düzey yapay zekâ saldırılarına karşı duruş

Varsayım: saldırganın elinde güçlü, siber güvenliğe özelleşmiş yapay zekâ modelleri var.

| Yapay zekânın yapabildiği | Kaotik'teki karşılık |
|---------------------------|----------------------|
| Kodda açık bulmayı hızlandırmak (bu depodaki kritik parola atlatma açığı da böyle bulundu) | Aynı araçları **önce biz** kullanırız: düzenli yapay zekâ destekli denetim, fuzz (CI), haftalık `cargo audit`, Rust bellek güvenliği, özel/denetlenmemiş kodu azaltmak. |
| İnsan alışkanlıklarını öğrenip parola tahmin etmek (PassGAN türü) | Kalıp farkındalıklı güç ölçümü (≥64 bit, `kaotik check-password`) + Argon2id (64 MiB; `--strong-kdf` ile 2 GiB): her tahmin fiziksel bellek ve zaman ister; yapay zekâ bunu ucuzlatamaz. |
| Güç/zaman izlerinden derin öğrenmeyle anahtar sızdırmak (yan kanal) | Sabit zamanlı karşılaştırmalar, `ct_check`, standart sabit zamanlı kütüphaneler. Fiziksel erişimli saldırılar (güç ölçümü) kapsam dışıdır. |
| Kriptanalizde yeni fikir üretmek | Matematik ilkellerinde (AES-256, XChaCha20, ML-KEM-1024, ML-DSA-87, SHA-2) bilinen güvenlik payı çok büyüktür; yine de **hibrit** tasarım tek bir problemin çözülmesine karşı sigortadır. Eski formatlar için `kaotik migrate` vardır. |

**En güçlü seçenek parolayı tamamen kaldırmaktır:** `kaotik keygen / seal / open` rastgele hibrit
anahtar kullanır; tahmin edilecek bir parola olmadığı için yapay zekâ destekli tahmin işe yaramaz.
Risk, gizli anahtar dosyasının korunmasına (yedek, disk şifreleme, OS anahtar zinciri) taşınır.

Yapay zekâ, 2^128 / 2^256 boyutundaki anahtar uzayını aramayı hızlandıramaz; tehlike neredeyse
her zaman **uygulama hatası, zayıf parola ve ele geçirilmiş cihazdır**.

### Gözetleme saldırıları: parolanın yazılışını izlemek

Genel amaçlı yapay zekâ modelleri, görüntü ve sesten dolaylı bilgiyi (el ve nesne hareketleri,
yansımalar, tuş sesleri) çıkarmada hızla gelişiyor. Aynı yetenek **parola yazan bir eli**, klavye
sesini ya da ekrandaki yansımayı çözümlemeye de uygulanabilir. Bu, matematiği değil **parolayı** hedef alır; hiçbir şifreleme,
gözlemlenen parolayı koruyamaz.

| Önlem | Ne sağlar |
|---|---|
| **Parolasız kullanım:** `kaotik keygen` + `seal` / `open` | Yazılan bir sır yok; gözlemlenecek bir şey yok. Anahtar 256 bit rastgeledir. |
| `keygen --yubikey` | Anahtar dosyası cihaz takılı olmadan açılmaz: parola gözlemlense bile tek başına yetmez. |
| `keygen --tpm` | Anahtar yalnızca o bilgisayarın TPM çipinde açılır: kopyalanan dosya başka yerde işe yaramaz. `--protect` ile PIN de gerekir: PIN Argon2id'den geçer, yanlış denemeler TPM'in deneme kilidine sayılır, TPM veri yolunu dinleyen de PIN başına Argon2id öder. `--tpm-pcr` ile önyükleme zinciri (ör. Secure Boot, PCR 7) değişince açılmaz. PIN'siz anahtarı bilgisayarın kendisini çalan (ya da aynı makinede root / `tss` grubu) açar. |
| Eşikli açma (`seal --threshold K`) | K ayrı kişinin anahtarı gerekir: tek kişinin gözlemlenmesi yetmez. |

Parola şartsa: kamerasız ve tek başına bir yerde yazın, klavyeyi kapatın (el hareketi), parolayı
uzun ve rastgele seçin (`kaotik check-password`) ve onu bir YubiKey ile birleştirin.

### Üç matematik ailesi (seal v5/v7)

Yeni anahtarların kartı (v4; eski v2 anahtarlarınki v3) üç bağımsız açık anahtar taşır: **X25519** (eliptik eğri, klasik),
**ML-KEM-1024** (modül kafesleri, FIPS 203) ve **HQC-256** (yarı-döngüsel hata düzelten kodlar,
NIST seçimi, FIPS 207 olarak planlanıyor). Dosya anahtarı üçünün birden ortak sırrına bağlıdır (`FORMAT.md` §5b). Bir saldırganın,
gelecekte kafes problemlerini çözen bir kuantum algoritması ya da yapay zekâ destekli bir
kriptanaliz bulsa bile, birbirinden tamamen farklı **kod tabanlı** problemi de çözmesi gerekir.
Maliyet: alıcı başına ~16 KB başlık ve açılışta birkaç ms.

### Bağlı dosyalar (seal v6/v7)

Çok alıcılı bir dosyada her alıcı dosya anahtarını kendi kapsülünden alır. Gövdenin AEAD'i
(XChaCha20-Poly1305) anahtara bağlayıcı değildir: kötü niyetli bir gönderen iki alıcıya iki ayrı
anahtar verip aynı baytların iki ayrı içeriğe çözüldüğü bir dosya kurabilir ("görünmez semender").
v6/v7 başlığın sonuna dosya anahtarının özetini (HKDF-SHA512, 32 bayt) ekler: alıcıların hepsi aynı
anahtarı, dolayısıyla aynı içeriği almak zorundadır; eşikli dosyada da her k paylık alt küme aynı
anahtarı vermelidir. Özet rastgele görünür, dosya etiketsiz kalır.

Sürüm düşürme: gönderen eski (bağsız) biçimi seçebilseydi özet hiçbir şey kazandırmazdı. Bu yüzden
kural anahtara bağlıdır: yeni anahtarlar (gizli anahtar v3, kart v4) yalnızca v6/v7 açar; eski
sürümler v4 kartı okuyamadığından bu alıcılara meşru biçimde eski biçimde dosya yazılmış olamaz.
Kartın sürüm baytı değiştirilip eski biçim yazılırsa (`tests/fixtures/msg.v5down.kpq`) alıcı reddeder.

### Etiketsiz biçimler (dosyanın türü bile gizli)

| Biçim | Dışarıdan görünen |
|---|---|
| Parolalı v12 (`encrypt`) | yalnızca boyut. Tuz rastgele, kayıtlar sabit uzunlukta, uzunluk alanı yok |
| Anahtarlı v4 (`seal`) | yalnızca boyut. Elligator 2 (X25519) + Kemeleon (ML-KEM-1024), alıcı/eşik sayısı yok |
| Anahtarlı v5 (`seal`, v3 kartlar) | yalnızca boyut. v4 + HQC-256 şifreli metinleri (rastgele görünür; dolgu bitleri rastgele) |
| Anahtarlı v6 / v7 (`seal`, bir kart v4) | yalnızca boyut. v4 / v5 + 32 baytlık dosya anahtarı özeti (rastgele görünür) |
| İnkâr edilebilir | yalnızca boyut. İki yarı aynı boyda; ikinci yarı gizli içerik ya da rastgele |
| `.krep`, `.ktl`, imza, anahtar dosyaları | etiketli (bilinçli: biçimleri gereği açık bilgi taşırlar) |

Testler: ki-kare (bayt dağılımı), Elligator temsilcilerinin ve Kemeleon kodlamasının bit dağılımı,
ve 22 bilinen etiketle başlama olasılığına karşı tuzun/ilk kaydın yeniden örneklenmesi.
Sınırlar: boyut (PADMÉ ile ~%12'ye kadar yuvarlanmış), dosya adı/uzantısı, dosyanın ne zaman ve
nereye yazıldığı. Etiketsiz dosyayı açmak için doğru parola/anahtarla denemek gerekir; yanlış
anahtarla deneme bir Argon2 ya da en çok 1024 kapsül çözme denemesi kadar sürer, başka bir şey
sızdırmaz.

### Kimlik: ana anahtar ve onaylı kartlar
Şifreleme kartları kısa ömürlü olabilir; kimlik, çevrimdışı tutulan üçlü imza anahtarıdır (Ed25519 +
ML-DSA-87 + SLH-DSA). `certify` kartın tamamına (son kullanma ve iptal özeti dahil) bağlı bir onay
üretir; `seal --trust` yalnızca onaylı kartlara şifreler. Bu, sahte kart (ortadaki adam) saldırısını
yalnızca ana anahtarın parmak izini bir kez doğru doğrulamaya indirger. Sınır: ana anahtarın kendisi
çalınırsa saldırgan kart onaylayabilir; ana anahtarı çevrimdışı ve parolayla kilitli tutun, kâğıt
yedeğini ayrı saklayın.

### Standartlara uygunluk testleri
- Elligator 2 eşlemesi RFC 9380'in 15 resmî vektörüyle (curve25519 NU ve RO takımları) sınanır.
- ML-KEM sıkıştırması (Kemeleon'un dayanağı) FIPS 203 tanımıyla tüm girdilerde karşılaştırılır.
- v12 biçimi FORMAT.md'deki adımlarla, kütüphanenin çözücüsü kullanılmadan açılır.
- Kuantum sonrası ilkeller bağımlılıkların kendi testlerine bırakılmaz; `tests/kat.rs` onları
  yayımlanmış vektörlere karşı burada yeniden sınar:
  - ML-KEM-1024 (NIST ACVP): anahtar üretimi, deterministik kapsülleme, bozuk şifreli metinde örtük
    ret değeri, FIPS 203 modül denetimi.
  - ML-DSA-87 (NIST ACVP): anahtar üretimi, deterministik imza, değiştirilmiş z / ipucu / taahhüt /
    mesajın reddi.
  - SLH-DSA-SHAKE-256s (NIST ACVP): anahtar üretimi, deterministik imza.
  - HQC-256: HQC ekibinin 100 resmî vektörünün tamamı (anahtar, şifreli metin, ortak sır).
  Bir bağımlılık güncellemesi bayt düzeyinde tek bir sapma getirirse test kırılır. Program her
  açılışta ayrıca ML-KEM, ML-DSA ve HQC için resmî bilinen-cevap denetimi yapar (`selftest`).

### Ölçülen zamanlama (dudect)
`src/timing.rs`: sabit ve rastgele girdi sınıfları arasında Welch t-testi, üç koşunun en küçüğü,
eşik |t| < 10. Kaotik S-kutusu, GF(2⁸) çarpma, Shamir birleştirme ve etiket karşılaştırma geçer.
GF(2⁸) çarpmada t bazen ~7'ye çıkar; ölçülen fark işlem başına ~0,002 ns'dir ve derlenmiş kodda
dal yoktur (`cmov`), yani gürültüdür. Bu bir istatistik testidir, kanıt değil; amaç bir gerilemeyi
CI'da yakalamaktır.

### Sır izi (valgrind)
`scripts/ctgrind.sh` gizli baytları valgrind'e "tanımsız" bildirir: bir dal ya da bellek adresi onlara
bağlıysa derlenmiş kodda (bağımlılıklar dahil) yeri gösterilir. KEM (X25519, ML-KEM, HQC), gizli kapsül,
AEAD, HKDF, Shamir, imza ve kaotik katman kapsanır. İzin verilen yerler tek tek gerekçesiyle
`scripts/ctgrind.allow` içindedir: açık değerler, zaten görünen kararlar, standardın reddetme
örneklemesi ve aşağıdaki Fisher–Yates sınırı. x86-64 kodunu, koşulan yollarda sınar; mikromimari
(güç, spekülatif yürütme) sızıntılarını görmez.

### Protokol kanıtları (ProVerif)
`proofs/*.pv`, `scripts/proverif.sh` (CI'da her değişiklikte). Saldırgan etkindir (ağı okur, değiştirir,
kendi anahtar ve kimlikleriyle oynar), oturum sayısı sınırsızdır. Kanıtlanan:
- **seal kapsülü** (`hybrid_kem.pv`): v4/v6'da X25519 ya da ML-KEM'den biri, v5/v7'de üç aileden biri
  sağlam kaldıkça dosya anahtarı gizli. Hepsi kırılınca ele geçer (model boş değil).
- **ratchet** (`ratchet.pv`): iletilerin gizliliği; Bob'un kabul ettiği init ve ilk ileti gerçekten
  Alice'ten, Alice'in kabul ettiği yanıt gerçekten Bob'dan; iki kimlik anahtarı ve Bob'un yanıttan
  sonraki durumu sonradan ele geçse de geçmiş iletiler gizli.
- **grup** (`group.pv`): zinciri bilen kötü niyetli üye bile göndericinin adına ileti üretemez;
  çıkarılan üye yeni zinciri okuyamaz; zincir anahtarı sonradan ele geçse de geçmiş iletiler gizli.

Beklenen "yanlış" sonuçlar bilinçli sınırlardır: aynı ön anahtar yeniden kullanılırsa init tekrar
oynatılabilir (aşağıda). Model simgeseldir: özet ve KDF ideal tek yönlü fonksiyon, AEAD ve imza
ideal, hibrit imza ve ratchet'teki hibrit KEM tek ilkel olarak; ele geçirme sonrası iyileşme,
atlanan anahtar önbelleği ve Kemeleon/Elligator kodlaması modelde yoktur. Kod ile model arasındaki
eşleme elle yapılmıştır; bayt düzeyindeki uyumu `tests/format_spec.rs` ve `scripts/spec_decode.py` sınar.

### Hâlâ bilinen sınırlar (dürüstçe)

- ML-KEM-1024 ve ML-DSA-87 Cryspen **libcrux** ile çalışır (sürüm sabit, `=0.0.13`). ML-KEM'in
  taşınabilir ve AVX2 kodu hax/F* ile biçimsel olarak doğrulanmıştır: paniksizlik ve FIPS 203
  spesifikasyonuyla işlevsel eşitlik. ML-DSA'da alan aritmetiği, NTT ve serileştirme doğrulanmıştır,
  üst düzey imza algoritması henüz değil; aarch64 NEON yolu doğrulama kapsamı dışındadır. Ek sigorta
  olarak testler libcrux'u farklı bir ekibin uygulamasıyla (RustCrypto `ml-kem` / `ml-dsa`) rastgele
  girdilerde bayt bayt karşılaştırır; CI taşınabilir, AVX2 ve NEON yollarının üçünü de resmî
  vektörlerle sınar. `vendor/` içinde görünen `hax-lib`, `bindgen`, `crabgrind` gibi crate'ler
  yalnızca `cfg(hax)` / `cfg(valgrind_ct_test)` altında kullanılır; normal derlemeye girmezler.
- `slh-dsa` ve `hqc-kem` (RustCrypto) sürüm adayıdır (rc, sürümleri sabitlendi) ve biçimsel olarak
  doğrulanmamıştır. Hibrit tasarım bu yüzden var: biri hatalıysa diğerleri korur.
  Hepsi resmî vektörlerle burada da sınanır (yukarıda); vektörler yanlış uygulamayı yakalar, ama
  yan kanal ya da vektörlerin kapsamadığı uç durumlar için kanıt değildir.
- Eski (v2) anahtarlar eski seal biçimlerini (v1–v5) açmaya devam eder: bu anahtarlara kötü niyetli
  bir gönderen hâlâ bağsız dosya yazıp alıcılara farklı içerik gösterebilir. Korunmak için yeni anahtar
  üretin (`keygen`, v3) ve yeni kartı dağıtın; eski sürümler v4 karta şifreleyemez.
- Etiketli en eski biçimlerde (kaotik v2/v3/v5, AES v2/v3) başlık doğrulanmaz: parolayı bilmeyen
  biri sürüm ya da biçim baytını değiştirirse dosya hata vermeden yanlış içerikle (dolgusu
  kaldırılmadan, kısaltılmış ya da kaotik katmanı çözülmeden) açılabilir. Okuyucu yalnızca bu
  biçimlerin gerçekten yazılmış sürüm numaralarını kabul eder; tam çözüm yoktur. Bu dosyaları
  `migrate` ile v12'ye taşıyın ve taşımadan önce açılan içeriğin doğru olduğuna bakın.
- Ratchet ve grup oturumlarının dışa aktarılmış durumu hangi kişiye ait olduğunu taşımaz ve eski
  bir durumun geri yüklenmesi fark edilmez: depoya yazabilen biri iki kaydın yerini değiştirebilir
  ya da eski kaydı geri koyabilir (alıcı tarafta eski mesaj yeniden açılır). Kayıtları kişiye
  bağlı anahtarlarla ayrı ayrı saklayın ve depoyu yazmaya karşı koruyun.
- Kaotik katmanın Fisher–Yates karıştırması anahtara bağlı bellek erişimi yapar (S-kutusunun kurulması
  ve uygulanması sabit zamanlıdır); biçimin parçası olduğundan bayt uyumluluğu bozulmadan kaldırılamaz
  ve yalnızca en iç, standart dışı katmanı ilgilendirir.
- "Kırılması imkânsız" kanıtlanamaz: üç ailenin de birlikte kırılması bugün bilinen hiçbir yöntemle
  mümkün değildir, ama bu bir kanıt değil, en iyi bilinen durumdur.
- Bellek silme en iyi çabadır: `sha2`, `hmac` ve `hkdf` paketleri özet durumlarını kendileri silmez
  (yığındakiler işlem sonunda bizim silmemizle gider), yazmaçlar ve işletim sisteminin sayfa
  kopyaları kapsam dışıdır.
- `ct_check` istatistiksel bir duman testidir; sabit-zamanın kanıtı değildir.
- Kaotik katman standart değildir ve kriptanalizden geçmemiştir; güvenlik iddiası ona dayanmaz.
  Zayıf olsa bile sistemi zayıflatamayacak biçimde yerleştirildi:
  - Anahtarı (`k_kaos`) HKDF ile ayrı türetilir; AEAD anahtarları hakkında hiçbir şey taşımaz.
  - En içtedir: dışındaki XChaCha20-Poly1305 ve AES-256-GCM, kaotik çıktıyı herhangi bir düz
    metin gibi şifreler. Dış katmanlardan biri güvenliyse, iç katmanın çıktısı ne olursa olsun
    hiçbir şey görünmez.
  - Uzunluğu korur (dosya boyutu sızdırmaz); S-kutusu sabit zamanlıdır ve ölçülür (dudect).
  - Altın vektörlerle sabitlenir: davranışı sessizce değişemez.
  Yani katman yalnızca "iki standart katman birden kırılırsa" senaryosu için ek derinliktir.
- Başlık şifreli olsa da sunucu mesaj **boyutunu, zamanını, IP adresini ve alıcıyı** görür; bunu gizlemek
  ağ katmanı işidir (sealed sender, Tor, dolgu/sahte trafik).
- Grup sohbeti MLS (RFC 9420) değildir: otomatik ele geçirme sonrası iyileşme yok, düzenli yeniden
  anahtarlama gerekir; çok büyük gruplarda (binlerce üye) MLS daha verimlidir.
- Cihaz ele geçirilirse (kötü amaçlı yazılım, kilidi açık telefon) hiçbir şifreleme o anki mesajları koruyamaz.
  Bu bir yazılım sınırı değil, tanım gereğidir: parolayı yazdığınız klavyeyi ya da çözülmüş
  dosyayı gösteren ekranı okuyan bir saldırgana karşı hiçbir şifre çözümü yoktur. Yapılabilen
  hasarı daraltmaktır: anahtarı donanımda tutmak (`--yubikey`, `--tpm`), paylara bölmek
  (`--split`), parolasız/anahtarlı akışlar ve kısa ömürlü kartlar.

Not: Kaotik (kaotik harita) katmanı kendine özgü ve denetlenmemiş bir yapıdır; güvenlik onun üzerine
değil, altındaki standart algoritmalara dayanmalıdır. Yeni uygulamalarda `hybrid` API'si önerilir.
