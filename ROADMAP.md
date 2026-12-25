# Yol Haritası

Projenin şu anki durumu, sürmekte olan işler ve bilinçli olarak yapılmayanlar. Kapatılan güvenlik
bulgularının ayrıntılı listesi [GUVENLIK_MODELI.md](GUVENLIK_MODELI.md)'dedir.

## Tamamlananlar

### Kriptografi
- [x] Parolasız anahtarlı şifreleme (`seal` / `open`): X25519 + ML-KEM-1024, ardından **üç aile**
      (+ HQC-256, seal v5/v7, kart v3/v4).
- [x] Parolalı kaskad (kaotik v9 → v12): Argon2id + HKDF ile üç bağımsız anahtar; kaotik +
      XChaCha20-Poly1305 + AES-256-GCM; 1 MiB'lık parçalar, akışlı, boyut sınırı yok.
- [x] Üçlü imza: Ed25519 + ML-DSA-87 + SLH-DSA; imzalar dışarı verilmeden önce doğrulanır.
- [x] Etiketsiz biçimler: parolalı v12, anahtarlı v4–v7 (Elligator 2 + Kemeleon); yalnızca boyut görünür.
- [x] ML-KEM ve ML-DSA'nın biçimsel olarak doğrulanmış **libcrux** uygulamasına taşınması;
      RustCrypto uygulamasıyla farklı uygulama karşılaştırması.
- [x] SQLite ve PostgreSQL eklentileri, işletim sistemsiz çipler için `embedded/` (sanal Cortex-M4 ve RV32IMC'de sınanır), sanal Android / iPhone testleri.
- [x] Toplu imza (`batchsig`): çok mesaja tek hibrit imza, mesaj başına SHA-512 Merkle kanıtı (64 baytlık düğüm,
      güvenlik tek imzanınkiyle aynı); C arayüzü, yedi dil bağlaması ve çipte doğrulama.
- [x] Toplu imzada küçültme, güvenlik aynı: kök başlıktan çıktı (kanıttan kurulur, −64 bayt), bütün mesajlar
      elde ise kanıtsız doğrulama, birleşik kanıt (ortak düğümler bir kez), sıra numarası varint.
- [x] Dil bağlamaları: Python, C#, Java/Kotlin, Go, Swift, Ruby, PHP; her dil aynı ortak değerleri açar (CI `languages`).
- [x] Güçlü Argon2id profili (2 GiB, `--strong-kdf`), kalıp farkındalıklı parola gücü ölçümü.
- [x] Üç kaynaklı entropi (işletim sistemi + RDSEED/RDRAND + zamanlama titreşimi).
- [x] Sabit zamanlı kaotik S-kutusu (SIMD: SSSE3/AVX2/NEON), sabit zamanlı Shamir.

### Anahtar yönetimi ve özellikler
- [x] Shamir payları, YubiKey, TPM 2.0 (PIN ve PCR politikası), OS anahtar zinciri, parola kilidi,
      27 kelimelik kâğıt yedek.
- [x] Son kullanma, iptal sertifikası, `rekey`, ana anahtarla onaylı kartlar (`certify`, `--trust`).
- [x] Birden çok alıcı, eşikli açma, gönderen imzası, klasör şifreleme, inkâr edilebilir dosya.
- [x] Dosya anahtarına bağlı seal (v6/v7): alıcılara farklı içerik gösterilemez; yeni (v3) anahtarlar
      bağsız biçimi reddeder (sürüm düşürmeye karşı).
- [x] Reed–Solomon onarım verisi, RSW zaman kilidi, boyut sınıfları, parmak izi (12 kelime / QR).
- [x] Kütüphane: hibrit API, akış şifreleme, kuantum sonrası Double Ratchet (başlık şifreli),
      grup sohbeti, anahtar saklama, parola hash'i; C, Python ve WebAssembly bağlamaları.

### Güvence ve altyapı
- [x] Çekirdek / çevre ayrımı; sınırı derleyici denetler (`--no-default-features`).
- [x] Resmî vektörler (NIST ACVP, HQC KAT, RFC 9380), her açılışta öz test.
- [x] Kani biçimsel kanıtları, ProVerif protokol kanıtları (seal kapsülü, ratchet, grup), libFuzzer
      hedefleri, dudect zamanlama testleri.
- [x] Sır izi (valgrind), AddressSanitizer, Miri, FORMAT.md'den bağımsız çözücü ve bozuk dosyalarda
      onunla fark karşılaştırması, arıza enjeksiyonu,
      rastgele komut dizileri.
- [x] Mutasyon testi (cargo-mutants): `chaotic`, `stealth`, `cascade`, `keyfile`, `hybrid`, `frame`,
      `archive`, `cert`, `paper`, `shamir`, `lib`, `stream`, `password`, `passhash`, `signfile`,
      `hashsig`, `keystore`, `crypto`, `entropy`, `ratchet`, `timelock`, `repair`, `group`, `qr`, `date`,
      `par`, `memlock`, `format` tarandı ve boşluklar testle kapatıldı. Kalan atlananlar eşdeğer (sonucu değiştirmeyen
      sınır ya da işleç, ör. ayrık bitlerde `|` → `^`, `% 2` içinde `+` → `-`) ya da yalnızca Kani'nin
      çalıştırdığı kanıt işlevleri.
- [x] Eski biçimlerin sabit dosyalarla uyumluluk testi; bayt düzeyinde biçim belgesi ve onu
      koddan bağımsız sınayan test (`tests/format_spec.rs`).
- [x] CI: Windows/macOS/Linux, ARM64, yalnızca çekirdek, en düşük Rust sürümü (msrv), clippy, `cargo audit`, Kani, fuzz,
      zamanlama, wasm, tekrarlanabilir derleme, vendor bütünlüğü, sürüm kuru koşusu.
- [x] Çevrimdışı derleme (vendor + sağlama listesi), imzalı ve tekrarlanabilir sürüm iş akışı.

## Sürenler

- [ ] Mutasyon testi: `memlock`'un Windows'a özgü kolu (yalnızca Windows'ta derlenir) Windows'ta.

## Dış gelişmelere bağlı

- [ ] `hqc-kem` ve `slh-dsa` kararlı sürüme geçince sürüm adaylarından yükseltme.
- [ ] libcrux ML-DSA'nın üst düzey imza algoritması biçimsel olarak doğrulandığında yükseltme.
- [ ] FIPS 206 (FN-DSA, Falcon) kesinleşince Ed25519 + Falcon-1024 imzası: aynı güvenlik seviyesinde (5)
      imza ~1.344 bayt (bugün 4.691). Standart yayımlanmadan eklenmez: taslaktaki bayt biçimi değişebilir
      ve eski dosyaların açılması kuralı o biçimi kalıcı kılar. Daha küçük adaylar (SQIsign, UOV, MAYO)
      NIST'in değerlendirmesi bitene kadar eklenmez.

## Sürüm yayınlama

- [x] Sürüm imza anahtarı üretildi; açık anahtar `keys/release.sigpub`
      (parmak izi `C239-EE61-E3F4-5585-05EE-7EE4-158A-F927`).
- [ ] Gizli anahtar ve parolası GitHub Actions sırları olarak eklenir; ardından ilk sürüm etiketi
      (`v0.1.0`). Adımlar: [KULLANIM_KILAVUZU.md](KULLANIM_KILAVUZU.md) §9.

## Bilinçli olarak yapılmayanlar

- **Grafik arayüz:** kaldırıldı. Proje kriptografi çekirdeğine odaklanır; saldırı yüzeyi küçük kalır.
- **Etkileşimli parola istemi:** parola `--password-file`, `KAOTIK_PASSWORD` ya da `--password` ile verilir.
- **Kendi kripto dili ya da kod gizleme:** güvenlik algoritmanın gizliliğine değil anahtara dayanır
  (Kerckhoffs ilkesi). Kod açıktır; bunun yerine biçimsel olarak doğrulanmış uygulamalar kullanılır.
