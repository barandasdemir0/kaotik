# Kaotik — Teknik Özet

## Özet

Kaotik, Rust ile yazılmış bir dosya şifreleme kütüphanesi ve komut satırı aracıdır. Temel ilkesi
**hibritliktir**: her işlem birbirinden bağımsız matematik problemlerine aynı anda dayanır, böylece
bir problemin çözülmesi (ör. kuantum bilgisayarla eliptik eğrinin kırılması) tek başına hiçbir şey
açmaz. Standart ve kamuya açık algoritmalar (NIST FIPS 203/204/205, planlanan FIPS 207, RFC 9106, RFC 9380)
kullanılır; kaotik katman yalnızca ek derinliktir ve güvenlik iddiası ona dayanmaz.

## 1. Tasarım hedefleri

1. **Kuantum sonrası güvenlik:** anahtar anlaşması ve imzada kafes, kod ve hash tabanlı aileler.
2. **Hibritlik:** her yerde en az iki, mümkün olduğunda üç bağımsız aile.
3. **Gizlilik dışında görünmezlik:** yeni dosyalarda başlık, sürüm, alıcı sayısı yok; yalnızca
   yuvarlanmış boyut görünür.
4. **Güvenli varsayılanlar:** parolasız anahtarlı akış önerilir; parolalı akışta Argon2id ve
   kalıp farkındalıklı parola gücü denetimi.
5. **Geri uyumluluk ve göç:** eski her biçim okunur; `migrate` eski biçimi günceline taşır.
6. **Taşınabilirlik ve determinizm:** Windows, Linux, macOS; x86-64 ve ARM64; kayan nokta yok.

## 2. Tehdit modeli

Hedeflenen dayanıklılık:

1. Pasif dinleme, şifreli metin analizi ve gelecekte kuantum bilgisayarla geriye dönük çözme
   ("şimdi topla, sonra çöz").
2. Paroladan kaba kuvvet, yapay zekâ destekli tahmin dahil.
3. Şifreli metinde aktif değişiklik: bayt bozma, kesme, ekleme, sıra değiştirme.
4. Bozuk ya da zararlı girdiyle kaynak tüketimi (DoS) ve çökertme.
5. Aynı makinedeki önbellek zamanlama yan kanalları.

Kapsam dışı ve mutlak iddia yapılmayan konular:

1. Teorik "kırılamazlık": bilinen en iyi durum vardır, kanıt yoktur.
2. Ele geçirilmiş cihaz (kötü amaçlı yazılım, ekranı ya da klavyeyi okuyan saldırgan).
3. Fiziksel güç / elektromanyetik ölçüm (anahtar YubiKey ya da TPM içinde tutulmalıdır).

## 3. Mimari

### 3.1 Anahtarlı şifreleme (`seal` / `open`, önerilen)

```text
dosya anahtarı DEK (256 bit rastgele)
  └─ her alıcı için:  X25519 ⊕ ML-KEM-1024 ⊕ HQC-256  ─► ortak sır ─► DEK'i sarar
düz metin ─► çerçeveler (imza, dolgu) ─► XChaCha20-Poly1305 akışı (DEK)
```

- **v5 / v7** (alıcıların kartı HQC'li, v3/v4 ise): dosya anahtarı üç ailenin ortak sırrına birlikte bağlanır:
  eliptik eğri (X25519), modül kafesleri (ML-KEM-1024, FIPS 203) ve yarı-döngüsel hata düzelten
  kodlar (HQC-256; NIST seçimi, FIPS 207 olarak planlanıyor). Hibrit kısmı kıran saldırgan, HQC'yi de kırmadan dosya anahtarını
  öğrenemez; tersi de geçerlidir.
- **v4 / v6** (eski v1/v2 kartlar): X25519 + ML-KEM-1024, X-Wing tarzı birleştirici.
- **v6 / v7** (bir alıcının kartı v4 ise): başlığın sonuna dosya anahtarının özeti eklenir; her alıcı
  aynı dosya anahtarını (aynı içeriği) aldığını doğrular, eşikli dosyada sahte pay kabul edilmez.
- Geçici X25519 anahtarı **Elligator 2** ile, ML-KEM şifreli metni **Kemeleon** kodlamasıyla
  rastgele görünen baytlara çevrilir; HQC şifreli metninin dolgu bitleri de rastgele doldurulur.
  Böylece dosya ilk bayttan son bayta rastgele veriden ayırt edilemez.
- Birden çok alıcı, Shamir payıyla eşikli açma, gönderen imzası (şifrenin içinde), alıcı listesini
  değiştirme (`rekey`) desteklenir.

### 3.2 Parolalı şifreleme (`encrypt` / `decrypt`, kaotik v12)

```text
parola ──Argon2id(tuz)──► ana anahtar ──HKDF-SHA512──┬─► k_kaos    ─► 8 kaotik katman
                                                     ├─► k_xchacha ─► XChaCha20-Poly1305
                                                     └─► k_aes     ─► AES-256-GCM
her 1 MiB parça:  kaotik ─► XChaCha20-Poly1305 ─► AES-256-GCM
```

- Üç anahtar ayrı HKDF etiketleriyle türetilir ve birbirinden bağımsızdır. Gizliliği bozmak için
  üç katmanın üçü de kırılmalıdır. Biri ARX (ChaCha), biri SPN (AES), biri kaotik dinamik:
  ortak bir yapısal zayıflık paylaşmazlar.
- Parola tahmini her yoldan Argon2id'den geçer; hiçbir katman parolayla doğrudan anahtarlanmaz.
- Her parçanın kaotik tuzu ve iki AEAD'in ek verisi (AAD) parça numarasını ve son-parça bayrağını
  içerir: kesme, parça ekleme ve sıra değiştirme reddedilir. (İki yarılı inkâr
  edilebilir dosyalar aynı yolla açıldığından, dosyanın önüne ya da arkasına **tam kendi boyu kadar**
  bayt eklenirse özgün içerik yine açılır; içerik değiştirilemez.) Nonce'lar parça numarasından türetilir;
  anahtarlar dosya başına yeni olduğundan tekrar imkânsızdır.
- Parçalar bağımsızdır: tüm çekirdeklerde işlenir, bellek sabittir, boyut sınırı yoktur.
- Dosya `tuz || kayıtlar` biçimindedir; etiket ve uzunluk alanı yoktur.

### 3.3 İmza

Ed25519 (eliptik eğri) + ML-DSA-87 (kafes, FIPS 204) + SLH-DSA-SHAKE-256s (yalnızca hash, FIPS 205).
Doğrulama üçünün de geçmesini ister: sahtecilik için üç ailenin üçü de kırılmalıdır. İmzalar
dışarı verilmeden önce kendi açık anahtarla doğrulanır (hata enjeksiyonuna karşı); ML-DSA
rastgeleleştirilmiş (hedged) kipte çalışır.

### 3.4 Kaotik katman

8 katmanın her biri: tam sayı tabanlı altı kaotik eşlemin (lojistik, Hénon, Lorenz, Rössler, tent,
kübik) çapraz bağlanmış üretecinden bir dizi; bundan HKDF anahtar akışı (XOR), Fisher–Yates
yer değiştirmesi ve sabit zamanlı S-kutusu. Ayrıntı: [`src/chaotic.README.md`](src/chaotic.README.md).

Olası permütasyon (n!) ve S-kutusu (256! ≈ 2^1684) sayıları etkileyicidir, ama **güvenlik sınırı
anahtardır (2^256)**: hepsi anahtardan seçildiği için saldırganın aradığı alan anahtar uzayını
aşamaz. 2^256 zaten fiziksel olarak tüketilemez.

Kaotik katman bilimsel literatürde analiz edilmiş bir şifre değildir; bu yüzden tek başına güvenlik
varsayımı yapılmaz. En içte ve bağımsız anahtarlı olduğundan zayıf çıksa bile sistemi zayıflatamaz;
iki standart AEAD birden kırılırsa ayakta kalan son katmandır.

#### π, altın oran ve asal sayılar hakkında

Bu sabitler kullanılır, ama **gizli** olarak değil, “kolumda bir şey yok” sabitleri olarak: kaotik
parametre karıştırmada π'nin onaltılık basamakları (`0x243f6a8885a308d3…`), `0x9e3779b97f4a7c15`
= 2^64/φ (altın oran), SHA-256'nın sabitleri ilk 64 asalın küp/karekökleri. Bunlar tasarımcının
gizli bir arka kapı saklamadığını gösterir.

"Her seferinde bilinmeyen bir π basamağı" güvenlik eklemez: π'nin istenen basamağı herkesçe
hesaplanabilir (BBP formülü); gizli kalan tek şey "hangi basamak" seçimidir, yani yine anahtar.
Gizlilik sabitlerden değil, yalnızca anahtardan gelir (Kerckhoffs ilkesi).

## 4. Anahtar türetme

| Kullanım | Algoritma ve parametreler |
|---|---|
| Parolalı dosya (varsayılan) | Argon2id, m = 64 MiB, t = 3, p = 1 |
| Parolalı dosya (`--strong-kdf`) | Argon2id, m = 2 GiB, t = 1, p = 4 (RFC 9106 birinci öneri) |
| Parolayla kilitli anahtar dosyası | Argon2id, m = 256 MiB, t = 4 (ya da güçlü profil) |
| Alt anahtarlar | HKDF-SHA512, her amaç için ayrı etiket |
| Eski dosyalar | PBKDF2-SHA512 (500 000 tur), yalnızca okunur |

Argon2id maliyeti biçimin parçasıdır ve etiketsiz dosyada yazmaz. Yeni şifrelemede parola en az
16 karakter ve kalıp farkındalıklı ölçüme göre en az 64 bit olmalıdır.

## 5. Biçim ve bütünlük

- Yeni dosyalar (parolalı v12, anahtarlı v4–v7) etiketsizdir; sürüm yalnızca HKDF etiketlerine ve
  AAD'ye bağlıdır. Yanlış anahtar ya da bozuk veri AEAD doğrulamasında reddedilir.
- Düz metin çerçevelidir (`META? DATA* SIG? PAD? END`); sıra kuralı Kani ile kanıtlanmıştır.
  Dolgu PADMÉ (~%12) ya da sabit boyut sınıflarıyla boyutu yuvarlar.
- Her uzunluk alanı ve ayrıştırıcı sınırlıdır; bozuk girdi panik değil hata üretir (fuzz ve Kani).
- Tüm biçimler bayt düzeyinde [FORMAT.md](FORMAT.md)'de tanımlıdır; `tests/format_spec.rs` bir v12
  dosyasını yalnızca o belgedeki adımlarla açar.

## 6. Doğrulama stratejisi

1. **Resmî vektörler:** ML-KEM-1024, ML-DSA-87, SLH-DSA (NIST ACVP), HQC-256 (100 resmî vektör),
   Elligator 2 (RFC 9380), FIPS 203 sıkıştırması (tüm girdiler).
2. **Farklı uygulamalarla karşılaştırma:** libcrux ile RustCrypto `ml-kem` / `ml-dsa` rastgele
   girdilerde bayt bayt aynı sonucu vermelidir.
3. **Biçimsel doğrulama:** libcrux ML-KEM (hax/F*); Kani ile Shamir doğruluğu, çerçeve sıra
   kuralları, ayrıştırıcıların (imza, eşik parçası, `.krep` başlığı, C ABI girdisi) paniksizliği, PADMÉ
   sınırları.
4. **Uyumluluk:** her eski biçimden sabit test dosyaları her CI koşusunda açılır.
5. **Fuzz:** libFuzzer hedefleri (anahtar dosyaları, ayrıştırıcılar, biçimler, seal, ratchet, grup,
   onarım, CLI ek katmanları, C ABI'si); geçerli dosyalardan yapısal bozma ile.
6. **Mutasyon testi:** cargo-mutants ile test takımının yakalayamadığı değişiklikler aranır ve
   kapatılır; ayrıca bozuk dosyanın asla farklı içerikle açılmadığı rastgele testlerle sınanır.
7. **Zamanlama:** dudect (Welch t-testi) ile S-kutusu, GF(2⁸), Shamir ve etiket karşılaştırması;
   valgrind sır iziyle KEM, imza, AEAD, Shamir ve kaotik katmanda sırra bağlı dal ve adres araması.
8. **İkinci uygulama:** `scripts/spec_decode.py` yalnızca FORMAT.md'den yazılmıştır (HQC-256, Elligator 2 ve
   Kemeleon dahil) ve programın o anda yazdığı dosyaları açar.
9. **Arıza enjeksiyonu:** her dosya sistemi çağrısında hata ve SIGKILL; veri kaybı ve yarım dosya aranır.
   Rastgele komut dizileri bir modelle karşılaştırılır.
10. **Bellek:** bütün testler AddressSanitizer ile, seçilmiş testler Miri ile (büyük-uçlu s390x) koşar.
11. **Her açılışta öz test:** bilinen-cevap denetimi; kalıcı donanım hatası şifrelemeyi sessizce bozamaz.

## 7. Sınırlamalar

1. Yazılım bağımsız bir üçüncü taraf güvenlik denetiminden geçmemiştir.
2. ML-DSA'nın üst düzey imza algoritması ve ARM64 NEON yolu libcrux'un biçimsel doğrulama kapsamı
   dışındadır; `slh-dsa` ve `hqc-kem` sürüm adayıdır (sürümleri sabit). Hibrit tasarım bu yüzden vardır.
3. Kaotik katman kriptanalizden geçmemiştir; güvenlik iddiası standart katmanlara dayanır.
4. Dosya boyutu (yuvarlanmış), dosya adı ve yazılma zamanı gizlenmez.
5. Grafik arayüz yoktur; kütüphane, CLI ve bağlamalar (C, Python, WebAssembly) üzerinden kullanılır.

## 8. Sonuç

Kaotik, kuantum sonrası standartları birbirinden bağımsız ailelerle katmanlayarak tek bir
problemin çözülmesine karşı sigorta sağlar; çıktılarını rastgele veriden ayırt edilemez kılar ve
her iddiasını resmî vektörler, farklı uygulamalarla karşılaştırma, biçimsel kanıtlar, fuzz ve
mutasyon testiyle sınar. Ayrıntılı tehdit modeli ve bilinen sınırlar:
[GUVENLIK_MODELI.md](GUVENLIK_MODELI.md).
