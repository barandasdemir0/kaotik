# Kaotik Whitepaper (Teknik Taslak)

## Özet

Kaotik, dosya şifreleme için tasarlanmış bir Rust tabanlı kripto sistemidir. Sistem, standart ve kanıtlı primitifleri (AES-256-GCM, Argon2id/PBKDF2, HKDF, ML-KEM/Kyber) kaotik dönüşüm katmanı ile birleştirir. Amaç, standart kripto güvenliğini korurken analiz maliyetini artıran ek bir difüzyon/karıştırma katmanı sağlamaktır.

## 1. Tasarım Hedefleri

1. Platform bağımsız çalışma: Windows, Linux, macOS
2. Güvenli varsayılanlar: güçlü parola politikası, modern KDF
3. Post-quantum hazırlık: Kyber tabanlı mod
4. Kaotik katmanın korunması: ana modda çok katmanlı dönüşüm
5. Determinizm: tam sayı tabanlı kaotik çekirdek ile platformlar arası tutarlılık

## 2. Tehdit Modeli

Sistem aşağıdaki saldırı sınıflarına karşı dayanıklılık hedefler:

1. Pasif dinleme ve ciphertext analizi
2. Yanlış parola ile brute-force denemeleri
3. Ciphertext üzerinde aktif bayt bozma
4. Büyük dosya ile kaynak tüketimi (DoS) denemeleri

Sistem aşağıdaki konuda mutlak iddia yapmaz:

1. Teorik "kırılamazlık" garantisi
2. Bağımsız denetim olmadan kurumsal en yüksek güven sertifikasyonu

## 3. Kriptografik Mimarinin Özeti

### 3.1 Kaotik Mod (v10: parçalı, bağımsız anahtarlı kaskad)

```text
parola ──Argon2id(salt)──► ana anahtar ──HKDF-SHA512──┬─► k_kaos    ─► 8 kaotik katman
                                                      ├─► k_xchacha ─► XChaCha20-Poly1305
                                                      └─► k_aes     ─► AES-256-GCM
düz metin ─► rastgele dolgu ─► kaotik ─► XChaCha20-Poly1305 ─► AES-256-GCM
```

* Her katmanın anahtarı ayrı HKDF etiketiyle türetilir; anahtarlar birbirinden bağımsızdır. Bir katmanı
  (hatta ikisini) kırmak kalan katmanın anahtarı hakkında bilgi vermez: **gizlilik için üçü de kırılmalıdır.**
  Biri tamamen farklı tasarım (ARX: ChaCha), biri SPN (AES), biri kaotik dinamik: ortak bir zayıflık paylaşmazlar.
* Parola tahmini her yoldan Argon2id'den geçer. (v5'te kaotik katman parolayla **doğrudan, hızlı SHA-256 ile**
  anahtarlanıyordu: AES kırılsaydı parola kaotik katman üzerinden Argon2id atlanarak denenebilirdi. v9 bunu kapatır.)
* Başlığın tamamı (sürüm, salt, KDF, iki nonce) iki AEAD'de de AAD'dir; iki bağımsız etiket (Poly1305, GHASH).
* v9 yalnızca Argon2id kabul eder (başlıkla zayıf KDF'ye düşürme yok). v2–v5 dosyaları okunur.
* **v10**: aynı kaskad 1 MiB'lık parçalara uygulanır. Her parçanın kaotik tuzu ve iki AEAD'nin AAD'si
  parça numarasını ve son-parça bayrağını içerir (kesme/ekleme/sıra değişikliği reddedilir). Parçalar
  bağımsız olduğundan tüm çekirdeklerde işlenir; boyut sınırı yoktur, bellek sabittir. Dolgu son parçanın
  içindedir. Nonce'lar parça numarasından türetilir: anahtarlar dosya başına yeni olduğundan tekrar imkânsızdır.
* S-box sabit zamanlıdır (tablo gizli dizinle okunmaz).

8 kaotik katmanın her biri: HKDF-SHA256 anahtar akışı XOR → anahtara bağlı Fisher–Yates permütasyonu
(n! olasılık) → anahtara bağlı S-box (256! ≈ 2^1684 olasılık). Bu sayılar etkileyicidir ama **güvenlik sınırı
anahtardır (2^256)**: olası permütasyonların hepsi anahtardan seçildiği için saldırganın aradığı alan anahtar
uzayını aşamaz. 2^256 zaten fiziksel olarak tüketilemez.

Not: Kaotik katman bilimsel literatürde analiz edilmiş bir şifre değildir; bu yüzden tek başına güvenlik varsayımı
yapılmaz. Kaskad tasarımı tam da bunun için vardır: kaotik katman zayıf çıksa bile XChaCha20 ve AES korur;
onlar kırılsa kaotik katman ayakta kalan son duvardır.

#### π, altın oran ve asal sayılar hakkında

Bu sabitler zaten kullanılıyor — ama **gizli** olarak değil, "kolumda bir şey yok" (nothing-up-my-sleeve)
sabitleri olarak: kaotik parametre karıştırmada π'nin onaltılık basamakları (`0x243f6a8885a308d3…`, π = 3.243F6A88…),
`0x9e3779b97f4a7c15` = 2^64/φ (altın oran), SHA-256'nın tüm sabitleri ilk 64 asalın küp/karekökleri.
Bunlar tasarımcının gizli bir arka kapı saklamadığını gösterir.

"Her seferinde bilinmeyen bir π basamağı" güvenlik eklemez: π'nin istenen basamağı herkesçe hesaplanabilir
(BBP formülü), dolayısıyla gizli olan tek şey "hangi basamak" seçimidir — yani yine anahtar. Gizlilik
sabitlerden değil, yalnızca anahtardan gelir (Kerckhoffs ilkesi); bu yüzden kaotik katman π yerine
256 bit rastgele görünen bağımsız anahtarla beslenir.

### 3.2 AES Modu

1. Sadece AES-256-GCM
2. Chunk tabanlı stream işleme
3. Büyük dosyalar için performans odaklı kullanım

### 3.3 Kyber Modu

1. ML-KEM (Kyber-768) ile paylaşılan sır üretimi
2. Dosya içeriği AES-256-GCM ile şifrelenir
3. Gizli anahtar dosyası parola ile korunur

## 4. KDF Politikası

1. Yeni dosyalar: Argon2id (m_cost=65536, t_cost=3)
2. Eski dosyalar: PBKDF2-SHA512 (500000 iterasyon)
3. Geri uyumluluk dosya formatındaki KDF alanı ile sağlanır

## 5. Tam Sayı Tabanlı Kaotik Çekirdek

Sistemde f64 yerine tam sayı aritmetiği kullanılır.

Kazanımlar:

1. Platformlar arası sayısal davranışın öngörülebilir olması
2. IEEE-754 yuvarlama farklılıklarından kaçınma
3. Determinism testlerinin daha stabil yürütülmesi

Bu geçiş güvenliği tek başına "kusursuz" yapmaz; ancak operasyonel tutarlılık ve testlenebilirlik açısından kritik iyileştirmedir.

## 6. Format ve Bütünlük

1. Magic header ile format doğrulama
2. Mod bilgisi ve sürüm alanı
3. AES-GCM auth tag ile aktif bozma tespiti
4. Boyut sınırları ile bellek tüketim saldırılarına karşı koruma

## 7. Test ve Doğrulama Stratejisi

Uygulanan temel test sınıfları:

1. Roundtrip testleri (encrypt -> decrypt)
2. Yanlış parola başarısızlık testleri
3. Tamper testleri (ciphertext byte bozma)
4. Determinism testleri (sabit salt ile aynı katman sonucu)
5. Salt/nonce tazelik testleri

## 8. Sınırlamalar ve Gelecek Çalışmalar

1. Bağımsız üçüncü taraf güvenlik denetimi henüz tamamlanmamıştır.
2. Geniş kapsamlı benchmark raporları geliştirme aşamasındadır.
3. Grafik arayüz yoktur; kütüphane, CLI ve bağlamalar (C/Python/WASM) üzerinden kullanılır.

## 9. Sonuç

Kaotik, standart kriptografik temelleri koruyup kaotik katmanla ek karmaşıklık sağlayan hibrit bir yaklaşım sunar. Tam sayı tabanlı kaotik çekirdek ve genişletilmiş test seti ile sistem, hem mühendislik güvenilirliği hem de platform tutarlılığı açısından güçlü bir seviyeye taşınmıştır.
