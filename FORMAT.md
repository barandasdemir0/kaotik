# Kaotik dosya biçimleri (bayt düzeyinde)

Bu belge, Kaotik'in **yazdığı** biçimleri başka bir dilde yeniden yazılabilecek kadar ayrıntılı
anlatır. Kaynak kod (`src/`) bağlayıcıdır; bu belge ile kod çelişirse kod doğrudur ve belge
düzeltilmelidir. Kaotik v2/v3 (PBKDF2), v5/v9/v10/v11, AES v3/v4 ve seal v1/v2 komut satırından
yazılmaz, yalnızca okunur. AES v8 (`--mode aes`), seal v3 (`--labeled`), eski Kyber modu, anahtar, pay
ve imza dosyalarının çoğu (KKEY, KPQS v1/v2, KSPW, KSGS, KSGP, KSIG, KSHR, KREV, KYBK; KPQS v3, kartlar
ve KTPM §6 / §6b'dedir) ile CLI'ın isteğe bağlı
katmanlarının (DMS1/DMS2 dead-man zarfı, kuantum kanaryası, polimorfik sarma, entropi zehirleme,
chaff, stego) bayt düzeni burada anlatılmaz; ilgili modüllerin (`src/cli_ext.rs` dâhil) başındaki
belgelerdedir (resim steganografisi: `stego_image_embed` ve `src/stego_image.rs`).

Kurallar: `||` art arda ekleme; `u16/u32/u64 BE` büyük-endian işaretsiz tamsayı; aksi
belirtilmedikçe uzunluklar bayttır. Tüm etiket (label) dizgileri ASCII'dir ve tırnaksız yazılır.

## İçindekiler
1. [Parola → anahtar](#1-parola--anahtar)
2. [Çerçeve katmanı (düz metin tarafı)](#2-çerçeve-katmanı)
3. [Parolalı dosya: kaotik v12 (etiketsiz)](#3-parolalı-dosya-kaotik-v12)
4. [İnkâr edilebilir dosya](#4-inkâr-edilebilir-dosya)
5. [Anahtarlı dosya: seal v4 (etiketsiz)](#5-anahtarlı-dosya-seal-v4), [seal v5 (üç aile)](#5b-anahtarlı-dosya-seal-v5-üç-matematik-ailesi)
   ve [seal v6/v7 (dosya anahtarına bağlı)](#5c-anahtarlı-dosya-seal-v6--v7-dosya-anahtarına-bağlı)
6. [Açık anahtar kartı ve sertifika](#6-açık-anahtar-kartı-ve-sertifika), [TPM'e mühürlü gizli anahtar](#6b-tpme-mühürlü-gizli-anahtar-ktpm),
   [tek parça kutu ve KKEY](#6c-tek-parça-kutu-ve-parolalı-gizli-anahtar-kkey),
   [toplu imza](#6d-toplu-imza-bir-hibrit-imza-mesaj-başına-merkle-kanıtı)
7. [Klasör arşivi (KDIR v2)](#7-klasör-arşivi-kdir-v2)
8. [Onarım verisi (.krep)](#8-onarım-verisi-krep)
9. [Zaman kilidi (.ktl)](#9-zaman-kilidi-ktl)
10. [Test vektörleri](#10-test-vektörleri)

---

## 1. Parola → anahtar

**Komut satırı dönüşümü.** `kaotik encrypt/decrypt` kullanıcının parolasını `P` doğrudan
kullanmaz; kütüphaneye şunu verir:

```
P' = P || "|CTX:" || hex16(SHA-256(P)) || "A1!"
```

`hex16`: özetin küçük harfli onaltılık yazımının ilk 16 karakteri. (`--gps`, `--time-slot` gibi
seçenekler özete `"|gps|" || değer` vb. ekler; varsayılan kullanımda yoktur.) Kütüphane API'si
(`encrypt_kaotik`, `decrypt_kaotik`) parolayı olduğu gibi kullanır.

**Argon2id.** `master = Argon2id(P', salt, m = 65536 KiB, t = 3, p = 1, çıktı 32, sürüm 0x13)`.
Maliyet biçimin parçasıdır; dosyada yazmaz.

**Alt anahtarlar.** `HKDF-SHA512(salt = salt, IKM = master)` ile üç bağımsız 32 baytlık anahtar:

| Anahtar | v12 `info` etiketi |
|---|---|
| `k_kaos` | `kaotik v12 stealth cascade: chaos layers` |
| `k_xchacha` | `kaotik v12 stealth cascade: xchacha20-poly1305` |
| `k_aes` | `kaotik v12 stealth cascade: aes-256-gcm` |

**Güçlü profil** (`encrypt --strong-kdf`, `encrypt_kaotik_strong`): RFC 9106 §4'ün birinci önerisi,
`master = Argon2id(P', salt, m = 2097152 KiB (2 GiB), t = 1, p = 4, çıktı 32, sürüm 0x13)`; etiketler
`kaotik v12 stealth cascade strong-kdf: chaos layers` / `…: xchacha20-poly1305` / `…: aes-256-gcm`.
Dosya düzeni (§3) aynıdır ve profil dosyada **yazmaz**: dışarıdan iki profil ayırt edilemez.
Çözücü profili kendiliğinden denemez (her yanlış parolada 2 GiB ayırmamak için); kullanıcı çözerken
`--strong-kdf` verir.

## 2. Çerçeve katmanı

Şifrelenen düz metin, kullanıcının verisinin kendisi değil, **çerçevelerden** oluşan bir akıştır.
Hepsi şifrenin içindedir.

```
çerçeve = tür(1) || uzunluk(u64 BE) || yük
sıra    = META? DATA* SIG? PAD? END            (başka her sıra reddedilir)
```

| Tür | Değer | Yük |
|---|---|---|
| DATA | 0 | veri, en çok 65536 bayt; boş dosyada hiç DATA çerçevesi yoktur |
| SIG | 1 | `u32 BE uz || imzacı_açık_anahtarı || u32 BE uz || bağlam || u32 BE uz || imza` |
| PAD | 2 | sıfır baytlar |
| END | 3 | boş (uzunluk 0) |
| META | 4 | üst bilgi, ör. `kaotik-dir-v1` (içerik bir klasör arşivi) |

META yükü en çok 65536, SIG yükü en çok 131072 bayttır. **İmza** şu 64 baytlık özetin üçlü imzasıdır
(Ed25519 + ML-DSA-87 + SLH-DSA; bkz. `src/signfile.rs`):

```
SHA-512("kaotik-frames-sig-v1" || u64 BE |meta| || meta || u64 BE |bağlam| || bağlam || SHA-512(veri))
```

`bağlam`: parolalı dosyada boş; seal dosyasında alıcıların kimlikleri
(`SHA-256("kaotik-recipient-v1" || açık_anahtar)`) art arda.

**Dolgu hedefi.** `toplam = şimdiye kadar yazılan + 18` (PAD ve END başlıkları). Hedef:
- varsayılan: `PADMÉ(max(toplam, 256))`; PADMÉ(L): `e = ⌊log₂ L⌋`, `s = ⌊log₂ e⌋ + 1`,
  son `e − s` bit sıfırlanacak şekilde yukarı yuvarla;
- `--size-class pow2`: `ikinin_kuvveti_yukarı(max(toplam, 65536))`;
- `--size-class <N>`: tam `N` (toplam daha büyükse hata);
- inkâr edilebilir dosyanın yarıları: ortak hedef (bkz. §4).

PAD çerçevesinin yük uzunluğu `hedef − toplam`'dır; böylece çerçeve akışının toplam boyu tam
hedef olur. Dosyanın kendisi bunun üstüne dış katmanın sabit ek yükünü taşır (ör. v12 başlığı ve
kayıt etiketleri, seal'da alıcı kapsülleri); `pow2` ile çıktı tam ikinin kuvveti değil, ikinin
kuvveti artı sabit bir miktardır. Aynı sınıftaki dosyalar yine aynı boydadır.

## 3. Parolalı dosya: kaotik v12

Dosyada hiçbir etiket, sürüm ya da uzunluk alanı yoktur:

```
dosya = salt(32) || kayıt_0 || kayıt_1 || … || kayıt_son
```

- `salt` rastgeledir; §10'daki bilinen etiketlerden biriyle başlıyorsa yeniden üretilir.
- Çerçeveli düz metin 1 MiB'lık (1 048 576) **parçalara** bölünür. Son parça her zaman 1 MiB'tan
  kısadır (veri tam katsa son parça boştur). Kayıt = parça + 32 bayt; son olmayan her kayıt tam
  `1 048 608` bayttır, son kayıt daha kısadır. Okuyucu son kaydı uzunluktan tanır.
- Parça `i` (u64), `son` ∈ {0,1}:

```
AAD      = "KAOS" || u16 LE 12 || 0x01 || salt || 0x01 || u64 BE i || son      (49 bayt)
kaos_tuz = salt || u64 BE i || son
xnonce   = u64 BE i || son || 0^15                                             (24 bayt)
nonce    = u64 BE i || son || 0^3                                              (12 bayt)

c1 = KAOTİK_KATMANLAR(k_kaos, kaos_tuz, parça)
c2, t1 = XChaCha20-Poly1305(k_xchacha, xnonce, AAD, c1)
c3, t2 = AES-256-GCM(k_aes, nonce, AAD, c2 || t1)
kayıt  = c3 || t2                       (|kayıt| = |parça| + 32)
```

AAD'nin ilk 40 baytı eski v10/v11 başlığının biçimidir; dosyaya yazılmaz, yalnızca sürümü (12) ve
tuzu doğrulamaya bağlar.

**KAOTİK_KATMANLAR** 8 katmandır (`katman_no` = 1…8, 4 bayt küçük sonlu). Her katman,
`SHA-256(k_kaos || katman_no || kaos_tuz || önceki_katmanın_dizi_özeti)` (ilk katmanda önceki özet
eklenmez) değerinden türetilen 12 parametreli tamsayı kaotik üretecin dizisinden
(veri baytı başına bir 64 bitlik sayı) şunları kullanır: HKDF ile anahtar akışı (XOR),
Fisher–Yates yer değiştirmesi ve sabit zamanlı S-kutusu. Kesin tanım `src/chaotic.rs`'dedir;
uygulamanın doğruluğu oradaki altın vektörlerle (`GOLDEN`) sınanır (§10). Bu katman yalnızca ek
derinliktir: gizlilik, altındaki iki standart AEAD'in **ikisinin de** kırılmamasına dayanır.

## 4. İnkâr edilebilir dosya

```
dosya = yarı_A || yarı_B          (|yarı_A| = |yarı_B|)
yarı  = v12 dosyası (§3), kendi tuzuyla
```

- `yarı_A` görünen içeriktir. `yarı_B` gizli içeriktir; gizli içerik yoksa aynı boyda rastgele
  baytlardır.
- İki yarının çerçeve akışları aynı hedef boya doldurulur:
  `L = max(|görünen|, |gizli|, reserve)`,
  `hedef = PADMÉ(max(L + 9·⌈L / 65536⌉ + 18, 256))` (L baytlık imzasız içeriğin çerçeveli boyu).
- Çözücü önce dosyanın tamamını tek bir v12 dosyası olarak dener, sonra ilk yarıyı, sonra ikinci
  yarıyı. Her adayda yalnızca son kaydı doğrular, sonra tamamını çözer.

## 5. Anahtarlı dosya: seal v4

```
dosya   = stanza_1 || … || stanza_n || akış
stanza  = temsilci(32) || kemeleon(1889) || sarılı_yük(37) || etiket(16)      (1974 bayt)
```

Alıcı sayısı dosyada yazmaz. Okuyucu stanzaları sırayla dener (en çok 1024).

**Kapsülleme** (alıcı açık anahtarı `pk_x` (X25519, 32) || `pk_m` (ML-KEM-1024, 1568)):
1. Geçici X25519 anahtarı `e` (32 rastgele bayt, kenetlenmiş). Nokta
   `E = e·B + T`, burada `T` 8 burulma noktasından rastgele biridir (`T` paylaşılan sırrı
   değiştirmez, ama noktayı alt gruptan çıkarır). `u = E`'nin Montgomery u-koordinatı.
2. `temsilci`: `u`'nun Elligator 2 ters görüntüsü (RFC 9380 §6.7.1, curve25519, Z = 2), 254 bit
   küçük-endian; üst 2 bit rastgele. Ters görüntüsü olmayan `u` için 1. adım tekrarlanır.
   Çözücü: üst 2 biti sıfırla, alan elemanı `r`'yi `map_to_curve_elligator2`'ye ver, `u`'yu al.
3. `ss_x = X25519(e, pk_x)`. `(ct_m, ss_m) = ML-KEM-1024.Encaps(pk_m)`.
4. `kemeleon` (aşağıda): `ct_m`'nin rastgele görünen kodlaması.
5. Ortak sır:

```
transkript = SHA-512( ∀ x ∈ [u, pk_x, ct_m, pk_m]:  u32 BE |x| || x )
ss = HKDF-SHA512-Expand(PRK = HKDF-Extract(salt = SUITE, ss_m || ss_x), info = transkript, 32)
SUITE = "KAOTIK-HYBRID-v1/X25519+MLKEM1024/Ed25519+MLDSA87/XChaCha20Poly1305/HKDF-SHA512"
```

**Kemeleon** (ML-KEM-1024 şifreli metni → 1889 bayt):
1. `ct_m`'yi FIPS 203 ByteDecode ile 1280 katsayıya aç: önce 1024 tane 11 bitlik, sonra 256 tane
   5 bitlik (bitler küçük-endian, art arda).
2. Her katsayı `y` için `Compress_d(x) = y` koşulunu sağlayan `x ∈ [0, 3329)` değerlerinden birini
   tekdüze rastgele seç.
3. `V = Σ xᵢ·3329ⁱ` (i = 0 ilk katsayı). `X`: 15112 bitlik tekdüze rastgele sayı,
   `Y = ⌊X / 3329¹²⁸⁰⌋·3329¹²⁸⁰ + V`. `Y ≥ 2¹⁵¹¹²` ise baştan dene. Çıktı: `Y`, 1889 bayt
   küçük-endian.
4. Çözücü: `Y`'yi 3329'a art arda bölerek kalanları al, her birini `Compress_d` ile sıkıştır,
   ByteEncode ile paketle, standart ML-KEM çözmesi uygula.

**Sarılı yük** (37 bayt, düz hâli):

```
tür(1: 1 = anahtar, 2 = Shamir payı) || alıcı_sayısı(u16 BE) || eşik_k(1) || pay_x(1) || değer(32)
```

`tür = 1` için `k = x = 0` ve `değer = DEK`. Eşikli dosyada (`tür = 2`) `değer`, DEK'in GF(2⁸)
Shamir payıdır (`src/shamir.rs`). Sarma:

```
wrap_key = HKDF-SHA512(salt = SUITE, IKM = ss).Expand(info = u32 BE 10 || "kpqf4 wrap" || ct, 32)
sarılı_yük || etiket = XChaCha20-Poly1305(wrap_key, nonce = 0^24, AAD = ct, yük)
ct = temsilci || kemeleon
```

İlk stanza bilinen bir etiketle başlıyorsa yeniden üretilir.

**Eşik parçası** (`share-open` çıktısı, düz biçim):
`"KPRT" || 1 || SHA-256("kaotik-v4-header" || tüm stanzalar) || u16 BE n || k || x || pay(32)`.

**Akış** (`DEK` ile, çerçeve katmanı §2 içinde):

```
akış   = önek(19 rastgele) || kayıt_0 || …       (son olmayan kayıt 65536 + 16 bayt; son daha kısa)
nonce  = önek || u32 BE sayaç || son              (24 bayt)
AAD    = "kaotik stealth stream v1" || önek || "kaotik seal v4"
kayıt  = XChaCha20-Poly1305(DEK, nonce, AAD, parça) || etiket
```

## 5b. Anahtarlı dosya: seal v5 (üç matematik ailesi)

Tüm alıcıların kartı HQC-256 açık anahtarı taşıyorsa (kart v3/v4) `seal` v5 yazar, değilse v4; en az
bir kart v4 ise bunların bağlı karşılığı v7 / v6 yazılır (§5c).
v5 de etiketsizdir ve rastgele bayttan ayırt edilemez. Saldırganın **eliptik eğri** (X25519),
**kafes** (ML-KEM-1024) ve **hata düzelten kod** (HQC-256; NIST seçimi, FIPS 207 olarak planlanıyor) problemlerinin üçünü birden
kırması gerekir.

```
dosya     = stanza_1 || … || stanza_n || hqc_1 || … || hqc_n || akış
stanza_i  = §5 ile aynı düzen (1974 bayt), sarma etiketi "kpqf5 wrap", yükün değer alanı maskeli
hqc_i     = ct_q(14421) || denetim(16)                                       (14437 bayt)
```

Stanzalar v4 ile aynı yerlerde durur: okuyucu her stanza için **tek** hibrit çözme yapar ve
önce `"kpqf4 wrap"`, sonra `"kpqf5 wrap"` sarmasını dener. v5 eşleşirse `n` stanzadan sonra
`n` HQC girdisi okunur; kendi sırasındaki (`i`) girdi kullanılır. Eski (v4) okuyucu v5 dosyada
hiçbir stanzayı açamaz.

`derive(sır, etiket, bağlam) = HKDF-SHA512(salt = SUITE, IKM = sır).Expand(info = u32 BE |etiket| || etiket || bağlam, 32)`.

**Kapsülleme** (alıcı başına):
1. §5'teki gizli hibrit kapsülleme: `ct_h = temsilci || kemeleon`, hibrit sır `ss_h`.
2. `(ct_q, ss_q) = HQC-256.Encaps(pk_q)`; `m` (32) ve tuz (16) rastgele.
3. `ct_q = u(7205) || v(7200) || tuz(16)`. `u` 57637 bittir; son baytının üst 3 biti
   (`0xE0`) **rastgele** doldurulur (çözücü HQC çözmesinden önce sıfırlar).
   Ayrıca yarı olasılıkla `u`'nun 57637 anlamlı bitinin tümü çevrilir (`u ← u + J`). Gerçek `u`'nun
   paritesi her zaman açık anahtardaki `s`'ninkine eşittir (ağırlıklar tek); çevirme olmasa bu,
   kartı bilen herkese dosyayı rastgele bayttan ayırt ettirirdi. Çözücü, dolgu bitlerini sıfırladıktan
   sonra parite(`u`) ≠ parite(`s`) ise `u`'yu geri çevirir. Aşağıda `ct_q_kablo` dosyadaki baytlardır
   (çevrilmiş olabilir, dolgu bitleri dâhil); `ct_q'` çevrilmemiş ve dolgu bitleri sıfır hâlidir.
   Bu kuraldan önce yazılmış dosyalarda parite hep tutar, onlar aynen açılır; bu kuraldan
   sonra yazılan dosyaların yarısını eski sürümler açamaz.
4. Üç aileli sır:

```
ss3   = derive(ss_h || ss_q, "kaotik-kem3/x25519+mlkem1024+hqc256",
               SHA-512(∀ x ∈ [ct_h, ct_q', pk_q]: u32 BE |x| || x))
maske = derive(ss3, "kpqf5 mask", ct_h)          → yükün değer alanı (32 bayt) ⊕ maske
sarma = derive(ss_h, "kpqf5 wrap", ct_h)         → §5'teki gibi XChaCha20-Poly1305, AAD = ct_h
denetim = XChaCha20-Poly1305(derive(ss3, "kpqf5 check", ct_h), nonce 0^24,
                              AAD = stanza_i || ct_q_kablo, düz metin = boş) etiketi
```

Hibrit kısmı kıran (`ss_h`'yi bilen) saldırgan yalnızca alıcı sayısını ve maskeli değeri görür;
maske `ss3`'e, yani HQC'ye de bağlıdır. HQC'yi kıran saldırgan `ss_h` olmadan bir şey öğrenmez.
Denetim etiketi, HQC girdisinin (dolgu bitleri dâhil) ve stanzanın değiştirilmesini yakalar.

**Eşik parçası (v5)**: `"KPRT" || 2 || SHA-256("kaotik-v5-header" || tüm stanzalar || tüm HQC girdileri)
|| u16 BE n || k || x || pay(32)`. v4 ve v5 parçaları karıştırılamaz.

**Akış**: §5 ile aynı, yalnızca son AAD bileşeni `"kaotik seal v5"`.

**HQC anahtarı**: v2 ana tohumdan `HKDF-SHA512(salt = "kaotik-kem-seed-v1", IKM = tohum).Expand("hqc-256", 32)`
→ `HQC-256.KeyGen_deterministic`. X25519 ve ML-KEM tohumları değişmez (aynı kimlik, aynı parmak izi
temeli); v1 (tohumsuz) anahtarların HQC bileşeni yoktur.

> `hqc-kem` (RustCrypto) henüz sürüm adayıdır (`0.1.0-rc.3`) ve sürümü sabitlenmiştir. HQC
> bağımsız denetimden geçmemiş olsa bile v5 en az v4 kadar güçlüdür: `ss3` hibrit sırrı da içerir.

## 5c. Anahtarlı dosya: seal v6 / v7 (dosya anahtarına bağlı)

Alıcılardan en az birinin kartı v4 ise `seal` v6 (kartlardan biri HQC'siz) ya da v7 yazar.
Gövde tek olduğundan HQC'siz tek bir alıcı, HQC'li alıcılar dahil herkesi iki aileye (v6) indirir.

```
v6 = stanza_1 || … || stanza_n || özet(32) || akış
v7 = stanza_1 || … || stanza_n || hqc_1 || … || hqc_n || özet(32) || akış
özet = derive(DEK, "kaotik-file-key-commit-v1", "")
```

Kapsüller, HQC girdileri ve akış v4 / v5 ile **aynıdır**; yalnızca etiketler değişir:
sarma `"kpqf6 wrap"` / `"kpqf7 wrap"`, v7'de maske `"kpqf7 mask"` ve denetim `"kpqf7 check"`.
Akışın AAD'si değişmez (`"kaotik seal v4"` / `"kaotik seal v5"`): `rekey` gövdeye dokunmadan v4/v5
dosyayı v6/v7'ye taşıyabilir. Okuyucu her kapsülde dört sarma etiketini dener; eşleşen etiket sürümü
verir. Dosya anahtarı (ya da eşikli dosyada paylardan birleştirilen anahtar) `özet` ile karşılaştırılır;
tutmazsa dosya reddedilir. Böylece bütün alıcılar aynı anahtarı, dolayısıyla aynı içeriği alır.

**Eşikli v6/v7**: alıcı başına pay v4/v5 ile aynı; parça sürümü `3` (v6) / `4` (v7), özet
`SHA-256("kaotik-v6-header" | "kaotik-v7-header" || tüm stanzalar || [HQC girdileri] || özet)`.
Verilen pay sayısı k'den fazlaysa her fazladan pay, ilk k − 1 payla aynı anahtarı vermelidir (tüm
sürümlerde).

**Kural (sürüm düşürmeye karşı)**: v3 gizli anahtar (kartı v4) yalnızca v6/v7 açar; v1–v5 dosyaları
ve eşik parçalarını reddeder. Eski sürümler v4 kartı okuyamadığından bu alıcılara meşru biçimde eski
dosya yazılmış olamaz. v2 ve daha eski anahtarlar her sürümü açmaya devam eder.

## 6. Açık anahtar kartı ve sertifika

**Gizli anahtar v3** (`keygen` çıktısı): `"KPQS" || 3 || tohum(32) || son_kullanma_günü(u32 BE)`;
v2 ile aynı tohum ve anahtarlar, yalnızca bağlı dosyalar (§5c). Kâğıt yedek yükünde
(`tohum || son_kullanma`) v3, son kullanma alanının üst bitiyle (`0x80000000`) belirtilir.

**Kart v4**: kart v3 ile aynı düzen ve uzunluk, sürüm baytı `4` (v3 gizli anahtarın kartı). Parmak izi
aynı kuralla; sürüm baytı da kapsandığından v3 ve v4 kartın parmak izleri farklıdır.

**Kart v3** (v2 anahtardan `kaotik card` / `paper-restore` çıktısı; `keygen` v3 anahtar ve kart v4 yazar):
`"KPQP" || 3 || son_kullanma_günü(u32 BE) || iptal_özeti(32) || pk_x(32) || pk_m(1568) || pk_q(7237)`
(8878 bayt). `pk_q` = HQC-256 açık anahtarı; son baytının üst 3 biti sıfır olmalıdır. Parmak izi
v2 ile aynı kuralla (kartın tamamı) hesaplanır; bu yüzden aynı anahtarın v2 ve v3 kartlarının
parmak izleri farklıdır.

**Kart v2** (`<ad>.pub`, etiketli):
`"KPQP" || 2 || son_kullanma_günü(u32 BE; 0 = süresiz) || iptal_özeti(32) || pk_x(32) || pk_m(1568)`.
`iptal_özeti = SHA-256("kaotik-revocation-hash-v1" || iptal_sırrı)`. Parmak izi:
`SHA-256("kaotik-card-fingerprint-v2" || kartın tamamı)`'nın ilk 16 baytı, `XXXX-…` olarak.
12 kelime: aynı 16 bayt, BIP-39 kodlaması (128 bit + 4 bit sağlama).

**Sertifika** (`<kart>.cert`):

```
"KCRT" || 1 || kart_özeti(32) || verilme_günü(u32 BE) || u16 BE |ad| || ad(UTF-8, ≤ 256)
       || u32 BE |imzacı| || imzacı_açık_anahtarı || u32 BE |imza| || imza
kart_özeti = SHA-256("kaotik-card-cert-v1" || kartın tamamı)
ileti      = "kaotik-card-cert-v1" || kart_özeti || verilme_günü || u16 BE |ad| || ad
imza       = KSIG dosya imzası (`src/signfile.rs` başındaki belge):
             üçlü imza( SHA-512("kaotik-file-digest-v1" || ileti) ), bağlam "kaotik file signature v1"
```

Dosya imzası (`sign`), `"kaotik-card-cert-v1"` ile başlayan içeriği imzalamayı, doğrulama (`verify-sig`)
da kabul etmeyi reddeder: bir dosya imzası sertifika, sertifika imzası da dosya imzası olarak
kullanılamaz.

**Tohumdan anahtarlar** (v2/v3 gizli anahtar, kâğıt yedek): `HKDF-SHA512(salt = "kaotik-kem-seed-v1",
IKM = tohum)`'dan `Expand(info = "x25519", 32)` X25519 gizli sayısı, `Expand(info = "ml-kem-1024", 64)`
ML-KEM-1024 tohumu (d || z), `Expand(info = "hqc-256", 32)` HQC-256 tohumu. İptal sırrı:
`HKDF-SHA512(salt = "kaotik-revocation-v1", IKM = tohum).Expand(info = "revocation secret", 32)`.

**Kâğıt yedek** (`paper-backup`): BIP-39 İngilizce listesi ve kodlaması (veri bitleri + SHA-256'nın
ilk `bit/32` biti sağlama, 11 bitlik kelimeler). 27 kelime: `tohum(32) || son_kullanma(u32 BE)` (v3
anahtarda son kullanmanın üst biti `0x80000000`). 33 kelime: pay = `eşik(1) || x(1) || takım(2) ||
y(40)`; paylanan değer `tohum || son_kullanma || SHA-256("kaotik-paper-share-v1" || tohum ||
son_kullanma)[..4]` (Shamir, GF(2⁸), `src/shamir.rs`).

## 6b. TPM'e mühürlü gizli anahtar (KTPM)

`keygen --tpm` çıktısı:
- v1: `"KTPM" || 1 || u32 BE |pub| || pub || u32 BE |priv| || priv`; TPM'deki mühürlü veri gizli
  anahtar dosyasının kendisidir.
- v2 (`--protect` ve/veya `--tpm-pcr`): `"KTPM" || 2 || bayrak(1: bit 0 PIN, bit 1 PCR) ||
  pcr_maskesi(u32 BE; bit i = PCR i, SHA-256 bankası) || tuz(32) || m, t, p(3 × u32 BE) ||
  u32 BE |pub| || pub || u32 BE |priv| || priv || gövde`. TPM'de 32 rastgele bayt `T` mühürlüdür.
  PIN varsa `a = Argon2id(PIN, tuz, m, t, p)`; TPM yetkisi `derive(a, "kaotik-tpm-auth-v1", "")`'nın
  ilk 16 baytının küçük harfli onaltılık yazımı (32 karakter; `derive`: §5b); politika PCR'de `PolicyPCR`
  (+ PIN'de `PolicyPassword`). `gövde = XChaCha20-Poly1305(derive(T || a, "kaotik-tpm-file-key-v1", ""),
  AAD = gövdeden önceki tüm baytlar, gizli anahtar dosyası)` (§6c'deki kutu biçimi).

Mühürlü nesnenin üst anahtarı saklanmaz, her seferinde yeniden türetilir: sahip hiyerarşisinde
`tpm2_createprimary -C o -g sha256 -G ecc` (tpm2-tools varsayılan ECC P-256 depolama şablonu).

## 6c. Tek parça kutu ve parolalı gizli anahtar (KKEY)

**Kutu** (`hybrid::seal`; KKEY, KTPM ve oturum kayıtları kullanır):

```
kutu(anahtar, AAD, m) = 1 || nonce(24 rastgele) || XChaCha20-Poly1305(anahtar, nonce, 1 || AAD, m)
```

**KKEY** (`keygen --protect`): gizli dosya (KPQS ya da KSGS) parolayla kilitlenir. Parola olduğu gibi
kullanılır (§1'deki komut satırı dönüşümü **yoktur**); maliyet dosyada yazar.

```
başlık = "KKEY" || 1 || tuz(32) || m(u32 BE, KiB) || t(u32 BE) || p(u32 BE)
dosya  = başlık || kutu(Argon2id(parola, tuz, m, t, p), AAD = başlık, gizli dosya)
```

## 6d. Toplu imza (bir hibrit imza, mesaj başına Merkle kanıtı)

`src/batchsig.rs`. `n` mesaj (1 ≤ n ≤ 2^20) tek hibrit imzayla (Ed25519 + ML-DSA-87) imzalanır.
Tamsayılar büyük sonludur, `H` = SHA-512 (64 bayt), `tuz` toplu iş başına 32 rastgele bayttır.

```
yaprak(i)        = H(0x00 || "kaotik-batch-v1" || tuz || u32 i || mesaj_i)
düğüm(k, j, a, b) = H(0x01 || "kaotik-batch-v1" || tuz || u8 k || u32 j || a || b)
```

Katman 0 yapraklardır. Katman `k`'nin `j`. düğümü, katman `k − 1`'in `2j` ve `2j + 1`. düğümlerinin
`düğüm(k, j, …)`'sidir; katmanın sonunda tek kalan düğüm özetlenmeden aynen bir üst katmana geçer.
Tek düğüm kalınca o köktür (`n = 1`'de kök yapraktır).

```
kök_iletisi = 1 || u32 n || tuz || kök                                  (101 bayt; saklanmaz)
başlık      = 1 || u32 n || tuz || imza                                  (4728 bayt)
imza        = hibrit imza(ROOT_SUITE || u8 |bağlam| || bağlam || kök_iletisi), ML-DSA bağlamı = bağlam
ROOT_SUITE  = "KAOTIK-BATCH-v1/Ed25519+MLDSA87/SHA512-Merkle"
kanıt       = varint k || varint i₁ || varint (i₂ − i₁ − 1) || … || varint (i_k − i_{k−1} − 1) || düğümler
```

Kök başlıkta yoktur: doğrulayan onu mesajlardan ve kanıttan kurar, `kök_iletisi`'ni yeniden yazar ve
imzayı onun üzerinde denetler (64 bayt kazanç; kök yanlışsa imza tutmaz). Kanıt `k ≥ 1` mesajı
(sıra numaraları artan, `i_k < n`) birlikte kapsar. `varint` en kısa yazımlı LEB128'dir (7 bitlik
gruplar, düşük grup önce, son baytın üst biti 0), en çok 3 bayt; en kısa olmayan yazım reddedilir.

`düğümler`, bilinen düğümlerden (başta kapsanan yapraklar) köke çıkarken eksik kalan kardeşlerdir:
katman katman aşağıdan yukarı, katman içinde soldan sağa. Bir katmanda, sıralı bilinen düğümlerin her
biri için: `j` tekse sol kardeş `j − 1` (her zaman eksiktir: bilinseydi bir önceki adımda eşleşirdi)
düğümlere eklenir; `j` çift ve `j + 1` de biliniyorsa ikisi eşleşir (düğüm eklenmez); değilse ve
`j + 1 <` katman boyuysa sağ kardeş eklenir; değilse düğüm aynen üste çıkar. Her düğüm tam bir kez
kullanılmalı: fazla ya da eksik bayt reddedilir. Böylece her kanıtın tek bir geçerli yazımı vardır.

- Tek mesaj (`k = 1`): en çok `4 + 64 × ⌈log2 n⌉` bayt (1.024 mesajda 643, 2^20 mesajda 1.284).
- Birkaç mesaj: ortak kardeşler bir kez yazılır, birbirinden hesaplanabilenler hiç yazılmaz
  (ör. 1.024 mesajlık bir işin ardışık 8 mesajı: 8 düğüm, 521 bayt; 8 ayrı kanıt 5.136 bayt).
- Bütün mesajlar imza sırasıyla elde ise kanıt gerekmez: kök doğrudan kurulur.

Hibrit imza sıradan imzanın aynısıdır (`hybrid::SUITE` yerine `ROOT_SUITE`): iki suite 7. baytta
ayrılır, sıradan imza başlık yerine, başlık sıradan imza yerine geçemez. Doğrulayan; başlığın
uzunluğunu, sürümünü (1), `1 ≤ n ≤ 2^20`'yi, kanıtı ve imzayı denetler. C arayüzünde
(`kaotik_batch_sign`) kanıtlar sırayla, her biri `u32 uzunluk || kanıt` olarak tek tamponda döner;
`kaotik_batch_merge` aynı toplu işin kanıtlarını birleştirir, `kaotik_batch_verify_many` birleşik
kanıtı ya da (kanıt boşsa) bütün mesajları doğrular.

## 7. Klasör arşivi (KDIR v2)

Klasör şifrelenirken düz metin bu arşivdir; çerçevede `META = "kaotik-dir-v1"` bulunur.

```
"KDIR" || 2 || kayıt* || 0
kayıt = tür(1: klasör, 2: dosya) || u16 BE |yol| || yol || izin(u32 BE) || mtime(i64 BE, Unix sn)
        || [dosyada: u64 BE boyut || içerik]
```

Yol `/` ayraçlı, göreli UTF-8'dir; `..`, `.`, boş bileşen, `\`, `:`, NUL ve denetim karakterleri
reddedilir. Sürüm 1'de `mtime` alanı yoktur.

## 8. Onarım verisi (.krep)

```
başlık = "KREP" || 1 || dosya_boyu(u64 BE) || S(u32 BE) || K(u16 BE) || m(u16 BE) || G(u32 BE)
         || SHA-256(dosya) || parça_özetleri(16'şar) || eşlik_özetleri(16'şar) || SHA-256(önceki her şey)
.krep  = başlık || eşlik_parçaları || başlık
```

Parça `t` (S baytlık; son parça sıfırla tamamlanır) grup `t mod G`'ye, grup içinde `j = ⌊t / G⌋`
sırasına girer. Grup `g`'nin eşlik parçası `i` (0 ≤ i < m): `Σⱼ C[i][j] · veri_j`, GF(2⁸)
(indirgeme polinomu 0x11B) üzerinde Cauchy katsayısı `C[i][j] = 1 / (i ⊕ (m + j))`. Eşlik
parçaları `g·m + i` sırasıyla yazılır. Parça özeti:
`SHA-256("kaotik-repair-v1" || tür(0 veri, 1 eşlik) || u64 BE sıra || parça)`'nın ilk 16 baytı.
Ayrıntı: `src/repair.rs`.

## 9. Zaman kilidi (.ktl)

```
"KTLK" || 1 || T(u64 BE) || N(256 bayt BE) || akış
```

`N = p·q` (iki 1024 bitlik asal). Oluşturan `φ(N)`'yi bildiğinden `b = 2^(2^T mod φ(N)) mod N`'yi
hızlı hesaplar. Açan T kez sırayla kare alır: `b = 2^(2^T) mod N`.

```
anahtar = SHA-512("kaotik-timelock-v1" || N || u64 BE T || b(256 bayt BE))[0..32]
akış    = §5'teki akış; AAD sonu "kaotik seal v4" yerine "kaotik timelock v1" || ilk 269 bayt
```

Akışın düz metni dosyanın kendisidir: §2'nin çerçeveleri **yoktur** (dolgu da yok; boyut görünür).

## 10. Test vektörleri

| Ne | Nerede |
|---|---|
| §1–§3'ün kendisi: v12 dosyası yalnızca bu belgedeki adımlarla (kütüphanenin çözücüsü olmadan) açılır | `tests/format_spec.rs` |
| §6d: toplu imza örneği (`msg.batch`) belgedeki adımlarla doğrulanır | `tests/format_spec.rs` → `batch_signature_verifies_by_spec` |
| §2, §5–§6c, §8, §9: bağımsız ikinci uygulama (Python + OpenSSL, HQC-256 dâhil; Kaotik kodu yok) test dosyalarını ve ikilinin yeni yazdıklarını açar | `scripts/spec_decode.py` |
| Her biçimden bilinen dosyalar (parola `kX9#vL2qT!m8Rz4$wP7n`, test anahtarları) | `tests/fixtures/`, açıklama `tests/fixtures/README.md`; `scripts/compat_check.sh` hepsini açar |
| Elligator 2 eşlemesi: RFC 9380 Ek J.4 (15 vektör) | `src/stealth.rs` → `elligator_map_matches_rfc9380_vectors` |
| ML-KEM sıkıştırması (FIPS 203), tüm girdiler | `src/stealth.rs` → `compression_matches_fips203_exhaustively` |
| Kaotik katmanlar: uzunluk → SHA-256(çıktı) | `src/chaotic.rs` → `GOLDEN` |
| QR: ISO 18004 Ek I RS örneği | `src/qr.rs` → `rs_matches_known_vector` |

**Bilinen etiketler** (etiketsiz dosyanın ilk 4 baytı bunlardan biri olamaz):
`KAOS KAOT KCRT KDIR KKEY KPQF KPQP KPQS KPRT KREP KREV KSGP KSGS KSHR KSIG KSPW KSTR KTLK KTPM KYBK DMS1 DMS2`.
