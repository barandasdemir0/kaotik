# chaotic.rs — kaotik katmanlar

Bu belge [`chaotic.rs`](chaotic.rs) dosyasının ne yaptığını ve sınırlarını anlatır. Kesin tanım
koddur; biçimin bayt düzeyindeki yeri için bkz. [FORMAT.md §3](../FORMAT.md#3-parolalı-dosya-kaotik-v12).

## Amaç

Parolalı dosyada (kaotik mod) her 1 MiB'lık parça, iki standart AEAD'den (XChaCha20-Poly1305,
AES-256-GCM) önce 8 kaotik katmandan geçer. Katmanın anahtarı (`k_kaos`) Argon2id + HKDF ile
diğer iki anahtardan **bağımsız** türetilir. Katman uzunluğu korur ve tamamen terslenebilir.

Güvenlik iddiası bu katmana dayanmaz: en içte durur, dışındaki iki AEAD'den biri sağlam olduğu
sürece kaotik çıktı ne olursa olsun hiçbir şey görünmez. Katman yalnızca "iki standart katman
birden kırılırsa" senaryosu için ek derinliktir.

## Bir katman

Her katman `k` (1–8; özette 32 bit küçük sonlu tamsayı) için:

1. **Parametreler** (`derive_extended_params`): `SHA-256(k_kaos || u32le(k) || tuz || önceki_katmanın_dizi_özeti)`
   (ilk katmanda önceki özet yoktur, eklenmez)
   tabanından 12 adet 64 bitlik parametre. Her biri π'nin onaltılık basamaklarıyla (“kolumda bir şey
   yok” sabitleri) XOR'lanır; gizlilik sabitlerden değil, anahtardan gelir.
2. **Dizi** (`ChaosGen`): altı tam sayı tabanlı durum geçişinin çapraz bağlanmış birleşimi:
   lojistik, Hénon, Lorenz, Rössler, tent ve kübik eşlemler. 512 tur ısınma; her çıktı elemanı
   için 8 iç tur. Veri baytı başına bir 64 bitlik eleman üretilir.
3. **Dönüşüm** (`forward_layer`):
   - HKDF-SHA256 anahtar akışı ile XOR (`xor_keystream`; PRK = `SHA-256(dizi || tuz || anahtar)`),
   - dizinin belirlediği Fisher–Yates yer değiştirmesi (`permute`),
   - dizinin ilk elemanlarından türetilen 256 baytlık S-kutusu ile sabit zamanlı yerine koyma
     (`chaos_sbox`, `ct_substitute`).

Katman `k+1`'in dizisi yalnızca katman `k`'nin **dizi özetine** bağlıdır (veriye değil); bu
yüzden bir katman uygulanırken bir sonrakinin dizisi paralel üretilebilir.

## Determinizm

Tüm aritmetik tam sayıdır (kayan nokta yok): aynı anahtar, tuz ve uzunluk her platformda bayt
bayt aynı çıktıyı verir. Bu, altın vektörlerle (`GOLDEN`: uzunluk → çıktının SHA-256'sı) sabitlenir;
davranış sessizce değişemez. CI testleri x86-64 (taşınabilir, SSSE3, AVX2) ve ARM64 (NEON, qemu)
üzerinde çalıştırır.

## Sabit zamanlılık

S-kutusu gizli bir dizinle bellekten okunmaz (önbellek zamanlaması hangi baytın okunduğunu göremez):

- x86-64 (SSSE3/AVX2) ve ARM64 (NEON): tablo yazmaçlarda durur; her bayt için 16 alt tablonun
  hepsine `pshufb` / `tbl` ile bakılır, doğru sonuç maskeyle seçilir.
- Diğer hedefler: tablo her bayt için tamamen taranır (`subtle`).
- Tablonun kurulması ve tersi: sabit karşılaştırma ağı (`ct_sort256`), dal ve gizli adres yok.

**Sınır:** Fisher–Yates karıştırması baytları gizli konumlarda yer değiştirir (`permute`,
`unpermute`) ve seçimler `% (i + 1)` ile alınır: erişilen adresler gizli diziye bağlıdır. Bu biçimin
parçasıdır, bayt uyumluluğu bozulmadan kaldırılamaz. Aynı makinede önbelleği izleyen biri kaotik
katmanın permütasyonundan bilgi edinebilir. Dosyanın gizliliği buna dayanmaz: XChaCha20-Poly1305 ve
AES-256-GCM anahtarları HKDF ile ayrı türetilir ve sabit zamanlı kullanılır.

`src/timing.rs` bunu dudect (Welch t-testi) ile ölçer; `src/ctgrind.rs` ise gizli baytları valgrind ile
izler ve yukarıdaki sınır dışında hiçbir dal ya da adresin onlara bağlı olmadığını denetler. CI'daki
`timing` ve `ctgrind` işleri bir gerilemeyi yakalar.

## Performans

- Dizi hiç saklanmaz (8n bayt); yalnızca Fisher–Yates seçimleri (4n bayt) tutulur.
- Üreteç ayrı bir iş parçacığında koşar, özetleme ve seçimler eşzamanlı yapılır.
- Çözmede saklanmayan katmanlar kontrol noktalarından (`ChaosGen` kopyaları) paralel yeniden üretilir.
- Aynı uzunluktaki 2–4 kaydın üreteçleri aynı çekirdekte iç içe koşar (`fill_multi`,
  `apply_layers_group`); çıktı tek tek işlemeyle bayt bayt aynıdır.
- Kalan maliyet, tasarım gereği seri olan üreteç zinciridir.

## Giriş noktaları

| Fonksiyon | Kullanım |
|---|---|
| `apply_layers` / `reverse_layers` | Bir parçanın 8 katmanı (v10–v12) |
| `apply_layers_group` / `reverse_layers_group` | Eşit uzunluklu 2–4 parça birlikte |
| `apply_chaotic_xor_layers` / `reverse_chaotic_xor_layers` | Tek parça, tam paralel (eski v9 ve genel API) |
| `GeneratorStream` | Ham üreteç akışı; yalnızca istatistik araçları için (`examples/chaos_stream.rs`) |

Uzunluk sınırı parça başına 2³² − 1 bayttır (`check_len`); dosya düzeyinde sınır yoktur.

## Testler

- `GOLDEN` altın vektörleri ve ters dönüşüm (`apply` → `reverse` her uzunlukta aynı veriyi verir).
- Gruplu ve tek tek işlemenin bayt bayt aynı olması (`group_tests`).
- SIMD ve taşınabilir S-kutusu yollarının aynı sonucu vermesi (`substitute_tests`).
- İstatistik: monobit, bit konumları, bayt ki-kare, koşular ve seri korelasyon (`stat_*`);
  `cargo run --release --example chaos_stream | dieharder -a -g 200`.
