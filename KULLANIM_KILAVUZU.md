# Kaotik Kullanım Kılavuzu

Bu kılavuz, Kaotik aracını günlük kullanım için adım adım anlatır.

## 1. Hızlı Başlangıç

1. Proje dizinine girin:

```bash
cd kaotik
```

2. Release derleme yapın:

```bash
cargo build --release
```

3. Çalıştırılabilir dosya:

- Windows: `target/release/kaotik.exe`
- Linux/macOS: `target/release/kaotik`

## 2. Temel Komutlar

### 2.0 Parolasız (anahtarla) şifreleme — önerilen

Parola gerekmez. Dosya anahtarı rastgele 256 bittir ve alıcının kartındaki üç bağımsız açık
anahtara bağlanır: X25519 (eliptik eğri) + ML-KEM-1024 (kafes) + HQC-256 (hata düzelten kod).
Parola tahmini (yapay zekâ destekli olsa bile) diye bir saldırı yoktur. Boyut sınırı yoktur.

```bash
kaotik keygen -o ben                          # ben.key (gizli, 0600) + ben.pub (paylaşılır)
kaotik seal  -i belge.pdf -o belge.kpq --to ben.pub      # kendine veya başkasının .pub dosyasına
kaotik open  -i belge.kpq -o belge.pdf --key ben.key
```

- `ben.key` dosyasını koruyun (yedekleyin, paylaşmayın); ele geçiren dosyaları açabilir.
- Başkasına göndermek için onun `.pub` dosyasıyla `seal` edin; `keygen`'in yazdığı parmak izini
  telefonda/yüz yüze karşılaştırarak açık anahtarın gerçekten ona ait olduğunu doğrulayın.
- İsteğe bağlı: `keygen --protect` gizli anahtarı ayrıca parolayla kilitler (`KAOTIK_PASSWORD`;
  Argon2id 256 MiB). `--protect --strong-kdf` ile 2 GiB profil kullanılır; profil kilitli dosyada
  saklandığı için açarken bayrak gerekmez (`paper-restore` ve `sign-keygen` için de geçerli).
  `--features keyring` ile derlenmişse `keygen --keyring ad` / `open --keyring ad` gizli anahtarı
  işletim sisteminin anahtar zincirinde tutar (Linux keyutils yeniden başlatmada silinebilir: yedek alın).
- Şifreli dosya kime ait olduğunu (alıcı kimliğini) sızdırmaz.

#### Birden çok alıcı

```bash
kaotik seal -i rapor.pdf -o rapor.kpq --to ali.pub --to ayse.pub --to ben.pub
```
Her alıcı kendi `.key` dosyasıyla açar; dosya kimin açabildiğini sızdırmaz, alıcı listesi değiştirilemez.

#### Anahtarı paylara bölmek (Shamir, k-of-n)

Gizli anahtarı tek bir yerde tutmak yerine N parçaya bölün; herhangi K parça yeter, K−1 parça
anahtar hakkında **matematiksel olarak hiçbir şey** söylemez (işlem gücü ne olursa olsun).

```bash
kaotik keygen -o sirket --split 3/5            # sirket.pub + sirket.share1..5 (.key yazılmaz)
kaotik open -i dosya.kpq -o dosya --share sirket.share1 --share sirket.share4 --share sirket.share5
kaotik split --key ben.key --split 2/3 -o ben   # mevcut anahtarı böl
kaotik combine --share ben.share1 --share ben.share3 -o ben.key   # tek dosyaya geri kur
```
Payları farklı kişilere/yerlere koyun (kasa, ikinci bilgisayar, güvenilen kişi). Bozuk ya da başka
anahtara ait pay reddedilir. `open --share` anahtarı diske yazmaz.

#### YubiKey'e bağlamak

```bash
ykman otp chalresp --generate 2                 # YubiKey'de bir kez: yuva 2'ye HMAC-SHA1 anahtarı
kaotik keygen -o ben --yubikey 2                # ben.key yalnızca bu YubiKey takılıyken açılır
KAOTIK_PASSWORD='...' kaotik keygen -o ben2 --yubikey 2   # YubiKey + parola (iki faktör)
kaotik open -i dosya.kpq -o dosya --key ben.key # YubiKey'e dokunmanız istenebilir
```
YubiKey'in içindeki anahtar dışarı hiç çıkmaz; `ben.key` çalınsa bile cihaz olmadan açılamaz.
YubiKey kaybolursa açılamaz: önce `kaotik split` ile paylar halinde yedek alın.

**Üç matematik ailesi:** yeni anahtarların kartı (v4; v2 anahtarlarınki v3) X25519 + ML-KEM-1024 +
HQC-256 taşır; `seal` bu kartlara üç aileli dosya yazar (v4 karta v7, v3 karta v5). Eski (v2) bir
anahtarınız varsa aynı tohumdan v3 kart üretip paylaşın: `kaotik card --key ben.key -o ben.pub`.
Alıcılardan birinin kartı HQC'siz (v1/v2) ise dosya iki aileli olur (v4, bağlıysa v6).
`kaotik info ben.pub` kartın kaç aile taşıdığını gösterir.

**Bağlı dosyalar:** `keygen`'in yeni anahtarı (v3) kart v4 verir. Alıcılardan biri v4 kartlıysa
`seal` başlığın sonuna dosya anahtarının özetini ekler (v6/v7): çok alıcılı dosyada gönderen
alıcılara farklı içerik gösteremez, eşikli dosyada sahte pay kabul edilmez. v3 anahtar yalnızca
bu bağlı dosyaları açar; eski sürümler v4 karta şifreleyemez. Eski (v2) anahtarlar her şeyi
açmaya devam eder, ama bu korumayı almak için yeni anahtar üretip yeni kartı dağıtın.

**Parola yazmak gözlemlenebilir** (kamera, klavye sesi, yapay zekâyla el hareketi analizi).
Parolasız akış (`keygen` + `seal`/`open`) bu riski tamamen kaldırır. Ayrıntı: GUVENLIK_MODELI.md, "Gözetleme saldırıları".

### 2.1 Şifreleme

Kaotik mod (varsayılan):

```bash
kaotik encrypt --input belge.txt --output belge.kaos --password "mavi-kedi-yagmur-kalem-orman"
```

AES modu:

```bash
kaotik encrypt --input video.mp4 --output video.kaos --mode aes --password "mavi-kedi-yagmur-kalem-orman"
```

Kyber modu (eski, hibrit olmayan Kyber-768; yalnızca uyumluluk için, yeni işlerde §2.0'daki `seal`):

```bash
kaotik encrypt --input gizli.txt --output gizli.kaos --mode kyber --password "mavi-kedi-yagmur-kalem-orman" --key-out benim.key
```

**Güçlü parola koruması (`--strong-kdf`):** Argon2id 2 GiB bellekle (yalnızca 64 bit sistemde) çalışır (RFC 9106 birinci
öneri); her parola tahmini standart profilin 32 katı bellek ister. Dosya dışarıdan aynı görünür
ve profil dosyada yazmaz; çözerken de `--strong-kdf` verin. Açılış bu makinede ~3,5 s sürer.

```bash
kaotik encrypt -i gizli.pdf -o gizli.kao --strong-kdf
kaotik decrypt -i gizli.kao -o gizli.pdf --strong-kdf
```

### 2.2 Çözme

Çözerken şifrelemedeki `--mode` verilir (varsayılan `kaotik`):

```bash
kaotik decrypt --input belge.kaos --output belge_acik.txt --password "mavi-kedi-yagmur-kalem-orman"
kaotik decrypt --input video.kaos --output video.mp4 --mode aes --password "mavi-kedi-yagmur-kalem-orman"
```

Kyber:

```bash
kaotik decrypt --input gizli.kaos --output gizli_acik.txt --mode kyber --password "mavi-kedi-yagmur-kalem-orman" --key-file benim.key
```

### 2.3 Doğrulama

```bash
kaotik verify --input video.kaos
```

`verify` etiketli parolalı dosyaların (AES, Kyber, eski kaotik v2–v11) yapısını parola olmadan
denetler. Varsayılan `encrypt` çıktısı (kaotik v12) ve `seal` dosyaları etiketsizdir: tasarım
gereği rastgele veriden ayırt edilemezler, bu yüzden `verify` onlar için "Invalid magic" der.
Onları doğrulamanın tek yolu doğru parola ya da anahtarla açmaktır.

## 3. Mod Seçimi

1. `kaotik`: Ana mod (v12). Argon2id + HKDF ile üç bağımsız anahtar: 8 katman kaotik +
   XChaCha20-Poly1305 + AES-256-GCM. Etiketsiz, 1 MiB'lık parçalar, boyut sınırı yok.
2. `aes`: Hız önceliği için AES-256-GCM akışı (v8, 64 KiB'lık parçalar).
3. `kyber`: Eski Kyber-768 modu (yalnızca kafes). Yalnızca uyumluluk için; kuantum sonrası
   koruma için `seal` (X25519 + ML-KEM-1024 + HQC-256) kullanın.

## 4. Parola Politikası

Yeni şifrelemede parola şu koşulları sağlamalıdır:

1. En az 16 karakter.
2. Yaygın parolalar listesinde olmamalı.
3. Tahmini güç en az 64 bit. Ölçüm kalıp farkındalıklıdır: sözlük sözcükleri, yıllar, klavye
   dizileri, tekrarlar ve leetspeak (`P@ssw0rd`) düşük puan alır. Büyük harf / rakam / özel
   karakter zorunlu değildir; uzunluk ve rastgelelik önemlidir.

`kaotik check-password` gücü gösterir. Rastgele seçilmiş 6 ya da daha çok sözcük en iyisidir (her
sözcük ~11–13 bit sayılır: 6 sözcük ~66 bit). Yaygın sözcüklerden kurulan `mavi-kedi-yagmur-kalem-orman`
ancak sınırdadır (~64 bit); kişisel bilgiler (ad, tarih, telefon) neredeyse hiç güç katmaz. Çözerken kural uygulanmaz: eski dosyalar açılır.

Parolayı komut satırında görünür vermek yerine ortam değişkeni kullanın:

```bash
# Linux / macOS
export KAOTIK_PASSWORD='mavi-kedi-yagmur-kalem-orman'
# Windows PowerShell
$env:KAOTIK_PASSWORD="mavi-kedi-yagmur-kalem-orman"

kaotik encrypt --input belge.txt --output belge.kaos
```

En iz bırakmayan yol parolayı dosyadan ya da süreç ikamesinden okumaktır (`--password-file`, her
komutta ana parola için geçerli; `plausible-create`'in iki parolası `KAOTIK_DECOY_PASSWORD` /
`KAOTIK_HIDDEN_PASSWORD` ile verilir). Ortam değişkeninde ve süreç listesinde hiç görünmez; sondaki satır sonu atılır:

```bash
kaotik --password-file <(pass show kaotik) decrypt -i belge.kaos -o belge.txt
kaotik decrypt -i belge.kaos -o belge.txt --password-file ~/.config/kaotik/parola   # 0600 izinli dosya
```

`KAOTIK_PASSWORD` kullanılırsa program onu açılışta bir kez okur, ortamdaki kaydı sıfırlar ve
siler; ama değişken onu başlatan kabukta kalır. İkisi birlikte verilirse program reddeder.

## 5. Güvenlik Pratikleri

1. Aynı dosyada her zaman yeni şifreleme çalıştırın; metadata (salt/nonce) otomatik yenilenir.
2. `kyber` modunda `.key` dosyasını ayrı ve güvenli bir yerde saklayın.
3. Kritik ortamda düzenli `cargo update` ve güvenlik güncellemeleri uygulayın.
4. Dağıtımdan önce `cargo test --release` çalıştırın.

## 6. Sorun Giderme

### Hata: Missing --password-file, KAOTIK_PASSWORD or --password

Çözüm:

1. `--password-file <dosya>` verin (önerilen) veya
2. `KAOTIK_PASSWORD` ortam değişkeni atayın.

### Hata: Invalid magic / Not a Kaotik format file

Çözüm:

1. Doğru modu seçtiğinizi kontrol edin.
2. Dosya başlığını `verify` ile doğrulayın (yalnızca etiketli dosyalarda; etiketsiz v12 / seal v4–v7
   dosyalar rastgele bayttan ayırt edilemez, onları ancak doğru parola ya da anahtar açar).

### Hata: Kyber requires --key-out / Kyber requires --key-file

Çözüm:

1. `encrypt --mode kyber` için `--key-out`
2. `decrypt --mode kyber` için `--key-file`

## 7. Dağıtım Öncesi Kontrol

CI'ın çalıştırdığı temel kapılar:

```bash
cargo clippy --offline --features ffi --all-targets -- -D warnings
cargo test --release
cargo test --release --no-default-features        # yalnızca kriptografik çekirdek
scripts/compat_check.sh target/release/kaotik     # eski biçimler hâlâ açılıyor mu
```

## 8. Ek katmanlar ve kolaylık özellikleri

Bu bölümdeki özelliklerin bir kısmı kriptografik koruma sağlamaz; hangilerinin olduğu her
başlıkta yazılıdır. Asıl güvenlik §2'deki modlardan gelir.

### 8.1 Honey decrypt (tuzak çıktı)

Yanlış parola verildiğinde (ya da dosya bozuksa) hata yerine sahte ama anlamlı görünen bir çıktı
üretilir. Kriptografik koruma değildir: metnin kalıbı açık kaynaktadır, bu aracı bilen biri onu tanır.

```bash
kaotik decrypt --input belge.kaos --output acik.txt --mode kaotik --password "mavi-kedi-yagmur-kalem-orman" --honey
```

### 8.2 Chaffing and winnowing

Yükü şifreleyip (AES-256-GCM, Argon2id) parçalarının arasına onlardan ayırt edilemeyen sahte
paketler eklemek (gerçek paketler HMAC ile etiketlenir; eski CHFF1/CHFF2 dosyaları da açılır):

```bash
kaotik chaff-pack --input payload.bin --output payload.chaff --password "mavi-kedi-yagmur-kalem-orman" --fake-packets 128
```

Gerçek yükü geri çıkarmak:

```bash
kaotik chaff-unpack --input payload.chaff --output payload_real.bin --password "mavi-kedi-yagmur-kalem-orman"
```

### 8.3 Dead man's switch

Var olan şifreli dosyaya son kullanma zarfı eklemek (`1924992000` = 1 Ocak 2031, Unix saniyesi).
Bu kriptografik bir kilit değildir (bkz. §8.8 notu); gerçek zaman kilidi için §12'deki `timelock-lock`:

```bash
kaotik seal-switch --input belge.kaos --output belge.switch --not-after-unix 1924992000 --emergency-key "AcilAnahtar!"
```

Zarfı açmak:

```bash
kaotik unseal-switch --input belge.switch --output belge.kaos --emergency-key "AcilAnahtar!"
```

### 8.4 Steganografi (resmin içine yazı, resmin içine resim)

Bir dosyayı (yazı, başka bir resim, şifreli belge; ne olursa) bir resmin piksellerine gizlemek:

```bash
kaotik stego-embed --carrier tatil.png --input gizli.txt --output tatil_yeni.png --password-file parola.txt
```

Geri almak:

```bash
kaotik stego-extract --input tatil_yeni.png --output gizli.txt --password-file parola.txt
```

- **Resim bozulmaz:** PNG, BMP ve PPM/PGM resimlerde yük yalnızca renk değerlerinin en düşük
  bitlerine yazılır. Çıktı aynı biçimde, aynı boyutta bir resimdir ve her resim programında açılır;
  her renk değeri en çok 1 değişir (gözle görülmez). Başlık, alfa kanalı ve PNG'nin öteki parçaları
  (metin, zaman, renk profili) olduğu gibi kalır. PNG yeniden sıkıştırıldığı için dosya boyu biraz
  değişebilir; BMP ve PPM'de bayt bayt aynı boydadır.
- **Desteklenenler:** PNG gri, RGB, gri+alfa ve RGBA (8 ya da 16 bit, taramasız); BMP 24 ve 32 bit
  (sıkıştırmasız); PPM (P6) ve PGM (P5). Paletli ya da 8 bitten az PNG, taramalı PNG ve sıkıştırılmış
  BMP açık bir hatayla reddedilir: önce bir resim programıyla RGB PNG olarak kaydedin.
- **JPEG, GIF ve WebP reddedilir:** bunlar kayıplı ya da paletli biçimlerdir; gizli bitler kayıtta
  kaybolur ve bozulmuş dosya bir şey gizlendiğini ele verir. JPEG fotoğrafı önce PNG'ye çevirin.
  Gizlenmiş resmi de PNG olarak gönderin: mesajlaşma uygulamaları ve sosyal ağlar resimleri yeniden
  sıkıştırır ve gizli veriyi siler (dosya olarak gönderin).
- **Sığan boyut:** gizlenebilecek en büyük dosya yaklaşık *genişlik × yükseklik × kanal sayısı ÷ 8*
  bayttan 40 bayt eksiktir. 1920×1080 RGB bir resme yaklaşık 760 KB sığar. Sığmazsa komut kaç bayt
  sığdığını söyler.
- **Gizlilik:** yük ve uzunluğu paroladan (Argon2id) türetilen anahtarla ChaCha20-Poly1305 ile
  şifrelenir ve doğrulanır; değerler resme parolayla seçilen rastgele sırada dağılır. Yanlış parola
  ya da değiştirilmiş resim hiçbir şey vermez. Gömülen bitler rastgeleden ayırt edilemez ve
  değerler ±1 değiştirilir (en düşük biti doğrudan yazmanın bıraktığı istatistik izi bırakmaz). Yine
  de gizlenen yük büyüdükçe istatistiksel çözümlemeyle fark edilme olasılığı artar: resmin
  kapasitesinin küçük bir kısmını kullanmak en güvenlisidir.
- **Resim olmayan taşıyıcılar** (ör. `video.bin`) eski bayt biçimini kullanır: yük dosyanın
  baytlarının en düşük bitlerine yazılır, dosya biçimi korunmaz ve yük şifrelenmez (önce `encrypt`
  ile şifreleyin). Eski sürümlerle gizlenmiş dosyalar `stego-extract` ile açılmaya devam eder.

### 8.5 Çok boyutlu anahtar

Parolaya ek bağlam katmanları (GPS ve zaman dilimi):

```bash
kaotik encrypt --input belge.txt --output belge.kaos --password "mavi-kedi-yagmur-kalem-orman" --gps "41.0082,28.9784" --time-slot "night-03"
```

Çözerken aynı bağlam birebir verilmelidir. Bu değerler düşük entropilidir; parolanın yerine geçmez.

### 8.6 Kendini değiştiren mod

Her başarılı şifrelemeden sonra yerel durum özeti güncellenir; sonraki işlemde anahtar bağlamı değişir:

```bash
kaotik encrypt --input belge.txt --output belge.kaos --password "mavi-kedi-yagmur-kalem-orman" --mutating
```

Çözerken de `--mutating` verilir; doğru tohum, şifreli dosyanın özetiyle geçmişten bulunur:

```bash
kaotik decrypt --input belge.kaos --output belge.txt --password "mavi-kedi-yagmur-kalem-orman" --mutating
```

Not: durum dosyası çalışma dizininde `.kaotik_mutation_state` olarak tutulur ve bu modla üretilen dosyaların
özet geçmişini içerir. Dosyaları başka bir dizinde ya da makinede çözmek için bu dosya da gerekir; silinirse
o dosyalar yalnızca tohum (bir önceki şifreli dosyanın SHA-256 özeti) yeniden bulunursa açılır: bu 32 baytı
`.kaotik_mutation_state` dosyasına yazıp `decrypt --mutating` çalıştırın (geçmişte kaydı olmayan dosya için
son kayıt kullanılır).

### 8.7 İnkâr edilebilir dosya (iki parola, iki içerik)

```bash
kaotik plausible-create --decoy-input normal.txt --hidden-input gizli.txt -o kasa.kao --reserve 50M
#   parolalar: --decoy-password / --hidden-password ya da KAOTIK_DECOY_PASSWORD / KAOTIK_HIDDEN_PASSWORD
kaotik decrypt -i kasa.kao -o cikti      # hangi parola verilirse o içerik açılır
```

Dosya iki eşit yarıdır ve hiçbir etiket taşımaz. Gizli içerik verilmezse ikinci yarı rastgele
doldurulur. Bu yüzden ikinci yarının var olması, gizli bir içerik olduğunu **kanıtlamaz**; yalnızca
bu modun kullanıldığını gösterir. `--reserve` her yarının en küçük boyudur: her seferinde aynı
değeri (ör. hep 50M) kullanırsanız, küçük bir görünen içeriğin büyük dolgusu dikkat çekmez. Eski
`PDN1` kapları `plausible-open` ile açılmaya devam eder.

### 8.8 Entropi zehirleme, polimorfik sarma, kuantum kanaryası

Bu üç katman şifreleme/çözme akışına isteğe bağlı olarak eklenebilir:

```bash
kaotik encrypt --input belge.txt --output belge.kaos --password "mavi-kedi-yagmur-kalem-orman" --entropy-poison --polymorphic --quantum-canary
```

Çözerken aynı bayraklar verilmelidir:

```bash
kaotik decrypt --input belge.kaos --output belge_acik.txt --password "mavi-kedi-yagmur-kalem-orman" --entropy-poison --polymorphic --quantum-canary
```

Not:

1. `--polymorphic` dosyada sabit bir açık başlık izi bırakmadan sarma katmanı uygular.
2. `--entropy-poison` çalışma anı koşullarıyla ek maskeleme katmanı uygular.
3. `--quantum-canary` taşıma/bozma durumlarına karşı kanarya doğrulaması yapar (v2: Argon2id + HMAC).
4. Bu ek katmanlar kullanıldığında dosya belleğe alınarak işlenir (akış yok).
5. Dead-man switch ve `--mutating` kriptografik koruma sağlamaz; bkz. GUVENLIK_MODELI.md.

## 9. İmzalama ve sürüm yayınlama

İmza üç matematik ailesini birlikte kullanır: Ed25519 (eliptik eğri) + ML-DSA-87 (kafes) +
SLH-DSA (yalnızca hash). Doğrulama üçünün de geçmesini ister; sahte imza için üçü birden kırılmalıdır.

```bash
kaotik sign-keygen -o yayin --protect          # yayin.sigkey (gizli) + yayin.sigpub (yayımlanır)
kaotik sign -i program.zip --key yayin.sigkey   # program.zip.sig
kaotik verify-sig -i program.zip --pub yayin.sigpub
```

### GitHub sürümleri (otomatik, imzalı, tekrarlanabilir)

Bir kez, kendi bilgisayarınızda deponun kökünde (`gh auth login` yapılmış, depoda yönetici):

```bash
scripts/setup_release.sh release.sigkey parola.txt   # keys/release.sigpub'ın gizli anahtarı sizdeyse
scripts/setup_release.sh --new                       # değilse: yeni anahtar ve rastgele parola
```

Betik anahtarı önce `keys/release.sigpub` ile dener (eşleşmeyen anahtar yüklenmez), sonra
`KAOTIK_RELEASE_SIGNING_KEY` (base64 gizli anahtar) ve `KAOTIK_RELEASE_KEY_PASSWORD` sırlarını yazar.
`--new` anahtarı ve parolayı `~/.kaotik-release` dizinine (yalnızca sahibi okur) yedekler, GitHub
sırları geri okunamaz; `keys/release.sigpub`'ı ve belgelerdeki parmak izini de değiştirir: bunları
commit'leyip itin. Elle yapmak isterseniz: `kaotik sign-keygen -o release --protect`, `release.sigpub`'ı
`keys/` altına commit'leyin, Settings → Secrets and variables → Actions'a iki sırrı ekleyin.

Sonra her sürüm için `git tag v1.0.0 && git push origin v1.0.0`: iş akışı iki ayrı dizinde derleyip
ikililerin bayt bayt aynı olduğunu doğrular, `SHA256SUMS`'u imzalar, imzayı depodaki açık anahtarla
doğrular ve sürümü yayımlar. İmza anahtarı yoksa yayımlamaz.

Kullanıcı tarafında: `sha256sum -c --ignore-missing SHA256SUMS` ve
`kaotik verify-sig -i SHA256SUMS --sig SHA256SUMS.sig --pub release.sigpub`. Resmî sürüm anahtarının
parmak izi `C239-EE61-E3F4-5585-05EE-7EE4-158A-F927`'dir (`kaotik fingerprint keys/release.sigpub`);
`verify-sig` çıktısındaki imzacı bununla aynı olmalıdır. Herkes
`scripts/reproducible_build.sh` ile aynı SHA-256'yı kendisi üretebilir.

## 10. Test altyapısı

| Ne | Nasıl |
|---|---|
| Birim + entegrasyon testleri | `cargo test --release` |
| Eski/yeni biçim uyumluluğu (sabit dosyalar) | `scripts/compat_check.sh target/release/kaotik` |
| Resim steganografisi (PNG/BMP/PPM, zlib; bağımsız kodlayıcıların örnekleri `tests/vectors/stego`) | `cargo test --release --bin kaotik stego` |
| Sürüm sırrı kurulum betiği (sahte `gh` ile) | `scripts/setup_release_test.sh target/release/kaotik` |
| Mutasyon testi (bozuk dosya asla farklı içerikle açılmaz) | `KAOTIK_MUTATIONS=1000 cargo test --release --test mutation` |
| Fuzzing (libFuzzer) | `cd fuzz && cargo +nightly fuzz run keyfiles` (hedefler: `cargo fuzz list`) |
| Kaotik üreteç istatistiği | `cargo test --release chaotic::tests::stat`, `cargo run --release --example chaos_stream \| dieharder -a -g 200` |
| Tekrarlanabilir derleme | `scripts/reproducible_build.sh` |
| Zamanlama sızıntısı (dudect, Welch t-testi) | `cargo test --release --lib timing -- --ignored --test-threads=1` (CI'da `timing` işi) |
| Yeni ayrıştırıcıların fuzz'ı | `cd fuzz && cargo +nightly fuzz run formats` (arşiv, kâğıt, kart, gizli KEM, onarım, zaman kilidi, v4) |
| Sürüm iş akışının kuru koşusu | PR açınca ya da Actions → release → *Run workflow*: derler, SBOM üretir, yayınlamaz |

Son tam dieharder koşusu (`dieharder -a`, 114 test): **110 PASSED, 4 WEAK, 0 FAILED**; 4 WEAK sonuç
`-Y 1` (belirsizliği çöz) ile yeniden çalıştırıldı, dördü de PASSED. (WEAK = p değeri %0,5'lik uçta;
100+ testte birkaç tane beklenir.) Not: `dieharder -d 201` (`rgb_minimum_distance`) boyut 0 ile her
kaynakta, `/dev/urandom` dahil, FAILED verir; geçerli boyutlar 2–5'in hepsi geçti.

## 11. Yeni özellikler (gönderen imzası, klasör, anahtar yaşam döngüsü, kâğıt yedek, TPM)

### Gönderen imzası ve boyut gizleme
```bash
kaotik sign-keygen -o ben                       # ben.sigkey (gizli), ben.sigpub (yayınla)
kaotik seal -i rapor.pdf -o rapor.kpq --to ali.pub --sign-with ben.sigkey
kaotik open -i rapor.kpq -o rapor.pdf --key ali.key --from ben.sigpub   # imza yoksa/başkasınınsa RED
kaotik encrypt -i a.txt -o a.kao --sign-with ben.sigkey                  # parolalı modda da
kaotik decrypt -i a.kao -o a.txt --from ben.sigpub
```
İmza şifrenin **içindedir** (kimin gönderdiği dışarıdan görünmez) ve alıcı listesine bağlıdır: biri
dosyayı açıp "senden geliyormuş gibi" başkasına iletirse yeni alıcı uyarı görür. Tüm yeni dosyalar
PADMÉ ile dolgulanır: dışarıdan yalnızca kabaca boyut sınıfı görünür (en fazla ~%12 ek, küçük
dosyalar en az 256 bayt). İstemezseniz `seal --no-pad`.

### Alıcı değiştirmek (rekey)
```bash
kaotik rekey -i arsiv.kpq -o arsiv2.kpq --key eski.key --to yeni.pub --to ekip.pub
```
v3–v7 dosyada yalnızca başlık yeniden yazılır (GiB'larca dosya anında); gönderen imzası korunur, ama
açan taraf dosyanın imzalayan dışında birince yeniden şifrelendiği uyarısını görür (imza eski alıcı
listesine bağlıdır). v1/v2 dosyalar bellekte (diske düz metin yazmadan) v4–v7'ye çevrilir. Yeni
alıcılardan biri v4 kartlıysa v4/v5 dosya bağlı biçime (v6/v7) geçer. Eşikli dosyalar tek alıcıyla
yeniden anahtarlanamaz: yeterli anahtarla açıp yeniden `seal` edin.

### Klasör şifreleme
```bash
kaotik seal -i Projeler/ -o projeler.kpq --to ali.pub     # ya da: kaotik encrypt -i Projeler/ -o p.kao
kaotik open -i projeler.kpq -o Projeler-geri --key ali.key
```
Dosya adları, klasör yapısı ve her dosyanın boyutu şifrenin içindedir. Açma, dosyanın tamamı
doğrulandıktan **sonra** başlar; `..`, mutlak yol, sembolik bağ gibi tuzaklar reddedilir.

### Son kullanma, iptal, kâğıt yedek
```bash
kaotik keygen -o ali --expires 2y           # ya da 2028-06-30 / 90d / never
kaotik revoke --key ali.key -o ali.revoke   # şimdiden üretip kasada saklayın
kaotik paper-backup --key ali.key           # 27 kelime (BIP-39 listesi, ilk 4 harf yeter)
kaotik paper-backup --key ali.key --split 2/3   # 33'er kelimelik 3 kâğıt, herhangi 2'si yeter
kaotik paper-restore -o ali                 # kelimeleri yazın → aynı ali.key ve ali.pub
kaotik info ali.pub                         # parmak izi, son kullanma, iptal durumu
```
Süresi dolmuş ya da iptal edilmiş karta `seal` reddeder (`--revoked x.revoke` ya da kartın yanındaki
`<ad>.revoke`). Eski dosyalar her zaman açılır. Parmak izi kartın tamamını kapsar: süre silinmiş ya
da iptal özeti değiştirilmiş sahte kart farklı parmak izi verir.

### TPM 2.0 (anahtar bu bilgisayara kilitli)
```bash
kaotik keygen -o ali --tpm        # tpm2-tools gerekir (Linux; Windows'ta tpm2-tools kurulumu)
kaotik keygen -o ali --tpm --protect --password-file pin.txt   # + PIN (TPM deneme kilidi)
kaotik keygen -o ali --tpm --protect --tpm-pcr 7               # + Secure Boot durumuna bağlı
kaotik paper-backup --key ali.key # TPM bozulur/sıfırlanırsa tek kurtuluş: kâğıt yedek
```
Anahtar dosyası kopyalansa bile başka makinede açılamaz. `--protect` ile açarken PIN de gerekir
(`--password-file` ya da `KAOTIK_PASSWORD`; parola kuralları PIN için de geçerlidir: en az 16
karakter, ~64 bit): PIN Argon2id'den geçer, yanlış denemeleri TPM sayar ve
belli sayıdan sonra kilitlenir; bilgisayarı çalan da anahtarı açamaz. `--tpm-pcr` anahtarı seçilen
PCR'lerin şimdiki değerlerine bağlar: önyükleme zinciri (BIOS, önyükleyici, Secure Boot ayarı)
değişince anahtar açılmaz ve kâğıt yedekten geri yüklenir. `kaotik info ali.key` hangisinin
etkin olduğunu gösterir. Apple Secure Enclave yalnızca P-256
anahtarlarını içeride tutar (X25519/ML-KEM'i değil); macOS'ta `--keyring` (Anahtar Zinciri) kullanın.

### Bilgi ve öz test
```bash
kaotik info dosya.kpq     # etiketli dosyada biçim ve sürüm; etiketsizde yalnızca "tanınabilir etiket yok"
kaotik selftest           # bilinen-cevap testleri (zaten her açılışta otomatik çalışır)
```

## 12. Etiketsiz biçimler, eşikli açma, onarım, zaman kilidi

### Dosyalar artık hiçbir etiket taşımıyor
Yeni parolalı dosyalar (`encrypt`, kaotik v12) ve anahtarlı dosyalar (`seal`, v4–v7) **ilk bayttan son
bayta kadar rastgele veriden ayırt edilemez**: sihirli sözcük, sürüm, alıcı sayısı, uzunluk alanı
yoktur. Sürüm yalnızca şifrenin içine (anahtar türetme etiketleri ve doğrulanan ek veri) bağlıdır.
- Anahtarlı dosyada geçici X25519 anahtarı **Elligator 2** ile, ML-KEM-1024 şifreli metni
  **Kemeleon** kodlamasıyla rastgele görünen baytlara çevrilir (ikisi de geri çevrilip standart
  çözme yapılır). v5 ve v7'deki HQC-256 şifreli metni zaten rastgele görünür; dolgu bitleri de rastgele
  doldurulur.
- Görünen tek şey **boyuttur** (PADMÉ ile yuvarlanmış). `.kao` / `.kpq` uzantısı da bir ipucudur:
  istediğiniz adı verebilirsiniz, açarken uzantıya bakılmaz.
- Eski dosyalar her zaman açılır. Etiketli eski biçim gerekiyorsa: `seal --labeled`.
- `kaotik info` etiketsiz dosya için yalnızca "tanınabilir etiket yok" der; bu kasıtlıdır.

### Eşikli şifreleme (K kişi birlikte açar)
```bash
kaotik seal -i plan.pdf -o plan.kpq --to ali.pub --to ayse.pub --to can.pub --threshold 2
kaotik open -i plan.kpq -o plan.pdf --key ali.key --also-key ayse.key   # iki anahtar aynı yerde
# ya da herkes kendi bilgisayarında:
kaotik share-open -i plan.kpq -o ayse.part --key ayse.key --to ali.pub  # Ayşe payını Ali'ye şifreler
kaotik open -i plan.kpq -o plan.pdf --key ali.key --part ayse.part
```
Her alıcı yalnızca bir Shamir payı alır; eşikten azı hiçbir şey öğrenemez. Pay yalnızca o dosyaya
bağlıdır (başka dosyada işe yaramaz). Eşikli dosyalarda `rekey` desteklenmez.

### Onarım verisi (disk bozulmasına karşı)
```bash
kaotik seal -i arsiv.tar -o arsiv.kpq --to ali.pub --repair 5     # arsiv.kpq.krep de yazılır
kaotik repair-create -i eski.kao --percent 10                      # sonradan da üretilebilir
kaotik repair-check -i arsiv.kpq                                   # kaç parça bozuk, onarılabilir mi
kaotik repair-fix -i arsiv.kpq -o arsiv-onarilmis.kpq
```
Reed–Solomon (GF(2⁸), Cauchy) parçaları dosyaya serpiştirilir: art arda bozulan bir bölge de
onarılır. `--percent 5` büyük dosyalarda yaklaşık %5 ek yer tutar (küçük dosyalarda en az iki
eşlik parçası ve iki başlık kopyası olduğundan oran çok daha yüksektir: 10 KB'ta ~%85) ve dosyanın
en fazla ~%5'i kadar bozulmayı düzeltir. Onarılan dosyanın tamamı `.krep`'teki SHA-256 ile
doğrulanır. `repair-check` dosya bozuksa sıfırdan farklı kodla çıkar. Yerinde onarımda (`-o`
verilmezse) özgün dosya `<dosya>.damaged` olarak saklanır.

Notlar: `.krep` dosyası **etiketlidir** ve kimliği doğrulanmaz: şifreli verinin sağlamasını taşır,
içeriği değil; onu değiştirebilen biri sağlam dosyayı `repair-fix` ile bozdurabilir (bu yüzden
yerinde onarım özgünü saklar). Onarım verisi oluşturulurken bütün eşlik bellekte tutulur
(yüzde × dosya boyu; 10 GB dosyada %5 ≈ 500 MB). Onarım verisi dosyanın doğrusal birleşimidir: yalnızca şifreli
dosyalar için kullanın (düz gizli anahtar ve paylar için reddedilir). Gizlilik gerekiyorsa
`.krep`'i ayrı bir yerde tutun.

### Zaman kilidi
```bash
kaotik timelock-lock -i mektup.txt -o mektup.ktl --duration 24h
kaotik timelock-open -i mektup.ktl -o mektup.txt     # kesilirse aynı komut kaldığı yerden sürer (en çok son 30 s yitirilir)
```
Dosya, sırayla yapılması gereken T kare alma işleminden sonra açılır (RSW bulmacası). Paralel
çalıştırmak hızlandırmaz. Süre kaotik'in **bu bilgisayardaki** hızıyla ölçülür: aynı işlemcide
eniyilenmiş büyük sayı yazılımı (GMP, OpenSSL) ~2–3 kat, daha hızlı bir işlemci birkaç kat daha,
özel VDF donanımı (ASIC) çok daha erken açabilir. Bu bir "en az bu kadar hesap"
garantisidir, saat değildir. Kilitleyen kişi anahtarı bildiği için dosyayı anında açabilecek bir kopyayı kendisi
tutmamalıdır. `.ktl` dosyası etiketlidir (açmak için N ve T gerekir).
Bulmaca 2048 bitlik RSA'ya dayanır: kuantum bilgisayara karşı koruma sağlamaz.

### Parmak izini karşılaştırmak
```bash
kaotik fingerprint ali.pub          # onaltılık + 12 kelime
kaotik fingerprint ali.pub --qr     # terminale QR kodu: karşı taraf telefonuyla okur
```
Kelimeler telefonda sesli okumak içindir; aynı BIP-39 listesi, 4 bitlik sağlama ile.

### Diğer kolaylıklar
- **Klasör tarihleri**: klasör şifrelemede dosya ve klasörlerin değişiklik zamanı korunur
  (Windows'ta yalnızca dosyalarınki). Eski arşivler açılmaya devam eder.
- **İlerleme çubuğu**: 16 MiB'den büyük dosyalarda, çıktı bir terminalse. Kapatmak için
  `KAOTIK_NO_PROGRESS=1`.
- **Kabuk tamamlama ve man**: `kaotik completions bash|zsh|fish|powershell|elvish`,
  `kaotik man --dir /usr/local/share/man/man1`.
- **Eski dosyayı yeni biçime taşımak**: `kaotik migrate -i eski.kao -o yeni.kao --to kaotik`
  (klasörler korunur; imzalı dosya, aynı imzacının anahtarıyla (`--sign-with <anahtar>`) yeniden
  imzalanır; başka bir anahtarla imzalamak için `--new-signer` gerekir; `--strong-kdf` ile yazılmış
  eski dosyada aynı bayrak verilir; yeni dosya standart profille yazılır; isteğe bağlı
  `--new-password`; inkâr edilebilir dosya reddedilir, diğer yarısı silinirdi). Standart Argon2id
  maliyeti (64 MiB) biçimin parçasıdır; etiketsiz dosyada maliyeti saklayacak bir alan yoktur, bu
  yüzden `--strong-kdf` açarken de verilmelidir. Kaba kuvvete karşı asıl koruma parolanın kendisidir.

## 13. Boyut sınıfları, ana anahtar onayı, biçim belgesi

### Boyutu da gizlemek: `--size-class`
```bash
kaotik encrypt -i not.txt -o not.kao --size-class pow2     # 64 KiB, 128 KiB, 256 KiB, …
kaotik seal -i rapor.pdf -o r.kpq --to ali.pub --size-class 16M   # her dosya 16 MiB + sabit ek yük (sığmazsa hata)
```
Varsayılan PADMÉ boyutu ~%12 içinde yuvarlar. `pow2` daha kabadır: 70 KB'lık bir dosya ile 120 KB'lık
bir dosya aynı görünür. Sabit boyut en güçlüsüdür: o sınıftaki her dosya aynı uzunluktadır. Bedeli
disk alanıdır. `seal` dosyasında her alıcı ayrıca başlık ekler: v5/v7'de (üç aile, v3/v4 kartlar) alıcı
başına 16 411 bayt, v4/v6'da (iki aile) 1974 bayt; v6/v7'de dosya başına ayrıca 32 bayt (bağlama özeti). Alıcı sayısı farklı dosyalar farklı boyda olur;
bunu da gizlemek istiyorsanız alıcı sayısını sabit tutun.

### Ana anahtar → günlük anahtarlar (onaylı kartlar)
```bash
kaotik sign-keygen -o ana                                   # ana kimlik: kasada/çevrimdışı tutun
kaotik keygen -o ali-2027                                   # günlük şifreleme anahtarı
kaotik certify --card ali-2027.pub --with ana.sigkey --label "Ali Yılmaz"   # → ali-2027.pub.cert
# Gönderen tarafı (ana.sigpub'ı bir kez doğrulayıp saklar):
kaotik seal -i x.pdf -o x.kpq --to ali-2027.pub --trust ana.sigpub
```
`--trust` verildiğinde her kartın yanında (`<kart>.cert`) o ana anahtarın geçerli onayı olmalıdır;
onaysız kart, başka ana anahtarın onayı ya da başka bir karttan kopyalanmış sertifika reddedilir.
Günlük anahtar değiştiğinde (yıllık yenileme, kayıp, çalınma) yalnızca yeni kartı onaylarsınız:
karşı taraf yeni parmak izini ayrıca doğrulamak zorunda kalmaz, ana anahtarın parmak izi kimliğinizdir.
`kaotik fingerprint ali-2027.pub` ve `kaotik info` onay durumunu da gösterir.

### Biçim belgesi
Tüm dosya biçimleri bayt düzeyinde [FORMAT.md](FORMAT.md)'de anlatılır; `tests/format_spec.rs`
bir v12 dosyasını yalnızca o belgedeki adımlarla açarak belgenin koddan ayrışmadığını sınar.
