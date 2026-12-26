# Uyumluluk test dosyaları

Buradaki **tüm anahtarlar ve parola herkese açık test verisidir; gerçek veri için asla kullanmayın.**
Parola: `kX9#vL2qT!m8Rz4$wP7n`.

| Dosya | Biçim | Üreten |
|---|---|---|
| `*.v5.kao` | kaotik v5 (parola anahtarlı kaotik + AES-GCM) | önceki sürüm |
| `*.v8.aes` | AES v8 akış | önceki sürüm |
| `*.v10.kao` | kaotik v10 (parçalı kaskad) | bu sürüm |
| `*.v11.kao` | kaotik v11 (çerçeveli, PADMÉ; `msg` `test.sigkey` ile imzalı) | bu sürüm |
| `*.v12.kao` | kaotik v12 **etiketsiz** (rastgeleden ayırt edilemez; `msg` imzalı) | bu sürüm |
| `msg.v12s.kao` | kaotik v12, güçlü Argon2id profili (2 GiB, `encrypt --strong-kdf`; çözerken de `--strong-kdf`) | bu sürüm |
| `msg.deniable.kao` | inkâr edilebilir: görünen `empty.bin` (ortak parola), gizli `msg.bin` (parola `Hd7!qZ2#pM9vL4$xR8wT`) | bu sürüm |
| `msg.v4.kpq` | `seal` v4 etiketsiz (Elligator 2 + Kemeleon), `test2`/`test`, `test.sigkey` ile imzalı | bu sürüm |
| `msg.v5.kpq` | `seal` v5 etiketsiz, üç aile (X25519 + ML-KEM-1024 + HQC-256), `test4.v3.pub`'ye, `test.sigkey` ile imzalı | bu sürüm |
| `msg.v5j.kpq` | `msg.v5.kpq` ile aynı, ama HQC `u` vektörü çevrilmiş (parite(`u`) ≠ parite(`s`); yeni dosyaların yarısı böyledir) | bu sürüm |
| `msg.stego-v2.bmp` | `stego-embed` eski bayt biçimi (v2): `msg.bin`, 120×100 BMP'nin bütün baytlarına gömülü (resim bozuk) | önceki sürüm |
| `msg.stego.png` | `stego-embed` resim biçimi (v3): `msg.bin`, 112×100 RGB PNG'nin piksellerinde (resim açılır) | bu sürüm |
| `msg.chff2` | `chaff-pack` CHFF2 (yük düz metin, eski; yeni sürüm CHFF3 yazar), 8 sahte paket | önceki sürüm |
| `msg.v6.kpq` | `seal` v6 bağlı (v4 + dosya anahtarı özeti): `test.pub` (v1 kart) ve `test5.pub` (v4 kart), `test.sigkey` ile imzalı | bu sürüm |
| `msg.v7.kpq` | `seal` v7 bağlı, üç aile: `test5.pub` ve `test4.v3.pub`, `test.sigkey` ile imzalı | bu sürüm |
| `msg.v5down.kpq` | sürüm düşürme saldırısı: `test5.pub`'nin sürüm baytı 3 yapılıp eski (bağsız) v5 yazılmış; `test5.key` (v3) **reddetmeli** | bu sürüm |
| `msg.thr.kpq` | `seal` v4 eşikli 2/3: `test`, `test2`, `test4` | bu sürüm |
| `msg.v1.kpq` | `seal`, tek alıcı (`test.key`) | önceki sürüm |
| `msg.v2.kpq` | `seal`, üç alıcı (`test2.key`, `test.key`, `test3` payları) | bu sürüm |
| `msg.v3.kpq` | `seal` v3, iki alıcı (`test2.key`, `test.key`), `test.sigkey` ile imzalı | bu sürüm |
| `test.sigkey/.sigpub` | üçlü imza test anahtarı | bu sürüm |
| `msg.batch` | toplu imza (FORMAT.md §6d): başlık ve `kaotik batch fixture 0` … `4` iletilerinin kanıtları (`u32 uzunluk ‖ kanıt`, kanıt biçimi FORMAT.md §6d), bağlam `fixture`; hibrit gizli anahtar `0x11 × 32 ‖ 0x22 × 32` (yalnızca sınama) | bu sürüm |
| `test4.key/.pub/.words` | v2 (tohumlu) anahtar, v2 kartı ve 27 kelimelik kâğıt yedeği | bu sürüm |
| `test4.strong.key` | test4 gizli anahtarı, güçlü Argon2id profiliyle (2 GiB, `--protect --strong-kdf`) kilitli KKEY | bu sürüm |
| `test4.v3.pub` | aynı anahtarın v3 kartı (HQC-256 dahil; `kaotik card` / `paper-restore` çıktısı) | bu sürüm |
| `test5.key/.pub` | v3 anahtar (yalnızca bağlı v6/v7 dosyaları açar) ve v4 kartı | bu sürüm |
| `test4.revoke.cert` | `test4` için iptal sertifikası (yanına konmaz; `--revoked` ile denenir) | bu sürüm |
| `test3.share1/2` | 2/3 Shamir payları (3. pay bilerek yok) | bu sürüm |
| `test.pub.cert` | `test.pub` kartının `test.sigkey` (ana anahtar) ile onayı | bu sürüm |

`scripts/compat_check.sh <kaotik ikilisi>` hepsini açar ve `msg.bin` / `empty.bin` ile karşılaştırır;
CI her çalıştırmada bunu yapar. Biçim değişikliği eski dosyaları bozarsa CI kırılır.
