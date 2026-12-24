# SQLite eklentisi

Sütunları SQL içinden şifreler. SQLite, Android ve iOS uygulamalarının da veritabanıdır.

```bash
cargo build --release --features ffi --lib
```

```bash
make -C bindings/sqlite check
```

Çıkan `kaotik_sqlite.so` (macOS: `.dylib`) `sqlite3` kabuğunda `.load ./kaotik_sqlite` ile, programda
`sqlite3_load_extension` ile yüklenir.

| İşlev | Ne yapar |
|---|---|
| `kaotik_keygen()` | 32 baytlık rastgele anahtar |
| `kaotik_encrypt(veri, anahtar [, bağlam])` | XChaCha20-Poly1305 ile şifreler |
| `kaotik_decrypt(şifreli, anahtar [, bağlam])` | Açar; anahtar, bağlam ya da veri yanlışsa hata |
| `kaotik_seal_to(veri, açık_anahtar [, bağlam])` | X25519 + ML-KEM-1024 açık anahtarına şifreler |
| `kaotik_open_from(şifreli, gizli_anahtar [, bağlam])` | Gizli anahtarla açar |
| `kaotik_hash_password(parola)` | Argon2id özeti (`$argon2id$…`) |
| `kaotik_verify_password(parola, özet)` | 1 ya da 0 |

```sql
INSERT INTO hasta(id, tani) VALUES (:id, kaotik_encrypt(:tani, :anahtar, 'hasta:' || :id));
SELECT CAST(kaotik_decrypt(tani, :anahtar, 'hasta:' || id) AS TEXT) FROM hasta WHERE id = :id;
```

- **Bağlam** değerle birlikte doğrulanır ama saklanmaz. Satır numarasını verin: bir satırın şifreli
  değeri başka satıra kopyalanırsa açılmaz. Eski bir değerin aynı satıra geri konmasını yakalamaz.
- **Anahtar** veritabanında durmamalı ve SQL metnine yazılmamalı; `:anahtar` gibi parametreyle verin.
- **Yalnızca yazan sistem:** veritabanında yalnızca açık anahtar bulunur (`kaotik_seal_to`), gizli anahtar
  dışarıda kalır. Veritabanı tümüyle çalınsa da eski kayıtlar açılamaz. Anahtar çiftini kütüphane üretir
  (`kaotik_kem_keypair`, Python'da `kaotik.kem_keypair()`); CLI kart dosyaları (`.pub`) ayrı biçimdir.
- Açılan değer her zaman `BLOB`'dur. Sayılar reddedilir; önce `CAST(x AS TEXT)`.
- Şifreli sütunda arama ve sıralama yapılamaz. Satır sayısı ve değer boyları gizlenmez.
