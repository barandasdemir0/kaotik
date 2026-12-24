# PostgreSQL eklentisi

Sütunları SQL içinden şifreler. Sunucu başlıkları (`postgresql-server-dev-*`) gerekir.

```bash
cargo build --release --features ffi --lib
```

```bash
make -C bindings/postgres && sudo make -C bindings/postgres install
```

```sql
CREATE EXTENSION kaotik;
INSERT INTO hasta(id, tani) VALUES ($1, kaotik_encrypt(convert_to($2, 'UTF8'), $3, convert_to('hasta:' || $1, 'UTF8')));
SELECT convert_from(kaotik_decrypt(tani, $2, convert_to('hasta:' || id, 'UTF8')), 'UTF8') FROM hasta WHERE id = $1;
```

İşlevler [SQLite eklentisindekilerle](../sqlite/README.md) aynıdır ve aynı biçimi yazar: birinin
şifrelediğini öbürü açar. Veri, anahtar ve bağlam `bytea`, parola ve özet `text` türündedir. Bağlam,
anahtarın yeri ve yalnızca açık anahtarla yazma için orada yazılanlar burada da geçerlidir.

PostgreSQL'e özgü:

- Anahtar sorguyla sunucuya gider: bağlantı TLS olmalı. `log_statement` ya da `log_min_duration_statement`
  açıksa parametreler (anahtar dahil) sunucu günlüğüne yazılabilir; `log_parameter_max_length = 0` bunu kapatır.
- Sunucu yöneticisine karşı korumaz: çalışan sunucunun belleğini okuyan, geçen anahtarı da görür. Buna karşı
  `kaotik_seal_to` ile yazın ve değerleri uygulamada açın.

Test: çalışan bir sunucuda `make -C bindings/postgres installcheck`.
