# Dil bağlamaları

Her bağlama aynı C kitaplığını (`libkaotik`) çağırır, kriptografiyi yeniden yazmaz: dosya biçimi,
anahtarlar ve imzalar her dilde bayt bayt aynıdır. Hiçbiri dilin kendi araçları dışında paket,
eklenti ya da derleyici istemez.

## Kurulum

1. Kitaplığı alın. Her sürümde imzalı `kaotik-lib-<sürüm>-<platform>.tar.gz` paketi vardır (`include/kaotik.h`,
   paylaşılan ve durağan kitaplık). Ya da kaynaktan derleyin:

   ```bash
   cargo build --release --features ffi --lib
   ```

2. Dilinizin dosyasını projeye kopyalayın ve kitaplığın yolunu verin: `KAOTIK_LIB=/yol/libkaotik.so`
   (Windows'ta `kaotik.dll`, macOS'ta `libkaotik.dylib`). Yol verilmezse depodaki `target/release` aranır.

| Dil | Dosya | Dilin hangi özelliğiyle | Gereken |
|---|---|---|---|
| Python | [`python/kaotik.py`](python/kaotik.py) | `ctypes` | Python 3.8+ |
| C# / F# / VB.NET, Unity, MAUI | [`csharp/Kaotik/Kaotik.cs`](csharp/Kaotik/Kaotik.cs) | P/Invoke | .NET 8+ |
| Java, Kotlin, Scala, Clojure | [`java/src/main/java/kaotik/Kaotik.java`](java/src/main/java/kaotik/Kaotik.java) | Yabancı işlev arayüzü (`java.lang.foreign`) | JDK 22+, `--enable-native-access=ALL-UNNAMED` |
| Go | [`go/kaotik.go`](go/kaotik.go) | cgo, durağan bağlanır | Go 1.21+ ve bir C derleyicisi |
| Swift (iOS, macOS) | [`swift/`](swift/Package.swift) | Swift paketi, C modülü | Swift 5.9+ |
| Ruby | [`ruby/kaotik.rb`](ruby/kaotik.rb) | Fiddle (standart kütüphane) | Ruby 3.0+ |
| PHP | [`php/Kaotik.php`](php/Kaotik.php) | FFI eklentisi (PHP ile gelir) | PHP 8.0+, `ffi.enable=1` |
| JavaScript (tarayıcı, Node, Deno) | [`js/README.md`](js/README.md) | WebAssembly | — |
| C, C++, Zig, Nim, D, Rust | [`../include/kaotik.h`](../include/kaotik.h) | Başlığı doğrudan kullanır | — |
| SQL | [`sqlite/`](sqlite/README.md), [`postgres/`](postgres/README.md) | Veritabanı eklentisi | — |

Her bağlamada aynı işlevler vardır: rastgele anahtar, simetrik mühürleme (`seal`/`open`), açık
anahtara şifreleme (`seal_to`/`open_from`, X25519 + ML-KEM-1024), hibrit imza (Ed25519 + ML-DSA-87),
SLH-DSA imzası, toplu imza (çok mesaja tek hibrit imza, mesaj başına küçük kanıt, birleşik kanıt ya da bütün mesajlar
elde ise kanıtsız doğrulama; FORMAT.md §6d),
Argon2id parola özeti ve parolalı dosya şifrelemesi. Oturum ve grup sohbeti
(Double Ratchet) şimdilik C ve Rust'tan kullanılır.

Java bağlaması Android'de çalışmaz (Android'in Java'sında `java.lang.foreign` yok); Android'de C
arayüzü NDK ile kullanılır.

## Sınama

[`vectors/interop.txt`](vectors/interop.txt) Python bağlamasıyla üretilmiş ortak değerlerdir
(şifreli metin, imza, toplu imza, parola özeti). CI'deki `languages` işi her dilde bunları açar ve doğrular,
ayrıca gidiş-dönüş ve red durumlarını dener. Bir dil bayt bayt farklı davranırsa iş kırılır.

```bash
python3 bindings/python/test_kaotik.py
dotnet run --project bindings/csharp/Tests
bindings/java/test.sh
(cd bindings/go && go test ./...)
(cd bindings/swift && swift test)
ruby bindings/ruby/test_kaotik.rb
php -d ffi.enable=1 bindings/php/test_kaotik.php
```
