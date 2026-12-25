# Küçük çipler (işletim sistemi yok)

`hybrid` ve `hashsig` ana kütüphanenin aynı dosyalarından, `no_std` olarak derlenir. Biçimler aynıdır: çipin
şifrelediğini bilgisayar açar, bilgisayarın imzaladığını çip doğrular. Bunu `chip_test/` sanal Cortex-M4 ve
RV32IMC'de iki yönlü sınar; her gizli işlemden sonra yığında artık kalmadığını da denetler.

Ölçülen en yüksek bellek (`chip_test`, Cortex-M4; RV32IMC aynı):

| İşlem | Yığın | Öbek |
|---|---|---|
| `kaotik_seal` / `kaotik_open` (ortak anahtar) | 4,5 KB | yaklaşık 2 × mesaj |
| `kaotik_seal_to` / `kaotik_open_from`, KEM anahtarı üretme | 58 KB | 7 KB + mesaj |
| İmza doğrulama (Ed25519 + ML-DSA-87, SLH-DSA, toplu imza kanıtı) | 105 KB | 3 KB |
| SLH-DSA anahtarı üretme | 164 KB | 1 KB |
| İmzalama, imza anahtarı üretme (Ed25519 + ML-DSA-87) | 295 KB | 10 KB |

Program belleği: test programının tamamı 340 KB (Cortex-M4), 500 KB (RV32IMC); kullanılmayan işlevler bağlanmaz.

| Kart | Durum |
|---|---|
| Raspberry Pi (Linux), NVIDIA Jetson | Bu klasör gerekmez: ana kütüphane ve CLI ARM Linux'ta çalışır. 32 bit sistemde `--strong-kdf` dosyaları açılamaz (2 GiB tek parça bellek ister) |
| ESP32-C3 / C6 / H2 (RISC-V) | `riscv32imc-` / `riscv32imac-unknown-none-elf`: tüm işlemler (400 KB+ RAM; H2'de 320 KB, imzalama sınırda) |
| ESP32, ESP32-S3 (Xtensa) | Espressif'in Rust araç zinciri (`espup`) ister; burada sınanmadı |
| Raspberry Pi Pico 2 (RP2350, 520 KB) | `thumbv8m.main-none-eabihf`: tüm işlemler |
| Raspberry Pi Pico (RP2040, 264 KB) | `thumbv6m-none-eabi`: imzalama dışında hepsi |
| Arduino Nano 33 BLE, nRF52840 (256 KB), Giga R1 | `thumbv7em-none-eabihf`: Nano'da imzalama dışında, Giga'da hepsi |
| Arduino Uno R4 (32 KB) | Yalnızca ortak anahtarlı şifreleme |
| Arduino Uno R3, Nano, Mega (2–8 KB, 8 bit) | Sığmaz: tek bir ML-KEM-1024 açık anahtarı 1568 bayttır |
| Araç ve sanayi denetleyicileri (Cortex-R) | `armv7r-none-eabihf` derlenir; çalıştırma burada sınanmadı |

## C / C++

```bash
cd embedded && cargo rustc --release --features capi --crate-type staticlib --target thumbv7em-none-eabihf
```

`target/<çip>/release/libkaotik_embedded.a` ile bağlayın, `embedded/` ve `include/` klasörlerini başlık yoluna
ekleyin. Çipin rastgele üretecini siz bağlarsınız; tanımlanmazsa program bağlanmaz:

```c
#include "kaotik_embedded.h"

int32_t kaotik_random(uint8_t *buf, size_t len) {   /* ESP-IDF */
    esp_fill_random(buf, len);
    return 0;
}
```

- **Bütün anahtarların güvenliği bu işleve dayanır.** Donanım üreteci kullanın. ESP32'de Wi-Fi/Bluetooth kapalıyken
  `esp_fill_random` gerçek rastgele değildir (`bootloader_random_enable` gerekir). Arduino'nun `random()`'ı olmaz.
- Çağıran görevin yığını tablodaki kadar büyük olmalı (FreeRTOS'ta `xTaskCreate` ile ayrı görev).
- Bellek `malloc`/`free`'den alınır, bozulmuş durum `abort` çağırır.
- Güç ve elektromanyetik ölçüme, hata enjeksiyonuna karşı donanım koruması yoktur: çipi eline geçiren saldırgana
  karşı anahtarı güvenli elemanda (ATECC608, TROPIC01, ESP32 eFuse/HMAC) sarmalayın.

## Rust

```toml
kaotik-embedded = { path = "embedded" }
```

`kaotik_random`'ı `#[no_mangle] extern "C"` olarak, öbeği `#[global_allocator]` ile program sağlar.

Sınama: `python3 embedded/chip_test/run.py` (gerekenler dosyanın başında).
