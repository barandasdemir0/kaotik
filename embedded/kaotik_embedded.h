/* Kaotik on chips without an operating system. Functions available in libkaotik_embedded.a:
 *   kaotik_buf_free, kaotik_generate_key, kaotik_seal, kaotik_open,
 *   kaotik_kem_keypair, kaotik_kem_encapsulate, kaotik_kem_decapsulate, kaotik_seal_to, kaotik_open_from,
 *   kaotik_sign_keypair, kaotik_sign, kaotik_verify, kaotik_batch_sign, kaotik_batch_verify,
 *   kaotik_batch_verify_many, kaotik_batch_merge,
 *   kaotik_slh_keypair, kaotik_slh_sign, kaotik_slh_verify
 * They are declared in kaotik.h and write the same formats as the desktop library. */
#ifndef KAOTIK_EMBEDDED_H
#define KAOTIK_EMBEDDED_H
#include "kaotik.h"
#ifdef __cplusplus
extern "C" {
#endif

/* YOU define this: fill len bytes from the chip's hardware random generator and return 0, or return
 * nonzero on failure. Every key depends on it; never use a software generator with a fixed seed
 * (Arduino random()). ESP32: esp_fill_random (radio or bootloader entropy enabled). RP2350: get_rand_32.
 * STM32: HAL_RNG_GenerateRandomNumber. */
int32_t kaotik_random(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif
