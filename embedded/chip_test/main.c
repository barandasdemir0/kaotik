/* Runs on an emulated chip (run.py): opens what the PC library sealed, verifies what it signed, and
 * prints values for the PC to open and verify. Also measures peak stack and heap of each call. */
#include <stdlib.h>
#include <string.h>
#include "../kaotik_embedded.h"
#include "vectors.h" /* written by run.py */

extern uint8_t __stack_top[], __stack_bottom[], __heap_base[], __heap_top[], __bss_start__[], __bss_end__[];
extern uint8_t __data_start__[], __data_end__[], __data_load__[];
int main(void);

/* --- Semihosting: console and exit ------------------------------------------------- */
static long semihost(long op, const void *arg) {
#ifdef __riscv
    register long a0 __asm__("a0") = op;
    register const void *a1 __asm__("a1") = arg;
    __asm__ volatile(".option push\n.option norvc\n.balign 16\nslli x0, x0, 0x1f\nebreak\nsrai x0, x0, 7\n.option pop"
                     : "+r"(a0) : "r"(a1) : "memory");
    return a0;
#else
    register long r0 __asm__("r0") = op;
    register const void *r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt 0xab" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
#endif
}
static void print(const char *s) { semihost(0x04, s); }
static void quit(int ok) {
    const uint32_t reason[2] = { 0x20026 /* ApplicationExit */, ok ? 0 : 1 };
    semihost(0x20 /* EXIT_EXTENDED */, reason);
    for (;;) { }
}
static void print_num(const char *name, size_t n) {
    char b[12], *p = b + 11;
    *p = 0;
    do *--p = (char)('0' + n % 10); while (n /= 10);
    print(name); print(p);
}
static void print_hex(const char *name, const uint8_t *p, size_t n) {
    char b[65];
    print(name); print("=");
    while (n) {
        size_t i, k = n < 32 ? n : 32;
        for (i = 0; i < k; i++) { b[2 * i] = "0123456789abcdef"[p[i] >> 4]; b[2 * i + 1] = "0123456789abcdef"[p[i] & 15]; }
        b[2 * k] = 0;
        print(b); p += k; n -= k;
    }
    print("\n");
}
void abort(void) { print("ABORT\n"); quit(0); for (;;) { } }

/* --- Heap: the C library's malloc over a fixed region, with peak measurement -------- */
static uint8_t *brk_now;
void *_sbrk(ptrdiff_t n) {
    if (!brk_now) brk_now = __heap_base;
    if (n > __heap_top - brk_now) return (void *)-1;
    brk_now += n;
    return brk_now - n;
}
void *sbrk(ptrdiff_t n) { return _sbrk(n); }
static size_t heap_now, heap_peak;
void *__real_malloc(size_t);
void __real_free(void *);
void *__wrap_malloc(size_t n) {
    size_t *p = __real_malloc(n + 8);
    if (!p) return NULL;
    p[0] = n;
    if ((heap_now += n) > heap_peak) heap_peak = heap_now;
    return p + 2;
}
/* The compiler turns malloc + memset into calloc. */
void *__wrap_calloc(size_t n, size_t size) {
    void *p = __wrap_malloc(n * size);
    return p ? memset(p, 0, n * size) : NULL;
}
void __wrap_free(void *v) {
    size_t *p = v;
    if (!p) return;
    heap_now -= p[-2];
    __real_free(p - 2);
}

/* TEST ONLY: a real program reads the chip's hardware generator here. */
int32_t kaotik_random(uint8_t *buf, size_t len) {
    static uint64_t x;
    if (!x) memcpy(&x, TEST_SEED, 8);
    while (len--) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; *buf++ = (uint8_t)(x >> 32); }
    return 0;
}

/* --- Measured calls ------------------------------------------------------------------ */
/* noinline: inlined into main() the frame would include main's own variables, and be painted over. */
__attribute__((noinline)) static void paint(void) {
    uint8_t *p = __stack_bottom;
    volatile uint8_t *here = (uint8_t *)__builtin_frame_address(0) - 256;
    while (p < here) *(volatile uint8_t *)p++ = 0xa5;
    heap_peak = heap_now;
}
/* No 8-byte piece of a secret may be left on the used stack or in the heap. */
__attribute__((noinline)) static int clean(const uint8_t *secret, size_t n) {
    const uint8_t *here = (const uint8_t *)__builtin_frame_address(0) - 64, *p;
    size_t i;
    for (p = __heap_base; p + 8 <= here; p++)
        for (i = 0; i + 8 <= n; i++)
            if (*p == secret[i] && !memcmp(p, secret + i, 8)) {
                print_num(p < __stack_bottom ? "secret left in heap at " : "secret left on stack at depth ",
                          (size_t)(p < __stack_bottom ? p - __heap_base : here - p));
                print("\n");
                return 0;
            }
    return 1;
}
__attribute__((noinline)) static void report(const char *name, int ok) {
    const uint8_t *p = __stack_bottom, *here = __builtin_frame_address(0);
    while (p < here && *p == 0xa5) p++;
    print(name);
    print_num(ok ? ": ok, stack " : ": FAILED, stack ", (size_t)(here - p));
    print_num(", heap ", heap_peak);
    print("\n");
    if (!ok || p == __stack_bottom) quit(0);
}
#define RUN(name, expr) do { int ok_; paint(); ok_ = (expr); report(name, ok_); } while (0)
/* The same for calls that handle secrets: every byte of stack they used must be zero again, except
 * the outermost frames (3 KiB) and the wipe's own return addresses. */
__attribute__((noinline)) static size_t dirty(void) {
    const uint8_t *p = __stack_bottom, *end = (const uint8_t *)__builtin_frame_address(0) - 3072;
    size_t n = 0;
    for (; p < end; p++) n += *p != 0xa5 && *p != 0;
    return n;
}
#define SECRET(name, expr) do { int ok_; size_t d_; paint(); ok_ = (expr); d_ = dirty(); report(name, ok_); \
    if (d_ > 64) { print_num("bytes left on the stack: ", d_); print("\n"); quit(0); } } while (0)
#define B(x) x, sizeof x
#define IS(buf, want) ((buf).len == sizeof want && !memcmp((buf).ptr, want, sizeof want))

int main(void) {
    KaotikBuf out = { 0, 0 }, sk = { 0, 0 }, pk = { 0, 0 };
    uint8_t bad[sizeof MSG];
    static uint8_t sign_sk[64]; /* outside the searched stack and heap */

    SECRET("seal", kaotik_seal(B(KEY), B(MSG), B(AAD), &out) == KAOTIK_OK);
    print_hex("sealed", out.ptr, out.len);
    kaotik_buf_free(&out);
    SECRET("open", kaotik_open(B(KEY), B(SEALED), B(AAD), &out) == KAOTIK_OK && IS(out, MSG));
    kaotik_buf_free(&out);
    if (!clean(B(KEY))) quit(0);
    RUN("open_refuses_other_context", kaotik_open(B(KEY), B(SEALED), NULL, 0, &out) == KAOTIK_ERR_CRYPTO && !out.ptr);

    SECRET("kem_keypair", kaotik_kem_keypair(&sk, &pk) == KAOTIK_OK && pk.len == sizeof KEM_PK);
    kaotik_buf_free(&sk);
    kaotik_buf_free(&pk);
    SECRET("seal_to", kaotik_seal_to(B(KEM_PK), B(MSG), B(AAD), &out) == KAOTIK_OK);
    print_hex("sealed_to", out.ptr, out.len);
    kaotik_buf_free(&out);
    SECRET("open_from", kaotik_open_from(B(KEM_SK), B(SEALED_TO), B(AAD), &out) == KAOTIK_OK && IS(out, MSG));
    kaotik_buf_free(&out);
    if (!clean(B(KEM_SK))) quit(0);

    RUN("verify", kaotik_verify(B(SIGN_PK), B(MSG), B(AAD), B(SIG)) == 1);
    memcpy(bad, MSG, sizeof bad);
    bad[0] ^= 1;
    RUN("verify_refuses_changed_message", kaotik_verify(B(SIGN_PK), B(bad), B(AAD), B(SIG)) == 0);
    RUN("batch_verify", kaotik_batch_verify(B(SIGN_PK), B(BATCH_MSG), B(AAD), B(BATCH_HEADER), B(BATCH_PROOF)) == 1);
    RUN("batch_verify_refuses_other_proof",
        kaotik_batch_verify(B(SIGN_PK), B(BATCH_MSG), B(AAD), B(BATCH_HEADER), B(BATCH_OTHER_PROOF)) == 0);
    {
        const uint8_t *all[] = {BATCH_PART0, BATCH_PART1, BATCH_MSG, BATCH_PART3};
        const size_t all_len[] = {sizeof BATCH_PART0, sizeof BATCH_PART1, sizeof BATCH_MSG, sizeof BATCH_PART3};
        RUN("batch_verify_all_without_proof",
            kaotik_batch_verify_many(B(SIGN_PK), all, all_len, 4, B(AAD), B(BATCH_HEADER), NULL, 0) == 1);
        RUN("batch_verify_all_refuses_three",
            kaotik_batch_verify_many(B(SIGN_PK), all, all_len, 3, B(AAD), B(BATCH_HEADER), NULL, 0) == 0);
        RUN("batch_verify_two_with_merged_proof",
            kaotik_batch_verify_many(B(SIGN_PK), all + 1, all_len + 1, 2, B(AAD), B(BATCH_HEADER), B(BATCH_MERGED)) == 1);
        RUN("batch_verify_merged_refuses_other_pair",
            kaotik_batch_verify_many(B(SIGN_PK), all + 2, all_len + 2, 2, B(AAD), B(BATCH_HEADER), B(BATCH_MERGED)) == 0);
    }
    RUN("slh_verify", kaotik_slh_verify(B(SLH_PK), B(MSG), B(AAD), SLH_SIG, sizeof SLH_SIG) == 1);
    SECRET("slh_keypair", kaotik_slh_keypair(&sk, &pk) == KAOTIK_OK);
    kaotik_buf_free(&sk);
    kaotik_buf_free(&pk);
    SECRET("sign_keypair", kaotik_sign_keypair(&sk, &pk) == KAOTIK_OK);
    print_hex("sign_pk", pk.ptr, pk.len);
    SECRET("sign", kaotik_sign(sk.ptr, sk.len, B(MSG), B(AAD), &out) == KAOTIK_OK);
    print_hex("sig", out.ptr, out.len);
    kaotik_buf_free(&out);
    memcpy(sign_sk, sk.ptr, sizeof sign_sk);
    kaotik_buf_free(&sk);
    kaotik_buf_free(&pk);
    if (!clean(B(sign_sk))) quit(0);
    RUN("no_leak", heap_now == 0);
    print("done\n");
    quit(1);
    return 0;
}

/* --- Reset ---------------------------------------------------------------------------- */
__attribute__((used)) void start(void) {
#ifndef __riscv
    *(volatile uint32_t *)0xE000ED88 |= 0xFu << 20; /* enable the FPU (hard-float ABI) */
    __asm__ volatile("dsb\nisb");
#endif
    memcpy(__data_start__, __data_load__, (size_t)(__data_end__ - __data_start__));
    memset(__bss_start__, 0, (size_t)(__bss_end__ - __bss_start__));
    main();
}
#ifdef __riscv
__asm__(".section .reset,\"ax\",@progbits\n.globl _start\n_start:\n la sp, __stack_top\n la t0, trap\n csrw mtvec, t0\n j start\n");
__attribute__((used, aligned(4))) void trap(void) { abort(); }
#else
__attribute__((used, section(".reset"))) static void *const VECTORS[16] = {
    __stack_top, (void *)start, (void *)abort, (void *)abort, (void *)abort, (void *)abort, (void *)abort
};
#endif
