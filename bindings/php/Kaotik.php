<?php
// Kaotik PHP bağlaması: PHP 7.4+ yerleşik FFI eklentisiyle, Composer paketi ya da derleme gerekmez.
// Kütüphane: cargo build --release --features ffi --lib. Yolu KAOTIK_LIB ile verin.
// Sunucuda php.ini: ffi.enable=1 (komut satırında "preload" varsayılanı yeterlidir).
//
//   require "Kaotik.php";
//   $key = Kaotik::generateKey();
//   $ct = Kaotik::seal($key, "merhaba", "chat:1");
//   Kaotik::open($key, $ct, "chat:1"); // "merhaba"
declare(strict_types=1);

/** code: 1 geçersiz argüman, 2 şifre çözme / doğrulama hatası, 3 iç hata. */
final class KaotikException extends RuntimeException
{
    public function __construct(int $code)
    {
        parent::__construct([1 => "invalid argument", 2 => "crypto/authentication failure"][$code] ?? "internal error", $code);
    }
}

final class Kaotik
{
    // İkili veri `const char *` olarak geçer: PHP dizesini kopyalamadan verir, uzunluk ayrıca gider.
    private const CDEF = <<<'C'
        typedef struct { uint8_t *ptr; size_t len; } KaotikBuf;
        void kaotik_buf_free(KaotikBuf *buf);
        int32_t kaotik_generate_key(KaotikBuf *out);
        int32_t kaotik_seal(const char *k, size_t kl, const char *m, size_t ml, const char *a, size_t al, KaotikBuf *out);
        int32_t kaotik_open(const char *k, size_t kl, const char *m, size_t ml, const char *a, size_t al, KaotikBuf *out);
        int32_t kaotik_kem_keypair(KaotikBuf *secret_out, KaotikBuf *public_out);
        int32_t kaotik_seal_to(const char *k, size_t kl, const char *m, size_t ml, const char *a, size_t al, KaotikBuf *out);
        int32_t kaotik_open_from(const char *k, size_t kl, const char *m, size_t ml, const char *a, size_t al, KaotikBuf *out);
        int32_t kaotik_sign_keypair(KaotikBuf *secret_out, KaotikBuf *public_out);
        int32_t kaotik_sign(const char *k, size_t kl, const char *m, size_t ml, const char *c, size_t cl, KaotikBuf *out);
        int32_t kaotik_verify(const char *k, size_t kl, const char *m, size_t ml, const char *c, size_t cl, const char *s, size_t sl);
        int32_t kaotik_slh_keypair(KaotikBuf *secret_out, KaotikBuf *public_out);
        int32_t kaotik_slh_sign(const char *k, size_t kl, const char *m, size_t ml, const char *c, size_t cl, KaotikBuf *out);
        int32_t kaotik_slh_verify(const char *k, size_t kl, const char *m, size_t ml, const char *c, size_t cl, const char *s, size_t sl);
        int32_t kaotik_batch_sign(const char *k, size_t kl, const uint8_t *const *msgs, const size_t *lens, size_t count,
                                  const char *c, size_t cl, KaotikBuf *header_out, KaotikBuf *proofs_out);
        int32_t kaotik_batch_verify(const char *k, size_t kl, const char *m, size_t ml, const char *c, size_t cl,
                                    const char *h, size_t hl, const char *p, size_t pl);
        int32_t kaotik_batch_verify_many(const char *k, size_t kl, const uint8_t *const *msgs, const size_t *lens, size_t count,
                                         const char *c, size_t cl, const char *h, size_t hl, const char *p, size_t pl);
        int32_t kaotik_batch_merge(const char *h, size_t hl, const uint8_t *const *proofs, const size_t *lens, size_t count,
                                   KaotikBuf *out);
        int32_t kaotik_hash_password(const char *p, size_t pl, KaotikBuf *out);
        int32_t kaotik_verify_password(const char *p, size_t pl, const char *h, size_t hl);
        int32_t kaotik_encrypt_aes(const char *d, size_t dl, const char *p, size_t pl, KaotikBuf *out);
        int32_t kaotik_decrypt_aes(const char *d, size_t dl, const char *p, size_t pl, KaotikBuf *out);
        C;

    private static ?FFI $ffi = null;

    private static function ffi(): FFI
    {
        if (self::$ffi === null) {
            $name = PHP_OS_FAMILY === "Windows" ? "kaotik.dll" : (PHP_OS_FAMILY === "Darwin" ? "libkaotik.dylib" : "libkaotik.so");
            $lib = getenv("KAOTIK_LIB") ?: __DIR__ . "/../../target/release/" . $name;
            self::$ffi = FFI::cdef(self::CDEF, $lib);
        }
        return self::$ffi;
    }

    /** Dizeleri (uzunluklarıyla) ve `$outs` adet tamponu verip çağırır. */
    private static function call(string $fn, int $outs, string ...$inputs): array|int
    {
        $f = self::ffi();
        $args = [];
        foreach ($inputs as $s) {
            array_push($args, $s, strlen($s));
        }
        $bufs = [];
        for ($i = 0; $i < $outs; $i++) {
            $bufs[] = $f->new("KaotikBuf");
            $args[] = FFI::addr($bufs[$i]);
        }
        $rc = $f->$fn(...$args);
        if ($outs === 0) {
            return $rc;
        }
        try {
            if ($rc !== 0) {
                throw new KaotikException($rc);
            }
            return array_map(fn($b) => $b->len === 0 ? "" : FFI::string($b->ptr, $b->len), $bufs);
        } finally {
            foreach ($bufs as $b) {
                $f->kaotik_buf_free(FFI::addr($b));
            }
        }
    }

    /** 32 baytlık rastgele anahtar. */
    public static function generateKey(): string { return self::call("kaotik_generate_key", 1)[0]; }

    /** XChaCha20-Poly1305. $aad şifrelenmez ama doğrulanır; açarken aynısı verilmeli. */
    public static function seal(string $key, string $msg, string $aad = ""): string { return self::call("kaotik_seal", 1, $key, $msg, $aad)[0]; }

    public static function open(string $key, string $sealed, string $aad = ""): string { return self::call("kaotik_open", 1, $key, $sealed, $aad)[0]; }

    /** X25519 + ML-KEM-1024: [gizli, açık]. */
    public static function kemKeypair(): array { return self::call("kaotik_kem_keypair", 2); }

    public static function sealTo(string $publicKey, string $msg, string $aad = ""): string { return self::call("kaotik_seal_to", 1, $publicKey, $msg, $aad)[0]; }

    public static function openFrom(string $secretKey, string $sealed, string $aad = ""): string { return self::call("kaotik_open_from", 1, $secretKey, $sealed, $aad)[0]; }

    /** Ed25519 + ML-DSA-87: [gizli, açık]. */
    public static function signKeypair(): array { return self::call("kaotik_sign_keypair", 2); }

    public static function sign(string $secretKey, string $msg, string $ctx = ""): string { return self::call("kaotik_sign", 1, $secretKey, $msg, $ctx)[0]; }

    public static function verify(string $publicKey, string $msg, string $sig, string $ctx = ""): bool { return self::call("kaotik_verify", 0, $publicKey, $msg, $ctx, $sig) === 1; }

    /** SLH-DSA (yalnızca özet işlevine dayanır; imzalama yavaştır): [gizli, açık]. */
    public static function slhKeypair(): array { return self::call("kaotik_slh_keypair", 2); }

    public static function slhSign(string $secretKey, string $msg, string $ctx = ""): string { return self::call("kaotik_slh_sign", 1, $secretKey, $msg, $ctx)[0]; }

    public static function slhVerify(string $publicKey, string $msg, string $sig, string $ctx = ""): bool { return self::call("kaotik_slh_verify", 0, $publicKey, $msg, $ctx, $sig) === 1; }

    /**
     * Toplu imza: mesajlar tek hibrit imzayla imzalanır.
     * @return array{0: string, 1: list<string>} [ortak başlık, mesajların sırasıyla kanıtları]
     */
    public static function batchSign(string $secretKey, array $msgs, string $ctx = ""): array
    {
        $f = self::ffi();
        [$ptrs, $lens, $n, $keep] = self::cArray($msgs);
        $h = $f->new("KaotikBuf");
        $p = $f->new("KaotikBuf");
        $rc = $f->kaotik_batch_sign($secretKey, strlen($secretKey), $ptrs, $lens, $n,
            $ctx, strlen($ctx), FFI::addr($h), FFI::addr($p));
        unset($keep);
        try {
            if ($rc !== 0) {
                throw new KaotikException($rc);
            }
            $header = FFI::string($h->ptr, $h->len);
            $blob = $p->len === 0 ? "" : FFI::string($p->ptr, $p->len);
        } finally {
            $f->kaotik_buf_free(FFI::addr($h));
            $f->kaotik_buf_free(FFI::addr($p));
        }
        $proofs = [];
        for ($i = 0; $i < strlen($blob); $i += 4 + $k) {
            $k = unpack("N", $blob, $i)[1];
            $proofs[] = substr($blob, $i + 4, $k);
        }
        return [$header, $proofs];
    }

    public static function batchVerify(string $publicKey, string $msg, string $header, string $proof, string $ctx = ""): bool
    {
        return self::call("kaotik_batch_verify", 0, $publicKey, $msg, $ctx, $header, $proof) === 1;
    }

    /**
     * C'nin (gösterici, uzunluk) dizileri. Dördüncü öge, göstericilerin baktığı bellek: çağrı bitene
     * kadar tutulmalı.
     * @param list<string> $items
     */
    private static function cArray(array $items): array
    {
        $f = self::ffi();
        $n = count($items);
        $all = implode("", $items);
        $buf = $f->new("uint8_t[" . max(strlen($all), 1) . "]");
        FFI::memcpy($buf, $all, strlen($all));
        $ptrs = $f->new("uint8_t *[" . max($n, 1) . "]");
        $lens = $f->new("size_t[" . max($n, 1) . "]");
        $at = 0;
        foreach (array_values($items) as $i => $m) {
            $ptrs[$i] = $m === "" ? null : $f->cast("uint8_t *", FFI::addr($buf[$at]));
            $lens[$i] = strlen($m);
            $at += strlen($m);
        }
        return [$f->cast("const uint8_t *const *", $ptrs), $lens, $n, [$buf, $ptrs]];
    }

    /** Birkaç mesajı birleşik kanıtla; $proof boşsa toplu işin bütün mesajlarını (imza sırasıyla) kanıtsız doğrular. */
    public static function batchVerifyMany(string $publicKey, array $msgs, string $header, string $proof = "", string $ctx = ""): bool
    {
        [$ptrs, $lens, $n, $keep] = self::cArray($msgs);
        $rc = self::ffi()->kaotik_batch_verify_many($publicKey, strlen($publicKey), $ptrs, $lens, $n, $ctx, strlen($ctx),
            $header, strlen($header), $proof, strlen($proof));
        unset($keep);
        return $rc === 1;
    }

    /** Aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez). */
    public static function batchMerge(string $header, array $proofs): string
    {
        $f = self::ffi();
        [$ptrs, $lens, $n, $keep] = self::cArray($proofs);
        $o = $f->new("KaotikBuf");
        $rc = $f->kaotik_batch_merge($header, strlen($header), $ptrs, $lens, $n, FFI::addr($o));
        unset($keep);
        try {
            if ($rc !== 0) {
                throw new KaotikException($rc);
            }
            return FFI::string($o->ptr, $o->len);
        } finally {
            $f->kaotik_buf_free(FFI::addr($o));
        }
    }

    /** Argon2id PHC dizesi. */
    public static function hashPassword(string $password): string { return self::call("kaotik_hash_password", 1, $password)[0]; }

    public static function verifyPassword(string $password, string $hash): bool { return self::call("kaotik_verify_password", 0, $password, $hash) === 1; }

    /** Parolalı şifreleme (Argon2id + AES-256-GCM). */
    public static function encryptWithPassword(string $data, string $password): string { return self::call("kaotik_encrypt_aes", 1, $data, $password)[0]; }

    public static function decryptWithPassword(string $data, string $password): string { return self::call("kaotik_decrypt_aes", 1, $data, $password)[0]; }
}
