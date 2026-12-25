// Kaotik Java bağlaması: Java 22+ yabancı işlev arayüzü (java.lang.foreign), ek kütüphane ve JNI yok.
// Kotlin, Scala, Clojure ve Android dışındaki her JVM dili de doğrudan kullanır.
// Kütüphane: cargo build --release --features ffi --lib. Yolu KAOTIK_LIB ile ya da -Dkaotik.lib ile verin.
// Çalıştırırken: java --enable-native-access=ALL-UNNAMED ...
package kaotik;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

// Yerel kütüphane çağrısı doğası gereği "kısıtlı" işlemdir; bellek sınırları burada denetlenir.
@SuppressWarnings("restricted")
public final class Kaotik {
    private Kaotik() {}

    /** Kütüphane hatası. code: 1 geçersiz argüman, 2 şifre çözme / doğrulama hatası, 3 iç hata. */
    public static final class KaotikException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public final int code;

        KaotikException(int code) {
            super(switch (code) {
                case 1 -> "invalid argument";
                case 2 -> "crypto/authentication failure";
                default -> "internal error";
            });
            this.code = code;
        }
    }

    /** Gizli ve açık anahtar. */
    public record KeyPair(byte[] secret, byte[] publicKey) {}

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LIB = SymbolLookup.libraryLookup(libraryPath(), Arena.global());
    /** KaotikBuf { uint8_t *ptr; size_t len; } (64 bit). */
    private static final MemoryLayout BUF = MemoryLayout.structLayout(ADDRESS, JAVA_LONG);
    private static final MethodHandle FREE = handle("kaotik_buf_free", FunctionDescriptor.ofVoid(ADDRESS));

    static {
        if (ADDRESS.byteSize() != 8) {
            throw new UnsupportedOperationException("kaotik Java binding needs a 64-bit JVM");
        }
    }

    private static Path libraryPath() {
        String p = System.getProperty("kaotik.lib", System.getenv("KAOTIK_LIB"));
        if (p != null && !p.isEmpty()) {
            return Path.of(p);
        }
        String os = System.getProperty("os.name").toLowerCase();
        return Path.of(os.contains("win") ? "kaotik.dll" : os.contains("mac") ? "libkaotik.dylib" : "libkaotik.so").toAbsolutePath();
    }

    private static MethodHandle handle(String name, FunctionDescriptor d) {
        return LINKER.downcallHandle(LIB.find(name).orElseThrow(() -> new UnsatisfiedLinkError(name)), d);
    }

    /** `inputs` adet (işaretçi, uzunluk) çifti, ardından `outs` adet KaotikBuf*; dönüş int. */
    private static MethodHandle fn(String name, int inputs, int outs) {
        MemoryLayout[] args = new MemoryLayout[2 * inputs + outs];
        for (int i = 0; i < inputs; i++) {
            args[2 * i] = ADDRESS;
            args[2 * i + 1] = JAVA_LONG;
        }
        Arrays.fill(args, 2 * inputs, args.length, ADDRESS);
        return handle(name, FunctionDescriptor.of(JAVA_INT, args));
    }

    private static final MethodHandle GENERATE_KEY = fn("kaotik_generate_key", 0, 1);
    private static final MethodHandle SEAL = fn("kaotik_seal", 3, 1);
    private static final MethodHandle OPEN = fn("kaotik_open", 3, 1);
    private static final MethodHandle KEM_KEYPAIR = fn("kaotik_kem_keypair", 0, 2);
    private static final MethodHandle SEAL_TO = fn("kaotik_seal_to", 3, 1);
    private static final MethodHandle OPEN_FROM = fn("kaotik_open_from", 3, 1);
    private static final MethodHandle SIGN_KEYPAIR = fn("kaotik_sign_keypair", 0, 2);
    private static final MethodHandle SIGN = fn("kaotik_sign", 3, 1);
    private static final MethodHandle VERIFY = fn("kaotik_verify", 4, 0);
    private static final MethodHandle SLH_KEYPAIR = fn("kaotik_slh_keypair", 0, 2);
    private static final MethodHandle SLH_SIGN = fn("kaotik_slh_sign", 3, 1);
    private static final MethodHandle SLH_VERIFY = fn("kaotik_slh_verify", 4, 0);
    private static final MethodHandle BATCH_SIGN = handle("kaotik_batch_sign", FunctionDescriptor.of(JAVA_INT,
            ADDRESS, JAVA_LONG, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    private static final MethodHandle BATCH_VERIFY = fn("kaotik_batch_verify", 5, 0);
    private static final MethodHandle BATCH_VERIFY_MANY = handle("kaotik_batch_verify_many", FunctionDescriptor.of(JAVA_INT,
            ADDRESS, JAVA_LONG, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
    private static final MethodHandle BATCH_MERGE = handle("kaotik_batch_merge", FunctionDescriptor.of(JAVA_INT,
            ADDRESS, JAVA_LONG, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
    private static final MethodHandle HASH_PASSWORD = fn("kaotik_hash_password", 1, 1);
    private static final MethodHandle VERIFY_PASSWORD = fn("kaotik_verify_password", 2, 0);
    private static final MethodHandle ENCRYPT_AES = fn("kaotik_encrypt_aes", 2, 1);
    private static final MethodHandle DECRYPT_AES = fn("kaotik_decrypt_aes", 2, 1);

    private static void free(MemorySegment buf) {
        try {
            FREE.invokeExact(buf);
        } catch (Throwable t) {
            throw new IllegalStateException(t);
        }
    }

    /** Girdileri yerel belleğe kopyalar, çağırır, çıktıları alır; geçici kopyalar sıfırlanır. */
    private static byte[][] call(MethodHandle f, int outs, byte[]... inputs) {
        try (Arena arena = Arena.ofConfined()) {
            Object[] args = new Object[2 * inputs.length + outs];
            MemorySegment[] copies = new MemorySegment[inputs.length];
            for (int i = 0; i < inputs.length; i++) {
                copies[i] = inputs[i].length == 0 ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, inputs[i]);
                args[2 * i] = copies[i];
                args[2 * i + 1] = (long) inputs[i].length;
            }
            MemorySegment[] bufs = new MemorySegment[outs];
            for (int i = 0; i < outs; i++) {
                bufs[i] = arena.allocate(BUF); // sıfırla başlar
                args[2 * inputs.length + i] = bufs[i];
            }
            int rc;
            try {
                rc = (int) f.invokeWithArguments(args);
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            } finally {
                for (MemorySegment c : copies) {
                    if (c.byteSize() > 0) {
                        c.fill((byte) 0);
                    }
                }
            }
            byte[][] result = new byte[outs][];
            try {
                if (outs == 0) {
                    return new byte[][] {{(byte) rc}};
                }
                if (rc != 0) {
                    throw new KaotikException(rc);
                }
                for (int i = 0; i < outs; i++) {
                    long len = bufs[i].get(JAVA_LONG, 8);
                    result[i] = bufs[i].get(ADDRESS, 0).reinterpret(len).toArray(JAVA_BYTE);
                }
                return result;
            } finally {
                for (MemorySegment b : bufs) {
                    free(b);
                }
            }
        }
    }

    private static byte[] one(MethodHandle f, byte[]... inputs) {
        return call(f, 1, inputs)[0];
    }

    private static KeyPair pair(MethodHandle f) {
        byte[][] r = call(f, 2);
        return new KeyPair(r[0], r[1]);
    }

    private static boolean yes(MethodHandle f, byte[]... inputs) {
        return call(f, 0, inputs)[0][0] == 1;
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static final byte[] NONE = new byte[0];

    /** 32 baytlık rastgele anahtar. */
    public static byte[] generateKey() {
        return one(GENERATE_KEY);
    }

    /** XChaCha20-Poly1305. aad şifrelenmez ama doğrulanır; açarken aynısı verilmeli. */
    public static byte[] seal(byte[] key, byte[] msg, byte[] aad) {
        return one(SEAL, key, msg, aad);
    }

    public static byte[] seal(byte[] key, byte[] msg) {
        return seal(key, msg, NONE);
    }

    public static byte[] open(byte[] key, byte[] sealed, byte[] aad) {
        return one(OPEN, key, sealed, aad);
    }

    public static byte[] open(byte[] key, byte[] sealed) {
        return open(key, sealed, NONE);
    }

    /** X25519 + ML-KEM-1024 anahtar çifti. */
    public static KeyPair kemKeypair() {
        return pair(KEM_KEYPAIR);
    }

    public static byte[] sealTo(byte[] publicKey, byte[] msg, byte[] aad) {
        return one(SEAL_TO, publicKey, msg, aad);
    }

    public static byte[] openFrom(byte[] secretKey, byte[] sealed, byte[] aad) {
        return one(OPEN_FROM, secretKey, sealed, aad);
    }

    /** Ed25519 + ML-DSA-87 anahtar çifti. */
    public static KeyPair signKeypair() {
        return pair(SIGN_KEYPAIR);
    }

    public static byte[] sign(byte[] secretKey, byte[] msg, byte[] ctx) {
        return one(SIGN, secretKey, msg, ctx);
    }

    public static boolean verify(byte[] publicKey, byte[] msg, byte[] sig, byte[] ctx) {
        return yes(VERIFY, publicKey, msg, ctx, sig);
    }

    /** SLH-DSA (yalnızca özet işlevine dayanır; imzalama yavaştır). */
    public static KeyPair slhKeypair() {
        return pair(SLH_KEYPAIR);
    }

    public static byte[] slhSign(byte[] secretKey, byte[] msg, byte[] ctx) {
        return one(SLH_SIGN, secretKey, msg, ctx);
    }

    public static boolean slhVerify(byte[] publicKey, byte[] msg, byte[] sig, byte[] ctx) {
        return yes(SLH_VERIFY, publicKey, msg, ctx, sig);
    }

    /** Toplu imza: ortak başlık ve mesajların sırasıyla kanıtları. */
    public record Batch(byte[] header, byte[][] proofs) {}

    /** Mesajları tek hibrit imzayla imzalar. */
    public static Batch batchSign(byte[] secretKey, byte[][] messages, byte[] ctx) {
        int n = messages.length;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment[] arr = array(arena, messages);
            MemorySegment ptrs = arr[0], lens = arr[1];
            MemorySegment key = arena.allocateFrom(JAVA_BYTE, secretKey);
            MemorySegment c = ctx.length == 0 ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, ctx);
            MemorySegment h = arena.allocate(BUF), p = arena.allocate(BUF);
            int rc;
            try {
                rc = (int) BATCH_SIGN.invokeExact(key, (long) secretKey.length, ptrs, lens, (long) n, c, (long) ctx.length, h, p);
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            } finally {
                key.fill((byte) 0);
            }
            try {
                if (rc != 0) {
                    throw new KaotikException(rc);
                }
                byte[] header = bufBytes(h);
                byte[] blob = bufBytes(p);
                byte[][] proofs = new byte[n][];
                java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(blob);
                for (int i = 0; i < n; i++) {
                    proofs[i] = new byte[b.getInt()];
                    b.get(proofs[i]);
                }
                return new Batch(header, proofs);
            } finally {
                free(h);
                free(p);
            }
        }
    }

    public static boolean batchVerify(byte[] publicKey, byte[] msg, byte[] header, byte[] proof, byte[] ctx) {
        return yes(BATCH_VERIFY, publicKey, msg, ctx, header, proof);
    }

    /** C'nin (gösterici, uzunluk) dizileri. */
    private static MemorySegment[] array(Arena arena, byte[][] items) {
        MemorySegment ptrs = arena.allocate(ADDRESS, Math.max(items.length, 1));
        MemorySegment lens = arena.allocate(JAVA_LONG, Math.max(items.length, 1));
        for (int i = 0; i < items.length; i++) {
            ptrs.setAtIndex(ADDRESS, i, items[i].length == 0 ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, items[i]));
            lens.setAtIndex(JAVA_LONG, i, items[i].length);
        }
        return new MemorySegment[] {ptrs, lens};
    }

    private static MemorySegment bytes(Arena arena, byte[] b) {
        return b.length == 0 ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, b);
    }

    /** Birkaç mesajı birleşik kanıtla; proof boşsa toplu işin bütün mesajlarını (imza sırasıyla) kanıtsız doğrular. */
    public static boolean batchVerifyMany(byte[] publicKey, byte[][] messages, byte[] header, byte[] proof, byte[] ctx) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment[] m = array(arena, messages);
            return (int) BATCH_VERIFY_MANY.invokeExact(bytes(arena, publicKey), (long) publicKey.length, m[0], m[1],
                    (long) messages.length, bytes(arena, ctx), (long) ctx.length, bytes(arena, header), (long) header.length,
                    bytes(arena, proof), (long) proof.length) == 1;
        } catch (Throwable t) {
            throw new IllegalStateException(t);
        }
    }

    /** Aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez). */
    public static byte[] batchMerge(byte[] header, byte[][] proofs) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment[] m = array(arena, proofs);
            MemorySegment out = arena.allocate(BUF);
            int rc;
            try {
                rc = (int) BATCH_MERGE.invokeExact(bytes(arena, header), (long) header.length, m[0], m[1], (long) proofs.length, out);
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            }
            try {
                if (rc != 0) {
                    throw new KaotikException(rc);
                }
                return bufBytes(out);
            } finally {
                free(out);
            }
        }
    }

    private static byte[] bufBytes(MemorySegment buf) {
        long len = buf.get(JAVA_LONG, 8);
        return len == 0 ? new byte[0] : buf.get(ADDRESS, 0).reinterpret(len).toArray(JAVA_BYTE);
    }

    /** Argon2id PHC dizesi. */
    public static String hashPassword(String password) {
        byte[] pw = utf8(password);
        try {
            return new String(one(HASH_PASSWORD, pw), StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    public static boolean verifyPassword(String password, String hash) {
        byte[] pw = utf8(password);
        try {
            return yes(VERIFY_PASSWORD, pw, utf8(hash));
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    /** Parolalı şifreleme (Argon2id + AES-256-GCM). */
    public static byte[] encryptWithPassword(byte[] data, String password) {
        byte[] pw = utf8(password);
        try {
            return one(ENCRYPT_AES, data, pw);
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }

    public static byte[] decryptWithPassword(byte[] data, String password) {
        byte[] pw = utf8(password);
        try {
            return one(DECRYPT_AES, data, pw);
        } finally {
            Arrays.fill(pw, (byte) 0);
        }
    }
}
