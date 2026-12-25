// Ortak değerler (bindings/vectors/interop.txt) ve gidiş-dönüş. Çalıştırma: bindings/java/test.sh
package kaotik;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.Map;

public final class KaotikTest {
    static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError("FAILED: " + what);
        }
    }

    static void refused(Runnable f, String what) {
        try {
            f.run();
        } catch (Kaotik.KaotikException e) {
            return;
        }
        throw new AssertionError("accepted: " + what);
    }

    public static void main(String[] a) throws Exception {
        Map<String, byte[]> v = new HashMap<>();
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            if (!line.isEmpty() && line.charAt(0) != '#') {
                String[] p = line.split(" ");
                v.put(p[0], HexFormat.of().parseHex(p[1]));
            }
        }
        byte[] msg = v.get("message"), aad = v.get("aad");
        String pw = new String(v.get("password"), StandardCharsets.UTF_8);
        String hash = new String(v.get("password_hash"), StandardCharsets.UTF_8);
        byte[] changed = Arrays.copyOf(msg, msg.length + 1);

        check(Arrays.equals(Kaotik.open(v.get("key"), v.get("sealed"), aad), msg), "open");
        check(Arrays.equals(Kaotik.openFrom(v.get("kem_secret"), v.get("sealed_to"), aad), msg), "openFrom");
        check(Kaotik.verify(v.get("sign_public"), msg, v.get("signature"), aad), "verify");
        check(!Kaotik.verify(v.get("sign_public"), changed, v.get("signature"), aad), "verify refuses a changed message");
        check(Kaotik.slhVerify(v.get("slh_public"), msg, v.get("slh_signature"), aad), "slhVerify");
        check(Kaotik.verifyPassword(pw, hash) && !Kaotik.verifyPassword(pw + "x", hash), "verifyPassword");
        check(Arrays.equals(Kaotik.decryptWithPassword(v.get("password_file"), pw), msg), "decryptWithPassword");
        refused(() -> Kaotik.open(v.get("key"), v.get("sealed")), "open without the aad");
        check(Kaotik.batchVerify(v.get("batch_public"), v.get("batch_message"), v.get("batch_header"), v.get("batch_proof"), aad), "batchVerify");
        check(!Kaotik.batchVerify(v.get("batch_public"), msg, v.get("batch_header"), v.get("batch_proof"), aad), "batchVerify refuses");
        byte[][] bm = new byte[3][];
        for (int i = 0; i < 3; i++) {
            bm[i] = ("blok 7 islem " + i).getBytes(StandardCharsets.UTF_8);
        }
        check(Kaotik.batchVerifyMany(v.get("batch_public"), bm, v.get("batch_header"), new byte[0], aad), "batchVerifyMany all");
        check(Kaotik.batchVerifyMany(v.get("batch_public"), new byte[][] {bm[0], bm[2]}, v.get("batch_header"), v.get("batch_merged"), aad), "batchVerifyMany merged");
        check(!Kaotik.batchVerifyMany(v.get("batch_public"), new byte[][] {bm[0], bm[1]}, v.get("batch_header"), v.get("batch_merged"), aad), "batchVerifyMany refuses");

        byte[] key = Kaotik.generateKey();
        check(key.length == 32 && !Arrays.equals(key, Kaotik.generateKey()), "generateKey");
        check(Arrays.equals(Kaotik.open(key, Kaotik.seal(key, msg)), msg), "seal");
        check(Arrays.equals(Kaotik.open(key, Kaotik.seal(key, new byte[0])), new byte[0]), "seal empty");
        refused(() -> Kaotik.seal("short".getBytes(), msg), "short key");
        Kaotik.KeyPair kem = Kaotik.kemKeypair();
        check(Arrays.equals(Kaotik.openFrom(kem.secret(), Kaotik.sealTo(kem.publicKey(), msg, aad), aad), msg), "sealTo");
        Kaotik.KeyPair sig = Kaotik.signKeypair();
        check(Kaotik.verify(sig.publicKey(), msg, Kaotik.sign(sig.secret(), msg, aad), aad), "sign");
        byte[][] batch = {msg, new byte[0], "a\0b".getBytes(StandardCharsets.UTF_8), aad};
        Kaotik.Batch b = Kaotik.batchSign(sig.secret(), batch, aad);
        check(b.header().length == 4728 && b.proofs().length == 4, "batchSign sizes");
        for (int i = 0; i < batch.length; i++) {
            check(Kaotik.batchVerify(sig.publicKey(), batch[i], b.header(), b.proofs()[i], aad), "batch " + i);
        }
        check(!Kaotik.batchVerify(sig.publicKey(), batch[0], b.header(), b.proofs()[1], aad), "batch proof of another message");
        byte[] merged = Kaotik.batchMerge(b.header(), new byte[][] {b.proofs()[1], b.proofs()[3]});
        check(merged.length < b.proofs()[1].length + b.proofs()[3].length, "batchMerge smaller");
        check(Kaotik.batchVerifyMany(sig.publicKey(), new byte[][] {batch[1], batch[3]}, b.header(), merged, aad), "batchMerge verifies");
        check(Kaotik.batchVerifyMany(sig.publicKey(), batch, b.header(), new byte[0], aad), "batch all");
        check(!Kaotik.batchVerifyMany(sig.publicKey(), java.util.Arrays.copyOf(batch, 3), b.header(), new byte[0], aad), "batch all refuses part");
        refused(() -> Kaotik.batchMerge(b.header(), new byte[][] {java.util.Arrays.copyOf(b.proofs()[1], b.proofs()[1].length - 1)}), "broken proof");
        refused(() -> Kaotik.batchSign(sig.secret(), new byte[0][], aad), "empty batch");
        String h = Kaotik.hashPassword("çok gizli");
        check(Kaotik.verifyPassword("çok gizli", h) && !Kaotik.verifyPassword("cok gizli", h), "hashPassword");
        check(Arrays.equals(Kaotik.decryptWithPassword(Kaotik.encryptWithPassword(msg, pw), pw), msg), "encryptWithPassword");
        System.out.println("java binding OK");
    }
}
