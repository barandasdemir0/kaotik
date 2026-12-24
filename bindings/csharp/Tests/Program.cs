// Ortak değerler (bindings/vectors/interop.txt) ve gidiş-dönüş. Çalıştırma: dotnet run --project bindings/csharp/Tests
using System;
using System.IO;
using System.Linq;
using System.Text;
using K = Kaotik.Kaotik;

static void Check(bool ok, string what) { if (!ok) throw new Exception("FAILED: " + what); }
static void Refused(Action f, string what)
{
    try { f(); } catch (Kaotik.KaotikException) { return; }
    throw new Exception("accepted: " + what);
}

var dir = AppContext.BaseDirectory;
while (!File.Exists(Path.Combine(dir, "bindings/vectors/interop.txt"))) dir = Path.GetDirectoryName(dir)!;
var v = File.ReadLines(Path.Combine(dir, "bindings/vectors/interop.txt"))
    .Where(l => l.Length > 0 && l[0] != '#').Select(l => l.Split(' '))
    .ToDictionary(p => p[0], p => Convert.FromHexString(p[1]));
var (msg, aad) = (v["message"], v["aad"]);
var pw = Encoding.UTF8.GetString(v["password"]);

Check(K.Open(v["key"], v["sealed"], aad).SequenceEqual(msg), "open");
Check(K.OpenFrom(v["kem_secret"], v["sealed_to"], aad).SequenceEqual(msg), "open_from");
Check(K.Verify(v["sign_public"], msg, v["signature"], aad), "verify");
Check(!K.Verify(v["sign_public"], [.. msg, 0], v["signature"], aad), "verify refuses a changed message");
Check(K.SlhVerify(v["slh_public"], msg, v["slh_signature"], aad), "slh_verify");
Check(K.VerifyPassword(pw, Encoding.UTF8.GetString(v["password_hash"])), "verify_password");
Check(!K.VerifyPassword(pw + "x", Encoding.UTF8.GetString(v["password_hash"])), "verify_password refuses");
Check(K.DecryptWithPassword(v["password_file"], pw).SequenceEqual(msg), "decrypt_with_password");
Refused(() => K.Open(v["key"], v["sealed"], "x"u8), "open with another aad");
Check(K.BatchVerify(v["batch_public"], v["batch_message"], v["batch_header"], v["batch_proof"], aad), "batch_verify");
Check(!K.BatchVerify(v["batch_public"], msg, v["batch_header"], v["batch_proof"], aad), "batch_verify refuses another message");

var key = K.GenerateKey();
Check(key.Length == 32 && !key.SequenceEqual(K.GenerateKey()), "generate_key");
Check(K.Open(key, K.Seal(key, msg)).SequenceEqual(msg), "seal");
Refused(() => K.Seal("short"u8, msg), "short key");
var (ks, kp) = K.KemKeypair();
Check(K.OpenFrom(ks, K.SealTo(kp, msg, aad), aad).SequenceEqual(msg), "seal_to");
var (ss, sp) = K.SignKeypair();
Check(K.Verify(sp, msg, K.Sign(ss, msg, aad), aad), "sign");
byte[][] batch = [msg, [], "a\0b"u8.ToArray(), aad];
var (bh, bp) = K.BatchSign(ss, batch, aad);
Check(bh.Length == 4792 && bp.Length == 4, "batch_sign sizes");
for (int i = 0; i < batch.Length; i++) Check(K.BatchVerify(sp, batch[i], bh, bp[i], aad), $"batch {i}");
Check(!K.BatchVerify(sp, batch[0], bh, bp[1], aad), "batch proof of another message");
Refused(() => K.BatchSign(ss, Array.Empty<byte[]>()), "empty batch");
var h = K.HashPassword("çok gizli");
Check(K.VerifyPassword("çok gizli", h) && !K.VerifyPassword("cok gizli", h), "hash_password");
Check(K.DecryptWithPassword(K.EncryptWithPassword(msg, pw), pw).SequenceEqual(msg), "encrypt_with_password");
Console.WriteLine("csharp binding OK");
