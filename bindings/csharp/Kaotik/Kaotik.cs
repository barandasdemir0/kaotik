// Kaotik C# bağlaması: P/Invoke, ek paket yok (.NET 8+; Unity, MAUI ve Xamarin de P/Invoke kullanır).
// Kütüphane: cargo build --release --features ffi --lib. Yolu KAOTIK_LIB ile verin ya da
// libkaotik.so / kaotik.dll / libkaotik.dylib dosyasını programın yanına koyun.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace Kaotik;

/// <summary>Kütüphane hatası. Code: 1 geçersiz argüman, 2 şifre çözme / doğrulama hatası, 3 iç hata.</summary>
public sealed class KaotikException(int code)
    : Exception(code switch { 1 => "invalid argument", 2 => "crypto/authentication failure", _ => "internal error" })
{
    public int Code { get; } = code;
}

public static unsafe class Kaotik
{
    const string Lib = "kaotik";

    [StructLayout(LayoutKind.Sequential)]
    struct Buf
    {
        public byte* Ptr;
        public nuint Len;
    }

    // Her genel işlev bu sınıftadır: kurucu ilk çağrıdan, kütüphane yüklenmeden önce çalışır.
    static Kaotik()
    {
        NativeLibrary.SetDllImportResolver(typeof(Kaotik).Assembly, (name, asm, path) =>
            name == Lib && Environment.GetEnvironmentVariable("KAOTIK_LIB") is { Length: > 0 } p
                ? NativeLibrary.Load(p)
                : IntPtr.Zero);
    }

    [DllImport(Lib)] static extern void kaotik_buf_free(Buf* b);
    [DllImport(Lib)] static extern int kaotik_generate_key(Buf* o);
    [DllImport(Lib)] static extern int kaotik_seal(byte* k, nuint kl, byte* m, nuint ml, byte* a, nuint al, Buf* o);
    [DllImport(Lib)] static extern int kaotik_open(byte* k, nuint kl, byte* m, nuint ml, byte* a, nuint al, Buf* o);
    [DllImport(Lib)] static extern int kaotik_kem_keypair(Buf* secret, Buf* pub);
    [DllImport(Lib)] static extern int kaotik_seal_to(byte* k, nuint kl, byte* m, nuint ml, byte* a, nuint al, Buf* o);
    [DllImport(Lib)] static extern int kaotik_open_from(byte* k, nuint kl, byte* m, nuint ml, byte* a, nuint al, Buf* o);
    [DllImport(Lib)] static extern int kaotik_sign_keypair(Buf* secret, Buf* pub);
    [DllImport(Lib)] static extern int kaotik_sign(byte* k, nuint kl, byte* m, nuint ml, byte* c, nuint cl, Buf* o);
    [DllImport(Lib)] static extern int kaotik_verify(byte* k, nuint kl, byte* m, nuint ml, byte* c, nuint cl, byte* s, nuint sl);
    [DllImport(Lib)] static extern int kaotik_slh_keypair(Buf* secret, Buf* pub);
    [DllImport(Lib)] static extern int kaotik_slh_sign(byte* k, nuint kl, byte* m, nuint ml, byte* c, nuint cl, Buf* o);
    [DllImport(Lib)] static extern int kaotik_slh_verify(byte* k, nuint kl, byte* m, nuint ml, byte* c, nuint cl, byte* s, nuint sl);
    [DllImport(Lib)] static extern int kaotik_batch_sign(byte* k, nuint kl, byte** msgs, nuint* lens, nuint count, byte* c, nuint cl, Buf* header, Buf* proofs);
    [DllImport(Lib)] static extern int kaotik_batch_verify(byte* k, nuint kl, byte* m, nuint ml, byte* c, nuint cl, byte* h, nuint hl, byte* p, nuint pl);
    [DllImport(Lib)] static extern int kaotik_batch_verify_many(byte* k, nuint kl, byte** msgs, nuint* lens, nuint count, byte* c, nuint cl, byte* h, nuint hl, byte* p, nuint pl);
    [DllImport(Lib)] static extern int kaotik_batch_merge(byte* h, nuint hl, byte** proofs, nuint* lens, nuint count, Buf* o);
    [DllImport(Lib)] static extern int kaotik_hash_password(byte* p, nuint pl, Buf* o);
    [DllImport(Lib)] static extern int kaotik_verify_password(byte* p, nuint pl, byte* h, nuint hl);
    [DllImport(Lib)] static extern int kaotik_encrypt_aes(byte* d, nuint dl, byte* p, nuint pl, Buf* o);
    [DllImport(Lib)] static extern int kaotik_decrypt_aes(byte* d, nuint dl, byte* p, nuint pl, Buf* o);

    /// Tamponu kopyalar ve kütüphaneye geri verir (içeriği orada sıfırlanır).
    static byte[] Take(Buf* b)
    {
        try { return new ReadOnlySpan<byte>(b->Ptr, checked((int)b->Len)).ToArray(); }
        finally { kaotik_buf_free(b); }
    }

    static byte[] One(int rc, Buf* b)
    {
        if (rc != 0) { kaotik_buf_free(b); throw new KaotikException(rc); }
        return Take(b);
    }

    static (byte[] Secret, byte[] Public) Two(int rc, Buf* s, Buf* p)
    {
        if (rc != 0) { kaotik_buf_free(s); kaotik_buf_free(p); throw new KaotikException(rc); }
        var secret = Take(s);
        return (secret, Take(p));
    }

    delegate int Op3(byte* a, nuint al, byte* b, nuint bl, byte* c, nuint cl, Buf* o);

    static byte[] Call(Op3 f, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, ReadOnlySpan<byte> c)
    {
        Buf o = default;
        fixed (byte* pa = a, pb = b, pc = c)
            return One(f(pa, (nuint)a.Length, pb, (nuint)b.Length, pc, (nuint)c.Length, &o), &o);
    }

    /// UTF-8 kopyası: iş bitince sıfırlanır.
    static T WithUtf8<T>(string s, Func<byte[], T> f)
    {
        var b = Encoding.UTF8.GetBytes(s);
        try { return f(b); } finally { CryptographicClear(b); }
    }

    static void CryptographicClear(byte[] b) => System.Security.Cryptography.CryptographicOperations.ZeroMemory(b);

    /// <summary>32 baytlık rastgele anahtar.</summary>
    public static byte[] GenerateKey() { Buf o = default; return One(kaotik_generate_key(&o), &o); }

    /// <summary>XChaCha20-Poly1305. aad şifrelenmez ama doğrulanır; açarken aynısı verilmeli.</summary>
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> aad = default) =>
        Call(kaotik_seal, key, msg, aad);

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> sealedMsg, ReadOnlySpan<byte> aad = default) =>
        Call(kaotik_open, key, sealedMsg, aad);

    /// <summary>X25519 + ML-KEM-1024 anahtar çifti.</summary>
    public static (byte[] Secret, byte[] Public) KemKeypair() { Buf s = default, p = default; return Two(kaotik_kem_keypair(&s, &p), &s, &p); }

    public static byte[] SealTo(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> aad = default) =>
        Call(kaotik_seal_to, publicKey, msg, aad);

    public static byte[] OpenFrom(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> sealedMsg, ReadOnlySpan<byte> aad = default) =>
        Call(kaotik_open_from, secretKey, sealedMsg, aad);

    /// <summary>Ed25519 + ML-DSA-87 anahtar çifti.</summary>
    public static (byte[] Secret, byte[] Public) SignKeypair() { Buf s = default, p = default; return Two(kaotik_sign_keypair(&s, &p), &s, &p); }

    public static byte[] Sign(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> ctx = default) =>
        Call(kaotik_sign, secretKey, msg, ctx);

    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> ctx = default)
    {
        fixed (byte* k = publicKey, m = msg, s = sig, c = ctx)
            return kaotik_verify(k, (nuint)publicKey.Length, m, (nuint)msg.Length, c, (nuint)ctx.Length, s, (nuint)sig.Length) == 1;
    }

    /// <summary>SLH-DSA (yalnızca özet işlevine dayanır; imzalama yavaştır).</summary>
    public static (byte[] Secret, byte[] Public) SlhKeypair() { Buf s = default, p = default; return Two(kaotik_slh_keypair(&s, &p), &s, &p); }

    public static byte[] SlhSign(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> ctx = default) =>
        Call(kaotik_slh_sign, secretKey, msg, ctx);

    public static bool SlhVerify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> ctx = default)
    {
        fixed (byte* k = publicKey, m = msg, s = sig, c = ctx)
            return kaotik_slh_verify(k, (nuint)publicKey.Length, m, (nuint)msg.Length, c, (nuint)ctx.Length, s, (nuint)sig.Length) == 1;
    }

    /// <summary>Toplu imza: mesajlar tek hibrit imzayla imzalanır. Header bütün toplu işte ortaktır,
    /// Proofs[i] i. mesajın kanıtıdır.</summary>
    public static (byte[] Header, byte[][] Proofs) BatchSign(ReadOnlySpan<byte> secretKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> ctx = default)
    {
        Buf h = default, p = default;
        int rc;
        using (var m = new NativeArray(messages))
        fixed (byte* k = secretKey, c = ctx)
            rc = kaotik_batch_sign(k, (nuint)secretKey.Length, m.Ptrs, m.Lens, m.Count, c, (nuint)ctx.Length, &h, &p);
        if (rc != 0) { kaotik_buf_free(&h); kaotik_buf_free(&p); throw new KaotikException(rc); }
        var header = Take(&h);
        var blob = Take(&p);
        var proofs = new byte[messages.Count][];
        for (int i = 0, o = 0; i < proofs.Length; i++)
        {
            int n = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(blob.AsSpan(o));
            proofs[i] = blob.AsSpan(o + 4, n).ToArray();
            o += 4 + n;
        }
        return (header, proofs);
    }

    /// Bayt dizileri yerel bellekte: gösterici ve uzunluk dizileriyle (C'nin `const uint8_t *const *`).
    /// Bırakılırken içerik sıfırlanır.
    sealed class NativeArray : IDisposable
    {
        public readonly byte** Ptrs;
        public readonly nuint* Lens;
        public readonly nuint Count;
        readonly byte* data;
        readonly nuint size;

        public NativeArray(IReadOnlyList<byte[]> items)
        {
            Count = (nuint)items.Count;
            size = (nuint)items.Sum(m => (long)m.Length);
            data = (byte*)NativeMemory.Alloc(size == 0 ? 1 : size);
            Ptrs = (byte**)NativeMemory.Alloc((nuint)Math.Max(items.Count, 1), (nuint)sizeof(byte*));
            Lens = (nuint*)NativeMemory.Alloc((nuint)Math.Max(items.Count, 1), (nuint)sizeof(nuint));
            nuint at = 0;
            for (int i = 0; i < items.Count; i++)
            {
                items[i].CopyTo(new Span<byte>(data + at, items[i].Length));
                Ptrs[i] = items[i].Length == 0 ? null : data + at;
                Lens[i] = (nuint)items[i].Length;
                at += (nuint)items[i].Length;
            }
        }

        public void Dispose()
        {
            NativeMemory.Clear(data, size);
            NativeMemory.Free(data);
            NativeMemory.Free(Ptrs);
            NativeMemory.Free(Lens);
        }
    }

    /// <summary>Birkaç mesajı birleşik kanıtla; proof boşsa toplu işin bütün mesajlarını (imza sırasıyla) kanıtsız doğrular.</summary>
    public static bool BatchVerifyMany(ReadOnlySpan<byte> publicKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header, ReadOnlySpan<byte> proof = default, ReadOnlySpan<byte> ctx = default)
    {
        using var m = new NativeArray(messages);
        fixed (byte* k = publicKey, c = ctx, h = header, p = proof)
            return kaotik_batch_verify_many(k, (nuint)publicKey.Length, m.Ptrs, m.Lens, m.Count, c, (nuint)ctx.Length,
                h, (nuint)header.Length, p, (nuint)proof.Length) == 1;
    }

    /// <summary>Aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez).</summary>
    public static byte[] BatchMerge(ReadOnlySpan<byte> header, IReadOnlyList<byte[]> proofs)
    {
        Buf o = default;
        using var m = new NativeArray(proofs);
        fixed (byte* h = header)
            return One(kaotik_batch_merge(h, (nuint)header.Length, m.Ptrs, m.Lens, m.Count, &o), &o);
    }

    public static bool BatchVerify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> header, ReadOnlySpan<byte> proof, ReadOnlySpan<byte> ctx = default)
    {
        fixed (byte* k = publicKey, m = msg, c = ctx, h = header, p = proof)
            return kaotik_batch_verify(k, (nuint)publicKey.Length, m, (nuint)msg.Length, c, (nuint)ctx.Length, h, (nuint)header.Length, p, (nuint)proof.Length) == 1;
    }

    /// <summary>Argon2id PHC dizesi.</summary>
    public static string HashPassword(string password) => WithUtf8(password, pw =>
    {
        Buf o = default;
        fixed (byte* p = pw) return Encoding.UTF8.GetString(One(kaotik_hash_password(p, (nuint)pw.Length, &o), &o));
    });

    public static bool VerifyPassword(string password, string hash) => WithUtf8(password, pw =>
    {
        var h = Encoding.UTF8.GetBytes(hash);
        fixed (byte* p = pw, ph = h) return kaotik_verify_password(p, (nuint)pw.Length, ph, (nuint)h.Length) == 1;
    });

    /// <summary>Parolalı şifreleme (Argon2id + AES-256-GCM).</summary>
    public static byte[] EncryptWithPassword(ReadOnlySpan<byte> data, string password)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        try
        {
            Buf o = default;
            fixed (byte* d = data, p = pw) return One(kaotik_encrypt_aes(d, (nuint)data.Length, p, (nuint)pw.Length, &o), &o);
        }
        finally { CryptographicClear(pw); }
    }

    public static byte[] DecryptWithPassword(ReadOnlySpan<byte> data, string password)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        try
        {
            Buf o = default;
            fixed (byte* d = data, p = pw) return One(kaotik_decrypt_aes(d, (nuint)data.Length, p, (nuint)pw.Length, &o), &o);
        }
        finally { CryptographicClear(pw); }
    }
}
