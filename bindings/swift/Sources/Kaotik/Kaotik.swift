// Kaotik'in Swift arayüzü. Hatalar `KaotikError` olarak atılır; doğrulama işlevleri Bool döner.
import CKaotik
import Foundation

/// code: 1 geçersiz argüman, 2 şifre çözme / doğrulama hatası, 3 iç hata.
public struct KaotikError: Error, Equatable, CustomStringConvertible {
    public let code: Int32
    public var description: String {
        switch code {
        case 1: return "invalid argument"
        case 2: return "crypto/authentication failure"
        default: return "internal error"
        }
    }
}

public enum Kaotik {
    typealias Op3 = (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<KaotikBuf>?) -> Int32
    typealias Op4 = (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> Int32

    /// Tamponu kopyalar ve kitaplığa geri verir (içeriği orada sıfırlanır).
    static func take(_ b: inout KaotikBuf) -> Data {
        defer { kaotik_buf_free(&b) }
        guard let p = b.ptr, b.len > 0 else { return Data() }
        return Data(bytes: p, count: b.len)
    }

    static func one(_ rc: Int32, _ b: inout KaotikBuf) throws -> Data {
        guard rc == 0 else { kaotik_buf_free(&b); throw KaotikError(code: rc) }
        return take(&b)
    }

    static func pair(_ f: (UnsafeMutablePointer<KaotikBuf>?, UnsafeMutablePointer<KaotikBuf>?) -> Int32) throws -> (secret: Data, publicKey: Data) {
        var s = KaotikBuf(), p = KaotikBuf()
        let rc = f(&s, &p)
        guard rc == 0 else { kaotik_buf_free(&s); kaotik_buf_free(&p); throw KaotikError(code: rc) }
        let secret = take(&s)
        return (secret, take(&p))
    }

    static func bytes<R>(_ d: Data, _ body: (UnsafePointer<UInt8>?, Int) throws -> R) rethrows -> R {
        try d.withUnsafeBytes { try body($0.bindMemory(to: UInt8.self).baseAddress, d.count) }
    }

    static func call(_ f: Op3, _ a: Data, _ b: Data, _ c: Data) throws -> Data {
        var o = KaotikBuf()
        let rc = bytes(a) { pa, la in bytes(b) { pb, lb in bytes(c) { pc, lc in f(pa, la, pb, lb, pc, lc, &o) } } }
        return try one(rc, &o)
    }

    static func check(_ f: Op4, _ a: Data, _ b: Data, _ c: Data, _ d: Data) -> Bool {
        bytes(a) { pa, la in bytes(b) { pb, lb in bytes(c) { pc, lc in bytes(d) { pd, ld in f(pa, la, pb, lb, pc, lc, pd, ld) } } } } == 1
    }

    /// 32 baytlık rastgele anahtar.
    public static func generateKey() throws -> Data {
        var o = KaotikBuf()
        return try one(kaotik_generate_key(&o), &o)
    }

    /// XChaCha20-Poly1305. aad şifrelenmez ama doğrulanır; açarken aynısı verilmeli.
    public static func seal(key: Data, message: Data, aad: Data = Data()) throws -> Data { try call(kaotik_seal, key, message, aad) }
    public static func open(key: Data, sealed: Data, aad: Data = Data()) throws -> Data { try call(kaotik_open, key, sealed, aad) }

    /// X25519 + ML-KEM-1024 anahtar çifti.
    public static func kemKeypair() throws -> (secret: Data, publicKey: Data) { try pair(kaotik_kem_keypair) }
    public static func sealTo(publicKey: Data, message: Data, aad: Data = Data()) throws -> Data { try call(kaotik_seal_to, publicKey, message, aad) }
    public static func openFrom(secretKey: Data, sealed: Data, aad: Data = Data()) throws -> Data { try call(kaotik_open_from, secretKey, sealed, aad) }

    /// Ed25519 + ML-DSA-87 anahtar çifti.
    public static func signKeypair() throws -> (secret: Data, publicKey: Data) { try pair(kaotik_sign_keypair) }
    public static func sign(secretKey: Data, message: Data, context: Data = Data()) throws -> Data { try call(kaotik_sign, secretKey, message, context) }
    public static func verify(publicKey: Data, message: Data, signature: Data, context: Data = Data()) -> Bool {
        check(kaotik_verify, publicKey, message, context, signature)
    }

    /// SLH-DSA (yalnızca özet işlevine dayanır; imzalama yavaştır).
    public static func slhKeypair() throws -> (secret: Data, publicKey: Data) { try pair(kaotik_slh_keypair) }
    public static func slhSign(secretKey: Data, message: Data, context: Data = Data()) throws -> Data { try call(kaotik_slh_sign, secretKey, message, context) }
    public static func slhVerify(publicKey: Data, message: Data, signature: Data, context: Data = Data()) -> Bool {
        check(kaotik_slh_verify, publicKey, message, context, signature)
    }

    /// Toplu imza: mesajlar tek hibrit imzayla imzalanır. `header` bütün toplu işte ortaktır,
    /// `proofs[i]` i. mesajın kanıtıdır.
    public static func batchSign(secretKey: Data, messages: [Data], context: Data = Data()) throws -> (header: Data, proofs: [Data]) {
        var h = KaotikBuf(), p = KaotikBuf()
        let rc: Int32 = withArray(messages) { pp, ll, n in
            bytes(secretKey) { k, kl in bytes(context) { c, cl in kaotik_batch_sign(k, kl, pp, ll, n, c, cl, &h, &p) } }
        }
        guard rc == 0 else { kaotik_buf_free(&h); kaotik_buf_free(&p); throw KaotikError(code: rc) }
        let header = take(&h)
        var blob = take(&p)[...]
        var proofs: [Data] = []
        while blob.count >= 4 {
            let k = blob.prefix(4).reduce(0) { $0 << 8 | Int($1) }
            proofs.append(Data(blob.dropFirst(4).prefix(k)))
            blob = blob.dropFirst(4 + k)
        }
        return (header, proofs)
    }

    public static func batchVerify(publicKey: Data, message: Data, header: Data, proof: Data, context: Data = Data()) -> Bool {
        bytes(publicKey) { k, kl in
            bytes(message) { m, ml in
                bytes(context) { c, cl in
                    bytes(header) { hh, hl in bytes(proof) { pp, pl in kaotik_batch_verify(k, kl, m, ml, c, cl, hh, hl, pp, pl) } }
                }
            }
        } == 1
    }

    /// C'nin (gösterici, uzunluk) dizileri: bayt dizileri yan yana, `body` süresince geçerli.
    static func withArray<R>(_ items: [Data], _ body: (UnsafePointer<UnsafePointer<UInt8>?>?, UnsafePointer<Int>?, Int) -> R) -> R {
        let all = items.reduce(Data(), +)
        return bytes(all) { base, _ in
            var at = 0
            let ptrs: [UnsafePointer<UInt8>?] = items.map { m in
                defer { at += m.count }
                return m.isEmpty ? nil : base.map { $0 + at }
            }
            let lens = items.map(\.count)
            return ptrs.withUnsafeBufferPointer { pp in lens.withUnsafeBufferPointer { ll in body(pp.baseAddress, ll.baseAddress, items.count) } }
        }
    }

    /// Birkaç mesajı birleşik kanıtla; `proof` boşsa toplu işin bütün mesajlarını (imza sırasıyla) kanıtsız doğrular.
    public static func batchVerifyMany(publicKey: Data, messages: [Data], header: Data, proof: Data = Data(), context: Data = Data()) -> Bool {
        withArray(messages) { mp, ml, n in
            bytes(publicKey) { k, kl in
                bytes(context) { c, cl in
                    bytes(header) { hh, hl in bytes(proof) { pp, pl in kaotik_batch_verify_many(k, kl, mp, ml, n, c, cl, hh, hl, pp, pl) } }
                }
            }
        } == 1
    }

    /// Aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez).
    public static func batchMerge(header: Data, proofs: [Data]) throws -> Data {
        var o = KaotikBuf()
        let rc: Int32 = withArray(proofs) { pp, pl, n in bytes(header) { hh, hl in kaotik_batch_merge(hh, hl, pp, pl, n, &o) } }
        return try one(rc, &o)
    }

    /// Argon2id PHC dizesi.
    public static func hashPassword(_ password: String) throws -> String {
        var o = KaotikBuf()
        let rc = bytes(Data(password.utf8)) { p, l in kaotik_hash_password(p, l, &o) }
        return String(decoding: try one(rc, &o), as: UTF8.self)
    }

    public static func verifyPassword(_ password: String, hash: String) -> Bool {
        bytes(Data(password.utf8)) { p, l in bytes(Data(hash.utf8)) { h, hl in kaotik_verify_password(p, l, h, hl) } } == 1
    }

    /// Parolalı şifreleme (Argon2id + AES-256-GCM).
    public static func encrypt(_ data: Data, password: String) throws -> Data {
        var o = KaotikBuf()
        let rc = bytes(data) { d, dl in bytes(Data(password.utf8)) { p, pl in kaotik_encrypt_aes(d, dl, p, pl, &o) } }
        return try one(rc, &o)
    }

    public static func decrypt(_ data: Data, password: String) throws -> Data {
        var o = KaotikBuf()
        let rc = bytes(data) { d, dl in bytes(Data(password.utf8)) { p, pl in kaotik_decrypt_aes(d, dl, p, pl, &o) } }
        return try one(rc, &o)
    }
}
