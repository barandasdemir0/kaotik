// Ortak değerler (bindings/vectors/interop.txt) ve gidiş-dönüş. Çalıştırma: swift test (bindings/swift içinde)
import Foundation
import Kaotik
import XCTest

final class KaotikTests: XCTestCase {
    func vectors() throws -> [String: Data] {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../vectors/interop.txt")
        var v: [String: Data] = [:]
        for line in try String(contentsOf: url, encoding: .utf8).split(separator: "\n") where !line.hasPrefix("#") {
            let parts = line.split(separator: " ")
            var d = Data()
            var i = parts[1].startIndex
            while i < parts[1].endIndex {
                let j = parts[1].index(i, offsetBy: 2)
                d.append(UInt8(parts[1][i..<j], radix: 16)!)
                i = j
            }
            v[String(parts[0])] = d
        }
        return v
    }

    func testInterop() throws {
        let v = try vectors()
        let msg = v["message"]!, aad = v["aad"]!
        let pw = String(decoding: v["password"]!, as: UTF8.self), hash = String(decoding: v["password_hash"]!, as: UTF8.self)
        XCTAssertEqual(try Kaotik.open(key: v["key"]!, sealed: v["sealed"]!, aad: aad), msg)
        XCTAssertEqual(try Kaotik.openFrom(secretKey: v["kem_secret"]!, sealed: v["sealed_to"]!, aad: aad), msg)
        XCTAssertTrue(Kaotik.verify(publicKey: v["sign_public"]!, message: msg, signature: v["signature"]!, context: aad))
        XCTAssertFalse(Kaotik.verify(publicKey: v["sign_public"]!, message: msg + [0], signature: v["signature"]!, context: aad))
        XCTAssertTrue(Kaotik.slhVerify(publicKey: v["slh_public"]!, message: msg, signature: v["slh_signature"]!, context: aad))
        XCTAssertTrue(Kaotik.verifyPassword(pw, hash: hash))
        XCTAssertFalse(Kaotik.verifyPassword(pw + "x", hash: hash))
        XCTAssertEqual(try Kaotik.decrypt(v["password_file"]!, password: pw), msg)
        XCTAssertTrue(Kaotik.batchVerify(publicKey: v["batch_public"]!, message: v["batch_message"]!, header: v["batch_header"]!, proof: v["batch_proof"]!, context: aad))
        XCTAssertFalse(Kaotik.batchVerify(publicKey: v["batch_public"]!, message: msg, header: v["batch_header"]!, proof: v["batch_proof"]!, context: aad))
        let bm = (0..<3).map { Data("blok 7 islem \($0)".utf8) }
        XCTAssertTrue(Kaotik.batchVerifyMany(publicKey: v["batch_public"]!, messages: bm, header: v["batch_header"]!, context: aad))
        XCTAssertTrue(Kaotik.batchVerifyMany(publicKey: v["batch_public"]!, messages: [bm[0], bm[2]], header: v["batch_header"]!, proof: v["batch_merged"]!, context: aad))
        XCTAssertFalse(Kaotik.batchVerifyMany(publicKey: v["batch_public"]!, messages: [bm[0], bm[1]], header: v["batch_header"]!, proof: v["batch_merged"]!, context: aad))
        XCTAssertThrowsError(try Kaotik.open(key: v["key"]!, sealed: v["sealed"]!)) { XCTAssertEqual(($0 as? KaotikError)?.code, 2) }
    }

    func testRoundTrips() throws {
        let msg = Data("merhaba".utf8), aad = Data("ctx".utf8)
        let key = try Kaotik.generateKey()
        XCTAssertEqual(key.count, 32)
        XCTAssertNotEqual(key, try Kaotik.generateKey())
        XCTAssertEqual(try Kaotik.open(key: key, sealed: try Kaotik.seal(key: key, message: msg, aad: aad), aad: aad), msg)
        XCTAssertEqual(try Kaotik.open(key: key, sealed: try Kaotik.seal(key: key, message: Data())), Data())
        XCTAssertThrowsError(try Kaotik.seal(key: Data("short".utf8), message: msg)) { XCTAssertEqual(($0 as? KaotikError)?.code, 1) }
        let kem = try Kaotik.kemKeypair()
        XCTAssertEqual(try Kaotik.openFrom(secretKey: kem.secret, sealed: try Kaotik.sealTo(publicKey: kem.publicKey, message: msg, aad: aad), aad: aad), msg)
        let sig = try Kaotik.signKeypair()
        XCTAssertTrue(Kaotik.verify(publicKey: sig.publicKey, message: msg, signature: try Kaotik.sign(secretKey: sig.secret, message: msg, context: aad), context: aad))
        let batch = [msg, Data(), Data([0x61, 0, 0x62]), aad]
        let b = try Kaotik.batchSign(secretKey: sig.secret, messages: batch, context: aad)
        XCTAssertEqual(b.header.count, 4728)
        XCTAssertEqual(b.proofs.count, 4)
        for (i, m) in batch.enumerated() {
            XCTAssertTrue(Kaotik.batchVerify(publicKey: sig.publicKey, message: m, header: b.header, proof: b.proofs[i], context: aad))
        }
        XCTAssertFalse(Kaotik.batchVerify(publicKey: sig.publicKey, message: batch[0], header: b.header, proof: b.proofs[1], context: aad))
        let merged = try Kaotik.batchMerge(header: b.header, proofs: [b.proofs[1], b.proofs[3]])
        XCTAssertLessThan(merged.count, b.proofs[1].count + b.proofs[3].count)
        XCTAssertTrue(Kaotik.batchVerifyMany(publicKey: sig.publicKey, messages: [batch[1], batch[3]], header: b.header, proof: merged, context: aad))
        XCTAssertTrue(Kaotik.batchVerifyMany(publicKey: sig.publicKey, messages: batch, header: b.header, context: aad))
        XCTAssertFalse(Kaotik.batchVerifyMany(publicKey: sig.publicKey, messages: Array(batch.prefix(3)), header: b.header, context: aad))
        XCTAssertThrowsError(try Kaotik.batchMerge(header: b.header, proofs: [b.proofs[1].dropLast()])) { XCTAssertEqual(($0 as? KaotikError)?.code, 1) }
        XCTAssertThrowsError(try Kaotik.batchSign(secretKey: sig.secret, messages: [])) { XCTAssertEqual(($0 as? KaotikError)?.code, 1) }
        let h = try Kaotik.hashPassword("çok gizli")
        XCTAssertTrue(Kaotik.verifyPassword("çok gizli", hash: h))
        XCTAssertFalse(Kaotik.verifyPassword("cok gizli", hash: h))
        XCTAssertEqual(try Kaotik.decrypt(try Kaotik.encrypt(msg, password: "kX9#vL2qT!m8Rz4$wP7n"), password: "kX9#vL2qT!m8Rz4$wP7n"), msg)
    }
}
