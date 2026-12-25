// swift-tools-version:5.9
// Kaotik Swift bağlaması (iOS, macOS, Linux): C kitaplığını doğrudan çağırır, ek paket yok.
// Kitaplık: cargo build --release --features ffi --lib (iOS için --target aarch64-apple-ios).
// Bağlanacak klasör KAOTIK_LIB_DIR ile verilir; yoksa ../../target/release.
import Foundation
import PackageDescription

let libDir = ProcessInfo.processInfo.environment["KAOTIK_LIB_DIR"]
    ?? URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../target/release").standardized.path

let package = Package(
    name: "Kaotik",
    products: [.library(name: "Kaotik", targets: ["Kaotik"])],
    targets: [
        .systemLibrary(name: "CKaotik", path: "Sources/CKaotik"),
        .target(
            name: "Kaotik",
            dependencies: ["CKaotik"],
            linkerSettings: [.unsafeFlags(["-L", libDir])]
        ),
        .testTarget(name: "KaotikTests", dependencies: ["Kaotik"]),
    ]
)
