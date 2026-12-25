//! Kaotik'in hibrit çekirdeği, işletim sistemi olmayan çipler için (`no_std` + `alloc`).
//!
//! `hybrid`, `stealth`, `hashsig` ve `batchsig` ana kütüphanenin **aynı dosyalarıdır**: çipte şifrelenen bilgisayarda
//! açılır, bilgisayarda imzalanan çipte doğrulanır.
//!
//! Rastgelelik çipe özeldir ve bağlama sırasında istenir: program [`kaotik_random`]'ı tanımlamazsa
//! derleme biter ama bağlama hata verir (zayıf bir varsayılana sessizce düşülmez).
#![no_std]
extern crate alloc;

#[path = "../../src/batchsig.rs"]
pub mod batchsig;
mod crypto;
mod error;
#[path = "../../src/hashsig.rs"]
pub mod hashsig;
#[path = "../../src/hybrid.rs"]
pub mod hybrid;
#[path = "../../src/stealth.rs"]
mod stealth;

#[cfg(feature = "capi")]
mod capi;
/// `include/kaotik.h`'nin çiplerde de bulunan işlevleri.
#[path = "../../src/ffi_core.rs"]
pub mod ffi;

/// Paylaşılan dosyaların ana kütüphanede std'den aldığı adlar.
mod prelude {
    pub use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};
    /// Çipte iş parçacığı yoktur; bu yüzden gizli anahtar türü burada `Sync` değildir.
    pub use core::cell::OnceCell as OnceLock;
    /// Panik geri sarılmaz: `abort` çağrılır.
    pub fn catch<T>(f: impl FnOnce() -> T) -> Option<T> {
        Some(f())
    }
}

pub use crypto::kaotik_random;
pub use error::{Error, Result};
