//! C kitaplığı (`libkaotik_embedded.a`) için öbek ve panik: ikisi de çipin C kütüphanesinden.
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;

extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn abort() -> !;
}

struct CHeap;

/// Gömülü C kütüphanelerinin (newlib, picolibc) `malloc`'ta söz verdiği hizalama.
const MALLOC_ALIGN: usize = 8;

// SAFETY: `malloc` / `free` sözleşmesi; daha büyük hizalama isteği karşılanmaz (NULL).
unsafe impl GlobalAlloc for CHeap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() > MALLOC_ALIGN {
            return core::ptr::null_mut();
        }
        malloc(l.size()).cast()
    }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        free(p.cast());
    }
}

#[global_allocator]
static HEAP: CHeap = CHeap;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: `abort` geri dönmez.
    unsafe { abort() }
}
