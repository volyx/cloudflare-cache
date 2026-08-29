//! A counting global allocator, so we can measure what a cache entry *really*
//! costs: `mem::size_of` only tells you about the inline part of the struct.
//! The article's "1.1 KB of allocations per entry" number is this measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

static LIVE_BYTES: AtomicI64 = AtomicI64::new(0);
static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

pub struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE_BYTES.fetch_add(l.size() as i64, Relaxed);
        ALLOC_COUNT.fetch_add(1, Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE_BYTES.fetch_sub(l.size() as i64, Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        LIVE_BYTES.fetch_add(new_size as i64 - l.size() as i64, Relaxed);
        ALLOC_COUNT.fetch_add(1, Relaxed);
        System.realloc(p, l, new_size)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        LIVE_BYTES.fetch_add(l.size() as i64, Relaxed);
        ALLOC_COUNT.fetch_add(1, Relaxed);
        System.alloc_zeroed(l)
    }
}

#[derive(Copy, Clone)]
pub struct Snapshot {
    live: i64,
    count: u64,
}

pub fn snapshot() -> Snapshot {
    Snapshot { live: LIVE_BYTES.load(Relaxed), count: ALLOC_COUNT.load(Relaxed) }
}

/// (live heap bytes retained, number of allocation calls) since `start`.
pub fn since(start: Snapshot) -> (i64, u64) {
    let now = snapshot();
    (now.live - start.live, now.count - start.count)
}
