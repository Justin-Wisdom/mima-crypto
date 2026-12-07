//! Process-first CT key construction versus subsequent calls at the same site.
//! Constructor-only timing; owned schedule destruction happens after timing.
use std::hint::black_box;
use std::time::Instant;
use sm4::{Sm4CtKey, Sm4Key};

#[inline(never)]
fn measure(key: &Sm4Key) -> u128 {
    let start = Instant::now();
    let expanded = black_box(Sm4CtKey::new(black_box(key)));
    let nanos = start.elapsed().as_nanos();
    drop(expanded);
    nanos
}

fn main() {
    let key = Sm4Key([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    ]);
    // Warm the clock path, not the cryptographic constructor.
    for _ in 0..8 { black_box(Instant::now()); }
    let first = measure(&key);
    let mut warm: Vec<u128> = (0..100).map(|_| measure(&key)).collect();
    warm.sort_unstable();
    println!("first_ns={first},warm_median_ns={},warm_min_ns={}", warm[50], warm[0]);
}
