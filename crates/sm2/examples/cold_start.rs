//! Run in a fresh process to separate lazy base-table initialization from steady state.
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let mut bytes = [0u8; 32];
    bytes[31] = 1;
    let sk = sm2::PrivateKey(bytes);
    let start = Instant::now();
    let first = sm2::pubkey_of(black_box(&sk));
    let cold_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    for _ in 0..100 {
        let pk = sm2::pubkey_of(black_box(&sk));
        assert_eq!(pk.0, first.0);
        black_box(pk);
    }
    let warm_ns = start.elapsed().as_nanos() / 100;
    println!("first_pubkey_ns={cold_ns} warm_pubkey_ns={warm_ns} public_table_bytes={}", sm2::BASE_PRECOMPUTATION_BYTES);
}
