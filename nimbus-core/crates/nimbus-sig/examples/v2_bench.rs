//! Rule v2 timing vs the 1 ms slot. Run: cargo run --release -p nimbus-sig --example v2_bench
use nimbus_sig::v2::{verify_v2, HybridSigner};
use std::time::Instant;

fn main() {
    let n = 200;
    let signers: Vec<HybridSigner> = (0..n as u8).map(|i| HybridSigner::from_seeds([i; 32], [i ^ 0x5a; 32])).collect();
    let keys: Vec<_> = signers.iter().map(|s| s.public()).collect();
    let msg = [9u8; 48];
    let t = Instant::now();
    let sigs: Vec<_> = signers.iter().map(|s| s.sign(&msg)).collect();
    let sign_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    let t = Instant::now();
    for (k, s) in keys.iter().zip(&sigs) {
        assert!(verify_v2(k, &msg, s));
    }
    let ver_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    println!("v2 sign  {sign_us:.1} us/sig (single core)");
    println!("v2 verify {ver_us:.1} us/sig (single core)");
    println!("votes verifiable in 1 ms on 1 core: {}", (1000.0 / ver_us) as u64);
}
