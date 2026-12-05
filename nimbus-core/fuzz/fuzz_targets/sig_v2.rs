//! Rule v2 on untrusted bytes: key decode and verify_v2 never panic, and no
//! signature edited by the fuzzer verifies unless the bytes equal the original.
#![no_main]
use libfuzzer_sys::fuzz_target;
use nimbus_sig::v2::{verify_v2, HybridKey, HybridSigner};
use std::sync::OnceLock;

const MSG: &[u8] = b"nimbus fuzz v2 message";

fn fixture() -> &'static (HybridKey, Vec<u8>) {
    static F: OnceLock<(HybridKey, Vec<u8>)> = OnceLock::new();
    F.get_or_init(|| {
        let s = HybridSigner::from_seeds([5; 32], [6; 32]);
        (s.public(), s.sign(MSG))
    })
}

fuzz_target!(|data: &[u8]| {
    let (key, valid) = fixture();
    if data.len() >= 32 {
        let ed: [u8; 32] = data[..32].try_into().unwrap();
        let _ = HybridKey::new(ed, &data[32..]);
    }
    let mut sig = valid.clone();
    for (i, b) in data.iter().enumerate() {
        let at = (i * 131 + *b as usize) % sig.len();
        sig[at] ^= b.wrapping_add(1);
    }
    let ok = verify_v2(key, MSG, &sig);
    assert_eq!(ok, sig == *valid, "edited v2 signature verified");
    let _ = verify_v2(key, MSG, data);
});
