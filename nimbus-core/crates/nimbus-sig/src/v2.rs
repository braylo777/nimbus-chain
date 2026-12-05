//! Rule v2: hybrid Ed25519 (ZIP-215) + ML-DSA-44 (FIPS 204).
//!
//! A v2 signature is valid only when BOTH halves pass, so it holds if one
//! scheme breaks. Both halves sign the same domain-separated message.
//! v1 (`crate::verify`) is unchanged; callers pick the rule by height (H2).
//! Design: $BRAY ADMIN/10-build/2026-12-04 nimbus-chain pqc-hybrid-sig note v1.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature as PqSig, VerifyingKey};

use crate::CheckedKey;

/// Domain tag. Ed25519 signs `SHA-384(DOMAIN ‖ msg)` (48 bytes, so v2 Ed halves batch with v1 items);
/// ML-DSA-44 signs `msg` with `DOMAIN` as its context.
pub const DOMAIN: &[u8] = b"nimbus-sig/v2";
pub const ED_SIG_LEN: usize = 64;
pub const PQ_SIG_LEN: usize = 2420;
pub const PQ_KEY_LEN: usize = 1312;
/// Wire size of a v2 signature: Ed25519 ‖ ML-DSA-44.
pub const SIG_LEN: usize = ED_SIG_LEN + PQ_SIG_LEN;
/// Version byte carried by each signed object.
pub const SIG_VERSION_V1: u8 = 1;
pub const SIG_VERSION_V2: u8 = 2;

/// Hybrid public key: checked Ed25519 key + ML-DSA-44 key.
#[derive(Clone)]
pub struct HybridKey {
    pub ed: CheckedKey,
    pq: VerifyingKey<MlDsa44>,
}

impl core::fmt::Debug for HybridKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridKey").field("ed", &self.ed).finish_non_exhaustive()
    }
}

impl HybridKey {
    /// `ed` must pass the v1 key check; `pq` must be 1,312 bytes.
    pub fn new(ed: [u8; 32], pq: &[u8]) -> Option<HybridKey> {
        let ed = CheckedKey::new(ed)?;
        let enc = EncodedVerifyingKey::<MlDsa44>::try_from(pq).ok()?;
        Some(HybridKey { ed, pq: VerifyingKey::decode(&enc) })
    }

    /// Inverse of `to_bytes` (exactly 32 + 1,312 bytes).
    pub fn from_bytes(b: &[u8]) -> Option<HybridKey> {
        if b.len() != 32 + PQ_KEY_LEN {
            return None;
        }
        HybridKey::new(b[..32].try_into().ok()?, &b[32..])
    }

    /// The 1,312-byte ML-DSA-44 key.
    pub fn pq_bytes(&self) -> Vec<u8> {
        self.pq.encode().to_vec()
    }

    /// 32-byte Ed25519 key ‖ 1,312-byte ML-DSA-44 key.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.ed.as_bytes().to_vec();
        out.extend_from_slice(&self.pq.encode());
        out
    }
}

/// The 48-byte message the Ed25519 half signs: SHA-384(DOMAIN ‖ msg).
pub fn ed_digest(msg: &[u8]) -> [u8; 48] {
    use sha2::{Digest, Sha384};
    let mut h = Sha384::new();
    h.update(DOMAIN);
    h.update(msg);
    h.finalize().into()
}

fn ed_msg(msg: &[u8]) -> [u8; 48] {
    ed_digest(msg)
}

/// The ML-DSA-44 half alone (callers that batch the Ed25519 half as an `Item`).
pub fn verify_pq_half(key: &HybridKey, msg: &[u8], pq_sig: &[u8]) -> bool {
    let Ok(enc) = EncodedSignature::<MlDsa44>::try_from(pq_sig) else {
        return false;
    };
    match PqSig::<MlDsa44>::decode(&enc) {
        Some(s) => key.pq.verify_with_context(msg, DOMAIN, &s),
        None => false,
    }
}

/// Single v2 verification. Ed25519 first (cheap), then ML-DSA-44.
pub fn verify_v2(key: &HybridKey, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let (ed, pq) = sig.split_at(ED_SIG_LEN);
    let ed: [u8; 64] = ed.try_into().expect("len checked");
    crate::verify(&key.ed, &ed_msg(msg), &ed) && verify_pq_half(key, msg, pq)
}

/// Rule by height: v1 only before `h2`, v2 only at `h2` and after (no downgrade).
pub fn verify_at(height: u64, h2: u64, version: u8, v1_key: &CheckedKey, v2_key: Option<&HybridKey>, msg: &[u8], sig: &[u8]) -> bool {
    match (height >= h2, version) {
        (false, SIG_VERSION_V1) => sig
            .try_into()
            .map(|s: [u8; 64]| crate::verify(v1_key, msg, &s))
            .unwrap_or(false),
        (true, SIG_VERSION_V2) => v2_key.is_some_and(|k| verify_v2(k, msg, sig)),
        _ => false,
    }
}

/// Hybrid signer. Deterministic: same key + message gives the same bytes,
/// so checkpoints stay a pure function of the journal.
pub struct HybridSigner {
    ed: ed25519_dalek::SigningKey,
    pq: ml_dsa::SigningKey<MlDsa44>,
}

impl HybridSigner {
    /// Both secrets come from caller-held 32-byte seeds.
    pub fn from_seeds(ed_seed: [u8; 32], pq_seed: [u8; 32]) -> HybridSigner {
        HybridSigner {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
            pq: ml_dsa::SigningKey::<MlDsa44>::from_seed(&pq_seed.into()),
        }
    }

    pub fn public(&self) -> HybridKey {
        HybridKey::new(self.ed.verifying_key().to_bytes(), &self.pq.expanded_key().verifying_key().encode())
            .expect("own key is valid")
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let mut out = self.ed.sign(&ed_msg(msg)).to_bytes().to_vec();
        let pq = self.pq.expanded_key().sign_deterministic(msg, DOMAIN).expect("ctx ≤ 255 bytes");
        out.extend_from_slice(&pq.encode());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(n: u8) -> HybridSigner {
        HybridSigner::from_seeds([n; 32], [n.wrapping_add(100); 32])
    }

    const MSG: [u8; 48] = [7; 48];

    #[test]
    fn sizes() {
        let s = signer(1);
        assert_eq!(s.sign(&MSG).len(), SIG_LEN);
        assert_eq!(s.public().to_bytes().len(), 32 + PQ_KEY_LEN);
    }

    #[test]
    fn valid_passes_and_is_deterministic() {
        let s = signer(1);
        let sig = s.sign(&MSG);
        assert!(verify_v2(&s.public(), &MSG, &sig));
        assert_eq!(sig, s.sign(&MSG));
    }

    #[test]
    fn bad_ed_half_fails() {
        let s = signer(1);
        let mut sig = s.sign(&MSG);
        sig[3] ^= 1;
        assert!(!verify_v2(&s.public(), &MSG, &sig));
    }

    #[test]
    fn bad_pq_half_fails() {
        let s = signer(1);
        let mut sig = s.sign(&MSG);
        sig[ED_SIG_LEN + 10] ^= 1;
        assert!(!verify_v2(&s.public(), &MSG, &sig));
    }

    #[test]
    fn swapped_halves_fail() {
        let (a, b) = (signer(1), signer(2));
        let (sa, sb) = (a.sign(&MSG), b.sign(&MSG));
        let mixed = [&sa[..ED_SIG_LEN], &sb[ED_SIG_LEN..]].concat();
        assert!(!verify_v2(&a.public(), &MSG, &mixed));
    }

    #[test]
    fn wrong_message_and_length_fail() {
        let s = signer(1);
        let sig = s.sign(&MSG);
        assert!(!verify_v2(&s.public(), &[8; 48], &sig));
        assert!(!verify_v2(&s.public(), &MSG, &sig[..SIG_LEN - 1]));
    }

    #[test]
    fn v1_signature_cannot_pass_as_v2_half() {
        // An Ed25519 sig over the raw message (v1) must not satisfy the v2 Ed half.
        use ed25519_dalek::Signer;
        let s = signer(1);
        let v1 = s.ed.sign(&MSG).to_bytes();
        let mut sig = s.sign(&MSG);
        sig[..64].copy_from_slice(&v1);
        assert!(!verify_v2(&s.public(), &MSG, &sig));
    }

    #[test]
    fn height_rule_blocks_downgrade_and_early_v2() {
        use ed25519_dalek::Signer;
        let s = signer(1);
        let k1 = s.public().ed;
        let v1 = s.ed.sign(&MSG).to_bytes();
        let v2 = s.sign(&MSG);
        let k2 = s.public();
        let h2 = 100;
        assert!(verify_at(99, h2, SIG_VERSION_V1, &k1, None, &MSG, &v1));
        assert!(!verify_at(100, h2, SIG_VERSION_V1, &k1, Some(&k2), &MSG, &v1));
        assert!(verify_at(100, h2, SIG_VERSION_V2, &k1, Some(&k2), &MSG, &v2));
        assert!(!verify_at(99, h2, SIG_VERSION_V2, &k1, Some(&k2), &MSG, &v2));
    }
}
