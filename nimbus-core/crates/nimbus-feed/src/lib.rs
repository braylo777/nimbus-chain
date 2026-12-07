//! Price/slot attestations signed by a k-of-m feed quorum.
//!
//! Body (28 bytes): market ‖ price ‖ slot ‖ time_ms, signed as H(0x0A ‖ body) by feed keys. A verifier accepts
//! an attestation only if ≥ k distinct known feed keys signed it, it is fresh (`now − time_ms ≤ max_age_ms`, and
//! not from the future beyond `max_skew_ms`), and its slot does not go backwards (`FeedTracker`).
//! Wire: body (28) ‖ count (1) ‖ count × (signer index u16 ‖ signature 64).
//! Rule v2 (hybrid Ed25519 + ML-DSA-44, from slot H2): body ‖ (count | 0x80) ‖ count × (index ‖ Ed25519 signature 64
//! ‖ ML-DSA-44 signature 2,420); the Ed25519 half signs `nimbus_sig::v2::ed_digest(digest)`. v1 bytes are unchanged;
//! a v1-only decoder refuses v2 bytes (`TooManySigners`).
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use nimbus_hash::{hash_tagged, Hash};
use nimbus_sig::{CheckedKey, Item};

pub const FEED_TAG: u8 = 0x0A;
pub const BODY_LEN: usize = 28;
pub const MAX_SIGNERS: usize = 64;
/// Count-byte flag marking a v2 (hybrid) attestation.
pub const V2_FLAG: u8 = 0x80;
const V2_REC: usize = 2 + 64 + nimbus_sig::v2::PQ_SIG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub market: u32,
    pub price: u64,
    pub slot: u64,
    pub time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub obs: Observation,
    pub sigs: Vec<(u16, [u8; 64])>,
    /// Rule v2: `pq[k]` is the ML-DSA-44 half of `sigs[k]`. Empty = v1.
    pub pq: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedError {
    Length,
    TooManySigners,
    ZeroPrice,
    UnknownSigner(u16),
    DuplicateSigner(u16),
    Quorum {
        have: usize,
        need: usize,
    },
    BadSignature,
    Stale {
        age_ms: u64,
        max_ms: u64,
    },
    FromFuture {
        ahead_ms: u64,
    },
    SlotRegressed {
        slot: u64,
        last: u64,
    },
    WrongMarket {
        expected: u32,
        got: u32,
    },
    /// Two different quorum-signed observations for the same market and slot (evidence of feed misbehaviour).
    Conflict {
        slot: u64,
    },
    /// A small-order feed key: anyone can produce signatures that verify under it.
    WeakKey(u16),
    Threshold,
    /// Wrong signature version for the observation's slot: v1 before H2, v2 from H2 (no downgrade).
    SigVersion,
}

impl Observation {
    pub fn encode(&self) -> [u8; BODY_LEN] {
        let mut b = [0u8; BODY_LEN];
        b[0..4].copy_from_slice(&self.market.to_be_bytes());
        b[4..12].copy_from_slice(&self.price.to_be_bytes());
        b[12..20].copy_from_slice(&self.slot.to_be_bytes());
        b[20..28].copy_from_slice(&self.time_ms.to_be_bytes());
        b
    }
    pub fn digest(&self) -> Hash {
        hash_tagged(FEED_TAG, &[&self.encode()])
    }
}

impl Attestation {
    /// Sign `obs` with the feed keys at `indices` (feed operator side).
    pub fn sign(obs: Observation, keys: &[SigningKey], indices: &[usize]) -> Attestation {
        let d = obs.digest();
        Attestation {
            obs,
            sigs: indices
                .iter()
                .map(|&i| (i as u16, keys[i].sign(&d).to_bytes()))
                .collect(),
            pq: Vec::new(),
        }
    }

    /// Rule v2: sign with the hybrid feed signers at `indices`.
    pub fn sign_v2(
        obs: Observation,
        keys: &[nimbus_sig::v2::HybridSigner],
        indices: &[usize],
    ) -> Attestation {
        let d = obs.digest();
        let mut a = Attestation {
            obs,
            sigs: Vec::new(),
            pq: Vec::new(),
        };
        for &i in indices {
            let mut full = keys[i].sign(&d);
            let pq = full.split_off(nimbus_sig::v2::ED_SIG_LEN);
            a.sigs.push((i as u16, full.try_into().expect("64")));
            a.pq.push(pq);
        }
        a
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let v2 = !self.pq.is_empty();
        let mut v = self.obs.encode().to_vec();
        v.push(self.sigs.len() as u8 | if v2 { V2_FLAG } else { 0 });
        for (k, (i, s)) in self.sigs.iter().enumerate() {
            v.extend_from_slice(&i.to_be_bytes());
            v.extend_from_slice(s);
            if v2 {
                v.extend_from_slice(&self.pq[k]);
            }
        }
        v
    }

    /// Parse untrusted bytes; never panics.
    pub fn from_bytes(b: &[u8]) -> Result<Attestation, FeedError> {
        if b.len() < BODY_LEN + 1 {
            return Err(FeedError::Length);
        }
        let v2 = b[BODY_LEN] & V2_FLAG != 0;
        let n = (b[BODY_LEN] & !V2_FLAG) as usize;
        if n > MAX_SIGNERS {
            return Err(FeedError::TooManySigners);
        }
        let rec = if v2 { V2_REC } else { 66 };
        if b.len() != BODY_LEN + 1 + n * rec {
            return Err(FeedError::Length);
        }
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().expect("4"));
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().expect("8"));
        let obs = Observation {
            market: u32_at(0),
            price: u64_at(4),
            slot: u64_at(12),
            time_ms: u64_at(20),
        };
        if obs.price == 0 {
            return Err(FeedError::ZeroPrice);
        }
        let mut a = Attestation {
            obs,
            sigs: Vec::with_capacity(n),
            pq: Vec::new(),
        };
        for k in 0..n {
            let o = BODY_LEN + 1 + k * rec;
            a.sigs.push((
                u16::from_be_bytes([b[o], b[o + 1]]),
                b[o + 2..o + 66].try_into().expect("64"),
            ));
            if v2 {
                a.pq.push(b[o + 66..o + rec].to_vec());
            }
        }
        if v2 && n == 0 {
            return Err(FeedError::Length);
        }
        Ok(a)
    }
}

/// The feed keys a signer trusts, the quorum, and the freshness window. Keys are `CheckedKey`s, so a weak key cannot
/// be part of a set.
#[derive(Clone, Debug)]
pub struct FeedSet {
    pub keys: Vec<CheckedKey>,
    pub threshold: usize,
    pub max_age_ms: u64,
    pub max_skew_ms: u64,
    /// Rule v2: each feed key's hybrid key and the activation slot H2.
    pq: Option<(Vec<nimbus_sig::v2::HybridKey>, u64)>,
}

impl FeedSet {
    /// Validated constructor: 1 ≤ threshold ≤ keys, no weak keys, at most `MAX_SIGNERS` keys.
    pub fn new(
        keys: Vec<VerifyingKey>,
        threshold: usize,
        max_age_ms: u64,
        max_skew_ms: u64,
    ) -> Result<FeedSet, FeedError> {
        if keys.len() > MAX_SIGNERS {
            return Err(FeedError::TooManySigners);
        }
        if threshold == 0 || threshold > keys.len() {
            return Err(FeedError::Threshold);
        }
        let keys = keys
            .iter()
            .enumerate()
            .map(|(i, k)| CheckedKey::new(k.to_bytes()).ok_or(FeedError::WeakKey(i as u16)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(FeedSet {
            keys,
            threshold,
            max_age_ms,
            max_skew_ms,
            pq: None,
        })
    }

    /// Rule v2 from observation slot `h2`: `pq_keys[i]` is feed key i's ML-DSA-44 key (1,312 B).
    pub fn with_pq(mut self, pq_keys: &[Vec<u8>], h2: u64) -> Result<FeedSet, FeedError> {
        if pq_keys.len() != self.keys.len() {
            return Err(FeedError::Threshold);
        }
        let hybrid = self
            .keys
            .iter()
            .zip(pq_keys)
            .enumerate()
            .map(|(i, (ed, pq))| {
                let mut b = ed.as_bytes().to_vec();
                b.extend_from_slice(pq);
                nimbus_sig::v2::HybridKey::from_bytes(&b).ok_or(FeedError::WeakKey(i as u16))
            })
            .collect::<Result<_, _>>()?;
        self.pq = Some((hybrid, h2));
        Ok(self)
    }

    pub fn verify(&self, a: &Attestation, now_ms: u64) -> Result<(), FeedError> {
        if a.obs.price == 0 {
            return Err(FeedError::ZeroPrice);
        }
        if a.obs.time_ms > now_ms + self.max_skew_ms {
            return Err(FeedError::FromFuture {
                ahead_ms: a.obs.time_ms - now_ms,
            });
        }
        let age = now_ms.saturating_sub(a.obs.time_ms);
        if age > self.max_age_ms {
            return Err(FeedError::Stale {
                age_ms: age,
                max_ms: self.max_age_ms,
            });
        }
        if a.sigs.len() < self.threshold {
            return Err(FeedError::Quorum {
                have: a.sigs.len(),
                need: self.threshold,
            });
        }
        let d = a.obs.digest();
        let v2 = self.pq.as_ref().filter(|(_, h2)| a.obs.slot >= *h2).map(|(k, _)| k);
        let msg = match v2 {
            Some(_) if a.pq.len() == a.sigs.len() => nimbus_sig::v2::ed_digest(&d),
            None if a.pq.is_empty() => d,
            _ => return Err(FeedError::SigVersion),
        };
        let mut seen = vec![false; self.keys.len()];
        let mut items = Vec::with_capacity(a.sigs.len());
        for (n, (i, s)) in a.sigs.iter().enumerate() {
            let k = self
                .keys
                .get(*i as usize)
                .ok_or(FeedError::UnknownSigner(*i))?;
            if std::mem::replace(&mut seen[*i as usize], true) {
                return Err(FeedError::DuplicateSigner(*i));
            }
            if let Some(hk) = v2 {
                if !nimbus_sig::v2::verify_pq_half(&hk[*i as usize], &d, &a.pq[n]) {
                    return Err(FeedError::BadSignature);
                }
            }
            items.push(Item {
                key: *k,
                msg,
                sig: *s,
            });
        }
        // One ZIP-215 batch: accepts exactly when every signature would verify singly.
        if nimbus_sig::verify_batch(&items) {
            Ok(())
        } else {
            Err(FeedError::BadSignature)
        }
    }
}

/// Per-market monotonic slot tracking: an attestation older (in slots) than one already accepted is refused, so a
/// client cannot swap in an older, more convenient price; a *different* observation for an already-accepted slot is
/// refused too (re-presenting the identical one is harmless and accepted).
#[derive(Clone, Debug, Default)]
pub struct FeedTracker {
    last: std::collections::BTreeMap<u32, Observation>,
}

impl FeedTracker {
    /// Restore from persisted observations (so monotonicity survives a restart).
    pub fn restore(obs: impl IntoIterator<Item = Observation>) -> FeedTracker {
        FeedTracker {
            last: obs.into_iter().map(|o| (o.market, o)).collect(),
        }
    }

    /// Latest accepted observation per market.
    pub fn latest(&self, market: u32) -> Option<Observation> {
        self.last.get(&market).copied()
    }

    pub fn all(&self) -> impl Iterator<Item = &Observation> {
        self.last.values()
    }

    pub fn accept(
        &mut self,
        set: &FeedSet,
        a: &Attestation,
        market: u32,
        now_ms: u64,
    ) -> Result<Observation, FeedError> {
        if a.obs.market != market {
            return Err(FeedError::WrongMarket {
                expected: market,
                got: a.obs.market,
            });
        }
        set.verify(a, now_ms)?;
        if let Some(prev) = self.last.get(&market) {
            if a.obs.slot < prev.slot {
                return Err(FeedError::SlotRegressed {
                    slot: a.obs.slot,
                    last: prev.slot,
                });
            }
            if a.obs.slot == prev.slot && a.obs != *prev {
                return Err(FeedError::Conflict { slot: a.obs.slot });
            }
        }
        self.last.insert(market, a.obs);
        Ok(a.obs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::{rngs::StdRng, SeedableRng};

    fn setup() -> (Vec<SigningKey>, FeedSet) {
        let mut r = StdRng::seed_from_u64(5);
        let keys: Vec<SigningKey> = (0..5).map(|_| SigningKey::generate(&mut r)).collect();
        let set = FeedSet::new(
            keys.iter().map(|k| k.verifying_key()).collect(),
            3,
            500,
            100,
        )
        .unwrap();
        (keys, set)
    }
    fn obs(slot: u64, t: u64) -> Observation {
        Observation {
            market: 1,
            price: 1000,
            slot,
            time_ms: t,
        }
    }

    #[test]
    fn quorum_freshness_and_monotonicity() {
        let (k, set) = setup();
        let mut tr = FeedTracker::default();
        let a = Attestation::sign(obs(10, 1_000), &k, &[0, 2, 4]);
        let back = Attestation::from_bytes(&a.to_bytes()).unwrap();
        assert_eq!(back, a);
        assert!(tr.accept(&set, &back, 1, 1_200).is_ok());
        assert!(matches!(
            set.verify(&Attestation::sign(obs(10, 1_000), &k, &[0, 1]), 1_200),
            Err(FeedError::Quorum { .. })
        ));
        assert!(matches!(
            set.verify(&a, 1_600),
            Err(FeedError::Stale { .. })
        ));
        assert!(matches!(
            set.verify(&Attestation::sign(obs(10, 2_000), &k, &[0, 1, 2]), 1_000),
            Err(FeedError::FromFuture { .. })
        ));
        assert!(matches!(
            tr.accept(
                &set,
                &Attestation::sign(obs(9, 1_100), &k, &[1, 2, 3]),
                1,
                1_200
            ),
            Err(FeedError::SlotRegressed { .. })
        ));
        assert!(matches!(
            tr.accept(&set, &a, 2, 1_200),
            Err(FeedError::WrongMarket { .. })
        ));
        let mut dup = Attestation::sign(obs(11, 1_100), &k, &[0, 1, 2]);
        dup.sigs[2] = dup.sigs[0];
        assert!(matches!(
            set.verify(&dup, 1_200),
            Err(FeedError::DuplicateSigner(0))
        ));
    }

    #[test]
    fn same_slot_conflict_and_weak_keys_are_refused() {
        let (k, set) = setup();
        let mut tr = FeedTracker::default();
        let a = Attestation::sign(obs(10, 1_000), &k, &[0, 1, 2]);
        assert!(tr.accept(&set, &a, 1, 1_100).is_ok());
        assert!(
            tr.accept(&set, &a, 1, 1_100).is_ok(),
            "identical re-presentation is harmless"
        );
        let other = Observation {
            price: 1_010,
            ..obs(10, 1_000)
        };
        assert_eq!(
            tr.accept(&set, &Attestation::sign(other, &k, &[2, 3, 4]), 1, 1_100),
            Err(FeedError::Conflict { slot: 10 })
        );
        assert_eq!(tr.latest(1), Some(obs(10, 1_000)));
        let restored = FeedTracker::restore(tr.all().copied());
        assert_eq!(restored.latest(1), tr.latest(1));
        // Weak key: with R = identity and s = 0 the keyless signature would pass verification, so a weak key can
        // never enter a set (FeedSet holds CheckedKeys).
        let mut id = [0u8; 32];
        id[0] = 1;
        let mut keys: Vec<VerifyingKey> = k.iter().map(|k| k.verifying_key()).collect();
        keys[4] = VerifyingKey::from_bytes(&id).unwrap();
        assert_eq!(
            FeedSet::new(keys.clone(), 3, 500, 100).unwrap_err(),
            FeedError::WeakKey(4)
        );
        keys[4] = k[4].verifying_key();
        assert_eq!(
            FeedSet::new(keys, 0, 1, 1).unwrap_err(),
            FeedError::Threshold
        );
    }

    #[test]
    fn cross_domain_signature_is_rejected() {
        let (k, set) = setup();
        let o = obs(10, 1_000);
        let wrong = hash_tagged(0x09, &[&o.encode()]); // same bytes, order domain
        let a = Attestation {
            obs: o,
            sigs: (0..3)
                .map(|i| (i as u16, k[i].sign(&wrong).to_bytes()))
                .collect(),
            pq: vec![],
        };
        assert_eq!(set.verify(&a, 1_000), Err(FeedError::BadSignature));
    }

    proptest! {
        #[test]
        fn parser_never_panics(b in prop::collection::vec(any::<u8>(), 0..600)) {
            let _ = Attestation::from_bytes(&b);
        }

        #[test]
        fn any_bit_flip_is_rejected(byte in 0usize..(BODY_LEN + 1 + 3 * 66), bit in 0u8..8) {
            let (k, set) = setup();
            let mut w = Attestation::sign(obs(10, 1_000), &k, &[0, 2, 4]).to_bytes();
            w[byte] ^= 1 << bit;
            let ok = Attestation::from_bytes(&w).map(|a| set.verify(&a, 1_100).is_ok()).unwrap_or(false);
            // Flipping the time or slot can still yield a structurally valid observation, but the signatures then fail.
            prop_assert!(!ok, "tampered attestation accepted (byte {byte}, bit {bit})");
        }
    }

    /// Rule v2: hybrid attestations from H2.
    mod v2 {
        use super::*;
        use nimbus_sig::v2::HybridSigner;

        const H2: u64 = 10;

        fn setup_v2() -> (Vec<HybridSigner>, FeedSet) {
            let (k, set) = setup();
            let hs: Vec<HybridSigner> = k
                .iter()
                .enumerate()
                .map(|(i, k)| HybridSigner::from_seeds(k.to_bytes(), [50 + i as u8; 32]))
                .collect();
            let pqs: Vec<Vec<u8>> = hs.iter().map(|h| h.public().pq_bytes()).collect();
            (hs, set.with_pq(&pqs, H2).unwrap())
        }

        #[test]
        fn v2_roundtrips_and_verifies_from_h2() {
            let (hs, set) = setup_v2();
            let a = Attestation::sign_v2(obs(H2, 1_000), &hs, &[0, 2, 4]);
            let b = a.to_bytes();
            assert_eq!(b.len(), BODY_LEN + 1 + 3 * V2_REC);
            assert_eq!(b[BODY_LEN], 3 | V2_FLAG);
            assert_eq!(Attestation::from_bytes(&b).unwrap(), a);
            assert!(set.verify(&a, 1_000).is_ok());
            let mut tr = FeedTracker::default();
            assert!(tr.accept(&set, &a, a.obs.market, 1_000).is_ok());
        }

        #[test]
        fn versions_follow_the_slot_rule() {
            let (k, plain) = setup();
            let (hs, set) = setup_v2();
            // From H2: v1 refused (no downgrade).
            let v1 = Attestation::sign(obs(H2, 1_000), &k, &[0, 1, 2]);
            assert_eq!(set.verify(&v1, 1_000), Err(FeedError::SigVersion));
            // Before H2: v1 only.
            assert!(set.verify(&Attestation::sign(obs(H2 - 1, 1_000), &k, &[0, 1, 2]), 1_000).is_ok());
            let early = Attestation::sign_v2(obs(H2 - 1, 1_000), &hs, &[0, 1, 2]);
            assert_eq!(set.verify(&early, 1_000), Err(FeedError::SigVersion));
            // v2 off: v2 refused.
            let a = Attestation::sign_v2(obs(H2, 1_000), &hs, &[0, 1, 2]);
            assert_eq!(plain.verify(&a, 1_000), Err(FeedError::SigVersion));
        }

        #[test]
        fn bad_or_missing_pq_halves_are_refused() {
            let (hs, set) = setup_v2();
            let a = Attestation::sign_v2(obs(H2, 1_000), &hs, &[0, 1, 2]);
            let mut bad = a.clone();
            bad.pq[1][9] ^= 1;
            assert_eq!(set.verify(&bad, 1_000), Err(FeedError::BadSignature));
            let mut short = a.clone();
            short.pq.pop();
            assert_eq!(set.verify(&short, 1_000), Err(FeedError::SigVersion));
            // Same Ed25519 key, foreign ML-DSA-44 key.
            let rogue: Vec<HybridSigner> = setup()
                .0
                .iter()
                .map(|k| HybridSigner::from_seeds(k.to_bytes(), [99; 32]))
                .collect();
            let r = Attestation::sign_v2(obs(H2, 1_000), &rogue, &[0, 1, 2]);
            assert_eq!(set.verify(&r, 1_000), Err(FeedError::BadSignature));
        }

        #[test]
        fn v2_wire_is_strict() {
            let (hs, _) = setup_v2();
            let mut b = Attestation::sign_v2(obs(H2, 1_000), &hs, &[0, 1, 2]).to_bytes();
            b.pop();
            assert_eq!(Attestation::from_bytes(&b), Err(FeedError::Length));
            let mut empty = obs(H2, 1_000).encode().to_vec();
            empty.push(V2_FLAG);
            assert_eq!(Attestation::from_bytes(&empty), Err(FeedError::Length));
            let mut many = obs(H2, 1_000).encode().to_vec();
            many.push(V2_FLAG | 65);
            assert_eq!(Attestation::from_bytes(&many), Err(FeedError::TooManySigners));
            // The v1 wire of a v1 attestation is unchanged.
            let (k, _) = setup();
            let v1 = Attestation::sign(obs(H2, 1_000), &k, &[0, 1, 2]).to_bytes();
            assert_eq!(v1.len(), BODY_LEN + 1 + 3 * 66);
            assert_eq!(v1[BODY_LEN], 3);
        }
    }
}
