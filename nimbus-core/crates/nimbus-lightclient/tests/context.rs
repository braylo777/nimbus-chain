//! What a validator's signature covers. The first proof format signs the header alone: chain, epoch, validator set and
//! batch size are taken on trust ("legacy, unbound"). A bound set signs all of them.
use ed25519_dalek::SigningKey;
use nimbus_lightclient::*;

const GENESIS: [u8; 48] = [0xA1; 48];

fn keys(n: u8) -> Vec<SigningKey> {
    (1..=n).map(|i| SigningKey::from_bytes(&[i; 32])).collect()
}

fn set(keys: &[SigningKey]) -> ValidatorSet {
    ValidatorSet::new(&keys.iter().map(|k| k.verifying_key()).collect::<Vec<_>>()).unwrap()
}

fn ops(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("op-{i}").into_bytes()).collect()
}

/// The proof of operation 0 of 3, made for (GENESIS, epoch 7, 21 keys), and the 4 wrong contexts: another chain,
/// another epoch, a set in which one non-signer was replaced, another batch size (the audit path of index 0 has the
/// same shape for 3 and 4 leaves).
#[test]
fn a_wrong_genesis_epoch_set_or_batch_size_is_refused() {
    let k = keys(21);
    let mut other = k.clone();
    other[20] = SigningKey::from_bytes(&[99; 32]);
    let signers: Vec<usize> = (0..17).collect();
    let bound = set(&k).bound(GENESIS, 7);
    let p = testkit::build_for(&bound, &ops(3), 0, 1, &k, &signers);
    assert_eq!(bound.verify(&p).unwrap().height, 1);
    let mut resized = p.clone();
    resized.batch_size = 4;
    let wrong = [
        (set(&k).bound([0xA2; 48], 7), &p),
        (set(&k).bound(GENESIS, 8), &p),
        (set(&other).bound(GENESIS, 7), &p),
        (set(&k).bound(GENESIS, 7), &resized),
    ];
    let refused = wrong
        .iter()
        .filter(|(s, p)| s.verify(p) == Err(Error::Signature))
        .count();
    assert_eq!(refused, 4);

    // The gap in the legacy format: nothing in the proof says which of these the validators meant.
    let old = testkit::build(&ops(3), 0, 1, &k, &signers);
    let mut old_resized = old.clone();
    old_resized.batch_size = 4;
    assert!(set(&other).verify(&old).is_ok());
    assert!(set(&k).verify(&old_resized).is_ok());
}

#[test]
fn bound_and_legacy_signatures_do_not_mix() {
    let k = keys(5);
    let signers = [0, 1, 2, 3];
    let bound = set(&k).bound(GENESIS, 0);
    let new = testkit::build_for(&bound, &ops(2), 1, 1, &k, &signers);
    let old = testkit::build(&ops(2), 1, 1, &k, &signers);
    assert_eq!(set(&k).verify(&new), Err(Error::Signature));
    assert_eq!(bound.verify(&old), Err(Error::Signature));
    assert_eq!(
        testkit::build_for(&set(&k), &ops(2), 1, 1, &k, &signers).encode(),
        old.encode(),
        "an unbound set signs exactly the legacy message"
    );
}

/// Binding adds no bytes: 1,923 bytes (1.92 KB) for 21 validators, 1,366 operations of 96 bytes and 17 signatures.
#[test]
fn a_bound_proof_is_as_short_as_a_legacy_one() {
    let k = keys(21);
    let signers: Vec<usize> = (0..17).collect();
    let bound = set(&k).bound(GENESIS, 7);
    let batch: Vec<Vec<u8>> = (0..1366u32)
        .map(|i| [&i.to_be_bytes()[..], &[0; 92]].concat())
        .collect();
    let wire = testkit::build_for(&bound, &batch, 683, 1, &k, &signers).encode();
    let legacy = testkit::build(&batch, 683, 1, &k, &signers).encode();
    assert_eq!((wire.len(), legacy.len()), (1923, 1923));
    assert!(verify_bytes(&bound, &wire).is_ok());
}

/// The signed bytes, written out by hand: 0x13 ‖ genesis ‖ epoch ‖ set root ‖ batch size ‖ header digest, with
/// set root = H(0x13 ‖ n ‖ keys in order).
#[test]
fn the_bound_message_has_the_documented_layout() {
    let k = keys(4);
    let bound = set(&k).bound(GENESIS, 7);
    let p = testkit::build_for(&bound, &ops(3), 2, 1, &k, &[0, 1, 2, 3]);
    let mut list = 4u64.to_be_bytes().to_vec();
    k.iter()
        .for_each(|k| list.extend(k.verifying_key().to_bytes()));
    let mut m = GENESIS.to_vec();
    m.extend(7u64.to_be_bytes());
    m.extend(nimbus_hash::hash_tagged(0x13, &[&list]));
    m.extend(3u64.to_be_bytes());
    m.extend(header_digest(&p.header));
    assert_eq!(m.len(), 160);
    let want = nimbus_hash::hash_tagged(0x13, &[&m]);
    assert_eq!(bound.vote_digest(&p.header, 3), want);
    assert_eq!(set(&k).vote_digest(&p.header, 3), header_digest(&p.header));
}

fn batch(set: &ValidatorSet, k: &[SigningKey], n: usize, height: u64) -> Vec<FinalityProof> {
    (0..n)
        .map(|i| testkit::build_for(set, &ops(n), i, height, k, &[0, 1, 2, 3]))
        .collect()
}

#[test]
fn a_complete_batch_verifies_in_any_order() {
    let k = keys(4);
    for s in [set(&k), set(&k).bound(GENESIS, 1)] {
        for n in 1..=9 {
            let mut all = batch(&s, &k, n, 5);
            all.reverse();
            assert_eq!(s.verify_complete(&all).unwrap().height, 5, "{n} operations");
        }
    }
}

#[test]
fn a_missing_repeated_or_foreign_operation_is_refused() {
    let k = keys(4);
    let s = set(&k);
    assert_eq!(s.verify_complete(&[]), Err(Error::Incomplete));
    for n in 2..=9 {
        let all = batch(&s, &k, n, 5);
        for i in 0..n {
            let mut cut = all.clone();
            cut.remove(i);
            assert_eq!(s.verify_complete(&cut), Err(Error::Incomplete));
            let mut twice = all.clone();
            twice.push(all[i].clone());
            assert_eq!(s.verify_complete(&twice), Err(Error::Incomplete));
            // Same count: one operation shown twice in place of another.
            let mut swapped = all.clone();
            swapped[i] = all[(i + 1) % n].clone();
            assert_eq!(s.verify_complete(&swapped), Err(Error::Incomplete));
            // The same operation proved under another header.
            let mut mixed = all.clone();
            mixed[i] = batch(&s, &k, n, 6)[i].clone();
            assert_eq!(s.verify_complete(&mixed), Err(Error::Incomplete));
        }
    }
}

/// The legacy format does not sign the batch size, so the holder of a proof can claim another one. A batch of 2 cut
/// to its first operation and called a batch of 1 must fail, and so must a batch of 4 called a batch of 3.
#[test]
fn a_cut_batch_with_a_changed_size_is_refused() {
    let k = keys(4);
    let s = set(&k);
    for (n, keep) in [(2, 1), (4, 3)] {
        let mut cut = batch(&s, &k, n, 5);
        cut.truncate(keep);
        cut.iter_mut().for_each(|p| p.batch_size = keep as u64);
        assert!(s.verify_complete(&cut).is_err());
    }
}
