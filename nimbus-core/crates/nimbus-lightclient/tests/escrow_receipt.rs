//! The vehicle escrow receipts of `examples/escrow_receipt.rs`: real proofs pass, edits and short quorums do not.
#[allow(dead_code)]
#[path = "../examples/escrow_receipt.rs"]
mod escrow_receipt;

use escrow_receipt::*;
use nimbus_lightclient::{testkit, Error};

fn proofs(sale: usize) -> Vec<Vec<u8>> {
    let (keys, _) = demo_validators();
    let ops = &sales()[sale];
    (0..ops.len())
        .map(|i| testkit::build(ops, i, 1, &keys, &[0, 1, 2, 3]).encode())
        .collect()
}

#[test]
fn three_sales_verify_and_every_cent_is_paid_out() {
    let (_, set) = demo_validators();
    assert_eq!(sales().len(), 3);
    for sale in [0, 1] {
        let c = settle(&set, &proofs(sale)).unwrap();
        assert_eq!(
            (c["release"], c["fee"], c["deposit"]),
            (1_355_100, 29_900, 1_385_000)
        );
        assert!(!c.contains_key("refund"), "a released sale has no refund");
    }
    let c = settle(&set, &proofs(2)).unwrap();
    assert_eq!((c["refund"], c["deposit"]), (1_385_000, 1_385_000));
    assert!(!c.contains_key("release"), "a canceled sale has no release");
}

#[test]
fn every_edit_and_every_short_quorum_is_refused() {
    let (keys, set) = demo_validators();
    for (sale, ops) in sales().iter().enumerate() {
        assert_eq!(edits(&set, &proofs(sale)), (20, 20));
        for signers in [&[0, 1][..], &[1, 3], &[0, 1, 2]] {
            let (have, p) = (signers.len(), testkit::build(ops, 0, 1, &keys, signers));
            assert_eq!(set.verify(&p), Err(Error::Quorum { have, need: 4 }));
        }
    }
}

/// Each proof verifies alone, so only a check of the whole sale can see that an event is missing or shown twice.
#[test]
fn a_sale_with_a_repeated_or_missing_event_is_refused() {
    let (_, set) = demo_validators();
    let (mut events, mut repeated, mut missing) = (0, 0, 0);
    for sale in 0..sales().len() {
        let all = proofs(sale);
        assert!(settle(&set, &all).is_ok());
        for i in 0..all.len() {
            events += 1;
            let mut twice = all.clone();
            twice.push(all[i].clone());
            repeated += usize::from(settle(&set, &twice).is_err());
            let mut cut = all.clone();
            cut.remove(i);
            missing += usize::from(settle(&set, &cut).is_err());
        }
    }
    assert_eq!((events, repeated, missing), (10, 10, 10));
}
