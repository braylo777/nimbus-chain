//! A crash can leave a hole: the disk wrote later pages of the file and not an earlier one. `open` refuses such a
//! journal; `recover` keeps the records before the hole, and only if they cover everything already acknowledged.
use ed25519_dalek::SigningKey;
use nimbus_journal::*;
use nimbus_match::{Side, Tif};
use nimbus_order::{Entry, Intent, SignedOrder};
use std::path::PathBuf;

const PAGE: usize = 4096;

fn path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "nimbus-holes-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn order(nonce: u64) -> Entry {
    let intent = Intent {
        market: 0,
        acct: 1,
        side: Side::Bid,
        price: 100,
        qty: 1,
        tif: Tif::Gtc,
        nonce,
        expiry_slot: 99,
    };
    Entry::Order(SignedOrder::sign(intent, &SigningKey::from_bytes(&[5; 32])))
}

/// 60 records with the first 20 acknowledged: the file's bytes, what `open` finds, and the durable anchor.
fn sixty(p: &PathBuf) -> (Vec<u8>, Recovery, Anchor) {
    let (mut j, _) = Journal::open(p, usize::MAX).unwrap();
    for i in 0..20 {
        j.append(i / 10, &order(i)).unwrap();
    }
    j.sync().unwrap();
    let durable = j.anchor();
    for i in 20..60 {
        j.append(i / 10, &order(i)).unwrap();
    }
    j.sync().unwrap();
    drop(j);
    let (_, rec) = Journal::open(p, 1).unwrap();
    (std::fs::read(p).unwrap(), rec, durable)
}

#[test]
fn a_zeroed_page_is_cut_at_the_first_bad_record() {
    let p = path("page");
    let (good, whole, durable) = sixty(&p);
    let start = whole.offsets[29] as usize;
    let mut bad = good.clone();
    bad[start..start + PAGE].fill(0);
    std::fs::write(&p, &bad).unwrap();
    assert!(Journal::open(&p, 1).is_err(), "plain open stays strict");
    assert!(Journal::open_anchored(&p, 1, &durable).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), bad, "a refusal changes nothing");

    let (mut j, rec) = Journal::recover(&p, 1, &durable).unwrap();
    assert_eq!(rec.records, whole.records[..30]);
    assert_eq!(rec.truncated_bytes, (good.len() - start) as u64);
    assert_eq!((j.len(), j.head()), (30, whole.chain[29]));
    assert_eq!(std::fs::read(&p).unwrap(), good[..start]);
    // The journal goes on from record 30 and is whole again for a plain open.
    j.append(6, &order(30)).unwrap();
    drop(j);
    assert_eq!(Journal::open(&p, 1).unwrap().1.records.len(), 31);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn damage_before_the_durable_anchor_is_refused_and_changes_nothing() {
    let p = path("durable");
    let (good, whole, durable) = sixty(&p);
    for k in [0usize, 7, 19] {
        let start = if k == 0 {
            0
        } else {
            whole.offsets[k - 1] as usize
        };
        for len in [1, 48, PAGE] {
            let mut bad = good.clone();
            let from = start + HEADER_LEN + 1;
            bad[from..from + len].iter_mut().for_each(|b| *b ^= 0x40);
            std::fs::write(&p, &bad).unwrap();
            assert!(
                Journal::recover(&p, 1, &durable).is_err(),
                "record {k} is acknowledged: {len} damaged bytes"
            );
            assert_eq!(std::fs::read(&p).unwrap(), bad);
        }
    }
    let _ = std::fs::remove_file(&p);
}

#[test]
fn recover_checks_the_anchor_and_leaves_a_good_journal_alone() {
    let p = path("anchor");
    let (good, whole, durable) = sixty(&p);
    let (_, rec) = Journal::recover(&p, 1, &durable).unwrap();
    assert_eq!((rec.records.len(), rec.truncated_bytes), (60, 0));
    assert_eq!(std::fs::read(&p).unwrap(), good);
    let other = Anchor {
        head: whole.head,
        ..durable
    };
    assert!(matches!(
        Journal::recover(&p, 1, &other),
        Err(JournalError::AnchorMismatch { len: 20 })
    ));
    // Cut below the anchor, on a record boundary: every record is good, but acknowledged records are missing.
    std::fs::write(&p, &good[..whole.offsets[9] as usize]).unwrap();
    assert!(matches!(
        Journal::recover(&p, 1, &durable),
        Err(JournalError::BehindAnchor {
            have: 10,
            anchored: 20
        })
    ));
    // A torn last record is cut, as in `open`.
    std::fs::write(&p, &good[..good.len() - 5]).unwrap();
    let (_, rec) = Journal::recover(&p, 1, &durable).unwrap();
    assert_eq!(rec.records.len(), 59);
    // A missing file is not a new journal: the acknowledged records are gone.
    std::fs::remove_file(&p).unwrap();
    assert!(Journal::recover(&p, 1, &durable).is_err());
    assert!(!p.exists());
}
