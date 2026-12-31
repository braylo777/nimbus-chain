//! Offline receipts for a vehicle escrow: 1 event = 1 record of 113 bytes, the events of 1 sale = 1 batch.
//!
//! DEMO KEYS: the 4 validators are fixed keys printed in this file. They are not a network. A receipt proves that
//! these demo keys signed this record of a Solana event. It does not prove that Solana ran the transaction: to learn
//! that, look the signature up on the chain. The signatures in `escrow_events.txt` come from a throwaway local
//! validator, with made-up order ids and random title hashes. They are not on a public chain.
//!
//! Run (no network use): `cargo run --release --example escrow_receipt [OUT.json]`
use ed25519_dalek::SigningKey;
use nimbus_lightclient::{testkit, Error, FinalityProof, ValidatorSet};
use std::{collections::BTreeMap, fmt::Write, time::Instant};

/// One line for each event: order id, kind, cents moved, Solana signature (hex), title hash (hex).
pub const EVENTS: &str = include_str!("escrow_events.txt");
pub const KINDS: [&str; 5] = ["deposit", "approve", "release", "fee", "refund"];
/// order id (8) ‖ kind (1) ‖ cents (8) ‖ Solana signature (64) ‖ title hash (32), integers big-endian.
pub const EVENT_LEN: usize = 113;
/// Field name and the offset of its first byte; each field ends where the next one starts.
pub const EDITS: [(&str, usize, usize); 4] = [
    ("cents", 9, 17),
    ("signature", 17, 81),
    ("title hash", 81, 113),
    ("order", 0, 8),
];

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn encode(line: &str) -> Vec<u8> {
    let f: Vec<&str> = line.split(' ').collect();
    let kind = KINDS.iter().position(|k| *k == f[1]).expect("known kind") as u8 + 1;
    let mut v = f[0]
        .parse::<u64>()
        .expect("order id")
        .to_be_bytes()
        .to_vec();
    v.push(kind);
    v.extend(f[2].parse::<u64>().expect("cents").to_be_bytes());
    v.extend(unhex(f[3]));
    v.extend(unhex(f[4]));
    assert_eq!(v.len(), EVENT_LEN);
    v
}

/// The sales in the file: consecutive lines with the same order id.
pub fn sales() -> Vec<Vec<Vec<u8>>> {
    let events: Vec<Vec<u8>> = EVENTS.lines().map(encode).collect();
    events
        .chunk_by(|a, b| a[..8] == b[..8])
        .map(<[_]>::to_vec)
        .collect()
}

pub fn demo_validators() -> (Vec<SigningKey>, ValidatorSet) {
    let keys: Vec<SigningKey> = (1..=4u8)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let public: Vec<_> = keys.iter().map(|k| k.verifying_key()).collect();
    let set = ValidatorSet::new(&public).expect("4 good keys");
    (keys, set)
}

/// Verify that the proofs are every event of one sale, once each, then add up the cents by kind from the verified
/// bytes only.
pub fn settle(
    set: &ValidatorSet,
    proofs: &[Vec<u8>],
) -> Result<BTreeMap<&'static str, u64>, Error> {
    let proofs = proofs
        .iter()
        .map(|p| FinalityProof::decode(p))
        .collect::<Result<Vec<_>, _>>()?;
    set.verify_complete(&proofs)?;
    let mut sums = BTreeMap::new();
    for p in &proofs {
        let cents = u64::from_be_bytes(p.op[9..17].try_into().expect("8"));
        *sums.entry(KINDS[p.op[8] as usize - 1]).or_insert(0) += cents;
    }
    Ok(sums)
}

/// 5 edits in each of the 4 fields of a proved event. Returns (tried, refused).
pub fn edits(set: &ValidatorSet, proofs: &[Vec<u8>]) -> (usize, usize) {
    let (mut tried, mut refused) = (0, 0);
    for (_, from, to) in EDITS {
        for n in 0..5 {
            let mut p = FinalityProof::decode(&proofs[n % proofs.len()]).expect("good proof");
            p.op[from + n * (to - from - 1) / 4] ^= 1 << n;
            tried += 1;
            refused += usize::from(set.verify(&p) == Err(Error::Inclusion));
        }
    }
    (tried, refused)
}

/// Show the sale with event i twice, and without event i, for each i. Returns (tried, refused).
pub fn incomplete(set: &ValidatorSet, proofs: &[Vec<u8>]) -> (usize, usize) {
    let (mut tried, mut refused) = (0, 0);
    for i in 0..proofs.len() {
        let mut twice = proofs.to_vec();
        twice.push(proofs[i].clone());
        let mut cut = proofs.to_vec();
        cut.remove(i);
        for list in [twice, cut] {
            tried += 1;
            refused += usize::from(settle(set, &list) == Err(Error::Incomplete));
        }
    }
    (tried, refused)
}

fn main() {
    let (keys, set) = demo_validators();
    println!(
        "4 demo validators (fixed keys, not a network); {} of 4 must sign",
        set.quorum()
    );
    let (mut rows, mut ok) = (Vec::new(), 0);
    let sales = sales();
    for (n, ops) in sales.iter().enumerate() {
        let make = |i, signers: &[usize]| testkit::build(ops, i, n as u64 + 1, &keys, signers);
        let proofs: Vec<Vec<u8>> = (0..ops.len())
            .map(|i| make(i, &[0, 1, 2, 3]).encode())
            .collect();
        let start = Instant::now();
        for _ in 0..1000 {
            settle(&set, &proofs).expect("proofs verify");
        }
        let ms = start.elapsed().as_secs_f64() / proofs.len() as f64;
        let sums = settle(&set, &proofs).expect("proofs verify");
        let get = |k| sums.get(k).copied().unwrap_or(0);
        let paid = get("release") + get("fee") + get("refund");
        assert_eq!(get("deposit"), paid, "cents in = cents out");
        let (tried, refused) = edits(&set, &proofs);
        assert_eq!((tried, refused), (20, 20));
        let (lists, stopped) = incomplete(&set, &proofs);
        assert_eq!((lists, stopped), (2 * ops.len(), 2 * ops.len()));
        for signers in [&[0, 1][..], &[0, 1, 2]] {
            let have = signers.len();
            assert_eq!(
                set.verify(&make(0, signers)),
                Err(Error::Quorum { have, need: 4 })
            );
        }
        ok += 1;
        let order = u64::from_be_bytes(ops[0][..8].try_into().expect("8"));
        println!(
            "sale {order}: {0} of {0} events verify; edits refused {refused} of {tried}; \
             repeated or missing event refused {stopped} of {lists}; 2 of 4 and 3 of 4 keys refused; \
             cents {sums:?}; {1} proof bytes each; {ms:.3} ms each",
            proofs.len(),
            proofs[0].len()
        );
        let hex = |b: &Vec<u8>| {
            b.iter().fold(String::new(), |mut s, x| {
                write!(s, "{x:02x}").expect("string");
                s
            })
        };
        let list: Vec<String> = proofs.iter().map(|p| format!("\"{}\"", hex(p))).collect();
        rows.push(format!(
            "  {{\"order_id\": \"{order}\", \"events\": {}, \"cents\": {sums:?}, \"edits_refused\": \"{refused} of {tried}\", \
             \"incomplete_refused\": \"{stopped} of {lists}\", \
             \"proof_bytes_each\": {}, \"verify_ms_each\": {ms:.3},\n   \"proofs_hex\": [\n    {}]}}",
            proofs.len(),
            proofs[0].len(),
            list.join(",\n    ")
        ));
    }
    println!("{ok} of {} sales verify", sales.len());
    if let Some(path) = std::env::args().nth(1) {
        let json = format!(
            "{{\n \"what\": \"offline receipts for {ok} vehicle escrow sales on a throwaway local Solana validator\",\n \
             \"proves\": \"4 demo keys signed these records; not that Solana ran the transactions, and not a network\",\n \
             \"command\": \"cargo run --release --example escrow_receipt results/escrow_receipt.json\",\n \
             \"quorum\": \"4 of 4 demo keys; 2 of 4 and 3 of 4 refused\",\n \"sales\": [\n{}\n ]\n}}\n",
            rows.join(",\n")
        );
        std::fs::write(&path, json).expect("write the results file");
        println!("wrote {path}");
    }
}
