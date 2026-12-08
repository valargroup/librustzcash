//! Checks the pinned post-quantum (PQ) corpus: five v7 transactions with legacy and PQ
//! transparent entries, generated and checked by the `zcash-test-vectors` companion.

use alloc::vec::Vec;

use zcash_protocol::consensus::BranchId;

use super::{Transaction, TransactionBytes};

#[path = "tests/data/zip_0248/zip_0248_pq.rs"]
mod corpus;

/// The legacy and PQ input and output counts of each vector, in corpus order.
const COUNTS: [(&str, [usize; 4]); 5] = [
    ("LEGACY", [1, 2, 0, 0]),
    ("MIXED", [1, 2, 2, 2]),
    ("PQ_ONLY", [0, 0, 2, 2]),
    ("PQ_OUTPUTS", [1, 0, 0, 2]),
    ("COINBASE", [0, 0, 0, 1]),
];

#[test]
fn pq_vectors_match_byte_and_typed_digests() {
    assert_eq!(corpus::TEST_VECTORS.len(), COUNTS.len());
    for (vector, (name, counts)) in corpus::TEST_VECTORS.iter().zip(COUNTS) {
        assert_eq!(vector.name, name);
        let txid = hex::encode(vector.txid);
        let auth = hex::encode(vector.auth_digest);

        let bytes = TransactionBytes::read(vector.tx).unwrap();
        let mut round_trip = Vec::new();
        bytes.write(&mut round_trip).unwrap();
        assert_eq!(round_trip, vector.tx, "{name}");
        assert_eq!(hex::encode(bytes.v7_txid(&()).unwrap().as_ref()), txid);
        assert_eq!(
            hex::encode(bytes.v7_auth_commitment(&()).unwrap().as_bytes()),
            auth
        );

        let tx = Transaction::read(vector.tx, BranchId::Nu8).unwrap();
        assert_eq!(hex::encode(tx.txid().as_ref()), txid, "{name}");
        assert_eq!(
            hex::encode(tx.auth_commitment(&()).unwrap().as_bytes()),
            auth
        );
        let bundle = tx.transparent_bundle().unwrap();
        assert_eq!(
            [
                bundle.vin.len(),
                bundle.vout.len(),
                bundle.pq_vin.len(),
                bundle.pq_vout.len()
            ],
            counts,
            "{name}"
        );
        let mut typed_wire = Vec::new();
        tx.write(&mut typed_wire).unwrap();
        assert_eq!(typed_wire, vector.tx, "{name}");
    }
}
