//! Checks the pinned post-quantum (PQ) corpus: five v7 transactions with legacy and PQ
//! transparent entries, generated and checked by the `zcash-test-vectors` companion.

use alloc::vec::Vec;

use blake2b_simd::Params;
use transparent::{
    address::Script,
    bundle::{OutPoint, PQ_COMMITMENT_LEN, PqFormat, PqScheme, PqTxOut, TxOut},
    sighash::{SighashType, SignableInput as TransparentInput, TransparentSigningContext},
};
use zcash_protocol::{
    consensus::{BranchId, NetworkType},
    value::Zatoshis,
};

use super::{
    Transaction, TransactionBytes,
    sighash::{PrecomputedSighashData, SignableInput, V7SignatureContext, pq_signing_context},
    zip248::V7DigestError,
};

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

/// Decodes a spent PQ output from its 42-byte encoding.
fn pq_coin(bytes: &[u8; 42]) -> PqTxOut<Zatoshis> {
    let value = i64::from_le_bytes(bytes[..8].try_into().unwrap());
    PqTxOut::new(
        Zatoshis::from_nonnegative_i64(value).unwrap(),
        PqFormat::from_u8(bytes[8]),
        PqScheme::from_u8(bytes[9]),
        bytes[10..].try_into().unwrap(),
    )
}

/// Reads `vector` and precomputes its signature digests with its spent outputs.
fn prepare(vector: &corpus::TestVector) -> PrecomputedSighashData<super::Authorized> {
    prepare_with(
        vector,
        vector.pq_spent_outputs.iter().map(pq_coin).collect(),
    )
}

/// Reads `vector` and precomputes its signature digests with the spent PQ outputs
/// `coins`.
fn prepare_with(
    vector: &corpus::TestVector,
    coins: Vec<PqTxOut<Zatoshis>>,
) -> PrecomputedSighashData<super::Authorized> {
    let tx = Transaction::read(vector.tx, BranchId::Nu8).unwrap();
    let (legacy, pq) = tx.transparent_bundle().map_or((vec![], vec![]), |bundle| {
        (
            bundle
                .vin
                .iter()
                .zip(vector.amounts)
                .zip(vector.script_pubkeys)
                .map(|((input, amount), script)| {
                    (
                        input.prevout().clone(),
                        TxOut::new(
                            Zatoshis::from_nonnegative_i64(*amount).unwrap(),
                            Script(zcash_script::script::Code(script.to_vec())),
                        ),
                    )
                })
                .collect(),
            bundle
                .pq_vin
                .iter()
                .zip(coins)
                .map(|(input, coin)| (input.prevout().clone(), coin))
                .collect(),
        )
    });
    let context = TransparentSigningContext::new(legacy).with_pq_inputs(pq);
    PrecomputedSighashData::new_zip244_with_context(tx.into_data(), &(), &context).unwrap()
}

/// Returns the digest that the signature with corpus label `label` signs.
fn digest(
    prepared: &PrecomputedSighashData<super::Authorized>,
    vector: &corpus::TestVector,
    label: &str,
) -> [u8; 32] {
    let (kind, index) = label.split_once(' ').unwrap();
    let index: usize = index.parse().unwrap();
    let script = Script(zcash_script::script::Code(
        vector
            .script_pubkeys
            .get(index)
            .map_or(vec![], |s| s.to_vec()),
    ));
    let context = match kind {
        "t" => V7SignatureContext::Transparent(
            TransparentInput::from_parts(
                prepared.tx().transparent_bundle().unwrap(),
                SighashType::ALL,
                index,
                &script,
                &script,
                Zatoshis::from_nonnegative_i64(vector.amounts[index]).unwrap(),
            )
            .unwrap(),
        ),
        "pq" => V7SignatureContext::TransparentPqInput { index },
        _ => panic!("unknown signature label {label}"),
    };
    *prepared
        .signature_hash(&SignableInput::V7(context))
        .as_ref()
}

fn labels(vector: &corpus::TestVector) -> Vec<&'static str> {
    vector
        .signature_labels
        .split(';')
        .filter(|label| !label.is_empty())
        .collect()
}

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

#[test]
fn pq_vectors_match_every_signature_digest() {
    let mut signatures = 0;
    for vector in corpus::TEST_VECTORS {
        let prepared = prepare(vector);
        let labels = labels(vector);
        assert_eq!(labels.len(), vector.signature_digests.len());
        for (label, expected) in labels.into_iter().zip(vector.signature_digests) {
            assert_eq!(
                hex::encode(digest(&prepared, vector, label)),
                hex::encode(expected),
                "{} {label}",
                vector.name
            );
            signatures += 1;
        }
    }
    assert_eq!(signatures, 7);
}

/// Hashes a variant 0 signature digest preimage by hand.
fn sighash(preimage: &[u8]) -> [u8; 32] {
    Params::new()
        .hash_length(32)
        .personal(b"ZcashSigHash_v7_")
        .hash(preimage)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn h(personal: &[u8; 16], data: &[u8]) -> [u8; 32] {
    Params::new()
        .hash_length(32)
        .personal(personal)
        .hash(data)
        .as_bytes()
        .try_into()
        .unwrap()
}

#[test]
fn pq_signature_digest_matches_a_handwritten_preimage() {
    let vector = &corpus::TEST_VECTORS[1];
    assert_eq!(vector.name, "MIXED");
    let prepared = prepare(vector);
    let bundle = prepared.tx().transparent_bundle().unwrap();
    for (index, (input, coin)) in bundle
        .pq_vin
        .iter()
        .zip(vector.pq_spent_outputs)
        .enumerate()
    {
        let mut preimage = vec![0x00];
        preimage.extend_from_slice(&vector.txid);
        preimage.extend_from_slice(&h(b"ZTxTrAmountsHash", &1000i64.to_le_bytes()));
        preimage.extend_from_slice(&h(b"ZTxTrScriptsHash", &[0x01, 0x51]));
        // S.4b: every spent PQ output, in PQ input order.
        preimage.extend_from_slice(&h(b"ZTxPqSpentOutHsh", &vector.pq_spent_outputs.concat()));
        // S.5 and S.6: the transparent bundle (0, 0).
        preimage.extend_from_slice(&[0x00, 0x00]);
        // P.1 to P.8.
        preimage.extend_from_slice(b"ZTxPqSigContext_");
        preimage.extend_from_slice(input.prevout().hash());
        preimage.extend_from_slice(&input.prevout().n().to_le_bytes());
        preimage.extend_from_slice(coin);
        preimage.extend_from_slice(&input.sequence().to_le_bytes());
        preimage.extend_from_slice(&u16::try_from(index).unwrap().to_le_bytes());
        assert_eq!(
            digest(&prepared, vector, &alloc::format!("pq {index}")),
            sighash(&preimage)
        );
    }
}

/// S.4b commits every signature, legacy or PQ, to every spent PQ output. Another value
/// or commitment for one spent PQ output, or the values of two swapped, changes every
/// digest, which a txid that pins only their total cannot do.
#[test]
fn every_signature_digest_commits_to_the_spent_pq_outputs() {
    let vector = &corpus::TEST_VECTORS[1];
    assert_eq!(vector.name, "MIXED");
    let coins: Vec<_> = vector.pq_spent_outputs.iter().map(pq_coin).collect();
    let (first, second) = (coins[0], coins[1]);
    let honest = prepare(vector);
    for changed in [
        vec![
            PqTxOut::new(
                (first.value() + Zatoshis::const_from_u64(1)).unwrap(),
                first.format(),
                first.scheme(),
                *first.commitment(),
            ),
            second,
        ],
        vec![
            PqTxOut::new(
                first.value(),
                first.format(),
                first.scheme(),
                [0x55; PQ_COMMITMENT_LEN],
            ),
            second,
        ],
        vec![
            PqTxOut::new(
                second.value(),
                first.format(),
                first.scheme(),
                *first.commitment(),
            ),
            PqTxOut::new(
                first.value(),
                second.format(),
                second.scheme(),
                *second.commitment(),
            ),
        ],
    ] {
        let dishonest = prepare_with(vector, changed);
        for label in labels(vector) {
            assert_ne!(
                digest(&dishonest, vector, label),
                digest(&honest, vector, label),
                "{label}"
            );
        }
        // A shielded signer commits to the spent PQ outputs too.
        assert_ne!(
            dishonest
                .signature_hash(&SignableInput::V7(V7SignatureContext::SaplingBinding))
                .as_ref(),
            honest
                .signature_hash(&SignableInput::V7(V7SignatureContext::SaplingBinding))
                .as_ref(),
        );
    }
}

#[test]
fn pq_signature_digest_commits_to_its_spent_output() {
    let vector = &corpus::TEST_VECTORS[1];
    let honest = prepare(vector);
    let coins: Vec<_> = vector.pq_spent_outputs.iter().map(pq_coin).collect();
    let changed = |coin: PqTxOut<Zatoshis>| {
        let mut coins = coins.clone();
        coins[0] = coin;
        prepare_with(vector, coins)
    };
    let first = coins[0];
    for other in [
        PqTxOut::new(
            (first.value() + Zatoshis::const_from_u64(1)).unwrap(),
            first.format(),
            first.scheme(),
            *first.commitment(),
        ),
        PqTxOut::new(
            first.value(),
            first.format(),
            first.scheme(),
            [0x55; PQ_COMMITMENT_LEN],
        ),
        PqTxOut::new(
            first.value(),
            first.format(),
            PqScheme::from_u8(2),
            *first.commitment(),
        ),
    ] {
        assert_ne!(
            digest(&changed(other), vector, "pq 0"),
            digest(&honest, vector, "pq 0")
        );
    }
}

#[test]
fn pq_signing_context_matches_the_specified_bytes() {
    for (network, expected) in [
        (
            NetworkType::Main,
            "135a434153482f50512f4f55542f6d61696e0001",
        ),
        (
            NetworkType::Test,
            "135a434153482f50512f4f55542f746573740001",
        ),
        (
            NetworkType::Regtest,
            "165a434153482f50512f4f55542f726567746573740001",
        ),
    ] {
        let context = pq_signing_context(network, PqFormat::ZERO, PqScheme::BONSAI);
        let mut prefixed = vec![u8::try_from(context.len()).unwrap()];
        prefixed.extend_from_slice(&context);
        assert_eq!(hex::encode(prefixed), expected);
    }
}

#[test]
fn pq_signed_message_prefixes_the_signature_digest() {
    let vector = &corpus::TEST_VECTORS[2];
    assert_eq!(vector.name, "PQ_ONLY");
    let prepared = prepare(vector);
    for index in 0..2 {
        let mut expected = vec![0x16];
        expected.extend_from_slice(b"ZCASH/PQ/OUT/regtest");
        expected.extend_from_slice(&[0x00, 0x01]);
        expected.extend_from_slice(&digest(&prepared, vector, &alloc::format!("pq {index}")));
        assert_eq!(
            prepared.pq_signed_message(NetworkType::Regtest, index),
            expected
        );
    }
}

#[test]
fn pq_signing_context_is_required_and_checked() {
    let vector = &corpus::TEST_VECTORS[2];
    let tx = Transaction::read(vector.tx, BranchId::Nu8).unwrap();
    let pq_vin = tx.transparent_bundle().unwrap().pq_vin.clone();
    let coins: Vec<_> = vector.pq_spent_outputs.iter().map(pq_coin).collect();
    let attempt = |pq_inputs: Vec<(OutPoint, PqTxOut<Zatoshis>)>| {
        let tx = Transaction::read(vector.tx, BranchId::Nu8).unwrap();
        let context = TransparentSigningContext::new(vec![]).with_pq_inputs(pq_inputs);
        match PrecomputedSighashData::new_zip244_with_context(tx.into_data(), &(), &context) {
            Ok(_) => None,
            Err(super::sighash::Zip244Error::Digest(error)) => Some(error),
            Err(_) => panic!("version 7 is a ZIP 244 or later format"),
        }
    };

    assert_eq!(
        attempt(vec![(pq_vin[0].prevout().clone(), coins[0])]),
        Some(V7DigestError::MissingPqInputContext {
            expected: 2,
            supplied: 1
        })
    );
    assert_eq!(
        attempt(vec![
            (pq_vin[1].prevout().clone(), coins[0]),
            (pq_vin[0].prevout().clone(), coins[1]),
        ]),
        Some(V7DigestError::MismatchedPqInputContext { index: 0 })
    );
    assert_eq!(
        attempt(
            pq_vin
                .iter()
                .map(|input| input.prevout().clone())
                .zip(coins)
                .collect()
        ),
        None
    );

    // Spent PQ outputs for a transaction without a transparent bundle.
    let empty = &corpus::TEST_VECTORS[4];
    let tx = Transaction::read(empty.tx, BranchId::Nu8).unwrap();
    let data = tx.into_data();
    let data = super::TransactionData::<super::Authorized>::from_parts_v7(
        data.consensus_branch_id(),
        data.lock_time(),
        data.expiry_height(),
        None,
        #[cfg(feature = "sapling")]
        None,
        #[cfg(feature = "orchard")]
        None,
        #[cfg(feature = "orchard")]
        None,
    );
    let context = TransparentSigningContext::new(vec![]).with_pq_inputs(vec![(
        pq_vin[0].prevout().clone(),
        pq_coin(&vector.pq_spent_outputs[0]),
    )]);
    assert!(matches!(
        PrecomputedSighashData::new_zip244_with_context(data, &(), &context),
        Err(super::sighash::Zip244Error::Digest(
            V7DigestError::MissingPqInputContext {
                expected: 0,
                supplied: 1
            }
        ))
    ));
}

#[cfg(all(feature = "sapling", feature = "orchard"))]
#[test]
fn pq_vectors_pass_the_transaction_local_rules() {
    for vector in corpus::TEST_VECTORS {
        let tx = TransactionBytes::read(vector.tx)
            .unwrap()
            .validate_v7()
            .unwrap_or_else(|error| panic!("{}: {error:?}", vector.name));
        assert_eq!(hex::encode(tx.txid().as_ref()), hex::encode(vector.txid));
    }
}
