use blake2b_simd::{Hash as Blake2bHash, Params};
use corez::io::Write;

use alloc::vec::Vec;

use ::transparent::{
    bundle::{self as transparent, PqTxOut, TxOut},
    sighash::{
        SIGHASH_ANYONECANPAY, SIGHASH_MASK, SIGHASH_NONE, SIGHASH_SINGLE,
        TransparentAuthorizingContext,
    },
};
use zcash_encoding::Array;
use zcash_protocol::value::Zatoshis;

use crate::{
    encoding::StateWrite,
    transaction::{
        Authorization, TransactionData, TransparentDigests, TxVersion, Zip244Digests,
        coinbase::transparent_bundle_is_coinbase,
        components::transparent::{write_outpoint, write_pq_output, write_script},
        sighash::SignableInput,
        txid::{
            ZCASH_TRANSPARENT_HASH_PERSONALIZATION, hash_transparent_txid_data, to_hash,
            transparent_outputs_hash, transparent_prevout_hash, transparent_sequence_hash,
        },
        zip248::V7DigestError,
    },
};

const ZCASH_TRANSPARENT_INPUT_HASH_PERSONALIZATION: &[u8; 16] = b"Zcash___TxInHash";
const ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxTrAmountsHash";
const ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxTrScriptsHash";
const ZCASH_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION: &[u8; 16] = b"ZTxPqSpentOutHsh";

fn hasher(personal: &[u8; 16]) -> StateWrite {
    StateWrite(Params::new().hash_length(32).personal(personal).to_state())
}

/// Digests over the transparent input amounts and `scriptPubKey`s that every [ZIP 244]
/// signature hash of a transaction shares.
///
/// [ZIP 244]: https://zips.z.cash/zip-0244#s-2c-amounts-sig-digest
///
/// For version 7 this also holds the post-quantum (PQ) outputs that the PQ inputs spend,
/// which PQ signature contexts include, and their digest, which every signature commits
/// to.
#[derive(Clone, Debug)]
pub(crate) struct TransparentInputsDigests {
    amounts: Blake2bHash,
    scripts: Blake2bHash,
    pq_spent_outputs: Vec<PqTxOut<Zatoshis>>,
    pq_spent_outputs_digest: Blake2bHash,
}

/// Computes [ZIP 248 §S.4b]: the spent PQ outputs, in PQ input order, without a count
/// prefix.
///
/// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq_spent_outputs_digest
fn pq_spent_outputs_digest(pq_spent_outputs: &[PqTxOut<Zatoshis>]) -> Blake2bHash {
    let mut h = hasher(ZCASH_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION);
    for output in pq_spent_outputs {
        write_pq_output(&mut h, output).expect("writing to a hasher is infallible");
    }
    h.finalize()
}

impl TransparentInputsDigests {
    /// Computes the digests for the inputs of `bundle`, in time linear in the number of
    /// inputs.
    fn new<A: transparent::Authorization>(
        bundle: &transparent::Bundle<A, Zatoshis>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Self, V7DigestError> {
        let input_amounts = context.input_amounts();
        let input_scripts = context.input_scriptpubkeys();
        if input_amounts.len() != bundle.vin.len() || input_scripts.len() != bundle.vin.len() {
            return Err(V7DigestError::MissingTransparentInputContext {
                expected: bundle.vin.len(),
                amounts: input_amounts.len(),
                scripts: input_scripts.len(),
            });
        }
        if let Some(outpoints) = context.input_outpoints() {
            if outpoints.len() != bundle.vin.len() {
                return Err(V7DigestError::MismatchedTransparentInputContext {
                    index: outpoints.len().min(bundle.vin.len()),
                });
            }
            for (index, (outpoint, input)) in outpoints.iter().zip(&bundle.vin).enumerate() {
                if outpoint != input.prevout() {
                    return Err(V7DigestError::MismatchedTransparentInputContext { index });
                }
            }
        }
        let pq_spent_outputs = context.pq_spent_outputs();
        if pq_spent_outputs.len() != bundle.pq_vin.len() {
            return Err(V7DigestError::MissingPqInputContext {
                expected: bundle.pq_vin.len(),
                supplied: pq_spent_outputs.len(),
            });
        }
        if let Some(outpoints) = context.pq_input_outpoints() {
            if outpoints.len() != bundle.pq_vin.len() {
                return Err(V7DigestError::MismatchedPqInputContext {
                    index: outpoints.len().min(bundle.pq_vin.len()),
                });
            }
            for (index, (outpoint, input)) in outpoints.iter().zip(&bundle.pq_vin).enumerate() {
                if outpoint != input.prevout() {
                    return Err(V7DigestError::MismatchedPqInputContext { index });
                }
            }
        }
        let mut amounts = hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION);
        Array::write(&mut amounts, input_amounts, |w, amount| {
            w.write_all(&amount.to_i64_le_bytes())
        })
        .unwrap();

        let mut scripts = hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION);
        Array::write(&mut scripts, input_scripts, |w, script| {
            write_script(w, script)
        })
        .unwrap();

        Ok(TransparentInputsDigests {
            amounts: amounts.finalize(),
            scripts: scripts.finalize(),
            pq_spent_outputs_digest: pq_spent_outputs_digest(&pq_spent_outputs),
            pq_spent_outputs,
        })
    }

    /// Computes the digests for `bundle` if a [ZIP 244] signature hash of a transaction
    /// containing `bundle` commits to them.
    ///
    /// Returns `None` if `bundle` has no inputs, or is a pre-v7 coinbase bundle.
    /// Version 7 determines coinbase status from a separate bundle, not a null prevout,
    /// and a version 7 bundle with only PQ inputs has digests.
    ///
    /// [ZIP 244]: https://zips.z.cash/zip-0244#s-2-transparent-sig-digest
    pub(crate) fn for_bundle<A: transparent::Authorization>(
        version: TxVersion,
        bundle: &transparent::Bundle<A, Zatoshis>,
        context: &impl TransparentAuthorizingContext<Zatoshis>,
    ) -> Result<Option<Self>, V7DigestError> {
        if version == TxVersion::V7 {
            return Self::new(bundle, context)
                .map(|digests| bundle.has_inputs().then_some(digests));
        }
        let _ = version;
        if transparent_bundle_is_coinbase(bundle) {
            Ok(None)
        } else {
            Self::new(bundle, context).map(|digests| (!bundle.vin.is_empty()).then_some(digests))
        }
    }

    /// Returns the digests of a transaction with no transparent inputs: a personalized
    /// hash of the empty byte array for each field.
    pub(crate) fn empty() -> Self {
        TransparentInputsDigests {
            amounts: hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION).finalize(),
            scripts: hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize(),
            pq_spent_outputs: Vec::new(),
            pq_spent_outputs_digest: pq_spent_outputs_digest(&[]),
        }
    }

    /// Returns [ZIP 248 §S.3] amounts sig digest.
    ///
    /// [ZIP 248 §S.3]: https://zips.z.cash/zip-0248#s-3-amounts_sig_digest
    pub(crate) fn amounts(&self) -> &Blake2bHash {
        &self.amounts
    }

    /// Returns [ZIP 248 §S.4] scriptpubkeys sig digest.
    ///
    /// [ZIP 248 §S.4]: https://zips.z.cash/zip-0248#s-4-scriptpubkeys_sig_digest
    pub(crate) fn scripts(&self) -> &Blake2bHash {
        &self.scripts
    }

    /// Returns the PQ outputs that the PQ inputs spend, in PQ input order.
    pub(crate) fn pq_spent_outputs(&self) -> &[PqTxOut<Zatoshis>] {
        &self.pq_spent_outputs
    }

    /// Returns [ZIP 248 §S.4b] PQ spent outputs digest.
    ///
    /// [ZIP 248 §S.4b]: https://zips.z.cash/zip-0248#s-4b-pq_spent_outputs_digest
    pub(crate) fn pq_spent_outputs_digest(&self) -> &Blake2bHash {
        &self.pq_spent_outputs_digest
    }
}

/// Implements [ZIP 244 section S.2](https://zips.z.cash/zip-0244#s-2-transparent-sig-digest).
///
/// `inputs_digests` are the digests of the inputs of the bundle in `tx_data`, as computed
/// by [`TransparentInputsDigests::for_bundle`]. They are required for non-coinbase
/// inputs unless `SIGHASH_ANYONECANPAY` is selected.
pub(super) fn transparent_sig_digest<A: transparent::Authorization>(
    tx_data: Option<(
        &transparent::Bundle<A, Zatoshis>,
        &TransparentDigests<Blake2bHash>,
    )>,
    inputs_digests: Option<&TransparentInputsDigests>,
    input: &SignableInput<'_>,
) -> Blake2bHash {
    transparent_sig_digest_inner(tx_data, inputs_digests, input)
}

fn transparent_sig_digest_inner<A: transparent::Authorization>(
    tx_data: Option<(
        &transparent::Bundle<A, Zatoshis>,
        &TransparentDigests<Blake2bHash>,
    )>,
    inputs_digests: Option<&TransparentInputsDigests>,
    input: &SignableInput<'_>,
) -> Blake2bHash {
    match tx_data {
        // No transparent inputs or outputs.
        None => hash_transparent_txid_data(None),
        // No transparent inputs, or coinbase.
        Some((bundle, txid_digests))
            if transparent_bundle_is_coinbase(bundle) || bundle.vin.is_empty() =>
        {
            hash_transparent_txid_data(Some(txid_digests))
        }
        // Some transparent inputs, and not coinbase.
        Some((bundle, txid_digests)) => {
            let hash_type = input.hash_type();
            let flag_anyonecanpay = hash_type & SIGHASH_ANYONECANPAY != 0;
            let flag_single = hash_type & SIGHASH_MASK == SIGHASH_SINGLE;
            let flag_none = hash_type & SIGHASH_MASK == SIGHASH_NONE;

            let prevouts_digest = if flag_anyonecanpay {
                transparent_prevout_hash::<A>(&[])
            } else {
                txid_digests.prevouts_digest
            };

            let (amounts_digest, scripts_digest) = if flag_anyonecanpay {
                (
                    hasher(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION).finalize(),
                    hasher(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION).finalize(),
                )
            } else {
                match inputs_digests {
                    Some(digests) => (digests.amounts, digests.scripts),
                    None => {
                        panic!("signature hashing requires precomputed previous-output context")
                    }
                }
            };

            let sequence_digest = if flag_anyonecanpay {
                transparent_sequence_hash::<A>(&[])
            } else {
                txid_digests.sequence_digest
            };

            let outputs_digest = if let SignableInput::Transparent(input) = input {
                if flag_single {
                    if *input.index() < bundle.vout.len() {
                        transparent_outputs_hash(&[&bundle.vout[*input.index()]])
                    } else {
                        transparent_outputs_hash::<TxOut<Zatoshis>>(&[])
                    }
                } else if flag_none {
                    transparent_outputs_hash::<TxOut<Zatoshis>>(&[])
                } else {
                    txid_digests.outputs_digest
                }
            } else {
                txid_digests.outputs_digest
            };

            //S.2g.i:   prevout      (field encoding)
            //S.2g.ii:  value        (8-byte signed little-endian)
            //S.2g.iii: scriptPubKey (field encoding)
            //S.2g.iv:  nSequence    (4-byte unsigned little-endian)
            let mut ch = hasher(ZCASH_TRANSPARENT_INPUT_HASH_PERSONALIZATION);
            if let SignableInput::Transparent(input) = input {
                let txin = &bundle.vin[*input.index()];
                write_outpoint(&mut ch, txin.prevout()).unwrap();
                ch.write_all(&input.value().to_i64_le_bytes()).unwrap();
                write_script(&mut ch, input.script_pubkey()).unwrap();
                ch.write_all(&txin.sequence().to_le_bytes()).unwrap();
            }
            let txin_sig_digest = ch.finalize();

            let mut h = hasher(ZCASH_TRANSPARENT_HASH_PERSONALIZATION);
            h.write_all(&[hash_type]).unwrap();
            h.write_all(prevouts_digest.as_bytes()).unwrap();
            h.write_all(amounts_digest.as_bytes()).unwrap();
            h.write_all(scripts_digest.as_bytes()).unwrap();
            h.write_all(sequence_digest.as_bytes()).unwrap();
            h.write_all(outputs_digest.as_bytes()).unwrap();
            h.write_all(txin_sig_digest.as_bytes()).unwrap();
            h.finalize()
        }
    }
}

/// Implements the [Signature Digest section of ZIP 244](https://zips.z.cash/zip-0244#signature-digest),
/// using the `txid_parts` and transparent `inputs_digests` of `tx`.
pub(crate) fn v5_signature_hash<
    TA: transparent::Authorization,
    A: Authorization<TransparentAuth = TA>,
>(
    tx: &TransactionData<A>,
    signable_input: &SignableInput<'_>,
    txid_parts: &Zip244Digests<Blake2bHash>,
    inputs_digests: Option<&TransparentInputsDigests>,
) -> Blake2bHash {
    // The caller must provide the transparent digests if and only if the transaction has a
    // transparent component.
    assert_eq!(
        tx.transparent_bundle().is_some(),
        txid_parts.transparent_digests.is_some()
    );

    to_hash(
        tx.version,
        tx.consensus_branch_id,
        txid_parts.header_digest,
        transparent_sig_digest(
            tx.transparent_bundle()
                .zip(txid_parts.transparent_digests.as_ref()),
            inputs_digests,
            signable_input,
        ),
        txid_parts.sapling_digest,
        txid_parts.orchard_digest,
    )
}
