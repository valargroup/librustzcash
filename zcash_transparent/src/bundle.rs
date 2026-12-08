//! Structs representing the components within Zcash transactions.

use alloc::vec::Vec;
use core::fmt::{self, Debug};
use zcash_script::{script, solver};

use crate::address::{Script, TransparentAddress};

pub trait Authorization: Debug {
    type ScriptSig: Debug + Clone + PartialEq;
}

/// Marker type for a bundle without authorizing data.
#[derive(Clone, Copy, Debug)]
pub struct EffectsOnly;

impl Authorization for EffectsOnly {
    type ScriptSig = ();
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Authorized;

impl Authorization for Authorized {
    type ScriptSig = Script;
}

pub trait MapAuth<A: Authorization, B: Authorization> {
    fn map_script_sig(&self, s: A::ScriptSig) -> B::ScriptSig;
    fn map_authorization(&self, s: A) -> B;
}

/// The identity map.
impl MapAuth<Authorized, Authorized> for () {
    fn map_script_sig(
        &self,
        s: <Authorized as Authorization>::ScriptSig,
    ) -> <Authorized as Authorization>::ScriptSig {
        s
    }

    fn map_authorization(&self, s: Authorized) -> Authorized {
        s
    }
}

/// The transparent part of a transaction: its legacy inputs and outputs, its
/// post-quantum (PQ) inputs and outputs, and the authorizing data `A`.
///
/// Only a version 7 transaction can carry PQ inputs and outputs. Legacy and PQ outputs
/// share one outpoint space: legacy output `i` has index `i`, and PQ output `j` has index
/// `vout.len() + j`. See [`Bundle::pq_output_index`].
///
/// `V` is the type of the value of each output; see [`TxOut`].
#[derive(Debug, Clone, PartialEq)]
pub struct Bundle<A: Authorization, V> {
    pub vin: Vec<TxIn<A>>,
    pub vout: Vec<TxOut<V>>,
    /// The PQ inputs, each of which spends a PQ coin.
    pub pq_vin: Vec<PqTxIn<A>>,
    /// The PQ outputs, each of which creates a PQ coin.
    pub pq_vout: Vec<PqTxOut<V>>,
    pub authorization: A,
}

impl<A: Authorization, V> Bundle<A, V> {
    #[allow(deprecated)]
    pub fn map_authorization<B: Authorization, F: MapAuth<A, B>>(self, f: F) -> Bundle<B, V> {
        Bundle {
            vin: self
                .vin
                .into_iter()
                .map(|txin| {
                    TxIn::from_parts(
                        txin.prevout,
                        f.map_script_sig(txin.script_sig),
                        txin.sequence,
                    )
                })
                .collect(),
            vout: self.vout,
            pq_vin: self
                .pq_vin
                .into_iter()
                .map(|txin| {
                    PqTxIn::from_parts(
                        txin.prevout,
                        f.map_script_sig(txin.script_sig),
                        txin.sequence,
                    )
                })
                .collect(),
            pq_vout: self.pq_vout,
            authorization: f.map_authorization(self.authorization),
        }
    }

    /// Returns `true` if the bundle has no legacy or PQ inputs and no legacy or PQ
    /// outputs.
    pub fn is_empty(&self) -> bool {
        self.vin.is_empty()
            && self.vout.is_empty()
            && self.pq_vin.is_empty()
            && self.pq_vout.is_empty()
    }

    /// Returns `true` if the bundle has a legacy or a PQ input.
    pub fn has_inputs(&self) -> bool {
        !(self.vin.is_empty() && self.pq_vin.is_empty())
    }

    /// Returns `true` if the bundle has a PQ input or a PQ output.
    pub fn has_pq_entries(&self) -> bool {
        !(self.pq_vin.is_empty() && self.pq_vout.is_empty())
    }

    /// Returns the output index of PQ output `j`: the number of legacy outputs plus `j`.
    ///
    /// Returns `None` if the bundle has no PQ output `j`, or if the index does not fit in
    /// an outpoint's 32 bits.
    pub fn pq_output_index(&self, j: usize) -> Option<u32> {
        if j >= self.pq_vout.len() {
            return None;
        }
        self.vout
            .len()
            .checked_add(j)
            .and_then(|index| u32::try_from(index).ok())
    }
}

/// A pointer to a transparent Zcash transaction output.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    /// The txid of the transaction containing the output being pointed to.
    pub(crate) hash: [u8; 32],
    /// The index of the output being pointed to within its transaction.
    pub(crate) n: u32,
}

impl fmt::Debug for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The txid is shown as byte-reversed hex, which is the form that RPC methods and
        // block explorers use.
        let mut txid = self.hash;
        txid.reverse();
        f.debug_struct("OutPoint")
            .field("hash", &hex::encode(txid))
            .field("n", &self.n)
            .finish()
    }
}

impl OutPoint {
    /// Returns the null [`OutPoint`] in the Bitcoin sense:
    /// - the txid is set to all-zeroes, and
    /// - the output index is set to [`u32::MAX`].
    pub const NULL: OutPoint = OutPoint {
        hash: [0u8; 32],
        n: u32::MAX,
    };

    /// Constructs an `OutPoint` for the output at index `n` in the transaction
    /// with txid `hash`.
    ///
    /// `hash` is the txid in its internal byte order, as it appears in the transaction
    /// encoding. That is the reverse of the hex form that RPC methods and block explorers
    /// show.
    pub const fn new(hash: [u8; 32], n: u32) -> Self {
        OutPoint { hash, n }
    }

    /// Constructs a fake `OutPoint` for use in tests.
    #[cfg(any(test, feature = "test-dependencies"))]
    pub const fn fake() -> Self {
        OutPoint {
            hash: [1u8; 32],
            n: 1,
        }
    }

    /// Returns the output index of this `OutPoint`.
    pub fn n(&self) -> u32 {
        self.n
    }

    /// Returns the txid of the transaction containing this `OutPoint`, in internal byte
    /// order. That is the reverse of its displayed hex form.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TxIn<A: Authorization> {
    #[deprecated(since = "0.4.1", note = "use the prevout() accessor instead.")]
    pub prevout: OutPoint,
    #[deprecated(since = "0.4.1", note = "use the script_sig() accessor instead.")]
    pub script_sig: A::ScriptSig,
    #[deprecated(since = "0.4.1", note = "use the sequence() accessor instead.")]
    pub sequence: u32,
}

#[allow(deprecated)]
impl<A: Authorization> TxIn<A> {
    /// Constructs a new [`TxIn`] from its constituent parts.
    pub fn from_parts(prevout: OutPoint, script_sig: A::ScriptSig, sequence: u32) -> Self {
        Self {
            prevout,
            script_sig,
            sequence,
        }
    }

    /// Accessor for the previous transparent output that this input spends.
    pub fn prevout(&self) -> &OutPoint {
        &self.prevout
    }

    /// The signature being used to spend the input.
    pub fn script_sig(&self) -> &A::ScriptSig {
        &self.script_sig
    }

    /// The sequence number of the input (no Zcash protocol use as of NU6).
    pub fn sequence(&self) -> u32 {
        self.sequence
    }
}

/// A transparent transaction output.
///
/// `V` is the type of the output's value. This crate stores and returns the value
/// without interpreting it. A Zcash consumer instantiates `V` with a type that represents
/// a non-negative amount of zatoshis, such as `zcash_protocol::value::Zatoshis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut<V> {
    #[deprecated(since = "0.4.1", note = "use the value() accessor instead.")]
    pub value: V,
    #[deprecated(since = "0.4.1", note = "use the script_pubkey() accessor instead.")]
    pub script_pubkey: Script,
}

#[allow(deprecated)]
impl<V> TxOut<V> {
    // Constructs a new `TxOut` from its constituent parts.
    pub fn new(value: V, script_pubkey: Script) -> Self {
        Self {
            value,
            script_pubkey,
        }
    }

    /// Returns the address to which the TxOut was sent, if this is a valid P2SH or P2PKH output.
    pub fn recipient_address(&self) -> Option<TransparentAddress> {
        self.script_kind()
            .as_ref()
            .and_then(TransparentAddress::from_script_kind)
    }

    pub fn script_pubkey(&self) -> &Script {
        &self.script_pubkey
    }

    /// Returns the kind of script to which the TxOut was sent, if this is a valid output.
    pub fn script_kind(&self) -> Option<solver::ScriptKind> {
        script::PubKey::parse(&self.script_pubkey.0)
            .ok()
            .as_ref()
            .and_then(solver::standard)
    }
}

#[allow(deprecated)]
impl<V: Copy> TxOut<V> {
    /// Returns the value of this output.
    pub fn value(&self) -> V {
        self.value
    }
}

/// The length in bytes of the commitment of a [`PqTxOut`].
pub const PQ_COMMITMENT_LEN: usize = 32;

/// The format of a [`PqTxOut`]: how its commitment is computed and which rules spend it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqFormat(u8);

impl PqFormat {
    /// Format 0, whose commitment is the SHA-256 hash of the committed script.
    pub const ZERO: PqFormat = PqFormat(0);

    /// Constructs a format from its encoding.
    pub const fn from_u8(value: u8) -> Self {
        PqFormat(value)
    }

    /// Returns the encoding of this format.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

/// The signature scheme of a [`PqTxOut`], within its [`PqFormat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqScheme(u8);

impl PqScheme {
    /// Scheme 1 of format 0: Bonsai.
    pub const BONSAI: PqScheme = PqScheme(1);

    /// Constructs a scheme from its encoding.
    pub const fn from_u8(value: u8) -> Self {
        PqScheme(value)
    }

    /// Returns the encoding of this scheme.
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

/// A post-quantum (PQ) transparent input: the outpoint of the PQ coin it spends, its
/// `scriptSig`, and its sequence number.
///
/// A PQ input's `scriptSig` is its input script: the spend's arguments followed by the
/// script that the spent coin's commitment commits to.
#[derive(Debug, Clone, PartialEq)]
pub struct PqTxIn<A: Authorization> {
    pub(crate) prevout: OutPoint,
    pub(crate) script_sig: A::ScriptSig,
    pub(crate) sequence: u32,
}

impl<A: Authorization> PqTxIn<A> {
    /// Constructs a PQ input from its constituent parts.
    pub fn from_parts(prevout: OutPoint, script_sig: A::ScriptSig, sequence: u32) -> Self {
        Self {
            prevout,
            script_sig,
            sequence,
        }
    }

    /// Returns the outpoint of the PQ coin that this input spends.
    pub fn prevout(&self) -> &OutPoint {
        &self.prevout
    }

    /// Returns the input script.
    pub fn script_sig(&self) -> &A::ScriptSig {
        &self.script_sig
    }

    /// Returns the sequence number of the input.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }
}

/// A post-quantum (PQ) transparent output: a value, and the lock that a spend must
/// satisfy, which is a format, a signature scheme within that format, and a commitment.
///
/// A PQ output has no script. A spend reveals the script that the commitment commits to.
/// The same type describes the PQ coin that a PQ input spends.
///
/// `V` is the type of the output's value; see [`TxOut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqTxOut<V> {
    pub(crate) value: V,
    pub(crate) format: PqFormat,
    pub(crate) scheme: PqScheme,
    pub(crate) commitment: [u8; PQ_COMMITMENT_LEN],
}

impl<V> PqTxOut<V> {
    /// Constructs a PQ output from its constituent parts.
    ///
    /// This does not check that `format` and `scheme` are a pair that consensus rules
    /// define.
    pub fn new(
        value: V,
        format: PqFormat,
        scheme: PqScheme,
        commitment: [u8; PQ_COMMITMENT_LEN],
    ) -> Self {
        Self {
            value,
            format,
            scheme,
            commitment,
        }
    }

    /// Returns the format of the output.
    pub fn format(&self) -> PqFormat {
        self.format
    }

    /// Returns the signature scheme of the output, within its format.
    pub fn scheme(&self) -> PqScheme {
        self.scheme
    }

    /// Returns the commitment to the script that a spend must reveal and satisfy.
    pub fn commitment(&self) -> &[u8; PQ_COMMITMENT_LEN] {
        &self.commitment
    }

    /// Returns `true` if consensus rules define the output's format and scheme pair.
    ///
    /// The only defined pair is [`PqFormat::ZERO`] with [`PqScheme::BONSAI`]. A
    /// transaction with an output of any other pair is invalid.
    pub fn has_defined_lock(&self) -> bool {
        self.format == PqFormat::ZERO && self.scheme == PqScheme::BONSAI
    }
}

impl<V: Copy> PqTxOut<V> {
    /// Returns the value of this output.
    pub fn value(&self) -> V {
        self.value
    }
}

#[cfg(any(test, feature = "test-dependencies"))]
pub mod testing {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::select;
    use zcash_script::script;

    use crate::address::Script;

    use super::{Authorized, Bundle, OutPoint, PqFormat, PqScheme, PqTxIn, PqTxOut, TxIn, TxOut};

    pub const VALID_OPCODES: [u8; 8] = [
        0x00, // OP_0,
        0x51, // OP_1,
        0x52, // OP_2,
        0x53, // OP_3,
        0xac, // OP_CHECKSIG,
        0x63, // OP_IF,
        0x65, // OP_VERIF,
        0x6a, // OP_RETURN,
    ];

    prop_compose! {
        pub fn arb_outpoint()(hash in prop::array::uniform32(0u8..), n in 0..100u32) -> OutPoint {
            OutPoint::new(hash, n)
        }
    }

    prop_compose! {
        pub fn arb_script_sig()(v in vec(select(&VALID_OPCODES[..]), 1..256)) -> Script {
            Script(script::Code(v))
        }
    }

    prop_compose! {
        pub fn arb_script_pubkey()(v in vec(select(&VALID_OPCODES[..]), 1..256)) -> Script {
            Script(script::Code(v))
        }
    }

    prop_compose! {
        pub fn arb_txin()(
            prevout in arb_outpoint(),
            script_sig in arb_script_sig(),
            sequence in any::<u32>()
        ) -> TxIn<Authorized> {
            TxIn::from_parts(prevout, script_sig, sequence)
        }
    }

    /// Generates an arbitrary [`TxOut`] whose value is drawn from `arb_value`.
    pub fn arb_txout<V: core::fmt::Debug>(
        arb_value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = TxOut<V>> {
        (arb_value, arb_script_pubkey())
            .prop_map(|(value, script_pubkey)| TxOut::new(value, script_pubkey))
    }

    /// Generates an arbitrary authorized bundle whose output values are drawn from
    /// `arb_value`, or `None` if the generated bundle would be empty.
    ///
    /// The bundle has no post-quantum inputs or outputs, so it fits every transaction
    /// version. See [`arb_bundle_with_pq`].
    pub fn arb_bundle<V: core::fmt::Debug>(
        arb_value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = Option<Bundle<Authorized, V>>> {
        (vec(arb_txin(), 0..10), vec(arb_txout(arb_value), 0..10)).prop_map(|(vin, vout)| {
            if vin.is_empty() && vout.is_empty() {
                None
            } else {
                Some(Bundle {
                    vin,
                    vout,
                    pq_vin: vec![],
                    pq_vout: vec![],
                    authorization: Authorized,
                })
            }
        })
    }

    prop_compose! {
        /// Generates an arbitrary post-quantum input.
        pub fn arb_pq_txin()(
            prevout in arb_outpoint(),
            script_sig in arb_script_sig(),
            sequence in any::<u32>()
        ) -> PqTxIn<Authorized> {
            PqTxIn::from_parts(prevout, script_sig, sequence)
        }
    }

    /// Generates an arbitrary post-quantum output of format 0 and scheme Bonsai, the only
    /// pair that consensus rules define, whose value is drawn from `arb_value`.
    pub fn arb_pq_txout<V: core::fmt::Debug>(
        arb_value: impl Strategy<Value = V>,
    ) -> impl Strategy<Value = PqTxOut<V>> {
        (arb_value, prop::array::uniform32(any::<u8>())).prop_map(|(value, commitment)| {
            PqTxOut::new(value, PqFormat::ZERO, PqScheme::BONSAI, commitment)
        })
    }

    /// Generates an arbitrary authorized bundle with legacy and post-quantum inputs and
    /// outputs, whose output values are drawn from `arb_value`, or `None` if the generated
    /// bundle would be empty.
    ///
    /// Only a version 7 transaction can carry post-quantum inputs and outputs.
    pub fn arb_bundle_with_pq<V: core::fmt::Debug + 'static>(
        arb_value: impl Strategy<Value = V> + 'static,
    ) -> impl Strategy<Value = Option<Bundle<Authorized, V>>> {
        let arb_value = arb_value.boxed();
        (
            vec(arb_txin(), 0..10),
            vec(arb_txout(arb_value.clone()), 0..10),
            vec(arb_pq_txin(), 0..4),
            vec(arb_pq_txout(arb_value), 0..4),
        )
            .prop_map(|(vin, vout, pq_vin, pq_vout)| {
                let bundle = Bundle {
                    vin,
                    vout,
                    pq_vin,
                    pq_vout,
                    authorization: Authorized,
                };
                (!bundle.is_empty()).then_some(bundle)
            })
    }
}

#[cfg(test)]
mod tests {
    use zcash_script::script;

    use super::{
        Authorization, Authorized, Bundle, MapAuth, OutPoint, PQ_COMMITMENT_LEN, PqFormat,
        PqScheme, PqTxIn, PqTxOut, TxOut,
    };
    use crate::{
        address::{Script, TransparentAddress},
        builder::TransparentBuilder,
    };

    /// A value type that implements nothing but `Debug`.
    #[derive(Debug)]
    struct OpaqueValue;

    /// An arbitrary public key hash for a recipient address.
    const RECIPIENT_PUBKEY_HASH: [u8; 20] = [7; 20];

    #[test]
    fn building_a_bundle_does_not_copy_the_value() {
        let recipient = TransparentAddress::PublicKeyHash(RECIPIENT_PUBKEY_HASH);
        let mut builder = TransparentBuilder::<OpaqueValue>::empty();
        builder.add_output(&recipient, OpaqueValue).unwrap();

        let bundle = builder.build().unwrap();
        assert_eq!(bundle.vout.len(), 1);
        assert_eq!(bundle.vout[0].recipient_address(), Some(recipient));
    }

    /// The first byte of the txid in the test below. It is the last byte of the txid as
    /// displayed.
    const FIRST_TXID_BYTE: u8 = 0x01;

    /// The last byte of the txid in the test below. It is the first byte of the txid as
    /// displayed.
    const LAST_TXID_BYTE: u8 = 0xff;

    /// The output index in the test below.
    const OUTPUT_INDEX: u32 = 7;

    /// The number of zero bytes between the first and last bytes of the 32-byte txid.
    const MIDDLE_TXID_BYTES: usize = 30;

    #[test]
    fn outpoint_debug_shows_the_txid_as_byte_reversed_hex() {
        let mut hash = [0u8; 32];
        hash[0] = FIRST_TXID_BYTE;
        hash[hash.len() - 1] = LAST_TXID_BYTE;
        let outpoint = OutPoint::new(hash, OUTPUT_INDEX);

        assert_eq!(
            format!("{outpoint:?}"),
            format!(
                "OutPoint {{ hash: \"ff{}01\", n: {OUTPUT_INDEX} }}",
                "00".repeat(MIDDLE_TXID_BYTES)
            )
        );
    }

    /// A bundle with `legacy_outputs` legacy outputs, `pq_outputs` PQ outputs and one PQ
    /// input.
    fn pq_bundle(legacy_outputs: usize, pq_outputs: usize) -> Bundle<Authorized, u64> {
        Bundle {
            vin: vec![],
            vout: vec![TxOut::new(1, Script::default()); legacy_outputs],
            pq_vin: vec![PqTxIn::from_parts(
                OutPoint::fake(),
                Script(script::Code(vec![0x51])),
                u32::MAX,
            )],
            pq_vout: vec![
                PqTxOut::new(2, PqFormat::ZERO, PqScheme::BONSAI, [3; PQ_COMMITMENT_LEN]);
                pq_outputs
            ],
            authorization: Authorized,
        }
    }

    #[test]
    fn pq_outputs_are_numbered_after_the_legacy_outputs() {
        let bundle = pq_bundle(3, 2);
        assert_eq!(bundle.pq_output_index(0), Some(3));
        assert_eq!(bundle.pq_output_index(1), Some(4));
        assert_eq!(bundle.pq_output_index(2), None);

        let pq_only = pq_bundle(0, 1);
        assert_eq!(pq_only.pq_output_index(0), Some(0));
        assert_eq!(pq_only.pq_output_index(1), None);
    }

    #[test]
    fn emptiness_and_inputs_count_both_kinds() {
        let bundle = pq_bundle(0, 0);
        assert!(!bundle.is_empty());
        assert!(bundle.has_inputs());
        assert!(bundle.has_pq_entries());

        let outputs_only = Bundle::<Authorized, u64> {
            pq_vin: vec![],
            ..pq_bundle(0, 1)
        };
        assert!(!outputs_only.is_empty());
        assert!(!outputs_only.has_inputs());
        assert!(outputs_only.has_pq_entries());

        let empty = Bundle::<Authorized, u64> {
            pq_vout: vec![],
            ..outputs_only
        };
        assert!(empty.is_empty());
        assert!(!empty.has_pq_entries());
    }

    /// Maps every `scriptSig` to its length.
    struct ScriptLengths;

    /// An authorization state whose `scriptSig` is a length.
    #[derive(Debug, Clone, PartialEq)]
    struct Lengths;

    impl Authorization for Lengths {
        type ScriptSig = usize;
    }

    impl MapAuth<Authorized, Lengths> for ScriptLengths {
        fn map_script_sig(&self, s: Script) -> usize {
            s.0.0.len()
        }

        fn map_authorization(&self, _: Authorized) -> Lengths {
            Lengths
        }
    }

    #[test]
    fn mapping_the_authorization_maps_pq_script_sigs() {
        let bundle = pq_bundle(1, 1).map_authorization(ScriptLengths);
        assert_eq!(bundle.pq_vin.len(), 1);
        assert_eq!(*bundle.pq_vin[0].script_sig(), 1);
        assert_eq!(bundle.pq_vin[0].prevout(), &OutPoint::fake());
        assert_eq!(bundle.pq_vin[0].sequence(), u32::MAX);
        assert_eq!(bundle.pq_vout.len(), 1);
    }
}
