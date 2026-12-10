//! Winterfell FRI-based STARK prover and verifier for SIP-0002 Swap & Melt transactions.

use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f64::BaseElement, FieldElement},
    matrix::ColMatrix,
    verify, AcceptableOptions, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, FieldExtension, PartitionOptions, Proof,
    ProofOptions, Prover, StarkDomain, TraceInfo, TracePolyTable, TraceTable,
};

use crate::air::{required_trace_length, AirPublicInputs, SwapMeltAir, NUM_COLS};
use crate::error::ZkError;
use crate::trace::build_swap_melt_trace;
use crate::types::{StarkProofBytes, SwapMeltPublicInputs, SwapMeltWitness};

type Blake3Hash = Blake3_256<BaseElement>;
type Blake3Coin = DefaultRandomCoin<Blake3Hash>;
type Blake3Vc = MerkleTree<Blake3Hash>;

/// Minimum conjectured STARK security level (bits) accepted by the verifier.
pub const MIN_CONJECTURED_SECURITY_BITS: u32 = 100;

/// Pinned STARK / FRI protocol bounds enforced by `verify_swap_melt`.
pub const REQUIRED_BLOWUP_FACTOR: usize = 32;
pub const MIN_NUM_QUERIES: usize = 16;
pub const MIN_GRINDING_FACTOR: u32 = 20;
pub const REQUIRED_FRI_FOLDING_FACTOR: usize = 8;
pub const MAX_FRI_REMAINDER_DEGREE: usize = 255;

/// Deterministic STARK proof options guaranteeing >= 100-bit conjectured security
/// (`16 * log2(32) + 21 - 1 = 100` bits per Winterfell's `ConjecturedSecurity`)
/// and proof sizes strictly <= 65,536 bytes across all transaction sizes (1..=4 in, 0..=4 out).
pub fn default_proof_options() -> ProofOptions {
    ProofOptions::new(
        MIN_NUM_QUERIES,             // 16 queries -> 16 * 5 = 80 query bits
        REQUIRED_BLOWUP_FACTOR,      // 32 (plenty of headroom for max constraint degree 4)
        21, // 2^21 PoW grinding -> 80 + 21 - 1 = 100 bits conjectured security
        FieldExtension::Quadratic, // 128-bit extension field over 64-bit Goldilocks
        REQUIRED_FRI_FOLDING_FACTOR, // 8
        MAX_FRI_REMAINDER_DEGREE, // 255
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

struct SwapMeltProver {
    pub_inputs: AirPublicInputs,
    options: ProofOptions,
}

impl Prover for SwapMeltProver {
    type BaseField = BaseElement;
    type Air = SwapMeltAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3Hash;
    type VC = Blake3Vc;
    type RandomCoin = Blake3Coin;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> AirPublicInputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Generate a genuine post-quantum FRI-based STARK proof (`suite_id = 0x01: PQ-STARK-BLAKE3`)
/// for a SIP-0002 swap or melt transaction.
pub fn prove_swap_melt(
    public_inputs: &SwapMeltPublicInputs,
    witness: &SwapMeltWitness,
) -> Result<StarkProofBytes, ZkError> {
    prove_swap_melt_with_options(public_inputs, witness, default_proof_options())
}

/// Internal helper allowing tests to generate proofs with custom `ProofOptions`.
pub(crate) fn prove_swap_melt_with_options(
    public_inputs: &SwapMeltPublicInputs,
    witness: &SwapMeltWitness,
    options: ProofOptions,
) -> Result<StarkProofBytes, ZkError> {
    let trace = build_swap_melt_trace(public_inputs, witness)?;
    let prover = SwapMeltProver {
        pub_inputs: AirPublicInputs {
            inner: public_inputs.clone(),
        },
        options,
    };
    let proof = prover
        .prove(trace)
        .map_err(|e| ZkError::ProvingFailed(e.to_string()))?;
    let bytes = proof.to_bytes();
    StarkProofBytes::new(bytes)
}

/// Validate `TraceInfo` and `ProofOptions` strictly before passing untrusted proofs
/// into `winterfell::verify`, preventing out-of-bounds panics on malformed trace widths
/// and rejecting weakened FRI/STARK parameters.
fn validate_proof_header(proof: &Proof, expected_len: usize) -> Result<(), ZkError> {
    let trace_info = proof.trace_info();
    if trace_info.width() != NUM_COLS || trace_info.main_trace_width() != NUM_COLS {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected trace width {} (main {}): expected {NUM_COLS}",
            trace_info.width(),
            trace_info.main_trace_width()
        )));
    }
    if trace_info.is_multi_segment() {
        return Err(ZkError::VerificationFailed(
            "unexpected auxiliary trace segments in single-segment SwapMeltAir proof".into(),
        ));
    }
    if !trace_info.meta().is_empty() {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected non-empty trace metadata ({} bytes)",
            trace_info.meta().len()
        )));
    }
    if trace_info.length() != expected_len {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected trace length {}: expected {expected_len}",
            trace_info.length()
        )));
    }

    let opts = proof.options();
    if opts.blowup_factor() != REQUIRED_BLOWUP_FACTOR {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported blowup_factor {}: expected {REQUIRED_BLOWUP_FACTOR}",
            opts.blowup_factor()
        )));
    }
    if opts.num_queries() < MIN_NUM_QUERIES {
        return Err(ZkError::VerificationFailed(format!(
            "insufficient num_queries {}: minimum {MIN_NUM_QUERIES}",
            opts.num_queries()
        )));
    }
    if opts.grinding_factor() < MIN_GRINDING_FACTOR {
        return Err(ZkError::VerificationFailed(format!(
            "insufficient grinding_factor {}: minimum {MIN_GRINDING_FACTOR}",
            opts.grinding_factor()
        )));
    }
    if opts.field_extension() != FieldExtension::Quadratic {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported field extension {:?}: expected Quadratic",
            opts.field_extension()
        )));
    }
    let fri = opts.to_fri_options();
    if fri.folding_factor() != REQUIRED_FRI_FOLDING_FACTOR {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported fri_folding_factor {}: expected {REQUIRED_FRI_FOLDING_FACTOR}",
            fri.folding_factor()
        )));
    }
    if fri.remainder_max_degree() > MAX_FRI_REMAINDER_DEGREE {
        return Err(ZkError::VerificationFailed(format!(
            "fri_remainder_max_degree {} exceeds maximum {MAX_FRI_REMAINDER_DEGREE}",
            fri.remainder_max_degree()
        )));
    }
    if opts.constraint_batching_method() != BatchingMethod::Linear
        || opts.deep_poly_batching_method() != BatchingMethod::Linear
    {
        return Err(ZkError::VerificationFailed(
            "unsupported batching method: expected Linear".into(),
        ));
    }
    if opts.partition_options() != PartitionOptions::new(1, 1) {
        return Err(ZkError::VerificationFailed(
            "unsupported trace partition options".into(),
        ));
    }
    let sec = proof.conjectured_security::<Blake3Hash>();
    if !sec.is_at_least(MIN_CONJECTURED_SECURITY_BITS) {
        return Err(ZkError::VerificationFailed(format!(
            "insufficient conjectured security {} bits: minimum {MIN_CONJECTURED_SECURITY_BITS}",
            sec.bits()
        )));
    }
    Ok(())
}

/// Verify a SIP-0002 Swap & Melt STARK proof against the supplied public inputs.
///
/// Enforces:
/// - Public input bounds (`1..=4` inputs, `0..=4` outputs, distinct nullifiers & commitments,
///   `melt_amount < 2^62`, `fee < 2^62`),
/// - Hard `max_stark_proof_bytes = 65,536` cap (SIP-0002 §8.6),
/// - Strict trace width (`NUM_COLS == 135`), single-segment layout, empty metadata, and
///   canonical trace length matching `(k_in, k_out)`,
/// - Pinned FRI/STARK options (`blowup=32`, `num_queries>=16`, `grinding>=20`, `fold=8`,
///   `Quadratic` extension, `>= 100`-bit conjectured security),
/// - Full FRI + AIR polynomial verification with `bind_digest` constrained both in-circuit
///   and in the BLAKE3 Fiat-Shamir transcript.
pub fn verify_swap_melt(
    public_inputs: &SwapMeltPublicInputs,
    proof_bytes: &StarkProofBytes,
) -> Result<(), ZkError> {
    public_inputs.validate()?;
    if proof_bytes.len() > StarkProofBytes::MAX_LEN {
        return Err(ZkError::ProofTooLarge(
            proof_bytes.len(),
            StarkProofBytes::MAX_LEN,
        ));
    }
    let proof = Proof::from_bytes(proof_bytes.as_bytes())
        .map_err(|e| ZkError::InvalidProofEncoding(e.to_string()))?;

    let expected_len = required_trace_length(
        public_inputs.nullifiers.len(),
        public_inputs.out_commitments.len(),
    );
    validate_proof_header(&proof, expected_len)?;

    let air_pub = AirPublicInputs {
        inner: public_inputs.clone(),
    };
    verify::<SwapMeltAir, Blake3Hash, Blake3Coin, Blake3Vc>(
        proof,
        air_pub,
        &AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY_BITS),
    )
    .map_err(|e| ZkError::VerificationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::crypto::{
        compute_commitment, compute_note_id, compute_nullifier, compute_swap_bind_digest,
        BEARER_LOCK_HASH,
    };
    use scruple_cash_core::merkle::IncrementalMerkleTree;

    use crate::types::{InputNoteWitness, OutputNoteWitness};

    fn sample_swap() -> (SwapMeltPublicInputs, SwapMeltWitness) {
        let fed_id = *blake3::hash(b"scruple-prover-unit-fed").as_bytes();
        let secret = *blake3::hash(b"scruple-prover-unit-secret").as_bytes();
        let note_id = compute_note_id(&secret);
        let cm = compute_commitment(&fed_id, 0, 10_000, &BEARER_LOCK_HASH, &note_id).unwrap();
        let nf = compute_nullifier(&fed_id, 0, &cm, &secret);
        let mut tree = IncrementalMerkleTree::new(0);
        let leaf_index = tree.append(&cm).unwrap();

        let out_nid = compute_note_id(blake3::hash(b"scruple-prover-unit-out").as_bytes());
        let out_cm = compute_commitment(&fed_id, 0, 9_999, &BEARER_LOCK_HASH, &out_nid).unwrap();

        let pub_inputs = SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: tree.root(),
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: compute_swap_bind_digest("req_prover_unit", &[]),
        };
        let witness = SwapMeltWitness {
            inputs: vec![InputNoteWitness {
                secret,
                amount: 10_000,
                leaf_index,
                merkle_path: tree.proof(leaf_index).unwrap().as_array().unwrap(),
            }],
            outputs: vec![OutputNoteWitness {
                out_note_id: out_nid,
                out_amount: 9_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        (pub_inputs, witness)
    }

    #[test]
    fn rejects_malformed_trace_widths_and_metadata_without_panic() {
        let (pub_inputs, witness) = sample_swap();
        let valid_bytes = prove_swap_melt(&pub_inputs, &witness).unwrap();
        let raw = valid_bytes.as_bytes();
        let base_proof = Proof::from_bytes(raw).unwrap();
        assert_eq!(base_proof.trace_info().width(), NUM_COLS);
        assert_eq!(raw[0] as usize, NUM_COLS);
        assert_eq!(raw[1], 0); // aux_segment_width
        assert_eq!(raw[2], 0); // num_aux_segment_rands
        assert_eq!(&raw[4..6], &[0, 0]); // empty trace metadata
        assert!(base_proof
            .conjectured_security::<Blake3Hash>()
            .is_at_least(MIN_CONJECTURED_SECURITY_BITS));

        // 1. Crafted wire proof with width < NUM_COLS (previously panicked in evaluate_transition!)
        let mut narrow_raw = raw.to_vec();
        narrow_raw[0] = (NUM_COLS - 1) as u8;
        let parsed_narrow = Proof::from_bytes(&narrow_raw).expect("wire header must deserialize");
        assert_eq!(parsed_narrow.trace_info().width(), NUM_COLS - 1);
        let narrow_bytes = StarkProofBytes::new(narrow_raw).unwrap();
        let err = verify_swap_melt(&pub_inputs, &narrow_bytes).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("unexpected trace width")),
            "expected trace width error, got {err:?}"
        );

        // 2. Crafted wire proof with width > NUM_COLS (extra unconstrained columns)
        let mut wide_raw = raw.to_vec();
        wide_raw[0] = (NUM_COLS + 1) as u8;
        let parsed_wide = Proof::from_bytes(&wide_raw).expect("wire header must deserialize");
        assert_eq!(parsed_wide.trace_info().width(), NUM_COLS + 1);
        let wide_bytes = StarkProofBytes::new(wide_raw).unwrap();
        let err = verify_swap_melt(&pub_inputs, &wide_bytes).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("unexpected trace width")),
            "expected trace width error, got {err:?}"
        );

        // 3. Crafted wire proof with non-empty trace metadata (2 extra metadata bytes)
        let mut meta_raw = Vec::with_capacity(raw.len() + 2);
        meta_raw.extend_from_slice(&raw[..4]);
        meta_raw.extend_from_slice(&2u16.to_le_bytes());
        meta_raw.extend_from_slice(&[0xAA, 0xBB]);
        meta_raw.extend_from_slice(&raw[6..]);
        let parsed_meta = Proof::from_bytes(&meta_raw).expect("meta header must deserialize");
        assert_eq!(parsed_meta.trace_info().meta(), &[0xAA, 0xBB]);
        let meta_bytes = StarkProofBytes::new(meta_raw).unwrap();
        let err = verify_swap_melt(&pub_inputs, &meta_bytes).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("trace metadata")),
            "expected trace metadata rejection, got {err:?}"
        );
    }

    #[test]
    fn rejects_weakened_proof_options_and_sub_100bit_security() {
        let (pub_inputs, witness) = sample_swap();

        // 1. Sub-100-bit security: num_queries=16, blowup=32, grinding=20 -> 16*5+20-1 = 99 bits!
        let opts_99bit = ProofOptions::new(
            16,
            32,
            20,
            FieldExtension::Quadratic,
            8,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let proof_99 = prove_swap_melt_with_options(&pub_inputs, &witness, opts_99bit).unwrap();
        let err = verify_swap_melt(&pub_inputs, &proof_99).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("conjectured security")),
            "expected security floor rejection for 99-bit proof, got {err:?}"
        );

        // 2. Weakened blowup_factor = 16 (even with >= 100 bits via 20 queries + 21 grinding)
        let opts_bf16 = ProofOptions::new(
            20,
            16,
            21,
            FieldExtension::Quadratic,
            8,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let proof_bf16 = prove_swap_melt_with_options(&pub_inputs, &witness, opts_bf16).unwrap();
        let err = verify_swap_melt(&pub_inputs, &proof_bf16).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("blowup_factor")),
            "expected blowup_factor rejection, got {err:?}"
        );

        // 3. Wrong FRI folding factor = 4
        let opts_fold4 = ProofOptions::new(
            16,
            32,
            21,
            FieldExtension::Quadratic,
            4,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let proof_fold4 = prove_swap_melt_with_options(&pub_inputs, &witness, opts_fold4).unwrap();
        let err = verify_swap_melt(&pub_inputs, &proof_fold4).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("fri_folding_factor")),
            "expected fri_folding_factor rejection, got {err:?}"
        );
    }
}
