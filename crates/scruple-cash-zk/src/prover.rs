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

use crate::air::{required_trace_length, AirPublicInputs, SwapMeltAir};
use crate::error::ZkError;
use crate::trace::build_swap_melt_trace;
use crate::types::{StarkProofBytes, SwapMeltPublicInputs, SwapMeltWitness};

type Blake3Hash = Blake3_256<BaseElement>;
type Blake3Coin = DefaultRandomCoin<Blake3Hash>;
type Blake3Vc = MerkleTree<Blake3Hash>;

/// Minimum conjectured STARK security level (bits) accepted by the verifier.
pub const MIN_CONJECTURED_SECURITY_BITS: u32 = 95;

/// Deterministic STARK proof options guaranteeing >= 100-bit conjectured security
/// and proof sizes strictly <= 65,536 bytes across all transaction sizes (1..=4 in, 0..=4 out).
pub fn default_proof_options() -> ProofOptions {
    ProofOptions::new(
        16, // num_queries (16 * log2(32) + 20 grinding = 100-bit conjectured security)
        32, // blowup_factor (plenty of headroom for max constraint degree 4)
        20, // grinding_factor (2^20 PoW grinding, ~25 ms on desktop)
        FieldExtension::Quadratic,
        8,   // fri_folding_factor
        255, // fri_max_remainder_size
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
    let trace = build_swap_melt_trace(public_inputs, witness)?;
    let prover = SwapMeltProver {
        pub_inputs: AirPublicInputs {
            inner: public_inputs.clone(),
        },
        options: default_proof_options(),
    };
    let proof = prover
        .prove(trace)
        .map_err(|e| ZkError::ProvingFailed(e.to_string()))?;
    let bytes = proof.to_bytes();
    StarkProofBytes::new(bytes)
}

/// Verify a SIP-0002 Swap & Melt STARK proof against the supplied public inputs.
///
/// Enforces:
/// - Public input bounds (`1..=4` inputs, `0..=4` outputs, distinct nullifiers & commitments,
///   `melt_amount < 2^62`, `fee < 2^62`),
/// - Hard `max_stark_proof_bytes = 65,536` cap (SIP-0002 §8.6),
/// - Exact expected trace dimensions matching `(k_in, k_out)`,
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

    // Reject proofs whose trace length does not match the canonical schedule for (k_in, k_out).
    let expected_len = required_trace_length(
        public_inputs.nullifiers.len(),
        public_inputs.out_commitments.len(),
    );
    if proof.trace_info().length() != expected_len {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected trace length {}: expected {expected_len}",
            proof.trace_info().length()
        )));
    }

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
