use thiserror::Error;

/// Errors returned by SIP-0002 STARK proving and verification.
#[derive(Debug, Error)]
pub enum ZkError {
    #[error("invalid input note count {0}: must be in 1..=4")]
    InvalidInputCount(usize),

    #[error("invalid output note count {0}: must be in 0..=4")]
    InvalidOutputCount(usize),

    #[error("mismatched in_lock_hashes length {got}: expected {expected}")]
    LockHashCountMismatch { expected: usize, got: usize },

    #[error("mismatched witness input count {got}: expected {expected}")]
    WitnessInputCountMismatch { expected: usize, got: usize },

    #[error("mismatched witness output count {got}: expected {expected}")]
    WitnessOutputCountMismatch { expected: usize, got: usize },

    #[error("duplicate nullifier in public inputs")]
    DuplicateNullifier,

    #[error("duplicate output commitment in public inputs")]
    DuplicateOutputCommitment,

    #[error("invalid note amount {0}: must satisfy 1 <= amount < 2^62")]
    InvalidNoteAmount(u64),

    #[error("invalid public amount {0}: must satisfy 0 <= amount < 2^62")]
    InvalidPublicAmount(u64),

    #[error("value conservation failed: sum(inputs)={inputs_sum} != sum(outputs)+melt+fee={outputs_sum}")]
    ValueConservationFailed { inputs_sum: u128, outputs_sum: u128 },

    #[error("invalid leaf index {0}: must be < 2^28")]
    InvalidLeafIndex(u32),

    #[error("input {0} nullifier does not match witness")]
    NullifierMismatch(usize),

    #[error("input {0} Merkle path does not verify against anchor_root")]
    MerklePathMismatch(usize),

    #[error("output {0} commitment does not match witness")]
    OutputCommitmentMismatch(usize),

    #[error("proof size {0} bytes exceeds hard cap {1} bytes")]
    ProofTooLarge(usize, usize),

    #[error("proof deserialization failed: {0}")]
    InvalidProofEncoding(String),

    #[error("STARK proving failed: {0}")]
    ProvingFailed(String),

    #[error("STARK verification failed: {0}")]
    VerificationFailed(String),
}
