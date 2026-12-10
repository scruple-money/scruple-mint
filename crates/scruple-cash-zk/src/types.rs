use std::collections::BTreeSet;

use scruple_cash_core::crypto::Hash32;
use scruple_cash_core::params::{
    MAX_NOTE_AMOUNT_EXCLUSIVE, MAX_STARK_PROOF_BYTES, MAX_SWAP_INPUTS, MAX_SWAP_OUTPUTS,
    MAX_TREE_LEAVES, TREE_DEPTH,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ZkError;

/// Public inputs to the SIP-0002 v1.1 Swap & Melt STARK statement (§3.4).
///
/// Every field is both constrained inside the STARK AIR and absorbed into the
/// BLAKE3 Fiat-Shamir transcript prior to sampling out-of-domain and FRI queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapMeltPublicInputs {
    pub federation_id: Hash32,
    pub in_tree_id: u32,
    pub out_tree_id: u32,
    pub anchor_root: Hash32,
    pub nullifiers: Vec<Hash32>,
    pub out_commitments: Vec<Hash32>,
    pub in_lock_hashes: Vec<Hash32>,
    pub melt_amount: u64,
    pub fee: u64,
    pub bind_digest: Hash32,
}

impl SwapMeltPublicInputs {
    /// Validate structural bounds and duplicate rejection on public inputs.
    pub fn validate(&self) -> Result<(), ZkError> {
        let k_in = self.nullifiers.len();
        let k_out = self.out_commitments.len();
        if !(1..=MAX_SWAP_INPUTS).contains(&k_in) {
            return Err(ZkError::InvalidInputCount(k_in));
        }
        if k_out > MAX_SWAP_OUTPUTS {
            return Err(ZkError::InvalidOutputCount(k_out));
        }
        if self.in_lock_hashes.len() != k_in {
            return Err(ZkError::LockHashCountMismatch {
                expected: k_in,
                got: self.in_lock_hashes.len(),
            });
        }
        if self.melt_amount >= MAX_NOTE_AMOUNT_EXCLUSIVE {
            return Err(ZkError::InvalidPublicAmount(self.melt_amount));
        }
        if self.fee >= MAX_NOTE_AMOUNT_EXCLUSIVE {
            return Err(ZkError::InvalidPublicAmount(self.fee));
        }

        let mut seen_nf = BTreeSet::new();
        for nf in &self.nullifiers {
            if !seen_nf.insert(*nf) {
                return Err(ZkError::DuplicateNullifier);
            }
        }
        let mut seen_cm = BTreeSet::new();
        for cm in &self.out_commitments {
            if !seen_cm.insert(*cm) {
                return Err(ZkError::DuplicateOutputCommitment);
            }
        }
        Ok(())
    }
}

/// Private witness for a single input note being spent in a swap or melt.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InputNoteWitness {
    pub secret: Hash32,
    pub amount: u64,
    pub leaf_index: u32,
    pub merkle_path: [Hash32; TREE_DEPTH],
}

impl std::fmt::Debug for InputNoteWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputNoteWitness")
            .field("secret", &"<redacted>")
            .field("amount", &self.amount)
            .field("leaf_index", &self.leaf_index)
            .finish()
    }
}

/// Private witness for a single output note created in a swap or melt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputNoteWitness {
    pub out_note_id: Hash32,
    pub out_amount: u64,
    pub out_lock_hash: Hash32,
}

/// Complete private witness for the SIP-0002 Swap & Melt STARK prover.
#[derive(Debug, Clone)]
pub struct SwapMeltWitness {
    pub inputs: Vec<InputNoteWitness>,
    pub outputs: Vec<OutputNoteWitness>,
}

impl SwapMeltWitness {
    /// Validate witness counts, strict non-zero 62-bit note amounts, and leaf index range.
    pub fn validate(&self, public_inputs: &SwapMeltPublicInputs) -> Result<(), ZkError> {
        if self.inputs.len() != public_inputs.nullifiers.len() {
            return Err(ZkError::WitnessInputCountMismatch {
                expected: public_inputs.nullifiers.len(),
                got: self.inputs.len(),
            });
        }
        if self.outputs.len() != public_inputs.out_commitments.len() {
            return Err(ZkError::WitnessOutputCountMismatch {
                expected: public_inputs.out_commitments.len(),
                got: self.outputs.len(),
            });
        }

        let mut in_sum: u128 = 0;
        for inp in &self.inputs {
            if inp.amount == 0 || inp.amount >= MAX_NOTE_AMOUNT_EXCLUSIVE {
                return Err(ZkError::InvalidNoteAmount(inp.amount));
            }
            if inp.leaf_index >= MAX_TREE_LEAVES {
                return Err(ZkError::InvalidLeafIndex(inp.leaf_index));
            }
            in_sum += u128::from(inp.amount);
        }

        let mut out_sum: u128 =
            u128::from(public_inputs.melt_amount) + u128::from(public_inputs.fee);
        for out in &self.outputs {
            if out.out_amount == 0 || out.out_amount >= MAX_NOTE_AMOUNT_EXCLUSIVE {
                return Err(ZkError::InvalidNoteAmount(out.out_amount));
            }
            out_sum += u128::from(out.out_amount);
        }

        if in_sum != out_sum {
            return Err(ZkError::ValueConservationFailed {
                inputs_sum: in_sum,
                outputs_sum: out_sum,
            });
        }
        Ok(())
    }
}

/// Serialized post-quantum FRI-based STARK proof bytes (`suite_id = 0x01: PQ-STARK-BLAKE3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkProofBytes(pub Vec<u8>);

impl StarkProofBytes {
    /// Hard upper bound enforced per SIP-0002 §8.6 (`65,536` bytes).
    pub const MAX_LEN: usize = MAX_STARK_PROOF_BYTES;

    pub fn new(bytes: Vec<u8>) -> Result<Self, ZkError> {
        if bytes.len() > Self::MAX_LEN {
            return Err(ZkError::ProofTooLarge(bytes.len(), Self::MAX_LEN));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
