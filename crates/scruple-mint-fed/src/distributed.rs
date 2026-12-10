//! v0.2 Distributed Multi-Server 2-Phase Byzantine-Safe BFT Protocol Types (`3M > 2N`,
//! NIST FIPS-204 ML-DSA-65 + distributed SQIsign Round-3 Level 1 `xsl2:` multisig).
//!
//! Every replicated state mutation is serialized as a deterministic [`BftAction`] inside a
//! leader-proposed [`BftProposal`], voted in Phase 1 ([`PrepareVote`] -> [`PrepareQc`]) with
//! durable equivocation locks (`BFT_LOCK_TABLE`), and finalized in Phase 2 ([`CommitVote`] ->
//! [`CommitQc`]) carrying BOTH commit votes and `$M$-of-$N$` [`EpochAttestation`] ML-DSA-65
//! signatures over the resulting Merkle root.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    blake3_domain, GuardianSignature, Hash32, MeltQuote, MeltQuoteRequest, MeltRequest,
    MeltResponse, MintQuote, MintRequest, MintResponse, SwapRequest, SwapResponse, SIG_LEN,
};

use crate::bft::{EpochAttestation, GuardianQuorum};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{Output, PartialInput};
use crate::storage::PrunedTreeSnapshot;

/// Domain separation tag for all v0.2 distributed BFT messages signed with ML-DSA-65.
pub const DOMAIN_BFT_MSG: &[u8] = b"scruple-ecash-bft-msg-v1";

/// Sub-tags inside [`DOMAIN_BFT_MSG`] preventing cross-type signature replay.
pub const BFT_TAG_PROPOSAL: u8 = 0x01;
pub const BFT_TAG_PREPARE_VOTE: u8 = 0x02;
pub const BFT_TAG_COMMIT_VOTE: u8 = 0x03;
pub const BFT_TAG_VIEW_CHANGE: u8 = 0x04;
pub const BFT_TAG_DEPOSIT_OBS: u8 = 0x05;
pub const BFT_TAG_TX_CONFIRM_OBS: u8 = 0x06;
pub const BFT_TAG_MELT_PARTIAL_SIG: u8 = 0x07;
pub const BFT_TAG_CLOCK_SAMPLE: u8 = 0x08;
pub const BFT_TAG_EPOCH_CHAIN: u8 = 0x09;

/// Compute a canonical domain-separated BLAKE3 digest for a distributed BFT protocol message:
/// `BLAKE3("scruple-ecash-bft-msg-v1" || u8(sub_tag) || payload_bytes)`.
pub fn bft_msg_digest(sub_tag: u8, payload: &[u8]) -> Hash32 {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(sub_tag);
    buf.extend_from_slice(payload);
    blake3_domain(DOMAIN_BFT_MSG, &buf)
}

/// Compute the canonical digest for a guardian's signed clock sample in `BftAction::AdvanceClock`.
pub fn clock_sample_digest(federation_id: &Hash32, guardian_id: u8, timestamp_unix: u64) -> Hash32 {
    let mut buf = Vec::with_capacity(32 + 1 + 8);
    buf.extend_from_slice(federation_id);
    buf.push(guardian_id);
    buf.extend_from_slice(&timestamp_unix.to_le_bytes());
    bft_msg_digest(BFT_TAG_CLOCK_SAMPLE, &buf)
}

/// Compute the chained epoch hash committing `(prev_epoch_hash, epoch_seq, proposal_hash, result_anchor_root)`.
pub fn compute_epoch_chain_hash(
    federation_id: &Hash32,
    prev_epoch_hash: &Hash32,
    epoch_seq: u64,
    proposal_hash: &Hash32,
    result_anchor_root: &Hash32,
) -> Hash32 {
    let mut buf = Vec::with_capacity(32 * 4 + 8);
    buf.extend_from_slice(federation_id);
    buf.extend_from_slice(prev_epoch_hash);
    buf.extend_from_slice(&epoch_seq.to_le_bytes());
    buf.extend_from_slice(proposal_hash);
    buf.extend_from_slice(result_anchor_root);
    bft_msg_digest(BFT_TAG_EPOCH_CHAIN, &buf)
}

/// Compute the deterministic genesis `last_epoch_hash` for `epoch_seq = 0`.
pub fn genesis_epoch_hash(federation_id: &Hash32) -> Hash32 {
    bft_msg_digest(BFT_TAG_EPOCH_CHAIN, federation_id)
}

/// Signed L1 deposit observation produced independently by a guardian polling its OWN local
/// Scruple full node (`>= M` distinct valid observations are required to confirm any deposit!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositObservation {
    pub federation_id: Hash32,
    pub quote_id: String,
    pub l1_txid: Hash32,
    pub confirmed_grains: u64,
    pub confirmations: u64,
    pub guardian_id: u8,
    pub sig: Vec<u8>,
}

impl DepositObservation {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 4 + self.quote_id.len() + 32 + 8 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&(self.quote_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.quote_id.as_bytes());
        buf.extend_from_slice(&self.l1_txid);
        buf.extend_from_slice(&self.confirmed_grains.to_le_bytes());
        buf.extend_from_slice(&self.confirmations.to_le_bytes());
        bft_msg_digest(BFT_TAG_DEPOSIT_OBS, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.sig)
    }
}

/// Signed L1 transaction confirmation observation produced independently by a guardian polling
/// its OWN local Scruple full node (`>= M` distinct valid observations required to finalize or
/// refund any melt batch!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxConfirmObservation {
    pub federation_id: Hash32,
    pub l1_txid: Hash32,
    pub confirmed: bool,
    pub confirmations: u64,
    pub block_height: Option<u64>,
    pub guardian_id: u8,
    pub sig: Vec<u8>,
}

impl TxConfirmObservation {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 32 + 1 + 8 + 1 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.l1_txid);
        buf.push(u8::from(self.confirmed));
        buf.extend_from_slice(&self.confirmations.to_le_bytes());
        match self.block_height {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(&h.to_le_bytes());
            }
            None => buf.push(0),
        }
        bft_msg_digest(BFT_TAG_TX_CONFIRM_OBS, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.sig)
    }
}

/// Serde helper for `Vec<(u8, [u8; SIG_LEN])>` as `Vec<(u8, hex_string)>`.
mod serde_partial_sigs {
    use scruple_cash_core::SIG_LEN;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(sigs: &[(u8, [u8; SIG_LEN])], s: S) -> Result<S::Ok, S::Error> {
        let items: Vec<(u8, String)> = sigs.iter().map(|(idx, b)| (*idx, hex::encode(b))).collect();
        items.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(u8, [u8; SIG_LEN])>, D::Error> {
        let items = Vec::<(u8, String)>::deserialize(d)?;
        let mut out = Vec::with_capacity(items.len());
        for (idx, h) in items {
            let raw = hex::decode(h.trim()).map_err(serde::de::Error::custom)?;
            let arr: [u8; SIG_LEN] = raw
                .try_into()
                .map_err(|_| serde::de::Error::custom("SQIsign sig must be 176 bytes"))?;
            out.push((idx, arr));
        }
        Ok(out)
    }
}

/// Single guardian's Hot Pool SQIsign partial signature contribution for a BFT-committed melt batch,
/// authenticated by the guardian's ML-DSA-65 BFT key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltPartialSig {
    pub federation_id: Hash32,
    pub batch_id: String,
    pub l1_txid: Hash32,
    pub guardian_id: u8,
    /// `(signer_idx_in_sorted_pubkeys, sqisign_sig_176)` aligned 1-to-1 with unique spent addresses
    /// in canonical `tx.auth` ascending order.
    #[serde(with = "serde_partial_sigs")]
    pub sigs: Vec<(u8, [u8; SIG_LEN])>,
    /// Outer ML-DSA-65 signature by `guardian_id` authenticating this partial-sig message.
    pub mldsa_sig: Vec<u8>,
}

impl MeltPartialSig {
    pub fn digest(&self) -> Hash32 {
        let mut buf =
            Vec::with_capacity(32 + 4 + self.batch_id.len() + 32 + 1 + 4 + self.sigs.len() * 177);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&(self.batch_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.batch_id.as_bytes());
        buf.extend_from_slice(&self.l1_txid);
        buf.push(self.guardian_id);
        buf.extend_from_slice(&(self.sigs.len() as u32).to_le_bytes());
        for (idx, sig) in &self.sigs {
            buf.push(*idx);
            buf.extend_from_slice(sig);
        }
        bft_msg_digest(BFT_TAG_MELT_PARTIAL_SIG, &buf)
    }

    pub fn verify_outer(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.mldsa_sig)
    }
}

/// Deterministic replicated state-machine action proposed and committed by the `M`-of-`N` BFT quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum BftAction {
    CreateMintQuote {
        quote_id: String,
        deposit_index: u32,
        amount_grains: u64,
        created_unix: u64,
        expiry_unix: u64,
        monitor_until_unix: u64,
        is_hot_address: bool,
        address: String,
    },
    ConfirmDeposit {
        quote_id: String,
        l1_txid: Hash32,
        confirmed_grains: u64,
        confirmations: u64,
        observations: Vec<DepositObservation>,
    },
    Mint {
        req: MintRequest,
    },
    Swap {
        req: SwapRequest,
    },
    CreateMeltQuote {
        quote_id: String,
        req: MeltQuoteRequest,
        fee_reserve_grains: u64,
        created_unix: u64,
        expiry_unix: u64,
    },
    Melt {
        req: MeltRequest,
    },
    ProposeMeltBatch {
        batch_id: String,
        melt_quote_ids: Vec<String>,
        inputs: Vec<PartialInput>,
        outputs: Vec<Output>,
        fee_grains: u64,
        change_amount_grains: u64,
        change_out_index: Option<u32>,
        unsigned_tx_bytes: Vec<u8>,
        l1_txid: Hash32,
    },
    MarkMeltBroadcast {
        batch_id: String,
        l1_txid: Hash32,
    },
    ConfirmMeltBatch {
        batch_id: String,
        confirmations: u64,
        observations: Vec<TxConfirmObservation>,
    },
    RefundMeltBatch {
        batch_id: String,
        invalidation_txid: Hash32,
        observations: Vec<TxConfirmObservation>,
    },
    AdvanceClock {
        epoch_timestamp: u64,
        /// `(guardian_id, timestamp_unix, mldsa65_sig)` samples from `>= M` guardians.
        samples: Vec<(u8, u64, Vec<u8>)>,
    },
    RotateTree {
        force: bool,
    },
    PruneTree {
        tree_id: u32,
    },
    EnterMigrating {
        target_fed_id: Hash32,
        deadline_unix: u64,
    },
    ResetCircuitBreaker,
    ResetFastConfs,
}

/// Typed outcome produced deterministically when a [`BftAction`] commits on a replica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum BftActionOutcome {
    MintQuote(MintQuote),
    MintResponse(MintResponse),
    SwapResponse(SwapResponse),
    MeltQuote(MeltQuote),
    MeltResponse(MeltResponse),
    MeltBatchProposed { batch_id: String, l1_txid: Hash32 },
    ClockAdvanced { epoch_timestamp: u64 },
    TreeRotated { new_active_tree_id: Option<u32> },
    TreePruned(PrunedTreeSnapshot),
    Applied,
}

impl BftActionOutcome {
    /// Attach verified `$M$-of-$N$` ML-DSA-65 `EpochAttestation` signatures from a finalized
    /// [`CommitQc`] onto response outcomes before returning them to clients.
    pub fn set_guardian_sigs(&mut self, sigs: Vec<GuardianSignature>) {
        match self {
            BftActionOutcome::MintResponse(r) => r.guardian_sigs = sigs,
            BftActionOutcome::SwapResponse(r) => r.guardian_sigs = sigs,
            BftActionOutcome::MeltResponse(r) => r.guardian_sigs = sigs,
            BftActionOutcome::TreePruned(s) => s.guardian_sigs = sigs,
            _ => {}
        }
    }
}

/// Phase-1 BFT Proposal signed by the deterministic round-robin leader for `(epoch_seq, view)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftProposal {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub prev_epoch_hash: Hash32,
    pub proposer_id: u8,
    pub epoch_timestamp: u64,
    pub action: BftAction,
    pub proposer_sig: Vec<u8>,
}

impl BftProposal {
    /// Canonical BLAKE3 proposal digest committed by `proposer_sig`, `PrepareVote`, and `CommitVote`.
    pub fn digest(&self) -> Hash32 {
        let action_json =
            serde_json::to_vec(&self.action).expect("BftAction serialization is infallible");
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 32 + 1 + 8 + 4 + action_json.len());
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&self.prev_epoch_hash);
        buf.push(self.proposer_id);
        buf.extend_from_slice(&self.epoch_timestamp.to_le_bytes());
        buf.extend_from_slice(&(action_json.len() as u32).to_le_bytes());
        buf.extend_from_slice(&action_json);
        bft_msg_digest(BFT_TAG_PROPOSAL, &buf)
    }

    pub fn verify_proposer_sig(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.proposer_id, &self.digest(), &self.proposer_sig)
    }
}

/// Phase-1 Prepare vote cast by a single guardian after validating a [`BftProposal`] and
/// persisting its anti-equivocation lock in `BFT_LOCK_TABLE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareVote {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub voter_id: u8,
    pub sig: Vec<u8>,
}

impl PrepareVote {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 32);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&self.proposal_hash);
        bft_msg_digest(BFT_TAG_PREPARE_VOTE, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.voter_id, &self.digest(), &self.sig)
    }
}

/// Phase-1 Quorum Certificate (`>= M` distinct valid [`PrepareVote`]s for `(epoch_seq, view, proposal_hash)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareQc {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub votes: Vec<PrepareVote>,
}

impl PrepareQc {
    pub fn verify(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        expected_epoch_seq: u64,
        expected_view: u64,
        expected_proposal_hash: &Hash32,
    ) -> FedResult<()> {
        if &self.federation_id != expected_fed_id
            || self.epoch_seq != expected_epoch_seq
            || self.view != expected_view
            || &self.proposal_hash != expected_proposal_hash
        {
            return Err(FedError::Quorum("PrepareQc header mismatch".into()));
        }
        let mut valid_voters = BTreeSet::new();
        for v in &self.votes {
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
            {
                continue;
            }
            if !valid_voters.contains(&v.voter_id) && v.verify(quorum).is_ok() {
                valid_voters.insert(v.voter_id);
            }
        }
        if valid_voters.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "PrepareQc has {} valid ML-DSA-65 votes, need >= {}",
                valid_voters.len(),
                quorum.threshold
            )));
        }
        Ok(())
    }
}

/// Phase-2 Commit vote carrying BOTH the BFT commit signature AND the guardian's ML-DSA-65
/// [`EpochAttestation`] signature over the resulting `(tree_id, leaf_count, anchor_root)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitVote {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub result_epoch_id: u64,
    pub result_tree_id: u32,
    pub result_leaf_count: u32,
    pub result_anchor_root: Hash32,
    pub epoch_timestamp: u64,
    pub voter_id: u8,
    pub commit_sig: Vec<u8>,
    pub attestation_sig: Vec<u8>,
}

impl CommitVote {
    pub fn commit_digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 32 + 8 + 4 + 4 + 32 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&self.proposal_hash);
        buf.extend_from_slice(&self.result_epoch_id.to_le_bytes());
        buf.extend_from_slice(&self.result_tree_id.to_le_bytes());
        buf.extend_from_slice(&self.result_leaf_count.to_le_bytes());
        buf.extend_from_slice(&self.result_anchor_root);
        buf.extend_from_slice(&self.epoch_timestamp.to_le_bytes());
        bft_msg_digest(BFT_TAG_COMMIT_VOTE, &buf)
    }

    pub fn attestation(&self) -> EpochAttestation {
        EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: self.result_epoch_id,
            epoch_timestamp: self.epoch_timestamp,
            tree_id: self.result_tree_id,
            leaf_count: self.result_leaf_count,
            anchor_root: self.result_anchor_root,
        }
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.voter_id, &self.commit_digest(), &self.commit_sig)?;
        let att_digest = self.attestation().digest();
        quorum.verify_single_sig(self.voter_id, &att_digest, &self.attestation_sig)?;
        Ok(())
    }
}

/// Phase-2 Commit Quorum Certificate (`>= M` distinct valid [`CommitVote`]s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitQc {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub result_epoch_id: u64,
    pub result_tree_id: u32,
    pub result_leaf_count: u32,
    pub result_anchor_root: Hash32,
    pub epoch_timestamp: u64,
    pub votes: Vec<CommitVote>,
}

impl CommitQc {
    /// Verify `>= M` distinct valid commit + epoch-attestation ML-DSA-65 signatures and return
    /// the verified `$M$-of-$N$` [`GuardianSignature`] list for client `EpochAttestation` responses.
    pub fn verify_and_extract_attestation_sigs(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        expected_epoch_seq: u64,
        expected_proposal_hash: &Hash32,
        expected_anchor_root: &Hash32,
    ) -> FedResult<Vec<GuardianSignature>> {
        if &self.federation_id != expected_fed_id
            || self.epoch_seq != expected_epoch_seq
            || &self.proposal_hash != expected_proposal_hash
            || &self.result_anchor_root != expected_anchor_root
        {
            return Err(FedError::Quorum("CommitQc header mismatch".into()));
        }
        let mut seen = BTreeSet::new();
        let mut att_sigs = Vec::with_capacity(quorum.threshold as usize);
        for v in &self.votes {
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
                || v.result_epoch_id != self.result_epoch_id
                || v.result_tree_id != self.result_tree_id
                || v.result_leaf_count != self.result_leaf_count
                || v.result_anchor_root != self.result_anchor_root
                || v.epoch_timestamp != self.epoch_timestamp
            {
                continue;
            }
            if !seen.contains(&v.voter_id) && v.verify(quorum).is_ok() {
                seen.insert(v.voter_id);
                att_sigs.push(GuardianSignature {
                    guardian_id: v.voter_id,
                    signature: v.attestation_sig.clone(),
                });
            }
        }
        if att_sigs.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "CommitQc has {} valid ML-DSA-65 commit+attestation votes, need >= {}",
                att_sigs.len(),
                quorum.threshold
            )));
        }
        Ok(att_sigs)
    }
}

/// View-change request signed by a guardian when the current leader times out or behaves faulty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewChangeMsg {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub new_view: u64,
    pub locked_view: u64,
    pub locked_proposal_hash: Option<Hash32>,
    pub locked_prepare_qc: Option<PrepareQc>,
    pub sender_id: u8,
    pub sig: Vec<u8>,
}

impl ViewChangeMsg {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 8 + 1 + 32);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.new_view.to_le_bytes());
        buf.extend_from_slice(&self.locked_view.to_le_bytes());
        match &self.locked_proposal_hash {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(h);
            }
            None => buf.push(0),
        }
        bft_msg_digest(BFT_TAG_VIEW_CHANGE, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.sender_id, &self.digest(), &self.sig)
    }
}

/// Committed BFT consensus log entry stored in `BFT_LOG_TABLE` for deterministic catch-up replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftLogEntry {
    pub epoch_seq: u64,
    pub proposal: BftProposal,
    pub prepare_qc: PrepareQc,
    pub commit_qc: CommitQc,
    pub result_epoch_id: u64,
    pub result_anchor_root: Hash32,
}

/// Durable per-replica BFT safety lock state persisted in `BFT_LOCK_TABLE` (`"lock"`).
///
/// Persisted atomically to `redb` BEFORE casting any [`PrepareVote`] so even across crashes and
/// restarts an honest replica NEVER equivocates on two conflicting proposals at `(epoch_seq, view)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftReplicaState {
    pub current_epoch_seq: u64,
    pub current_view: u64,
    pub locked_proposal_hash: Option<Hash32>,
    pub locked_view: u64,
    pub locked_prepare_qc: Option<PrepareQc>,
    pub last_epoch_hash: Hash32,
    pub voted_prepare: Option<(u64, u64, Hash32)>,
}

impl BftReplicaState {
    pub fn genesis(federation_id: &Hash32) -> Self {
        Self {
            current_epoch_seq: 0,
            current_view: 0,
            locked_proposal_hash: None,
            locked_view: 0,
            locked_prepare_qc: None,
            last_epoch_hash: genesis_epoch_hash(federation_id),
            voted_prepare: None,
        }
    }
}
