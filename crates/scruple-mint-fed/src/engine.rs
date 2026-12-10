//! High-level `FederationEngine` implementing the full SIP-0002 v1.1 BFT federation state machine,
//! ACID `redb` persistence, Hot/Cold `xsl2:` vault custody, confirmation-gated atomic melt payouts,
//! 30-day late-deposit monitoring, 75% Merkle tree rotation & sunset pruning, and ML-DSA-65 quorum
//! attestations across Scruple `Mainnet`, `Testnet`, and `Devnet`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    blake3_domain, compute_commitment, compute_federation_id, compute_melt_bind_digest_with_refund,
    compute_spend_digest, compute_swap_bind_digest, format_address_bech32m,
    parse_bech32m_for_network, validate_and_compute_mint_commitments, validate_federation_quorum,
    validate_non_negative_amount, CheckStateRequest, CheckStateResponse, CustodyConfig,
    CustodyMode, FederationInfo, FederationStatus, FeePolicy, GuardianDescriptor, Hash32, L1Policy,
    MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MeltSpeed, MeltState,
    MerklePathResponse, MerkleRootResponse, MerkleSubtreeResponse, MintLimits, MintQuote,
    MintQuoteRequest, MintQuoteState, MintRequest, MintResponse, Network, RestoreRequest,
    RestoreResponse, SwapRequest, SwapResponse, TreeState, TreesInfo,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, BEARER_LOCK_HASH, DUST_FLOOR, MAX_CHECKSTATE_BATCH,
    MAX_NOTE_AMOUNT_EXCLUSIVE, MAX_RESTORE_BATCH, MAX_STARK_PROOF_BYTES, MAX_SWAP_INPUTS,
    MAX_SWAP_OUTPUTS, MAX_TREE_LEAVES, MIN_SWAP_INPUTS, SUITE_PQ_STARK_BLAKE3,
    TREE_ROTATION_THRESHOLD_LEAVES,
};

use crate::bft::{
    ConsensusClock, EpochAttestation, GuardianQuorum, ScrupleCashZkVerifier, StarkVerifier,
    SwapMeltStatement, DEFAULT_MAX_CLOCK_STEP_SECS,
};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{OutPoint, Transaction};
use crate::rpc_client::ScrupleL1Rpc;
use crate::storage::{
    FedStorage, MeltBatchState, PrunedTreeSnapshot, StoredDepositQuote, StoredEpochHeader,
    StoredFederationState, StoredMeltBatch, StoredMeltIdempotency, StoredMeltRecord,
    StoredSwapIdempotency, StoredTreeMeta, StoredVaultTransfer, VaultTransferKind,
    VaultTransferState,
};
use crate::vault::{
    export_cold_to_hot_refill, ApprovedMeltPayout, ColdRefillExport, ConservationInputs,
    HotSignerPolicy, IsolatedHotSigner, VaultKeyManager, VaultTier, VaultUtxoRecord,
    MAX_MELTS_PER_BATCH,
};

/// Default bucket height (`2^10 = 1,024` leaves) for privacy-preserving `/v1/merkle/subtree`.
pub const DEFAULT_SUBTREE_BUCKET_HEIGHT: u8 = 10;

/// Minimum Mainnet sunset window for retired Merkle trees (180 days per SIP-0002 §5.3).
pub const MIN_MAINNET_TREE_SUNSET_SECS: u64 = 180 * 86_400;

/// Default sunset window for retired Merkle trees (365 days per SIP-0002 §5.3).
pub const DEFAULT_TREE_SUNSET_SECS: u64 = 365 * 86_400;

/// Minimum Mainnet guardian rotation migration grace period (90 days per SIP-0002 §5.4).
pub const MIN_MAINNET_MIGRATION_GRACE_SECS: u64 = 90 * 86_400;

/// Default late-deposit monitoring window (30 days per SIP-0002 §6.2).
pub const DEFAULT_LATE_DEPOSIT_MONITOR_SECS: u64 = 30 * 86_400;

/// Configuration for initializing a `FederationEngine`.
#[derive(Debug, Clone)]
pub struct FederationConfig {
    pub network: Network,
    pub suite_id: u8,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians: Vec<GuardianDescriptor>,
    pub fees: FeePolicy,
    pub limits: MintLimits,
    pub l1_policy: L1Policy,
    pub hot_signer_policy: HotSignerPolicy,
    pub mint_quote_ttl_secs: u64,
    pub melt_quote_ttl_secs: u64,
    pub rbf_retry_interval_secs: u64,
    pub rbf_fee_step_grains: u64,
    pub tree_sunset_secs: u64,
    pub max_tree_age_epochs: Option<u64>,
    pub max_clock_step_secs: u64,
    pub initial_epoch_timestamp: u64,
}

impl FederationConfig {
    /// Construct sensible defaults for a given Scruple `Network` (`Mainnet`, `Testnet`, or `Devnet`).
    pub fn default_for_network(
        network: Network,
        threshold: u8,
        guardians: Vec<GuardianDescriptor>,
        initial_epoch_timestamp: u64,
    ) -> Self {
        let net_params = network.params();
        let custody_mode = if threshold == 1 && guardians.len() == 1 {
            CustodyMode::SingleNodeDev
        } else {
            CustodyMode::FederatedXsl2Tiered
        };
        let tree_sunset_secs = match network {
            Network::Mainnet => DEFAULT_TREE_SUNSET_SECS,
            Network::Testnet => 30 * 86_400,
            Network::Devnet => 3_600,
        };
        Self {
            network,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            custody_mode,
            threshold,
            guardians,
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: DUST_FLOOR,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: DUST_FLOOR,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: MAX_STARK_PROOF_BYTES,
            },
            l1_policy: L1Policy {
                standard_confirmations: net_params.default_standard_confirmations,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: DEFAULT_LATE_DEPOSIT_MONITOR_SECS,
            },
            hot_signer_policy: HotSignerPolicy::default(),
            mint_quote_ttl_secs: 3_600,
            melt_quote_ttl_secs: 3_600,
            rbf_retry_interval_secs: 600,
            rbf_fee_step_grains: 2_000,
            tree_sunset_secs,
            max_tree_age_epochs: None,
            max_clock_step_secs: DEFAULT_MAX_CLOCK_STEP_SECS,
            initial_epoch_timestamp,
        }
    }

    pub fn validate(&self) -> FedResult<Hash32> {
        let n = u8::try_from(self.guardians.len())
            .map_err(|_| FedError::InvalidRequest("too many guardians".into()))?;
        validate_federation_quorum(self.custody_mode, self.threshold, n)?;
        let fed_id = compute_federation_id(self.threshold, n, self.suite_id, &self.guardians)?;
        if self.limits.min_mint_grains < DUST_FLOOR || self.limits.min_melt_grains < DUST_FLOOR {
            return Err(FedError::InvalidRequest(format!(
                "min_mint_grains and min_melt_grains must be >= DUST_FLOOR ({DUST_FLOOR})"
            )));
        }
        if self.limits.min_mint_grains > self.limits.max_mint_grains
            || self.limits.min_melt_grains > self.limits.max_melt_grains
        {
            return Err(FedError::InvalidRequest("invalid min/max limits".into()));
        }
        if self.limits.max_mint_grains >= MAX_NOTE_AMOUNT_EXCLUSIVE
            || self.limits.max_melt_grains >= MAX_NOTE_AMOUNT_EXCLUSIVE
        {
            return Err(FedError::InvalidRequest(format!(
                "max_mint_grains and max_melt_grains must be < 2^62 ({MAX_NOTE_AMOUNT_EXCLUSIVE})"
            )));
        }
        if self.l1_policy.standard_confirmations == 0 {
            return Err(FedError::InvalidRequest(
                "standard_confirmations must be >= 1".into(),
            ));
        }
        if self.l1_policy.late_deposit_monitor_secs < DEFAULT_LATE_DEPOSIT_MONITOR_SECS
            && self.network == Network::Mainnet
        {
            return Err(FedError::InvalidRequest(
                "Mainnet late_deposit_monitor_secs must be >= 30 days (2,592,000 s)".into(),
            ));
        }
        if self.network == Network::Mainnet && self.tree_sunset_secs < MIN_MAINNET_TREE_SUNSET_SECS
        {
            return Err(FedError::InvalidRequest(
                "Mainnet tree_sunset_secs must be >= 180 days".into(),
            ));
        }
        Ok(fed_id)
    }
}

/// Summary returned by `FederationEngine::tick_l1_sync`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1SyncReport {
    pub l1_height: u64,
    pub deposits_seen_mempool: usize,
    pub deposits_paid: usize,
    pub late_deposits_reopened: usize,
    pub deposits_expired: usize,
    pub deposits_double_spend_detected: usize,
    pub fast_reorgs_absorbed: usize,
    pub batches_confirmed: usize,
    pub batches_retried: usize,
    pub batches_rbf_bumped: usize,
    pub batches_invalidating: usize,
    pub batches_refunded: usize,
    #[serde(default)]
    pub trees_auto_pruned: usize,
    #[serde(default)]
    pub vault_transfers_confirmed: usize,
    pub cold_vault_balance_grains: u64,
    pub hot_pool_balance_grains: u64,
}

/// Summary returned by `FederationEngine::tick_melt_batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltBatchReport {
    pub batch_id: Option<String>,
    pub l1_txid: Option<Hash32>,
    pub melts_broadcast: usize,
    pub melts_awaiting_refill: usize,
    pub total_payout_grains: u64,
    pub fee_grains: u64,
    pub surplus_sweep_txid: Option<Hash32>,
}

/// Public solvency & circuit-breaker audit snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolvencySnapshot {
    pub confirmed_cold_utxos_grains: u64,
    pub confirmed_hot_utxos_grains: u64,
    pub total_minted_grains: u64,
    pub total_confirmed_melted_grains: u64,
    pub total_swap_fees_grains: u64,
    pub fee_reserve_grains: u64,
    pub is_solvent: bool,
    pub deficit_grains: u128,
    pub circuit_breaker_tripped: bool,
    pub circuit_breaker_reason: Option<String>,
    pub fast_confirmations_paused: bool,
}

/// Publicly verifiable on-chain UTXO backing a Cold Reserve or Hot Payout Pool vault address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultReserveUtxo {
    pub tier: VaultTier,
    pub derivation_index: u32,
    pub address: String,
    #[serde(with = "scruple_cash_core::serde_hex::hex32")]
    pub txid: Hash32,
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
    pub amount_grains: u64,
    pub mature: bool,
    pub reserved: bool,
}

/// Publicly verifiable balance summary for a tracked Cold Reserve or Hot Payout Pool address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAddressSummary {
    pub tier: VaultTier,
    pub derivation_index: u32,
    pub address: String,
    pub balance_grains: u64,
    pub utxo_count: usize,
}

/// Complete public proof-of-reserves & solvency snapshot combining `SolvencySnapshot`,
/// active Merkle tree metadata, tracked Cold/Hot vault addresses, and confirmed on-chain UTXOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultReservesSnapshot {
    pub solvency: SolvencySnapshot,
    pub active_tree_id: u32,
    pub active_tree_leaf_count: u32,
    #[serde(with = "scruple_cash_core::serde_hex::hex32")]
    pub active_tree_root: Hash32,
    pub cold_addresses: Vec<VaultAddressSummary>,
    pub hot_addresses: Vec<VaultAddressSummary>,
    pub cold_utxos: Vec<VaultReserveUtxo>,
    pub hot_utxos: Vec<VaultReserveUtxo>,
    pub hot_hourly_outflow_grains: u64,
    pub hot_daily_outflow_grains: u64,
}

struct EngineMutable {
    vault_keys: VaultKeyManager,
    hot_signer: IsolatedHotSigner,
    clock: ConsensusClock,
}

/// Thread-safe SIP-0002 v1.1 Federation Engine ready for direct exposure by `scruple-mint-api`.
pub struct FederationEngine<R: ScrupleL1Rpc, V: StarkVerifier = ScrupleCashZkVerifier> {
    config: FederationConfig,
    federation_id: Hash32,
    quorum: GuardianQuorum,
    storage: FedStorage,
    rpc: R,
    verifier: V,
    inner: Mutex<EngineMutable>,
}

impl<R: ScrupleL1Rpc, V: StarkVerifier> FederationEngine<R, V> {
    /// Initialize or resume a `FederationEngine` from `storage`.
    pub fn new(
        config: FederationConfig,
        quorum: GuardianQuorum,
        vault_keys: VaultKeyManager,
        storage: FedStorage,
        rpc: R,
        verifier: V,
    ) -> FedResult<Self> {
        let federation_id = config.validate()?;
        if quorum.threshold != config.threshold || quorum.guardians.len() != config.guardians.len()
        {
            return Err(FedError::Quorum(
                "GuardianQuorum does not match FederationConfig".into(),
            ));
        }

        let (state, hot_signer) = match storage.load_fed_state()? {
            Some(existing) => {
                if existing.federation_id != federation_id {
                    return Err(FedError::Conflict(
                        "persisted database belongs to a different federation_id".into(),
                    ));
                }
                let signer = storage
                    .load_hot_signer()?
                    .unwrap_or_else(|| IsolatedHotSigner::new(config.hot_signer_policy.clone()));
                (existing, signer)
            }
            None => {
                let init_state = StoredFederationState {
                    federation_id,
                    status: FederationStatus::Active,
                    migration_target_fed_id: None,
                    migration_deadline_unix: None,
                    active_tree_id: 0,
                    epoch_id: 0,
                    epoch_timestamp: config.initial_epoch_timestamp,
                    next_cold_index: 1, // index 0 reserved for primary Cold Vault addr
                    next_hot_index: 1,  // index 0 reserved for primary Hot Pool addr
                    next_quote_seq: 1,
                    next_batch_seq: 1,
                    total_minted_grains: 0,
                    total_confirmed_melted_grains: 0,
                    total_swap_fees_grains: 0,
                    fee_reserve_grains: 0,
                    fast_confirmations_paused: false,
                };
                let tree0 = StoredTreeMeta::new_active(0, 0);
                let init_att = EpochAttestation {
                    federation_id,
                    epoch_id: 0,
                    epoch_timestamp: init_state.epoch_timestamp,
                    tree_id: 0,
                    leaf_count: 0,
                    anchor_root: tree0.current_root,
                };
                let sigs = quorum.attest_epoch(&init_att)?;
                let epoch0 = StoredEpochHeader {
                    epoch_id: 0,
                    epoch_timestamp: init_state.epoch_timestamp,
                    active_tree_id: 0,
                    tree_id: 0,
                    leaf_count: 0,
                    anchor_root: tree0.current_root,
                    guardian_sigs: sigs,
                };
                let signer = IsolatedHotSigner::new(config.hot_signer_policy.clone());

                let wtx = storage.begin_write()?;
                FedStorage::write_fed_state(&wtx, &init_state)?;
                FedStorage::write_tree_meta(&wtx, &tree0)?;
                FedStorage::write_epoch(&wtx, &epoch0)?;
                FedStorage::write_hot_signer_in_wtx(&wtx, &signer)?;
                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                (init_state, signer)
            }
        };

        // Re-derive any previously allocated deposit/change addresses into VaultKeyManager's cache.
        let mut vault_keys = vault_keys;
        for idx in 0..state.next_cold_index {
            let _ = vault_keys.derive_address(VaultTier::ColdReserve, idx);
        }
        for idx in 0..state.next_hot_index {
            let _ = vault_keys.derive_address(VaultTier::HotPayoutPool, idx);
        }

        let clock = ConsensusClock::new(state.epoch_timestamp, config.max_clock_step_secs);

        Ok(Self {
            config,
            federation_id,
            quorum,
            storage,
            rpc,
            verifier,
            inner: Mutex::new(EngineMutable {
                vault_keys,
                hot_signer,
                clock,
            }),
        })
    }

    pub fn federation_id(&self) -> Hash32 {
        self.federation_id
    }

    pub fn network(&self) -> Network {
        self.config.network
    }

    pub fn quorum(&self) -> &GuardianQuorum {
        &self.quorum
    }

    pub fn rpc(&self) -> &R {
        &self.rpc
    }

    fn load_state(&self) -> FedResult<StoredFederationState> {
        self.storage
            .load_fed_state()?
            .ok_or_else(|| FedError::Storage("missing federation state".into()))
    }

    // -----------------------------------------------------------------------
    // 1. Discovery & Merkle state endpoints (§6.1)
    // -----------------------------------------------------------------------

    /// `GET /v1/info`
    pub fn info(&self) -> FedResult<FederationInfo> {
        let state = self.load_state()?;
        let trees = self.storage.list_all_tree_metas()?;
        let retired_trees = trees
            .iter()
            .filter_map(StoredTreeMeta::to_retired_info)
            .collect();

        let guard = self.inner.lock().unwrap();
        let cold_vault_addrs = guard.vault_keys.tracked_addresses(VaultTier::ColdReserve);
        let hot_pool_addrs = guard.vault_keys.tracked_addresses(VaultTier::HotPayoutPool);
        drop(guard);

        let mut l1_policy = self.config.l1_policy.clone();
        if state.fast_confirmations_paused {
            l1_policy.fast_confirmations = None;
        }

        Ok(FederationInfo {
            federation_id: self.federation_id,
            network: self.config.network,
            suite_id: self.config.suite_id,
            status: state.status,
            migration_target_fed_id: state.migration_target_fed_id,
            migration_deadline_unix: state.migration_deadline_unix,
            custody: CustodyConfig {
                mode: self.config.custody_mode,
                threshold: self.config.threshold,
                guardians_total: self.config.guardians.len() as u8,
                guardians: self.config.guardians.clone(),
                cold_vault_addrs,
                hot_pool_addrs,
                hot_pool_cap_grains: self.config.hot_signer_policy.hot_pool_cap_grains,
                hot_hourly_rate_limit_grains: self
                    .config
                    .hot_signer_policy
                    .hot_hourly_rate_limit_grains,
                hot_daily_rate_limit_grains: self
                    .config
                    .hot_signer_policy
                    .hot_daily_rate_limit_grains,
                hot_refill_threshold_grains: self
                    .config
                    .hot_signer_policy
                    .hot_refill_threshold_grains,
            },
            trees: TreesInfo {
                active_tree_id: state.active_tree_id,
                retired_trees,
            },
            fees: self.config.fees.clone(),
            limits: self.config.limits.clone(),
            l1_policy,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
        })
    }

    /// `GET /v1/merkle/root/{tree_id}`
    pub fn merkle_root(&self, tree_id: u32) -> FedResult<MerkleRootResponse> {
        let state = self.load_state()?;
        let meta = self
            .storage
            .load_tree_meta(tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(tree_id));
        }
        let anchor_root = meta.final_root.unwrap_or(meta.current_root);
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count: meta.leaf_count,
            anchor_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        Ok(MerkleRootResponse {
            tree_id,
            state: meta.state,
            leaf_count: meta.leaf_count,
            anchor_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs,
        })
    }

    /// `GET /v1/merkle/path/{tree_id}/{leaf_index}`
    pub fn merkle_path(&self, tree_id: u32, leaf_index: u32) -> FedResult<MerklePathResponse> {
        let state = self.load_state()?;
        let (siblings, meta) = self.storage.read_merkle_path(tree_id, leaf_index)?;
        let anchor_root = meta.final_root.unwrap_or(meta.current_root);
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count: meta.leaf_count,
            anchor_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        Ok(MerklePathResponse {
            tree_id,
            leaf_index,
            siblings,
            anchor_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs,
        })
    }

    /// `GET /v1/merkle/subtree/{tree_id}/{bucket_index}` (normative privacy sync, 1,024-leaf buckets).
    pub fn merkle_subtree(
        &self,
        tree_id: u32,
        bucket_index: u32,
    ) -> FedResult<MerkleSubtreeResponse> {
        self.merkle_subtree_with_height(tree_id, bucket_index, DEFAULT_SUBTREE_BUCKET_HEIGHT)
    }

    /// Subtree export with configurable `bucket_height` (defaults to `10` = `1,024` leaves).
    pub fn merkle_subtree_with_height(
        &self,
        tree_id: u32,
        bucket_index: u32,
        bucket_height: u8,
    ) -> FedResult<MerkleSubtreeResponse> {
        let state = self.load_state()?;
        let (leaves, upper_siblings, meta) =
            self.storage
                .read_merkle_subtree(tree_id, bucket_index, bucket_height)?;
        let anchor_root = meta.final_root.unwrap_or(meta.current_root);
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count: meta.leaf_count,
            anchor_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        Ok(MerkleSubtreeResponse {
            tree_id,
            bucket_index,
            bucket_height,
            leaves,
            upper_siblings,
            anchor_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs,
        })
    }

    // -----------------------------------------------------------------------
    // 2. Minting endpoints (§6.2)
    // -----------------------------------------------------------------------

    /// `POST /v1/mint/quote/xsl`
    pub fn create_mint_quote(&self, req: MintQuoteRequest) -> FedResult<MintQuote> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        if state.status == FederationStatus::Migrating {
            return Err(FedError::FederationMigrating);
        }
        if req.amount_grains < self.config.limits.min_mint_grains
            || req.amount_grains > self.config.limits.max_mint_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "mint amount {} outside bounds {}..={}",
                req.amount_grains,
                self.config.limits.min_mint_grains,
                self.config.limits.max_mint_grains
            )));
        }

        let utxos = self.storage.list_vault_utxos()?;
        let hot_balance: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();

        let tier = guard.vault_keys.select_deposit_tier(
            hot_balance,
            req.amount_grains,
            &self.config.hot_signer_policy,
            state.next_cold_index,
        );
        let deriv_index = match tier {
            VaultTier::ColdReserve => {
                let idx = state.next_cold_index;
                state.next_cold_index = state.next_cold_index.saturating_add(1);
                idx
            }
            VaultTier::HotPayoutPool => {
                let idx = state.next_hot_index;
                state.next_hot_index = state.next_hot_index.saturating_add(1);
                idx
            }
        };
        let derived = guard.vault_keys.derive_address(tier, deriv_index)?;
        let seq = state.next_quote_seq;
        state.next_quote_seq += 1;
        let quote_id = format!("mq_{seq:016x}");

        let now = state.epoch_timestamp;
        let expiry_unix = now.saturating_add(self.config.mint_quote_ttl_secs);
        let monitor_until_unix =
            expiry_unix.saturating_add(self.config.l1_policy.late_deposit_monitor_secs);

        let (required_confirmations, used_fast) = match (
            self.config.l1_policy.fast_confirmations,
            state.fast_confirmations_paused,
        ) {
            (Some(fast), false)
                if fast > 0 && req.amount_grains <= self.config.l1_policy.fast_mint_max_grains =>
            {
                (fast, true)
            }
            _ => (self.config.l1_policy.standard_confirmations, false),
        };

        let stored = StoredDepositQuote {
            quote_id,
            tier,
            derivation_index: deriv_index,
            address: derived.address,
            addr_hash: derived.addr_hash,
            requested_amount_grains: req.amount_grains,
            credited_grains: 0,
            confirmations: 0,
            required_confirmations,
            state: MintQuoteState::Unpaid,
            created_unix: now,
            expiry_unix,
            monitor_until_unix,
            l1_txid: None,
            used_fast_confirmations: used_fast,
            fast_reorg_absorbed: false,
            issued_request_hash: None,
            issued_response: None,
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_deposit_in_wtx(&wtx, &stored)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(stored.to_public())
    }

    /// `GET /v1/mint/quote/xsl/{quote_id}`
    pub fn get_mint_quote(&self, quote_id: &str) -> FedResult<MintQuote> {
        let q = self
            .storage
            .load_deposit(quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {quote_id}")))?;
        Ok(q.to_public())
    }

    /// `POST /v1/mint/xsl` (Zero STARK required; federation computes commitments directly;
    /// idempotent on identical retry after `ISSUED`).
    pub fn mint(&self, req: MintRequest) -> FedResult<MintResponse> {
        let _guard = self.inner.lock().unwrap();
        let mut quote = self
            .storage
            .load_deposit(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("mint quote {}", req.quote_id)))?;

        let req_hash = hash_mint_request(&req);
        if quote.state == MintQuoteState::Issued {
            if quote.issued_request_hash == Some(req_hash) {
                if let Some(resp) = quote.issued_response {
                    return Ok(resp);
                }
            }
            return Err(FedError::Conflict(format!(
                "mint quote {} already issued with different outputs",
                req.quote_id
            )));
        }
        if quote.state != MintQuoteState::Paid {
            return Err(FedError::QuoteNotPaid(quote.state));
        }

        let mut state = self.load_state()?;
        if req.tree_id != state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "mint tree_id {} != active_tree_id {}",
                req.tree_id, state.active_tree_id
            )));
        }

        // Normative validation: non-empty, 1 <= amount < 2^62, distinct note_ids, exact sum.
        let commitments = validate_and_compute_mint_commitments(
            &self.federation_id,
            req.tree_id,
            quote.credited_grains,
            &req.outputs,
        )?;

        let wtx = self.storage.begin_write()?;
        let (leaf_indices, tree_meta) =
            FedStorage::append_commitments_in_wtx(&wtx, req.tree_id, &commitments)?;

        let hints_to_store: Vec<(u32, _)> = leaf_indices
            .iter()
            .zip(req.outputs.iter())
            .filter_map(|(&idx, out)| out.recovery_hint.clone().map(|h| (idx, h)))
            .collect();
        if !hints_to_store.is_empty() {
            FedStorage::write_recovery_hints_in_wtx(&wtx, req.tree_id, &hints_to_store)?;
        }

        state.epoch_id += 1;
        state.total_minted_grains = state
            .total_minted_grains
            .checked_add(quote.credited_grains)
            .ok_or_else(|| FedError::Storage("total_minted_grains overflow".into()))?;

        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: req.tree_id,
            leaf_count: tree_meta.leaf_count,
            anchor_root: tree_meta.current_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        let resp = MintResponse {
            quote_id: req.quote_id.clone(),
            tree_id: req.tree_id,
            leaf_indices,
            new_root: tree_meta.current_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: guardian_sigs.clone(),
        };

        quote.state = MintQuoteState::Issued;
        quote.issued_request_hash = Some(req_hash);
        quote.issued_response = Some(resp.clone());

        FedStorage::write_deposit_in_wtx(&wtx, &quote)?;
        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: req.tree_id,
                leaf_count: tree_meta.leaf_count,
                anchor_root: tree_meta.current_root,
                guardian_sigs,
            },
        )?;

        self.maybe_rotate_tree_in_wtx(&wtx, &mut state, &tree_meta, false)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 3. Swapping / Spending endpoint (§6.3, confidential & cross-tree)
    // -----------------------------------------------------------------------

    /// Fast idempotency lookup for `POST /v1/swap` allowing API gateways (`scruple-mint-api`)
    /// to return a cached `SwapResponse` (or `409 Conflict` on parameter mismatch) BEFORE running
    /// expensive off-lock STARK verification on retried requests.
    pub fn cached_swap_response(&self, req: &SwapRequest) -> FedResult<Option<SwapResponse>> {
        if req.request_id.trim().is_empty() || req.nullifiers.is_empty() {
            return Ok(None);
        }
        let req_hash = hash_swap_request(req);
        if let Some(cached) = self.storage.load_swap_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(Some(cached.response));
            }
            return Err(FedError::Conflict(
                "swap idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }
        Ok(None)
    }

    /// `POST /v1/swap`
    pub fn swap(&self, req: SwapRequest) -> FedResult<SwapResponse> {
        validate_swap_shape(&req, &self.config.fees, &self.config.limits)?;
        let req_hash = hash_swap_request(&req);

        // 1. Idempotency check BEFORE rejecting spent nullifiers (SIP-0002 §6.3).
        if let Some(cached) = self.storage.load_swap_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(cached.response);
            }
            return Err(FedError::Conflict(
                "swap idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }

        // 2. Verify bind_digest independently from HTTP request payload.
        let expected_bind = compute_swap_bind_digest(&req.request_id, &req.recovery_hints);
        if req.bind_digest != expected_bind {
            return Err(FedError::InvalidRequest(
                "bind_digest does not match canonical swap request payload".into(),
            ));
        }

        // 3. Decode STARK proof off-lock and verify size cap.
        let proof_bytes = decode_stark_proof(
            &req.stark_proof_b64,
            self.config.limits.max_stark_proof_bytes,
        )?;

        // 4. Validate trees & anchor_root snapshot.
        let snapshot_state = self.load_state()?;
        if req.out_tree_id != snapshot_state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {} != active_tree_id {}",
                req.out_tree_id, snapshot_state.active_tree_id
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }

        // 5. Off-lock STARK verification (runs before acquiring state lock!).
        let statement = SwapMeltStatement {
            federation_id: self.federation_id,
            in_tree_id: req.in_tree_id,
            out_tree_id: req.out_tree_id,
            anchor_root: req.anchor_root,
            nullifiers: req.nullifiers.clone(),
            out_commitments: req.out_commitments.clone(),
            in_lock_hashes: req.in_lock_hashes.clone(),
            melt_amount: 0,
            fee: req.fee,
            bind_digest: req.bind_digest,
        };
        self.verifier.verify_swap_melt(&statement, &proof_bytes)?;

        // 6. Acquire BFT critical-section lock and commit atomically.
        let _guard = self.inner.lock().unwrap();

        // Re-check idempotency under lock in case of concurrent retry race.
        if let Some(cached) = self.storage.load_swap_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                return Ok(cached.response);
            }
            return Err(FedError::Conflict("swap idempotency conflict".into()));
        }

        let mut state = self.load_state()?;
        if req.out_tree_id != state.active_tree_id {
            return Err(FedError::Conflict(format!(
                "active_tree_id rotated to {} during swap verification; retry against new active tree",
                state.active_tree_id
            )));
        }

        // Verify P2PK/HTLC locks strictly against BFT consensus `epoch_timestamp` (never local wall clock!).
        verify_input_locks(
            &self.federation_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.nullifiers,
            &req.out_commitments,
            &req.in_lock_hashes,
            0,
            req.fee,
            &req.bind_digest,
            &req.lock_witnesses,
            state.epoch_timestamp,
        )?;

        let wtx = self.storage.begin_write()?;
        FedStorage::ensure_nullifiers_unspent_in_wtx(&wtx, req.in_tree_id, &req.nullifiers)?;

        state.epoch_id += 1;
        FedStorage::mark_nullifiers_spent_in_wtx(
            &wtx,
            req.in_tree_id,
            &req.nullifiers,
            state.epoch_id,
        )?;

        let (leaf_indices, out_meta) = if req.out_commitments.is_empty() {
            let meta = FedStorage::load_tree_meta_in_wtx(&wtx, req.out_tree_id)?
                .ok_or_else(|| FedError::NotFound(format!("tree {}", req.out_tree_id)))?;
            (Vec::new(), meta)
        } else {
            FedStorage::append_commitments_in_wtx(&wtx, req.out_tree_id, &req.out_commitments)?
        };

        if !req.recovery_hints.is_empty() {
            let hint_pairs: Vec<(u32, _)> = leaf_indices
                .iter()
                .zip(req.recovery_hints.iter())
                .map(|(&idx, h)| (idx, h.clone()))
                .collect();
            FedStorage::write_recovery_hints_in_wtx(&wtx, req.out_tree_id, &hint_pairs)?;
        }

        state.total_swap_fees_grains = state.total_swap_fees_grains.saturating_add(req.fee);
        state.fee_reserve_grains = state.fee_reserve_grains.saturating_add(req.fee);

        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: req.out_tree_id,
            leaf_count: out_meta.leaf_count,
            anchor_root: out_meta.current_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        let resp = SwapResponse {
            request_id: req.request_id.clone(),
            out_tree_id: req.out_tree_id,
            leaf_indices,
            new_root: out_meta.current_root,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: guardian_sigs.clone(),
        };

        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: req.out_tree_id,
                leaf_count: out_meta.leaf_count,
                anchor_root: out_meta.current_root,
                guardian_sigs,
            },
        )?;
        FedStorage::write_swap_idempotency_in_wtx(
            &wtx,
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
            &StoredSwapIdempotency {
                request_hash: req_hash,
                response: resp.clone(),
            },
        )?;

        self.maybe_rotate_tree_in_wtx(&wtx, &mut state, &out_meta, false)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // 4. Melting endpoints (§6.4, Confirmation-Gated Atomic State Machine)
    // -----------------------------------------------------------------------

    /// `POST /v1/melt/quote/xsl`
    pub fn create_melt_quote(&self, req: MeltQuoteRequest) -> FedResult<MeltQuote> {
        let (addr_ver, addr_hash) = parse_bech32m_for_network(&req.address, self.config.network)?;
        if req.amount_grains < self.config.limits.min_melt_grains.max(DUST_FLOOR)
            || req.amount_grains > self.config.limits.max_melt_grains
        {
            return Err(FedError::InvalidRequest(format!(
                "melt amount {} outside bounds {}..={}",
                req.amount_grains,
                self.config.limits.min_melt_grains.max(DUST_FLOOR),
                self.config.limits.max_melt_grains
            )));
        }

        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let seq = state.next_quote_seq;
        state.next_quote_seq += 1;
        let quote_id = format!("mlq_{seq:016x}");

        let fee_reserve_grains = match req.speed {
            MeltSpeed::Batched => self.config.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => self
                .config
                .fees
                .min_melt_fee_reserve_grains
                .saturating_mul(2),
        };
        let expiry_unix = state
            .epoch_timestamp
            .saturating_add(self.config.melt_quote_ttl_secs);

        let record = StoredMeltRecord {
            quote_id: quote_id.clone(),
            request_id: None,
            recipient_address: req.address.clone(),
            recipient_addr_version: addr_ver,
            recipient_addr_hash: addr_hash,
            payout_amount_grains: req.amount_grains,
            fee_reserve_grains,
            speed: req.speed,
            state: MeltState::Unpaid,
            created_epoch_ts: state.epoch_timestamp,
            expiry_unix,
            in_tree_id: None,
            out_tree_id: None,
            nullifiers: Vec::new(),
            pending_out_commitments: Vec::new(),
            pending_hints: Vec::new(),
            fee_grains: 0,
            bind_digest: [0u8; 32],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            batch_id: None,
            l1_txid: None,
            confirmations: 0,
            required_confirmations: self.config.l1_policy.standard_confirmations,
            rbf_count: 0,
            change_leaf_indices: Vec::new(),
            refund_leaf_index: None,
            last_epoch_id: state.epoch_id,
            last_epoch_timestamp: state.epoch_timestamp,
            guardian_sigs: Vec::new(),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_in_wtx(&wtx, &record)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(melt_record_to_quote(&record))
    }

    /// `GET /v1/melt/quote/xsl/{quote_id}`
    pub fn get_melt_quote(&self, quote_id: &str) -> FedResult<MeltQuote> {
        let rec = self
            .storage
            .load_melt(quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {quote_id}")))?;
        Ok(melt_record_to_quote(&rec))
    }

    /// `POST /v1/melt/xsl`
    ///
    /// Transitions `UNPAID -> PENDING | AWAITING_REFILL`:
    /// - Locks `nullifiers` strictly in `PENDING_NULLIFIERS_TABLE` (NEVER `SPENT` on submit!).
    /// - Holds change `out_commitments` & `recovery_hints` in `MELTS_TABLE` without appending them
    ///   to `out_tree_id` until L1 reaches `>= standard_confirmations`.
    /// - Idempotent on retry by `(request_id)` or `(in_tree_id, nullifiers[0])`.
    pub fn melt(&self, req: MeltRequest) -> FedResult<MeltResponse> {
        validate_melt_shape(&req, &self.config.limits)?;
        let req_hash = hash_melt_request(&req);

        // 1. Idempotency check BEFORE rejecting pending/spent nullifiers (SIP-0002 §6.4).
        if let Some(cached) = self.storage.load_melt_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                let rec = self
                    .storage
                    .load_melt(&cached.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", cached.quote_id)))?;
                return Ok(melt_record_to_response(&rec, &req.request_id));
            }
            return Err(FedError::Conflict(
                "melt idempotency conflict: request_id or nullifiers[0] already committed with different parameters".into(),
            ));
        }

        // 2. Load quote & verify canonical melt bind_digest.
        let quote_snap = self
            .storage
            .load_melt(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
        if quote_snap.state != MeltState::Unpaid {
            return Err(FedError::Conflict(format!(
                "melt quote {} already in state {:?}",
                req.quote_id, quote_snap.state
            )));
        }

        let refund_note_id = req.refund_note_id.unwrap_or([0u8; 32]);
        let refund_lock_hash = req.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
        let expected_bind = compute_melt_bind_digest_with_refund(
            &req.request_id,
            &req.quote_id,
            quote_snap.recipient_addr_version,
            &quote_snap.recipient_addr_hash,
            quote_snap.payout_amount_grains,
            &refund_note_id,
            &refund_lock_hash,
            &req.recovery_hints,
            req.refund_recovery_hint.as_ref(),
        );
        if req.bind_digest != expected_bind {
            return Err(FedError::InvalidRequest(
                "bind_digest does not match canonical melt request payload".into(),
            ));
        }

        let proof_bytes = decode_stark_proof(
            &req.stark_proof_b64,
            self.config.limits.max_stark_proof_bytes,
        )?;

        let snapshot_state = self.load_state()?;
        if snapshot_state.epoch_timestamp > quote_snap.expiry_unix {
            return Err(FedError::QuoteExpired);
        }
        if req.out_tree_id != snapshot_state.active_tree_id {
            return Err(FedError::InvalidRequest(format!(
                "out_tree_id {} != active_tree_id {}",
                req.out_tree_id, snapshot_state.active_tree_id
            )));
        }
        let in_meta = self
            .storage
            .load_tree_meta(req.in_tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("in_tree_id {}", req.in_tree_id)))?;
        if in_meta.state == TreeState::Pruned {
            return Err(FedError::PrunedTree(req.in_tree_id));
        }
        if !in_meta.is_valid_anchor_root(&req.anchor_root) {
            return Err(FedError::InvalidAnchorRoot(req.in_tree_id));
        }

        let melt_amount = quote_snap
            .payout_amount_grains
            .checked_add(quote_snap.fee_reserve_grains)
            .ok_or_else(|| FedError::InvalidRequest("melt_amount overflow".into()))?;
        validate_non_negative_amount(melt_amount)?;

        // 3. Off-lock STARK verification.
        let statement = SwapMeltStatement {
            federation_id: self.federation_id,
            in_tree_id: req.in_tree_id,
            out_tree_id: req.out_tree_id,
            anchor_root: req.anchor_root,
            nullifiers: req.nullifiers.clone(),
            out_commitments: req.out_commitments.clone(),
            in_lock_hashes: req.in_lock_hashes.clone(),
            melt_amount,
            fee: req.fee,
            bind_digest: req.bind_digest,
        };
        self.verifier.verify_swap_melt(&statement, &proof_bytes)?;

        // 4. Acquire BFT lock and atomically transition UNPAID -> PENDING | AWAITING_REFILL.
        let _guard = self.inner.lock().unwrap();
        if let Some(cached) = self.storage.load_melt_idempotency(
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
        )? {
            if cached.request_hash == req_hash {
                let rec = self
                    .storage
                    .load_melt(&cached.quote_id)?
                    .ok_or_else(|| FedError::NotFound(format!("melt quote {}", cached.quote_id)))?;
                return Ok(melt_record_to_response(&rec, &req.request_id));
            }
            return Err(FedError::Conflict("melt idempotency conflict".into()));
        }

        let mut quote = self
            .storage
            .load_melt(&req.quote_id)?
            .ok_or_else(|| FedError::NotFound(format!("melt quote {}", req.quote_id)))?;
        if quote.state != MeltState::Unpaid {
            return Err(FedError::Conflict(format!(
                "melt quote {} already in state {:?}",
                req.quote_id, quote.state
            )));
        }

        let mut state = self.load_state()?;
        if state.epoch_timestamp > quote.expiry_unix {
            return Err(FedError::QuoteExpired);
        }

        // Verify any P2PK/HTLC input locks strictly against BFT consensus `epoch_timestamp`.
        verify_input_locks(
            &self.federation_id,
            req.in_tree_id,
            req.out_tree_id,
            &req.nullifiers,
            &req.out_commitments,
            &req.in_lock_hashes,
            melt_amount,
            req.fee,
            &req.bind_digest,
            &req.lock_witnesses,
            state.epoch_timestamp,
        )?;

        // Check unreserved Hot Pool liquidity to decide PENDING vs AWAITING_REFILL.
        let avail_hot: u64 = self
            .storage
            .list_vault_utxos()?
            .iter()
            .filter(|u| {
                u.tier == VaultTier::HotPayoutPool && u.mature && u.reserved_by_batch.is_none()
            })
            .map(|u| u.utxo.output.amount)
            .sum();
        let next_state = if avail_hot >= quote.payout_amount_grains {
            MeltState::Pending
        } else {
            MeltState::AwaitingRefill
        };

        let active_meta = self
            .storage
            .load_tree_meta(state.active_tree_id)?
            .ok_or_else(|| FedError::Storage("missing active tree meta".into()))?;

        let wtx = self.storage.begin_write()?;
        FedStorage::ensure_nullifiers_unspent_in_wtx(&wtx, req.in_tree_id, &req.nullifiers)?;
        // Lock nullifiers strictly in PENDING_NULLIFIERS_TABLE (NOT SPENT!).
        FedStorage::lock_nullifiers_pending_in_wtx(
            &wtx,
            req.in_tree_id,
            &req.nullifiers,
            &quote.quote_id,
        )?;

        state.epoch_id += 1;
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id: state.active_tree_id,
            leaf_count: active_meta.leaf_count,
            anchor_root: active_meta.current_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;

        quote.request_id = Some(req.request_id.clone());
        quote.state = next_state;
        quote.in_tree_id = Some(req.in_tree_id);
        quote.out_tree_id = Some(req.out_tree_id);
        quote.nullifiers = req.nullifiers.clone();
        quote.pending_out_commitments = req.out_commitments.clone();
        quote.pending_hints = req.recovery_hints.clone();
        quote.fee_grains = req.fee;
        quote.bind_digest = req.bind_digest;
        quote.refund_note_id = if refund_note_id != [0u8; 32] {
            Some(refund_note_id)
        } else {
            None
        };
        quote.refund_lock_hash = if refund_note_id != [0u8; 32] {
            Some(refund_lock_hash)
        } else {
            None
        };
        quote.refund_recovery_hint = if refund_note_id != [0u8; 32] {
            req.refund_recovery_hint.clone()
        } else {
            None
        };
        quote.last_epoch_id = state.epoch_id;
        quote.last_epoch_timestamp = state.epoch_timestamp;
        quote.guardian_sigs = guardian_sigs.clone();

        FedStorage::write_melt_in_wtx(&wtx, &quote)?;
        FedStorage::write_melt_idempotency_in_wtx(
            &wtx,
            &req.request_id,
            req.in_tree_id,
            &req.nullifiers[0],
            &StoredMeltIdempotency {
                request_hash: req_hash,
                quote_id: quote.quote_id.clone(),
            },
        )?;
        FedStorage::write_epoch(
            &wtx,
            &StoredEpochHeader {
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                active_tree_id: state.active_tree_id,
                tree_id: state.active_tree_id,
                leaf_count: active_meta.leaf_count,
                anchor_root: active_meta.current_root,
                guardian_sigs,
            },
        )?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(melt_record_to_response(&quote, &req.request_id))
    }

    // -----------------------------------------------------------------------
    // 5. Nullifier check & BIP-39 recovery endpoints (§6.5)
    // -----------------------------------------------------------------------

    /// `POST /v1/checkstate`
    pub fn check_state(&self, req: CheckStateRequest) -> FedResult<CheckStateResponse> {
        if req.nullifiers.len() > MAX_CHECKSTATE_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "checkstate batch size {} exceeds max {MAX_CHECKSTATE_BATCH}",
                req.nullifiers.len()
            )));
        }
        let states = self
            .storage
            .check_nullifier_states(req.tree_id, &req.nullifiers)?;
        Ok(CheckStateResponse {
            tree_id: req.tree_id,
            states,
        })
    }

    /// `POST /v1/restore`
    pub fn restore(&self, req: RestoreRequest) -> FedResult<RestoreResponse> {
        if req.hint_tags.len() > MAX_RESTORE_BATCH {
            return Err(FedError::InvalidRequest(format!(
                "restore batch size {} exceeds max {MAX_RESTORE_BATCH}",
                req.hint_tags.len()
            )));
        }
        let hints = self.storage.lookup_recovery_hints(&req.hint_tags)?;
        Ok(RestoreResponse { hints })
    }

    // -----------------------------------------------------------------------
    // 6. L1 Synchronization & Confirmation-Gated Melt Finalization / Refunds
    // -----------------------------------------------------------------------

    /// Poll the local Scruple L1 full node to:
    /// 1. Refresh Cold Reserve & Hot Payout Pool UTXOs,
    /// 2. Track pending & 30-day late deposits (auto re-opening `EXPIRED -> PAID`),
    /// 3. Detect double-spend fraud proofs & handle fast-conf reorg loss absorption,
    /// 4. Finalize melt batches at `>= standard_confirmations` (`PENDING -> SPENT` + append held change),
    /// 5. Retry / FSS-RBF `bump_tx` on mempool eviction, congestion, or L1 reorg,
    /// 6. Execute mandatory anti-zombie Hot Pool self-spend before transitioning timed-out melts to `REFUNDED`.
    pub fn tick_l1_sync(&self) -> FedResult<L1SyncReport> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut report = L1SyncReport::default();

        let chain_info = self.rpc.info()?;
        report.l1_height = chain_info.height;
        let dsproofs = self.rpc.dsproofs()?;
        let ds_txids: BTreeSet<String> = dsproofs.iter().map(|d| d.original_txid.clone()).collect();

        // 1. Sync Cold & Hot vault UTXOs from L1 (preserving existing batch reservations).
        let existing_utxos = self.storage.list_vault_utxos()?;
        let existing_reservations: BTreeMap<OutPoint, Option<String>> = existing_utxos
            .iter()
            .map(|u| (u.outpoint, u.reserved_by_batch.clone()))
            .collect();
        let tracked_hashes = guard.vault_keys.tracked_addr_hashes(None);
        let l1_utxos = self.rpc.utxos(&tracked_hashes)?;

        let mut synced_utxos = Vec::with_capacity(l1_utxos.len());
        let mut new_outpoints = BTreeSet::new();
        for su in l1_utxos {
            if let Some(derived) = guard.vault_keys.lookup_by_hash(&su.utxo.output.addr_hash) {
                let reserved = existing_reservations
                    .get(&su.outpoint)
                    .cloned()
                    .unwrap_or(None);
                match derived.tier {
                    VaultTier::ColdReserve => {
                        report.cold_vault_balance_grains = report
                            .cold_vault_balance_grains
                            .saturating_add(su.utxo.output.amount);
                    }
                    VaultTier::HotPayoutPool => {
                        report.hot_pool_balance_grains = report
                            .hot_pool_balance_grains
                            .saturating_add(su.utxo.output.amount);
                    }
                }
                new_outpoints.insert(su.outpoint);
                synced_utxos.push(VaultUtxoRecord {
                    tier: derived.tier,
                    derivation_index: derived.index,
                    outpoint: su.outpoint,
                    utxo: su.utxo,
                    mature: su.mature,
                    reserved_by_batch: reserved,
                });
            }
        }

        {
            let wtx = self.storage.begin_write()?;
            for old in &existing_utxos {
                if !new_outpoints.contains(&old.outpoint) {
                    FedStorage::remove_vault_utxo_in_wtx(&wtx, &old.outpoint)?;
                }
            }
            for rec in &synced_utxos {
                FedStorage::write_vault_utxo_in_wtx(&wtx, rec)?;
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        // 2. Sync deposit quotes (including 30-day late-deposit re-opening & fast-conf reorg check).
        let deposits = self.storage.list_all_deposits()?;
        let now = state.epoch_timestamp;
        let std_confs = self.config.l1_policy.standard_confirmations;
        let mut deposit_updates = Vec::new();
        let mut state_dirty = false;
        let mut signer_dirty = false;

        for mut q in deposits {
            // Fast-conf reorg safety check on already-ISSUED fast-confirmed quotes (§8.6).
            if q.state == MintQuoteState::Issued
                && q.used_fast_confirmations
                && !q.fast_reorg_absorbed
            {
                if let Some(txid) = q.l1_txid {
                    let tx_info = self.rpc.get_tx(&txid)?;
                    let orphaned = match &tx_info {
                        None => true,
                        Some(ti) => ti.double_spend_detected || ds_txids.contains(&ti.txid),
                    };
                    if orphaned {
                        state.fast_confirmations_paused = true;
                        state_dirty = true;
                        if q.credited_grains <= state.fee_reserve_grains {
                            state.fee_reserve_grains -= q.credited_grains;
                            q.fast_reorg_absorbed = true;
                            report.fast_reorgs_absorbed += 1;
                            deposit_updates.push(q);
                        } else {
                            let _ = guard.hot_signer.trip(format!(
                                "fast-conf reorg loss ({}) exceeds fee_reserve_grains ({})",
                                q.credited_grains, state.fee_reserve_grains
                            ));
                            signer_dirty = true;
                        }
                    }
                }
                continue;
            }

            if !matches!(
                q.state,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool | MintQuoteState::Expired
            ) {
                continue;
            }
            if now > q.monitor_until_unix {
                continue;
            }

            let history = self.rpc.address_history(&[q.addr_hash], true, 64, 0)?;
            let addr_hex = hex::encode(q.addr_hash);
            // Late deposits arriving after expiry require standard_confirmations.
            let needed = if q.state == MintQuoteState::Expired || state.fast_confirmations_paused {
                std_confs
            } else {
                q.required_confirmations
            };

            // Sum ALL confirmed outputs (>= needed confs) paying `q.addr_hash` so double-paying a
            // quote credits the full confirmed sum rather than silently dropping a second payment.
            let mut ready_amount: u64 = 0;
            let mut ready_min_confs: Option<u64> = None;
            let mut ready_primary_txid: Option<(Hash32, u64)> = None; // (txid, confs)
            let mut best_pending_confirmed: Option<(Hash32, u64, u64)> = None; // (txid, amount, confs)
            let mut best_mempool: Option<(Hash32, u64, bool)> = None; // (txid, amount, ds)

            for entry in &history {
                let received: u64 = entry
                    .wallet_outputs
                    .iter()
                    .filter(|o| o.addr_hash == addr_hex)
                    .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
                    .unwrap_or(u64::MAX);
                if received == 0 {
                    continue;
                }
                let Ok(raw_txid) = hex::decode(&entry.txid) else {
                    continue;
                };
                let Ok(txid) = Hash32::try_from(raw_txid) else {
                    continue;
                };
                let has_ds = ds_txids.contains(&entry.txid);
                if entry.confirmations >= needed {
                    ready_amount = ready_amount.saturating_add(received);
                    ready_min_confs = Some(
                        ready_min_confs
                            .map(|c| c.min(entry.confirmations))
                            .unwrap_or(entry.confirmations),
                    );
                    let replace = ready_primary_txid
                        .map(|(_, c)| entry.confirmations > c)
                        .unwrap_or(true);
                    if replace {
                        ready_primary_txid = Some((txid, entry.confirmations));
                    }
                } else if entry.confirmations > 0 {
                    let replace = best_pending_confirmed
                        .map(|(_, _, c)| entry.confirmations > c)
                        .unwrap_or(true);
                    if replace {
                        best_pending_confirmed = Some((txid, received, entry.confirmations));
                    }
                } else {
                    best_mempool = Some((txid, received, has_ds));
                }
            }

            let prev_confs = q.confirmations;
            let prev_txid = q.l1_txid;

            if ready_amount > 0 {
                if let Some((txid, _)) = ready_primary_txid {
                    q.l1_txid = Some(txid);
                }
                q.confirmations = ready_min_confs.unwrap_or(needed);
                let within_bounds = ready_amount >= self.config.limits.min_mint_grains
                    && ready_amount <= self.config.limits.max_mint_grains;
                if within_bounds {
                    let was_expired = q.state == MintQuoteState::Expired;
                    q.state = MintQuoteState::Paid;
                    q.credited_grains = ready_amount;
                    if was_expired {
                        report.late_deposits_reopened += 1;
                    }
                    report.deposits_paid += 1;
                    deposit_updates.push(q);
                    continue;
                } else if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                    report.deposits_seen_mempool += 1;
                    deposit_updates.push(q);
                    continue;
                } else if matches!(
                    q.state,
                    MintQuoteState::SeenMempool | MintQuoteState::Expired
                ) && (q.state == MintQuoteState::Expired || now <= q.expiry_unix)
                    && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
                {
                    deposit_updates.push(q);
                    continue;
                }
            } else if let Some((txid, _amount, confs)) = best_pending_confirmed {
                q.l1_txid = Some(txid);
                q.confirmations = confs;
                if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                    report.deposits_seen_mempool += 1;
                    deposit_updates.push(q);
                    continue;
                } else if matches!(
                    q.state,
                    MintQuoteState::SeenMempool | MintQuoteState::Expired
                ) && (q.state == MintQuoteState::Expired || now <= q.expiry_unix)
                    && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
                {
                    deposit_updates.push(q);
                    continue;
                }
            } else if let Some((txid, _amount, has_ds)) = best_mempool {
                q.l1_txid = Some(txid);
                q.confirmations = 0;
                if has_ds {
                    q.state = MintQuoteState::DoubleSpendDetected;
                    state.fast_confirmations_paused = true;
                    state_dirty = true;
                    report.deposits_double_spend_detected += 1;
                    deposit_updates.push(q);
                    continue;
                }
                if q.state == MintQuoteState::Unpaid {
                    q.state = MintQuoteState::SeenMempool;
                    report.deposits_seen_mempool += 1;
                    deposit_updates.push(q);
                    continue;
                } else if q.state == MintQuoteState::SeenMempool
                    && now <= q.expiry_unix
                    && (q.confirmations != prev_confs || q.l1_txid != prev_txid)
                {
                    deposit_updates.push(q);
                    continue;
                }
            }

            // Expire unpaid quotes past `expiry_unix` (still monitored until `monitor_until_unix`!).
            if matches!(
                q.state,
                MintQuoteState::Unpaid | MintQuoteState::SeenMempool
            ) && now > q.expiry_unix
            {
                q.state = MintQuoteState::Expired;
                report.deposits_expired += 1;
                deposit_updates.push(q);
            }
        }

        if !deposit_updates.is_empty() || state_dirty || signer_dirty {
            let wtx = self.storage.begin_write()?;
            for q in &deposit_updates {
                FedStorage::write_deposit_in_wtx(&wtx, q)?;
            }
            if state_dirty {
                FedStorage::write_fed_state(&wtx, &state)?;
            }
            if signer_dirty {
                FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        // 2b. Reconcile pending Cold -> Hot refills and Hot -> Cold surplus sweeps (H7 + C5 WAL).
        let vault_transfers = self.storage.list_vault_transfers()?;
        for mut vt in vault_transfers {
            match vt.state {
                VaultTransferState::Confirmed | VaultTransferState::Expired => continue,
                VaultTransferState::PendingExport => {
                    // Cold -> Hot refill is considered confirmed once any reserved Cold input has
                    // been spent on L1 (no longer in live UTXO set), or expired past `expiry_epoch_ts`.
                    let spent_on_l1 = !vt.reserved_outpoints.is_empty()
                        && vt
                            .reserved_outpoints
                            .iter()
                            .all(|op| !new_outpoints.contains(op));
                    if spent_on_l1 {
                        vt.state = VaultTransferState::Confirmed;
                        let wtx = self.storage.begin_write()?;
                        FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                        FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &vt.transfer_id)?;
                        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                        report.vault_transfers_confirmed += 1;
                    } else if now > vt.expiry_epoch_ts {
                        vt.state = VaultTransferState::Expired;
                        let wtx = self.storage.begin_write()?;
                        FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                        FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &vt.transfer_id)?;
                        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                    }
                }
                VaultTransferState::Broadcasting | VaultTransferState::Broadcast => {
                    if let Some(txid) = vt.l1_txid {
                        match self.rpc.get_tx(&txid)? {
                            Some(info) if info.status == "confirmed" => {
                                vt.state = VaultTransferState::Confirmed;
                                let wtx = self.storage.begin_write()?;
                                FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                FedStorage::release_batch_utxo_reservations_in_wtx(
                                    &wtx,
                                    &vt.transfer_id,
                                )?;
                                wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                report.vault_transfers_confirmed += 1;
                            }
                            Some(_) => {
                                if vt.state == VaultTransferState::Broadcasting {
                                    vt.state = VaultTransferState::Broadcast;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                }
                            }
                            None => {
                                if now > vt.expiry_epoch_ts {
                                    vt.state = VaultTransferState::Expired;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                    FedStorage::release_batch_utxo_reservations_in_wtx(
                                        &wtx,
                                        &vt.transfer_id,
                                    )?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                } else if let Some(raw) = &vt.raw_tx_bytes {
                                    if let Ok(tx) = Transaction::from_bytes(raw) {
                                        if self.rpc.submit_tx(&tx, false).is_ok()
                                            && vt.state == VaultTransferState::Broadcasting
                                        {
                                            vt.state = VaultTransferState::Broadcast;
                                            let wtx = self.storage.begin_write()?;
                                            FedStorage::write_vault_transfer_in_wtx(&wtx, &vt)?;
                                            wtx.commit()
                                                .map_err(|e| FedError::Storage(e.to_string()))?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Track in-flight melt batches (WAL reconciliation, confirmation-gated finalization,
        //    retry/RBF, anti-zombie refund).
        let batches = self.storage.list_melt_batches()?;
        for mut batch in batches {
            match batch.state {
                MeltBatchState::Confirmed | MeltBatchState::Refunded => continue,
                MeltBatchState::Broadcasting => {
                    // C5 WAL reconciliation after a crash or transient RPC failure during submit_tx:
                    match self.rpc.get_tx(&batch.l1_txid)? {
                        Some(info)
                            if info.status == "confirmed" && info.confirmations >= std_confs =>
                        {
                            self.finalize_confirmed_batch(
                                &mut state,
                                &mut batch,
                                info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                        }
                        Some(info) => {
                            // Tx actually reached the L1 node before crash -> promote to Broadcast!
                            batch.state = MeltBatchState::Broadcast;
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                            self.update_batch_confirmations(&batch, info.confirmations)?;
                        }
                        None => {
                            let timed_out = now.saturating_sub(batch.broadcast_epoch_ts)
                                >= self.config.l1_policy.melt_timeout_secs;
                            if timed_out {
                                self.initiate_anti_zombie_invalidation(
                                    &mut guard, &mut state, &mut batch, false,
                                )?;
                                report.batches_invalidating += 1;
                            } else {
                                // Re-broadcast the exact same persisted `raw_tx_bytes`!
                                let tx = batch.decode_tx()?;
                                if self.rpc.submit_tx(&tx, false).is_ok() {
                                    batch.state = MeltBatchState::Broadcast;
                                    batch.last_retry_epoch_ts = now;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                    self.update_batch_confirmations(&batch, 0)?;
                                    report.batches_retried += 1;
                                }
                            }
                        }
                    }
                }
                MeltBatchState::Broadcast => {
                    // C5 WAL reconciliation for any interrupted FSS-RBF `bump_tx`:
                    if let Some(pending_txid) = batch.pending_rbf_txid {
                        if self.rpc.get_tx(&pending_txid)?.is_some() {
                            // The pending RBF replacement reached the L1 node -> promote to primary!
                            if let Some(raw) = batch.pending_rbf_raw_tx_bytes.take() {
                                batch.l1_txid = pending_txid;
                                batch.raw_tx_bytes = raw;
                                if let Some(fee) = batch.pending_rbf_fee_grains.take() {
                                    batch.fee_grains = fee;
                                }
                                if let Some(chg) = batch.pending_rbf_change_amount_grains.take() {
                                    batch.change_amount_grains = chg;
                                }
                                batch.change_out_index = batch.pending_rbf_change_out_index.take();
                                batch.rbf_count += 1;
                                batch.last_retry_epoch_ts = now;
                            }
                            batch.pending_rbf_txid = None;
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            for qid in &batch.quote_ids {
                                if let Some(mut m) = self.storage.load_melt(qid)? {
                                    m.l1_txid = Some(batch.l1_txid);
                                    m.rbf_count = batch.rbf_count;
                                    FedStorage::write_melt_in_wtx(&wtx, &m)?;
                                }
                            }
                            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                        } else {
                            // Pending RBF never landed -> clear WAL markers so normal flow resumes.
                            batch.pending_rbf_txid = None;
                            batch.pending_rbf_raw_tx_bytes = None;
                            batch.pending_rbf_fee_grains = None;
                            batch.pending_rbf_change_amount_grains = None;
                            batch.pending_rbf_change_out_index = None;
                            let wtx = self.storage.begin_write()?;
                            FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                        }
                    }

                    let tx_info = self.rpc.get_tx(&batch.l1_txid)?;
                    match tx_info {
                        Some(info)
                            if info.status == "confirmed" && info.confirmations >= std_confs =>
                        {
                            // FINALIZE: PENDING -> SPENT + append held change commitments!
                            self.finalize_confirmed_batch(
                                &mut state,
                                &mut batch,
                                info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                        }
                        Some(info) => {
                            // Still confirming (< std_confs) or in mempool: update confs, keep nullifiers PENDING!
                            let timed_out = now.saturating_sub(batch.broadcast_epoch_ts)
                                >= self.config.l1_policy.melt_timeout_secs;
                            let has_shrinkable_change = batch.change_amount_grains >= DUST_FLOOR
                                && (batch.change_out_index.is_some()
                                    || batch
                                        .decode_tx()
                                        .ok()
                                        .and_then(|tx| {
                                            find_change_output(&tx, &batch.change_descriptor)
                                        })
                                        .is_some());
                            if info.status == "mempool" && timed_out {
                                self.initiate_anti_zombie_invalidation(
                                    &mut guard, &mut state, &mut batch, true,
                                )?;
                                report.batches_invalidating += 1;
                            } else if info.status == "mempool"
                                && now.saturating_sub(batch.last_retry_epoch_ts)
                                    >= self.config.rbf_retry_interval_secs
                                && has_shrinkable_change
                            {
                                if self.try_rbf_bump_batch(&mut guard, &mut batch, now).is_ok() {
                                    report.batches_rbf_bumped += 1;
                                }
                            } else {
                                self.update_batch_confirmations(&batch, info.confirmations)?;
                            }
                        }
                        None => {
                            // Evicted from mempool or orphaned by an L1 reorg!
                            let timed_out = now.saturating_sub(batch.broadcast_epoch_ts)
                                >= self.config.l1_policy.melt_timeout_secs;
                            if timed_out {
                                self.initiate_anti_zombie_invalidation(
                                    &mut guard, &mut state, &mut batch, false,
                                )?;
                                report.batches_invalidating += 1;
                            } else {
                                // Deterministic retry: re-broadcast canonical tx (or RBF bump if needed).
                                let tx = batch.decode_tx()?;
                                if self.rpc.submit_tx(&tx, false).is_ok() {
                                    batch.last_retry_epoch_ts = now;
                                    let wtx = self.storage.begin_write()?;
                                    FedStorage::write_melt_batch_in_wtx(&wtx, &batch)?;
                                    wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
                                    self.update_batch_confirmations(&batch, 0)?;
                                    report.batches_retried += 1;
                                }
                            }
                        }
                    }
                }
                MeltBatchState::Invalidating => {
                    // First check if the original melt tx won the race and confirmed on L1!
                    if let Some(orig_info) = self.rpc.get_tx(&batch.l1_txid)? {
                        if orig_info.status == "confirmed" && orig_info.confirmations >= std_confs {
                            self.finalize_confirmed_batch(
                                &mut state,
                                &mut batch,
                                orig_info.confirmations,
                            )?;
                            report.batches_confirmed += 1;
                            continue;
                        }
                        if orig_info.status == "confirmed" {
                            // Original melt tx is currently mined (< std_confs); update confs and wait
                            // rather than refunding while it might reach standard_confirmations.
                            self.update_batch_confirmations(&batch, orig_info.confirmations)?;
                            continue;
                        }
                    }
                    if let Some(inv_txid) = batch.invalidation_txid {
                        match self.rpc.get_tx(&inv_txid)? {
                            Some(info)
                                if info.status == "confirmed"
                                    && info.confirmations >= std_confs =>
                            {
                                // Anti-zombie self-spend is confirmed >= standard_confirmations:
                                // abandoned melt tx can NEVER confirm -> safe to REFUND!
                                self.finalize_refunded_batch(&mut state, &mut batch)?;
                                report.batches_refunded += 1;
                            }
                            None => {
                                // Re-broadcast anti-zombie sweep if evicted from mempool or failed on initial submit.
                                if let Some(raw) = &batch.invalidation_raw_tx_bytes {
                                    if let Ok(inv_tx) = Transaction::from_bytes(raw) {
                                        let _ = self.rpc.submit_tx(&inv_tx, true);
                                    }
                                }
                            }
                            Some(_) => {
                                // Still waiting for anti-zombie sweep to reach standard_confirmations.
                            }
                        }
                    }
                }
            }
        }

        // 4. H8: Automatically prune any RETIRED Merkle tree past `sunset_unix` with zero pending
        //    nullifiers or in-flight melts targeting it.
        let trees = self.storage.list_all_tree_metas()?;
        for tm in trees {
            if tm.state == TreeState::Retired
                && tm.sunset_unix.is_some_and(|s| state.epoch_timestamp >= s)
                && !self.storage.has_pending_nullifiers_for_tree(tm.tree_id)?
                && self
                    .prune_sunset_tree_locked(&mut state, tm.tree_id)
                    .is_ok()
            {
                report.trees_auto_pruned += 1;
            }
        }

        Ok(report)
    }

    /// Assemble queued `PENDING` / `AWAITING_REFILL` melts (<= 63 payouts + 1 Hot Pool change),
    /// enforce `IsolatedHotSigner` policy & global conservation invariant, co-sign canonical
    /// `TxAuth::Multisig`, and broadcast via `submit_tx`.
    ///
    /// Nullifiers remain strictly in `PENDING_NULLIFIERS_TABLE` until `tick_l1_sync` observes
    /// `>= standard_confirmations`!
    pub fn tick_melt_batch(&self) -> FedResult<MeltBatchReport> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let mut report = MeltBatchReport::default();

        // Refresh available UTXOs from storage.
        let all_utxos = self.storage.list_vault_utxos()?;
        let confirmed_cold_grains: u64 = all_utxos
            .iter()
            .filter(|u| u.tier == VaultTier::ColdReserve)
            .map(|u| u.utxo.output.amount)
            .sum();
        let confirmed_hot_grains: u64 = all_utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();
        let mut avail_hot_utxos: Vec<VaultUtxoRecord> = all_utxos
            .iter()
            .filter(|u| {
                u.tier == VaultTier::HotPayoutPool && u.mature && u.reserved_by_batch.is_none()
            })
            .cloned()
            .collect();
        avail_hot_utxos.sort_by_key(|u| u.outpoint);

        // Gather queued melts sorted deterministically by quote_id.
        let mut queued: Vec<StoredMeltRecord> = self
            .storage
            .list_all_melts()?
            .into_iter()
            .filter(|m| matches!(m.state, MeltState::Pending | MeltState::AwaitingRefill))
            .collect();
        queued.sort_by(|a, b| a.quote_id.cmp(&b.quote_id));

        if queued.is_empty() {
            // If no melts are queued, check if Hot Pool balance exceeds cap -> sweep surplus to Cold!
            report.surplus_sweep_txid = self.maybe_sweep_hot_surplus(
                &mut guard,
                &mut state,
                &avail_hot_utxos,
                confirmed_hot_grains,
            )?;
            return Ok(report);
        }

        let batch_melts: Vec<StoredMeltRecord> =
            queued.into_iter().take(MAX_MELTS_PER_BATCH).collect();
        let total_payout: u64 = batch_melts
            .iter()
            .try_fold(0u64, |acc, m| acc.checked_add(m.payout_amount_grains))
            .ok_or_else(|| FedError::InvalidRequest("batch payout overflow".into()))?;
        let total_fee_reserve: u64 = batch_melts
            .iter()
            .try_fold(0u64, |acc, m| acc.checked_add(m.fee_reserve_grains))
            .ok_or_else(|| FedError::InvalidRequest("batch fee reserve overflow".into()))?;

        // Select deterministic Hot Pool inputs covering exact `total_payout + fee_to_pay` (M5).
        let mut selected_inputs = Vec::new();
        let mut selected_sum = 0u64;
        let mut required_fee = self.config.hot_signer_policy.min_tx_fee_grains;
        for u in &avail_hot_utxos {
            selected_inputs.push(u.clone());
            selected_sum = selected_sum.saturating_add(u.utxo.output.amount);
            required_fee = crate::vault::estimate_multisig_tx_fee(
                selected_inputs.len(),
                batch_melts.len() + 1,
                self.config.threshold,
                self.config.guardians.len() as u8,
                &self.config.hot_signer_policy,
            )
            .min(total_fee_reserve.max(self.config.hot_signer_policy.min_tx_fee_grains));
            if selected_sum >= total_payout.saturating_add(required_fee) {
                break;
            }
        }
        let min_needed = total_payout.saturating_add(required_fee);
        if selected_inputs.is_empty() || selected_sum < min_needed {
            // Insufficient Hot Pool liquidity: mark queued melts AWAITING_REFILL.
            let wtx = self.storage.begin_write()?;
            for mut m in batch_melts {
                m.state = MeltState::AwaitingRefill;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
                report.melts_awaiting_refill += 1;
            }
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
            return Ok(report);
        }

        // Verify every melt's nullifiers are genuinely locked in PENDING_NULLIFIERS_TABLE.
        let mut approved = Vec::with_capacity(batch_melts.len());
        let mut any_immediate = false;
        for m in &batch_melts {
            if m.speed == MeltSpeed::Immediate {
                any_immediate = true;
            }
            let in_tree = m.in_tree_id.ok_or_else(|| {
                FedError::PolicyViolation(format!("melt {} missing in_tree_id", m.quote_id))
            })?;
            let locked = self.storage.all_nullifiers_pending_for_quote(
                in_tree,
                &m.nullifiers,
                &m.quote_id,
            )?;
            approved.push(ApprovedMeltPayout {
                quote_id: m.quote_id.clone(),
                recipient_addr_version: m.recipient_addr_version,
                recipient_addr_hash: m.recipient_addr_hash,
                payout_amount_grains: m.payout_amount_grains,
                fee_reserve_grains: m.fee_reserve_grains,
                bind_digest: m.bind_digest,
                nullifiers_locked: locked,
            });
        }

        let change_idx = state.next_hot_index;
        let change_addr = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, change_idx)?;

        let conservation = ConservationInputs {
            confirmed_cold_utxos_grains: confirmed_cold_grains,
            confirmed_hot_utxos_grains: confirmed_hot_grains,
            total_minted_grains: state.total_minted_grains,
            total_confirmed_melted_grains: state.total_confirmed_melted_grains,
            total_swap_fees_grains: state.total_swap_fees_grains,
        };

        let EngineMutable {
            ref vault_keys,
            ref mut hot_signer,
            ..
        } = *guard;

        let signed = match hot_signer.authorize_and_sign_melt_batch(
            state.epoch_timestamp,
            conservation,
            &approved,
            &selected_inputs,
            &change_addr,
            vault_keys,
        ) {
            Ok(s) => s,
            Err(e) => {
                // Persist tripped circuit breaker state immediately on policy/conservation failure!
                let wtx = self.storage.begin_write()?;
                FedStorage::write_hot_signer_in_wtx(&wtx, hot_signer)?;
                wtx.commit()
                    .map_err(|err| FedError::Storage(err.to_string()))?;
                return Err(e);
            }
        };

        // C5 WAL Persist-Before-Broadcast: durably commit `Broadcasting` + UTXO reservations +
        // signed `raw_tx_bytes` + `l1_txid` to `redb` BEFORE calling `self.rpc.submit_tx`!
        let batch_seq = state.next_batch_seq;
        state.next_batch_seq += 1;
        state.next_hot_index = state.next_hot_index.saturating_add(1);
        let batch_id = format!("mb_{batch_seq:016x}");

        let change_out_index =
            find_change_output(&signed.tx, &signed.change_descriptor).map(|(idx, _)| idx as u32);
        let input_derivation_indices: Vec<u32> =
            selected_inputs.iter().map(|u| u.derivation_index).collect();
        let mut stored_batch = StoredMeltBatch {
            batch_id: batch_id.clone(),
            quote_ids: batch_melts.iter().map(|m| m.quote_id.clone()).collect(),
            state: MeltBatchState::Broadcasting,
            l1_txid: signed.txid,
            raw_tx_bytes: signed.tx.to_bytes(),
            spent_inputs: signed.spent_inputs,
            input_derivation_indices,
            input_descriptors: signed.input_descriptors,
            change_descriptor: signed.change_descriptor,
            change_derivation_index: signed.change_derivation_index,
            change_amount_grains: signed.change_amount_grains,
            change_out_index,
            fee_grains: signed.fee_grains,
            rbf_count: 0,
            broadcast_epoch_ts: state.epoch_timestamp,
            last_retry_epoch_ts: state.epoch_timestamp,
            pending_rbf_txid: None,
            pending_rbf_raw_tx_bytes: None,
            pending_rbf_fee_grains: None,
            pending_rbf_change_amount_grains: None,
            pending_rbf_change_out_index: None,
            invalidation_txid: None,
            invalidation_raw_tx_bytes: None,
            invalidation_reserved_outpoints: Vec::new(),
        };

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, &stored_batch)?;
        for mut u in selected_inputs {
            u.reserved_by_batch = Some(batch_id.clone());
            FedStorage::write_vault_utxo_in_wtx(&wtx, &u)?;
        }
        for mut m in batch_melts {
            m.state = MeltState::Broadcast;
            m.batch_id = Some(batch_id.clone());
            m.l1_txid = Some(signed.txid);
            m.confirmations = 0;
            FedStorage::write_melt_in_wtx(&wtx, &m)?;
            report.melts_broadcast += 1;
        }
        FedStorage::write_hot_signer_in_wtx(&wtx, hot_signer)?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        // Now broadcast signed canonical TxAuth::Multisig transaction to Scruple L1 node.
        // If `submit_tx` fails or the process crashes here, `tick_l1_sync` reconciles `Broadcasting`
        // via `get_tx` / re-broadcast of the exact persisted `raw_tx_bytes` without stranding funds!
        self.rpc.submit_tx(&signed.tx, any_immediate)?;

        stored_batch.state = MeltBatchState::Broadcast;
        let wtx2 = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx2, &stored_batch)?;
        wtx2.commit()
            .map_err(|e| FedError::Storage(e.to_string()))?;

        report.batch_id = Some(batch_id);
        report.l1_txid = Some(signed.txid);
        report.total_payout_grains = signed.total_payout_grains;
        report.fee_grains = signed.fee_grains;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // 7. Consensus Clock, Tree Rotation, Sunset Pruning, Refill & Governance
    // -----------------------------------------------------------------------

    /// Advance the deterministic BFT consensus clock using guardian timestamp votes
    /// (`max(prev, median(votes))`, clamped by `max_clock_step_secs`).
    pub fn advance_consensus_clock(&self, guardian_timestamps: &[u64]) -> FedResult<u64> {
        let mut guard = self.inner.lock().unwrap();
        let next_ts = guard
            .clock
            .advance(guardian_timestamps, self.config.threshold)?;
        let mut state = self.load_state()?;
        state.epoch_timestamp = next_ts;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(next_ts)
    }

    /// Manually advance consensus time by `delta_secs` (for deterministic tests / single-node dev).
    pub fn set_consensus_timestamp_for_test(&self, timestamp_unix: u64) -> FedResult<u64> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let next_ts = timestamp_unix.max(state.epoch_timestamp);
        guard.clock.epoch_timestamp = next_ts;
        state.epoch_timestamp = next_ts;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(next_ts)
    }

    /// Check the 75% capacity / max-age rotation trigger (or force rotation), retiring
    /// `active_tree_id` and opening `active_tree_id + 1`. Returns `Some(new_active_tree_id)` if rotated.
    pub fn maybe_rotate_active_tree(&self, force: bool) -> FedResult<Option<u32>> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let meta = self
            .storage
            .load_tree_meta(state.active_tree_id)?
            .ok_or_else(|| FedError::Storage("missing active tree meta".into()))?;
        let wtx = self.storage.begin_write()?;
        let rotated = self.maybe_rotate_tree_in_wtx(&wtx, &mut state, &meta, force)?;
        if rotated.is_some() {
            FedStorage::write_fed_state(&wtx, &state)?;
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(rotated)
    }

    /// Prune a `RETIRED` Merkle tree once `epoch_timestamp >= sunset_unix` and no pending melts
    /// reference it, exporting a signed `PrunedTreeSnapshot` and reclaiming `MERKLE_TREES_TABLE`,
    /// `SPENT_NULLIFIERS_TABLE`, and `RECOVERY_HINTS_TABLE` partitions.
    pub fn prune_sunset_tree(&self, tree_id: u32) -> FedResult<PrunedTreeSnapshot> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        self.prune_sunset_tree_locked(&mut state, tree_id)
    }

    fn prune_sunset_tree_locked(
        &self,
        state: &mut StoredFederationState,
        tree_id: u32,
    ) -> FedResult<PrunedTreeSnapshot> {
        let mut meta = self
            .storage
            .load_tree_meta(tree_id)?
            .ok_or_else(|| FedError::NotFound(format!("merkle tree {tree_id}")))?;
        if meta.state != TreeState::Retired {
            return Err(FedError::InvalidRequest(format!(
                "tree {tree_id} is {:?}; only RETIRED trees can be pruned",
                meta.state
            )));
        }
        let sunset = meta.sunset_unix.unwrap_or(u64::MAX);
        if state.epoch_timestamp < sunset {
            return Err(FedError::PolicyViolation(format!(
                "cannot prune tree {tree_id} before sunset_unix {sunset} (current epoch_timestamp {})",
                state.epoch_timestamp
            )));
        }
        if self.storage.has_pending_nullifiers_for_tree(tree_id)? {
            return Err(FedError::Conflict(format!(
                "tree {tree_id} still has pending melt nullifiers"
            )));
        }

        let final_root = meta.final_root.unwrap_or(meta.current_root);
        let wtx = self.storage.begin_write()?;
        if FedStorage::has_inflight_melts_targeting_tree_in_wtx(&wtx, tree_id)? {
            return Err(FedError::Conflict(format!(
                "tree {tree_id} still has in-flight melts targeting it"
            )));
        }
        let (pruned_nodes, pruned_nfs, pruned_hints, nf_digest) =
            FedStorage::prune_tree_partitions_in_wtx(&wtx, tree_id)?;

        meta.state = TreeState::Pruned;
        meta.rolling_roots.clear();
        state.epoch_id += 1;
        let att = EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: state.epoch_id,
            epoch_timestamp: state.epoch_timestamp,
            tree_id,
            leaf_count: meta.leaf_count,
            anchor_root: final_root,
        };
        let guardian_sigs = self.quorum.attest_epoch(&att)?;
        FedStorage::write_tree_meta(&wtx, &meta)?;
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(PrunedTreeSnapshot {
            tree_id,
            final_root,
            leaf_count: meta.leaf_count,
            pruned_merkle_nodes: pruned_nodes,
            pruned_spent_nullifiers: pruned_nfs,
            pruned_recovery_hints: pruned_hints,
            spent_nullifiers_digest: nf_digest,
            pruned_at_epoch: state.epoch_id,
            guardian_sigs,
        })
    }

    /// Export an air-gapped Cold Reserve -> Hot Payout Pool refill transaction (`PartialTx` JSON +
    /// `xslms1:p:` QR code matching Scruple's `multisig_qr` workflow), durably reserving the
    /// selected Cold UTXOs in `VAULT_UTXOS_TABLE` so duplicate refill exports cannot collide (H7).
    pub fn export_cold_refill(&self, refill_amount_grains: u64) -> FedResult<ColdRefillExport> {
        let mut guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        let hot_target = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, state.next_hot_index)?;
        let cold_change = guard
            .vault_keys
            .derive_address(VaultTier::ColdReserve, state.next_cold_index)?;

        let export = export_cold_to_hot_refill(
            self.config.network,
            &utxos,
            &hot_target,
            &cold_change,
            refill_amount_grains,
            &guard.vault_keys,
            &self.config.hot_signer_policy,
        )?;

        let seq = state.next_batch_seq;
        state.next_batch_seq += 1;
        let transfer_id = format!("vt_refill_{seq:016x}");
        let reserved_outpoints: Vec<OutPoint> = export
            .partial_tx
            .spent_inputs
            .iter()
            .map(|i| i.outpoint)
            .collect();
        let transfer = StoredVaultTransfer {
            transfer_id: transfer_id.clone(),
            kind: VaultTransferKind::ColdToHotRefill,
            state: VaultTransferState::PendingExport,
            l1_txid: Some(export.partial_tx.unsigned_tx().txid()),
            raw_tx_bytes: None,
            reserved_outpoints: reserved_outpoints.clone(),
            amount_grains: export.refill_amount_grains,
            fee_grains: export.fee_grains,
            created_epoch_ts: state.epoch_timestamp,
            expiry_epoch_ts: state.epoch_timestamp.saturating_add(86_400),
        };

        state.next_hot_index = state.next_hot_index.saturating_add(1);
        if export.cold_change_address.is_some() {
            state.next_cold_index = state.next_cold_index.saturating_add(1);
        }

        let wtx = self.storage.begin_write()?;
        FedStorage::write_vault_transfer_in_wtx(&wtx, &transfer)?;
        for mut rec in utxos {
            if reserved_outpoints.contains(&rec.outpoint) {
                rec.reserved_by_batch = Some(transfer_id.clone());
                FedStorage::write_vault_utxo_in_wtx(&wtx, &rec)?;
            }
        }
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        Ok(export)
    }

    /// Transition the federation into `MIGRATING` mode for guardian rotation (enforcing the
    /// mandatory `>= 90 days` Mainnet migration grace period per SIP-0002 §5.4).
    pub fn enter_migrating_mode(
        &self,
        target_fed_id: Hash32,
        migration_deadline_unix: u64,
    ) -> FedResult<()> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        if target_fed_id == self.federation_id {
            return Err(FedError::InvalidRequest(
                "migration_target_fed_id cannot equal current federation_id".into(),
            ));
        }
        if self.config.network == Network::Mainnet {
            let min_deadline = state
                .epoch_timestamp
                .saturating_add(MIN_MAINNET_MIGRATION_GRACE_SECS);
            if migration_deadline_unix < min_deadline {
                return Err(FedError::PolicyViolation(
                    "Mainnet guardian rotation requires >= 90-day migration grace period".into(),
                ));
            }
        }
        state.status = FederationStatus::Migrating;
        state.migration_target_fed_id = Some(target_fed_id);
        state.migration_deadline_unix = Some(migration_deadline_unix);
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Return a real-time solvency & circuit-breaker audit snapshot.
    pub fn solvency_snapshot(&self) -> FedResult<SolvencySnapshot> {
        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        Ok(Self::build_solvency_snapshot(&guard, &state, &utxos))
    }

    /// Return a complete public proof-of-reserves snapshot including solvency accounting,
    /// active Merkle tree metadata, Cold/Hot vault addresses, and every confirmed vault UTXO.
    pub fn reserves_snapshot(&self) -> FedResult<VaultReservesSnapshot> {
        let guard = self.inner.lock().unwrap();
        let state = self.load_state()?;
        let utxos = self.storage.list_vault_utxos()?;
        let solvency = Self::build_solvency_snapshot(&guard, &state, &utxos);

        let active_meta = self.storage.load_tree_meta(state.active_tree_id)?;
        let (active_tree_leaf_count, active_tree_root) = match active_meta {
            Some(meta) => (
                meta.leaf_count,
                meta.final_root.unwrap_or(meta.current_root),
            ),
            None => (0, [0u8; 32]),
        };

        let mut cold_totals: BTreeMap<String, (u64, usize)> = BTreeMap::new();
        let mut hot_totals: BTreeMap<String, (u64, usize)> = BTreeMap::new();
        let mut cold_utxos = Vec::new();
        let mut hot_utxos = Vec::new();

        for rec in &utxos {
            let address = guard
                .vault_keys
                .lookup_by_hash(&rec.utxo.output.addr_hash)
                .map(|d| d.address.clone())
                .unwrap_or_else(|| {
                    format_address_bech32m(
                        self.config.network,
                        rec.utxo.output.addr_version,
                        &rec.utxo.output.addr_hash,
                    )
                });
            let entry = VaultReserveUtxo {
                tier: rec.tier,
                derivation_index: rec.derivation_index,
                address: address.clone(),
                txid: rec.utxo.txid,
                height: rec.outpoint.height,
                tx_index: rec.outpoint.tx_index,
                out_index: rec.outpoint.out_index,
                amount_grains: rec.utxo.output.amount,
                mature: rec.mature,
                reserved: rec.reserved_by_batch.is_some(),
            };
            match rec.tier {
                VaultTier::ColdReserve => {
                    let agg = cold_totals.entry(address).or_insert((0, 0));
                    agg.0 = agg.0.saturating_add(rec.utxo.output.amount);
                    agg.1 += 1;
                    cold_utxos.push(entry);
                }
                VaultTier::HotPayoutPool => {
                    let agg = hot_totals.entry(address).or_insert((0, 0));
                    agg.0 = agg.0.saturating_add(rec.utxo.output.amount);
                    agg.1 += 1;
                    hot_utxos.push(entry);
                }
            }
        }

        let sort_utxos = |list: &mut Vec<VaultReserveUtxo>| {
            list.sort_by(|a, b| {
                b.height
                    .cmp(&a.height)
                    .then_with(|| b.amount_grains.cmp(&a.amount_grains))
                    .then_with(|| a.tx_index.cmp(&b.tx_index))
                    .then_with(|| a.out_index.cmp(&b.out_index))
            });
        };
        sort_utxos(&mut cold_utxos);
        sort_utxos(&mut hot_utxos);

        let build_addr_summaries = |tier: VaultTier,
                                    totals: &BTreeMap<String, (u64, usize)>|
         -> Vec<VaultAddressSummary> {
            guard
                .vault_keys
                .tracked_derived_addresses(tier)
                .into_iter()
                .map(|d| {
                    let (balance_grains, utxo_count) =
                        totals.get(&d.address).copied().unwrap_or((0, 0));
                    VaultAddressSummary {
                        tier,
                        derivation_index: d.index,
                        address: d.address,
                        balance_grains,
                        utxo_count,
                    }
                })
                .collect()
        };

        let cold_addresses = build_addr_summaries(VaultTier::ColdReserve, &cold_totals);
        let hot_addresses = build_addr_summaries(VaultTier::HotPayoutPool, &hot_totals);
        let (hot_hourly_outflow_grains, hot_daily_outflow_grains) =
            guard.hot_signer.rolling_outflows(state.epoch_timestamp);

        Ok(VaultReservesSnapshot {
            solvency,
            active_tree_id: state.active_tree_id,
            active_tree_leaf_count,
            active_tree_root,
            cold_addresses,
            hot_addresses,
            cold_utxos,
            hot_utxos,
            hot_hourly_outflow_grains,
            hot_daily_outflow_grains,
        })
    }

    fn build_solvency_snapshot(
        guard: &EngineMutable,
        state: &StoredFederationState,
        utxos: &[VaultUtxoRecord],
    ) -> SolvencySnapshot {
        let confirmed_cold_utxos_grains: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::ColdReserve)
            .map(|u| u.utxo.output.amount)
            .sum();
        let confirmed_hot_utxos_grains: u64 = utxos
            .iter()
            .filter(|u| u.tier == VaultTier::HotPayoutPool)
            .map(|u| u.utxo.output.amount)
            .sum();
        let c = ConservationInputs {
            confirmed_cold_utxos_grains,
            confirmed_hot_utxos_grains,
            total_minted_grains: state.total_minted_grains,
            total_confirmed_melted_grains: state.total_confirmed_melted_grains,
            total_swap_fees_grains: state.total_swap_fees_grains,
        };
        SolvencySnapshot {
            confirmed_cold_utxos_grains,
            confirmed_hot_utxos_grains,
            total_minted_grains: state.total_minted_grains,
            total_confirmed_melted_grains: state.total_confirmed_melted_grains,
            total_swap_fees_grains: state.total_swap_fees_grains,
            fee_reserve_grains: state.fee_reserve_grains,
            is_solvent: c.is_solvent(),
            deficit_grains: c.deficit_grains(),
            circuit_breaker_tripped: guard.hot_signer.is_tripped(),
            circuit_breaker_reason: guard.hot_signer.circuit_breaker_reason.clone(),
            fast_confirmations_paused: state.fast_confirmations_paused,
        }
    }

    /// Operator reset after investigating & resolving a circuit-breaker alert.
    pub fn reset_circuit_breaker(&self) -> FedResult<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.hot_signer.reset_circuit_breaker();
        let wtx = self.storage.begin_write()?;
        FedStorage::write_hot_signer_in_wtx(&wtx, &guard.hot_signer)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Operator reset after investigating a double-spend or fast-confirmation L1 reorg alert,
    /// re-enabling configured `fast_confirmations` (H8).
    pub fn reset_fast_confirmations_pause(&self) -> FedResult<()> {
        let _guard = self.inner.lock().unwrap();
        let mut state = self.load_state()?;
        state.fast_confirmations_paused = false;
        let wtx = self.storage.begin_write()?;
        FedStorage::write_fed_state(&wtx, &state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn maybe_rotate_tree_in_wtx(
        &self,
        wtx: &redb::WriteTransaction,
        state: &mut StoredFederationState,
        active_meta: &StoredTreeMeta,
        force: bool,
    ) -> FedResult<Option<u32>> {
        let hit_capacity = active_meta.leaf_count >= TREE_ROTATION_THRESHOLD_LEAVES
            || active_meta.leaf_count >= MAX_TREE_LEAVES;
        let hit_age = self
            .config
            .max_tree_age_epochs
            .map(|max_age| state.epoch_id.saturating_sub(active_meta.created_at_epoch) >= max_age)
            .unwrap_or(false);
        if !force && !hit_capacity && !hit_age {
            return Ok(None);
        }

        // Defer tree retirement while any in-flight melt targets `active_meta.tree_id` so held
        // change/refund commitments (which hash `out_tree_id` inside `cm`) are never stranded.
        if FedStorage::has_inflight_melts_targeting_tree_in_wtx(wtx, active_meta.tree_id)? {
            if force {
                return Err(FedError::Conflict(format!(
                    "cannot rotate active tree {} while in-flight melts target it",
                    active_meta.tree_id
                )));
            }
            return Ok(None);
        }

        let mut retiring = active_meta.clone();
        retiring.state = TreeState::Retired;
        retiring.final_root = Some(retiring.current_root);
        retiring.retired_at_epoch = Some(state.epoch_id);
        retiring.sunset_unix = Some(
            state
                .epoch_timestamp
                .saturating_add(self.config.tree_sunset_secs),
        );
        FedStorage::write_tree_meta(wtx, &retiring)?;

        let next_tree_id = state.active_tree_id.saturating_add(1);
        let next_meta = StoredTreeMeta::new_active(next_tree_id, state.epoch_id);
        FedStorage::write_tree_meta(wtx, &next_meta)?;
        state.active_tree_id = next_tree_id;
        Ok(Some(next_tree_id))
    }

    fn finalize_confirmed_batch(
        &self,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        confirmations: u64,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        state.epoch_id += 1;

        let mut total_fee_reserves = 0u64;
        for qid in &batch.quote_ids {
            let Some(mut m) = self.storage.load_melt(qid)? else {
                continue;
            };
            let in_tree_id = m.in_tree_id.unwrap_or(0);
            FedStorage::unlock_pending_nullifiers_in_wtx(&wtx, in_tree_id, &m.nullifiers)?;
            FedStorage::mark_nullifiers_spent_in_wtx(
                &wtx,
                in_tree_id,
                &m.nullifiers,
                state.epoch_id,
            )?;

            // Append held change commitments ONLY NOW that L1 reached standard_confirmations!
            // Tree rotation is deferred while melts target `out_tree_id`, so `target_tree` is guaranteed ACTIVE.
            let target_tree = m.out_tree_id.unwrap_or(state.active_tree_id);

            let (change_indices, tree_meta) = if m.pending_out_commitments.is_empty() {
                let tm = FedStorage::load_tree_meta_in_wtx(&wtx, target_tree)?
                    .ok_or_else(|| FedError::Storage("missing active tree".into()))?;
                (Vec::new(), tm)
            } else {
                FedStorage::append_commitments_in_wtx(
                    &wtx,
                    target_tree,
                    &m.pending_out_commitments,
                )?
            };

            if !m.pending_hints.is_empty() && !change_indices.is_empty() {
                let pairs: Vec<(u32, _)> = change_indices
                    .iter()
                    .zip(m.pending_hints.iter())
                    .map(|(&idx, h)| (idx, h.clone()))
                    .collect();
                FedStorage::write_recovery_hints_in_wtx(&wtx, target_tree, &pairs)?;
            }

            let burned = m.payout_amount_grains.saturating_add(m.fee_reserve_grains);
            state.total_confirmed_melted_grains =
                state.total_confirmed_melted_grains.saturating_add(burned);
            state.total_swap_fees_grains =
                state.total_swap_fees_grains.saturating_add(m.fee_grains);
            total_fee_reserves = total_fee_reserves.saturating_add(m.fee_reserve_grains);

            let att = EpochAttestation {
                federation_id: self.federation_id,
                epoch_id: state.epoch_id,
                epoch_timestamp: state.epoch_timestamp,
                tree_id: target_tree,
                leaf_count: tree_meta.leaf_count,
                anchor_root: tree_meta.current_root,
            };
            let sigs = self.quorum.attest_epoch(&att)?;

            m.state = MeltState::Confirmed;
            m.l1_txid = Some(batch.l1_txid);
            m.confirmations = confirmations;
            m.change_leaf_indices = change_indices;
            m.last_epoch_id = state.epoch_id;
            m.last_epoch_timestamp = state.epoch_timestamp;
            m.guardian_sigs = sigs;
            FedStorage::write_melt_in_wtx(&wtx, &m)?;
        }

        // Unused melt fee reserve (fee_reserves - actual L1 miner fee) accrues to fee_reserve_grains.
        let surplus_fee = total_fee_reserves.saturating_sub(batch.fee_grains);
        state.fee_reserve_grains = state.fee_reserve_grains.saturating_add(surplus_fee);

        batch.state = MeltBatchState::Confirmed;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &batch.batch_id)?;
        if let Some(active_meta) = FedStorage::load_tree_meta_in_wtx(&wtx, state.active_tree_id)? {
            self.maybe_rotate_tree_in_wtx(&wtx, state, &active_meta, false)?;
        }
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn update_batch_confirmations(
        &self,
        batch: &StoredMeltBatch,
        confirmations: u64,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        for qid in &batch.quote_ids {
            if let Some(mut m) = self.storage.load_melt(qid)? {
                m.l1_txid = Some(batch.l1_txid);
                m.confirmations = confirmations;
                m.rbf_count = batch.rbf_count;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn try_rbf_bump_batch(
        &self,
        guard: &mut EngineMutable,
        batch: &mut StoredMeltBatch,
        now_unix: u64,
    ) -> FedResult<()> {
        let old_tx = batch.decode_tx()?;
        let additional_fee = self.config.rbf_fee_step_grains;
        let new_cum_fee = batch.fee_grains.saturating_add(additional_fee);

        let EngineMutable {
            ref vault_keys,
            ref mut hot_signer,
            ..
        } = *guard;

        let bump = hot_signer.authorize_and_sign_rbf_bump(
            &old_tx,
            &batch.spent_inputs,
            &batch.input_descriptors,
            &batch.input_derivation_indices,
            &batch.change_descriptor,
            batch.change_derivation_index,
            new_cum_fee,
            additional_fee,
            vault_keys,
        )?;

        let new_txid = bump.tx.txid();
        let new_raw = bump.tx.to_bytes();
        // M11: inspect actual outputs so dropped dust change sets change_amount=0 & change_out_index=None.
        let (new_change_amount, new_change_out_index) =
            match find_change_output(&bump.tx, &batch.change_descriptor) {
                Some((idx, amt)) => (amt, Some(idx as u32)),
                None => (0, None),
            };
        let total_in: u64 = batch
            .spent_inputs
            .iter()
            .try_fold(0u64, |acc, i| acc.checked_add(i.utxo.output.amount))
            .ok_or_else(|| FedError::InvalidRequest("RBF input sum overflow".into()))?;
        let total_out: u64 = bump
            .tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
            .ok_or_else(|| FedError::InvalidRequest("RBF output sum overflow".into()))?;
        let computed_fee = total_in.saturating_sub(total_out);

        // C5 WAL Persist-Before-Broadcast: record pending RBF replacement BEFORE calling `bump_tx`!
        batch.pending_rbf_txid = Some(new_txid);
        batch.pending_rbf_raw_tx_bytes = Some(new_raw.clone());
        batch.pending_rbf_fee_grains = Some(computed_fee);
        batch.pending_rbf_change_amount_grains = Some(new_change_amount);
        batch.pending_rbf_change_out_index = new_change_out_index;
        {
            let wtx = self.storage.begin_write()?;
            FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        let res = match self.rpc.bump_tx(&bump) {
            Ok(r) => r,
            Err(e) => {
                // Leave pending_rbf_* intact only if ambiguous; since bump_tx returned an RPC error
                // immediately, tick_l1_sync will still verify via get_tx on next tick or clean up.
                return Err(e);
            }
        };

        batch.l1_txid = new_txid;
        batch.raw_tx_bytes = new_raw;
        batch.fee_grains = res.fee;
        batch.change_amount_grains = new_change_amount;
        batch.change_out_index = new_change_out_index;
        batch.rbf_count += 1;
        batch.last_retry_epoch_ts = now_unix;
        batch.pending_rbf_txid = None;
        batch.pending_rbf_raw_tx_bytes = None;
        batch.pending_rbf_fee_grains = None;
        batch.pending_rbf_change_amount_grains = None;
        batch.pending_rbf_change_out_index = None;

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        for qid in &batch.quote_ids {
            if let Some(mut m) = self.storage.load_melt(qid)? {
                m.l1_txid = Some(new_txid);
                m.rbf_count = batch.rbf_count;
                FedStorage::write_melt_in_wtx(&wtx, &m)?;
            }
        }
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Mandatory Anti-Zombie Invalidation (SIP-0002 §6.4):
    /// Spends `batch.spent_inputs[0]` (plus additional available Hot Pool UTXOs if the first
    /// input alone is smaller than `sweep_fee + DUST_FLOOR`) back to a fresh Hot Pool `xsl2:`
    /// address, committing WAL state BEFORE broadcasting `submit_tx` (C5).
    fn initiate_anti_zombie_invalidation(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
        currently_in_mempool: bool,
    ) -> FedResult<()> {
        let first_inp = batch
            .spent_inputs
            .first()
            .ok_or_else(|| FedError::Storage("melt batch has no spent_inputs".into()))?;
        let first_idx = *batch.input_derivation_indices.first().unwrap_or(&0);
        let abandoned_rec = VaultUtxoRecord {
            tier: VaultTier::HotPayoutPool,
            derivation_index: first_idx,
            outpoint: first_inp.outpoint,
            utxo: first_inp.utxo.clone(),
            mature: true,
            reserved_by_batch: Some(batch.batch_id.clone()),
        };

        let mut sweep_inputs = vec![abandoned_rec];
        let mut sweep_sum = first_inp.utxo.output.amount;
        let mut extra_reserved: Vec<VaultUtxoRecord> = Vec::new();
        let mut est_fee = crate::vault::estimate_multisig_tx_fee(
            sweep_inputs.len(),
            1,
            self.config.threshold,
            self.config.guardians.len() as u8,
            &self.config.hot_signer_policy,
        )
        .max(self.config.hot_signer_policy.min_tx_fee_grains);

        if sweep_sum < est_fee.saturating_add(DUST_FLOOR) {
            let mut extras: Vec<VaultUtxoRecord> = self
                .storage
                .list_vault_utxos()?
                .into_iter()
                .filter(|u| {
                    u.tier == VaultTier::HotPayoutPool
                        && u.mature
                        && u.reserved_by_batch.is_none()
                        && u.outpoint != first_inp.outpoint
                })
                .collect();
            extras.sort_by_key(|u| u.outpoint);
            for mut u in extras {
                u.reserved_by_batch = Some(batch.batch_id.clone());
                sweep_sum = sweep_sum.saturating_add(u.utxo.output.amount);
                sweep_inputs.push(u.clone());
                extra_reserved.push(u);
                est_fee = crate::vault::estimate_multisig_tx_fee(
                    sweep_inputs.len(),
                    1,
                    self.config.threshold,
                    self.config.guardians.len() as u8,
                    &self.config.hot_signer_policy,
                )
                .max(self.config.hot_signer_policy.min_tx_fee_grains);
                if sweep_sum >= est_fee.saturating_add(DUST_FLOOR) {
                    break;
                }
            }
        }

        let sweep_dest = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, state.next_hot_index)?;
        state.next_hot_index = state.next_hot_index.saturating_add(1);

        let EngineMutable {
            ref vault_keys,
            ref mut hot_signer,
            ..
        } = *guard;
        let sweep_tx = hot_signer.authorize_and_sign_anti_zombie_sweep_multi(
            &sweep_inputs,
            &sweep_dest,
            vault_keys,
        )?;
        let inv_txid = sweep_tx.txid();

        // C5 WAL Persist-Before-Broadcast: commit `Invalidating` + raw tx + extra UTXO reservations
        // to `redb` BEFORE calling `self.rpc.submit_tx`!
        batch.state = MeltBatchState::Invalidating;
        batch.invalidation_txid = Some(inv_txid);
        batch.invalidation_raw_tx_bytes = Some(sweep_tx.to_bytes());
        batch.invalidation_reserved_outpoints = extra_reserved.iter().map(|u| u.outpoint).collect();

        let wtx = self.storage.begin_write()?;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        for u in &extra_reserved {
            FedStorage::write_vault_utxo_in_wtx(&wtx, u)?;
        }
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;

        // Now broadcast anti-zombie self-spend. (If original tx is still in mempool and conflicts,
        // or RPC fails transiently, `Invalidating` is already durably persisted and `tick_l1_sync`
        // will reconcile/re-broadcast automatically!)
        if let Err(e) = self.rpc.submit_tx(&sweep_tx, true) {
            if !currently_in_mempool {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Finalize timed-out melts to `REFUNDED` ONLY AFTER anti-zombie invalidation sweep reaches
    /// `>= standard_confirmations` (zero lost funds even when `change == 0`!).
    fn finalize_refunded_batch(
        &self,
        state: &mut StoredFederationState,
        batch: &mut StoredMeltBatch,
    ) -> FedResult<()> {
        let wtx = self.storage.begin_write()?;
        state.epoch_id += 1;

        for qid in &batch.quote_ids {
            let Some(mut m) = self.storage.load_melt(qid)? else {
                continue;
            };
            let in_tree_id = m.in_tree_id.unwrap_or(0);

            if let Some(refund_note_id) = m.refund_note_id {
                // Path B: BFT Refund-Note Mint (nullifiers PENDING -> SPENT; mint refund note of
                // `melt_amount` to `(refund_note_id, refund_lock_hash)` + append held change).
                FedStorage::unlock_pending_nullifiers_in_wtx(&wtx, in_tree_id, &m.nullifiers)?;
                FedStorage::mark_nullifiers_spent_in_wtx(
                    &wtx,
                    in_tree_id,
                    &m.nullifiers,
                    state.epoch_id,
                )?;
                let target_tree = m.out_tree_id.unwrap_or(state.active_tree_id);
                let melt_amount = m.payout_amount_grains.saturating_add(m.fee_reserve_grains);
                let refund_lock = m.refund_lock_hash.unwrap_or(BEARER_LOCK_HASH);
                let cm_refund = compute_commitment(
                    &self.federation_id,
                    target_tree,
                    melt_amount,
                    &refund_lock,
                    &refund_note_id,
                )?;
                let mut to_append = Vec::with_capacity(1 + m.pending_out_commitments.len());
                to_append.push(cm_refund);
                to_append.extend_from_slice(&m.pending_out_commitments);

                let (indices, tree_meta) =
                    FedStorage::append_commitments_in_wtx(&wtx, target_tree, &to_append)?;
                let refund_idx = indices[0];
                let change_indices = indices[1..].to_vec();

                let mut hint_pairs = Vec::new();
                if let Some(refund_hint) = &m.refund_recovery_hint {
                    hint_pairs.push((refund_idx, refund_hint.clone()));
                }
                if !m.pending_hints.is_empty() && !change_indices.is_empty() {
                    hint_pairs.extend(
                        change_indices
                            .iter()
                            .zip(m.pending_hints.iter())
                            .map(|(&idx, h)| (idx, h.clone())),
                    );
                }
                if !hint_pairs.is_empty() {
                    FedStorage::write_recovery_hints_in_wtx(&wtx, target_tree, &hint_pairs)?;
                }

                let att = EpochAttestation {
                    federation_id: self.federation_id,
                    epoch_id: state.epoch_id,
                    epoch_timestamp: state.epoch_timestamp,
                    tree_id: target_tree,
                    leaf_count: tree_meta.leaf_count,
                    anchor_root: tree_meta.current_root,
                };
                let sigs = self.quorum.attest_epoch(&att)?;
                m.state = MeltState::Refunded;
                m.refund_leaf_index = Some(refund_idx);
                m.change_leaf_indices = change_indices;
                m.last_epoch_id = state.epoch_id;
                m.last_epoch_timestamp = state.epoch_timestamp;
                m.guardian_sigs = sigs;
            } else {
                // Path A (Default): Clean Un-spend! Release nullifiers PENDING -> UNSPENT,
                // clear the secondary `(in_tree_id, nullifiers[0])` melt idempotency key so the
                // recovered note can be melted again under a fresh `request_id` (while retaining
                // `req:<old_request_id>` so retries of the old request still return `Refunded`),
                // and discard held change commitments (restores 100% even if change == 0).
                FedStorage::unlock_pending_nullifiers_in_wtx(&wtx, in_tree_id, &m.nullifiers)?;
                if let Some(nf0) = m.nullifiers.first() {
                    FedStorage::remove_melt_nullifier_idempotency_in_wtx(&wtx, in_tree_id, nf0)?;
                }
                let active_meta = FedStorage::load_tree_meta_in_wtx(&wtx, state.active_tree_id)?
                    .ok_or_else(|| FedError::Storage("missing active tree".into()))?;
                let att = EpochAttestation {
                    federation_id: self.federation_id,
                    epoch_id: state.epoch_id,
                    epoch_timestamp: state.epoch_timestamp,
                    tree_id: state.active_tree_id,
                    leaf_count: active_meta.leaf_count,
                    anchor_root: active_meta.current_root,
                };
                let sigs = self.quorum.attest_epoch(&att)?;
                m.state = MeltState::Refunded;
                m.refund_leaf_index = None;
                m.change_leaf_indices.clear();
                m.last_epoch_id = state.epoch_id;
                m.last_epoch_timestamp = state.epoch_timestamp;
                m.guardian_sigs = sigs;
            }
            FedStorage::write_melt_in_wtx(&wtx, &m)?;
        }

        batch.state = MeltBatchState::Refunded;
        FedStorage::write_melt_batch_in_wtx(&wtx, batch)?;
        FedStorage::release_batch_utxo_reservations_in_wtx(&wtx, &batch.batch_id)?;
        if let Some(active_meta) = FedStorage::load_tree_meta_in_wtx(&wtx, state.active_tree_id)? {
            self.maybe_rotate_tree_in_wtx(&wtx, state, &active_meta, false)?;
        }
        FedStorage::write_fed_state(&wtx, state)?;
        wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(())
    }

    fn maybe_sweep_hot_surplus(
        &self,
        guard: &mut EngineMutable,
        state: &mut StoredFederationState,
        avail_hot_utxos: &[VaultUtxoRecord],
        confirmed_hot_grains: u64,
    ) -> FedResult<Option<Hash32>> {
        let cap = self.config.hot_signer_policy.hot_pool_cap_grains;
        if confirmed_hot_grains <= cap {
            return Ok(None);
        }
        let surplus = confirmed_hot_grains - cap;
        if surplus < DUST_FLOOR || avail_hot_utxos.is_empty() {
            return Ok(None);
        }
        let Ok(cold_dest) = guard
            .vault_keys
            .derive_address(VaultTier::ColdReserve, state.next_cold_index)
        else {
            return Ok(None);
        };
        let hot_change = guard
            .vault_keys
            .derive_address(VaultTier::HotPayoutPool, state.next_hot_index)?;

        let tx = guard.hot_signer.build_hot_surplus_sweep(
            avail_hot_utxos,
            &cold_dest,
            &hot_change,
            surplus,
            &guard.vault_keys,
        )?;
        let txid = tx.txid();
        let total_in: u64 = avail_hot_utxos
            .iter()
            .try_fold(0u64, |acc, u| acc.checked_add(u.utxo.output.amount))
            .ok_or_else(|| FedError::InvalidRequest("surplus sweep input sum overflow".into()))?;
        let total_out: u64 = tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
            .ok_or_else(|| FedError::InvalidRequest("surplus sweep output sum overflow".into()))?;
        let fee_grains = total_in.saturating_sub(total_out);

        // H7 + C5 WAL: reserve selected Hot Pool UTXOs and persist `Broadcasting` BEFORE `submit_tx`!
        let seq = state.next_batch_seq;
        state.next_batch_seq += 1;
        state.next_cold_index = state.next_cold_index.saturating_add(1);
        state.next_hot_index = state.next_hot_index.saturating_add(1);
        let transfer_id = format!("vt_sweep_{seq:016x}");
        let mut transfer = StoredVaultTransfer {
            transfer_id: transfer_id.clone(),
            kind: VaultTransferKind::HotToColdSurplusSweep,
            state: VaultTransferState::Broadcasting,
            l1_txid: Some(txid),
            raw_tx_bytes: Some(tx.to_bytes()),
            reserved_outpoints: avail_hot_utxos.iter().map(|u| u.outpoint).collect(),
            amount_grains: surplus,
            fee_grains,
            created_epoch_ts: state.epoch_timestamp,
            expiry_epoch_ts: state.epoch_timestamp.saturating_add(86_400),
        };
        {
            let wtx = self.storage.begin_write()?;
            FedStorage::write_vault_transfer_in_wtx(&wtx, &transfer)?;
            for u in avail_hot_utxos {
                let mut rec = u.clone();
                rec.reserved_by_batch = Some(transfer_id.clone());
                FedStorage::write_vault_utxo_in_wtx(&wtx, &rec)?;
            }
            FedStorage::write_fed_state(&wtx, state)?;
            wtx.commit().map_err(|e| FedError::Storage(e.to_string()))?;
        }

        self.rpc.submit_tx(&tx, false)?;
        transfer.state = VaultTransferState::Broadcast;
        let wtx2 = self.storage.begin_write()?;
        FedStorage::write_vault_transfer_in_wtx(&wtx2, &transfer)?;
        wtx2.commit()
            .map_err(|e| FedError::Storage(e.to_string()))?;
        Ok(Some(txid))
    }
}

/// Find the index and amount of the Hot Pool change output matching `change_descriptor` inside `tx`.
fn find_change_output(
    tx: &Transaction,
    change_descriptor: &crate::l1_tx::MultisigDescriptor,
) -> Option<(usize, u64)> {
    let change_hash = change_descriptor.addr_hash().ok()?;
    tx.outputs.iter().enumerate().find_map(|(idx, out)| {
        if out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && out.addr_hash == change_hash {
            Some((idx, out.amount))
        } else {
            None
        }
    })
}

fn melt_record_to_quote(rec: &StoredMeltRecord) -> MeltQuote {
    MeltQuote {
        quote_id: rec.quote_id.clone(),
        address: rec.recipient_address.clone(),
        amount_grains: rec.payout_amount_grains,
        fee_reserve_grains: rec.fee_reserve_grains,
        speed: rec.speed,
        state: rec.state,
        expiry_unix: rec.expiry_unix,
        l1_txid: rec.l1_txid,
        confirmations: rec.confirmations,
        required_confirmations: rec.required_confirmations,
        change_leaf_indices: rec.change_leaf_indices.clone(),
        refund_leaf_index: rec.refund_leaf_index,
        guardian_sigs: rec.guardian_sigs.clone(),
    }
}

fn melt_record_to_response(rec: &StoredMeltRecord, request_id: &str) -> MeltResponse {
    MeltResponse {
        request_id: rec
            .request_id
            .clone()
            .unwrap_or_else(|| request_id.to_string()),
        quote_id: rec.quote_id.clone(),
        state: rec.state,
        l1_txid: rec.l1_txid,
        confirmations: rec.confirmations,
        required_confirmations: rec.required_confirmations,
        change_leaf_indices: rec.change_leaf_indices.clone(),
        refund_leaf_index: rec.refund_leaf_index,
        epoch_id: rec.last_epoch_id,
        epoch_timestamp: rec.last_epoch_timestamp,
        guardian_sigs: rec.guardian_sigs.clone(),
    }
}

fn decode_stark_proof(b64: &str, max_bytes: usize) -> FedResult<Vec<u8>> {
    // Reject oversized base64 strings before decoding to avoid DoS allocations.
    let max_b64 = (max_bytes * 4).div_ceil(3) + 8;
    if b64.len() > max_b64 {
        return Err(FedError::InvalidRequest(format!(
            "stark_proof_b64 exceeds max allowed size ({max_bytes} raw bytes)"
        )));
    }
    let bytes = BASE64_STD
        .decode(b64.trim().as_bytes())
        .map_err(|e| FedError::InvalidRequest(format!("invalid stark_proof_b64: {e}")))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(FedError::InvalidRequest(format!(
            "STARK proof length {} outside 1..={max_bytes}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn validate_swap_shape(req: &SwapRequest, fees: &FeePolicy, limits: &MintLimits) -> FedResult<()> {
    if req.request_id.trim().is_empty() || req.request_id.len() > 128 {
        return Err(FedError::InvalidRequest(
            "request_id must be 1..=128 bytes".into(),
        ));
    }
    if req.nullifiers.len() < MIN_SWAP_INPUTS || req.nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(FedError::InvalidRequest(format!(
            "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
            req.nullifiers.len()
        )));
    }
    if req.out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(FedError::InvalidRequest(format!(
            "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
            req.out_commitments.len()
        )));
    }
    if req.in_lock_hashes.len() != req.nullifiers.len() {
        return Err(FedError::InvalidRequest(
            "in_lock_hashes length must equal nullifiers length".into(),
        ));
    }
    if req.recovery_hints.len() > req.out_commitments.len() {
        return Err(FedError::InvalidRequest(
            "recovery_hints count cannot exceed out_commitments count".into(),
        ));
    }
    let mut seen_nf = BTreeSet::new();
    for nf in &req.nullifiers {
        if !seen_nf.insert(*nf) {
            return Err(FedError::InvalidRequest(
                "duplicate nullifier within swap request".into(),
            ));
        }
    }
    let mut seen_cm = BTreeSet::new();
    for cm in &req.out_commitments {
        if !seen_cm.insert(*cm) {
            return Err(FedError::InvalidRequest(
                "duplicate out_commitment within swap request".into(),
            ));
        }
    }
    validate_non_negative_amount(req.fee)?;
    if req.fee < fees.swap_fee_grains {
        return Err(FedError::InvalidRequest(format!(
            "swap fee {} below required swap_fee_grains {}",
            req.fee, fees.swap_fee_grains
        )));
    }
    if req.stark_proof_b64.len() > (limits.max_stark_proof_bytes * 4).div_ceil(3) + 8 {
        return Err(FedError::InvalidRequest(
            "STARK proof exceeds max_stark_proof_bytes".into(),
        ));
    }
    Ok(())
}

fn validate_melt_shape(req: &MeltRequest, limits: &MintLimits) -> FedResult<()> {
    if req.request_id.trim().is_empty() || req.request_id.len() > 128 {
        return Err(FedError::InvalidRequest(
            "request_id must be 1..=128 bytes".into(),
        ));
    }
    if req.nullifiers.len() < MIN_SWAP_INPUTS || req.nullifiers.len() > MAX_SWAP_INPUTS {
        return Err(FedError::InvalidRequest(format!(
            "nullifier count {} out of range {MIN_SWAP_INPUTS}..={MAX_SWAP_INPUTS}",
            req.nullifiers.len()
        )));
    }
    if req.out_commitments.len() > MAX_SWAP_OUTPUTS {
        return Err(FedError::InvalidRequest(format!(
            "out_commitments count {} exceeds max {MAX_SWAP_OUTPUTS}",
            req.out_commitments.len()
        )));
    }
    if req.in_lock_hashes.len() != req.nullifiers.len() {
        return Err(FedError::InvalidRequest(
            "in_lock_hashes length must equal nullifiers length".into(),
        ));
    }
    if req.recovery_hints.len() > req.out_commitments.len() {
        return Err(FedError::InvalidRequest(
            "recovery_hints count cannot exceed out_commitments count".into(),
        ));
    }
    let mut seen_nf = BTreeSet::new();
    for nf in &req.nullifiers {
        if !seen_nf.insert(*nf) {
            return Err(FedError::InvalidRequest(
                "duplicate nullifier within melt request".into(),
            ));
        }
    }
    let mut seen_cm = BTreeSet::new();
    for cm in &req.out_commitments {
        if !seen_cm.insert(*cm) {
            return Err(FedError::InvalidRequest(
                "duplicate out_commitment within melt request".into(),
            ));
        }
    }
    validate_non_negative_amount(req.fee)?;
    if req.stark_proof_b64.len() > (limits.max_stark_proof_bytes * 4).div_ceil(3) + 8 {
        return Err(FedError::InvalidRequest(
            "STARK proof exceeds max_stark_proof_bytes".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_input_locks(
    federation_id: &Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: &[Hash32],
    out_commitments: &[Hash32],
    in_lock_hashes: &[Hash32],
    melt_amount: u64,
    fee: u64,
    bind_digest: &Hash32,
    lock_witnesses: &[scruple_cash_core::LockAuthorization],
    epoch_timestamp: u64,
) -> FedResult<()> {
    let needs_lock = in_lock_hashes.iter().any(|h| *h != BEARER_LOCK_HASH);
    if !needs_lock {
        return Ok(());
    }
    let spend_digest = compute_spend_digest(
        federation_id,
        in_tree_id,
        out_tree_id,
        nullifiers,
        out_commitments,
        melt_amount,
        fee,
        bind_digest,
    )?;
    for (idx, lock_hash) in in_lock_hashes.iter().enumerate() {
        if *lock_hash == BEARER_LOCK_HASH {
            continue;
        }
        let auth = lock_witnesses
            .iter()
            .find(|w| w.input_index == idx)
            .ok_or_else(|| {
                FedError::LockVerificationFailed(format!(
                    "missing lock authorization witness for locked input index {idx}"
                ))
            })?;
        auth.verify(lock_hash, &spend_digest, epoch_timestamp)
            .map_err(|e| FedError::LockVerificationFailed(format!("input {idx}: {e}")))?;
    }
    Ok(())
}

fn hash_mint_request(req: &MintRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&(req.quote_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(req.quote_id.as_bytes());
    buf.extend_from_slice(&req.tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.outputs.len() as u32).to_le_bytes());
    for o in &req.outputs {
        buf.extend_from_slice(&o.amount.to_le_bytes());
        buf.extend_from_slice(&o.lock_hash);
        buf.extend_from_slice(&o.note_id);
        if let Some(h) = &o.recovery_hint {
            buf.push(1);
            buf.extend_from_slice(&h.tag);
            buf.extend_from_slice(&(h.ciphertext.len() as u32).to_le_bytes());
            buf.extend_from_slice(&h.ciphertext);
        } else {
            buf.push(0);
        }
    }
    blake3_domain(b"scruple-ecash-mintreq-v1", &buf)
}

fn hash_swap_request(req: &SwapRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&req.in_tree_id.to_le_bytes());
    buf.extend_from_slice(&req.out_tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.nullifiers.len() as u32).to_le_bytes());
    for nf in &req.nullifiers {
        buf.extend_from_slice(nf);
    }
    buf.extend_from_slice(&(req.out_commitments.len() as u32).to_le_bytes());
    for cm in &req.out_commitments {
        buf.extend_from_slice(cm);
    }
    buf.extend_from_slice(&(req.in_lock_hashes.len() as u32).to_le_bytes());
    for lh in &req.in_lock_hashes {
        buf.extend_from_slice(lh);
    }
    buf.extend_from_slice(&req.fee.to_le_bytes());
    buf.extend_from_slice(&req.bind_digest);
    blake3_domain(b"scruple-ecash-swapreq-v1", &buf)
}

fn hash_melt_request(req: &MeltRequest) -> Hash32 {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&(req.quote_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(req.quote_id.as_bytes());
    buf.extend_from_slice(&req.in_tree_id.to_le_bytes());
    buf.extend_from_slice(&req.out_tree_id.to_le_bytes());
    buf.extend_from_slice(&(req.nullifiers.len() as u32).to_le_bytes());
    for nf in &req.nullifiers {
        buf.extend_from_slice(nf);
    }
    buf.extend_from_slice(&(req.out_commitments.len() as u32).to_le_bytes());
    for cm in &req.out_commitments {
        buf.extend_from_slice(cm);
    }
    buf.extend_from_slice(&(req.in_lock_hashes.len() as u32).to_le_bytes());
    for lh in &req.in_lock_hashes {
        buf.extend_from_slice(lh);
    }
    buf.extend_from_slice(&req.fee.to_le_bytes());
    buf.extend_from_slice(&req.bind_digest);
    buf.extend_from_slice(&req.refund_note_id.unwrap_or([0u8; 32]));
    buf.extend_from_slice(&req.refund_lock_hash.unwrap_or([0u8; 32]));
    if let Some(h) = &req.refund_recovery_hint {
        buf.push(1);
        buf.extend_from_slice(&h.tag);
        buf.extend_from_slice(&(h.ciphertext.len() as u32).to_le_bytes());
        buf.extend_from_slice(&h.ciphertext);
    } else {
        buf.push(0);
    }
    blake3_domain(b"scruple-ecash-meltreq-v1", &buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{
        compute_htlc_digest, compute_melt_bind_digest, compute_note_id, decrypt_recovery_hint,
        derive_multisig_keypair, derive_multisig_pubkey, encrypt_recovery_hint,
        format_address_bech32m, generate_keypair_from_seed, parse_bech32m_for_network,
        sign_message, verify_merkle_path, HtlcLock, HtlcWitness, LockAuthorization, LockDescriptor,
        LockWitness, MintOutputSpec, Note, NullifierState, ADDR_VERSION_SQISIGN_L1, TREE_DEPTH,
    };

    use crate::bft::{GuardianBftKeypair, TestDigestStarkVerifier};
    use crate::l1_tx::{Output, PartialTx};
    use crate::rpc_client::MockScrupleL1Rpc;
    use crate::vault::COLD_VAULT_ACCOUNT;

    struct TestFedFixture<V: StarkVerifier> {
        engine: FederationEngine<MockScrupleL1Rpc, V>,
        rpc: MockScrupleL1Rpc,
        cold_seeds: Vec<[u8; 64]>,
    }

    fn build_fixture<V: StarkVerifier>(
        network: Network,
        threshold: u8,
        n: u8,
        storage: FedStorage,
        verifier: V,
        customize: impl FnOnce(&mut FederationConfig),
    ) -> TestFedFixture<V> {
        let mut bft_signers = Vec::new();
        let mut descs = Vec::new();
        let mut cold_seeds = Vec::new();
        let mut hot_seeds = Vec::new();

        for i in 0..n {
            let bft_kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
            let cold_seed = [i + 50; 64];
            let hot_seed = [i + 100; 64];
            let cold_pk0 = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
            let hot_pk0 = derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0);
            descs.push(GuardianDescriptor {
                guardian_id: i,
                name: format!("g{i}"),
                url: format!("https://g{i}.{}.scruple.test", network.as_str()),
                mldsa65_pk: bft_kp.public_key.to_vec(),
                cold_master_pk: cold_pk0,
                hot_master_pk: hot_pk0,
            });
            bft_signers.push(bft_kp);
            cold_seeds.push(cold_seed);
            hot_seeds.push(hot_seed);
        }

        let mut cfg =
            FederationConfig::default_for_network(network, threshold, descs.clone(), 1_800_000_000);
        customize(&mut cfg);
        let quorum = GuardianQuorum::new(threshold, &descs, bft_signers).unwrap();
        let vault_keys =
            VaultKeyManager::from_seeds_for_setup(network, threshold, &cold_seeds, hot_seeds, 4)
                .unwrap();
        let rpc = MockScrupleL1Rpc::new(network);
        let engine =
            FederationEngine::new(cfg, quorum, vault_keys, storage, rpc.clone(), verifier).unwrap();
        TestFedFixture {
            engine,
            rpc,
            cold_seeds,
        }
    }

    fn fund_and_mint_note<V: StarkVerifier>(
        fx: &TestFedFixture<V>,
        amount: u64,
        secret: Hash32,
        lock_hash: Hash32,
        with_hint: bool,
    ) -> (Note, u32, MintResponse) {
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: amount,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, fx.engine.network()).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, amount)]);
        let confs = fx.engine.info().unwrap().l1_policy.standard_confirmations;
        fx.rpc.mine_empty_blocks(confs);
        fx.engine.tick_l1_sync().unwrap();

        let tree_id = fx.engine.info().unwrap().trees.active_tree_id;
        let note = Note::new(
            fx.engine.federation_id(),
            tree_id,
            amount,
            lock_hash,
            secret,
        )
        .unwrap();
        let hint = if with_hint {
            Some(encrypt_recovery_hint(&secret, amount, &lock_hash).unwrap())
        } else {
            None
        };
        let resp = fx
            .engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id,
                outputs: vec![MintOutputSpec {
                    amount,
                    lock_hash,
                    note_id: note.note_id(),
                    recovery_hint: hint,
                }],
            })
            .unwrap();
        (note, resp.leaf_indices[0], resp)
    }

    #[test]
    fn full_mint_swap_restore_idempotency_cross_tree_and_sunset_pruning() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let info = fx.engine.info().unwrap();
        assert_eq!(info.network, Network::Testnet);
        assert_eq!(info.custody.threshold, 3);
        assert_eq!(info.custody.guardians_total, 4);
        assert!(info.custody.cold_vault_addrs[0].starts_with("txsl1z"));
        assert!(info.custody.hot_pool_addrs[0].starts_with("txsl1z"));

        // 1. Mint note with recovery hint & verify ML-DSA-65 attestation + subtree sync + restore.
        let secret1 = [0x11u8; 32];
        let (note1, idx1, mint_resp) =
            fund_and_mint_note(&fx, 100_000, secret1, BEARER_LOCK_HASH, true);
        assert_eq!(idx1, 0);
        assert_eq!(mint_resp.guardian_sigs.len(), 3);

        // Verify ML-DSA-65 quorum attestation on merkle_root & merkle_path & 1,024-leaf subtree.
        let root_resp = fx.engine.merkle_root(0).unwrap();
        let att = EpochAttestation {
            federation_id: fx.engine.federation_id(),
            epoch_id: root_resp.epoch_id,
            epoch_timestamp: root_resp.epoch_timestamp,
            tree_id: 0,
            leaf_count: root_resp.leaf_count,
            anchor_root: root_resp.anchor_root,
        };
        fx.engine
            .quorum()
            .verify_epoch_attestation(&att, &root_resp.guardian_sigs)
            .unwrap();

        let path_resp = fx.engine.merkle_path(0, idx1).unwrap();
        let path_arr: [Hash32; TREE_DEPTH] = path_resp.siblings.try_into().unwrap();
        assert!(verify_merkle_path(
            &note1.commitment().unwrap(),
            idx1,
            &path_arr,
            &root_resp.anchor_root
        ));

        let sub = fx.engine.merkle_subtree(0, 0).unwrap();
        assert_eq!(sub.leaves.len(), 1024);
        assert_eq!(sub.upper_siblings.len(), TREE_DEPTH - 10);

        // Mint idempotency: identical retry returns cached response; conflicting outputs -> 409.
        let hint1 = encrypt_recovery_hint(&secret1, 100_000, &BEARER_LOCK_HASH).unwrap();
        let mint_retry = fx
            .engine
            .mint(MintRequest {
                quote_id: mint_resp.quote_id.clone(),
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 100_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note1.note_id(),
                    recovery_hint: Some(hint1.clone()),
                }],
            })
            .unwrap();
        assert_eq!(mint_retry, mint_resp);

        let mint_conflict = fx.engine.mint(MintRequest {
            quote_id: mint_resp.quote_id,
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 100_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: [0xEEu8; 32],
                recovery_hint: None,
            }],
        });
        assert!(matches!(mint_conflict, Err(FedError::Conflict(_))));

        // Restore recovery hint.
        let restored = fx
            .engine
            .restore(RestoreRequest {
                hint_tags: vec![hint1.tag, [0x99u8; 16]],
            })
            .unwrap();
        assert_eq!(restored.hints.len(), 1);
        let dec_pt = decrypt_recovery_hint(&secret1, &restored.hints[0].ciphertext).unwrap();
        assert_eq!(dec_pt.amount, 100_000);

        // 2. Rotate tree 0 -> RETIRED, open tree 1 -> ACTIVE, then execute a cross-tree swap!
        assert_eq!(fx.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
        assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, 1);
        assert_eq!(fx.engine.info().unwrap().trees.retired_trees.len(), 1);

        let secret2 = [0x22u8; 32];
        let note2 = Note::new_bearer(fx.engine.federation_id(), 1, 99_999, secret2).unwrap();
        let hint2 = encrypt_recovery_hint(&secret2, 99_999, &BEARER_LOCK_HASH).unwrap();
        let nf1 = note1.nullifier().unwrap();
        let cm2 = note2.commitment().unwrap();
        let bind_digest =
            compute_swap_bind_digest("req_swap_cross_1", std::slice::from_ref(&hint2));
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: root_resp.anchor_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest,
        };
        let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));

        // Tampered bind_digest must fail.
        let mut bad_req = SwapRequest {
            request_id: "req_swap_cross_1".into(),
            in_tree_id: 0,
            out_tree_id: 1,
            anchor_root: root_resp.anchor_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: [0xFF; 32],
            stark_proof_b64: proof_b64.clone(),
            lock_witnesses: vec![],
            recovery_hints: vec![hint2.clone()],
        };
        assert!(fx.engine.swap(bad_req.clone()).is_err());

        // Valid cross-tree swap succeeds!
        bad_req.bind_digest = bind_digest;
        let swap_resp = fx.engine.swap(bad_req.clone()).unwrap();
        assert_eq!(swap_resp.out_tree_id, 1);
        assert_eq!(swap_resp.leaf_indices, vec![0]);

        // Idempotent retry by request_id AND by nullifiers[0] returns exact cached SwapResponse!
        let swap_retry = fx.engine.swap(bad_req.clone()).unwrap();
        assert_eq!(swap_retry, swap_resp);

        // Conflicting retry with same nullifier[0] -> 409 Conflict.
        let mut conflict_req = bad_req;
        conflict_req.out_commitments = vec![[0x77; 32]];
        assert!(matches!(
            fx.engine.swap(conflict_req),
            Err(FedError::Conflict(_))
        ));

        // Check nullifier state in tree 0 -> SPENT.
        let cs = fx
            .engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf1, [0xAA; 32]],
            })
            .unwrap();
        assert_eq!(
            cs.states,
            vec![NullifierState::Spent, NullifierState::Unspent]
        );

        // 3. Sunset pruning of retired tree 0!
        assert!(fx.engine.prune_sunset_tree(0).is_err()); // Before sunset -> rejected!
        let sunset = fx.engine.info().unwrap().trees.retired_trees[0].sunset_unix;
        fx.engine.set_consensus_timestamp_for_test(sunset).unwrap();
        let snap = fx.engine.prune_sunset_tree(0).unwrap();
        assert_eq!(snap.tree_id, 0);
        assert_eq!(snap.pruned_spent_nullifiers, 1);
        assert_eq!(snap.pruned_recovery_hints, 1);
        assert!(matches!(
            fx.engine.merkle_root(0),
            Err(FedError::PrunedTree(0))
        ));
        let cs_pruned = fx
            .engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf1],
            })
            .unwrap();
        assert_eq!(cs_pruned.states, vec![NullifierState::Pruned]);
    }

    #[test]
    fn late_deposit_automatically_reopens_expired_quote_within_30_days() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 250_000,
            })
            .unwrap();
        // Advance past expiry_unix -> EXPIRED.
        fx.engine
            .set_consensus_timestamp_for_test(q.expiry_unix + 60)
            .unwrap();
        let rep1 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep1.deposits_expired, 1);
        assert_eq!(
            fx.engine.get_mint_quote(&q.quote_id).unwrap().state,
            MintQuoteState::Expired
        );

        // 15 days later (still within 30-day monitor_until_unix!), L1 payment arrives & confirms!
        fx.engine
            .set_consensus_timestamp_for_test(q.expiry_unix + 15 * 86_400)
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Testnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 240_000)]);
        fx.rpc.mine_empty_blocks(6);
        let rep2 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep2.late_deposits_reopened, 1);

        let updated = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(updated.state, MintQuoteState::Paid);
        assert_eq!(updated.credited_grains, 240_000);

        // User can now mint the credited late deposit with zero fund loss!
        let resp = fx
            .engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 240_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: compute_note_id(&[0x44; 32]),
                    recovery_hint: None,
                }],
            })
            .unwrap();
        assert_eq!(resp.leaf_indices, vec![0]);
    }

    #[test]
    fn confirmation_gated_melt_reorg_retry_rbf_bump_and_confirm() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.rbf_retry_interval_secs = 300;
                cfg.rbf_fee_step_grains = 2_000;
            },
        );

        // Deposit 500_000 grains (routes into Hot Pool since Hot Pool < cap) & mint note.
        let secret_in = [0x31u8; 32];
        let (note_in, _idx, mint_resp) =
            fund_and_mint_note(&fx, 500_000, secret_in, BEARER_LOCK_HASH, false);
        let nf_in = note_in.nullifier().unwrap();

        // Cross-network melt address (Mainnet xsl1p... on Testnet) MUST be rejected!
        let mainnet_addr =
            format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x88; 32]);
        assert!(fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: mainnet_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .is_err());

        // Valid Testnet melt quote for 100_000 grains + 5_000 fee_reserve = 105_000 melt_amount.
        let rx_hash = [0x88u8; 32];
        let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();

        let secret_change = [0x32u8; 32];
        let change_note =
            Note::new_bearer(fx.engine.federation_id(), 0, 395_000, secret_change).unwrap();
        let cm_change = change_note.commitment().unwrap();
        let bind_digest = compute_melt_bind_digest(
            "req_melt_1",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            mq.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_change],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: mq.amount_grains + mq.fee_reserve_grains,
            fee: 0,
            bind_digest,
        };
        let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));
        let melt_req = MeltRequest {
            request_id: "req_melt_1".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_change],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest,
            stark_proof_b64: proof_b64,
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };

        // 1. Submit melt -> PENDING, nullifier strictly PENDING, change NOT appended yet!
        let mresp = fx.engine.melt(melt_req.clone()).unwrap();
        assert_eq!(mresp.state, MeltState::Pending);
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Pending]
        );
        assert_eq!(fx.engine.merkle_root(0).unwrap().leaf_count, 1);

        // 2. tick_melt_batch broadcasts TxAuth::Multisig -> BROADCAST, nullifier STILL PENDING!
        let brep = fx.engine.tick_melt_batch().unwrap();
        assert_eq!(brep.melts_broadcast, 1);
        let orig_txid = brep.l1_txid.unwrap();
        assert_eq!(
            fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Broadcast
        );
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Pending]
        );

        // 3. Mine 3 blocks (< 6 standard confs): nullifier STILL PENDING!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(
            fx.engine
                .get_melt_quote(&mq.quote_id)
                .unwrap()
                .confirmations,
            3
        );
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Pending]
        );

        // 4. L1 reorg rolls back those 3 blocks! tick_l1_sync deterministically re-broadcasts tx!
        fx.rpc.simulate_reorg(3, 1);
        let reorg_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(reorg_rep.batches_retried, 1);
        assert!(fx.rpc.get_tx(&orig_txid).unwrap().is_some());

        // 5. Stall in mempool past rbf_retry_interval_secs -> FSS-RBF bump_tx replaces tx!
        let cur_ts = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(cur_ts + 400)
            .unwrap();
        let rbf_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rbf_rep.batches_rbf_bumped, 1);
        let bumped_txid = fx
            .engine
            .get_melt_quote(&mq.quote_id)
            .unwrap()
            .l1_txid
            .unwrap();
        assert_ne!(bumped_txid, orig_txid);

        // 6. Mine bumped tx + 5 more blocks (6 confirmations) -> CONFIRMED + SPENT + change appended!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(5);
        let conf_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(conf_rep.batches_confirmed, 1);

        let final_q = fx.engine.get_melt_quote(&mq.quote_id).unwrap();
        assert_eq!(final_q.state, MeltState::Confirmed);
        assert_eq!(final_q.confirmations, 6);
        assert_eq!(final_q.change_leaf_indices, vec![1]);
        assert_eq!(fx.engine.merkle_root(0).unwrap().leaf_count, 2);
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_in],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );

        // Idempotent retry of melt() returns live CONFIRMED state + change_leaf_indices!
        let retry_resp = fx.engine.melt(melt_req).unwrap();
        assert_eq!(retry_resp.state, MeltState::Confirmed);
        assert_eq!(retry_resp.change_leaf_indices, vec![1]);
    }

    #[test]
    fn timed_out_melt_anti_zombie_sweep_and_zero_change_refund_both_paths() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.melt_timeout_secs = 600;
            },
        );
        // Seed a small operator L1 fee-reserve UTXO in the Hot Pool (no eCash liabilities minted)
        // so anti-zombie sweep miner fees are absorbed by federation equity, keeping user reserves 100% backed.
        let hot0_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
        let (hot0_ver, hot0_hash) = parse_bech32m_for_network(&hot0_addr, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(hot0_ver, hot0_hash, 50_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();

        // --- Path A: Clean Un-spend with change == 0 (k_out == 0) ---
        let secret_a = [0xA1u8; 32];
        let (note_a, _, mint_a) =
            fund_and_mint_note(&fx, 105_000, secret_a, BEARER_LOCK_HASH, false);
        let nf_a = note_a.nullifier().unwrap();

        let rx_hash = [0x91u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_a = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr.clone(),
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd_a = compute_melt_bind_digest(
            "req_zero_change_a",
            &mq_a.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt_a = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_a.new_root,
            nullifiers: vec![nf_a],
            out_commitments: vec![], // change == 0!
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd_a,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_zero_change_a".into(),
                quote_id: mq_a.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_a.new_root,
                nullifiers: vec![nf_a],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_a,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_a)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        let brep_a = fx.engine.tick_melt_batch().unwrap();
        let txid_a = brep_a.l1_txid.unwrap();
        // Evict melt tx from mempool & exceed melt_timeout_secs!
        assert!(fx.rpc.evict_from_mempool(&txid_a));
        let now = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now + 700)
            .unwrap();

        // First sync triggers mandatory anti-zombie self-spend (NOT refunded yet!).
        let inv_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(inv_rep.batches_invalidating, 1);
        assert_eq!(inv_rep.batches_refunded, 0);
        assert_eq!(
            fx.engine.get_melt_quote(&mq_a.quote_id).unwrap().state,
            MeltState::Broadcast
        );

        // Mine anti-zombie self-spend to standard_confirmations (Devnet = 2 blocks) -> REFUNDED!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        let ref_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(ref_rep.batches_refunded, 1);
        assert_eq!(
            fx.engine.get_melt_quote(&mq_a.quote_id).unwrap().state,
            MeltState::Refunded
        );
        // Nullifier cleanly released back to UNSPENT!
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_a],
                })
                .unwrap()
                .states,
            vec![NullifierState::Unspent]
        );

        // --- Path B: BFT Refund-Note Mint with change == 0 and committed refund_note_id ---
        let secret_b = [0xB2u8; 32];
        let refund_secret = [0xB3u8; 32];
        let refund_note_id = compute_note_id(&refund_secret);
        let (note_b, _, mint_b) =
            fund_and_mint_note(&fx, 105_000, secret_b, BEARER_LOCK_HASH, false);
        let nf_b = note_b.nullifier().unwrap();
        let mq_b = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let refund_hint_b =
            encrypt_recovery_hint(&refund_secret, 105_000, &BEARER_LOCK_HASH).unwrap();
        let bd_b = compute_melt_bind_digest_with_refund(
            "req_zero_change_b",
            &mq_b.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &refund_note_id,
            &BEARER_LOCK_HASH,
            &[],
            Some(&refund_hint_b),
        );
        let stmt_b = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_b.new_root,
            nullifiers: vec![nf_b],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd_b,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_zero_change_b".into(),
                quote_id: mq_b.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_b.new_root,
                nullifiers: vec![nf_b],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_b,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_b)),
                lock_witnesses: vec![],
                refund_note_id: Some(refund_note_id),
                refund_lock_hash: Some(BEARER_LOCK_HASH),
                refund_recovery_hint: Some(refund_hint_b.clone()),
                recovery_hints: vec![],
            })
            .unwrap();

        let brep_b = fx.engine.tick_melt_batch().unwrap();
        assert!(fx.rpc.evict_from_mempool(&brep_b.l1_txid.unwrap()));
        let now2 = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now2 + 700)
            .unwrap();
        fx.engine.tick_l1_sync().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();

        let q_b = fx.engine.get_melt_quote(&mq_b.quote_id).unwrap();
        assert_eq!(q_b.state, MeltState::Refunded);
        let refund_leaf_idx = q_b.refund_leaf_index.expect("Path B mints refund note");
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_b],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );
        // Verify minted refund note authenticates cleanly in the Merkle tree!
        let expected_refund_cm = compute_commitment(
            &fx.engine.federation_id(),
            0,
            105_000,
            &BEARER_LOCK_HASH,
            &refund_note_id,
        )
        .unwrap();
        let path = fx.engine.merkle_path(0, refund_leaf_idx).unwrap();
        let arr: [Hash32; TREE_DEPTH] = path.siblings.try_into().unwrap();
        assert!(verify_merkle_path(
            &expected_refund_cm,
            refund_leaf_idx,
            &arr,
            &path.anchor_root
        ));
        // C2: verify Path B refund note's recovery hint was persisted in RECOVERY_HINTS_TABLE
        // keyed to `(0, refund_leaf_idx)` and is recoverable via `/v1/restore`!
        let restored = fx
            .engine
            .restore(RestoreRequest {
                hint_tags: vec![refund_hint_b.tag],
            })
            .unwrap();
        assert_eq!(restored.hints.len(), 1);
        assert_eq!(restored.hints[0].tree_id, 0);
        assert_eq!(restored.hints[0].leaf_index, refund_leaf_idx);
        let dec = decrypt_recovery_hint(&refund_secret, &restored.hints[0].ciphertext).unwrap();
        assert_eq!(dec.amount, 105_000);
        assert_eq!(dec.lock_hash, BEARER_LOCK_HASH);
    }

    #[test]
    fn direct_to_cold_deposit_routing_awaiting_refill_and_airgap_qr_refill() {
        let fx = build_fixture(
            Network::Mainnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                // Set hot_pool_cap_grains low so a 1_000_000 deposit routes DIRECTLY to Cold Vault!
                cfg.hot_signer_policy.hot_pool_cap_grains = 200_000;
            },
        );
        // Seed a small operator L1 fee-reserve UTXO in the Cold Vault (no eCash liabilities minted)
        // so Cold -> Hot refill miner fees are covered by federation equity without creating a reserve deficit.
        let cold0_addr = fx.engine.info().unwrap().custody.cold_vault_addrs[0].clone();
        let (cold0_ver, cold0_hash) =
            parse_bech32m_for_network(&cold0_addr, Network::Mainnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(cold0_ver, cold0_hash, 20_000)]);
        fx.rpc.mine_empty_blocks(6);
        fx.engine.tick_l1_sync().unwrap();

        let secret = [0xC1u8; 32];
        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 1_000_000, secret, BEARER_LOCK_HASH, false);
        let solv = fx.engine.solvency_snapshot().unwrap();
        assert_eq!(solv.confirmed_cold_utxos_grains, 1_020_000);
        assert_eq!(solv.confirmed_hot_utxos_grains, 0);
        assert!(solv.is_solvent);

        // User requests melt of 100_000 grains while Hot Pool is empty -> AWAITING_REFILL!
        let rx_hash = [0x77; 32];
        let rx_addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf = note.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fx.engine.federation_id(), 0, 895_000, [0xC2; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest(
            "req_refill_melt",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        let mresp = fx
            .engine
            .melt(MeltRequest {
                request_id: "req_refill_melt".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        assert_eq!(mresp.state, MeltState::AwaitingRefill);

        // Air-gapped Cold -> Hot refill via xslms1:p: QR workflow!
        let refill = fx.engine.export_cold_refill(180_000).unwrap();
        assert!(refill.xslms_qr.starts_with("xslms1:p:"));
        let (net, mut ptx) = PartialTx::from_xslms_qr(&refill.xslms_qr).unwrap();
        assert_eq!(net, Network::Mainnet);

        // Offline guardians (3-of-4) cosign spent Cold Vault indices with Cold seeds.
        for seed in fx.cold_seeds.iter().take(3) {
            for idx in [0u32, 1u32] {
                let (pk, sk) = derive_multisig_keypair(seed, COLD_VAULT_ACCOUNT, idx);
                ptx.add_partial_sig(&pk, &sk).unwrap();
            }
        }
        let refill_tx = ptx.finalize().unwrap();
        fx.rpc.submit_tx(&refill_tx, false).unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(5);
        fx.engine.tick_l1_sync().unwrap();

        // Now tick_melt_batch broadcasts the previously AWAITING_REFILL melt!
        let brep = fx.engine.tick_melt_batch().unwrap();
        assert_eq!(brep.melts_broadcast, 1);
        assert_eq!(
            fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Broadcast
        );
    }

    #[test]
    fn htlc_locktime_evaluated_strictly_against_bft_consensus_clock_and_persists_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("fed.redb");

        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::open(&db_path).unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let (rx_pk, _rx_sk) = generate_keypair_from_seed([0xD1; 32]);
        let (rf_pk, rf_sk) = generate_keypair_from_seed([0xD2; 32]);
        let locktime = 1_800_000_500u64;
        let htlc = HtlcLock {
            htlc_digest: compute_htlc_digest(&[0x55; 32]),
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        };
        let lock_hash = htlc.lock_hash();

        let (note, _, mint_resp) = fund_and_mint_note(&fx, 50_000, [0xD3; 32], lock_hash, false);
        let nf = note.nullifier().unwrap();
        let cm_out = Note::new_bearer(fx.engine.federation_id(), 0, 49_999, [0xD4; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_swap_bind_digest("req_htlc_refund", &[]);
        let spend_digest = compute_spend_digest(
            &fx.engine.federation_id(),
            0,
            0,
            &[nf],
            &[cm_out],
            0,
            1,
            &bd,
        )
        .unwrap();
        let rf_sig = sign_message(&rf_sk, &spend_digest).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_hash],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let req = SwapRequest {
            request_id: "req_htlc_refund".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_hash],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::Htlc(htlc),
                witness: LockWitness::Htlc(HtlcWitness::Refund { sig: rf_sig }),
            }],
            recovery_hints: vec![],
        };

        // Before consensus clock reaches locktime -> rejected!
        assert!(matches!(
            fx.engine.swap(req.clone()),
            Err(FedError::LockVerificationFailed(_))
        ));

        // Advance BFT consensus clock across two epochs (clamped +300s max per epoch despite Byzantine outlier!).
        let ts1 = fx
            .engine
            .advance_consensus_clock(&[1_800_000_250, 1_800_000_260, 1_800_000_270, 9_999_999_999])
            .unwrap();
        assert_eq!(ts1, 1_800_000_270);
        let ts2 = fx
            .engine
            .advance_consensus_clock(&[1_800_000_500, 1_800_000_505, 1_800_000_510])
            .unwrap();
        assert_eq!(ts2, 1_800_000_505);

        // Now HTLC refund succeeds!
        let resp = fx.engine.swap(req).unwrap();
        assert_eq!(resp.leaf_indices, vec![1]);

        // Re-open on-disk redb database to verify 100% ACID durability across restart!
        let fed_id_before = fx.engine.federation_id();
        drop(fx);
        let fx_reopened = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::open(&db_path).unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        assert_eq!(fx_reopened.engine.federation_id(), fed_id_before);
        assert_eq!(fx_reopened.engine.merkle_root(0).unwrap().leaf_count, 2);
        assert_eq!(
            fx_reopened
                .engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );
    }

    #[test]
    fn dsproof_pauses_fast_confirmations_and_real_scruple_cash_zk_stark_swap() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            ScrupleCashZkVerifier,
            |cfg| {
                cfg.l1_policy.fast_confirmations = Some(1);
                cfg.l1_policy.fast_mint_max_grains = 100_000;
            },
        );

        // 1. Double-spend fraud proof on mempool deposit pauses fast_confirmations.
        let q_ds = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q_ds.address, Network::Devnet).unwrap();
        let mp_txid = fx
            .rpc
            .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 1);
        fx.rpc.inject_dsproof("0:999999:1", &mp_txid, &[0xFF; 32]);
        let ds_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(ds_rep.deposits_double_spend_detected, 1);
        assert_eq!(
            fx.engine.get_mint_quote(&q_ds.quote_id).unwrap().state,
            MintQuoteState::DoubleSpendDetected
        );
        assert_eq!(fx.engine.info().unwrap().l1_policy.fast_confirmations, None);
        fx.rpc.clear_dsproofs();

        // 2. End-to-end swap verified by the REAL Winterfell FRI STARK verifier (`ScrupleCashZkVerifier`)!
        let secret_in = [0xE1u8; 32];
        let (note_in, leaf_idx, mint_resp) =
            fund_and_mint_note(&fx, 80_000, secret_in, BEARER_LOCK_HASH, false);
        let path_resp = fx.engine.merkle_path(0, leaf_idx).unwrap();
        let merkle_path: [Hash32; TREE_DEPTH] = path_resp.siblings.try_into().unwrap();

        let secret_out = [0xE2u8; 32];
        let note_out = Note::new_bearer(fx.engine.federation_id(), 0, 79_999, secret_out).unwrap();
        let nf_in = note_in.nullifier().unwrap();
        let cm_out = note_out.commitment().unwrap();
        let bd = compute_swap_bind_digest("req_real_stark_swap", &[]);

        let zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let zk_wit = scruple_cash_zk::SwapMeltWitness {
            inputs: vec![scruple_cash_zk::InputNoteWitness {
                secret: secret_in,
                amount: 80_000,
                leaf_index: leaf_idx,
                merkle_path,
            }],
            outputs: vec![scruple_cash_zk::OutputNoteWitness {
                out_note_id: note_out.note_id(),
                out_amount: 79_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        let real_proof = scruple_cash_zk::prove_swap_melt(&zk_pub, &zk_wit).unwrap();
        let proof_b64 = BASE64_STD.encode(real_proof.as_bytes());

        let swap_resp = fx
            .engine
            .swap(SwapRequest {
                request_id: "req_real_stark_swap".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf_in],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 1,
                bind_digest: bd,
                stark_proof_b64: proof_b64,
                lock_witnesses: vec![],
                recovery_hints: vec![],
            })
            .unwrap();
        assert_eq!(swap_resp.leaf_indices, vec![1]);
    }

    #[test]
    fn path_a_refunded_note_can_be_remelted_while_old_request_id_stays_idempotent() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.melt_timeout_secs = 600;
            },
        );
        // Seed equity buffer for anti-zombie sweep miner fee.
        let hot0_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
        let (hot0_ver, hot0_hash) = parse_bech32m_for_network(&hot0_addr, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(hot0_ver, hot0_hash, 50_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();

        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 105_000, [0xF1; 32], BEARER_LOCK_HASH, false);
        let nf = note.nullifier().unwrap();
        let rx_hash = [0x92u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);

        // First melt times out and recovers via Path A (clean un-spend).
        let mq1 = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr.clone(),
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd1 = compute_melt_bind_digest(
            "req_remelt_old",
            &mq1.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt1 = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd1,
        };
        let req1 = MeltRequest {
            request_id: "req_remelt_old".into(),
            quote_id: mq1.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd1,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };
        fx.engine.melt(req1.clone()).unwrap();
        let brep1 = fx.engine.tick_melt_batch().unwrap();
        assert!(fx.rpc.evict_from_mempool(&brep1.l1_txid.unwrap()));
        let now = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now + 700)
            .unwrap();
        fx.engine.tick_l1_sync().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(
            fx.engine.get_melt_quote(&mq1.quote_id).unwrap().state,
            MeltState::Refunded
        );

        // Retrying the OLD request_id still returns idempotent Refunded!
        assert_eq!(fx.engine.melt(req1).unwrap().state, MeltState::Refunded);

        // Re-melting the SAME recovered note under a brand-new quote_id + request_id succeeds!
        let mq2 = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd2 = compute_melt_bind_digest(
            "req_remelt_new",
            &mq2.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt2 = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd2,
        };
        let resp2 = fx
            .engine
            .melt(MeltRequest {
                request_id: "req_remelt_new".into(),
                quote_id: mq2.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd2,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt2)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        assert_eq!(resp2.state, MeltState::Pending);

        fx.engine.tick_melt_batch().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(
            fx.engine.get_melt_quote(&mq2.quote_id).unwrap().state,
            MeltState::Confirmed
        );
    }

    #[test]
    fn tree_rotation_deferred_while_inflight_melt_targets_active_tree() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                // Trigger automatic age-based rotation after 1 epoch!
                cfg.max_tree_age_epochs = Some(1);
            },
        );

        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 200_000, [0xF2; 32], BEARER_LOCK_HASH, false);
        // After the mint (epoch 1), max_tree_age_epochs=1 already rotated active_tree_id to 1.
        // Mint one more note in tree 1, wait — let's test explicitly with a fresh tree:
        assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, 1);

        let (note1, _, mint1) =
            fund_and_mint_note(&fx, 200_000, [0xF3; 32], BEARER_LOCK_HASH, false);
        // Tree 1 rotated to tree 2 on mint; test starting an in-flight melt on active_tree_id = 2!
        let _ = (note, mint_resp);
        let active_id = fx.engine.info().unwrap().trees.active_tree_id;
        assert_eq!(active_id, 2);

        let rx_hash = [0x93u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf1 = note1.nullifier().unwrap();
        let chg_note =
            Note::new_bearer(fx.engine.federation_id(), active_id, 95_000, [0xF4; 32]).unwrap();
        let cm_chg = chg_note.commitment().unwrap();
        let bd = compute_melt_bind_digest(
            "req_rot_defer",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 1,
            out_tree_id: active_id,
            anchor_root: mint1.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_rot_defer".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 1,
                out_tree_id: active_id,
                anchor_root: mint1.new_root,
                nullifiers: vec![nf1],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        // While melt is in-flight targeting `active_id`, automatic rotation returns Ok(None)
        // and forced rotation returns Err(Conflict) so change commitment is never stranded!
        assert_eq!(fx.engine.maybe_rotate_active_tree(false).unwrap(), None);
        assert!(matches!(
            fx.engine.maybe_rotate_active_tree(true),
            Err(FedError::Conflict(_))
        ));
        assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, active_id);

        // Confirm the melt: change commitment appends into exact `out_tree_id == active_id`,
        // and deferred age-based rotation now triggers cleanly to `active_id + 1`!
        fx.engine.tick_melt_batch().unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        fx.engine.tick_l1_sync().unwrap();

        let confirmed = fx.engine.get_melt_quote(&mq.quote_id).unwrap();
        assert_eq!(confirmed.state, MeltState::Confirmed);
        assert_eq!(confirmed.change_leaf_indices, vec![0]);

        // Verify change note authenticates in exact `active_id` (now RETIRED with frozen final_root)!
        let path = fx.engine.merkle_path(active_id, 0).unwrap();
        let arr: [Hash32; TREE_DEPTH] = path.siblings.try_into().unwrap();
        assert!(verify_merkle_path(&cm_chg, 0, &arr, &path.anchor_root));
        assert_eq!(
            fx.engine.info().unwrap().trees.active_tree_id,
            active_id + 1
        );
    }

    #[test]
    fn invalidating_batch_finalizes_confirmed_if_original_tx_wins_l1_race() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.l1_policy.melt_timeout_secs = 600;
            },
        );
        let (note, _, mint_resp) =
            fund_and_mint_note(&fx, 105_000, [0xF5; 32], BEARER_LOCK_HASH, false);
        let nf = note.nullifier().unwrap();
        let rx_hash = [0x94u8; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let bd = compute_melt_bind_digest(
            "req_inv_race",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_inv_race".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        // Broadcast original melt tx; leave it in mempool and advance clock past melt_timeout_secs!
        fx.engine.tick_melt_batch().unwrap();
        let now = fx.engine.info().unwrap().epoch_timestamp;
        fx.engine
            .set_consensus_timestamp_for_test(now + 700)
            .unwrap();

        // Sync sees timeout while original tx is in mempool -> transitions batch to Invalidating!
        let rep1 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep1.batches_invalidating, 1);

        // Now miners mine the ORIGINAL melt tx from mempool and reach standard_confirmations (2)!
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);

        // Sync detects original tx won the race -> finalizes CONFIRMED (NOT stuck forever)!
        let rep2 = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep2.batches_confirmed, 1);
        assert_eq!(rep2.batches_refunded, 0);
        assert_eq!(
            fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Confirmed
        );
        assert_eq!(
            fx.engine
                .check_state(CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf],
                })
                .unwrap()
                .states,
            vec![NullifierState::Spent]
        );
    }

    #[test]
    fn federation_engine_rejects_unsafe_quorums_and_custody_mode_mismatches() {
        let make_guardian_descs = |n: u8| -> Vec<GuardianDescriptor> {
            (0..n)
                .map(|i| {
                    let kp = GuardianBftKeypair::from_seed(i, &[i + 30; 32]);
                    GuardianDescriptor {
                        guardian_id: i,
                        name: format!("g{i}"),
                        url: format!("https://g{i}.devnet.scruple.test"),
                        mldsa65_pk: kp.public_key.to_vec(),
                        cold_master_pk: [i + 40; scruple_cash_core::PK_LEN],
                        hot_master_pk: [i + 60; scruple_cash_core::PK_LEN],
                    }
                })
                .collect()
        };

        // 1. Unsafe quorums (2-of-3, 2-of-4, 3-of-5, 4-of-7, 1-of-5) fail config validation & engine init.
        for (m, n) in [(2u8, 3u8), (2, 4), (3, 5), (4, 7), (1, 5)] {
            let descs = make_guardian_descs(n);
            let cfg =
                FederationConfig::default_for_network(Network::Testnet, m, descs, 1_800_000_000);
            assert!(
                cfg.validate().is_err(),
                "expected FederationConfig::validate to reject unsafe {m}-of-{n}"
            );
        }

        // 2. Mode mismatches fail FederationEngine::new:
        //    - SingleNodeDev with N = 4 (3-of-4) rejected.
        {
            let mut bft_signers = Vec::new();
            let mut descs = Vec::new();
            let mut cold_seeds = Vec::new();
            let mut hot_seeds = Vec::new();
            for i in 0u8..4 {
                let kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
                let cs = [i + 50; 64];
                let hs = [i + 100; 64];
                descs.push(GuardianDescriptor {
                    guardian_id: i,
                    name: format!("g{i}"),
                    url: format!("https://g{i}.test"),
                    mldsa65_pk: kp.public_key.to_vec(),
                    cold_master_pk: derive_multisig_pubkey(&cs, COLD_VAULT_ACCOUNT, 0),
                    hot_master_pk: derive_multisig_pubkey(&hs, crate::vault::HOT_POOL_ACCOUNT, 0),
                });
                bft_signers.push(kp);
                cold_seeds.push(cs);
                hot_seeds.push(hs);
            }
            let mut cfg = FederationConfig::default_for_network(
                Network::Testnet,
                3,
                descs.clone(),
                1_800_000_000,
            );
            cfg.custody_mode = CustodyMode::SingleNodeDev;
            let quorum = GuardianQuorum::new(3, &descs, bft_signers).unwrap();
            let vault = VaultKeyManager::from_seeds_for_setup(
                Network::Testnet,
                3,
                &cold_seeds,
                hot_seeds,
                1,
            )
            .unwrap();
            let res = FederationEngine::new(
                cfg,
                quorum,
                vault,
                FedStorage::in_memory().unwrap(),
                MockScrupleL1Rpc::new(Network::Testnet),
                TestDigestStarkVerifier,
            );
            assert!(res.is_err(), "SingleNodeDev with 3-of-4 must be rejected");
        }

        //    - FederatedXsl2Tiered with N = 1 (1-of-1) rejected.
        {
            let kp = GuardianBftKeypair::from_seed(0, &[10; 32]);
            let cs = [50u8; 64];
            let hs = [100u8; 64];
            let descs = vec![GuardianDescriptor {
                guardian_id: 0,
                name: "g0".into(),
                url: "https://g0.test".into(),
                mldsa65_pk: kp.public_key.to_vec(),
                cold_master_pk: derive_multisig_pubkey(&cs, COLD_VAULT_ACCOUNT, 0),
                hot_master_pk: derive_multisig_pubkey(&hs, crate::vault::HOT_POOL_ACCOUNT, 0),
            }];
            let mut cfg = FederationConfig::default_for_network(
                Network::Devnet,
                1,
                descs.clone(),
                1_800_000_000,
            );
            cfg.custody_mode = CustodyMode::FederatedXsl2Tiered;
            let quorum = GuardianQuorum::new(1, &descs, vec![kp]).unwrap();
            let vault =
                VaultKeyManager::from_seeds_for_setup(Network::Devnet, 1, &[cs], vec![hs], 1)
                    .unwrap();
            let res = FederationEngine::new(
                cfg,
                quorum,
                vault,
                FedStorage::in_memory().unwrap(),
                MockScrupleL1Rpc::new(Network::Devnet),
                TestDigestStarkVerifier,
            );
            assert!(
                res.is_err(),
                "FederatedXsl2Tiered with 1-of-1 must be rejected"
            );
        }

        // 3. Safe quorums (1-of-1 SingleNodeDev, 3-of-4, 4-of-5, 5-of-7 FederatedXsl2Tiered) succeed!
        for (m, n, expected_mode) in [
            (1u8, 1u8, CustodyMode::SingleNodeDev),
            (3, 4, CustodyMode::FederatedXsl2Tiered),
            (4, 5, CustodyMode::FederatedXsl2Tiered),
            (5, 7, CustodyMode::FederatedXsl2Tiered),
        ] {
            let fx = build_fixture(
                Network::Testnet,
                m,
                n,
                FedStorage::in_memory().unwrap(),
                TestDigestStarkVerifier,
                |_| {},
            );
            let info = fx.engine.info().unwrap();
            assert_eq!(info.custody.mode, expected_mode);
            assert_eq!(info.custody.threshold, m);
            assert_eq!(info.custody.guardians_total, n);
        }
    }

    #[test]
    fn deposit_quote_persists_intermediate_confirmations_before_paid() {
        let fx = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        assert_eq!(q.state, MintQuoteState::Unpaid);
        assert_eq!(q.confirmations, 0);
        assert_eq!(q.required_confirmations, 6);

        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Testnet).unwrap();

        // 0 confirmations in mempool -> SEEN_MEMPOOL with confirmations == 0.
        let mp_txid = fx
            .rpc
            .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 7);
        fx.engine.tick_l1_sync().unwrap();
        let q0 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q0.state, MintQuoteState::SeenMempool);
        assert_eq!(q0.confirmations, 0);
        assert_eq!(q0.l1_txid, Some(mp_txid));

        // Confirmed in block (1 confirmation) -> SEEN_MEMPOOL with confirmations == 1.
        let (conf_txid, _) = fx
            .rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 50_000)]);
        fx.engine.tick_l1_sync().unwrap();
        let q1 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q1.state, MintQuoteState::SeenMempool);
        assert_eq!(q1.confirmations, 1);
        assert_eq!(q1.l1_txid, Some(conf_txid));

        // 2 more blocks (3 confirmations) -> SEEN_MEMPOOL with confirmations == 3.
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();
        let q3 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q3.state, MintQuoteState::SeenMempool);
        assert_eq!(q3.confirmations, 3);
        assert_eq!(q3.l1_txid, Some(conf_txid));

        // 3 more blocks (6 confirmations) -> PAID with confirmations == 6 and credited_grains == 50_000.
        fx.rpc.mine_empty_blocks(3);
        fx.engine.tick_l1_sync().unwrap();
        let q6 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(q6.state, MintQuoteState::Paid);
        assert_eq!(q6.confirmations, 6);
        assert_eq!(q6.credited_grains, 50_000);
        assert_eq!(q6.l1_txid, Some(conf_txid));
    }

    #[test]
    fn wal_crash_after_broadcast_and_restart_reconciliation() {
        use std::sync::atomic::{AtomicU8, Ordering};
        use std::sync::Arc;

        // Fault-injecting RPC wrapper around `MockScrupleL1Rpc`:
        // mode 0 = normal
        // mode 1 = submit tx to mock node THEN return RPC error (simulating crash after broadcast!)
        // mode 2 = fail BEFORE submitting to mock node (simulating crash before tx reached node!)
        #[derive(Clone)]
        struct FaultRpc {
            inner: MockScrupleL1Rpc,
            submit_mode: Arc<AtomicU8>,
        }
        impl ScrupleL1Rpc for FaultRpc {
            fn info(&self) -> FedResult<crate::rpc_client::ChainInfo> {
                self.inner.info()
            }
            fn utxos(&self, h: &[Hash32]) -> FedResult<Vec<crate::rpc_client::SpendableUtxo>> {
                self.inner.utxos(h)
            }
            fn address_history(
                &self,
                h: &[Hash32],
                m: bool,
                l: usize,
                o: usize,
            ) -> FedResult<Vec<crate::rpc_client::AddressHistoryEntry>> {
                self.inner.address_history(h, m, l, o)
            }
            fn mempool(&self) -> FedResult<crate::rpc_client::MempoolInfo> {
                self.inner.mempool()
            }
            fn get_tx(&self, txid: &Hash32) -> FedResult<Option<crate::rpc_client::TxInfo>> {
                self.inner.get_tx(txid)
            }
            fn dsproofs(&self) -> FedResult<Vec<crate::rpc_client::DsProofEntry>> {
                self.inner.dsproofs()
            }
            fn submit_tx(
                &self,
                tx: &Transaction,
                fast_fluff: bool,
            ) -> FedResult<crate::rpc_client::SubmitTxResult> {
                match self.submit_mode.load(Ordering::SeqCst) {
                    1 => {
                        let _ = self.inner.submit_tx(tx, fast_fluff)?;
                        Err(FedError::Rpc("simulated crash after L1 submit_tx".into()))
                    }
                    2 => Err(FedError::Rpc(
                        "simulated network drop before submit_tx".into(),
                    )),
                    _ => self.inner.submit_tx(tx, fast_fluff),
                }
            }
            fn bump_tx(
                &self,
                bump: &crate::l1_tx::TxBump,
            ) -> FedResult<crate::rpc_client::BumpTxResult> {
                self.inner.bump_tx(bump)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wal.redb");
        let mock_rpc = MockScrupleL1Rpc::new(Network::Devnet);
        let mode = Arc::new(AtomicU8::new(0));
        let fault_rpc = FaultRpc {
            inner: mock_rpc.clone(),
            submit_mode: mode.clone(),
        };

        let open_engine = |rpc: FaultRpc| {
            let bft_kp = GuardianBftKeypair::from_seed(0, &[10u8; 32]);
            let cold_seed = [50u8; 64];
            let hot_seed = [100u8; 64];
            let descs = vec![GuardianDescriptor {
                guardian_id: 0,
                name: "g0".into(),
                url: "https://g0.devnet.scruple.test".into(),
                mldsa65_pk: bft_kp.public_key.to_vec(),
                cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
                hot_master_pk: derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0),
            }];
            let cfg = FederationConfig::default_for_network(
                Network::Devnet,
                1,
                descs.clone(),
                1_800_000_000,
            );
            let quorum = GuardianQuorum::new(1, &descs, vec![bft_kp]).unwrap();
            let vault_keys = VaultKeyManager::from_seeds_for_setup(
                Network::Devnet,
                1,
                &[cold_seed],
                vec![hot_seed],
                4,
            )
            .unwrap();
            FederationEngine::new(
                cfg,
                quorum,
                vault_keys,
                FedStorage::open(&db_path).unwrap(),
                rpc,
                TestDigestStarkVerifier,
            )
            .unwrap()
        };

        let engine = open_engine(fault_rpc.clone());
        let q = engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 200_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        mock_rpc.credit_confirmed_outputs(vec![Output::new(ver, hash, 200_000)]);
        mock_rpc.mine_empty_blocks(2);
        engine.tick_l1_sync().unwrap();

        let note = Note::new_bearer(engine.federation_id(), 0, 200_000, [0x71; 32]).unwrap();
        let mint_resp = engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 200_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note.note_id(),
                    recovery_hint: None,
                }],
            })
            .unwrap();

        let rx_hash = [0x95; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 100_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf = note.nullifier().unwrap();
        let cm_chg = Note::new_bearer(engine.federation_id(), 0, 95_000, [0x72; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest_with_refund(
            "req_wal_1",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            100_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt = SwapMeltStatement {
            federation_id: engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 105_000,
            fee: 0,
            bind_digest: bd,
        };
        engine
            .melt(MeltRequest {
                request_id: "req_wal_1".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        // Simulate crash AFTER L1 node accepted `submit_tx`!
        mode.store(1, Ordering::SeqCst);
        assert!(engine.tick_melt_batch().is_err());

        // Drop engine (simulating crash) and restart from on-disk redb WAL!
        drop(engine);
        mode.store(0, Ordering::SeqCst);
        let engine2 = open_engine(fault_rpc);
        // Verify batch was durably persisted BEFORE submit_tx with l1_txid recorded!
        let batches = engine2.storage.list_melt_batches().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].state, MeltBatchState::Broadcasting);

        // First tick_l1_sync discovers the tx in mempool and promotes Broadcasting -> Broadcast!
        engine2.tick_l1_sync().unwrap();
        let batches2 = engine2.storage.list_melt_batches().unwrap();
        assert_eq!(batches2[0].state, MeltBatchState::Broadcast);

        // Mine 2 blocks (Devnet standard_confirmations) -> cleanly CONFIRMED without stranding!
        mock_rpc.mine_mempool_block();
        mock_rpc.mine_empty_blocks(1);
        let rep = engine2.tick_l1_sync().unwrap();
        assert_eq!(rep.batches_confirmed, 1);
        assert_eq!(
            engine2.get_melt_quote(&mq.quote_id).unwrap().state,
            MeltState::Confirmed
        );
    }

    #[test]
    fn cold_refill_reserves_utxos_auto_prunes_sunset_and_resets_fast_confs() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.hot_pool_cap_grains = 100_000;
                cfg.l1_policy.fast_confirmations = Some(1);
                cfg.l1_policy.fast_mint_max_grains = 100_000;
            },
        );

        // Verify FederationConfig::validate rejects max_mint_grains >= 2^62.
        let mut bad_cfg = fx.engine.config.clone();
        bad_cfg.limits.max_mint_grains = MAX_NOTE_AMOUNT_EXCLUSIVE;
        assert!(bad_cfg.validate().is_err());

        // H8: dsproof pauses fast_confirmations, and reset_fast_confirmations_pause re-enables it!
        let q_ds = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q_ds.address, Network::Devnet).unwrap();
        let mp_txid = fx
            .rpc
            .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 99);
        fx.rpc.inject_dsproof("0:999999:99", &mp_txid, &[0xEE; 32]);
        fx.engine.tick_l1_sync().unwrap();
        assert_eq!(fx.engine.info().unwrap().l1_policy.fast_confirmations, None);
        fx.rpc.clear_dsproofs();
        fx.engine.reset_fast_confirmations_pause().unwrap();
        assert_eq!(
            fx.engine.info().unwrap().l1_policy.fast_confirmations,
            Some(1)
        );

        // H7: Fund Cold Reserve with 1 UTXO (500_000), export refill -> reserves Cold UTXO so
        // a duplicate export_cold_refill cannot collide on the same Cold UTXO!
        let cold0_addr = fx.engine.info().unwrap().custody.cold_vault_addrs[0].clone();
        let (cold_ver, cold_hash) =
            parse_bech32m_for_network(&cold0_addr, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(cold_ver, cold_hash, 500_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();

        let export1 = fx.engine.export_cold_refill(100_000).unwrap();
        // Second immediate export must fail because the only Cold UTXO is reserved by export1!
        assert!(fx.engine.export_cold_refill(100_000).is_err());

        // Sign & broadcast export1, mine it -> tick_l1_sync marks transfer Confirmed & frees change!
        let (_, mut ptx) = PartialTx::from_xslms_qr(&export1.xslms_qr).unwrap();
        let (pk, sk) = derive_multisig_keypair(&fx.cold_seeds[0], COLD_VAULT_ACCOUNT, 0);
        ptx.add_partial_sig(&pk, &sk).unwrap();
        let tx = ptx.finalize().unwrap();
        fx.rpc.submit_tx(&tx, false).unwrap();
        fx.rpc.mine_mempool_block();
        fx.rpc.mine_empty_blocks(1);
        let sync_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(sync_rep.vault_transfers_confirmed, 1);

        // H8: Automatic sunset tree pruning inside tick_l1_sync!
        assert_eq!(fx.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
        let sunset = fx.engine.info().unwrap().trees.retired_trees[0].sunset_unix;
        fx.engine.set_consensus_timestamp_for_test(sunset).unwrap();
        let prune_rep = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(prune_rep.trees_auto_pruned, 1);
        assert!(matches!(
            fx.engine.merkle_root(0),
            Err(FedError::PrunedTree(0))
        ));
    }

    #[test]
    fn multipayment_deposit_m5_liquidity_gap_m11_rbf_dust_and_cached_swap() {
        let fx = build_fixture(
            Network::Devnet,
            1,
            1,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.rbf_retry_interval_secs = 100;
                cfg.rbf_fee_step_grains = 2_000;
            },
        );

        // 1. Double-paying a single deposit quote sums BOTH confirmed L1 outputs!
        let q = fx
            .engine
            .create_mint_quote(MintQuoteRequest {
                amount_grains: 50_000,
            })
            .unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 30_000)]);
        fx.rpc
            .credit_confirmed_outputs(vec![Output::new(ver, hash, 25_000)]);
        fx.rpc.mine_empty_blocks(2);
        fx.engine.tick_l1_sync().unwrap();
        let paid_q = fx.engine.get_mint_quote(&q.quote_id).unwrap();
        assert_eq!(paid_q.state, MintQuoteState::Paid);
        assert_eq!(paid_q.credited_grains, 55_000);

        let secret1 = [0x81; 32];
        let note1 = Note::new_bearer(fx.engine.federation_id(), 0, 55_000, secret1).unwrap();
        let mint_resp = fx
            .engine
            .mint(MintRequest {
                quote_id: q.quote_id,
                tree_id: 0,
                outputs: vec![MintOutputSpec {
                    amount: 55_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note1.note_id(),
                    recovery_hint: None,
                }],
            })
            .unwrap();

        // 2. Fast idempotency helper `cached_swap_response` skips STARK verification on retry!
        let note2 = Note::new_bearer(fx.engine.federation_id(), 0, 54_999, [0x82; 32]).unwrap();
        let nf1 = note1.nullifier().unwrap();
        let cm2 = note2.commitment().unwrap();
        let bd_swap = compute_swap_bind_digest("req_cached_swap", &[]);
        let stmt_swap = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd_swap,
        };
        let swap_req = SwapRequest {
            request_id: "req_cached_swap".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd_swap,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&stmt_swap)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        };
        assert_eq!(fx.engine.cached_swap_response(&swap_req).unwrap(), None);
        let swap_resp = fx.engine.swap(swap_req.clone()).unwrap();
        assert_eq!(
            fx.engine.cached_swap_response(&swap_req).unwrap(),
            Some(swap_resp.clone())
        );
        let mut bad_retry = swap_req;
        bad_retry.out_commitments = vec![[0xAA; 32]];
        assert!(matches!(
            fx.engine.cached_swap_response(&bad_retry),
            Err(FedError::Conflict(_))
        ));

        // 3. M11: Melt leaving small change (~6_500 grains) -> RBF bump shrinks change below
        //    DUST_FLOOR -> dust change dropped, change_amount_grains == 0, change_out_index == None,
        //    and subsequent sync ticks stop attempting RBF cleanly!
        let rx_hash = [0x96; 32];
        let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_addr,
                amount_grains: 47_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf2 = note2.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fx.engine.federation_id(), 0, 2_999, [0x83; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd_melt = compute_melt_bind_digest_with_refund(
            "req_m11_melt",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            47_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt_melt = SwapMeltStatement {
            federation_id: fx.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf2],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 52_000,
            fee: 0,
            bind_digest: bd_melt,
        };
        fx.engine
            .melt(MeltRequest {
                request_id: "req_m11_melt".into(),
                quote_id: mq.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: swap_resp.new_root,
                nullifiers: vec![nf2],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_melt,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_melt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();

        fx.engine.tick_melt_batch().unwrap();
        let batches = fx.engine.storage.list_melt_batches().unwrap();
        assert!(batches[0].change_out_index.is_some());
        assert!(batches[0].change_amount_grains >= DUST_FLOOR);

        // Advance time to trigger RBF bump(s) until dust change is dropped -> change_out_index == None.
        let mut ts = fx.engine.info().unwrap().epoch_timestamp;
        for _ in 0..3 {
            ts += 150;
            fx.engine.set_consensus_timestamp_for_test(ts).unwrap();
            fx.engine.tick_l1_sync().unwrap();
        }
        let batches_after = fx.engine.storage.list_melt_batches().unwrap();
        assert_eq!(batches_after[0].change_amount_grains, 0);
        assert_eq!(batches_after[0].change_out_index, None);

        // Next sync tick does NOT attempt another RBF bump (cleanly stops).
        ts += 150;
        fx.engine.set_consensus_timestamp_for_test(ts).unwrap();
        let rep_stop = fx.engine.tick_l1_sync().unwrap();
        assert_eq!(rep_stop.batches_rbf_bumped, 0);

        // 4. M5: Exact fee-gap liquidity test — Hot Pool has `payout + min_tx_fee` (50_500)
        //    but < `payout + actual_multisig_fee` (~50_750) -> transitions cleanly to AwaitingRefill!
        let fx_m5 = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.min_tx_fee_grains = 500;
                cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            },
        );
        // Fund Hot Pool with 55_700 grains (3-of-4 multisig tx fee is ~2_000 > min_tx_fee 500).
        let (note_m5, _, mint_m5) =
            fund_and_mint_note(&fx_m5, 55_700, [0x84; 32], BEARER_LOCK_HASH, false);
        let rx_t_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_m5 = fx_m5
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_t_addr,
                amount_grains: 55_000, // 55_000 + 500 <= 55_700, but 55_000 + ~1900 > 55_700!
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        // Wait: melt_amount is 55_000 + 5_000 = 60_000, so fund 5_000 in Cold so note covers 60_000
        // while Hot Pool holds only 55_700!
        let _ = (note_m5, mint_m5, mq_m5);

        let fx_m5b = build_fixture(
            Network::Testnet,
            3,
            4,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |cfg| {
                cfg.hot_signer_policy.hot_pool_cap_grains = 55_700;
                cfg.hot_signer_policy.min_tx_fee_grains = 500;
                cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            },
        );
        // Deposit 1: 55_700 -> Hot Pool (at cap); Deposit 2: 50_000 -> Cold Vault.
        let (n_hot, _, _) =
            fund_and_mint_note(&fx_m5b, 55_700, [0x85; 32], BEARER_LOCK_HASH, false);
        let (n_cold, _, mint_c) =
            fund_and_mint_note(&fx_m5b, 50_000, [0x86; 32], BEARER_LOCK_HASH, false);
        let rx_t_addr2 =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
        let mq_m5b = fx_m5b
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: rx_t_addr2,
                amount_grains: 55_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let nf_h = n_hot.nullifier().unwrap();
        let nf_c = n_cold.nullifier().unwrap();
        let cm_c = Note::new_bearer(fx_m5b.engine.federation_id(), 0, 45_700, [0x87; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd_m5 = compute_melt_bind_digest_with_refund(
            "req_m5_gap",
            &mq_m5b.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx_hash,
            55_000,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt_m5 = SwapMeltStatement {
            federation_id: fx_m5b.engine.federation_id(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_c.new_root,
            nullifiers: vec![nf_h, nf_c],
            out_commitments: vec![cm_c],
            in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
            melt_amount: 60_000,
            fee: 0,
            bind_digest: bd_m5,
        };
        fx_m5b
            .engine
            .melt(MeltRequest {
                request_id: "req_m5_gap".into(),
                quote_id: mq_m5b.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_c.new_root,
                nullifiers: vec![nf_h, nf_c],
                out_commitments: vec![cm_c],
                in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd_m5,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_m5)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            })
            .unwrap();
        // tick_melt_batch must NOT error InsufficientHotLiquidity — cleanly transitions AwaitingRefill!
        let m5_rep = fx_m5b.engine.tick_melt_batch().unwrap();
        assert_eq!(m5_rep.melts_awaiting_refill, 1);
        assert_eq!(
            fx_m5b
                .engine
                .get_melt_quote(&mq_m5b.quote_id)
                .unwrap()
                .state,
            MeltState::AwaitingRefill
        );
    }
}
