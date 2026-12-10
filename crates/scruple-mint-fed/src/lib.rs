//! `scruple-mint-fed` — 100% pure-Rust, 100% post-quantum BFT federation state machine,
//! ACID `redb` storage, Hot/Cold tiered `xsl2:` vault custody, confirmation-gated atomic
//! L1 melt coordinator, and Scruple L1 JSON-RPC client for SIP-0002 Scruple eCash.

pub mod bft;
pub mod engine;
pub mod error;
pub mod l1_tx;
pub mod rpc_client;
pub mod storage;
pub mod vault;

pub use bft::{
    verify_mldsa65_signature, BftVotePayload, ConsensusClock, EpochAttestation, GuardianBftKeypair,
    GuardianQuorum, ScrupleCashZkVerifier, StarkVerifier, SwapMeltStatement,
    TestDigestStarkVerifier, DEFAULT_MAX_CLOCK_STEP_SECS, DOMAIN_BFT_VOTE, DOMAIN_EPOCH_ATTEST,
    MLDSA65_BFT_CONTEXT, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN,
};
pub use engine::{
    FederationConfig, FederationEngine, L1SyncReport, MeltBatchReport, SolvencySnapshot,
    VaultAddressSummary, VaultReserveUtxo, VaultReservesSnapshot,
    DEFAULT_LATE_DEPOSIT_MONITOR_SECS, DEFAULT_SUBTREE_BUCKET_HEIGHT, DEFAULT_TREE_SUNSET_SECS,
    MIN_MAINNET_MIGRATION_GRACE_SECS, MIN_MAINNET_TREE_SUNSET_SECS,
};
pub use error::{FedError, FedResult};
pub use l1_tx::{
    build_multisig_rbf_bump, rbf_shrink_sighash, MultisigDescriptor, OutPoint, Output,
    PartialInput, PartialSig, PartialTx, RbfShrinkProof, Transaction, TxAuth, TxBump, Utxo,
    MAX_RBF_SHRINK_PROOFS, MAX_TX_IO, MIN_TX_AUTH_BYTES, XSLMS_INTEGRITY_TAG_LEN, XSLMS_PREFIX,
    XSLMS_VERSION,
};
pub use rpc_client::{
    AddressHistoryEntry, BumpTxResult, ChainInfo, DsProofEntry, HistoryInput, HistoryOutput,
    HttpScrupleL1Rpc, MempoolInfo, MempoolTxEntry, MockScrupleL1Rpc, ScrupleL1Rpc, SpendableUtxo,
    SubmitTxResult, TxInfo,
};
pub use storage::{
    FedStorage, MeltBatchState, PrunedTreeSnapshot, StoredDepositQuote, StoredEpochHeader,
    StoredFederationState, StoredMeltBatch, StoredMeltIdempotency, StoredMeltRecord,
    StoredRecoveryHint, StoredSwapIdempotency, StoredTreeMeta, StoredVaultTransfer,
    VaultTransferKind, VaultTransferState, EPOCHS_TABLE, FED_DEPOSITS_TABLE, FED_META_TABLE,
    MELTS_TABLE, MELT_IDEMPOTENCY_TABLE, MERKLE_TREES_TABLE, MERKLE_TREE_META_TABLE,
    PENDING_NULLIFIERS_TABLE, RECOVERY_HINTS_TABLE, SPENT_NULLIFIERS_TABLE, SWAP_IDEMPOTENCY_TABLE,
    VAULT_UTXOS_TABLE,
};
pub use vault::{
    estimate_multisig_tx_fee, export_cold_to_hot_refill, ApprovedMeltPayout, ColdRefillExport,
    ConservationInputs, DerivedVaultAddress, HotSignerPolicy, IsolatedHotSigner, SignedMeltBatch,
    VaultKeyManager, VaultTier, VaultUtxoRecord, COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
    MAX_MELTS_PER_BATCH,
};
