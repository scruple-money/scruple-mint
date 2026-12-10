//! v0.2 Distributed Multi-Server 2-Phase BFT Peer Coordinator & HTTP Driver (`3M > 2N`).
//!
//! Coordinates authenticated ML-DSA-65 guardian-to-guardian HTTP RPCs over localhost, LAN,
//! WireGuard, Tailscale, or Tor:
//! - Leader forwarding (`POST /internal/v1/bft/forward`) with automatic view-change failover
//!   (`POST /internal/v1/bft/view-change`) when the expected leader is offline or times out;
//! - 2-Phase Byzantine-Safe Commit (`POST /internal/v1/bft/prepare` -> `PrepareQc` ->
//!   `POST /internal/v1/bft/commit` -> `CommitQc` -> `POST /internal/v1/bft/commit-qc`);
//! - Offline replica catch-up replay (`GET /internal/v1/bft/log`);
//! - Decentralized L1 deposit consensus (`GET /internal/v1/bft/deposit-obs` -> `ConfirmDeposit`);
//! - Decentralized melt batching, single-key SQIsign partial signature collection
//!   (`POST /internal/v1/bft/melt-sig`), assembly, broadcast, and quorum L1 confirmation
//!   (`POST /internal/v1/bft/tx-obs` -> `ConfirmMeltBatch`);
//! - Decentralized BFT median consensus clock advancement (`GET /internal/v1/bft/clock-sample`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use scruple_cash_core::{Hash32, MeltQuoteRequest, MintQuoteRequest, MintQuoteState};
use scruple_mint_fed::{
    bft_msg_digest, clock_sample_digest, BftAction, BftActionOutcome, BftLogEntry, BftProposal,
    CommitQc, CommitVote, ConsensusClock, DepositObservation, FedError, FedResult,
    FederationEngine, GuardianQuorum, MeltPartialSig, PrepareQc, PrepareVote, ScrupleL1Rpc,
    StarkVerifier, Transaction, TxConfirmObservation, ViewChangeMsg,
};

use crate::error::{codes, ErrorBody};

/// Sub-tags for peer HTTP envelopes inside `DOMAIN_BFT_MSG` (`scruple-ecash-bft-msg-v1`),
/// disjoint from `scruple-mint-fed`'s `0x01..=0x09` protocol tags.
pub const PEER_TAG_FORWARD: u8 = 0x21;
pub const PEER_TAG_TX_OBS_REQ: u8 = 0x23;
pub const PEER_TAG_MELT_SIG_REQ: u8 = 0x24;

/// Default per-RPC timeout when calling peer guardians (fast enough to trigger view-change on dead leaders).
pub const DEFAULT_PEER_TIMEOUT: Duration = Duration::from_secs(2);

/// Default log page size during catch-up synchronization.
pub const DEFAULT_LOG_SYNC_BATCH: usize = 100;

/// ML-DSA-65 authenticated request forwarded from a follower guardian to the current expected leader.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardActionRequest {
    pub federation_id: Hash32,
    pub from_guardian_id: u8,
    /// Minimum view the leader should propose at (propagates view changes triggered by followers).
    #[serde(default)]
    pub min_view: u64,
    pub action: BftAction,
    pub sig: Vec<u8>,
}

impl ForwardActionRequest {
    pub fn digest(&self) -> Hash32 {
        let action_json =
            serde_json::to_vec(&self.action).expect("BftAction serialization is infallible");
        let mut buf = Vec::with_capacity(32 + 1 + 8 + 4 + action_json.len());
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.from_guardian_id);
        buf.extend_from_slice(&self.min_view.to_le_bytes());
        buf.extend_from_slice(&(action_json.len() as u32).to_le_bytes());
        buf.extend_from_slice(&action_json);
        bft_msg_digest(PEER_TAG_FORWARD, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.from_guardian_id, &self.digest(), &self.sig)
    }
}

/// Phase-2 Commit request carrying the leader's `BftProposal` and verified `PrepareQc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitRequest {
    pub proposal: BftProposal,
    pub prepare_qc: PrepareQc,
}

/// Phase-3 Finalize request broadcasting the assembled `$M$-of-$N$` `CommitQc` so every peer
/// persists complete ML-DSA-65 `EpochAttestation` signatures in its local `redb`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalizeCommitQcRequest {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub commit_qc: CommitQc,
}

/// Authenticated peer request asking a guardian to inspect its local L1 node for `txids`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxObsRequest {
    pub federation_id: Hash32,
    pub from_guardian_id: u8,
    pub txids: Vec<Hash32>,
    pub sig: Vec<u8>,
}

impl TxObsRequest {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 1 + 4 + self.txids.len() * 32);
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.from_guardian_id);
        buf.extend_from_slice(&(self.txids.len() as u32).to_le_bytes());
        for txid in &self.txids {
            buf.extend_from_slice(txid);
        }
        bft_msg_digest(PEER_TAG_TX_OBS_REQ, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.from_guardian_id, &self.digest(), &self.sig)
    }
}

/// Authenticated peer request asking a guardian to produce its single-key SQIsign partial
/// signature for a BFT-committed melt batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeltSigRequest {
    pub federation_id: Hash32,
    pub from_guardian_id: u8,
    pub batch_id: String,
    pub sig: Vec<u8>,
}

impl MeltSigRequest {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 1 + 4 + self.batch_id.len());
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.from_guardian_id);
        buf.extend_from_slice(&(self.batch_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.batch_id.as_bytes());
        bft_msg_digest(PEER_TAG_MELT_SIG_REQ, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.from_guardian_id, &self.digest(), &self.sig)
    }
}

/// Signed wall-clock sample returned by `GET /internal/v1/bft/clock-sample`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockSampleResponse {
    pub guardian_id: u8,
    pub timestamp_unix: u64,
    pub sig: Vec<u8>,
}

/// Response returned by `POST /internal/v1/bft/view-change`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewChangeResponse {
    pub accepted: bool,
    pub current_epoch_seq: u64,
    pub current_view: u64,
    pub ack: ViewChangeMsg,
}

/// Summary of a `tick_distributed_deposits` pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistributedDepositReport {
    pub quotes_confirmed: usize,
    pub cold_balance_grains: u64,
    pub hot_balance_grains: u64,
}

/// Summary of a `tick_distributed_melts` pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistributedMeltReport {
    pub batches_proposed: usize,
    pub batches_broadcast: usize,
    pub batches_confirmed: usize,
}

/// Tracked in-memory view state for the next uncommitted `epoch_seq`.
#[derive(Debug, Clone, Copy, Default)]
struct LocalViewState {
    epoch_seq: u64,
    view: u64,
}

/// Internal classification of a forwarded peer HTTP call so business-logic errors propagate
/// immediately without triggering spurious view changes, while transport/timeout failures do.
enum ForwardResult {
    Outcome(BftActionOutcome),
    RemoteRejected(FedError),
    LeaderUnavailable(String),
}

/// Reconstructed status of melt batches committed in `BFT_LOG_TABLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveBatchStatus {
    /// `ProposeMeltBatch` committed; awaiting `>= M` SQIsign partial sigs, broadcast, and `MarkMeltBroadcast`.
    Broadcasting { l1_txid: Hash32 },
    /// `MarkMeltBroadcast` committed; awaiting `>= M` guardian L1 confirmations (`ConfirmMeltBatch`).
    Broadcast { l1_txid: Hash32 },
}

/// v0.2 Distributed Multi-Server BFT Peer Coordinator & HTTP Driver.
pub struct DistributedBftDriver<R: ScrupleL1Rpc, V: StarkVerifier> {
    engine: Arc<FederationEngine<R, V>>,
    peer_urls: BTreeMap<u8, String>,
    http: reqwest::Client,
    commit_lock: Mutex<()>,
    view_state: Mutex<LocalViewState>,
    view_change_votes: Mutex<BTreeMap<(u64, u64), BTreeMap<u8, ViewChangeMsg>>>,
}

impl<R, V> DistributedBftDriver<R, V>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    /// Construct a new `DistributedBftDriver` over a single-key `FederationEngine` and the
    /// complete `guardian_id -> peer_url` map (normalized with trailing slashes stripped).
    pub fn new(
        engine: Arc<FederationEngine<R, V>>,
        peer_urls: BTreeMap<u8, String>,
        peer_timeout: Option<Duration>,
    ) -> FedResult<Self> {
        let local_id = engine.quorum().local_guardian_id().ok_or_else(|| {
            FedError::Quorum(
                "DistributedBftDriver requires a local guardian ML-DSA-65 keypair".into(),
            )
        })?;
        let normalized: BTreeMap<u8, String> = peer_urls
            .into_iter()
            .map(|(gid, u)| (gid, u.trim_end_matches('/').to_string()))
            .collect();
        if !normalized.contains_key(&local_id) {
            // Ensure local guardian entry is known even if caller only supplied remote peers.
            // Remote URLs will still exclude `local_id`.
        }
        let timeout = peer_timeout.unwrap_or(DEFAULT_PEER_TIMEOUT);
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(2)))
            .build()
            .map_err(|e| FedError::Rpc(format!("build peer HTTP client: {e}")))?;

        Ok(Self {
            engine,
            peer_urls: normalized,
            http,
            commit_lock: Mutex::new(()),
            view_state: Mutex::new(LocalViewState::default()),
            view_change_votes: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn engine(&self) -> &Arc<FederationEngine<R, V>> {
        &self.engine
    }

    pub fn peer_urls(&self) -> &BTreeMap<u8, String> {
        &self.peer_urls
    }

    pub fn local_guardian_id(&self) -> FedResult<u8> {
        self.engine
            .quorum()
            .local_guardian_id()
            .ok_or_else(|| FedError::Quorum("no local guardian keypair configured".into()))
    }

    fn remote_peers(&self, local_id: u8) -> Vec<(u8, String)> {
        self.peer_urls
            .iter()
            .filter(|(&gid, url)| gid != local_id && !url.is_empty())
            .map(|(&gid, url)| (gid, url.clone()))
            .collect()
    }

    async fn effective_view(&self, next_seq: u64, replica_view: u64) -> u64 {
        let mut vs = self.view_state.lock().await;
        if vs.epoch_seq != next_seq {
            vs.epoch_seq = next_seq;
            vs.view = replica_view;
        } else if replica_view > vs.view {
            vs.view = replica_view;
        }
        vs.view
    }

    async fn bump_view_floor(&self, next_seq: u64, min_view: u64) -> u64 {
        let mut vs = self.view_state.lock().await;
        if vs.epoch_seq < next_seq {
            vs.epoch_seq = next_seq;
            vs.view = min_view;
        } else if vs.epoch_seq == next_seq && min_view > vs.view {
            vs.view = min_view;
        }
        vs.view
    }

    /// Record an authenticated incoming `ViewChangeMsg` from a peer guardian and advance local
    /// view floor if applicable.
    pub async fn handle_incoming_view_change(
        &self,
        msg: ViewChangeMsg,
    ) -> FedResult<ViewChangeResponse> {
        let fed_id = self.engine.federation_id();
        if msg.federation_id != fed_id {
            return Err(FedError::Quorum(
                "ViewChangeMsg federation_id mismatch".into(),
            ));
        }
        msg.verify(self.engine.quorum())?;

        // If the peer carries a valid `locked_prepare_qc`, verify it before recording.
        if let (Some(locked_hash), Some(pqc)) =
            (msg.locked_proposal_hash, msg.locked_prepare_qc.as_ref())
        {
            pqc.verify(
                self.engine.quorum(),
                &fed_id,
                msg.epoch_seq,
                msg.locked_view,
                &locked_hash,
            )?;
        }

        let eng = Arc::clone(&self.engine);
        let replica = tokio::task::spawn_blocking(move || eng.bft_replica_state())
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        let next_seq = replica.current_epoch_seq + 1;

        if msg.epoch_seq > next_seq {
            // We are behind — try catching up in background/inline.
            let _ = self.sync_from_peers().await;
        }

        let current_view = if msg.epoch_seq == next_seq {
            let mut votes = self.view_change_votes.lock().await;
            let entry = votes.entry((msg.epoch_seq, msg.new_view)).or_default();
            entry.insert(msg.sender_id, msg.clone());
            // Keep map bounded by pruning old epochs.
            votes.retain(|&(seq, _), _| seq >= next_seq);
            drop(votes);
            self.bump_view_floor(next_seq, msg.new_view).await
        } else {
            self.effective_view(next_seq, replica.current_view).await
        };

        let eng2 = Arc::clone(&self.engine);
        let ack_view = current_view;
        let ack = tokio::task::spawn_blocking(move || eng2.build_view_change(ack_view))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        Ok(ViewChangeResponse {
            accepted: msg.epoch_seq == next_seq,
            current_epoch_seq: replica.current_epoch_seq,
            current_view,
            ack,
        })
    }

    /// Broadcast a signed `ViewChangeMsg` for `(next_seq, new_view)` to all remote peers and
    /// advance our local view floor.
    async fn initiate_view_change(&self, next_seq: u64, new_view: u64) -> FedResult<()> {
        let local_id = self.local_guardian_id()?;
        let eng = Arc::clone(&self.engine);
        let vc_msg = tokio::task::spawn_blocking(move || eng.build_view_change(new_view))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        self.bump_view_floor(next_seq, new_view).await;

        let mut votes = self.view_change_votes.lock().await;
        votes
            .entry((next_seq, new_view))
            .or_default()
            .insert(local_id, vc_msg.clone());
        drop(votes);

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in peers {
            let client = self.http.clone();
            let payload = vc_msg.clone();
            set.spawn(async move {
                let endpoint = format!("{url}/internal/v1/bft/view-change");
                let resp = client.post(endpoint).json(&payload).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<ViewChangeResponse>().await.ok()
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some(vc_resp)) = res {
                if vc_resp.ack.verify(self.engine.quorum()).is_ok()
                    && vc_resp.ack.epoch_seq == next_seq
                {
                    let mut votes = self.view_change_votes.lock().await;
                    votes
                        .entry((next_seq, vc_resp.ack.new_view))
                        .or_default()
                        .insert(vc_resp.ack.sender_id, vc_resp.ack);
                }
            }
        }
        Ok(())
    }

    /// Execute a public `CreateMintQuote` request through distributed BFT (rebuilding quote slot
    /// deterministically on the leader if forwarded so concurrent followers never collide).
    pub async fn execute_create_mint_quote(
        &self,
        req: &MintQuoteRequest,
    ) -> FedResult<BftActionOutcome> {
        let eng = Arc::clone(&self.engine);
        let req_clone = req.clone();
        let action =
            tokio::task::spawn_blocking(move || eng.build_create_mint_quote_action(&req_clone))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        self.execute_action(action).await
    }

    /// Execute a public `CreateMeltQuote` request through distributed BFT.
    pub async fn execute_create_melt_quote(
        &self,
        req: MeltQuoteRequest,
    ) -> FedResult<BftActionOutcome> {
        let eng = Arc::clone(&self.engine);
        let action = tokio::task::spawn_blocking(move || eng.build_create_melt_quote_action(req))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        self.execute_action(action).await
    }

    /// Handle an authenticated `ForwardActionRequest` arriving on `POST /internal/v1/bft/forward`.
    pub async fn handle_forwarded_action(
        &self,
        req: ForwardActionRequest,
    ) -> FedResult<BftActionOutcome> {
        if req.federation_id != self.engine.federation_id() {
            return Err(FedError::Quorum(
                "ForwardActionRequest federation_id mismatch".into(),
            ));
        }
        req.verify(self.engine.quorum())?;

        // Catch up if any peer is ahead before proposing.
        let _ = self.sync_from_peers().await;
        if req.min_view > 0 {
            let eng = Arc::clone(&self.engine);
            if let Ok(Ok(replica)) =
                tokio::task::spawn_blocking(move || eng.bft_replica_state()).await
            {
                let _ = self
                    .bump_view_floor(replica.current_epoch_seq + 1, req.min_view)
                    .await;
            }
        }
        self.execute_action_with_min_view(req.action, req.min_view)
            .await
    }

    /// Execute a deterministic [`BftAction`] across the `$M$-of-$N$` guardian cluster:
    /// - If this server is the current expected leader, drives 2-Phase BFT Prepare -> Commit ->
    ///   FinalizeCommitQc and returns the outcome stamped with `$M$-of-$N$` ML-DSA-65 attestations.
    /// - If another guardian is the current leader, signs & forwards the action to that leader;
    ///   if the leader is unreachable/times out, initiates view changes until reaching an online
    ///   leader (or becoming leader itself!).
    pub async fn execute_action(&self, action: BftAction) -> FedResult<BftActionOutcome> {
        self.execute_action_with_min_view(action, 0).await
    }

    async fn execute_action_with_min_view(
        &self,
        action: BftAction,
        min_view: u64,
    ) -> FedResult<BftActionOutcome> {
        let _serial_guard = self.commit_lock.lock().await;
        let local_id = self.local_guardian_id()?;
        let total_guardians = self.engine.quorum().sorted_guardian_ids().len().max(1) as u64;
        let max_attempts = total_guardians.saturating_add(2);

        let mut last_err: Option<FedError> = None;

        for _attempt in 0..max_attempts {
            let eng = Arc::clone(&self.engine);
            let replica = tokio::task::spawn_blocking(move || eng.bft_replica_state())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            let next_seq = replica.current_epoch_seq + 1;
            let view = if min_view > 0 {
                self.bump_view_floor(next_seq, replica.current_view.max(min_view))
                    .await
            } else {
                self.effective_view(next_seq, replica.current_view).await
            };
            let leader = self.engine.expected_leader(next_seq, view);

            if leader != local_id {
                match self.forward_to_leader(leader, view, &action).await {
                    ForwardResult::Outcome(outcome) => {
                        // Sync local replica if finalize broadcast hasn't finished arriving yet.
                        let _ = self.sync_from_peers().await;
                        return Ok(outcome);
                    }
                    ForwardResult::RemoteRejected(err) => {
                        return Err(err);
                    }
                    ForwardResult::LeaderUnavailable(reason) => {
                        last_err = Some(FedError::Quorum(format!(
                            "leader guardian {leader} unreachable at (seq={next_seq}, view={view}): {reason}"
                        )));
                        // Catch up first in case the leader actually advanced while we timed out.
                        let synced = self.sync_from_peers().await.unwrap_or(0);
                        if synced == 0 {
                            let _ = self.initiate_view_change(next_seq, view + 1).await;
                        }
                        continue;
                    }
                }
            }

            // We ARE the leader for (next_seq, view)!
            // Refresh sequence-sensitive quote actions against our latest local state right before proposing.
            let prepared_action = self.refresh_leader_action(&action).await?;
            match self
                .propose_and_commit_as_leader(view, prepared_action)
                .await
            {
                Ok(outcome) => return Ok(outcome),
                Err(FedError::Quorum(msg)) => {
                    last_err = Some(FedError::Quorum(msg));
                    let synced = self.sync_from_peers().await.unwrap_or(0);
                    if synced == 0 {
                        let _ = self.initiate_view_change(next_seq, view + 1).await;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            FedError::Quorum("distributed BFT failed to reach quorum after view changes".into())
        }))
    }

    async fn refresh_leader_action(&self, action: &BftAction) -> FedResult<BftAction> {
        match action {
            BftAction::CreateMintQuote { amount_grains, .. } => {
                let amt = *amount_grains;
                let eng = Arc::clone(&self.engine);
                tokio::task::spawn_blocking(move || {
                    eng.build_create_mint_quote_action(&MintQuoteRequest { amount_grains: amt })
                })
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))?
            }
            BftAction::CreateMeltQuote { req, .. } => {
                let req_clone = req.clone();
                let eng = Arc::clone(&self.engine);
                tokio::task::spawn_blocking(move || eng.build_create_melt_quote_action(req_clone))
                    .await
                    .map_err(|e| FedError::Storage(format!("join error: {e}")))?
            }
            _ => Ok(action.clone()),
        }
    }

    async fn forward_to_leader(
        &self,
        leader_id: u8,
        min_view: u64,
        action: &BftAction,
    ) -> ForwardResult {
        let Some(leader_url) = self.peer_urls.get(&leader_id).cloned() else {
            return ForwardResult::LeaderUnavailable(format!(
                "missing peer_url for leader guardian {leader_id}"
            ));
        };
        let local_id = match self.local_guardian_id() {
            Ok(id) => id,
            Err(e) => return ForwardResult::RemoteRejected(e),
        };
        let mut req = ForwardActionRequest {
            federation_id: self.engine.federation_id(),
            from_guardian_id: local_id,
            min_view,
            action: action.clone(),
            sig: Vec::new(),
        };
        let digest = req.digest();
        let sig = match self.engine.quorum().sign_local_digest(&digest) {
            Ok(s) => s.signature,
            Err(e) => return ForwardResult::RemoteRejected(e),
        };
        req.sig = sig;

        let endpoint = format!("{leader_url}/internal/v1/bft/forward");
        let resp = match self.http.post(endpoint).json(&req).send().await {
            Ok(r) => r,
            Err(e) => return ForwardResult::LeaderUnavailable(e.to_string()),
        };

        let status = resp.status();
        if status.is_success() {
            match resp.json::<BftActionOutcome>().await {
                Ok(outcome) => ForwardResult::Outcome(outcome),
                Err(e) => ForwardResult::LeaderUnavailable(format!("decode forward outcome: {e}")),
            }
        } else if status.as_u16() == 502 || status.as_u16() == 504 {
            ForwardResult::LeaderUnavailable(format!("HTTP {status}"))
        } else {
            let body_text = resp.text().await.unwrap_or_default();
            if let Ok(err_body) = serde_json::from_str::<ErrorBody>(&body_text) {
                if err_body.code == codes::INTERNAL_ERROR
                    && err_body.detail.to_ascii_lowercase().contains("quorum")
                {
                    return ForwardResult::LeaderUnavailable(err_body.detail);
                }
                return ForwardResult::RemoteRejected(map_error_body_to_fed_error(err_body));
            }
            ForwardResult::LeaderUnavailable(format!("HTTP {status}: {body_text}"))
        }
    }

    /// Drive a full 2-Phase BFT round as the expected leader for `(next_seq, view)`:
    /// 1. `build_proposal`
    /// 2. Parallel `Prepare` -> collect `>= M` valid `PrepareVote`s -> `PrepareQc` -> `lock_on_prepare_qc`
    /// 3. Parallel `Commit` -> collect `>= M` valid `CommitVote`s -> `CommitQc`
    /// 4. Local `handle_finalize_commit_qc` + parallel broadcast `/internal/v1/bft/commit-qc`
    /// 5. Stamp `$M$-of-$N$` ML-DSA-65 attestations onto `BftActionOutcome` and return.
    async fn propose_and_commit_as_leader(
        &self,
        view: u64,
        action: BftAction,
    ) -> FedResult<BftActionOutcome> {
        let local_id = self.local_guardian_id()?;
        let threshold = self.engine.quorum().threshold as usize;
        let fed_id = self.engine.federation_id();

        // 1. Determine deterministic proposal timestamp matching `engine.validate_proposal_timestamp`.
        let eng = Arc::clone(&self.engine);
        let action_for_prop = action.clone();
        let proposal = tokio::task::spawn_blocking(move || {
            let proposal_ts = match &action_for_prop {
                BftAction::AdvanceClock {
                    epoch_timestamp, ..
                } => *epoch_timestamp,
                _ => eng.info()?.epoch_timestamp,
            };
            eng.build_proposal(view, proposal_ts, action_for_prop)
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let epoch_seq = proposal.epoch_seq;
        let prop_hash = proposal.digest();

        // 2. Phase 1: Prepare (local + parallel remote peers).
        let eng_prep = Arc::clone(&self.engine);
        let prop_local = proposal.clone();
        let local_prep_handle =
            tokio::task::spawn_blocking(move || eng_prep.handle_prepare(&prop_local));

        let peers = self.remote_peers(local_id);
        let mut prep_set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let prop_clone = proposal.clone();
            let endpoint = format!("{url}/internal/v1/bft/prepare");
            prep_set.spawn(async move {
                let resp = client.post(endpoint).json(&prop_clone).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<PrepareVote>().await.ok()
            });
        }

        let mut prepare_votes: Vec<PrepareVote> = Vec::with_capacity(peers.len() + 1);
        let mut seen_prep_voters: BTreeSet<u8> = BTreeSet::new();

        let local_prep = local_prep_handle
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
        if local_prep.proposal_hash == prop_hash {
            seen_prep_voters.insert(local_prep.voter_id);
            prepare_votes.push(local_prep);
        }

        while let Some(res) = prep_set.join_next().await {
            if let Ok(Some(vote)) = res {
                if vote.federation_id == fed_id
                    && vote.epoch_seq == epoch_seq
                    && vote.view == view
                    && vote.proposal_hash == prop_hash
                    && !seen_prep_voters.contains(&vote.voter_id)
                    && vote.verify(self.engine.quorum()).is_ok()
                {
                    seen_prep_voters.insert(vote.voter_id);
                    prepare_votes.push(vote);
                }
            }
        }

        if prepare_votes.len() < threshold {
            return Err(FedError::Quorum(format!(
                "Phase-1 Prepare failed for (epoch_seq={epoch_seq}, view={view}): got {} valid votes, need >= {threshold}",
                prepare_votes.len()
            )));
        }

        let prepare_qc = PrepareQc {
            federation_id: fed_id,
            epoch_seq,
            view,
            proposal_hash: prop_hash,
            votes: prepare_votes,
        };

        // Durably lock PrepareQc on leader before entering Phase 2.
        let eng_lock = Arc::clone(&self.engine);
        let prop_lock = proposal.clone();
        let pqc_lock = prepare_qc.clone();
        tokio::task::spawn_blocking(move || eng_lock.lock_on_prepare_qc(&prop_lock, &pqc_lock))
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        // 3. Phase 2: Commit (local + parallel remote peers).
        let eng_commit = Arc::clone(&self.engine);
        let prop_c = proposal.clone();
        let pqc_c = prepare_qc.clone();
        let local_commit_handle =
            tokio::task::spawn_blocking(move || eng_commit.handle_commit(&prop_c, &pqc_c));

        let commit_req = CommitRequest {
            proposal: proposal.clone(),
            prepare_qc: prepare_qc.clone(),
        };
        let mut commit_set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let req_clone = commit_req.clone();
            let endpoint = format!("{url}/internal/v1/bft/commit");
            commit_set.spawn(async move {
                let resp = client.post(endpoint).json(&req_clone).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<CommitVote>().await.ok()
            });
        }

        let (local_cv, mut outcome) = local_commit_handle
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let result_epoch_id = local_cv.result_epoch_id;
        let result_tree_id = local_cv.result_tree_id;
        let result_leaf_count = local_cv.result_leaf_count;
        let result_anchor_root = local_cv.result_anchor_root;
        let result_epoch_ts = local_cv.epoch_timestamp;

        let mut commit_votes: Vec<CommitVote> = Vec::with_capacity(peers.len() + 1);
        let mut seen_commit_voters: BTreeSet<u8> = BTreeSet::new();
        seen_commit_voters.insert(local_cv.voter_id);
        commit_votes.push(local_cv);

        while let Some(res) = commit_set.join_next().await {
            if let Ok(Some(cv)) = res {
                if cv.federation_id == fed_id
                    && cv.epoch_seq == epoch_seq
                    && cv.view == view
                    && cv.proposal_hash == prop_hash
                    && cv.result_epoch_id == result_epoch_id
                    && cv.result_tree_id == result_tree_id
                    && cv.result_leaf_count == result_leaf_count
                    && cv.result_anchor_root == result_anchor_root
                    && cv.epoch_timestamp == result_epoch_ts
                    && !seen_commit_voters.contains(&cv.voter_id)
                    && cv.verify(self.engine.quorum()).is_ok()
                {
                    seen_commit_voters.insert(cv.voter_id);
                    commit_votes.push(cv);
                }
            }
        }

        if commit_votes.len() < threshold {
            return Err(FedError::Quorum(format!(
                "Phase-2 Commit failed for (epoch_seq={epoch_seq}, view={view}): got {} valid votes, need >= {threshold}",
                commit_votes.len()
            )));
        }

        let commit_qc = CommitQc {
            federation_id: fed_id,
            epoch_seq,
            view,
            proposal_hash: prop_hash,
            result_epoch_id,
            result_tree_id,
            result_leaf_count,
            result_anchor_root,
            epoch_timestamp: result_epoch_ts,
            votes: commit_votes,
        };

        let att_sigs = commit_qc.verify_and_extract_attestation_sigs(
            self.engine.quorum(),
            &fed_id,
            epoch_seq,
            &prop_hash,
            &result_anchor_root,
        )?;

        // 4. Phase 3: Finalize CommitQc locally & broadcast to all remote peers.
        let eng_fin = Arc::clone(&self.engine);
        let cqc_local = commit_qc.clone();
        tokio::task::spawn_blocking(move || {
            eng_fin.handle_finalize_commit_qc(epoch_seq, &cqc_local)
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let fin_req = FinalizeCommitQcRequest {
            federation_id: fed_id,
            epoch_seq,
            commit_qc,
        };
        let mut fin_set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let req_clone = fin_req.clone();
            let endpoint = format!("{url}/internal/v1/bft/commit-qc");
            fin_set.spawn(async move {
                let _ = client.post(endpoint).json(&req_clone).send().await;
            });
        }
        while fin_set.join_next().await.is_some() {}

        // Reset local view state for the next epoch.
        {
            let mut vs = self.view_state.lock().await;
            vs.epoch_seq = epoch_seq + 1;
            vs.view = 0;
        }

        outcome.set_guardian_sigs(att_sigs);
        Ok(outcome)
    }

    /// Catch up this guardian's `redb` state by fetching committed [`BftLogEntry`] batches from
    /// online peers (`GET /internal/v1/bft/log?from_seq=...&limit=100`) and deterministically
    /// replaying them via `engine.replay_committed_entry`.
    pub async fn sync_from_peers(&self) -> FedResult<usize> {
        let local_id = self.local_guardian_id()?;
        let peers = self.remote_peers(local_id);
        if peers.is_empty() {
            return Ok(0);
        }

        let mut total_replayed = 0usize;

        loop {
            let eng = Arc::clone(&self.engine);
            let local_seq = tokio::task::spawn_blocking(move || eng.bft_replica_state())
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??
                .current_epoch_seq;
            let from_seq = local_seq + 1;

            let mut fetch_set = JoinSet::new();
            for (_gid, url) in &peers {
                let client = self.http.clone();
                let endpoint = format!(
                    "{url}/internal/v1/bft/log?from_seq={from_seq}&limit={DEFAULT_LOG_SYNC_BATCH}"
                );
                fetch_set.spawn(async move {
                    let resp = client.get(endpoint).send().await.ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    resp.json::<Vec<BftLogEntry>>().await.ok()
                });
            }

            // Pick the longest returned log segment starting at `from_seq`.
            let mut best_entries: Vec<BftLogEntry> = Vec::new();
            while let Some(res) = fetch_set.join_next().await {
                if let Ok(Some(entries)) = res {
                    if entries.len() > best_entries.len() {
                        best_entries = entries;
                    }
                }
            }

            if best_entries.is_empty() {
                break;
            }
            best_entries.sort_by_key(|e| e.epoch_seq);

            let mut replayed_this_pass = 0usize;
            for entry in best_entries {
                if entry.epoch_seq <= local_seq + replayed_this_pass as u64 {
                    continue;
                }
                let eng_rep = Arc::clone(&self.engine);
                let res =
                    tokio::task::spawn_blocking(move || eng_rep.replay_committed_entry(&entry))
                        .await
                        .map_err(|e| FedError::Storage(format!("join error: {e}")))?;
                match res {
                    Ok(()) => {
                        replayed_this_pass += 1;
                        total_replayed += 1;
                    }
                    Err(_) => {
                        // Stop this peer batch on verification failure (e.g., Byzantine peer).
                        break;
                    }
                }
            }

            if replayed_this_pass == 0 {
                break;
            }
        }

        Ok(total_replayed)
    }

    /// Decentralized L1 deposit consensus:
    /// 1. Sync local vault UTXOs and collect local signed `DepositObservation`s;
    /// 2. Poll all remote peers' `GET /internal/v1/bft/deposit-obs`;
    /// 3. Whenever any pending quote reaches `>= M` distinct valid guardian observations matching
    ///    `(quote_id, l1_txid, confirmed_grains)`, commit `BftAction::ConfirmDeposit`!
    pub async fn tick_distributed_deposits(&self) -> FedResult<DistributedDepositReport> {
        let _ = self.sync_from_peers().await;
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;

        let eng = Arc::clone(&self.engine);
        let ((cold_bal, hot_bal), local_obs) = tokio::task::spawn_blocking(move || {
            let bals = eng.sync_vault_utxos_from_l1()?;
            let obs = eng.collect_local_deposit_observations()?;
            Ok::<_, FedError>((bals, obs))
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let endpoint = format!("{url}/internal/v1/bft/deposit-obs");
            set.spawn(async move {
                let resp = client.get(endpoint).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<Vec<DepositObservation>>().await.ok()
            });
        }

        // Group verified observations by `(quote_id, l1_txid, confirmed_grains)` deduplicated by `guardian_id`.
        let mut grouped: BTreeMap<(String, Hash32, u64), BTreeMap<u8, DepositObservation>> =
            BTreeMap::new();
        let mut ingest = |obs_list: Vec<DepositObservation>| {
            for obs in obs_list {
                if obs.federation_id == fed_id && obs.verify(self.engine.quorum()).is_ok() {
                    grouped
                        .entry((obs.quote_id.clone(), obs.l1_txid, obs.confirmed_grains))
                        .or_default()
                        .entry(obs.guardian_id)
                        .or_insert(obs);
                }
            }
        };

        ingest(local_obs);
        while let Some(res) = set.join_next().await {
            if let Ok(Some(obs_list)) = res {
                ingest(obs_list);
            }
        }

        let mut confirmed_count = 0usize;
        for ((quote_id, l1_txid, confirmed_grains), by_guardian) in grouped {
            if by_guardian.len() < threshold {
                continue;
            }
            let observations: Vec<DepositObservation> = by_guardian.into_values().collect();
            let confirmations = observations
                .iter()
                .map(|o| o.confirmations)
                .min()
                .unwrap_or(0);
            let action = BftAction::ConfirmDeposit {
                quote_id,
                l1_txid,
                confirmed_grains,
                confirmations,
                observations,
            };
            match self.execute_action(action).await {
                Ok(_) => confirmed_count += 1,
                Err(FedError::Conflict(_)) => {} // Already confirmed by another tick.
                Err(e) => return Err(e),
            }
        }

        Ok(DistributedDepositReport {
            quotes_confirmed: confirmed_count,
            cold_balance_grains: cold_bal,
            hot_balance_grains: hot_bal,
        })
    }

    /// Reconstruct active (`Broadcasting` and `Broadcast`) melt batches from `BFT_LOG_TABLE`.
    async fn scan_active_melt_batches(&self) -> FedResult<BTreeMap<String, ActiveBatchStatus>> {
        let eng = Arc::clone(&self.engine);
        tokio::task::spawn_blocking(move || {
            let mut active: BTreeMap<String, ActiveBatchStatus> = BTreeMap::new();
            let mut from_seq = 1u64;
            loop {
                let page = eng.bft_log_from(from_seq, 500)?;
                if page.is_empty() {
                    break;
                }
                for entry in &page {
                    match &entry.proposal.action {
                        BftAction::ProposeMeltBatch {
                            batch_id, l1_txid, ..
                        } => {
                            active.insert(
                                batch_id.clone(),
                                ActiveBatchStatus::Broadcasting { l1_txid: *l1_txid },
                            );
                        }
                        BftAction::MarkMeltBroadcast { batch_id, l1_txid } => {
                            active.insert(
                                batch_id.clone(),
                                ActiveBatchStatus::Broadcast { l1_txid: *l1_txid },
                            );
                        }
                        BftAction::ConfirmMeltBatch { batch_id, .. }
                        | BftAction::RefundMeltBatch { batch_id, .. } => {
                            active.remove(batch_id);
                        }
                        _ => {}
                    }
                    from_seq = entry.epoch_seq + 1;
                }
                if page.len() < 500 {
                    break;
                }
            }
            Ok(active)
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))?
    }

    /// Decentralized melt batching, single-key SQIsign partial signature collection, canonical
    /// `TxAuth::Multisig` assembly, L1 broadcast, and quorum confirmation:
    /// 1. Propose new melt batch (`ProposeMeltBatch`) if queued melts exist and no batch is currently broadcasting;
    /// 2. Collect `>= M` ML-DSA-authenticated SQIsign partial sigs (`POST /internal/v1/bft/melt-sig`),
    ///    verify & assemble canonical L1 tx, submit via `engine.rpc().submit_tx`, and commit `MarkMeltBroadcast`;
    /// 3. Poll `TxConfirmObservation` across peers (`POST /internal/v1/bft/tx-obs`) and commit
    ///    `ConfirmMeltBatch` once `>= M` guardians observe `>= standard_confirmations`.
    pub async fn tick_distributed_melts(&self) -> FedResult<DistributedMeltReport> {
        let _ = self.sync_from_peers().await;
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;

        // Refresh local vault UTXOs so Hot Pool inputs are up-to-date.
        let eng_sync = Arc::clone(&self.engine);
        let _ = tokio::task::spawn_blocking(move || eng_sync.sync_vault_utxos_from_l1()).await;

        let mut report = DistributedMeltReport::default();
        let mut active = self.scan_active_melt_batches().await?;

        // Phase A: Propose a new melt batch if no batch is currently awaiting partial sigs.
        let has_broadcasting = active
            .values()
            .any(|s| matches!(s, ActiveBatchStatus::Broadcasting { .. }));
        if !has_broadcasting {
            let eng_prop = Arc::clone(&self.engine);
            let maybe_action =
                tokio::task::spawn_blocking(move || eng_prop.build_melt_batch_proposal_action())
                    .await
                    .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            if let Some(action) = maybe_action {
                match self.execute_action(action).await {
                    Ok(BftActionOutcome::MeltBatchProposed { batch_id, l1_txid }) => {
                        report.batches_proposed += 1;
                        active.insert(batch_id, ActiveBatchStatus::Broadcasting { l1_txid });
                    }
                    Ok(_) => {}
                    Err(FedError::Conflict(_)) => {
                        active = self.scan_active_melt_batches().await?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        // Phase B: Collect `>= M` single-key SQIsign partial sigs for any `Broadcasting` batch,
        // assemble canonical L1 tx, broadcast to L1, and commit `MarkMeltBroadcast`.
        let broadcasting: Vec<(String, Hash32)> = active
            .iter()
            .filter_map(|(bid, st)| match st {
                ActiveBatchStatus::Broadcasting { l1_txid } => Some((bid.clone(), *l1_txid)),
                _ => None,
            })
            .collect();

        let peers = self.remote_peers(local_id);
        for (batch_id, expected_txid) in broadcasting {
            let mut partials: Vec<MeltPartialSig> = Vec::with_capacity(peers.len() + 1);
            let mut seen: BTreeSet<u8> = BTreeSet::new();

            // Local partial SQIsign signature.
            let eng_sig = Arc::clone(&self.engine);
            let bid_local = batch_id.clone();
            if let Ok(Ok(local_ps)) =
                tokio::task::spawn_blocking(move || eng_sig.sign_local_melt_batch(&bid_local)).await
            {
                seen.insert(local_ps.guardian_id);
                partials.push(local_ps);
            }

            // Authenticated request to all remote peers.
            let mut sig_req = MeltSigRequest {
                federation_id: fed_id,
                from_guardian_id: local_id,
                batch_id: batch_id.clone(),
                sig: Vec::new(),
            };
            sig_req.sig = self
                .engine
                .quorum()
                .sign_local_digest(&sig_req.digest())?
                .signature;

            let mut set = JoinSet::new();
            for (_gid, url) in &peers {
                let client = self.http.clone();
                let req_clone = sig_req.clone();
                let endpoint = format!("{url}/internal/v1/bft/melt-sig");
                set.spawn(async move {
                    let resp = client.post(endpoint).json(&req_clone).send().await.ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    resp.json::<MeltPartialSig>().await.ok()
                });
            }
            while let Some(res) = set.join_next().await {
                if let Ok(Some(ps)) = res {
                    if ps.federation_id == fed_id
                        && ps.batch_id == batch_id
                        && ps.l1_txid == expected_txid
                        && !seen.contains(&ps.guardian_id)
                        && ps.verify_outer(self.engine.quorum()).is_ok()
                    {
                        seen.insert(ps.guardian_id);
                        partials.push(ps);
                    }
                }
            }

            if partials.len() < threshold {
                continue;
            }

            let eng_asm = Arc::clone(&self.engine);
            let bid_asm = batch_id.clone();
            let (txid, raw_tx_bytes) = tokio::task::spawn_blocking(move || {
                let (txid, raw_tx) = eng_asm.verify_and_assemble_melt_batch(&bid_asm, &partials)?;
                let signed_tx = Transaction::from_bytes(&raw_tx)?;
                // Broadcast assembled canonical multisig L1 transaction!
                let _ = eng_asm.rpc().submit_tx(&signed_tx, false)?;
                Ok::<_, FedError>((txid, raw_tx))
            })
            .await
            .map_err(|e| FedError::Storage(format!("join error: {e}")))??;
            let _ = raw_tx_bytes;

            match self
                .execute_action(BftAction::MarkMeltBroadcast {
                    batch_id: batch_id.clone(),
                    l1_txid: txid,
                })
                .await
            {
                Ok(_) => {
                    report.batches_broadcast += 1;
                }
                Err(FedError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }

        // Phase C: Check L1 confirmations across peers for all `Broadcast` melt batches.
        report.batches_confirmed = self.tick_distributed_l1_confirmations().await?;

        Ok(report)
    }

    /// Collect `TxConfirmObservation`s across guardians (`POST /internal/v1/bft/tx-obs`) for every
    /// `Broadcast` melt batch and commit `BftAction::ConfirmMeltBatch` once `>= M` distinct
    /// guardians independently confirm `>= standard_confirmations`.
    pub async fn tick_distributed_l1_confirmations(&self) -> FedResult<usize> {
        let _ = self.sync_from_peers().await;
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold as usize;
        let std_confs = self.engine.config().l1_policy.standard_confirmations;

        let active = self.scan_active_melt_batches().await?;
        let broadcast_batches: Vec<(String, Hash32)> = active
            .into_iter()
            .filter_map(|(bid, st)| match st {
                ActiveBatchStatus::Broadcast { l1_txid } => Some((bid, l1_txid)),
                _ => None,
            })
            .collect();
        if broadcast_batches.is_empty() {
            return Ok(0);
        }

        let txids: Vec<Hash32> = broadcast_batches.iter().map(|(_, txid)| *txid).collect();
        let eng = Arc::clone(&self.engine);
        let txids_local = txids.clone();
        let local_obs =
            tokio::task::spawn_blocking(move || eng.collect_local_tx_observations(&txids_local))
                .await
                .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let mut tx_req = TxObsRequest {
            federation_id: fed_id,
            from_guardian_id: local_id,
            txids: txids.clone(),
            sig: Vec::new(),
        };
        tx_req.sig = self
            .engine
            .quorum()
            .sign_local_digest(&tx_req.digest())?
            .signature;

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let req_clone = tx_req.clone();
            let endpoint = format!("{url}/internal/v1/bft/tx-obs");
            set.spawn(async move {
                let resp = client.post(endpoint).json(&req_clone).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<Vec<TxConfirmObservation>>().await.ok()
            });
        }

        let mut obs_by_txid: BTreeMap<Hash32, BTreeMap<u8, TxConfirmObservation>> = BTreeMap::new();
        let mut ingest = |list: Vec<TxConfirmObservation>| {
            for obs in list {
                if obs.federation_id == fed_id
                    && obs.confirmed
                    && obs.confirmations >= std_confs
                    && obs.verify(self.engine.quorum()).is_ok()
                {
                    obs_by_txid
                        .entry(obs.l1_txid)
                        .or_default()
                        .entry(obs.guardian_id)
                        .or_insert(obs);
                }
            }
        };
        ingest(local_obs);
        while let Some(res) = set.join_next().await {
            if let Ok(Some(list)) = res {
                ingest(list);
            }
        }

        let mut confirmed_count = 0usize;
        for (batch_id, l1_txid) in broadcast_batches {
            let Some(by_guardian) = obs_by_txid.remove(&l1_txid) else {
                continue;
            };
            if by_guardian.len() < threshold {
                continue;
            }
            let observations: Vec<TxConfirmObservation> = by_guardian.into_values().collect();
            let confirmations = observations
                .iter()
                .map(|o| o.confirmations)
                .min()
                .unwrap_or(std_confs);
            match self
                .execute_action(BftAction::ConfirmMeltBatch {
                    batch_id,
                    confirmations,
                    observations,
                })
                .await
            {
                Ok(_) => confirmed_count += 1,
                Err(FedError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }

        Ok(confirmed_count)
    }

    /// Collect signed wall-clock samples from `>= M` guardians (`GET /internal/v1/bft/clock-sample`)
    /// and advance the BFT median consensus clock via `BftAction::AdvanceClock` if it moves forward.
    pub async fn tick_distributed_clock(&self) -> FedResult<Option<u64>> {
        let local_id = self.local_guardian_id()?;
        let fed_id = self.engine.federation_id();
        let threshold = self.engine.quorum().threshold;
        let max_step = self.engine.config().max_clock_step_secs;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now_unix == 0 {
            return Ok(None);
        }

        let eng = Arc::clone(&self.engine);
        let (current_ts, local_sample) = tokio::task::spawn_blocking(move || {
            let ts = eng.info()?.epoch_timestamp;
            let sample = eng.sign_local_clock_sample(now_unix)?;
            Ok::<_, FedError>((ts, sample))
        })
        .await
        .map_err(|e| FedError::Storage(format!("join error: {e}")))??;

        let peers = self.remote_peers(local_id);
        let mut set = JoinSet::new();
        for (_gid, url) in &peers {
            let client = self.http.clone();
            let endpoint = format!("{url}/internal/v1/bft/clock-sample");
            set.spawn(async move {
                let resp = client.get(endpoint).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                resp.json::<ClockSampleResponse>().await.ok()
            });
        }

        let mut by_guardian: BTreeMap<u8, (u64, Vec<u8>)> = BTreeMap::new();
        by_guardian.insert(local_sample.0, (local_sample.1, local_sample.2));

        while let Some(res) = set.join_next().await {
            if let Ok(Some(sample)) = res {
                let digest =
                    clock_sample_digest(&fed_id, sample.guardian_id, sample.timestamp_unix);
                if !by_guardian.contains_key(&sample.guardian_id)
                    && self
                        .engine
                        .quorum()
                        .verify_single_sig(sample.guardian_id, &digest, &sample.sig)
                        .is_ok()
                {
                    by_guardian.insert(sample.guardian_id, (sample.timestamp_unix, sample.sig));
                }
            }
        }

        if by_guardian.len() < threshold as usize {
            return Ok(None);
        }

        let valid_timestamps: Vec<u64> = by_guardian.values().map(|(ts, _)| *ts).collect();
        let mut sim = ConsensusClock::new(current_ts, max_step);
        let next_ts = sim.advance(&valid_timestamps, threshold)?;
        if next_ts <= current_ts {
            return Ok(None);
        }

        let samples: Vec<(u8, u64, Vec<u8>)> = by_guardian
            .into_iter()
            .map(|(gid, (ts, sig))| (gid, ts, sig))
            .collect();

        match self
            .execute_action(BftAction::AdvanceClock {
                epoch_timestamp: next_ts,
                samples,
            })
            .await
        {
            Ok(BftActionOutcome::ClockAdvanced { epoch_timestamp }) => Ok(Some(epoch_timestamp)),
            Ok(_) => Ok(Some(next_ts)),
            Err(FedError::InvalidRequest(_)) => Ok(None), // Concurrent clock advance already landed.
            Err(e) => Err(e),
        }
    }

    /// Return `true` when this guardian is currently the expected round-robin leader for the next
    /// uncommitted epoch (useful for avoiding redundant background polling across all `N` nodes).
    pub async fn is_current_leader(&self) -> bool {
        let Ok(local_id) = self.local_guardian_id() else {
            return false;
        };
        let eng = Arc::clone(&self.engine);
        let Ok(Ok(replica)) = tokio::task::spawn_blocking(move || eng.bft_replica_state()).await
        else {
            return false;
        };
        let next_seq = replica.current_epoch_seq + 1;
        let view = self.effective_view(next_seq, replica.current_view).await;
        self.engine.expected_leader(next_seq, view) == local_id
    }
}

fn map_error_body_to_fed_error(body: ErrorBody) -> FedError {
    match body.code {
        codes::NOT_FOUND => FedError::NotFound(body.detail),
        codes::CONFLICT => FedError::Conflict(body.detail),
        codes::NULLIFIER_ALREADY_SPENT => FedError::NullifierAlreadySpent,
        codes::NULLIFIER_PENDING => FedError::NullifierPending,
        codes::STARK_VERIFICATION_FAILED => FedError::StarkVerificationFailed(body.detail),
        codes::LOCK_VERIFICATION_FAILED => FedError::LockVerificationFailed(body.detail),
        codes::INVALID_ANCHOR_ROOT => FedError::InvalidAnchorRoot(0),
        codes::QUOTE_EXPIRED => FedError::QuoteExpired,
        codes::PAYMENT_REQUIRED => FedError::QuoteNotPaid(MintQuoteState::Unpaid),
        codes::INSUFFICIENT_HOT_LIQUIDITY => FedError::InsufficientHotLiquidity {
            required: 0,
            available: 0,
        },
        codes::CIRCUIT_BREAKER_TRIPPED => FedError::CircuitBreakerTripped(body.detail),
        codes::FEDERATION_MIGRATING => FedError::FederationMigrating,
        codes::SERVICE_UNAVAILABLE => FedError::PolicyViolation(body.detail),
        codes::INTERNAL_ERROR => FedError::Quorum(body.detail),
        _ => FedError::InvalidRequest(body.detail),
    }
}
