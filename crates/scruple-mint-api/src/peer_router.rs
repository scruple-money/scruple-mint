//! Authenticated guardian-to-guardian `/internal/v1/bft/*` Axum router.
//!
//! Can be mounted either on a dedicated private `--peer-bind` listener (recommended for
//! WireGuard/Tailscale/private-LAN guardian meshes) OR merged onto the public router for
//! single-port/devnet testing. Every mutating endpoint verifies the sender's ML-DSA-65
//! signature against the static guardian descriptors in `federation.json`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use scruple_mint_fed::{
    BftActionOutcome, BftLogEntry, BftProposal, CommitVote, DepositObservation, FedError,
    MeltPartialSig, PrepareVote, ScrupleL1Rpc, StarkVerifier, TxConfirmObservation, ViewChangeMsg,
};

use crate::bft_driver::{
    ClockSampleResponse, CommitRequest, DistributedBftDriver, FinalizeCommitQcRequest,
    ForwardActionRequest, MeltSigRequest, TxObsRequest, ViewChangeResponse,
};
use crate::error::{codes, ApiError, ApiJson};

/// Maximum JSON body size for `/internal/v1/bft/*` peer messages (`4 MiB`, comfortably sized for
/// up to 15-guardian ML-DSA-65 Quorum Certificates + STARK proposals while bounded against DoS).
pub const DEFAULT_PEER_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum log entries returned per `GET /internal/v1/bft/log` request.
pub const MAX_LOG_PAGE_LIMIT: usize = 500;

#[derive(Debug, Deserialize)]
pub struct LogQuery {
    #[serde(default = "default_from_seq")]
    pub from_seq: u64,
    #[serde(default = "default_log_limit")]
    pub limit: usize,
}

fn default_from_seq() -> u64 {
    1
}

fn default_log_limit() -> usize {
    100
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerOkResponse {
    pub ok: bool,
}

/// Build the standalone `/internal/v1/bft/*` peer router backed by `Arc<DistributedBftDriver<R, V>>`.
pub fn build_peer_router<R, V>(driver: Arc<DistributedBftDriver<R, V>>) -> Router
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    Router::new()
        .route(
            "/internal/v1/bft/forward",
            post(handle_peer_forward::<R, V>),
        )
        .route(
            "/internal/v1/bft/prepare",
            post(handle_peer_prepare::<R, V>),
        )
        .route("/internal/v1/bft/commit", post(handle_peer_commit::<R, V>))
        .route(
            "/internal/v1/bft/commit-qc",
            post(handle_peer_commit_qc::<R, V>),
        )
        .route(
            "/internal/v1/bft/view-change",
            post(handle_peer_view_change::<R, V>),
        )
        .route("/internal/v1/bft/log", get(handle_peer_log::<R, V>))
        .route(
            "/internal/v1/bft/deposit-obs",
            get(handle_peer_deposit_obs::<R, V>),
        )
        .route("/internal/v1/bft/tx-obs", post(handle_peer_tx_obs::<R, V>))
        .route(
            "/internal/v1/bft/melt-sig",
            post(handle_peer_melt_sig::<R, V>),
        )
        .route(
            "/internal/v1/bft/clock-sample",
            get(handle_peer_clock_sample::<R, V>),
        )
        .layer(DefaultBodyLimit::max(DEFAULT_PEER_MAX_BODY_BYTES))
        .with_state(driver)
}

async fn handle_peer_forward<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(req): ApiJson<ForwardActionRequest>,
) -> Result<Json<BftActionOutcome>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let outcome = driver.handle_forwarded_action(req).await?;
    Ok(Json(outcome))
}

async fn handle_peer_prepare<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(proposal): ApiJson<BftProposal>,
) -> Result<Json<PrepareVote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    // Verify proposer ML-DSA-65 signature before touching state or syncing.
    let engine = Arc::clone(driver.engine());
    if proposal.federation_id != engine.federation_id() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "proposal federation_id mismatch",
        ));
    }
    proposal.verify_proposer_sig(engine.quorum())?;

    // If this replica is behind `proposal.epoch_seq`, catch up from peers first.
    let eng_chk = Arc::clone(&engine);
    let replica = tokio::task::spawn_blocking(move || eng_chk.bft_replica_state())
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    if proposal.epoch_seq > replica.current_epoch_seq + 1 {
        let _ = driver.sync_from_peers().await;
    }

    let vote = tokio::task::spawn_blocking(move || engine.handle_prepare(&proposal))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(vote))
}

async fn handle_peer_commit<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(req): ApiJson<CommitRequest>,
) -> Result<Json<CommitVote>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    if req.proposal.federation_id != engine.federation_id() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "commit proposal federation_id mismatch",
        ));
    }
    req.proposal.verify_proposer_sig(engine.quorum())?;

    let eng_chk = Arc::clone(&engine);
    let replica = tokio::task::spawn_blocking(move || eng_chk.bft_replica_state())
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    if req.proposal.epoch_seq > replica.current_epoch_seq + 1 {
        let _ = driver.sync_from_peers().await;
    }

    let (vote, _outcome) =
        tokio::task::spawn_blocking(move || engine.handle_commit(&req.proposal, &req.prepare_qc))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(vote))
}

async fn handle_peer_commit_qc<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(req): ApiJson<FinalizeCommitQcRequest>,
) -> Result<Json<PeerOkResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    if req.federation_id != engine.federation_id() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "commit-qc federation_id mismatch",
        ));
    }
    let eng_fin = Arc::clone(&engine);
    let seq = req.epoch_seq;
    let cqc = req.commit_qc;
    let res = tokio::task::spawn_blocking(move || eng_fin.handle_finalize_commit_qc(seq, &cqc))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;

    match res {
        Ok(()) => Ok(Json(PeerOkResponse { ok: true })),
        Err(FedError::NotFound(_)) => {
            // Replica missed Phase 2; catch up directly from peers.
            let _ = driver.sync_from_peers().await;
            Ok(Json(PeerOkResponse { ok: true }))
        }
        Err(e) => Err(e.into()),
    }
}

async fn handle_peer_view_change<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(msg): ApiJson<ViewChangeMsg>,
) -> Result<Json<ViewChangeResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let resp = driver.handle_incoming_view_change(msg).await?;
    Ok(Json(resp))
}

async fn handle_peer_log<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    Query(q): Query<LogQuery>,
) -> Result<Json<Vec<BftLogEntry>>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let from_seq = q.from_seq.max(1);
    let limit = q.limit.clamp(1, MAX_LOG_PAGE_LIMIT);
    let entries = tokio::task::spawn_blocking(move || engine.bft_log_from(from_seq, limit))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(entries))
}

async fn handle_peer_deposit_obs<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
) -> Result<Json<Vec<DepositObservation>>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let obs = tokio::task::spawn_blocking(move || {
        let _ = engine.sync_vault_utxos_from_l1()?;
        engine.collect_local_deposit_observations()
    })
    .await
    .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(obs))
}

async fn handle_peer_tx_obs<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(req): ApiJson<TxObsRequest>,
) -> Result<Json<Vec<TxConfirmObservation>>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    if req.federation_id != engine.federation_id() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "tx-obs federation_id mismatch",
        ));
    }
    req.verify(engine.quorum())?;
    let txids = req.txids;
    let obs = tokio::task::spawn_blocking(move || engine.collect_local_tx_observations(&txids))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(obs))
}

async fn handle_peer_melt_sig<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
    ApiJson(req): ApiJson<MeltSigRequest>,
) -> Result<Json<MeltPartialSig>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    if req.federation_id != engine.federation_id() {
        return Err(ApiError::bad_request(
            codes::INVALID_REQUEST,
            "melt-sig federation_id mismatch",
        ));
    }
    req.verify(engine.quorum())?;

    let eng1 = Arc::clone(&engine);
    let bid1 = req.batch_id.clone();
    let first = tokio::task::spawn_blocking(move || eng1.sign_local_melt_batch(&bid1))
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))?;
    match first {
        Ok(ps) => Ok(Json(ps)),
        Err(FedError::NotFound(_)) => {
            // Sync in case ProposeMeltBatch hasn't finished replaying locally yet.
            let _ = driver.sync_from_peers().await;
            let eng2 = Arc::clone(&engine);
            let bid2 = req.batch_id;
            let retry = tokio::task::spawn_blocking(move || eng2.sign_local_melt_batch(&bid2))
                .await
                .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
            Ok(Json(retry))
        }
        Err(e) => Err(e.into()),
    }
}

async fn handle_peer_clock_sample<R, V>(
    State(driver): State<Arc<DistributedBftDriver<R, V>>>,
) -> Result<Json<ClockSampleResponse>, ApiError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let engine = Arc::clone(driver.engine());
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (guardian_id, timestamp_unix, sig) =
        tokio::task::spawn_blocking(move || engine.sign_local_clock_sample(now_unix))
            .await
            .map_err(|e| ApiError::internal(format!("worker join error: {e}")))??;
    Ok(Json(ClockSampleResponse {
        guardian_id,
        timestamp_unix,
        sig,
    }))
}
