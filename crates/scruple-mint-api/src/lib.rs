//! `scruple-mint-api` — 100% pure-Rust Axum HTTP/JSON guardian gateway API and daemon
//! exposing every SIP-0002 §6 endpoint over `Arc<FederationEngine<R, V>>`.

pub mod background;
pub mod bft_driver;
pub mod config;
pub mod error;
pub mod home;
pub mod peer_router;
pub mod rate_limit;
pub mod router;

pub use background::{
    spawn_background_tasks, spawn_distributed_background_tasks, BackgroundTaskConfig,
    BackgroundTaskHandles,
};
pub use bft_driver::{
    ClockSampleResponse, CommitRequest, DistributedBftDriver, DistributedDepositReport,
    DistributedMeltReport, FinalizeCommitQcRequest, ForwardActionRequest, MeltSigRequest,
    TxObsRequest, ViewChangeResponse, DEFAULT_LOG_SYNC_BATCH, DEFAULT_PEER_TIMEOUT,
    PEER_TAG_FORWARD, PEER_TAG_MELT_SIG_REQ, PEER_TAG_TX_OBS_REQ,
};
pub use config::{
    assemble_federation_dir, init_federation_dir, init_guardian_dir, load_federation_auto,
    load_federation_engine, AssembleFederationOutput, AssembleFederationParams,
    FederationFileConfig, GuardianKeysFile, InitFederationOutput, InitFederationParams,
    InitGuardianOutput, InitGuardianParams, LoadedFederation, PolicyOverrides,
    FEDERATION_CONFIG_FILE, GUARDIAN_KEYS_FILE, LOCAL_GUARDIAN_KEY_FILE, STATE_DB_FILE,
};
pub use error::{codes as error_codes, ApiError, ApiJson, ErrorBody};
pub use home::{render_home_page, DEFAULT_EXPLORER_BASE_URL};
pub use peer_router::{
    build_peer_router, LogQuery, PeerOkResponse, DEFAULT_PEER_MAX_BODY_BYTES, MAX_LOG_PAGE_LIMIT,
};
pub use rate_limit::{BucketPolicy, IpRateLimiter, RateLimitClass, RateLimitConfig};
pub use router::{
    build_router, build_router_with_peers, serve_listener, ApiConfig, ApiState, HealthResponse,
    DEFAULT_MAX_BODY_BYTES,
};
