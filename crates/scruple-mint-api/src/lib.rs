//! `scruple-mint-api` — 100% pure-Rust Axum HTTP/JSON guardian gateway API and daemon
//! exposing every SIP-0002 §6 endpoint over `Arc<FederationEngine<R, V>>`.

pub mod background;
pub mod config;
pub mod error;
pub mod home;
pub mod rate_limit;
pub mod router;

pub use background::{spawn_background_tasks, BackgroundTaskConfig, BackgroundTaskHandles};
pub use config::{
    init_federation_dir, load_federation_engine, FederationFileConfig, GuardianKeysFile,
    InitFederationOutput, InitFederationParams, PolicyOverrides, FEDERATION_CONFIG_FILE,
    GUARDIAN_KEYS_FILE, STATE_DB_FILE,
};
pub use error::{codes as error_codes, ApiError, ApiJson, ErrorBody};
pub use home::{render_home_page, DEFAULT_EXPLORER_BASE_URL};
pub use rate_limit::{BucketPolicy, IpRateLimiter, RateLimitClass, RateLimitConfig};
pub use router::{
    build_router, serve_listener, ApiConfig, ApiState, HealthResponse, DEFAULT_MAX_BODY_BYTES,
};
