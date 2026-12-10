//! Background `tokio` tasks running periodic `FederationEngine::tick_l1_sync` and
//! `FederationEngine::tick_melt_batch` on configurable intervals with graceful shutdown.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use scruple_mint_fed::{FederationEngine, ScrupleL1Rpc, StarkVerifier};

/// Intervals governing background L1 deposit/confirmation sync and batched melt broadcast.
#[derive(Debug, Clone, Copy)]
pub struct BackgroundTaskConfig {
    pub l1_sync_interval: Duration,
    pub melt_batch_interval: Duration,
}

impl Default for BackgroundTaskConfig {
    fn default() -> Self {
        Self {
            l1_sync_interval: Duration::from_secs(10),
            melt_batch_interval: Duration::from_secs(120),
        }
    }
}

/// Join handles for the running background L1 sync and melt batch loops.
pub struct BackgroundTaskHandles {
    pub l1_sync: JoinHandle<()>,
    pub melt_batch: JoinHandle<()>,
}

impl BackgroundTaskHandles {
    /// Wait for both background tasks to exit cleanly after signalling shutdown.
    pub async fn join(self) {
        let _ = self.l1_sync.await;
        let _ = self.melt_batch.await;
    }

    /// Abort both background tasks immediately.
    pub fn abort(self) {
        self.l1_sync.abort();
        self.melt_batch.abort();
    }
}

/// Spawn periodic `tick_l1_sync` (preceded by clamped BFT consensus clock advancement) and
/// `tick_melt_batch` background `tokio` tasks.
///
/// Blocking engine/RPC/storage work runs inside `tokio::task::spawn_blocking` so HTTP
/// request handling on the async runtime is never blocked.
pub fn spawn_background_tasks<R, V>(
    engine: Arc<FederationEngine<R, V>>,
    config: BackgroundTaskConfig,
    shutdown: watch::Receiver<bool>,
) -> BackgroundTaskHandles
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let sync_engine = Arc::clone(&engine);
    let mut sync_shutdown = shutdown.clone();
    let sync_interval = config.l1_sync_interval.max(Duration::from_millis(50));

    let l1_sync = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sync_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let eng = Arc::clone(&sync_engine);
                    let res = tokio::task::spawn_blocking(move || {
                        let now_unix = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        if now_unix > 0 {
                            let threshold = usize::from(eng.quorum().threshold).max(1);
                            let votes = vec![now_unix; threshold];
                            if let Err(e) = eng.advance_consensus_clock(&votes) {
                                eprintln!(
                                    "[scruple-mint] background advance_consensus_clock error: {e}"
                                );
                            }
                        }
                        eng.tick_l1_sync()
                    })
                    .await;
                    match res {
                        Ok(Ok(_report)) => {}
                        Ok(Err(e)) => {
                            eprintln!("[scruple-mint] background tick_l1_sync error: {e}");
                        }
                        Err(e) => {
                            eprintln!("[scruple-mint] background tick_l1_sync join error: {e}");
                        }
                    }
                }
                changed = sync_shutdown.changed() => {
                    if changed.is_err() || *sync_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let melt_engine = engine;
    let mut melt_shutdown = shutdown;
    let melt_interval = config.melt_batch_interval.max(Duration::from_millis(50));

    let melt_batch = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(melt_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let eng = Arc::clone(&melt_engine);
                    let res = tokio::task::spawn_blocking(move || eng.tick_melt_batch()).await;
                    match res {
                        Ok(Ok(_report)) => {}
                        Ok(Err(e)) => {
                            eprintln!("[scruple-mint] background tick_melt_batch error: {e}");
                        }
                        Err(e) => {
                            eprintln!("[scruple-mint] background tick_melt_batch join error: {e}");
                        }
                    }
                }
                changed = melt_shutdown.changed() => {
                    if changed.is_err() || *melt_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    BackgroundTaskHandles {
        l1_sync,
        melt_batch,
    }
}
