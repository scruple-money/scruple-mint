//! Per-IP token-bucket rate limiter protecting unauthenticated quote, swap, melt,
//! checkstate, and restore endpoints per SIP-0002 §8.6.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Rate limit class for endpoint-specific token buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitClass {
    Quote,
    SwapOrMelt,
    RestoreOrCheck,
}

/// Token-bucket parameters for a single endpoint class.
#[derive(Debug, Clone, Copy)]
pub struct BucketPolicy {
    /// Maximum burst tokens per IP.
    pub burst: f64,
    /// Sustained tokens refilled per second per IP.
    pub refill_per_sec: f64,
}

/// Aggregate per-IP rate limiting configuration for `scruple-mint-api`.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub quote: BucketPolicy,
    pub swap_or_melt: BucketPolicy,
    pub restore_or_check: BucketPolicy,
    /// Maximum tracked `(ip, class)` buckets before pruning idle entries.
    pub max_tracked_entries: usize,
    /// Evict entries idle for longer than this duration during cleanup.
    pub idle_ttl: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            quote: BucketPolicy {
                burst: 20.0,
                refill_per_sec: 5.0,
            },
            swap_or_melt: BucketPolicy {
                burst: 15.0,
                refill_per_sec: 5.0,
            },
            restore_or_check: BucketPolicy {
                burst: 30.0,
                refill_per_sec: 10.0,
            },
            max_tracked_entries: 16_384,
            idle_ttl: Duration::from_secs(300),
        }
    }
}

impl RateLimitConfig {
    /// Generous configuration convenient for automated integration tests that still want
    /// the rate limiter middleware active without tripping on bursts.
    pub fn permissive() -> Self {
        Self {
            quote: BucketPolicy {
                burst: 1_000.0,
                refill_per_sec: 1_000.0,
            },
            swap_or_melt: BucketPolicy {
                burst: 1_000.0,
                refill_per_sec: 1_000.0,
            },
            restore_or_check: BucketPolicy {
                burst: 1_000.0,
                refill_per_sec: 1_000.0,
            },
            ..Self::default()
        }
    }

    pub fn policy_for(&self, class: RateLimitClass) -> BucketPolicy {
        match class {
            RateLimitClass::Quote => self.quote,
            RateLimitClass::SwapOrMelt => self.swap_or_melt,
            RateLimitClass::RestoreOrCheck => self.restore_or_check,
        }
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-IP token-bucket rate limiter.
#[derive(Debug)]
pub struct IpRateLimiter {
    config: RateLimitConfig,
    buckets: Mutex<HashMap<(IpAddr, RateLimitClass), TokenBucket>>,
}

impl IpRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Attempt to consume 1 token for `(ip, class)`. Returns `Ok(())` if permitted, or
    /// `Err(retry_after_secs)` if the bucket is exhausted.
    pub fn check_and_consume(&self, ip: IpAddr, class: RateLimitClass) -> Result<(), u64> {
        self.check_and_consume_at(ip, class, Instant::now())
    }

    fn check_and_consume_at(
        &self,
        ip: IpAddr,
        class: RateLimitClass,
        now: Instant,
    ) -> Result<(), u64> {
        let policy = self.config.policy_for(class);
        if policy.burst <= 0.0 {
            return Err(1);
        }

        let mut map = self.buckets.lock().unwrap();
        let key = (ip, class);
        if !map.contains_key(&key) && map.len() >= self.config.max_tracked_entries {
            let ttl = self.config.idle_ttl;
            map.retain(|_, b| now.saturating_duration_since(b.last_refill) < ttl);
            // M1: Enforce hard cap even under an active IP flood by evicting the oldest/LRU entry.
            while map.len() >= self.config.max_tracked_entries {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }

        let entry = map.entry(key).or_insert_with(|| TokenBucket {
            tokens: policy.burst,
            last_refill: now,
        });

        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            entry.tokens = (entry.tokens + elapsed * policy.refill_per_sec).min(policy.burst);
            entry.last_refill = now;
        }

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - entry.tokens;
            let retry_secs = if policy.refill_per_sec > 0.0 {
                (deficit / policy.refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(retry_secs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn token_bucket_enforces_burst_refill_and_ip_isolation() {
        let cfg = RateLimitConfig {
            swap_or_melt: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 1.0,
            },
            ..RateLimitConfig::default()
        };
        let limiter = IpRateLimiter::new(cfg);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let t0 = Instant::now();

        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0)
            .is_ok());
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0)
            .is_ok());
        // Third immediate request rejected.
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0)
            .is_err());
        // Distinct IP still has its own full bucket.
        assert!(limiter
            .check_and_consume_at(ip2, RateLimitClass::SwapOrMelt, t0)
            .is_ok());
        // Distinct endpoint class for ip1 has its own bucket.
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::Quote, t0)
            .is_ok());
        // After 1 second, 1 token has refilled.
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0 + Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn rate_limiter_enforces_hard_max_tracked_entries_under_active_ip_flood() {
        let cfg = RateLimitConfig {
            max_tracked_entries: 4,
            idle_ttl: Duration::from_secs(3_600),
            ..RateLimitConfig::default()
        };
        let limiter = IpRateLimiter::new(cfg);
        let t0 = Instant::now();
        for i in 1u8..=20 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            let _ = limiter.check_and_consume_at(
                ip,
                RateLimitClass::Quote,
                t0 + Duration::from_millis(u64::from(i)),
            );
            assert!(limiter.buckets.lock().unwrap().len() <= 4);
        }
        assert_eq!(limiter.buckets.lock().unwrap().len(), 4);
    }
}
