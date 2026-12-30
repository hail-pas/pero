use crate::{CacheKey, CacheResult, CacheValue, RedisCacheStore};
use pero_error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitOutcome {
    Allowed { current: u64 },
    Denied { current: u64, max: u64 },
}

#[derive(Debug)]
pub enum RateLimitError {
    Denied { current: u64, max: u64 },
    Redis(pero_error::AppError),
}

impl std::fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied { current, max } => write!(f, "rate limited ({current}/{max})"),
            Self::Redis(e) => write!(f, "redis error: {e}"),
        }
    }
}

pub async fn check_rate_limit<T: CacheValue>(
    store: &RedisCacheStore,
    key: &CacheKey<T>,
    max: u64,
) -> Result<u64, RateLimitError> {
    match rate_limit_check(store, key, max).await {
        Ok(RateLimitOutcome::Allowed { current }) => Ok(current),
        Ok(RateLimitOutcome::Denied { current, max }) => {
            Err(RateLimitError::Denied { current, max })
        }
        Err(e) => {
            tracing::error!(error = %e, "rate_limit_check redis error");
            Err(RateLimitError::Redis(e))
        }
    }
}

pub async fn enforce_rate_limit<T: CacheValue>(
    store: &RedisCacheStore,
    key: &CacheKey<T>,
    max: u64,
) -> Result<(), RateLimitError> {
    check_rate_limit(store, key, max).await.map(|_| ())
}

const INCR_SCRIPT: &str = r#"
local count = redis.call("INCR", KEYS[1])
if redis.call("PTTL", KEYS[1]) == -1 then
    redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return count
"#;

pub async fn rate_limit_check<T: CacheValue>(
    store: &RedisCacheStore,
    key: &CacheKey<T>,
    max: u64,
) -> CacheResult<RateLimitOutcome> {
    let ttl = key.ttl().unwrap_or(std::time::Duration::from_secs(60));
    let mut cmd = deadpool_redis::redis::cmd("EVAL");
    cmd.arg(INCR_SCRIPT)
        .arg(1)
        .arg(key.as_str())
        .arg(crate::cache::ttl_millis(ttl)?);
    let count: i64 = store.query(cmd, "EVAL").await?;
    if count <= 0 {
        return Err(AppError::dependency_failure(
            "rate_limit_invalid_response",
            "Invalid rate limit counter response",
        ));
    }
    let current = count as u64;
    Ok(if current <= max {
        RateLimitOutcome::Allowed { current }
    } else {
        RateLimitOutcome::Denied { current, max }
    })
}
