use std::{
    fmt::{self, Display},
    marker::PhantomData,
    time::Duration,
};

pub trait CacheValue:
    serde::Serialize + serde::de::DeserializeOwned + Send + Sync + 'static
{
}

impl<T> CacheValue for T where
    T: serde::Serialize + serde::de::DeserializeOwned + Send + Sync + 'static
{
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CacheKey<T: CacheValue> {
    raw: String,
    ttl: Option<Duration>,
    spec_name: &'static str,
    _marker: PhantomData<fn() -> T>,
}

impl<T: CacheValue> CacheKey<T> {
    #[doc(hidden)]
    pub fn from_spec(raw: String, ttl: Option<Duration>, spec_name: &'static str) -> Self {
        Self {
            raw,
            ttl,
            spec_name,
            _marker: PhantomData,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Diagnostic label without account identifiers or one-time key arguments.
    pub fn spec_name(&self) -> &'static str {
        self.spec_name
    }

    pub fn ttl(&self) -> Option<Duration> {
        self.ttl
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }
}

impl<T: CacheValue> fmt::Debug for CacheKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheKey")
            .field("ttl", &self.ttl)
            .field("spec_name", &self.spec_name)
            .field("value_type", &std::any::type_name::<T>())
            .finish()
    }
}

impl<T: CacheValue> Display for CacheKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

pub trait CacheKeyArg {
    fn to_cache_key_arg(&self) -> Result<String, CacheKeyError>;
}

impl<T> CacheKeyArg for T
where
    T: Display + ?Sized,
{
    fn to_cache_key_arg(&self) -> Result<String, CacheKeyError> {
        let value = self.to_string();

        if value.is_empty() {
            return Err(CacheKeyError("cache key argument cannot be empty"));
        }

        if value
            .chars()
            .any(|c| matches!(c, '{' | '}' | '\n' | '\r' | '\0'))
        {
            return Err(CacheKeyError(
                "cache key argument contains invalid character",
            ));
        }

        Ok(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKeyError(&'static str);

impl Display for CacheKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid cache key argument value: {}", self.0)
    }
}

impl std::error::Error for CacheKeyError {}

impl From<CacheKeyError> for pero_error::AppError {
    fn from(err: CacheKeyError) -> Self {
        pero_error::AppError::internal("cache_key_error", "Invalid cache key").with_source(err)
    }
}

/// Validate placeholders at compile time and reject invalid arguments before formatting.
/// ```
/// use pero_cache_redis::cache_key_specs;
/// cache_key_specs! {
///     error = pero_error::AppError;
///     pub login: LoginKey => u64 {
///         pattern: "login:{id}:{source}", ttl: 300, args: (id: u64, source: &str),
///     }
/// }
/// assert_eq!(login.key(1, "a").unwrap().as_str(), "login:1:a");
/// ```
#[macro_export]
macro_rules! cache_key_specs {
    (
        error = $err_ty:ty;

        $(
            $(#[$meta:meta])*
            $vis:vis $instance:ident : $spec_ty:ident => $value_ty:ty {
                pattern: $pattern:literal,
                ttl: $ttl:tt,
                args: ($($arg:ident : $arg_ty:ty),* $(,)?),
            }
        )*
    ) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy, Default)]
            $vis struct $spec_ty;

            #[allow(non_upper_case_globals)]
            $vis const $instance: $spec_ty = $spec_ty;

            impl $spec_ty {
                pub fn key(&self $(, $arg: $arg_ty)*) -> Result<$crate::CacheKey<$value_ty>, $err_ty>
                where $err_ty: From<$crate::CacheKeyError> {
                    $(let $arg = $crate::CacheKeyArg::to_cache_key_arg(&$arg)?;)*
                    let raw = format!($pattern, $($arg = $arg),*);
                    Ok($crate::CacheKey::from_spec(
                        raw, $crate::cache_key_specs!(@ttl $ttl), stringify!($instance)
                    ))
                }

                pub fn key_with_ttl(&self, ttl: ::std::time::Duration $(, $arg: $arg_ty)*)
                    -> Result<$crate::CacheKey<$value_ty>, $err_ty>
                where $err_ty: From<$crate::CacheKeyError> {
                    self.key($($arg),*).map(|key| key.with_ttl(ttl))
                }
            }
        )*
    };

    (@ttl nil) => {
        None
    };

    (@ttl $secs:literal) => {
        Some(::std::time::Duration::from_secs($secs))
    };
}
