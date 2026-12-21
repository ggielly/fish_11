//! Error type for the injection hooks.
//!
//! Hook code runs inside mIRC's threads and must never unwind across the FFI
//! boundary, so errors are values with context instead of panics.

use std::fmt;

/// Error returned by the hook installation and trampoline helpers.
#[derive(Debug)]
pub enum HookError {
    /// A required global, hook or function pointer is missing.
    Missing(&'static str),
    /// A mutex was poisoned.
    Poisoned(String),
    /// A pointer is outside the expected module range.
    InvalidPointer { address: usize, base: usize, end: usize },
    /// Module information could not be retrieved.
    ModuleInfo,
    /// The detour library refused an operation.
    Detour(String),
    /// Any other failure, with context.
    Message(String),
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HookError::Missing(what) => write!(f, "{} is not available", what),
            HookError::Poisoned(what) => write!(f, "{} mutex is poisoned", what),
            HookError::InvalidPointer { address, base, end } => write!(
                f,
                "function pointer {address:#x} is outside module range [{base:#x} - {end:#x}]"
            ),
            HookError::ModuleInfo => {
                write!(f, "failed to retrieve module information for validation")
            }
            HookError::Detour(context) => write!(f, "detour error: {context}"),
            HookError::Message(context) => write!(f, "{context}"),
        }
    }
}

impl std::error::Error for HookError {}

impl From<String> for HookError {
    fn from(value: String) -> Self {
        HookError::Message(value)
    }
}

impl From<&str> for HookError {
    fn from(value: &str) -> Self {
        HookError::Message(value.to_string())
    }
}

/// Convenience result type used by the hook helpers.
pub type HookResult<T> = Result<T, HookError>;
