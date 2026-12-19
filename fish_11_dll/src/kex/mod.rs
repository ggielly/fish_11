//! HKX-1 key exchange transport layer.
//!
//! This module owns the wire-level plumbing of the hybrid post-quantum key
//! exchange (see `docs/PQC_HYBRID_DESIGN.md`): the numbered-fragment envelope
//! format used to carry logical objects that exceed the IRC line limit.
//!
//! It deliberately does not depend on the DLL interface error type; callers in
//! the interface layer map [`KexError`] onto their own error type.

pub mod fragment;
pub mod session;

use thiserror::Error;

/// Errors produced by the KEX transport layer.
#[derive(Debug, Error)]
pub enum KexError {
    /// The envelope does not follow the `FiSH11-KEX1 F ...` grammar.
    #[error("malformed KEX envelope: {0}")]
    InvalidEnvelope(String),

    /// The fragment data is not valid unpadded base64url.
    #[error("invalid base64url fragment data: {0}")]
    Base64(#[from] base64::DecodeError),

    /// The reassembled object would exceed the 1 MiB limit.
    #[error("KEX object exceeds the 1 MiB reassembly limit")]
    ObjectTooLarge,

    /// The per-source concurrent assembly limit was reached.
    #[error("too many concurrent KEX assemblies for this source")]
    TooManyAssemblies,

    /// A fragment disagrees with the count/kind/object-id of its assembly.
    #[error("inconsistent fragment metadata for object")]
    InconsistentMetadata,

    /// The fragment type character is not a single ASCII alphanumeric.
    #[error("invalid fragment type character")]
    InvalidKind,

    /// The payload needs more than the allowed number of fragments.
    #[error("object requires more than the maximum number of fragments")]
    TooManyFragments,
}

/// Result alias for the KEX transport layer.
pub type Result<T> = std::result::Result<T, KexError>;
