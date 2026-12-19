//! FCEP-2 (MLS over IRC, RFC 9420) - mIRC glue.
//!
//! The cryptographic core lives in the `fish_11_mls` crate. This module only
//! holds the session state used by the mIRC DLL interface.

pub mod state;

pub use state::{
    DEVICE, GROUPS, KEYPOOL, PROVIDER, REMOTE_KEYPACKAGES, TRUST, with_device, with_group,
    with_provider,
};
