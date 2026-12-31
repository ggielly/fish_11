//! `FiSH11_SetMircDir` - set the mIRC installation directory used for config files.
//!
//! The path is canonicalized and must be an existing directory. Once `MIRCDIR`
//! is set it can only be changed to the same (canonical) directory unless the
//! caller passes an explicit `--force` flag, which prevents a script (or a
//! malicious injected command) from silently redirecting configuration I/O.

use std::path::{Path, PathBuf};

use crate::unified_error::DllError;
use crate::{buffer_utils, dll_function_identifier, log_info};

/// Explicit override marker accepted at either end of the input.
const FORCE_FLAG: &str = "--force";

/// Split the optional `--force` marker from the path without mangling paths
/// that contain spaces (the rest of the input is kept verbatim).
fn split_force_flag(input: &str) -> (String, bool) {
    let trimmed = input.trim();

    if let Some(rest) = trimmed.strip_suffix(" --force") {
        return (rest.trim_end().to_string(), true);
    }
    if let Some(rest) = trimmed.strip_prefix("--force ") {
        return (rest.trim_start().to_string(), true);
    }
    if trimmed == FORCE_FLAG {
        return (String::new(), true);
    }

    (trimmed.to_string(), false)
}

/// Validate and canonicalize a requested mIRC directory.
///
/// Rules:
/// - the path must exist and canonicalize successfully (resolves `..`, `.`
///   and symlinked parents);
/// - the canonical target must be a directory;
/// - the final path component must not itself be a symlink;
/// - if a current directory is already configured, it may only be replaced
///   when it resolves to the same directory or `force` is true.
fn resolve_mirc_dir(
    requested: &str,
    current: Option<&Path>,
    force: bool,
) -> Result<PathBuf, DllError> {
    if requested.trim().is_empty() {
        return Err(DllError::MissingParameter("mIRC directory path".to_string()));
    }

    let canonical = std::fs::canonicalize(requested).map_err(|e| DllError::InvalidInput {
        param: "mIRC directory".to_string(),
        reason: format!("path does not exist or is not accessible: {}", e),
    })?;

    let metadata = std::fs::metadata(&canonical).map_err(|e| DllError::InvalidInput {
        param: "mIRC directory".to_string(),
        reason: format!("cannot inspect path: {}", e),
    })?;

    if !metadata.is_dir() {
        return Err(DllError::InvalidInput {
            param: "mIRC directory".to_string(),
            reason: "path is not a directory".to_string(),
        });
    }

    // Reject a symlinked final component even though canonicalize resolved it:
    // the configured path should name the real directory. Parent symlinks are
    // fine (they are resolved by canonicalize).
    if let Ok(link_meta) = std::fs::symlink_metadata(requested) {
        if link_meta.file_type().is_symlink() {
            return Err(DllError::InvalidInput {
                param: "mIRC directory".to_string(),
                reason: "symlinked directories are not accepted; pass the real path".to_string(),
            });
        }
    }

    if let Some(current) = current {
        let same = std::fs::canonicalize(current)
            .map(|c| c == canonical)
            .unwrap_or_else(|_| current == canonical);

        if !same && !force {
            return Err(DllError::InvalidInput {
                param: "mIRC directory".to_string(),
                reason: format!(
                    "MIRCDIR is already set to '{}'; refusing to change it to '{}' without --force",
                    current.display(),
                    canonical.display()
                ),
            });
        }
    }

    Ok(canonical)
}

dll_function_identifier!(FiSH11_SetMircDir, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let (path_str, force) = split_force_flag(&input);

    let current = std::env::var_os("MIRCDIR").map(PathBuf::from);
    let canonical = resolve_mirc_dir(&path_str, current.as_deref(), force)?;

    // Thread-safety note: `std::env::set_var` mutates process-global state and
    // is not safe to call concurrently with other threads reading the
    // environment (Rust 2024 marks it unsafe for that reason). mIRC invokes
    // DLL exports on its script thread, and this DLL does not spawn threads
    // that read MIRCDIR, so the mutation is serialized in practice. We still
    // validate the path before touching the environment.
    std::env::set_var("MIRCDIR", &canonical);

    log_info!(
        "MIRCDIR set to: {}",
        fish_11_core::logging::security::redact_ident(canonical.display())
    );

    Ok(format!("FiSH_11 mIRC directory set to: {}", canonical.display()))
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_force_flag() {
        assert_eq!(split_force_flag("/home/me/mirc"), ("/home/me/mirc".to_string(), false));
        assert_eq!(split_force_flag("/home/me/mirc --force"), ("/home/me/mirc".to_string(), true));
        assert_eq!(split_force_flag("--force /home/me/mirc"), ("/home/me/mirc".to_string(), true));
        assert_eq!(split_force_flag("--force"), (String::new(), true));
        // Paths with spaces survive untouched.
        assert_eq!(
            split_force_flag("/home/me/my mirc dir"),
            ("/home/me/my mirc dir".to_string(), false)
        );
    }

    #[test]
    fn test_resolve_accepts_existing_dir_when_unset() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = resolve_mirc_dir(dir.path().to_str().unwrap(), None, false).unwrap();
        assert_eq!(resolved, std::fs::canonicalize(dir.path()).unwrap());
    }

    #[test]
    fn test_resolve_rejects_missing_and_non_directory() {
        let dir = tempfile::tempdir().unwrap();

        assert!(resolve_mirc_dir("/definitely/not/here/fish11", None, false).is_err());

        let file = dir.path().join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(resolve_mirc_dir(file.to_str().unwrap(), None, false).is_err());
    }

    #[test]
    fn test_resolve_requires_force_to_change() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let current = std::fs::canonicalize(a.path()).unwrap();

        // Different directory without --force: refused.
        assert!(resolve_mirc_dir(b.path().to_str().unwrap(), Some(&current), false).is_err());

        // Same directory: allowed.
        assert!(resolve_mirc_dir(a.path().to_str().unwrap(), Some(&current), false).is_ok());

        // Different directory with --force: allowed.
        assert!(resolve_mirc_dir(b.path().to_str().unwrap(), Some(&current), true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_rejects_symlinked_final_component() {
        use std::os::unix::fs::symlink;

        let real = tempfile::tempdir().unwrap();
        let parent = tempfile::tempdir().unwrap();
        let link = parent.path().join("mirc_link");
        symlink(real.path(), &link).unwrap();

        assert!(resolve_mirc_dir(link.to_str().unwrap(), None, false).is_err());
    }
}
