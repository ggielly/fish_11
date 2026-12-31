//! File storage operations for configuration
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use ini::Ini;
use secrecy::ExposeSecret;

use crate::config::encrypted_file_storage;
use crate::config::ini_helpers;
use crate::config::models::FishConfig;
use crate::error::{FishError, Result};
use crate::utils::base64_encode;
use crate::{crypto, log_debug, log_error, log_info, log_trace, log_warn};

/// Write `data` to `path` atomically, with restrictive permissions.
///
/// The data goes to a unique temporary file created with `O_CREAT | O_EXCL`
/// (mode 0600 on Unix), is fsynced, then renamed over the target. The final
/// file is also forced to 0600 on Unix.
///
/// On Windows file permissions are governed by the directory ACLs (best
/// effort: no explicit ACL is set here).
pub(crate) fn atomic_write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("fish_11");
    let temp_path = path.with_file_name(format!(
        ".{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        rand::random::<u64>()
    ));

    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_CREAT | O_EXCL with mode 0600: nobody else can read the file.
            options.mode(0o600);
        }

        let mut file = options.open(&temp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&temp_path, path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    result
}

/// Initialize the config file if it doesn't exist
pub fn init_config_file() -> Result<()> {
    let config_path = get_config_path()?;
    if config_path.exists() {
        return Ok(());
    }

    let mut ini = Ini::new();
    ini.with_section(Some("FiSH11"))
        .set("process_incoming", "true")
        .set("plain_prefix", "+p ")
        .set("encryption_prefix", "+FiSH")
        .set("fish_prefix", "0");

    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut buffer = Cursor::new(Vec::new());
    ini.write_to(&mut buffer)
        .map_err(|e| FishError::ConfigError(format!("Failed to serialize config: {}", e)))?;
    atomic_write_private(&config_path, &buffer.into_inner())?;
    Ok(())
}

/// Get the path to the config file
pub fn get_config_path() -> Result<PathBuf> {
    #[cfg(debug_assertions)]
    log_debug!("get_config_path: Determining configuration file path");

    // Use environment variable for mIRC directory
    match std::env::var("MIRCDIR") {
        Ok(mirc_path) => {
            #[cfg(debug_assertions)]
            log_debug!("get_config_path: Found MIRCDIR environment variable: {}", mirc_path);

            let mut path = PathBuf::from(mirc_path);

            #[cfg(debug_assertions)]
            log_debug!("get_config_path: Created path from MIRCDIR: {}", path.display());

            // Validate path - detect directory traversal attempts
            if path.to_string_lossy().contains("..") {
                log_error!(
                    "get_config_path: Invalid path containing directory traversal: {}",
                    fish_11_core::logging::security::redact_ident(path.display())
                );
                return Err(FishError::ConfigError(
                    "Invalid config path: potential directory traversal".to_string(),
                ));
            }

            path.push("fish_11.ini");

            #[cfg(debug_assertions)]
            log_info!(
                "get_config_path: using config path from MIRCDIR: {}",
                fish_11_core::logging::security::redact_ident(path.display())
            );

            Ok(path)
        }
        Err(e) => {
            log_warn!("get_config_path: MIRCDIR environment variable not found: {}", e);

            // FALLBACK: Use current directory if MIRCDIR is not set
            // This prevents crashes and allows the DLL to work even if the environment variable is missing
            let mut path = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(e) => {
                    log_error!("get_config_path: failed to get current directory: {}", e);
                    // Fallback: use "fish_11.ini" in current directory
                    PathBuf::new()
                }
            };
            path.push("fish_11.ini");

            log_warn!(
                "get_config_path: using fallback config path (current directory): {}",
                fish_11_core::logging::security::redact_ident(path.display())
            );

            Ok(path)
        }
    }
}

/// Loads the configuration from the disk or creates a new one if it doesn't exist.
///
/// This function will:
/// 1. Check if the config file exists at the expected location
/// 2. If it doesn't exist, generate a new keypair and create a default configuration
/// 3. If it exists, load all configuration sections (Keys, KeyPair, NickNetworks, etc.)
///
/// # Returns
///
/// - `Result<FishConfig>` - The loaded configuration or an error
pub fn load_config(path_override: Option<PathBuf>) -> Result<FishConfig> {
    let config_path = match &path_override {
        Some(path) => path.clone(),
        None => get_config_path()?,
    };

    // Encrypted files are delegated to the encrypted loader. If the header is
    // present but decryption fails, the error propagates: there is no silent
    // downgrade to plaintext parsing.
    if config_path.exists() && encrypted_file_storage::is_encrypted_config(&config_path)? {
        log_debug!("load_config: encrypted config detected, delegating to encrypted loader");
        return encrypted_file_storage::load_encrypted_config_from_file(&config_path);
    }

    load_plaintext_config(path_override)
}

/// Inner plaintext loader.
///
/// Also used by the encrypted loader for plaintext files; it must never call
/// `load_config` back (that would recurse).
pub(crate) fn load_plaintext_config(path_override: Option<PathBuf>) -> Result<FishConfig> {
    let total_start = std::time::Instant::now();

    log_debug!("=== load_config: starting configuration load ===");

    let start_time = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(5);

    let mut config = FishConfig::new();

    let path_start = std::time::Instant::now();
    let config_path = match path_override {
        Some(path) => {
            #[cfg(debug_assertions)]
            log_debug!("load_config: using override path: {}", path.display());
            path
        }
        None => get_config_path()?,
    };
    log_debug!("load_config: get_config_path took {:?}", path_start.elapsed());

    #[cfg(debug_assertions)]
    log_debug!("load_config: config path: {}", config_path.display());

    if start_time.elapsed() > timeout {
        return Err(FishError::ConfigError("Configuration loading timed out".to_string()));
    }

    let file_exists = config_path.exists();

    if !file_exists {
        #[cfg(debug_assertions)]
        log_info!("load_config: config file does not exist, generating new keypair");

        let keypair = crypto::generate_keypair();
        config.our_private_key = Some(base64_encode(keypair.private_key.expose_secret()));
        config.our_public_key = Some(base64_encode(&keypair.public_key));
        config.our_public_representative =
            keypair.representative.as_ref().map(|r| base64_encode(r));

        save_config(&config, None)?;

        log_debug!("load_config: TOTAL (new file) {:?}", total_start.elapsed());
        return Ok(config);
    }

    log_trace!("load_config: loading existing config file");

    if start_time.elapsed() > timeout {
        return Err(FishError::ConfigError(
            "Configuration loading timed out before ini load".to_string(),
        ));
    }

    let ini_start = std::time::Instant::now();

    let ini = Ini::load_from_file(&config_path).map_err(|e| {
        FishError::ConfigError(format!(
            "Failed to load INI file from {}: {}",
            fish_11_core::logging::security::redact_ident(config_path.display()),
            e
        ))
    })?;

    log_debug!("load_config: ini.load() took {:?}", ini_start.elapsed());

    if start_time.elapsed() > timeout {
        return Err(FishError::ConfigError(
            "Configuration loading timed out after ini load".to_string(),
        ));
    }

    config = ini_helpers::ini_to_config(&ini);

    log_debug!("load_config: entries loaded: {}", config.entries.len());

    log_debug!("=== load_config: TOTAL {:?} ===", total_start.elapsed());
    Ok(config)
}

/// Saves the configuration to disk.
///
/// # Write policy (never silently downgrades)
///
/// - If the on-disk file is already encrypted (`# FiSH_11_ENCRYPTED_CONFIG_V1`),
///   it is rewritten encrypted. If the master key is locked the save fails
///   instead of writing plaintext over an encrypted file.
/// - If the on-disk file is plaintext (or does not exist yet), it stays
///   plaintext. Encryption is only enabled explicitly via
///   [`encrypted_file_storage::save_encrypted_config`].
/// - Both modes use an atomic temp file (`O_CREAT | O_EXCL`, 0600 on Unix) +
///   fsync + rename write.
///
/// # Arguments
///
/// * `config` - A reference to the FishConfig object to be saved
///
/// # Returns
///
/// - `Result<()>` - Success (unit type) or an error
pub fn save_config(config: &FishConfig, path_override: Option<PathBuf>) -> Result<()> {
    let start_time = std::time::Instant::now();

    #[cfg(debug_assertions)]
    log_debug!(
        "save_config: starting (entries: {}, keys: {})",
        config.entries.len(),
        config.keys.len()
    );

    let config_path = match path_override {
        Some(path) => path,
        None => get_config_path()?,
    };

    #[cfg(debug_assertions)]
    log_debug!("save_config: Config path: {}", config_path.display());

    // Preserve the user's mode: an encrypted file is never rewritten as plaintext.
    if config_path.exists() && encrypted_file_storage::is_encrypted_config(&config_path)? {
        if !encrypted_file_storage::is_master_key_available() {
            return Err(FishError::ConfigError(
                "Config file is encrypted but the master key is locked; refusing to write \
                 plaintext. Unlock with FiSH11_MasterKeyUnlock first."
                    .to_string(),
            ));
        }
        return encrypted_file_storage::save_encrypted_config(config, Some(config_path));
    }

    let ini = ini_helpers::config_to_ini(config);

    let mut buffer = Cursor::new(Vec::new());
    ini.write_to(&mut buffer)
        .map_err(|e| FishError::ConfigError(format!("Failed to serialize config: {}", e)))?;
    let data = buffer.into_inner();

    atomic_write_private(&config_path, &data)?;

    let total_duration = start_time.elapsed();

    #[cfg(debug_assertions)]
    log_debug!(
        "save_config: completed in {:?} for {} entries",
        total_duration,
        config.entries.len()
    );

    if total_duration.as_secs() > 1 {
        log_warn!(
            "save_config: SLOW SAVE! Took {:?} for {} entries. Check disk I/O.",
            total_duration,
            config.entries.len()
        );
    }

    config.mark_clean();

    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;
    use crate::config::models::{EntryData, FishConfig};
    use crate::utils::generate_random_bytes;

    // Helper to create a dummy config for testing
    fn create_dummy_config() -> FishConfig {
        let mut config = FishConfig::new();
        config.nick_networks.insert("test_nick".to_string(), "test_net".to_string());
        config.our_private_key = Some(base64_encode(&generate_random_bytes(32)));
        config.our_public_key = Some(base64_encode(&generate_random_bytes(32)));
        config.fish11.process_incoming = false;
        config.fish11.plain_prefix = "!!".to_string();
        // Note: configparser library trims whitespace from INI values, so we can't have leading spaces
        config.fish11.mark_encrypted = "12$chr(183)".to_string();
        config.startup_data.date = Some(123456789);
        config.entries.insert(
            "test_entry@test_net".to_string(),
            EntryData {
                key: Some("entry_key_b64".to_string()),
                date: Some("2025-01-01 00:00:00".to_string()),
                is_exchange: Some(false),
            },
        );
        config.entries.insert(
            "test_chan@test_net".to_string(),
            EntryData {
                key: Some("chan_key_b64".to_string()),
                date: Some("2025-01-02 00:00:00".to_string()),
                is_exchange: Some(false),
            },
        );
        config
    }

    #[test]
    fn test_save_and_load_config_roundtrip() {
        // Tests that a config can be saved to a temporary file and loaded back correctly.
        let temp_file = NamedTempFile::new().expect("Failed to create temp file");
        let temp_path = temp_file.path().to_path_buf();
        // Close the handle first: Windows cannot replace/delete an open file.
        drop(temp_file);

        let original_config = create_dummy_config();

        // Save the config to the temporary path
        save_config(&original_config, Some(temp_path.clone())).expect("Failed to save config");

        // Load the config back from the temporary path
        let loaded_config = load_config(Some(temp_path.clone())).expect("Failed to load config");

        // Assert that the loaded config matches the original
        assert_eq!(original_config, loaded_config);

        // Ensure the temp file is cleaned up
        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn test_load_non_existent_config_creates_default() {
        // Tests that loading a non-existent config creates a default one.
        let temp_file = NamedTempFile::new().expect("Failed to create temp file");
        let temp_path = temp_file.path().to_path_buf();
        // Close the handle first: Windows cannot replace/delete an open file.
        drop(temp_file);
        let _ = fs::remove_file(&temp_path); // Ensure it doesn't exist

        let loaded_config =
            load_config(Some(temp_path.clone())).expect("Failed to load non-existent config");

        // Check some default values
        assert!(loaded_config.our_private_key.is_some());
        assert!(loaded_config.our_public_key.is_some());
        assert_eq!(loaded_config.fish11.process_incoming, true);
        assert_eq!(loaded_config.fish11.plain_prefix, "+p ".to_string());

        // Ensure the temp file is cleaned up
        let _ = fs::remove_file(&temp_path);
    }

    #[test]
    fn test_get_config_path_with_mircdir() {
        // Set a temporary directory for MIRCDIR
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        unsafe {
            std::env::set_var("MIRCDIR", temp_dir.path());
        }

        // Call the function
        let path_result = get_config_path();

        // Check that we got a valid path
        assert!(path_result.is_ok());

        let path = path_result.unwrap();

        // Check that the path is correct
        let mut expected_path = temp_dir.path().to_path_buf();
        expected_path.push("fish_11.ini");
        assert_eq!(path, expected_path);
    }

    #[test]
    fn test_get_config_path_no_mircdir() {
        // Ensure MIRCDIR is not set
        unsafe {
            std::env::remove_var("MIRCDIR");
        }

        // Call the function
        let path_result = get_config_path();

        // Vérifie que le fallback fonctionne : le chemin doit être fish_11.ini dans le répertoire courant
        assert!(path_result.is_ok());
        let path = path_result.unwrap();
        let mut expected_path = std::env::current_dir().unwrap();
        expected_path.push("fish_11.ini");
        assert_eq!(path, expected_path);
    }

    #[test]
    fn test_ttl_persistence() {
        let temp_file = NamedTempFile::new().expect("Failed to create temp file");
        let temp_path = temp_file.path().to_path_buf();
        // Close the handle first: Windows cannot replace/delete an open file.
        drop(temp_file);

        let mut config = create_dummy_config();
        // Set a specific TTL
        config.fish11.key_ttl = Some(12345);

        // Save
        save_config(&config, Some(temp_path.clone())).expect("Failed to save");

        // Load
        let loaded = load_config(Some(temp_path.clone())).expect("Failed to load");

        // Verify
        assert_eq!(loaded.fish11.key_ttl, Some(12345));

        // Cleanup
        let _ = fs::remove_file(&temp_path);
    }
}
