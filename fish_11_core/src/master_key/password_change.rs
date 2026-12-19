//! Password change module for master key system
//!
//! Handles secure password change operations while preserving access to encrypted data.
use zeroize::Zeroize;

use crate::master_key::derivation::derive_master_key;

/// Result type for password change operations
pub type ChangePasswordResult<T> = Result<T, PasswordChangeError>;

/// Errors that can occur during password change operations
#[derive(Debug)]
pub enum PasswordChangeError {
    CurrentPasswordIncorrect,
    NewPasswordTooWeak(String),
    EncryptionFailed(String),
    DecryptionFailed(String),
}

impl std::fmt::Display for PasswordChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasswordChangeError::CurrentPasswordIncorrect => {
                write!(f, "Current password is incorrect")
            }
            PasswordChangeError::NewPasswordTooWeak(msg) => {
                write!(f, "New password is too weak: {}", msg)
            }
            PasswordChangeError::EncryptionFailed(msg) => write!(f, "Encryption failed: {}", msg),
            PasswordChangeError::DecryptionFailed(msg) => write!(f, "Decryption failed: {}", msg),
        }
    }
}

impl std::error::Error for PasswordChangeError {}

/// Compare two byte slices in constant time (with respect to their contents).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }

    diff == 0
}

/// Compute the password verifier for a derived master key (lowercase SHA-256 hex).
pub fn password_verifier_for_key(key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(key);
    format!("{:x}", hasher.finalize())
}

/// Change the master password after validating the old one
///
/// This function will:
/// 1. Verify the current password is correct against the stored password verifier
/// 2. Validate the new password meets security requirements
/// 3. Return the new salt for the updated password
///
/// # Arguments
/// * `current_password` - The current master password
/// * `current_salt` - The salt used for the current password
/// * `new_password` - The new master password
/// * `password_verifier` - The stored verifier; required to prove the current password
///
/// # Returns
/// * `Result<String, PasswordChangeError>` - The new salt for the master key
pub fn change_master_password(
    current_password: &str,
    current_salt: &str,
    new_password: &str,
    password_verifier: Option<&str>,
) -> ChangePasswordResult<String> {
    use crate::master_key::derivation::derive_master_key_with_salt;
    use crate::master_key::password_validation::PasswordValidator;

    // Validate the new password strength
    PasswordValidator::validate_password_strength(new_password)
        .map_err(PasswordChangeError::NewPasswordTooWeak)?;

    // Without a verifier the current password cannot be proven; fail closed.
    let verifier = password_verifier.ok_or(PasswordChangeError::CurrentPasswordIncorrect)?;

    let mut derived_key = derive_master_key_with_salt(current_password, Some(current_salt))
        .map_err(|_| PasswordChangeError::CurrentPasswordIncorrect)?
        .0;

    let candidate = password_verifier_for_key(&derived_key);
    derived_key.zeroize();

    if !constant_time_eq(candidate.as_bytes(), verifier.as_bytes()) {
        return Err(PasswordChangeError::CurrentPasswordIncorrect);
    }

    // Derive the new key to make sure the new password is valid
    let (_new_key, new_salt) = derive_master_key(new_password)
        .map_err(|e| PasswordChangeError::EncryptionFailed(e.to_string()))?;

    // In a real implementation, we would re-encrypt any data that was encrypted
    // with keys derived from the old master key. For now, we just return the
    // new salt.
    //
    // The actual re-encryption would require:
    // 1. Having access to all encrypted data
    // 2. Decrypting each item with keys derived from the old master key
    // 3. Re-encrypting each item with keys derived from the new master key
    // 4. Updating storage with the newly encrypted data

    Ok(new_salt)
}

/// Verify a password against a salt and stored verifier
///
/// Returns `true` only when the password derives the same verifier. The comparison
/// is constant time, and any derivation error is treated as a failed verification.
pub fn verify_password(password: &str, salt: &str, verifier: &str) -> bool {
    use crate::master_key::derivation::derive_master_key_with_salt;

    let mut derived_key = match derive_master_key_with_salt(password, Some(salt)) {
        Ok((key, _)) => key,
        Err(_) => return false,
    };

    let candidate = password_verifier_for_key(&derived_key);
    derived_key.zeroize();

    constant_time_eq(candidate.as_bytes(), verifier.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verifier_for(password: &str, salt: &str) -> String {
        use crate::master_key::derivation::derive_master_key_with_salt;

        let (mut key, _) =
            derive_master_key_with_salt(password, Some(salt)).expect("Should derive key");
        let verifier = password_verifier_for_key(&key);
        key.zeroize();
        verifier
    }

    #[test]
    fn test_password_change() {
        // Use passwords without sequential patterns (like 456, stu, etc.)
        let current_pwd = "MyC0mpl3x#P@ss!";
        let new_pwd = "An0th3r$3cur3#K3y";

        // Derive initial key to get the salt
        let (_key, salt) = derive_master_key(current_pwd).expect("Should derive key");
        let verifier = verifier_for(current_pwd, &salt);

        // Attempt to change the password with the correct salt and verifier
        let result = change_master_password(current_pwd, &salt, new_pwd, Some(&verifier));
        assert!(
            result.is_ok(),
            "Password change should succeed with valid passwords: {:?}",
            result
        );
    }

    #[test]
    fn test_wrong_current_password() {
        let correct_pwd = "C0rr3ct#P@ss!K3y";
        let wrong_pwd = "Wr0ng#P@ss!K3y!";
        let new_pwd = "N3w$3cur3#P@ss!";

        let (_key, salt) = derive_master_key(correct_pwd).expect("Should derive key");
        let verifier = verifier_for(correct_pwd, &salt);

        let result = change_master_password(wrong_pwd, &salt, new_pwd, Some(&verifier));
        assert!(matches!(result, Err(PasswordChangeError::CurrentPasswordIncorrect)));
    }

    #[test]
    fn test_missing_verifier_rejected() {
        let current_pwd = "MyC0mpl3x#P@ss!";
        let new_pwd = "An0th3r$3cur3#K3y";

        let (_key, salt) = derive_master_key(current_pwd).expect("Should derive key");

        let result = change_master_password(current_pwd, &salt, new_pwd, None);
        assert!(matches!(result, Err(PasswordChangeError::CurrentPasswordIncorrect)));
    }

    #[test]
    fn test_weak_new_password() {
        use crate::master_key::password_validation::PasswordValidator;

        let current_pwd = "MyC0mpl3x#P@ss!";
        let weak_pwd = "weak"; // This should fail validation

        // Derive initial key to get the salt
        let (_key, salt) = derive_master_key(current_pwd).expect("Should derive key");
        let verifier = verifier_for(current_pwd, &salt);

        // Verify that the weak password fails validation on its own
        assert!(PasswordValidator::validate_password_strength(weak_pwd).is_err());

        // Attempt to change to weak password
        let result = change_master_password(current_pwd, &salt, weak_pwd, Some(&verifier));
        assert!(matches!(result, Err(PasswordChangeError::NewPasswordTooWeak(_))));
    }

    #[test]
    fn test_verify_password() {
        let password = "MyC0mpl3x#P@ss!";
        let (_key, salt) = derive_master_key(password).expect("Should derive key");
        let verifier = verifier_for(password, &salt);

        assert!(verify_password(password, &salt, &verifier));
        assert!(!verify_password("wrong password", &salt, &verifier));
        assert!(!verify_password(password, &salt, "00"));
    }
}
