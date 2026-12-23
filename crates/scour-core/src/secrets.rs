//! Local BYOK API key storage.
//!
//! - On Windows: encrypts keys at rest using Windows DPAPI (`CryptProtectData` /
//!   `CryptUnprotectData`), bound to the current Windows user profile — never plaintext!
//! - On Linux/macOS: prefers environment variables (`SCOUR_API_KEY`, `GEMINI_API_KEY`,
//!   `OPENAI_API_KEY`) and falls back to a `0600`-permissioned local file in the user's config dir.

use crate::ai::AiProvider;
use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

const KEY_FILE_NAME: &str = "byok_api_key.bin";

/// Resolve the user's BYOK API key for one provider: environment variable first, then the local
/// secure store. Another provider's variable is never used, so a Gemini key cannot end up at OpenAI.
pub fn load_api_key(provider: AiProvider) -> Option<String> {
    let provider_env = match provider {
        AiProvider::Gemini => "GEMINI_API_KEY",
        AiProvider::OpenAiCompatible => "OPENAI_API_KEY",
    };
    for env_name in ["SCOUR_API_KEY", provider_env] {
        if let Ok(val) = std::env::var(env_name) {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }

    let path = key_store_path()?;
    let raw = fs::read(&path).ok()?;
    unprotect_bytes(&raw).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Save a BYOK API key securely (DPAPI-encrypted on Windows, 0600 file on Unix).
pub fn save_api_key(api_key: &str) -> Result<PathBuf> {
    let path = key_store_path().context("Could not locate local config directory")?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let protected = protect_bytes(api_key.trim().as_bytes())?;
    fs::write(&path, protected)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(path)
}

/// Remove the locally saved BYOK API key.
pub fn clear_api_key() -> Result<()> {
    if let Some(path) = key_store_path() {
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn key_store_path() -> Option<PathBuf> {
    dirs::config_local_dir().map(|d| d.join("scour").join(KEY_FILE_NAME))
}

#[cfg(windows)]
fn protect_bytes(plain: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    unsafe {
        let mut in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &mut in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 {
            anyhow::bail!("Windows DPAPI CryptProtectData failed");
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        LocalFree(out_blob.pbData as _);
        Ok(slice)
    }
}

#[cfg(windows)]
fn unprotect_bytes(cipher: &[u8]) -> Result<String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    unsafe {
        let mut in_blob = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &mut in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 {
            anyhow::bail!("Windows DPAPI CryptUnprotectData failed");
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
        LocalFree(out_blob.pbData as _);
        Ok(String::from_utf8(slice)?)
    }
}

#[cfg(not(windows))]
fn protect_bytes(plain: &[u8]) -> Result<Vec<u8>> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
fn unprotect_bytes(cipher: &[u8]) -> Result<String> {
    Ok(String::from_utf8(cipher.to_vec())?)
}
