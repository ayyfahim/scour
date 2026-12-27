//! Local BYOK API key storage.
//!
//! - On Windows: encrypts keys at rest using Windows DPAPI (`CryptProtectData` /
//!   `CryptUnprotectData`), bound to the current Windows user profile — never plaintext!
//! - On Linux/macOS: prefers environment variables (`SCOUR_API_KEY`, `GEMINI_API_KEY`,
//!   `OPENAI_API_KEY`, `OPENROUTER_API_KEY`) and falls back to a `0600`-permissioned local file in the user's config dir.

use crate::ai::AiProvider;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Older versions kept one key for every provider in this file.
const OLD_KEY_FILE_NAME: &str = "byok_api_key.bin";

/// Resolve the user's BYOK API key for one provider: environment variable first, then the local
/// secure store. Another provider's variable is never used, so a Gemini key cannot end up at OpenAI.
pub fn load_api_key(provider: AiProvider) -> Option<String> {
    let provider_env = match provider {
        AiProvider::Gemini => "GEMINI_API_KEY",
        AiProvider::OpenAiCompatible => "OPENAI_API_KEY",
        AiProvider::OpenRouter => "OPENROUTER_API_KEY",
    };
    for env_name in ["SCOUR_API_KEY", provider_env] {
        if let Ok(val) = std::env::var(env_name) {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }

    let dir = key_dir()?;
    read_key(&dir.join(key_file_name(provider)))
        .or_else(|| read_key(&dir.join(OLD_KEY_FILE_NAME)).filter(|key| owner_of(key) == provider))
}

/// Save a BYOK API key for one provider (DPAPI-encrypted on Windows, 0600 file on Unix).
pub fn save_api_key(provider: AiProvider, api_key: &str) -> Result<PathBuf> {
    let dir = key_dir().context("Could not locate local config directory")?;
    fs::create_dir_all(&dir)?;
    let path = dir.join(key_file_name(provider));
    let protected = protect_bytes(api_key.trim().as_bytes())?;
    write_private(&path, &protected)?;
    Ok(path)
}

/// Remove the locally saved BYOK API key of one provider.
pub fn clear_api_key(provider: AiProvider) -> Result<()> {
    let Some(dir) = key_dir() else {
        return Ok(());
    };
    let old = dir.join(OLD_KEY_FILE_NAME);
    if read_key(&old).is_some_and(|key| owner_of(&key) == provider) {
        fs::remove_file(old)?;
    }
    match fs::remove_file(dir.join(key_file_name(provider))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn key_dir() -> Option<PathBuf> {
    dirs::config_local_dir().map(|d| d.join("scour"))
}

fn key_file_name(provider: AiProvider) -> &'static str {
    match provider {
        AiProvider::Gemini => "gemini_api_key.bin",
        AiProvider::OpenAiCompatible => "openai_api_key.bin",
        AiProvider::OpenRouter => "openrouter_api_key.bin",
    }
}

/// OpenAI-style keys start with `sk-`, Gemini keys never do.
fn owner_of(key: &str) -> AiProvider {
    if key.starts_with("sk-") {
        AiProvider::OpenAiCompatible
    } else {
        AiProvider::Gemini
    }
}

fn read_key(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    let key = unprotect_bytes(&raw).ok()?.trim().to_string();
    (!key.is_empty()).then_some(key)
}

/// On Unix the file is private from the moment it exists, not a moment later.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
    }
    #[cfg(not(unix))]
    fs::write(path, bytes)?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_shared_key_only_goes_to_the_provider_it_belongs_to() {
        assert_eq!(owner_of("sk-proj-abc"), AiProvider::OpenAiCompatible);
        assert_eq!(owner_of("AIzaSyAbc"), AiProvider::Gemini);
        assert_ne!(
            key_file_name(AiProvider::Gemini),
            key_file_name(AiProvider::OpenAiCompatible)
        );
    }

    #[test]
    fn saved_keys_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("k.bin");
        assert_eq!(read_key(&path), None);
        write_private(&path, &protect_bytes(b"some key").unwrap()).unwrap();
        assert_eq!(read_key(&path).as_deref(), Some("some key"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
