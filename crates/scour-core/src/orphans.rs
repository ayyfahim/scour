//! Layer 4: Orphaned AppData detector.
//!
//! Cross-references top-level `%LocalAppData%` and `%AppData%` folders against the installed
//! software inventory (Windows Registry Uninstall keys + `Program Files` + Start Menu).
//! Never auto-cleans — surfaces stale, large, unmatched folders as `ReviewRequired` candidates
//! so AI + the user can inspect whether they are leftover caches or saves from an uninstalled app.

use crate::safety::SafetyGuard;
use crate::scanner::effective_touch_time;
use crate::types::{CleanupCandidate, Confidence, DetectionLayer};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

/// System/vendor folders in AppData that should never be treated as uninstalled third-party apps.
const BUILTIN_VENDOR_IGNORE: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "temp",
    "programs",
    "d3dscache",
    "nvidia",
    "amd",
    "intel",
    "google",
    "mozilla",
    "crashdumps",
    "elevateddiagnostics",
    "connecteddevicesplatform",
    "comms",
    "publishers",
    "squirreltemp",
    "docker",
];

/// Snapshot of installed applications used to check whether an AppData folder still has an owner.
#[derive(Debug, Clone, Default)]
pub struct InstalledAppInventory {
    /// Normalized lowercase tokens from installed app names, publishers, and install folders.
    pub known_tokens: HashSet<String>,
    /// True only if the inventory was successfully collected without errors (fail-closed!).
    pub complete: bool,
}

impl InstalledAppInventory {
    pub fn from_names<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut known_tokens = HashSet::new();
        for n in names {
            let norm = normalize_app_token(n.as_ref());
            if norm.len() >= 3 {
                known_tokens.insert(norm);
            }
            for word in n.as_ref().split(|c: char| !c.is_alphanumeric()) {
                let w = word.to_lowercase();
                if w.len() >= 4 {
                    known_tokens.insert(w);
                }
            }
        }
        Self {
            known_tokens,
            complete: true,
        }
    }

    pub fn matches_folder_name(&self, folder_name: &str) -> bool {
        let lower = folder_name.to_lowercase();
        if BUILTIN_VENDOR_IGNORE.contains(&lower.as_str()) {
            return true;
        }
        let norm = normalize_app_token(folder_name);
        if self.known_tokens.contains(&norm) {
            return true;
        }
        // Conservative substring match to avoid false positives on vendor/suite names.
        self.known_tokens
            .iter()
            .any(|tok| tok.len() >= 4 && (norm.contains(tok) || tok.contains(&norm)))
    }
}

/// Collect installed apps from the host OS. Fails closed (`complete: false`) if inventory fails.
pub fn collect_installed_apps() -> InstalledAppInventory {
    #[cfg(windows)]
    {
        collect_windows_installed_apps()
    }
    #[cfg(not(windows))]
    {
        // On Linux/macOS, collect basic desktop/application names as a best-effort baseline.
        let mut names = Vec::new();
        for dir in [
            "/usr/share/applications",
            "/Applications",
        ] {
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    names.push(entry.file_name().to_string_lossy().to_string());
                }
            }
        }
        InstalledAppInventory::from_names(names)
    }
}

#[cfg(windows)]
fn collect_windows_installed_apps() -> InstalledAppInventory {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    let mut names = Vec::new();
    let subkeys = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    let mut read_any = false;
    for (root, subkey) in subkeys {
        let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(root, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                continue;
            }
            read_any = true;
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let res = RegEnumKeyExW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if res != 0 {
                    break;
                }
                idx += 1;

                let mut app_key: HKEY = std::ptr::null_mut();
                if RegOpenKeyExW(hkey, name_buf.as_ptr(), 0, KEY_READ, &mut app_key) == 0 {
                    for val_name in ["DisplayName", "Publisher", "InstallLocation"] {
                        let wval: Vec<u16> =
                            val_name.encode_utf16().chain(std::iter::once(0)).collect();
                        let mut data_type = 0u32;
                        let mut data_buf = [0u16; 512];
                        let mut data_len = (data_buf.len() * 2) as u32;
                        if RegQueryValueExW(
                            app_key,
                            wval.as_ptr(),
                            std::ptr::null_mut(),
                            &mut data_type,
                            data_buf.as_mut_ptr() as *mut u8,
                            &mut data_len,
                        ) == 0
                            && data_type == REG_SZ
                        {
                            let units = (data_len as usize / 2).saturating_sub(1);
                            let val = String::from_utf16_lossy(&data_buf[..units]);
                            if !val.trim().is_empty() {
                                names.push(val);
                            }
                        }
                    }
                    RegCloseKey(app_key);
                }
            }
            RegCloseKey(hkey);
        }
    }

    // Also include installed folder names in Program Files & Program Files (x86).
    for env_var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(pf) = std::env::var(env_var) {
            if let Ok(rd) = fs::read_dir(pf) {
                for entry in rd.flatten() {
                    names.push(entry.file_name().to_string_lossy().to_string());
                }
            }
        }
    }

    let mut inv = InstalledAppInventory::from_names(names);
    inv.complete = read_any;
    inv
}

/// Inspect an AppData root (e.g. `%LOCALAPPDATA%` or `%APPDATA%`) for large, stale folders
/// whose owning app does not appear in `inventory`.
pub fn detect_orphan_appdata_folders(
    appdata_roots: &[PathBuf],
    inventory: &InstalledAppInventory,
    guard: &SafetyGuard,
    min_size_bytes: u64,
    min_stale_days: i64,
) -> Vec<CleanupCandidate> {
    if !inventory.complete {
        // Fail closed: never guess orphans when installed-app inventory is incomplete!
        return Vec::new();
    }

    let mut candidates = Vec::new();
    let now = Utc::now();

    for root in appdata_roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            if guard.check_protected(&path).is_some()
                || guard.check_appdata_guard(&path).is_some()
                || guard.check_precious_vault(&path).is_some()
            {
                continue;
            }

            let folder_name = entry.file_name().to_string_lossy().to_string();
            if inventory.matches_folder_name(&folder_name) {
                continue;
            }

            let (size_bytes, file_count, last_touched) = measure_bounded(&path);
            if size_bytes < min_size_bytes {
                continue;
            }

            if let Some(dt) = last_touched {
                let stale_days = (now - dt).num_days();
                if stale_days < min_stale_days {
                    continue;
                }
                candidates.push(CleanupCandidate {
                    id: Uuid::new_v4().to_string(),
                    path,
                    size_bytes,
                    file_count,
                    layer: DetectionLayer::OrphanAppData,
                    confidence: Confidence::ReviewRequired,
                    category: "orphan_appdata".to_string(),
                    reason: format!(
                        "No installed app matches '{}' (untouched for {} days). Review before moving — may contain saved settings or old caches.",
                        folder_name, stale_days
                    ),
                    last_touched: Some(dt),
                    is_cloud_synced: false,
                    video_deep_scan_eligible: false,
                    default_selected: false,
                });
            }
        }
    }

    candidates
}

fn normalize_app_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn measure_bounded(dir: &Path) -> (u64, u64, Option<chrono::DateTime<Utc>>) {
    let mut total = 0u64;
    let mut count = 0u64;
    let mut newest = None;
    for entry in WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .flatten()
        .take(50_000)
    {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
                count += 1;
                if let Some(t) = effective_touch_time(&meta) {
                    newest = Some(newest.map_or(t, |cur: chrono::DateTime<Utc>| cur.max(t)));
                }
            }
        }
    }
    (total, count, newest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn flags_unmatched_stale_appdata_and_skips_installed_ones() {
        let tmp = tempdir().unwrap();
        let appdata = tmp.path().join("AppData").join("Local");
        let installed = appdata.join("Blender Foundation");
        let orphan = appdata.join("OldVideoEditor99");
        fs::create_dir_all(&installed).unwrap();
        fs::create_dir_all(&orphan).unwrap();
        fs::write(installed.join("cache.bin"), vec![0u8; 4096]).unwrap();
        fs::write(orphan.join("render.tmp"), vec![0u8; 4096]).unwrap();

        let inv = InstalledAppInventory::from_names(["Blender 4.2", "Google Chrome"]);
        let guard = SafetyGuard::default();

        // min_stale_days = 0 for immediate test verification
        let cands = detect_orphan_appdata_folders(&[appdata], &inv, &guard, 1024, 0);
        assert_eq!(cands.len(), 1);
        assert!(cands[0].path.ends_with("OldVideoEditor99"));
        assert_eq!(cands[0].confidence, Confidence::ReviewRequired);
        assert!(!cands[0].default_selected);
    }
}
