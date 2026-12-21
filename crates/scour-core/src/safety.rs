//! Fail-closed path safety guardrails inspired by tw93/Mole's Windows & Unix security boundaries.
//!
//! Core principle: if a path cannot be cleanly resolved, normalized, or verified idle,
//! we FAIL CLOSED and treat it as protected.

use serde::Deserialize;
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// Embedded default protected paths and AppData never-touch configuration.
pub const DEFAULT_PROTECTED_TOML: &str = include_str!("../../../rules/protected_paths.toml");

#[derive(Debug, Clone, Deserialize)]
struct ProtectedConfigFile {
    windows_protected_trees: PathList,
    unix_protected_trees: PathList,
    appdata_never_touch_names: NameList,
    appdata_never_touch_extensions: ExtList,
    #[serde(default)]
    precious_vault_extensions: ExtList,
}

#[derive(Debug, Clone, Deserialize)]
struct PathList {
    paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct NameList {
    names: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ExtList {
    extensions: Vec<String>,
}

/// Reasons a path was rejected by the safety boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionReason {
    EmptyOrInvalid,
    RelativePath,
    TraversalSegment,
    ControlCharacters,
    GlobalRootDevicePath,
    AlternateDataStream,
    VolumeOrProfileRoot,
    SystemProtectedTree(String),
    SystemRootPagingFile,
    UserExcluded,
    AppDataNeverTouchName(String),
    AppDataNeverTouchExtension(String),
    ContainsExecutableInstall,
    PreciousVaultOrVm(String),
    QuarantineDirectory,
}

/// Fail-closed path guard used before scanning, AI prompting, and right at the quarantine/deletion sink.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    windows_trees: Vec<String>,
    unix_trees: Vec<String>,
    appdata_blocked_names: HashSet<String>,
    appdata_blocked_exts: HashSet<String>,
    precious_vault_exts: HashSet<String>,
    user_exclusions: Vec<PathBuf>,
    home_dir: Option<PathBuf>,
    username: Option<String>,
}

impl Default for SafetyGuard {
    fn default() -> Self {
        Self::from_toml(DEFAULT_PROTECTED_TOML, Vec::new())
            .expect("embedded protected_paths.toml must be valid")
    }
}

impl SafetyGuard {
    pub fn from_toml(toml_str: &str, user_exclusions: Vec<PathBuf>) -> anyhow::Result<Self> {
        let cfg: ProtectedConfigFile = toml::from_str(toml_str)?;
        let home_dir = dirs::home_dir();
        let username = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .ok()
            .filter(|s| !s.is_empty());

        Ok(Self {
            windows_trees: cfg
                .windows_protected_trees
                .paths
                .into_iter()
                .map(|p| normalize_win_slashes(&p).to_lowercase())
                .collect(),
            unix_trees: cfg.unix_protected_trees.paths,
            appdata_blocked_names: cfg
                .appdata_never_touch_names
                .names
                .into_iter()
                .map(|s| s.to_lowercase())
                .collect(),
            appdata_blocked_exts: cfg
                .appdata_never_touch_extensions
                .extensions
                .into_iter()
                .map(|s| s.to_lowercase())
                .collect(),
            precious_vault_exts: cfg
                .precious_vault_extensions
                .extensions
                .into_iter()
                .map(|s| s.trim_start_matches('.').to_lowercase())
                .collect(),
            user_exclusions,
            home_dir,
            username,
        })
    }

    pub fn with_exclusions(mut self, exclusions: Vec<PathBuf>) -> Self {
        self.user_exclusions = exclusions;
        self
    }

    /// Check whether a path is strictly protected and MUST NEVER be modified, moved, or deleted.
    /// Returns `Some(ProtectionReason)` if protected, or `None` if allowed.
    pub fn check_protected(&self, path: &Path) -> Option<ProtectionReason> {
        let raw = path.to_str().unwrap_or("");
        if raw.trim().is_empty() {
            return Some(ProtectionReason::EmptyOrInvalid);
        }

        // Reject ASCII control characters (newlines, null bytes, tabs, etc.).
        if raw.chars().any(|c| c.is_control()) {
            return Some(ProtectionReason::ControlCharacters);
        }

        // Reject `..` traversal components outright.
        for comp in path.components() {
            if matches!(comp, Component::ParentDir) {
                return Some(ProtectionReason::TraversalSegment);
            }
        }

        // Check Windows-style path spoofing even on Linux (makes cross-platform unit testing thorough!).
        if let Some(reason) = self.check_windows_path_rules(raw) {
            return Some(reason);
        }

        // Protect our own quarantine folder on any drive/OS.
        if raw.to_lowercase().contains("_scourquarantine") {
            return Some(ProtectionReason::QuarantineDirectory);
        }

        // Require absolute path (either Unix `/` or Windows `C:\` / `\\`).
        let is_windows_abs = looks_like_windows_absolute(raw);
        if !path.is_absolute() && !is_windows_abs {
            return Some(ProtectionReason::RelativePath);
        }

        // Check Unix protected roots when path is Unix-rooted.
        if raw.starts_with('/') {
            let cleaned = normalize_unix_path(raw);
            if cleaned == "/" {
                return Some(ProtectionReason::VolumeOrProfileRoot);
            }
            for protected in &self.unix_trees {
                if cleaned == *protected || cleaned.starts_with(&format!("{}/", protected)) {
                    return Some(ProtectionReason::SystemProtectedTree(protected.clone()));
                }
            }
        }

        // Never allow deleting the user's home root itself.
        if let Some(ref home) = self.home_dir {
            if paths_equal_normalized(path, home) {
                return Some(ProtectionReason::VolumeOrProfileRoot);
            }
        }

        // Check user-configured exclusions ("Never scan or send to AI").
        for excl in &self.user_exclusions {
            if is_at_or_below_path(path, excl) {
                return Some(ProtectionReason::UserExcluded);
            }
        }

        None
    }

    /// Windows-specific fail-closed path protection (volume-relative matching, trailing dot/space
    /// normalization, `\GLOBALROOT`, Alternate Data Streams, paging files, profile roots, Docker).
    fn check_windows_path_rules(&self, raw: &str) -> Option<ProtectionReason> {
        let lower = raw.to_lowercase();

        // 1. Refuse GLOBALROOT device object paths.
        if lower.contains("\\globalroot") {
            return Some(ProtectionReason::GlobalRootDevicePath);
        }

        if !looks_like_windows_absolute(raw) {
            return None;
        }

        // Extract volume-relative path so `C:\Windows`, `\\?\C:\Windows`, and
        // `\\?\Volume{GUID}\Windows` all normalize to `\windows`.
        let (vol_prefix, rel_raw) = split_windows_volume_relative(raw)?;

        // 2. Refuse NTFS Alternate Data Streams (`:` anywhere after the volume prefix).
        if rel_raw.contains(':') {
            return Some(ProtectionReason::AlternateDataStream);
        }

        // 3. Normalize each path component: strip Win32 trailing dots & spaces
        //    so `C:\Users\Default.` cannot bypass `C:\Users\Default`.
        let rel = normalize_windows_relative_segments(&rel_raw)?;
        if rel == "\\" {
            return Some(ProtectionReason::VolumeOrProfileRoot);
        }

        // 4. Hard-blocked system trees on every volume.
        for protected in &self.windows_trees {
            if rel == *protected || rel.starts_with(&format!("{}\\", protected)) {
                return Some(ProtectionReason::SystemProtectedTree(protected.clone()));
            }
        }

        // 5. Paging / hibernation files at any volume root.
        let without_leading = rel.trim_start_matches('\\');
        if !without_leading.contains('\\') {
            if matches!(
                without_leading,
                "pagefile.sys" | "hiberfil.sys" | "swapfile.sys"
            ) {
                return Some(ProtectionReason::SystemRootPagingFile);
            }
            // Protect first-level root entries on C:\ (system drive) from root deletion.
            if vol_prefix.eq_ignore_ascii_case("c:") && without_leading == "users" {
                return Some(ProtectionReason::VolumeOrProfileRoot);
            }
        }

        // 6. Protect `\Users` and every direct profile root `\Users\<name>`.
        if rel == "\\users" {
            return Some(ProtectionReason::VolumeOrProfileRoot);
        }
        if let Some(after_users) = rel.strip_prefix("\\users\\") {
            if !after_users.is_empty() && !after_users.contains('\\') {
                return Some(ProtectionReason::VolumeOrProfileRoot);
            }
        }

        // 7. Protect live Docker Desktop state under AppData\Local\Docker.
        if rel.contains("\\appdata\\local\\docker") {
            return Some(ProtectionReason::SystemProtectedTree(
                "AppData\\Local\\Docker".to_string(),
            ));
        }

        None
    }

    /// Layer 3 AppData guardrail: checks whether a candidate inside `%AppData%` / `%LocalAppData%`
    /// touches protected database/profile/save/executable signatures.
    pub fn check_appdata_guard(&self, path: &Path) -> Option<ProtectionReason> {
        let lower_full = path.to_string_lossy().to_lowercase();
        let in_appdata = lower_full.contains("\\appdata\\") || lower_full.contains("/appdata/");
        if !in_appdata {
            return None;
        }

        // Check every path segment (supporting both Windows `\` and Unix `/` separators).
        for seg in lower_full.split(['\\', '/']) {
            let trimmed = seg.trim_end_matches(|c| c == '.' || c == ' ');
            if !trimmed.is_empty() && self.appdata_blocked_names.contains(trimmed) {
                return Some(ProtectionReason::AppDataNeverTouchName(trimmed.to_string()));
            }
        }

        // Check file extension if this is a file.
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_lowercase();
            if self.appdata_blocked_exts.contains(&ext_lower) {
                return Some(ProtectionReason::AppDataNeverTouchExtension(ext_lower));
            }
        }

        // If this is a directory on disk, verify it does not directly contain installed `.exe`/`.dll`
        // or protected SQLite/key/save files (top-level inspection so we never delete an app install
        // living in `%LocalAppData%\Programs` or `%LocalAppData%\<App>`).
        if path.is_dir() {
            if let Ok(read_dir) = std::fs::read_dir(path) {
                for entry in read_dir.flatten().take(256) {
                    let fname = entry.file_name().to_string_lossy().to_lowercase();
                    if self.appdata_blocked_names.contains(&fname) {
                        return Some(ProtectionReason::AppDataNeverTouchName(fname));
                    }
                    if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
                        let ext_l = ext.to_lowercase();
                        if ext_l == "exe" || ext_l == "dll" {
                            return Some(ProtectionReason::ContainsExecutableInstall);
                        }
                        if self.appdata_blocked_exts.contains(&ext_l) {
                            return Some(ProtectionReason::AppDataNeverTouchExtension(ext_l));
                        }
                    }
                }
            }
        }

        None
    }

    /// Returns true if a file extension belongs to a VM disk or encrypted vault container
    /// (e.g. `.vhdx`, `.vhd`, `.vmdk`, `.vdi`, `.qcow2`, `.hc`, `.tc`, `.kdbx`).
    pub fn is_precious_vault_ext(&self, ext: &str) -> bool {
        let normalized = ext.trim_start_matches('.').to_lowercase();
        !normalized.is_empty() && self.precious_vault_exts.contains(&normalized)
    }

    /// Checks whether a file or directory directly holds (within depth 2, bounded) a virtual machine
    /// disk image or encrypted vault container that MUST NEVER be flagged or quarantined.
    pub fn check_precious_vault(&self, path: &Path) -> Option<ProtectionReason> {
        if self.precious_vault_exts.is_empty() {
            return None;
        }

        // Direct file check (works even for non-existent / synthetic paths in tests).
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_l = ext.to_lowercase();
            if self.precious_vault_exts.contains(&ext_l) {
                return Some(ProtectionReason::PreciousVaultOrVm(ext_l));
            }
        }

        // Bounded depth-2 directory inspection so neither `D:\WSL\Ubuntu-24.04` nor `D:\WSL`
        // nor `D:\VeraCrypt-GCP` can ever be proposed or quarantined as a whole folder.
        if path.is_dir() {
            for entry in WalkDir::new(path)
                .max_depth(2)
                .follow_links(false)
                .into_iter()
                .flatten()
                .take(512)
            {
                if entry.file_type().is_file() {
                    if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
                        let ext_l = ext.to_lowercase();
                        if self.precious_vault_exts.contains(&ext_l) {
                            return Some(ProtectionReason::PreciousVaultOrVm(ext_l));
                        }
                    }
                }
            }
        }

        None
    }

    /// Anonymize a path before sending to an external BYOK AI provider:
    /// masks the OS username (`C:\Users\Fahim\...` -> `C:\Users\%USER%\...`,
    /// `/home/fahim/...` -> `/home/%USER%/...`).
    pub fn anonymize_path(&self, path: &Path) -> String {
        let mut s = path.to_string_lossy().to_string();
        if let Some(ref user) = self.username {
            // Replace exact segment occurrences only, preserving drive/structure.
            for sep in ['\\', '/'] {
                let needle = format!("{sep}{user}{sep}");
                let replacement = format!("{sep}%USER%{sep}");
                s = replace_case_insensitive(&s, &needle, &replacement);

                let suffix = format!("{sep}{user}");
                if s.to_lowercase().ends_with(&suffix.to_lowercase()) {
                    let keep = s.len() - suffix.len();
                    s.truncate(keep);
                    s.push_str(&format!("{sep}%USER%"));
                }
            }
        }
        s
    }

    /// Check if a path is excluded by user privacy rules (never send to AI).
    pub fn is_user_excluded(&self, path: &Path) -> bool {
        self.user_exclusions
            .iter()
            .any(|excl| is_at_or_below_path(path, excl))
    }
}

/// Fail-closed check: returns `true` ONLY when no listed owning process is running AND
/// any optional lockfile is either absent or can be opened exclusively.
pub fn is_cache_owner_idle(process_names: &[String], lockfile: Option<&Path>) -> bool {
    if !process_names.is_empty() {
        match any_process_running(process_names) {
            Ok(true) => return false,
            Err(_) => return false, // Fail closed when process enumeration fails!
            Ok(false) => {}
        }
    }

    if let Some(lock_path) = lockfile {
        if !is_lockfile_free(lock_path) {
            return false;
        }
    }

    true
}

/// Check if a lockfile is absent or unlocked. Fails closed on permission/IO ambiguity or symlinks.
pub fn is_lockfile_free(lock_path: &Path) -> bool {
    match std::fs::symlink_metadata(lock_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false, // Fail closed
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return false;
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // share_mode(0) == FILE_SHARE_NONE (fails immediately if any process holds a handle)
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(lock_path)
            .is_ok()
    }

    #[cfg(not(windows))]
    {
        // On Unix, opening read-only checks basic readability; advisory locks are best-effort.
        OpenOptions::new().read(true).open(lock_path).is_ok()
    }
}

/// Platform process check. Fails closed on error.
#[cfg(windows)]
fn any_process_running(names: &[String]) -> anyhow::Result<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let targets: HashSet<String> = names
        .iter()
        .map(|n| {
            let l = n.to_lowercase();
            if l.ends_with(".exe") {
                l
            } else {
                format!("{l}.exe")
            }
        })
        .collect();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            anyhow::bail!("CreateToolhelp32Snapshot failed");
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut found = false;
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_lowercase();
                if targets.contains(&exe) {
                    found = true;
                    break;
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
        Ok(found)
    }
}

#[cfg(not(windows))]
fn any_process_running(names: &[String]) -> anyhow::Result<bool> {
    let targets: HashSet<String> = names.iter().map(|n| n.to_lowercase()).collect();
    let proc_dir = std::fs::read_dir("/proc")?;
    for entry in proc_dir.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
            let proc_name = comm.trim().to_lowercase();
            if targets.contains(&proc_name) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn looks_like_windows_absolute(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    raw.starts_with("\\\\?\\") || raw.starts_with("\\\\.\\") || raw.starts_with("\\\\")
}

/// Splits `\\?\C:\Windows`, `\\?\Volume{...}\Windows`, or `C:\Windows` into `(volume, relative)`.
fn split_windows_volume_relative(raw: &str) -> Option<(String, String)> {
    let normalized = normalize_win_slashes(raw);
    let stripped = normalized
        .strip_prefix("\\\\?\\")
        .or_else(|| normalized.strip_prefix("\\\\.\\"))
        .unwrap_or(&normalized);

    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let vol = stripped[..2].to_string();
        let rest = &stripped[2..];
        let rel = if rest.is_empty() {
            "\\".to_string()
        } else if rest.starts_with('\\') {
            rest.to_string()
        } else {
            return None; // Drive-relative path like `C:foo` — fail closed!
        };
        return Some((vol, rel));
    }

    // `Volume{GUID}\...`
    if stripped.to_lowercase().starts_with("volume{") {
        if let Some(idx) = stripped.find('\\') {
            return Some((stripped[..idx].to_string(), stripped[idx..].to_string()));
        }
        return Some((stripped.to_string(), "\\".to_string()));
    }

    // UNC `\\server\share\...`
    if let Some(unc) = stripped.strip_prefix("\\\\") {
        let mut parts = unc.splitn(3, '\\');
        let server = parts.next()?;
        let share = parts.next()?;
        let rest = parts.next().unwrap_or("");
        let rel = if rest.is_empty() {
            "\\".to_string()
        } else {
            format!("\\{}", rest)
        };
        return Some((format!("\\\\{}\\{}", server, share), rel));
    }

    None
}

fn normalize_windows_relative_segments(rel: &str) -> Option<String> {
    let mut cleaned_parts = Vec::new();
    for part in rel.split('\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        // Win32 silently strips trailing dots and spaces from path components!
        let trimmed = part.trim_end_matches(|c| c == '.' || c == ' ');
        if trimmed.is_empty() {
            return None;
        }
        cleaned_parts.push(trimmed.to_lowercase());
    }
    if cleaned_parts.is_empty() {
        Some("\\".to_string())
    } else {
        Some(format!("\\{}", cleaned_parts.join("\\")))
    }
}

fn normalize_win_slashes(s: &str) -> String {
    s.replace('/', "\\")
}

fn normalize_unix_path(s: &str) -> String {
    let parts: Vec<&str> = s
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn paths_equal_normalized(a: &Path, b: &Path) -> bool {
    let sa = a
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let sb = b
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    sa == sb
}

fn is_at_or_below_path(candidate: &Path, root: &Path) -> bool {
    let ca = candidate
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let ra = root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    !ra.is_empty() && (ca == ra || ca.starts_with(&format!("{}\\", ra)))
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay_lower = haystack.to_lowercase();
    let needle_lower = needle.to_lowercase();
    let mut result = String::with_capacity(haystack.len());
    let mut last = 0;
    for (idx, _) in hay_lower.match_indices(&needle_lower) {
        if idx < last {
            continue;
        }
        result.push_str(&haystack[last..idx]);
        result.push_str(replacement);
        last = idx + needle.len();
    }
    result.push_str(&haystack[last..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_windows_system_and_spoofed_paths() {
        let guard = SafetyGuard::default();

        assert!(guard.check_protected(Path::new(r"C:\Windows\System32")).is_some());
        assert!(guard.check_protected(Path::new(r"\\?\C:\Windows\Temp")).is_some());
        assert!(guard
            .check_protected(Path::new(r"\\?\Volume{1234}\Program Files\Adobe"))
            .is_some());
        // Win32 trailing dot spoofing defense
        assert!(guard.check_protected(Path::new(r"C:\Users\Default.\AppData")).is_some());
        // Alternate Data Stream & GLOBALROOT
        assert_eq!(
            guard.check_protected(Path::new(r"D:\Videos\clip.mp4:zone.identifier")),
            Some(ProtectionReason::AlternateDataStream)
        );
        assert_eq!(
            guard.check_protected(Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1\foo")),
            Some(ProtectionReason::GlobalRootDevicePath)
        );
        // Volume root, Users root, profile root, Docker, pagefile
        assert!(guard.check_protected(Path::new(r"D:\")).is_some());
        assert!(guard.check_protected(Path::new(r"C:\Users\Alice")).is_some());
        assert!(guard.check_protected(Path::new(r"D:\pagefile.sys")).is_some());
        assert!(guard
            .check_protected(Path::new(r"C:\Users\Alice\AppData\Local\Docker\wsl"))
            .is_some());

        // Legitimate user folders on D:\ are allowed
        assert_eq!(
            guard.check_protected(Path::new(r"D:\YouTube\Ep12_Exports")),
            None
        );
    }

    #[test]
    fn blocks_appdata_sensitive_profiles_and_saves() {
        let guard = SafetyGuard::default();

        assert!(guard
            .check_appdata_guard(Path::new(
                r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"
            ))
            .is_some());
        assert!(guard
            .check_appdata_guard(Path::new(
                r"C:\Users\Alice\AppData\Roaming\SomeGame\SaveData\slot1.sav"
            ))
            .is_some());
        assert!(guard
            .check_appdata_guard(Path::new(
                r"C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code"
            ))
            .is_some());
        // Cache_Data itself is not blocked by name
        assert_eq!(
            guard.check_appdata_guard(Path::new(
                r"C:\Users\Alice\AppData\Local\Discord\Cache\Cache_Data"
            )),
            None
        );
    }

    #[test]
    fn blocks_traversal_and_user_exclusions() {
        let excl = if cfg!(windows) {
            PathBuf::from(r"D:\Taxes")
        } else {
            PathBuf::from("/tmp/Taxes")
        };
        let target = excl.join("2025.pdf");
        let traversal = if cfg!(windows) {
            PathBuf::from(r"D:\foo\..\bar")
        } else {
            PathBuf::from("/tmp/foo/../bar")
        };
        let guard = SafetyGuard::default().with_exclusions(vec![excl]);
        assert_eq!(
            guard.check_protected(&traversal),
            Some(ProtectionReason::TraversalSegment)
        );
        assert_eq!(
            guard.check_protected(&target),
            Some(ProtectionReason::UserExcluded)
        );
    }
}
