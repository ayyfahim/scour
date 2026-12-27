//! Fail-closed path safety guardrails inspired by tw93/Mole's Windows & Unix security boundaries.
//!
//! Core principle: if a path cannot be cleanly resolved, normalized, or verified idle,
//! we FAIL CLOSED and treat it as protected.

use crate::types::keep_going;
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
    /// The folder is allowed, but something the user excluded lives further down inside it.
    ContainsUserExclusion,
    /// A "never touch" word from the user's Rulebook matches this path or something inside it.
    RulebookKeep(String),
    /// Part of the folder was not read (no access, or the scan was stopped), so its contents cannot be
    /// proven safe.
    UnreadableContents,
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
    /// Resolved `%TEMP%` folder (lowercase, backslashes, no trailing separator).
    user_temp: Option<String>,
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
            user_temp: std::env::var("TEMP")
                .or_else(|_| std::env::var("TMP"))
                .ok()
                .and_then(|t| normalized_temp_root(Path::new(&t))),
        })
    }

    /// Use another home folder than the current user's.
    pub fn with_home_dir(mut self, home: PathBuf) -> Self {
        self.home_dir = Some(home);
        self
    }

    pub fn with_exclusions(mut self, exclusions: Vec<PathBuf>) -> Self {
        self.user_exclusions = exclusions;
        self
    }

    /// Override the resolved `%TEMP%` folder (used by tests).
    pub fn with_user_temp(mut self, temp: &Path) -> Self {
        self.user_temp = normalized_temp_root(temp);
        self
    }

    /// True when `path` is exactly the current user's `%TEMP%` folder.
    pub fn is_user_temp_root(&self, path: &Path) -> bool {
        self.user_temp.as_deref() == Some(comparable_path(path).as_str())
    }

    /// True when `path` sits directly inside the current user's `%TEMP%` folder.
    fn is_user_temp_child(&self, path: &Path) -> bool {
        let Some(temp) = self.user_temp.as_deref() else {
            return false;
        };
        comparable_path(path)
            .strip_prefix(temp)
            .and_then(|rest| rest.strip_prefix('\\'))
            .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains('\\'))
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

        // Google Drive keeps files that are not uploaded yet in its own `DriveFS` folder, which the
        // user can move to any drive. The others hold login keys.
        for seg in raw.split(['\\', '/']) {
            let seg = seg.trim_end_matches(['.', ' ']);
            if let Some(name) = [".ssh", ".gnupg", ".aws", "DriveFS"]
                .iter()
                .find(|name| seg.eq_ignore_ascii_case(name))
            {
                return Some(ProtectionReason::SystemProtectedTree(name.to_string()));
            }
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
        // A path that cannot be understood is refused, never waved through.
        let Some((vol_prefix, rel_raw)) = split_windows_volume_relative(raw) else {
            return Some(ProtectionReason::EmptyOrInvalid);
        };

        // 2. Refuse NTFS Alternate Data Streams (`:` anywhere after the volume prefix).
        if rel_raw.contains(':') {
            return Some(ProtectionReason::AlternateDataStream);
        }

        // 3. Normalize each path component: strip Win32 trailing dots & spaces
        //    so `C:\Users\Default.` cannot bypass `C:\Users\Default`.
        let Some(rel) = normalize_windows_relative_segments(&rel_raw) else {
            return Some(ProtectionReason::TraversalSegment);
        };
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
            match after_users.split_once('\\') {
                None => return Some(ProtectionReason::VolumeOrProfileRoot),
                // The user's part of the Windows registry.
                Some((_, file)) if file.starts_with("ntuser.") => {
                    return Some(ProtectionReason::SystemProtectedTree("NTUSER.DAT".into()));
                }
                Some(_) => {}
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

    /// Where programs keep their own files: AppData, `~/Library`, and hidden folders such as
    /// `~/.vscode`. Known-cache rules look there. The AI, which only sees names, must not judge it.
    pub fn is_app_storage(&self, path: &Path) -> bool {
        // Leftovers in the temp folder belong to no program.
        if self.user_temp.as_ref().is_some_and(|t| is_at_or_below_path(path, Path::new(t))) {
            return false;
        }
        let text = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if text.split('\\').any(|seg| seg == "appdata") {
            return true;
        }
        let in_home = match split_windows_volume_relative(&text) {
            Some((_, rel)) => rel
                .strip_prefix("\\users\\")
                .and_then(|rest| rest.split_once('\\'))
                .map(|(_, inside)| inside.to_string()),
            None => None,
        };
        let in_home = in_home.or_else(|| {
            let inside = path.strip_prefix(self.home_dir.as_ref()?).ok()?;
            Some(inside.to_string_lossy().to_lowercase())
        });
        in_home.is_some_and(|p| {
            p.starts_with('.') || (cfg!(target_os = "macos") && Path::new(&p).starts_with("library"))
        })
    }

    /// Whether a folder with this name holds private app data (logins, saves), wherever it is.
    pub(crate) fn is_private_app_folder(&self, name: &std::ffi::OsStr) -> bool {
        self.appdata_blocked_names
            .contains(&name.to_string_lossy().to_lowercase())
    }

    /// Layer 3 AppData guardrail: checks whether a candidate inside `%AppData%` / `%LocalAppData%`
    /// touches protected database/profile/save/executable signatures.
    pub fn check_appdata_guard(&self, path: &Path) -> Option<ProtectionReason> {
        let lower_full = path.to_string_lossy().to_lowercase();
        let in_appdata = lower_full.contains("\\appdata\\") || lower_full.contains("/appdata/");
        if !in_appdata {
            return None;
        }

        // Two narrow exceptions:
        // - Firefox and its relatives keep rebuildable caches under a folder called `Profiles`.
        // - `.exe`/`.dll`/`.sys` files are normal in leftover installers in `%TEMP%`, updater
        //   downloads and replaced app versions (both proven on disk, see `leftovers.rs`).
        //   Databases, keys and saves stay protected there, at any depth.
        let is_firefox_cache = is_firefox_cache_path(&comparable_path(path));
        let programs_allowed =
            self.is_user_temp_child(path) || crate::leftovers::is_program_leftover(path);

        // Check every path segment (supporting both Windows `\` and Unix `/` separators).
        for seg in lower_full.split(['\\', '/']) {
            let trimmed = seg.trim_end_matches(|c| c == '.' || c == ' ');
            if is_firefox_cache && trimmed == "profiles" {
                continue;
            }
            if !trimmed.is_empty() && self.appdata_blocked_names.contains(trimmed) {
                return Some(ProtectionReason::AppDataNeverTouchName(trimmed.to_string()));
            }
        }

        // Check file extension if this is a file.
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_lowercase();
            let waived = programs_allowed && is_program_file_ext(&ext_lower);
            if !waived && self.appdata_blocked_exts.contains(&ext_lower) {
                return Some(ProtectionReason::AppDataNeverTouchExtension(ext_lower));
            }
        }

        // If this is a directory on disk, verify it does not directly contain installed `.exe`/`.dll`
        // or protected SQLite/key/save files (top-level inspection so we never delete an app install
        // living in `%LocalAppData%\Programs` or `%LocalAppData%\<App>`).
        if programs_allowed && path.is_dir() {
            for entry in WalkDir::new(path).min_depth(1).follow_links(false) {
                let Some(entry) = entry.ok().filter(|_| keep_going()) else {
                    return Some(ProtectionReason::UnreadableContents);
                };
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if self.appdata_blocked_names.contains(&name) {
                    return Some(ProtectionReason::AppDataNeverTouchName(name));
                }
                if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
                    let ext_l = ext.to_lowercase();
                    if !is_program_file_ext(&ext_l) && self.appdata_blocked_exts.contains(&ext_l) {
                        return Some(ProtectionReason::AppDataNeverTouchExtension(ext_l));
                    }
                }
            }
        } else if path.is_dir() {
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

    /// True if a folder the user excluded is this path, or sits anywhere inside it.
    pub fn contains_user_exclusion(&self, path: &Path) -> bool {
        self.user_exclusions
            .iter()
            .any(|excl| is_at_or_below_path(excl, path))
    }

    /// Full-depth check used right before a whole folder is suggested by the AI or moved.
    ///
    /// Moving a folder moves everything inside it, so this looks all the way down for excluded
    /// folders, VM disks / vaults, and the Rulebook's "never touch" words. Anything unreadable
    /// counts as unsafe. Paths that do not exist only get the name checks.
    pub fn check_subtree(&self, path: &Path, keep_words: &[String]) -> Option<ProtectionReason> {
        if self.contains_user_exclusion(path) {
            return Some(ProtectionReason::ContainsUserExclusion);
        }
        // Match against the masked path, so a username like "Family" does not protect everything.
        if let Some(word) = find_keep_word(Path::new(&self.anonymize_path(path)), keep_words) {
            return Some(ProtectionReason::RulebookKeep(word));
        }
        if let Some(reason) = self.check_precious_vault(path) {
            return Some(reason);
        }
        if !path.is_dir() {
            return None;
        }

        for entry in WalkDir::new(path).min_depth(1).follow_links(false) {
            let Some(entry) = entry.ok().filter(|_| keep_going()) else {
                return Some(ProtectionReason::UnreadableContents);
            };
            let relative = entry.path().strip_prefix(path).unwrap_or(entry.path());
            if let Some(word) = find_keep_word(relative, keep_words) {
                return Some(ProtectionReason::RulebookKeep(word));
            }
            if entry.file_type().is_file() {
                if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
                    if self.is_precious_vault_ext(ext) {
                        return Some(ProtectionReason::PreciousVaultOrVm(ext.to_lowercase()));
                    }
                }
            }
        }

        None
    }

    /// Anonymize a path before sending to an external BYOK AI provider:
    /// masks the OS username (`C:\Users\Fahim\...` -> `C:\Users\%USER%\...`,
    /// `/home/fahim/...` -> `/home/%USER%/...`). The folder right below `Users` or `home` is
    /// always masked, which also covers Windows short names such as `FAHIMS~1`.
    pub fn anonymize_path(&self, path: &Path) -> String {
        let raw = path.to_string_lossy();
        let user = self.username.as_ref().map(|u| u.to_lowercase());
        let mut out = String::with_capacity(raw.len());
        let mut previous = String::new();
        let mut seen_named_segments = 0usize;

        for (idx, piece) in raw.split_inclusive(['\\', '/']).enumerate() {
            let segment = piece.trim_end_matches(['\\', '/']);
            let separator = &piece[segment.len()..];
            let lower = segment.to_lowercase();
            let is_drive = segment.ends_with(':') || segment == "?" || segment == ".";
            if !segment.is_empty() && !is_drive {
                seen_named_segments += 1;
            }

            let is_profile_folder = seen_named_segments == 2
                && matches!(previous.as_str(), "users" | "home")
                && !matches!(lower.as_str(), "public" | "default" | "all users");
            let is_username = idx > 0 && !segment.is_empty() && user.as_ref() == Some(&lower);

            if is_profile_folder || is_username {
                out.push_str("%USER%");
            } else {
                out.push_str(segment);
            }
            out.push_str(separator);
            previous = lower;
        }
        out
    }

    /// Check if a path is excluded by user privacy rules (never send to AI).
    pub fn is_user_excluded(&self, path: &Path) -> bool {
        self.user_exclusions
            .iter()
            .any(|excl| is_at_or_below_path(path, excl))
    }
}

/// True for drives that only look like a disk but live in the cloud, such as Google Drive's `G:`.
///
/// Their files carry none of the "online only" marks OneDrive uses, so reading a video header there
/// would download it, and moving a file would change the cloud copy.
pub fn is_cloud_drive(path: &Path) -> bool {
    if path.components().any(|c| c.as_os_str() == "CloudStorage")
        && path.to_string_lossy().contains("/Library/CloudStorage")
    {
        return true; // macOS mounts Google Drive, OneDrive and Dropbox here.
    }
    #[cfg(windows)]
    if let Some(Component::Prefix(prefix)) = path.components().next() {
        let mut root = prefix.as_os_str().to_os_string();
        root.push("\\");
        return is_google_drive_label(&volume_label(&root))
            || Path::new(&root).join(".shortcut-targets-by-id").exists();
    }
    false
}

/// `Google Drive`, or `me@example.com - Google Drive` when several accounts are connected.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_google_drive_label(label: &str) -> bool {
    label.to_lowercase().contains("google drive")
}

#[cfg(windows)]
fn volume_label(root: &std::ffi::OsStr) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
    let wide: Vec<u16> = root.encode_wide().chain(std::iter::once(0)).collect();
    let mut label = [0u16; 261];
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            label.as_mut_ptr(),
            label.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return String::new();
    }
    let end = label.iter().position(|c| *c == 0).unwrap_or(label.len());
    String::from_utf16_lossy(&label[..end])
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

/// One running program: where it was started from or, if it hides that, only its file name.
pub(crate) enum RunningProgram {
    Path(PathBuf),
    NameOnly(String),
}

/// Everything that runs right now. An error means "unknown", so callers must fail closed.
#[cfg(windows)]
pub(crate) fn running_programs() -> anyhow::Result<Vec<RunningProgram>> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut programs = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            anyhow::bail!("CreateToolhelp32Snapshot failed");
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            let mut path = None;
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
            if !process.is_null() {
                let mut buffer = vec![0u16; 32_768];
                let mut len = buffer.len() as u32;
                if QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len) != 0 {
                    path = Some(PathBuf::from(String::from_utf16_lossy(&buffer[..len as usize])));
                }
                CloseHandle(process);
            }
            programs.push(match path {
                Some(path) => RunningProgram::Path(path),
                None => {
                    let name = &entry.szExeFile;
                    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                    RunningProgram::NameOnly(String::from_utf16_lossy(&name[..end]))
                }
            });
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    if programs.is_empty() {
        anyhow::bail!("The list of running programs is empty");
    }
    Ok(programs)
}

#[cfg(target_os = "macos")]
pub(crate) fn running_programs() -> anyhow::Result<Vec<RunningProgram>> {
    let out = std::process::Command::new("ps").args(["-axo", "comm="]).output()?;
    if !out.status.success() {
        anyhow::bail!("ps failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            if line.starts_with('/') {
                RunningProgram::Path(PathBuf::from(line))
            } else {
                RunningProgram::NameOnly(line.to_string())
            }
        })
        .collect())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn running_programs() -> anyhow::Result<Vec<RunningProgram>> {
    let mut programs = Vec::new();
    for entry in std::fs::read_dir("/proc")?.flatten() {
        if !entry.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(path) = std::fs::read_link(entry.path().join("exe")) {
            programs.push(RunningProgram::Path(path));
        } else if let Ok(name) = std::fs::read_to_string(entry.path().join("comm")) {
            programs.push(RunningProgram::NameOnly(name.trim().to_string()));
        }
    }
    Ok(programs)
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

    // UNC `\\server\share\...`, also written `\\?\UNC\server\share\...`
    let long_unc = stripped.get(..4).filter(|p| p.eq_ignore_ascii_case("unc\\"));
    if let Some(unc) = stripped
        .strip_prefix("\\\\")
        .or_else(|| long_unc.map(|_| &stripped[4..]))
    {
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

/// Lowercase, backslash-only form without a `\\?\` prefix or trailing separator, so the same
/// folder always compares equal no matter how it was written.
pub(crate) fn comparable_path(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('/', "\\").to_lowercase();
    normalized
        .strip_prefix("\\\\?\\")
        .unwrap_or(&normalized)
        .trim_end_matches('\\')
        .to_string()
}

/// Accept `%TEMP%` only when the folder is really called `Temp` or `Tmp`, so a misconfigured
/// variable such as `TEMP=D:\` can never turn a whole drive into "temporary files".
fn normalized_temp_root(temp: &Path) -> Option<String> {
    let normalized = comparable_path(temp);
    let (parent, leaf) = normalized.rsplit_once('\\')?;
    (matches!(leaf, "temp" | "tmp") && !parent.is_empty()).then(|| normalized.clone())
}

/// Matches only `...\Mozilla\Firefox\Profiles\<profile>\cache2` and `...\startupCache`, and the
/// same place of browsers built from Firefox.
fn is_firefox_cache_path(comparable: &str) -> bool {
    ["mozilla\\firefox", "zen", "librewolf", "waterfox", "floorp"]
        .iter()
        .any(|browser| {
            comparable
                .split_once(&format!("\\{browser}\\profiles\\"))
                .and_then(|(_, rest)| rest.split('\\').nth(1))
                .is_some_and(|sub| matches!(sub, "cache2" | "startupcache"))
        })
}

/// Find the first "never touch" word that matches a path. Plain words match anywhere inside a
/// folder or file name (`Family` also protects `Family_Trip`), dot-names such as `.git` must match
/// a whole name, and words that contain a separator (`steamapps\common`) match across folders.
pub fn find_keep_word(path: &Path, keep_words: &[String]) -> Option<String> {
    if keep_words.is_empty() {
        return None;
    }
    let normalized = comparable_path(path);
    keep_words
        .iter()
        .find(|word| {
            let w = word.replace('/', "\\").to_lowercase();
            if w.is_empty() {
                false
            } else if w.contains('\\') {
                format!("\\{normalized}\\").contains(&format!("\\{}\\", w.trim_matches('\\')))
            } else if w.starts_with('.') {
                normalized.split('\\').any(|seg| seg == w)
            } else {
                normalized.split('\\').any(|seg| seg.contains(&w))
            }
        })
        .cloned()
}

fn paths_equal_normalized(a: &Path, b: &Path) -> bool {
    comparable_path(a) == comparable_path(b)
}

pub fn is_at_or_below_path(candidate: &Path, root: &Path) -> bool {
    let ca = comparable_path(candidate);
    let ra = comparable_path(root);
    !ra.is_empty() && (ca == ra || ca.starts_with(&format!("{}\\", ra)))
}

/// Program files are normal leftovers of installers in `%TEMP%`.
fn is_program_file_ext(ext: &str) -> bool {
    matches!(ext, "exe" | "dll" | "sys")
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

    #[test]
    fn anonymize_masks_profile_folder_and_survives_unicode() {
        let guard = SafetyGuard::default();
        assert_eq!(
            guard.anonymize_path(Path::new(r"C:\Users\SOMEON~1\Downloads\clip.mp4")),
            r"C:\Users\%USER%\Downloads\clip.mp4"
        );
        assert_eq!(
            guard.anonymize_path(Path::new("/home/someone/Videos")),
            "/home/%USER%/Videos"
        );
        // Lowercasing this letter changes its byte length, which used to break byte offsets.
        let odd = "D:\\\u{130}\u{130}\u{130}\\Videos";
        assert_eq!(guard.anonymize_path(Path::new(odd)), odd);
    }

    #[test]
    fn firefox_cache_is_allowed_but_the_profile_is_not() {
        let guard = SafetyGuard::default();
        let base = r"C:\Users\Alice\AppData\Local\Mozilla\Firefox\Profiles\ab12.default";
        for ok in ["cache2", "startupCache"] {
            let p = PathBuf::from(format!(r"{base}\{ok}"));
            assert_eq!(guard.check_appdata_guard(&p), None, "{ok}");
        }
        assert!(guard.check_appdata_guard(Path::new(base)).is_some());
        assert!(guard
            .check_appdata_guard(&PathBuf::from(format!(r"{base}\storage")))
            .is_some());
        assert!(guard
            .check_appdata_guard(Path::new(
                r"C:\Users\Alice\AppData\Local\Other\Profiles\x\cache2"
            ))
            .is_some());
    }

    #[test]
    fn caches_of_firefox_relatives_are_allowed_too() {
        let guard = SafetyGuard::default();
        let check = |p: &str| guard.check_appdata_guard(Path::new(p));
        assert_eq!(check(r"C:\Users\Alice\AppData\Local\zen\Profiles\ab.default\cache2"), None);
        assert!(check(r"C:\Users\Alice\AppData\Local\zen\Profiles\ab.default\storage").is_some());
        assert!(check(r"C:\Users\Alice\AppData\Local\frozen\Profiles\ab.default\cache2").is_some());
    }

    #[test]
    fn keep_words_match_names_not_random_substrings_of_dot_files() {
        let words = vec!["Family".to_string(), ".git".into(), r"steamapps\common".into()];
        let hit = |p: &str| find_keep_word(Path::new(p), &words);
        assert_eq!(hit(r"D:\Videos\family_trip_2019").as_deref(), Some("Family"));
        assert_eq!(hit(r"D:\Code\app\.git").as_deref(), Some(".git"));
        assert_eq!(hit(r"D:\Code\app\.gitignore"), None);
        assert!(hit(r"D:\SteamLibrary\steamapps\common\Game").is_some());
        assert_eq!(hit(r"D:\YouTube\Ep12"), None);
    }

    #[test]
    fn misconfigured_temp_variable_is_ignored() {
        assert_eq!(normalized_temp_root(Path::new(r"D:\")), None);
        assert_eq!(normalized_temp_root(Path::new(r"D:\Projects")), None);
        assert!(normalized_temp_root(Path::new(r"C:\Users\A\AppData\Local\Temp\")).is_some());
    }
}
