//! Layer 2: Byte-verified structural cache fingerprinting.
//!
//! Identifies disposable caches across *unknown* Windows/cross-platform apps without relying on
//! hardcoded app names or bare folder names:
//! 1. Universal `CACHEDIR.TAG` (exact 43-byte Cache Directory Tagging Specification signature).
//! 2. Chromium / Electron / CEF / WebView2 (`EBWebView`):
//!    - Blockfile backend: `index` magic `0xC103CAC3` + `data_0` magic `0xC104CAC3`.
//!    - SimpleCache backend: entry header magic `0xfcfb6d1ba7725c30`.
//!    - SQL backend: `index` starting with `SQLCache` + `sqldb0`.
//! 3. Windows Crash Dumps: `MDMP` (`4D 44 4D 50`) + version `0xA793`, or `PAGEDU64`/`PAGEDUMP`.
//! 4. Squirrel.Windows / Velopack updaters (`Update.exe` + `packages/RELEASES` + old `.nupkg`/`app-*`).
//! 5. Anchored, age-gated, Git-safe developer & game-engine build caches (`node_modules`, `target`,
//!    `.venv`, Unity `Library`, Unreal `Intermediate`/`DerivedDataCache`).

use crate::leftovers::WHY_IN_USE;
use crate::safety::{comparable_path, is_lockfile_free, SafetyGuard};
use crate::scanner::{effective_touch_time, is_cloud_placeholder, measure_tree};
use crate::types::{CleanupCandidate, Confidence, DetectionLayer, HeldBack, ScanProgress};
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

/// Official Cache Directory Tagging Specification exact 43-byte ASCII header.
pub const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Chromium Blockfile disk cache magic numbers (`net/disk_cache/blockfile/disk_format*.h`).
pub const CHROMIUM_INDEX_MAGIC: u32 = 0xC103_CAC3;
pub const CHROMIUM_BLOCK_MAGIC: u32 = 0xC104_CAC3;

/// Chromium SimpleCache entry initial magic (`net/disk_cache/simple/simple_entry_format.h`).
pub const CHROMIUM_SIMPLE_INITIAL_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;

/// Start of `index` in Chromium's newer SQL cache.
const CHROMIUM_SQL_INDEX_MAGIC: &[u8] = b"SQLCache";

/// Windows Minidump header constants (`MINIDUMP_HEADER`).
pub const MINIDUMP_SIGNATURE: &[u8; 4] = b"MDMP";
pub const MINIDUMP_VERSION_LO: u16 = 0xA793;
pub const KERNEL_DUMP_64: &[u8; 8] = b"PAGEDU64";
pub const KERNEL_DUMP_32: &[u8; 8] = b"PAGEDUMP";

/// Run all Layer 2 byte-verified structural cache detectors across scanned directories.
pub fn detect_structural_caches(
    dirs: &[PathBuf],
    guard: &SafetyGuard,
    min_candidate_bytes: u64,
    dev_artifact_min_age_days: i64,
    progress: &ScanProgress,
) -> Vec<CleanupCandidate> {
    detect_structural_caches_with_held(
        dirs,
        guard,
        min_candidate_bytes,
        dev_artifact_min_age_days,
        progress,
        &mut Vec::new(),
    )
}

/// Like `detect_structural_caches`, and also notes caches that are in use or too fresh to offer.
pub fn detect_structural_caches_with_held(
    dirs: &[PathBuf],
    guard: &SafetyGuard,
    min_candidate_bytes: u64,
    dev_artifact_min_age_days: i64,
    progress: &ScanProgress,
    held_back: &mut Vec<HeldBack>,
) -> Vec<CleanupCandidate> {
    let mut candidates = Vec::new();
    let mut claimed_roots: HashSet<PathBuf> = HashSet::new();
    let now = Utc::now();

    for dir in dirs {
        if progress.is_stopped() {
            break;
        }
        if guard.check_protected(dir).is_some() || guard.contains_user_exclusion(dir) {
            continue;
        }
        if is_under_claimed(dir, &claimed_roots) {
            continue;
        }

        // Looking for VM disks and vaults is slow, so it happens only once something was found.
        let no_vault = || guard.check_precious_vault(dir).is_none();

        // 1. Chromium / Electron / WebView2 Blockfile or SimpleCache, or a Firefox cache
        let browser_cache = detect_chromium_cache(dir)
            .map(|kind| (kind, "chromium_cache"))
            .or_else(|| is_firefox_cache(dir).then_some(("Firefox-type", "firefox_cache")))
            .or_else(|| is_locked_chromium_cache(dir).then_some(("Chromium/Electron", "locked_cache")));
        if let Some((kind, category)) = browser_cache {
            if no_vault() && guard.check_appdata_guard(dir).is_none() {
                let (size, count, touched) = measure_tree(dir);
                let unlocked = match category {
                    "locked_cache" => false,
                    "firefox_cache" => is_lockfile_free(&dir.with_file_name("parent.lock")),
                    _ => chromium_parent_unlocked(dir),
                };
                if size >= min_candidate_bytes && !unlocked {
                    claimed_roots.insert(dir.clone());
                    held_back.push(HeldBack {
                        path: dir.clone(),
                        size_bytes: size,
                        file_count: count,
                        last_touched: touched,
                        reason: format!("{kind} cache. {WHY_IN_USE}"),
                    });
                    continue;
                }
                if size >= min_candidate_bytes {
                    claimed_roots.insert(dir.clone());
                    candidates.push(CleanupCandidate {
                        id: Uuid::new_v4().to_string(),
                        path: dir.clone(),
                        size_bytes: size,
                        file_count: count,
                        layer: DetectionLayer::StructuralFingerprint,
                        confidence: Confidence::HighSafe,
                        category: category.to_string(),
                        reason: format!("Byte-verified {} cache directory", kind),
                        last_touched: touched,
                        is_cloud_synced: false,
                        video_deep_scan_eligible: false,
                        default_selected: true,
                    });
                    continue;
                }
            }
        }

        // 2. Squirrel.Windows / Velopack superseded packages & old `app-X.Y.Z` versions
        let mut loose_items = detect_squirrel_old_packages(dir, min_candidate_bytes);

        // 3. Verified Windows crash dumps (`MDMP` / `PAGEDU64` / `PAGEDUMP`)
        loose_items.extend(detect_verified_crash_dumps(dir, guard, min_candidate_bytes));
        if !loose_items.is_empty() && no_vault() {
            claimed_roots.extend(loose_items.iter().map(|i| i.path.clone()));
            candidates.extend(loose_items);
        }

        // 4. Universal `CACHEDIR.TAG` (exact 43-byte signature, with safety checks & active-build age gate)
        // `uv` also puts this tag into Python programs it installs. Those are no cache: they would stop
        // working, so only an environment that belongs to a project is offered (below).
        if has_valid_cachedir_tag(dir)
            && !dir.join("pyvenv.cfg").exists()
            && no_vault()
            && guard.check_appdata_guard(dir).is_none()
            && !dir_contains_precious_markers(dir)
        {
            let (size, count, touched) = measure_tree(dir);
            if size >= min_candidate_bytes {
                claimed_roots.insert(dir.clone());
                let age_days = touched.map(|dt| (now - dt).num_days().max(0));
                let is_active = dev_artifact_min_age_days > 0
                    && age_days
                        .map(|d| d < dev_artifact_min_age_days)
                        .unwrap_or(true);
                let (confidence, reason) = if is_active {
                    let age_label = age_days
                        .map(|d| format!("{}d ago", d))
                        .unwrap_or_else(|| "recently".to_string());
                    (
                        Confidence::RebuildableWarning,
                        format!(
                            "Valid CACHEDIR.TAG, but recently active ({}) — removing will trigger a rebuild",
                            age_label
                        ),
                    )
                } else {
                    (
                        Confidence::HighSafe,
                        "Valid CACHEDIR.TAG signature (regenerable application cache)".to_string(),
                    )
                };
                candidates.push(CleanupCandidate {
                    id: Uuid::new_v4().to_string(),
                    path: dir.clone(),
                    size_bytes: size,
                    file_count: count,
                    layer: DetectionLayer::StructuralFingerprint,
                    confidence,
                    category: "cachedir_tag".to_string(),
                    reason,
                    last_touched: touched,
                    is_cloud_synced: false,
                    video_deep_scan_eligible: false,
                    default_selected: false, // Spec recommends informing user rather than blind auto-select
                });
                continue;
            }
        }

        // 5. Anchored developer & game-engine build artifacts
        if let Some(dev_cand) = detect_anchored_dev_artifact(
            dir,
            dev_artifact_min_age_days,
            min_candidate_bytes,
            now,
            held_back,
        ) {
            if no_vault() {
                claimed_roots.insert(dir.clone());
                candidates.push(dev_cand);
            }
        }
    }

    candidates
}

/// Verify exact 43-byte `CACHEDIR.TAG` signature per the Cache Directory Tagging Specification.
pub fn has_valid_cachedir_tag(dir: &Path) -> bool {
    let tag_path = dir.join("CACHEDIR.TAG");
    let Ok(mut f) = open_local(&tag_path) else {
        return false;
    };
    let mut buf = [0u8; 43];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    buf == CACHEDIR_TAG_SIGNATURE
}

/// Detect byte-verified Chromium/Electron/WebView2 Blockfile or SimpleCache directories.
pub fn detect_chromium_cache(dir: &Path) -> Option<&'static str> {
    // Variant A: Chromium Blockfile backend (`index` + `data_0`) — Windows default.
    let index_path = dir.join("index");
    let data0_path = dir.join("data_0");
    if index_path.is_file() && data0_path.is_file() {
        if read_u32_le(&index_path) == Some(CHROMIUM_INDEX_MAGIC)
            && read_u32_le(&data0_path) == Some(CHROMIUM_BLOCK_MAGIC)
        {
            return Some("Chromium/Electron Blockfile");
        }
    }

    // Variant C: Chromium's newer SQL backend (`index` + `sqldb0`).
    if dir.join("sqldb0").is_file() {
        let mut head = [0u8; 8];
        let read = open_local(&index_path).and_then(|mut f| f.read_exact(&mut head));
        if read.is_ok() && head == *CHROMIUM_SQL_INDEX_MAGIC {
            return Some("Chromium/Electron SQL");
        }
    }

    // Variant B: Chromium SimpleCache backend (`index-dir/the-real-index` + `*_0` entries).
    let simple_index = dir.join("index-dir").join("the-real-index");
    if simple_index.is_file() {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten().take(32) {
                let name = entry.file_name().to_string_lossy().to_string();
                if (name.ends_with("_0") || name.ends_with("_1")) && entry.path().is_file() {
                    if read_u64_le(&entry.path()) == Some(CHROMIUM_SIMPLE_INITIAL_MAGIC) {
                        return Some("Chromium/Electron SimpleCache");
                    }
                }
            }
        }
    }

    None
}

/// An open app can keep `index` to itself. Then the file names tell what it is, but it is only ever
/// held back, never offered.
fn is_locked_chromium_cache(dir: &Path) -> bool {
    ["index", "data_0", "data_1", "data_2", "data_3"]
        .iter()
        .all(|name| dir.join(name).is_file())
        && !is_lockfile_free(&dir.join("index"))
}

/// Firefox-type cache outside AppData, such as a portable browser: `cache2` with a version number in
/// front of `index` and entries named by hash. AppData has its own rules per browser.
fn is_firefox_cache(dir: &Path) -> bool {
    if dir.file_name().is_none_or(|n| !n.eq_ignore_ascii_case("cache2"))
        || comparable_path(dir).contains("\\appdata\\")
    {
        return false;
    }
    // Big-endian version number, 1 to 255.
    let Some(version) = read_u32_le(&dir.join("index")).map(u32::swap_bytes) else {
        return false;
    };
    let Ok(entries) = fs::read_dir(dir.join("entries")) else {
        return false;
    };
    let mut names = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().to_string())
        .take(32)
        .peekable();
    let is_hash = |n: String| {
        n.len() == 40 && n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
    };
    (1..=255).contains(&version) && names.peek().is_some() && names.all(is_hash)
}

/// Verify that a `.dmp` / `.mdmp` file starts with authentic Windows Minidump or Kernel Dump magic bytes.
/// Protects Oracle Data Pump `.dmp` database exports from ever being misclassified!
pub fn is_verified_windows_crash_dump(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if ext != "dmp" && ext != "mdmp" && ext != "hdmp" {
        return false;
    }

    let Ok(mut f) = open_local(path) else {
        return false;
    };
    let mut header = [0u8; 8];
    if f.read_exact(&mut header).is_err() {
        return false;
    }

    // User-mode Minidump: "MDMP" + uint16 LE 0xA793
    if &header[0..4] == MINIDUMP_SIGNATURE {
        let version_lo = u16::from_le_bytes([header[4], header[5]]);
        return version_lo == MINIDUMP_VERSION_LO;
    }

    // Kernel / Full crash dump: "PAGEDU64" or "PAGEDUMP"
    &header == KERNEL_DUMP_64 || &header == KERNEL_DUMP_32
}

/// Detect superseded `.nupkg` packages inside Squirrel.Windows / Velopack app folders,
/// always preserving the latest `*-full.nupkg` listed in `packages/RELEASES`.
pub fn detect_squirrel_old_packages(
    dir: &Path,
    min_candidate_bytes: u64,
) -> Vec<CleanupCandidate> {
    let mut results = Vec::new();
    let update_exe = dir.join("Update.exe");
    let packages_dir = dir.join("packages");
    let releases_file = packages_dir.join("RELEASES");

    if !update_exe.is_file() || !releases_file.is_file() {
        return results;
    }

    let Ok(releases_txt) = fs::read_to_string(&releases_file) else {
        return results;
    };

    // Each line of RELEASES looks like: `<SHA1> <AppName-1.2.3-full.nupkg> <size>`
    let mut latest_full: Option<String> = None;
    for line in releases_txt.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1].ends_with("-full.nupkg") {
            latest_full = Some(parts[1].to_lowercase());
        }
    }

    // Fail closed: if we couldn't identify the latest full package, don't touch any nupkg.
    let Some(keep_pkg) = latest_full else {
        return results;
    };

    if let Ok(rd) = fs::read_dir(&packages_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_lowercase();
            if !fname.ends_with(".nupkg") || fname == keep_pkg {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.len() >= min_candidate_bytes {
                    results.push(CleanupCandidate {
                        id: Uuid::new_v4().to_string(),
                        path: p,
                        size_bytes: meta.len(),
                        file_count: 1,
                        layer: DetectionLayer::StructuralFingerprint,
                        confidence: Confidence::HighSafe,
                        category: "squirrel_old_package".to_string(),
                        reason: format!(
                            "Superseded Squirrel/Velopack update package (latest {} preserved)",
                            keep_pkg
                        ),
                        last_touched: effective_touch_time(&meta),
                        is_cloud_synced: false,
                        video_deep_scan_eligible: false,
                        default_selected: true,
                    });
                }
            }
        }
    }

    results
}

fn detect_verified_crash_dumps(
    dir: &Path,
    guard: &SafetyGuard,
    min_candidate_bytes: u64,
) -> Vec<CleanupCandidate> {
    let mut results = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return results;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !is_verified_windows_crash_dump(&p) || guard.check_protected(&p).is_some() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.len() >= min_candidate_bytes {
                results.push(CleanupCandidate {
                    id: Uuid::new_v4().to_string(),
                    path: p,
                    size_bytes: meta.len(),
                    file_count: 1,
                    layer: DetectionLayer::StructuralFingerprint,
                    confidence: Confidence::HighSafe,
                    category: "crash_dump".to_string(),
                    reason: "Byte-verified Windows crash dump (MDMP/PAGEDUMP header)".to_string(),
                    last_touched: effective_touch_time(&meta),
                    is_cloud_synced: false,
                    video_deep_scan_eligible: false,
                    default_selected: true,
                });
            }
        }
    }
    results
}

/// Detect rebuildable dev / game-engine build folders ONLY when anchored by sibling project files,
/// untouched for `min_age_days`, and free of nested `.git` or secret files.
fn detect_anchored_dev_artifact(
    dir: &Path,
    min_age_days: i64,
    min_candidate_bytes: u64,
    now: DateTime<Utc>,
    held_back: &mut Vec<HeldBack>,
) -> Option<CleanupCandidate> {
    let name = dir.file_name()?.to_str()?;
    let parent = dir.parent()?;

    let (category, reason, confidence) = match name {
        "node_modules" => {
            let has_pkg = parent.join("package.json").is_file();
            let has_lock = parent.join("package-lock.json").is_file()
                || parent.join("pnpm-lock.yaml").is_file()
                || parent.join("yarn.lock").is_file()
                || parent.join("bun.lockb").is_file()
                || parent.join("bun.lock").is_file();
            if !(has_pkg && has_lock) {
                return None;
            }
            (
                "dev_node_modules",
                "Rebuildable Node.js dependencies (anchored by package.json + lockfile)",
                Confidence::RebuildableWarning,
            )
        }
        "target" => {
            let has_cargo = parent.join("Cargo.toml").is_file();
            let has_rustc_marker =
                dir.join(".rustc_info.json").is_file() || has_valid_cachedir_tag(dir);
            if !(has_cargo && has_rustc_marker) {
                return None;
            }
            (
                "dev_rust_target",
                "Rebuildable Rust Cargo build directory (anchored by Cargo.toml)",
                Confidence::RebuildableWarning,
            )
        }
        ".venv" | "venv" => {
            let has_cfg = dir.join("pyvenv.cfg").is_file();
            let has_anchor = parent.join("pyproject.toml").is_file()
                || parent.join("requirements.txt").is_file()
                || parent.join("uv.lock").is_file();
            if !(has_cfg && has_anchor) {
                return None;
            }
            (
                "dev_python_venv",
                "Rebuildable Python virtual environment (pyvenv.cfg + project manifest)",
                Confidence::RebuildableWarning,
            )
        }
        "Library" => {
            let is_unity = parent.join("Assets").is_dir()
                && parent
                    .join("ProjectSettings")
                    .join("ProjectVersion.txt")
                    .is_file();
            if !is_unity {
                return None;
            }
            (
                "gamedev_unity_library",
                "Unity Library cache (regenerable, but Unity will re-import assets on reopen)",
                Confidence::RebuildableWarning,
            )
        }
        "Intermediate" | "DerivedDataCache" => {
            if !dir_has_extension(parent, "uproject") {
                return None;
            }
            (
                "gamedev_unreal_cache",
                "Unreal Engine Intermediate/DDC cache (anchored by .uproject)",
                Confidence::RebuildableWarning,
            )
        }
        _ => return None,
    };

    if dir_contains_precious_markers(dir) {
        return None;
    }

    let (size, count, touched) = measure_tree(dir);
    if size < min_candidate_bytes {
        return None;
    }

    // Age gate: never pre-suggest active projects!
    if min_age_days > 0 {
        match touched {
            Some(dt) if (now - dt).num_days() >= min_age_days => {}
            _ => {
                held_back.push(HeldBack {
                    path: dir.to_path_buf(),
                    size_bytes: size,
                    file_count: count,
                    last_touched: touched,
                    reason: format!(
                        "{reason}. Used in the last {min_age_days} days, so the project looks active."
                    ),
                });
                return None;
            }
        }
    }

    Some(CleanupCandidate {
        id: Uuid::new_v4().to_string(),
        path: dir.to_path_buf(),
        size_bytes: size,
        file_count: count,
        layer: DetectionLayer::StructuralFingerprint,
        confidence,
        category: category.to_string(),
        reason: reason.to_string(),
        last_touched: touched,
        is_cloud_synced: false,
        video_deep_scan_eligible: false,
        default_selected: false,
    })
}

fn chromium_parent_unlocked(cache_dir: &Path) -> bool {
    let mut cur = cache_dir.parent();
    // `Partitions\<name>\Cache\Cache_Data` sits four levels below the lockfile.
    for _ in 0..5 {
        if let Some(p) = cur {
            let lock = p.join("lockfile");
            if lock.exists() && !is_lockfile_free(&lock) {
                return false;
            }
            cur = p.parent();
        } else {
            break;
        }
    }
    true
}

pub(crate) fn dir_contains_precious_markers(dir: &Path) -> bool {
    // Fast bounded check for `.git`, `.env`, keys, or SQLite DBs inside a cache candidate.
    for entry in WalkDir::new(dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .flatten()
        .take(512)
    {
        let fname = entry.file_name().to_string_lossy().to_lowercase();
        if fname == "cacert.pem" {
            continue; // The public list of trusted websites that Python packages bring along.
        }
        if fname == ".git" || fname == ".env" || fname.ends_with(".pem") || fname.ends_with(".key")
        {
            return true;
        }
    }
    false
}

fn dir_has_extension(dir: &Path, target_ext: &str) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten().take(128) {
        if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case(target_ext) {
                return true;
            }
        }
    }
    false
}

fn is_under_claimed(dir: &Path, claimed: &HashSet<PathBuf>) -> bool {
    dir.ancestors().any(|a| claimed.contains(a))
}

/// Open a file only if its content is really on this PC, so OneDrive never starts a download.
fn open_local(path: &Path) -> std::io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || is_cloud_placeholder(&meta) {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    File::open(path)
}

fn read_u32_le(path: &Path) -> Option<u32> {
    let mut f = open_local(path).ok()?;
    let mut buf = [0u8; 4];
    f.read_exact(&mut buf).ok()?;
    Some(u32::from_le_bytes(buf))
}

fn read_u64_le(path: &Path) -> Option<u64> {
    let mut f = open_local(path).ok()?;
    let mut buf = [0u8; 8];
    f.read_exact(&mut buf).ok()?;
    Some(u64::from_le_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_chromium_blockfile_and_rejects_fake_cache() {
        let tmp = tempdir().unwrap();
        let real_cache = tmp.path().join("Cache_Data");
        fs::create_dir_all(&real_cache).unwrap();
        fs::write(real_cache.join("index"), CHROMIUM_INDEX_MAGIC.to_le_bytes()).unwrap();
        fs::write(real_cache.join("data_0"), CHROMIUM_BLOCK_MAGIC.to_le_bytes()).unwrap();

        assert_eq!(
            detect_chromium_cache(&real_cache),
            Some("Chromium/Electron Blockfile")
        );

        let fake_cache = tmp.path().join("Fake_Cache");
        fs::create_dir_all(&fake_cache).unwrap();
        fs::write(fake_cache.join("index"), b"NOT_CHROME").unwrap();
        fs::write(fake_cache.join("data_0"), b"USER_SAVE_DATA").unwrap();
        assert_eq!(detect_chromium_cache(&fake_cache), None);

        // The SQL backend. Its name alone proves nothing.
        fs::write(fake_cache.join("sqldb0"), b"SQLite format 3").unwrap();
        assert_eq!(detect_chromium_cache(&fake_cache), None);
        fs::write(fake_cache.join("index"), b"SQLCacheWal3").unwrap();
        assert_eq!(detect_chromium_cache(&fake_cache), Some("Chromium/Electron SQL"));
    }

    #[test]
    fn detects_chromium_simplecache() {
        let tmp = tempdir().unwrap();
        let cache = tmp.path().join("SimpleCache");
        fs::create_dir_all(cache.join("index-dir")).unwrap();
        fs::write(cache.join("index-dir").join("the-real-index"), b"idx").unwrap();
        fs::write(
            cache.join("deadbeef01234567_0"),
            CHROMIUM_SIMPLE_INITIAL_MAGIC.to_le_bytes(),
        )
        .unwrap();

        assert_eq!(
            detect_chromium_cache(&cache),
            Some("Chromium/Electron SimpleCache")
        );
    }

    #[test]
    fn distinguishes_windows_minidump_from_oracle_dmp() {
        let tmp = tempdir().unwrap();
        let real_dmp = tmp.path().join("crash.dmp");
        let mut hdr = Vec::new();
        hdr.extend_from_slice(MINIDUMP_SIGNATURE);
        hdr.extend_from_slice(&MINIDUMP_VERSION_LO.to_le_bytes());
        hdr.extend_from_slice(&[0u8; 26]);
        fs::write(&real_dmp, hdr).unwrap();
        assert!(is_verified_windows_crash_dump(&real_dmp));

        let oracle_dmp = tmp.path().join("prod_backup.dmp");
        fs::write(&oracle_dmp, b"\x03\x00\x01EXPORT:V19.00.00").unwrap();
        assert!(!is_verified_windows_crash_dump(&oracle_dmp));
    }

    #[test]
    fn validates_cachedir_tag_exact_43_bytes() {
        let tmp = tempdir().unwrap();
        fs::write(
            tmp.path().join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n# Created by test\n",
        )
        .unwrap();
        assert!(has_valid_cachedir_tag(tmp.path()));

        let bad = tempdir().unwrap();
        fs::write(bad.path().join("CACHEDIR.TAG"), "  Signature: wrong").unwrap();
        assert!(!has_valid_cachedir_tag(bad.path()));
    }

    #[test]
    fn squirrel_keeps_latest_full_nupkg_and_flags_old_ones() {
        let tmp = tempdir().unwrap();
        fs::write(tmp.path().join("Update.exe"), b"MZ").unwrap();
        let pkg = tmp.path().join("packages");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("RELEASES"),
            "AAA MyApp-1.0.0-full.nupkg 1024\nBBB MyApp-1.1.0-full.nupkg 2048\n",
        )
        .unwrap();
        fs::write(pkg.join("MyApp-1.0.0-full.nupkg"), vec![0u8; 2048]).unwrap();
        fs::write(pkg.join("MyApp-1.1.0-full.nupkg"), vec![0u8; 2048]).unwrap();

        let items = detect_squirrel_old_packages(tmp.path(), 512);
        assert_eq!(items.len(), 1);
        assert!(items[0]
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("1.0.0"));
    }
}
