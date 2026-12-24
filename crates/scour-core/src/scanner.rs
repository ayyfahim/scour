//! Fast, trap-proof filesystem scanner.
//!
//! Safety guarantees built directly into traversal:
//! - Never calls `open()` before inspecting Win32 file attributes (prevents OneDrive hydration).
//! - Skips cloud-only placeholders (`RECALL_ON_DATA_ACCESS`, `RECALL_ON_OPEN`, `OFFLINE`).
//! - Never follows symlinks, NTFS junctions (`IO_REPARSE_TAG_MOUNT_POINT`), or `AppExecLink`s.
//! - Deduplicates visited directories and hard links by unique filesystem File ID.
//! - Computes effective age using `max(modified_time, creation_time)` (never unreliable `atime`).

use crate::safety::{is_at_or_below_path, SafetyGuard};
use crate::types::{FileClue, FolderSummary, ScanConfig, ScanStats};
use crate::video;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};
use walkdir::WalkDir;

// Win32 attribute and reparse tag constants (kept cross-platform so tests document them everywhere).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

/// Unique file identity across a volume to prevent infinite loops and hard-link double counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileIdentity {
    volume_or_dev: u64,
    file_index: u128,
}

/// Raw output of the filesystem walk before deterministic rules and AI run.
#[derive(Debug, Clone)]
pub struct WalkOutput {
    pub stats: ScanStats,
    pub folders: BTreeMap<PathBuf, FolderSummary>,
    pub top_level_dirs: Vec<PathBuf>,
    pub ambiguous_videos: Vec<FileClue>,
    /// Large files sitting directly in a scanned drive root, outside any folder.
    pub loose_files: Vec<FileClue>,
    /// Every visited directory path (even small ones) for Layer 2 fingerprint inspection.
    pub all_dirs: Vec<PathBuf>,
}

/// Notable neighbor filenames/extensions that give strong context clues without opening files.
const NOTABLE_EXACT_NAMES: &[&str] = &[
    "thumbnail.png",
    "thumbnail.jpg",
    "thumbnail.jpeg",
    "thumbnail.webp",
    "script.txt",
    "script.md",
    "package.json",
    "cargo.toml",
    "pyproject.toml",
    "requirements.txt",
    "cachedir.tag",
    "releases",
    "update.exe",
    "projectversion.txt",
    "pyvenv.cfg",
];

const NOTABLE_EXTENSIONS: &[&str] = &[
    "srt", "vtt", "prproj", "drp", "aep", "veg", "fcpxml", "uproject", "sln", "csproj",
];

/// Smaller files are not checked for hard links on Windows (same limit as the dry-run script).
#[cfg(windows)]
const HARDLINK_MIN_BYTES: u64 = 65_536;

/// How many large files per folder are remembered for one-by-one review (largest first).
const MAX_LARGE_FILES_PER_FOLDER: usize = 200;

const VIDEO_EXTENSIONS: &[&str] = &["mp4", "mov", "mkv", "avi", "webm", "m4v", "mts"];

/// Walk configured roots safely and build compact hierarchical `FolderSummary` records.
pub fn scan_roots(config: &ScanConfig, guard: &SafetyGuard) -> WalkOutput {
    let start = Instant::now();
    let mut stats = ScanStats::default();
    let mut folders = BTreeMap::new();
    let mut top_level_dirs = Vec::new();
    let mut ambiguous_videos = Vec::new();
    let mut loose_files = Vec::new();
    let mut all_dirs = Vec::new();

    let mut visited_dirs: HashSet<FileIdentity> = HashSet::new();
    let mut seen_hardlinks: HashSet<FileIdentity> = HashSet::new();
    let cloud_roots = detect_cloud_sync_roots();

    for root in &config.roots {
        if !root.exists() {
            stats.skipped_errors += 1;
            continue;
        }
        if let Some(_reason) = guard.check_protected(root) {
            // Allow scanning *from* a drive root like `D:\` by iterating its safe children,
            // while still refusing system trees like `C:\Windows`.
            if is_volume_root(root) {
                if let Ok(entries) = fs::read_dir(root) {
                    for entry in entries.flatten() {
                        let child = entry.path();
                        if guard.check_protected(&child).is_some() {
                            stats.skipped_protected += 1;
                            continue;
                        }
                        if child.is_dir() {
                            if let Some(summary) = walk_dir(
                                &child,
                                0,
                                config,
                                guard,
                                &cloud_roots,
                                &mut visited_dirs,
                                &mut seen_hardlinks,
                                &mut stats,
                                &mut folders,
                                &mut ambiguous_videos,
                                &mut all_dirs,
                            ) {
                                if summary.total_size_bytes >= config.min_folder_size_bytes {
                                    top_level_dirs.push(child.clone());
                                }
                            }
                        } else if let Some(clue) =
                            loose_root_file(&child, config, &cloud_roots, &mut stats)
                        {
                            if is_ambiguous(&clue, &[]) {
                                ambiguous_videos.push(clue.clone());
                            }
                            loose_files.push(clue);
                        }
                    }
                }
            } else {
                stats.skipped_protected += 1;
            }
            continue;
        }

        if let Some(summary) = walk_dir(
            root,
            0,
            config,
            guard,
            &cloud_roots,
            &mut visited_dirs,
            &mut seen_hardlinks,
            &mut stats,
            &mut folders,
            &mut ambiguous_videos,
            &mut all_dirs,
        ) {
            if summary.total_size_bytes >= config.min_folder_size_bytes {
                top_level_dirs.push(root.clone());
            }
        }
    }

    stats.duration_ms = start.elapsed().as_millis();

    WalkOutput {
        stats,
        folders,
        top_level_dirs,
        ambiguous_videos,
        loose_files,
        all_dirs,
    }
}

/// Inspect one file that sits directly in a drive root. Counts it, and returns a clue if it is big.
fn loose_root_file(
    path: &Path,
    config: &ScanConfig,
    cloud_roots: &[PathBuf],
    stats: &mut ScanStats,
) -> Option<FileClue> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        stats.skipped_errors += 1;
        return None;
    };
    if is_cloud_placeholder(&meta) {
        stats.skipped_cloud_placeholders += 1;
        return None;
    }
    if is_unsafe_reparse_or_symlink(path, &meta) {
        stats.skipped_reparse_or_symlink += 1;
        return None;
    }
    if !meta.is_file() {
        return None;
    }
    stats.files_scanned += 1;
    stats.total_bytes_seen = stats.total_bytes_seen.saturating_add(meta.len());
    (meta.len() >= config.min_large_file_bytes).then(|| {
        let synced = cloud_roots.iter().any(|r| path.starts_with(r));
        large_file_clue(path, meta.len(), effective_touch_time(&meta), synced)
    })
}

/// Describe one large file, reading only container headers for videos (Tier 1).
fn large_file_clue(
    path: &Path,
    size_bytes: u64,
    last_touched: Option<DateTime<Utc>>,
    is_cloud_synced: bool,
) -> FileClue {
    let extension = extension_key(path);
    let mut clue = FileClue {
        path: path.to_path_buf(),
        name: path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
        size_bytes,
        last_touched,
        is_cloud_synced,
        video_encoder: None,
        video_camera_maker: None,
        video_duration_secs: None,
        video_dimensions: None,
        extension,
    };
    if VIDEO_EXTENSIONS.contains(&clue.extension.as_str()) {
        if let Ok(vmeta) = video::probe_container_metadata(path) {
            clue.video_encoder = vmeta.encoder;
            clue.video_camera_maker = vmeta.camera_maker;
            clue.video_duration_secs = vmeta.duration_secs;
            clue.video_dimensions = vmeta.dimensions;
        }
    }
    clue
}

/// Videos that neither metadata nor neighbors can explain (e.g. `C0014.MP4`) are offered for the
/// optional Tier 2 contact sheet.
fn is_ambiguous(clue: &FileClue, neighbor_clues: &[String]) -> bool {
    VIDEO_EXTENSIONS.contains(&clue.extension.as_str())
        && clue.video_encoder.is_none()
        && video::looks_like_ambiguous_video(clue, neighbor_clues)
}

fn extension_key(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_else(|| "none".to_string())
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    dir: &Path,
    depth: usize,
    config: &ScanConfig,
    guard: &SafetyGuard,
    cloud_roots: &[PathBuf],
    visited_dirs: &mut HashSet<FileIdentity>,
    seen_hardlinks: &mut HashSet<FileIdentity>,
    stats: &mut ScanStats,
    folders: &mut BTreeMap<PathBuf, FolderSummary>,
    ambiguous_videos: &mut Vec<FileClue>,
    all_dirs: &mut Vec<PathBuf>,
) -> Option<FolderSummary> {
    if depth > config.max_depth || config.progress.is_stopped() {
        return None;
    }

    if guard.check_protected(dir).is_some() {
        stats.skipped_protected += 1;
        return None;
    }

    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(_) => {
            stats.skipped_errors += 1;
            return None;
        }
    };

    if is_cloud_placeholder(&meta) {
        stats.skipped_cloud_placeholders += 1;
        return None;
    }

    if is_unsafe_reparse_or_symlink(dir, &meta) {
        stats.skipped_reparse_or_symlink += 1;
        return None;
    }

    if !meta.is_dir() {
        return None;
    }

    if let Some(id) = get_file_identity(dir, &meta) {
        if !visited_dirs.insert(id) {
            stats.skipped_reparse_or_symlink += 1;
            return None;
        }
    }

    stats.dirs_scanned += 1;
    all_dirs.push(dir.to_path_buf());

    let mut total_size: u64 = 0;
    let mut direct_size: u64 = 0;
    let mut file_count: u64 = 0;
    let mut subdir_count: u64 = 0;
    let mut extension_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut extension_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut neighbor_clues: Vec<String> = Vec::new();
    let mut top_files: Vec<FileClue> = Vec::new();
    let mut child_dirs: Vec<PathBuf> = Vec::new();
    let mut newest_touch: Option<DateTime<Utc>> = effective_touch_time(&meta);
    let is_cloud_synced = cloud_roots.iter().any(|r| dir.starts_with(r));
    let mut contains_precious_vault = false;

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            stats.skipped_errors += 1;
            return None;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                stats.skipped_errors += 1;
                continue;
            }
        };

        let path = entry.path();
        if guard.check_protected(&path).is_some() {
            stats.skipped_protected += 1;
            continue;
        }

        let child_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                stats.skipped_errors += 1;
                continue;
            }
        };

        // Check cloud placeholder attributes BEFORE ever reading file data!
        if is_cloud_placeholder(&child_meta) {
            stats.skipped_cloud_placeholders += 1;
            continue;
        }

        if is_unsafe_reparse_or_symlink(&path, &child_meta) {
            stats.skipped_reparse_or_symlink += 1;
            continue;
        }

        if child_meta.is_dir() {
            subdir_count += 1;
            if let Some(child_summary) = walk_dir(
                &path,
                depth + 1,
                config,
                guard,
                cloud_roots,
                visited_dirs,
                seen_hardlinks,
                stats,
                folders,
                ambiguous_videos,
                all_dirs,
            ) {
                total_size = total_size.saturating_add(child_summary.total_size_bytes);
                file_count = file_count.saturating_add(child_summary.file_count);
                for (ext, count) in &child_summary.extension_counts {
                    *extension_counts.entry(ext.clone()).or_insert(0) += count;
                }
                for (ext, bytes) in &child_summary.extension_bytes {
                    *extension_bytes.entry(ext.clone()).or_insert(0) += bytes;
                }
                newest_touch = max_opt_time(newest_touch, child_summary.last_touched);
                if child_summary.total_size_bytes >= config.min_folder_size_bytes {
                    child_dirs.push(path);
                }
            }
        } else if child_meta.is_file() {
            // Hard-link deduplication: don't double-count files linked in multiple places.
            let mut counted_size = child_meta.len();
            if is_multi_linked(&child_meta) {
                if let Some(fid) = get_file_identity(&path, &child_meta) {
                    if !seen_hardlinks.insert(fid) {
                        stats.deduplicated_hardlinks += 1;
                        counted_size = 0;
                    }
                }
            }

            stats.files_scanned += 1;
            stats.total_bytes_seen = stats.total_bytes_seen.saturating_add(counted_size);
            config.progress.add_file(counted_size);
            direct_size = direct_size.saturating_add(counted_size);
            total_size = total_size.saturating_add(counted_size);
            file_count += 1;

            let touched = effective_touch_time(&child_meta);
            newest_touch = max_opt_time(newest_touch, touched);

            let fname = entry.file_name().to_string_lossy().to_string();
            let fname_lower = fname.to_lowercase();
            let ext = extension_key(&path);

            if guard.is_precious_vault_ext(&ext) {
                contains_precious_vault = true;
            }

            *extension_counts.entry(ext.clone()).or_insert(0) += 1;
            *extension_bytes.entry(ext.clone()).or_insert(0) += counted_size;

            // Collect free neighbor clues (never reading file contents here).
            let is_thumb_clue = fname_lower.contains("thumbnail")
                || fname_lower.starts_with("thumb_")
                || fname_lower.starts_with("thumb-")
                || fname_lower == "thumbs.db";
            if neighbor_clues.len() < 12
                && (NOTABLE_EXACT_NAMES.contains(&fname_lower.as_str())
                    || NOTABLE_EXTENSIONS.contains(&ext.as_str())
                    || fname_lower.starts_with("img_")
                    || fname_lower.starts_with("vid_")
                    || fname_lower.starts_with("dsc_")
                    || is_thumb_clue)
            {
                neighbor_clues.push(fname.clone());
            }

            // Track large individual files + Tier 1 metadata probe for big videos.
            if counted_size >= config.min_large_file_bytes {
                top_files.push(large_file_clue(
                    &path,
                    counted_size,
                    touched,
                    is_cloud_synced,
                ));
            }
        }
    }

    // Judge ambiguity only now that every neighbor is known, so it does not depend on listing order.
    ambiguous_videos.extend(
        top_files
            .iter()
            .filter(|clue| is_ambiguous(clue, &neighbor_clues))
            .cloned(),
    );

    top_files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    top_files.truncate(MAX_LARGE_FILES_PER_FOLDER);

    let summary = FolderSummary {
        path: dir.to_path_buf(),
        anonymized_path: guard.anonymize_path(dir),
        total_size_bytes: total_size,
        direct_size_bytes: direct_size,
        file_count,
        subdir_count,
        depth,
        extension_counts,
        extension_bytes,
        neighbor_clues,
        top_files,
        last_touched: newest_touch,
        is_cloud_synced,
        contains_precious_vault,
        child_dirs,
    };

    if summary.total_size_bytes >= config.min_folder_size_bytes {
        folders.insert(dir.to_path_buf(), summary.clone());
    }

    Some(summary)
}

/// Size, file count and newest touch time of one file or a whole folder.
///
/// Counts the same way as the main scan: a file with several hard links is counted once, and
/// cloud-only placeholders are ignored because they take no space on this PC.
pub fn measure_tree(path: &Path) -> (u64, u64, Option<DateTime<Utc>>) {
    let mut total = 0u64;
    let mut count = 0u64;
    let mut newest = None;
    let mut seen_hardlinks: HashSet<FileIdentity> = HashSet::new();

    for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_cloud_placeholder(&meta) {
            continue;
        }
        count += 1;
        newest = max_opt_time(newest, effective_touch_time(&meta));
        let already_counted = is_multi_linked(&meta)
            && get_file_identity(entry.path(), &meta).is_some_and(|id| !seen_hardlinks.insert(id));
        if !already_counted {
            total = total.saturating_add(meta.len());
        }
    }

    (total, count, newest)
}

/// Computes effective last-touched timestamp as `max(modified, created)` instead of unreliable `atime`.
pub fn effective_touch_time(meta: &Metadata) -> Option<DateTime<Utc>> {
    let mtime = meta.modified().ok().map(system_time_to_utc);
    let ctime = meta.created().ok().map(system_time_to_utc);
    max_opt_time(mtime, ctime)
}

fn system_time_to_utc(st: SystemTime) -> DateTime<Utc> {
    DateTime::<Utc>::from(st)
}

fn max_opt_time(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Returns true if a file is an unhydrated cloud placeholder (OneDrive Files On-Demand, iCloud, etc.).
/// Uses directory entry metadata ONLY — never calls `open()`.
pub fn is_cloud_placeholder(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        is_cloud_placeholder_attrs(attrs)
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Pure bitmask helper exposed for cross-platform unit tests.
pub fn is_cloud_placeholder_attrs(attrs: u32) -> bool {
    const CLOUD_MASK: u32 =
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE;
    (attrs & CLOUD_MASK) != 0
}

/// Pure reparse-tag helper exposed for cross-platform unit tests.
pub fn is_blocked_reparse_tag(tag: u32) -> bool {
    matches!(
        tag,
        IO_REPARSE_TAG_MOUNT_POINT | IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_APPEXECLINK
    )
}

/// Checks if a path is a symlink, NTFS junction/mount point, or Windows AppExecLink.
fn is_unsafe_reparse_or_symlink(path: &Path, meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            if let Some(tag) = read_windows_reparse_tag(path) {
                if is_blocked_reparse_tag(tag) {
                    return true;
                }
            } else {
                // Fail closed if reparse tag cannot be read.
                return true;
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = path;
    }

    false
}

#[cfg(windows)]
fn read_windows_reparse_tag(path: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut data: WIN32_FIND_DATAW = std::mem::zeroed();
        let handle = FindFirstFileW(wide.as_ptr(), &mut data);
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        FindClose(handle);
        Some(data.dwReserved0)
    }
}

fn is_multi_linked(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink() > 1
    }
    #[cfg(windows)]
    {
        // Windows tells this only after opening the file, and doing that for every tiny file makes a
        // scan several times slower without changing the totals.
        meta.len() >= HARDLINK_MIN_BYTES
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        false
    }
}

fn get_file_identity(path: &Path, meta: &Metadata) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        Some(FileIdentity {
            volume_or_dev: meta.dev(),
            file_index: meta.ino() as u128,
        })
    }
    #[cfg(windows)]
    {
        let _ = meta;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            // Access = 0 (metadata-only query, does not trigger cloud recall or data reads).
            let handle = CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            let ok = GetFileInformationByHandle(handle, &mut info);
            CloseHandle(handle);
            if ok == 0 {
                return None;
            }
            let idx = ((info.nFileIndexHigh as u128) << 32) | (info.nFileIndexLow as u128);
            Some(FileIdentity {
                volume_or_dev: info.dwVolumeSerialNumber as u64,
                file_index: idx,
            })
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
        None
    }
}

pub(crate) fn detect_cloud_sync_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                roots.push(PathBuf::from(val));
            }
        }
    }
    if let Some(home) = dirs::home_dir() {
        for sub in ["OneDrive", "Dropbox", "iCloudDrive", "My Drive", "Google Drive"] {
            let p = home.join(sub);
            if p.exists() {
                roots.push(p);
            }
        }
    }
    roots
}

fn is_volume_root(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    s == "/"
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

/// Folders up to 4 levels deep in AppData, where unknown apps keep their caches. Bounded, so it takes
/// seconds: the nearest folders come first (same limits as the dry-run script).
pub fn appdata_dirs(roots: &[PathBuf], guard: &SafetyGuard) -> Vec<PathBuf> {
    const MAX_DIRS: usize = 3500;
    const MAX_DEPTH: usize = 4;
    let mut found = Vec::new();
    let mut queue: VecDeque<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = queue.pop_front() {
        if found.len() >= MAX_DIRS {
            break;
        }
        if depth < MAX_DEPTH {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.is_dir()
                    && !is_unsafe_reparse_or_symlink(&path, &meta)
                    && guard.check_protected(&path).is_none()
                    && !guard.is_private_app_folder(&entry.file_name())
                {
                    queue.push_back((path, depth + 1));
                }
            }
        }
        if depth > 0 {
            found.push(dir);
        }
    }
    found
}

/// Read what the user typed as the scan target: one or several folders separated by `;`.
/// A folder inside another one on the list is left out, so nothing is scanned twice.
pub fn parse_roots(text: &str) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for part in text.split(';') {
        let part = part.trim().trim_matches('"').trim();
        if part.is_empty() {
            continue;
        }
        // `D:` alone means "the current folder on D:", which is never what people want.
        let path = match part.as_bytes() {
            [letter, b':'] if letter.is_ascii_alphabetic() => PathBuf::from(format!("{part}\\")),
            _ => PathBuf::from(part),
        };
        if !roots.iter().any(|r| is_at_or_below_path(&path, r)) {
            roots.retain(|r| !is_at_or_below_path(r, &path));
            roots.push(path);
        }
    }
    roots
}

/// The real disks of this PC with their free space. Cloud drives such as Google Drive are left out.
/// Empty on macOS and Linux, where people pick a folder instead.
pub fn list_drives() -> Vec<(PathBuf, u64)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
        };
        const DRIVE_FIXED: u32 = 3;
        let present = unsafe { GetLogicalDrives() };
        (0u8..26)
            .filter(|n| present & (1 << n) != 0)
            .filter_map(|n| {
                let root = format!("{}:\\", char::from(b'A' + n));
                let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
                if unsafe { GetDriveTypeW(wide.as_ptr()) } != DRIVE_FIXED {
                    return None;
                }
                let path = PathBuf::from(root);
                if crate::safety::is_cloud_drive(&path) {
                    return None;
                }
                let mut free = 0u64;
                let ok = unsafe {
                    GetDiskFreeSpaceExW(
                        wide.as_ptr(),
                        &mut free,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                (ok != 0).then_some((path, free))
            })
            .collect()
    }
    #[cfg(not(windows))]
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_scan_targets_are_split_and_nested_ones_dropped() {
        let p = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(parse_roots(" /a/b ; \"/c d\" ;; "), p(&["/a/b", "/c d"]));
        assert_eq!(parse_roots("/a/b/x;/a/b;/a/b/y"), p(&["/a/b"]));
        assert_eq!(parse_roots("D:"), p(&["D:\\"]));
        assert!(parse_roots(" ; ").is_empty());
    }
    use tempfile::tempdir;

    #[test]
    fn cloud_placeholder_bitmasks_work() {
        assert!(is_cloud_placeholder_attrs(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS));
        assert!(is_cloud_placeholder_attrs(FILE_ATTRIBUTE_RECALL_ON_OPEN));
        assert!(is_cloud_placeholder_attrs(FILE_ATTRIBUTE_OFFLINE));
        assert!(!is_cloud_placeholder_attrs(0x0000_0020)); // FILE_ATTRIBUTE_ARCHIVE only
    }

    #[test]
    fn blocked_reparse_tags_work() {
        assert!(is_blocked_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(is_blocked_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(is_blocked_reparse_tag(IO_REPARSE_TAG_APPEXECLINK));
        assert!(!is_blocked_reparse_tag(0x9000_001A)); // Cloud placeholder tag (handled separately)
    }

    #[test]
    fn scanner_skips_symlinks_and_deduplicates_hardlinks() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("project");
        fs::create_dir_all(&data_dir).unwrap();

        let file_a = data_dir.join("big.bin");
        fs::write(&file_a, vec![0u8; 131_072]).unwrap();

        // Create a hardlink to the same file
        let file_b = data_dir.join("big_hardlink.bin");
        fs::hard_link(&file_a, &file_b).unwrap();

        // Create a symlink loop back to parent
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), data_dir.join("loop_link")).unwrap();

        let cfg = ScanConfig {
            roots: vec![data_dir.clone()],
            min_folder_size_bytes: 1024,
            min_large_file_bytes: 1024,
            ..Default::default()
        };
        let guard = SafetyGuard::default();
        let out = scan_roots(&cfg, &guard);

        assert_eq!(out.stats.deduplicated_hardlinks, 1);
        #[cfg(unix)]
        assert!(out.stats.skipped_reparse_or_symlink >= 1);
        let summary = out.folders.get(&data_dir).expect("folder summary created");
        // Hardlink must NOT be double-counted!
        assert_eq!(summary.total_size_bytes, 131_072);
    }
}
