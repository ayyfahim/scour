//! Layer 5: Leftovers that carry no cache signature, plus big things Scour sees but holds back.
//!
//! Offered, never pre-selected: replaced app versions, updater downloads, used installers, backup
//! copies next to the original, rejected files, archives that were already unpacked, and working
//! folders of finished video projects. Each one needs proof on disk, never just a name.

use crate::safety::{comparable_path, running_programs, ProtectionReason, RunningProgram, SafetyGuard};
use crate::scanner::{effective_touch_time, is_cloud_placeholder, measure_tree, VIDEO_EXTENSIONS};
use crate::types::{
    keep_going, CleanupCandidate, Confidence, DetectionLayer, FolderSummary, HeldBack, ScanProgress,
};
use chrono::{DateTime, Utc};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

pub(crate) const WHY_IN_USE: &str = "The app that owns it is open. Close it and scan again.";
pub(crate) const WHY_PROTECTED: &str =
    "Something inside is protected, such as a database, a login, a key or a virtual disk.";

/// Several versions of these are kept side by side on purpose.
const TOOLCHAIN_NAMES: &[&str] = &[
    "python", "cpython", "node", "nodejs", "nvm", "fnm", "volta", "jdk", "jre", "java", "dotnet",
    "sdk", "go", "ruby", "rust", "rustup", "php", "deno", "bun", "uv", "pyenv", "conda", "mise",
    "nuget", "gradle", "maven", "npm", "pnpm", "yarn", "playwright", "ms-playwright", "extension",
    "plugin", "package", "model", "toolchain",
];

const STORE_INSTALLER_EXTS: &[&str] = &["msix", "msixbundle", "appx", "appxbundle"];
const INSTALLER_EXTS: &[&str] = &["exe", "msi", "msix", "msixbundle"];

/// Archive endings. `true` marks the ones that hold exactly one file.
const ARCHIVE_ENDINGS: &[(&str, bool)] = &[
    (".tar.gz", false),
    (".tar.xz", false),
    (".tar.zst", false),
    (".tar.bz2", false),
    (".zip", false),
    (".rar", false),
    (".7z", false),
    (".tgz", false),
    (".gz", true),
    (".xz", true),
    (".zst", true),
    (".bz2", true),
];

/// Folders video makers use for work in progress. Only looked at next to finished videos.
const WORK_FOLDER_NAMES: &[&str] = &[
    "edit", "edits", "work", "working", "qa", "render", "renders", "temp", "tmp", "scratch",
    "frames", "intermediate",
];

/// At most this much is read while comparing files byte by byte.
const MAX_COMPARE_BYTES: u64 = 8 << 30;

#[derive(Debug, Default)]
pub struct Leftovers {
    pub offered: Vec<CleanupCandidate>,
    pub held_back: Vec<HeldBack>,
}

struct Finder<'a> {
    guard: &'a SafetyGuard,
    min_bytes: u64,
    seen: HashSet<PathBuf>,
    out: Leftovers,
}

/// Look for leftovers in every scanned folder.
pub fn detect_leftovers(
    dirs: &[PathBuf],
    folders: &BTreeMap<PathBuf, FolderSummary>,
    guard: &SafetyGuard,
    min_bytes: u64,
    progress: &ScanProgress,
) -> Leftovers {
    let mut finder = Finder {
        guard,
        min_bytes,
        seen: HashSet::new(),
        out: Leftovers::default(),
    };
    let mut looked_at = HashSet::new();
    for dir in dirs {
        if progress.is_stopped() {
            break;
        }
        if looked_at.insert(dir) {
            finder.inspect(dir);
        }
    }
    for summary in folders.values() {
        if progress.is_stopped() {
            break;
        }
        finder.video_work_folders(summary, folders);
    }
    finder.out
}

impl Finder<'_> {
    fn add(
        &mut self,
        path: &Path,
        category: &str,
        confidence: Confidence,
        why: String,
        min_age_days: i64,
    ) {
        if self.guard.check_protected(path).is_some()
            || self.guard.contains_user_exclusion(path)
            || !self.seen.insert(path.to_path_buf())
        {
            return;
        }
        let (size_bytes, file_count, last_touched) = measure_tree(path);
        if size_bytes < self.min_bytes {
            return;
        }
        let too_new = min_age_days > 0
            && last_touched.is_none_or(|t| (Utc::now() - t).num_days() < min_age_days);
        let held = if is_running_from(path) {
            Some(WHY_IN_USE.to_string())
        } else if self.guard.check_appdata_guard(path).is_some()
            || self.guard.check_subtree(path, &[]).is_some()
        {
            Some(WHY_PROTECTED.to_string())
        } else if too_new {
            Some(format!(
                "Changed in the last {min_age_days} days, so it may still be needed."
            ))
        } else {
            None
        };
        if let Some(held) = held {
            self.out.held_back.push(HeldBack {
                path: path.to_path_buf(),
                size_bytes,
                file_count,
                last_touched,
                reason: format!("{why} {held}"),
            });
            return;
        }
        self.out.offered.push(CleanupCandidate {
            id: Uuid::new_v4().to_string(),
            path: path.to_path_buf(),
            size_bytes,
            file_count,
            layer: DetectionLayer::Leftover,
            confidence,
            category: category.to_string(),
            reason: why,
            last_touched,
            is_cloud_synced: false,
            video_deep_scan_eligible: false,
            default_selected: false,
        });
    }

    fn inspect(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let entries: Vec<_> = entries.flatten().collect();
        let in_appdata = after_appdata(dir).is_some();
        let in_downloads = is_in_downloads(dir);

        let only_store_installers = entries
            .iter()
            .any(|e| has_extension(&e.path(), STORE_INSTALLER_EXTS))
            && entries.iter().all(|e| {
                e.file_type().is_ok_and(|t| t.is_file())
                    // `validator` only remembers which version was downloaded
                    && (has_extension(&e.path(), STORE_INSTALLER_EXTS)
                        || e.file_name() == "validator")
            });
        if in_appdata && only_store_installers {
            self.add(
                dir,
                "installer_download",
                Confidence::RebuildableWarning,
                "Downloaded app installer that was already used. The app downloads it again if it needs it.".into(),
                2,
            );
            return;
        }

        for entry in &entries {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_cloud_placeholder(&meta) {
                continue;
            }
            let is_dir = meta.is_dir();
            if !is_dir && meta.len() < self.min_bytes {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let review = Confidence::ReviewRequired;

            if let Some(newer) = newer_version(&path) {
                let newer = newer.file_name().unwrap_or_default().to_string_lossy().to_string();
                let why = format!(
                    "Old version of an app. The newer {newer} is right next to it and stays."
                );
                self.add(&path, "old_app_version", review, why, 0);
            } else if is_updater_download(&path) {
                let why = "Setup file kept by an app's updater. The next update may download more without it.";
                self.add(&path, "updater_download", Confidence::RebuildableWarning, why.into(), 0);
            } else if is_rejected_name(&name) {
                self.add(&path, "rejected_file", review, "Its name says it was rejected.".into(), 0);
            } else if let Some(original) =
                backup_original(&name).filter(|o| dir.join(o).exists())
            {
                let why = format!("Old copy of {original}, which is still right next to it.");
                self.add(&path, "old_backup", review, why, 0);
            } else if !is_dir && is_unpacked_next_to_it(&path, &name, meta.len()) {
                let why = "This archive looks already unpacked right next to it.";
                self.add(&path, "unpacked_archive", review, why.into(), 0);
            } else if !is_dir && in_downloads && has_extension(&path, INSTALLER_EXTS) {
                let why = "Program or setup file in your Downloads. Once installed, it is usually not needed again.";
                self.add(&path, "downloaded_installer", review, why.into(), 0);
            }
        }

        if dir.join("pyvenv.cfg").is_file()
            && !self.guard.is_app_storage(dir)
            && !is_project_venv(dir)
            && !self.guard.contains_user_exclusion(dir)
        {
            let (size_bytes, file_count, last_touched) = measure_tree(dir);
            if size_bytes >= self.min_bytes {
                self.out.held_back.push(HeldBack {
                    path: dir.to_path_buf(),
                    size_bytes,
                    file_count,
                    last_touched,
                    reason: "Python environment. No list of its packages is next to it, so Scour cannot promise that it can be rebuilt.".into(),
                });
            }
        }
    }

    fn video_work_folders(
        &mut self,
        summary: &FolderSummary,
        folders: &BTreeMap<PathBuf, FolderSummary>,
    ) {
        let work: Vec<&FolderSummary> = summary
            .child_dirs
            .iter()
            .filter(|c| {
                c.file_name().is_some_and(|n| {
                    WORK_FOLDER_NAMES.contains(&n.to_string_lossy().to_lowercase().as_str())
                })
            })
            .filter_map(|c| folders.get(c))
            .collect();
        let in_work: u64 = work.iter().map(|w| video_count(w)).sum();
        let finished = video_count(summary).saturating_sub(in_work);
        if finished == 0 {
            return;
        }
        for folder in work {
            // The user's own temp folder is no video project.
            let is_temp = after_appdata(&folder.path).as_deref() == Some("local\\temp");
            if !is_temp && !self.guard.is_app_storage(&folder.path) {
                let why = format!(
                    "Looks like working files of a video project. {finished} video(s) outside this folder stay."
                );
                self.add(&folder.path, "video_work_files", Confidence::ReviewRequired, why, 0);
            }
        }
    }
}

fn video_count(folder: &FolderSummary) -> u64 {
    VIDEO_EXTENSIONS
        .iter()
        .filter_map(|e| folder.extension_counts.get(*e))
        .sum()
}

fn has_extension(path: &Path, list: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| list.contains(&e.to_lowercase().as_str()))
}

/// The part of a path below the first `AppData`, lowercase.
fn after_appdata(path: &Path) -> Option<String> {
    let text = format!("{}\\", comparable_path(path));
    let (_, rest) = text.split_once("\\appdata\\")?;
    Some(rest.trim_end_matches('\\').to_string())
}

/// `C:\Users\<name>\Downloads` or anything below it.
fn is_in_downloads(dir: &Path) -> bool {
    let text = comparable_path(dir);
    let parts: Vec<&str> = text.split('\\').collect();
    parts.len() >= 4 && parts[0].ends_with(':') && parts[1] == "users" && parts[3] == "downloads"
}

#[derive(Debug, PartialEq)]
struct VersionName {
    /// What stands before the version, with its separator: `app-` in `app-1.29.2`.
    prefix: String,
    version: Vec<u64>,
    exe: bool,
}

/// Understands `app-1.29.2`, `9.9.0.4252`, `chat-cli-3.2.0.exe` and `3.2.0-<hash>`.
fn parse_version_name(name: &str) -> Option<VersionName> {
    let lower = name.to_lowercase();
    let (stem, exe) = match lower.strip_suffix(".exe") {
        Some(stem) => (stem, true),
        None => (lower.as_str(), false),
    };
    let without_hash = stem.rsplit_once('-').filter(|(_, hash)| {
        hash.len() >= 8 && hash.chars().all(|c| c.is_ascii_hexdigit())
    });
    let read = |text: &str| {
        let start = text.rfind(['-', '_', ' ']).map_or(0, |at| at + 1);
        let (prefix, version) = text.split_at(start);
        let good_prefix = prefix.is_empty()
            || (prefix.starts_with(|c: char| c.is_ascii_lowercase())
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_. ".contains(c)));
        let parts: Vec<&str> = version.split('.').collect();
        let good_version = (3..=5).contains(&parts.len())
            && parts
                .iter()
                .all(|p| (1..=9).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
        (good_prefix && good_version).then(|| VersionName {
            prefix: prefix.to_string(),
            version: parts.iter().filter_map(|p| p.parse().ok()).collect(),
            exe,
        })
    };
    without_hash.and_then(|(rest, _)| read(rest)).or_else(|| read(stem))
}

fn compare_versions(a: &[u64], b: &[u64]) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0)))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

fn is_toolchain_name(name: &str) -> bool {
    TOOLCHAIN_NAMES.contains(&name) || name.strip_suffix('s').is_some_and(|n| TOOLCHAIN_NAMES.contains(&n))
}

/// The newest version of the same program next to this older one. Only looks inside AppData.
fn newer_version(path: &Path) -> Option<PathBuf> {
    let own = parse_version_name(path.file_name()?.to_str()?)?;
    let inside = after_appdata(path)?;
    let mut names: Vec<&str> = inside.split('\\').collect();
    names.pop();
    names.push(own.prefix.trim_end_matches(['-', '_', ' ']));
    if names.into_iter().any(is_toolchain_name) {
        return None;
    }

    let is_dir = fs::symlink_metadata(path).ok()?.is_dir();
    // A folder with `.exe` at the end of its name, or a file without it, is something else.
    if is_dir == own.exe {
        return None;
    }
    let mut best: Option<(PathBuf, Vec<u64>)> = None;
    for entry in fs::read_dir(path.parent()?).ok()?.flatten() {
        let right_kind = entry
            .file_type()
            .is_ok_and(|t| if is_dir { t.is_dir() } else { t.is_file() });
        let Some(other) = entry.file_name().to_str().and_then(parse_version_name) else {
            continue;
        };
        if !right_kind || other.prefix != own.prefix || other.exe != own.exe {
            continue;
        }
        let to_beat = best.as_ref().map_or(&own.version, |(_, v)| v);
        if compare_versions(&other.version, to_beat).is_gt() {
            best = Some((entry.path(), other.version));
        }
    }
    let (newest, _) = best?;

    if is_dir {
        // Really the same program: at least half of what is in the old folder is in the new one too.
        let mut total = 0;
        let mut shared = 0;
        for entry in fs::read_dir(path).ok()? {
            total += 1;
            shared += usize::from(newest.join(entry.ok()?.file_name()).exists());
        }
        if total == 0 || shared * 2 < total {
            return None;
        }
    }
    // A newer version that is much smaller may be only half downloaded.
    (measure_tree(&newest).0.saturating_mul(2) >= measure_tree(path).0).then_some(newest)
}

/// The `<app>-updater` folder of Electron apps: a downloaded setup file and nothing else.
fn is_updater_download(path: &Path) -> bool {
    const EXPECTED: &[&str] = &[
        "installer.exe",
        "package.7z",
        "current.blockmap",
        "update-info.json",
        "pending",
    ];
    // The folder sits right in `AppData\Local`, also when a test has an AppData inside another one.
    let text = comparable_path(path);
    let fits = text
        .rsplit_once('\\')
        .is_some_and(|(parent, name)| {
            parent.ends_with("\\appdata\\local") && name.len() > 8 && name.ends_with("-updater")
        });
    if !fits {
        return false;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    let mut seen = 0;
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        seen += 1;
        if !EXPECTED.contains(&entry.file_name().to_string_lossy().to_lowercase().as_str()) {
            return false;
        }
    }
    seen > 0
}

/// Program files are normal inside these two, so they do not block them. Everything else still does.
pub(crate) fn is_program_leftover(path: &Path) -> bool {
    is_updater_download(path) || (newer_version(path).is_some() && !is_running_from(path))
}

/// Whether a running program was started from this file or folder. Unknown counts as yes.
fn is_running_from(path: &Path) -> bool {
    let Ok(programs) = running_programs() else {
        return true;
    };
    let own = comparable_path(path);
    let below = format!("{own}\\");
    programs.iter().any(|p| match p {
        RunningProgram::Path(exe) => {
            let exe = comparable_path(exe);
            exe == own || exe.starts_with(&below)
        }
        // Some programs hide where they were started from.
        RunningProgram::NameOnly(name) => {
            path.join(name).is_file()
                || path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(name))
        }
    })
}

/// Browser logins somewhere inside. Anything unreadable counts as a yes.
pub(crate) fn holds_logins(path: &Path) -> bool {
    const LOGIN_NAMES: &[&str] = &["cookies", "cookies.sqlite", "login data", "logins.json", "key4.db"];
    path.is_dir()
        && WalkDir::new(path).min_depth(1).follow_links(false).into_iter().any(|e| match e {
            Ok(_) if !keep_going() => true,
            Ok(e) => LOGIN_NAMES.contains(&e.file_name().to_string_lossy().to_lowercase().as_str()),
            Err(_) => true,
        })
}

/// `clip.mp4.rejected-dark`
fn is_rejected_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    let Some((_, last)) = lower.rsplit_once('.') else {
        return false;
    };
    ["rejected", "discarded"].iter().any(|word| {
        last.strip_prefix(word).is_some_and(|rest| {
            rest.is_empty()
                || (rest.len() > 1
                    && rest.starts_with('-')
                    && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        })
    })
}

/// `repo` for `repo.old`, `repo.bak`, `repo.1712345678.old` and `repo.backup-20260923-213342`.
fn backup_original(name: &str) -> Option<&str> {
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-');
    let date = &name[trimmed.len()..];
    let core = if date.is_empty() {
        name
    } else if date.starts_with('-') {
        date[1..].starts_with(|c: char| c.is_ascii_digit()).then_some(trimmed)?
    } else {
        trimmed.strip_suffix(['_', '.'])?
    };
    let (base, word) = core.rsplit_once('.')?;
    if !["old", "bak", "backup"].iter().any(|w| word.eq_ignore_ascii_case(w)) {
        return None;
    }
    let base = match base.rsplit_once('.') {
        Some((rest, stamp))
            if stamp.len() >= 6 && !rest.is_empty() && stamp.bytes().all(|b| b.is_ascii_digit()) =>
        {
            rest
        }
        _ => base,
    };
    (!base.is_empty()).then_some(base)
}

fn is_unpacked_next_to_it(path: &Path, name: &str, len: u64) -> bool {
    let found = ARCHIVE_ENDINGS.iter().find_map(|(ending, single)| {
        let at = name.len().checked_sub(ending.len()).filter(|at| *at > 0)?;
        let fits = name.get(at..)?.eq_ignore_ascii_case(ending);
        fits.then(|| (&name[..at], *single))
    });
    let Some((base, single_file)) = found else {
        return false;
    };
    let twin = path.with_file_name(base);
    let Ok(meta) = fs::symlink_metadata(&twin) else {
        return false;
    };
    if single_file {
        return meta.is_file() && meta.len() >= len;
    }
    // Video and program archives hardly shrink, so the unpacked folder is about as big or bigger.
    meta.is_dir() && measure_tree(&twin).0 as f64 >= len as f64 * 0.9
}

/// The same anchors as for the rebuildable environments of Layer 2.
fn is_project_venv(dir: &Path) -> bool {
    let named = dir.file_name().is_some_and(|n| n == ".venv" || n == "venv");
    named
        && dir.parent().is_some_and(|p| {
            ["pyproject.toml", "requirements.txt", "uv.lock"]
                .iter()
                .any(|f| p.join(f).is_file())
        })
}

/// Big files with exactly the same content. Which copy a program uses is unknown, so none is offered.
pub fn find_exact_copies(
    files: &[(PathBuf, u64)],
    guard: &SafetyGuard,
    progress: &ScanProgress,
) -> Vec<HeldBack> {
    let mut budget = MAX_COMPARE_BYTES;
    let mut by_size: BTreeMap<u64, Vec<&PathBuf>> = BTreeMap::new();
    for (path, size) in files {
        if !guard.is_app_storage(path) {
            by_size.entry(*size).or_default().push(path);
        }
    }

    let mut found = Vec::new();
    for (size, paths) in by_size.into_iter().rev().filter(|(_, p)| p.len() > 1) {
        let mut alike: HashMap<Vec<u8>, Vec<&PathBuf>> = HashMap::new();
        for path in paths {
            if progress.is_stopped() {
                return found;
            }
            progress.add_check();
            if let Ok(sample) = file_sample(path, size) {
                alike.entry(sample).or_default().push(path);
            }
        }
        for mut group in alike.into_values().filter(|g| g.len() > 1) {
            // The copy deepest inside a folder most likely belongs to something, so compare with it.
            group.sort_by_key(|p| {
                let text = p.as_os_str();
                (std::cmp::Reverse(p.components().count()), text.len(), text.to_os_string())
            });
            let mut kept: Vec<&PathBuf> = Vec::new();
            for path in group {
                let mut twin = None;
                for other in &kept {
                    if progress.is_stopped() || size > budget {
                        return found;
                    }
                    budget -= size;
                    if same_content(path, other).unwrap_or(false) {
                        twin = Some(*other);
                        break;
                    }
                }
                let Some(twin) = twin else {
                    kept.push(path);
                    continue;
                };
                found.push(HeldBack {
                    path: path.clone(),
                    size_bytes: size,
                    file_count: 1,
                    last_touched: touch_of(path),
                    reason: format!(
                        "Exact copy of {}. Check which one your programs use before removing the other.",
                        twin.display()
                    ),
                });
            }
        }
    }
    found
}

fn touch_of(path: &Path) -> Option<DateTime<Utc>> {
    fs::symlink_metadata(path).ok().and_then(|m| effective_touch_time(&m))
}

fn file_sample(path: &Path, size: u64) -> std::io::Result<Vec<u8>> {
    const PART: u64 = 65_536;
    let mut file = File::open(path)?;
    let mut out = Vec::new();
    for at in [0, size / 2, size.saturating_sub(PART)] {
        file.seek(SeekFrom::Start(at))?;
        (&mut file).take(PART).read_to_end(&mut out)?;
    }
    Ok(out)
}

fn same_content(a: &Path, b: &Path) -> std::io::Result<bool> {
    const PART: u64 = 1 << 20;
    let (mut a, mut b) = (File::open(a)?, File::open(b)?);
    let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
    loop {
        if !keep_going() {
            return Ok(false);
        }
        from_a.clear();
        from_b.clear();
        (&mut a).take(PART).read_to_end(&mut from_a)?;
        (&mut b).take(PART).read_to_end(&mut from_b)?;
        if from_a != from_b {
            return Ok(false);
        }
        if from_a.is_empty() {
            return Ok(true);
        }
    }
}

/// Installed programs, only with their size: they are removed with Windows' own uninstaller.
pub fn installed_places(guard: &SafetyGuard, min_bytes: u64) -> Vec<HeldBack> {
    const PROGRAM: &str = "Installed program. Remove it in Windows Settings > Apps if you do not need it.";
    const SHARED: &str = "Data shared by installed programs. Scour never touches this Windows folder.";
    const STORE: &str = "Microsoft Store app. Remove it in Windows Settings > Apps if you do not need it.";

    let mut places: Vec<(PathBuf, &str)> = Vec::new();
    for (var, why) in [
        ("ProgramFiles", PROGRAM),
        ("ProgramFiles(x86)", PROGRAM),
        ("ProgramData", SHARED),
    ] {
        let Some(root) = std::env::var_os(var) else {
            continue;
        };
        for entry in fs::read_dir(root).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) && entry.file_name() != "WindowsApps" {
                places.push((entry.path(), why));
            }
        }
    }
    // The Store folder cannot be listed, but Windows keeps the names of this user's Store apps.
    #[cfg(windows)]
    if let Some(programs) = std::env::var_os("ProgramFiles") {
        let store = PathBuf::from(programs).join("WindowsApps");
        for name in store_package_names() {
            places.push((store.join(name), STORE));
        }
    }
    #[cfg(not(windows))]
    let _ = STORE;

    places
        .into_iter()
        .filter(|(path, _)| !guard.is_user_excluded(path) && !guard.contains_user_exclusion(path))
        .filter_map(|(path, why)| {
            let (size_bytes, file_count, last_touched) = measure_tree(&path);
            (size_bytes >= min_bytes).then(|| HeldBack {
                path,
                size_bytes,
                file_count,
                last_touched,
                reason: why.to_string(),
            })
        })
        .collect()
}

#[cfg(windows)]
fn store_package_names() -> Vec<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };
    let key: Vec<u16> = "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut names = Vec::new();
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return names;
        }
        for index in 0u32.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let result = RegEnumKeyExW(
                hkey,
                index,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if result != 0 {
                break;
            }
            names.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        RegCloseKey(hkey);
    }
    names
}

/// Why a path cannot be offered although a rule knows it, if anything speaks against it.
pub(crate) fn protected_contents(guard: &SafetyGuard, path: &Path) -> Option<ProtectionReason> {
    guard
        .check_appdata_guard(path)
        .or_else(|| guard.check_subtree(path, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_names_are_understood() {
        let read = |n: &str| parse_version_name(n).map(|v| (v.prefix, v.version, v.exe));
        assert_eq!(read("app-1.29.2"), Some(("app-".into(), vec![1, 29, 2], false)));
        assert_eq!(read("9.9.0.4252"), Some((String::new(), vec![9, 9, 0, 4252], false)));
        assert_eq!(read("chat-cli-3.2.0.exe"), Some(("chat-cli-".into(), vec![3, 2, 0], true)));
        assert_eq!(read("3.2.0-0a1b2c3d4e"), Some((String::new(), vec![3, 2, 0], false)));
        for other in ["1.2", "2024-01-05", "app", "v", "app-1.2.x", "1.2.3.4.5.6"] {
            assert_eq!(read(other), None, "{other}");
        }
        // Numbers, not letters: 10 is newer than 9.
        assert!(compare_versions(&[1, 2, 10], &[1, 2, 9]).is_gt());
        assert!(compare_versions(&[1, 2], &[1, 2, 0]).is_eq());
    }

    #[test]
    fn backup_and_rejected_names() {
        assert_eq!(backup_original("repo.old"), Some("repo"));
        assert_eq!(backup_original("agy.exe.1712345678.old"), Some("agy.exe"));
        assert_eq!(backup_original("cua_node.backup-20260923-213342"), Some("cua_node"));
        assert_eq!(backup_original("data.bak_2"), Some("data"));
        for other in ["old", ".old", "threshold", "notes-2024", "backup"] {
            assert_eq!(backup_original(other), None, "{other}");
        }
        assert!(is_rejected_name("clip.mp4.rejected-dark"));
        assert!(is_rejected_name("clip.discarded"));
        assert!(!is_rejected_name("rejected"));
        assert!(!is_rejected_name("letter.rejectedness"));
    }

    #[test]
    fn downloads_folder_is_only_the_real_one() {
        assert!(is_in_downloads(Path::new(r"C:\Users\Me\Downloads")));
        assert!(is_in_downloads(Path::new(r"C:\Users\Me\Downloads\Programs")));
        assert!(!is_in_downloads(Path::new(r"D:\Downloads")));
        assert!(!is_in_downloads(Path::new(r"C:\Users\Me\Projects\Downloads")));
    }
}
