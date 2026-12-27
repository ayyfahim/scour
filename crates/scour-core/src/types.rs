use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Which detection layer discovered a cleanup candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionLayer {
    /// Layer 1: Deterministic community TOML cache definitions.
    KnownRule,
    /// Layer 2: Byte-verified structural cache fingerprints (Chromium, MDMP, Squirrel, CACHEDIR.TAG, dev anchors).
    StructuralFingerprint,
    /// Layer 4: Uninstalled/orphaned AppData directory candidate.
    OrphanAppData,
    /// Layer 5: Replaced app versions, used downloads, copies and working files. Always for review.
    Leftover,
    /// Hierarchical AI folder/file triage guided by the user's Rulebook.
    AiRulebook,
    /// Tier 1/2 video metadata or visual contact-sheet AI triage.
    AiVideoVisual,
}

impl DetectionLayer {
    pub fn label(&self) -> &'static str {
        match self {
            Self::KnownRule => "Known Rule",
            Self::StructuralFingerprint => "Cache Fingerprint",
            Self::OrphanAppData => "Orphaned AppData",
            Self::Leftover => "Leftovers",
            Self::AiRulebook => "AI Rulebook",
            Self::AiVideoVisual => "AI Visual Video",
        }
    }
}

/// Confidence tier shown in preview UI. High-confidence items may be pre-checked only when
/// deterministic & safe; AI suggestions always require explicit review and never auto-delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Deterministic, byte-verified or known-safe cache.
    HighSafe,
    /// Strong rulebook/metadata match, still shown for user confirmation.
    HighAi,
    /// Ambiguous or potentially valuable — user must inspect before selecting.
    ReviewRequired,
    /// Rebuildable cache with side effects (e.g., GPU shader recompile stutter or Unity re-import).
    RebuildableWarning,
}

impl Confidence {
    pub fn label(&self) -> &'static str {
        match self {
            Self::HighSafe => "High Confidence (Safe)",
            Self::HighAi => "High Confidence (AI Match)",
            Self::ReviewRequired => "Not Sure (Review)",
            Self::RebuildableWarning => "Rebuildable (May Recompile)",
        }
    }
}

/// A single cleanup recommendation surfaced to the user (dry-run preview).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupCandidate {
    pub id: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub layer: DetectionLayer,
    pub confidence: Confidence,
    pub category: String,
    pub reason: String,
    pub last_touched: Option<DateTime<Utc>>,
    /// True if the target lives inside a cloud-synced folder (OneDrive/Dropbox/iCloud)
    /// where deletion also deletes the cloud copy.
    pub is_cloud_synced: bool,
    /// True if a video file is ambiguous after Tier 1 and eligible for Tier 2 visual inspection.
    pub video_deep_scan_eligible: bool,
    /// Whether this item is checked by default in preview UI.
    pub default_selected: bool,
}

/// Something big that Scour found but does not offer, with the reason in plain words. It has no
/// checkbox, because nothing in this list may be moved by Scour.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeldBack {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub last_touched: Option<DateTime<Utc>>,
    pub reason: String,
}

/// Compact summary of one directory sent to Layer 2 and the hierarchical AI loop.
/// Replaces listing hundreds of individual DLLs or cache shards with a single cheap line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderSummary {
    pub path: PathBuf,
    /// Anonymized path safe to send to external BYOK AI APIs (username masked to `%USER%`).
    pub anonymized_path: String,
    pub total_size_bytes: u64,
    pub direct_size_bytes: u64,
    pub file_count: u64,
    pub subdir_count: u64,
    pub depth: usize,
    /// Extension histogram for everything inside, subfolders included: extension (lowercase,
    /// without dot) -> file count.
    pub extension_counts: BTreeMap<String, u64>,
    /// Extension total byte breakdown for top extensions.
    pub extension_bytes: BTreeMap<String, u64>,
    /// Notable neighbor file names (thumbnails, scripts, captions, project anchors, etc.).
    pub neighbor_clues: Vec<String>,
    /// Largest direct files inside this folder, looked at one by one after GO_DEEPER.
    pub top_files: Vec<FileClue>,
    /// Effective last-touched timestamp: `max(modified, created)`.
    pub last_touched: Option<DateTime<Utc>>,
    /// Whether any file inside is cloud-synced locally (OneDrive).
    pub is_cloud_synced: bool,
    /// True if this folder directly contains a virtual machine disk (`.vhdx`/`.vmdk`) or
    /// encrypted vault (`.hc`/`.kdbx`), preventing AI/Layer 2 cleanup suggestions.
    #[serde(default)]
    pub contains_precious_vault: bool,
    /// Immediate child directories (paths) for hierarchical GO_DEEPER traversal.
    pub child_dirs: Vec<PathBuf>,
}

impl FolderSummary {
    /// Produces the compact 1-line summary string sent to the AI decision model:
    /// `D:\Software\Photoshop_Portable — 3.20 GB — 640 files (mostly .dll, .exe, .pak) — untouched 120d`
    pub fn to_prompt_line(&self, now: DateTime<Utc>) -> String {
        let mut exts: Vec<(&String, &u64)> = self.extension_counts.iter().collect();
        exts.sort_by(|a, b| b.1.cmp(a.1));
        let ext_summary = if exts.is_empty() {
            "no files".to_string()
        } else {
            exts.into_iter()
                .take(4)
                .map(|(ext, count)| format!(".{}({})", ext, count))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let age = self
            .last_touched
            .map(|dt| {
                let days = (now - dt).num_days().max(0);
                format!("untouched {}d", days)
            })
            .unwrap_or_else(|| "age unknown".to_string());

        let clues = if self.neighbor_clues.is_empty() {
            String::new()
        } else {
            format!(
                " | clues: {}",
                self.neighbor_clues
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };

        let largest = if self.top_files.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = self
                .top_files
                .iter()
                .take(3)
                .map(|f| {
                    let mut tag = String::new();
                    if let Some(ref enc) = f.video_encoder {
                        tag.push_str(&format!(" enc={}", enc));
                    }
                    if let Some(ref cam) = f.video_camera_maker {
                        tag.push_str(&format!(" cam={}", cam));
                    }
                    format!("{} ({}{})", f.name, format_bytes(f.size_bytes), tag)
                })
                .collect();
            format!(" | largest: {}", items.join(", "))
        };

        let cloud_tag = if self.is_cloud_synced {
            " [CLOUD_SYNCED]"
        } else {
            ""
        };

        let vault_tag = if self.contains_precious_vault {
            " [PROTECTED_VAULT_OR_VM]"
        } else {
            ""
        };

        format!(
            "{} — {} — {} files, {} subdirs ({}) — {}{}{}{}{}",
            self.anonymized_path,
            format_bytes(self.total_size_bytes),
            self.file_count,
            self.subdir_count,
            ext_summary,
            age,
            clues,
            largest,
            cloud_tag,
            vault_tag
        )
    }
}

/// Metadata clue for an individual large file (e.g. a 1.4 GB `.mp4` or `.iso`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileClue {
    pub path: PathBuf,
    pub name: String,
    pub extension: String,
    pub size_bytes: u64,
    pub last_touched: Option<DateTime<Utc>>,
    pub is_cloud_synced: bool,
    /// Optional Tier 1 video container clues (encoder tag, camera maker, dimensions).
    pub video_encoder: Option<String>,
    pub video_camera_maker: Option<String>,
    #[serde(default)]
    pub video_duration_secs: Option<f64>,
    /// Width and height as shown on screen.
    #[serde(default)]
    pub video_dimensions: Option<(u32, u32)>,
}

impl FileClue {
    /// Length and picture size, such as `12m05s 1920x1080`, or empty when unknown.
    pub fn video_shape(&self) -> String {
        let length = self.video_duration_secs.filter(|s| *s >= 0.5).map(|secs| {
            let secs = secs.round() as u64;
            format!("{}m{:02}s", secs / 60, secs % 60)
        });
        let size = self.video_dimensions.map(|(w, h)| format!("{w}x{h}"));
        [length, size].into_iter().flatten().collect::<Vec<_>>().join(" ")
    }

    /// Compact 1-line summary for a single large file, in the same shape as a folder line:
    /// `D:\Videos\ep12_final.mp4 — [FILE] 3.10 GB — untouched 90d | enc=FFmpeg / Lavf`
    pub fn to_prompt_line(
        &self,
        anonymized_path: &str,
        neighbor_clues: &[String],
        now: DateTime<Utc>,
    ) -> String {
        let mut line = format!(
            "{} — [FILE] {} — {}",
            anonymized_path,
            format_bytes(self.size_bytes),
            age_phrase(self.last_touched, now)
        );
        if let Some(ref enc) = self.video_encoder {
            line.push_str(&format!(" | enc={enc}"));
        }
        if let Some(ref cam) = self.video_camera_maker {
            line.push_str(&format!(" | cam={cam}"));
        }
        let shape = self.video_shape();
        if !shape.is_empty() {
            line.push_str(&format!(" | video={shape}"));
        }
        let clues = clue_list(neighbor_clues, &self.name);
        if !clues.is_empty() {
            line.push_str(&format!(" | clues: {clues}"));
        }
        if self.is_cloud_synced {
            line.push_str(" [CLOUD_SYNCED]");
        }
        line
    }

    /// Plain-English facts shown to the user next to an AI suggestion.
    pub fn plain_facts(&self, neighbor_clues: &[String], now: DateTime<Utc>) -> String {
        let mut facts = vec![
            format_bytes(self.size_bytes),
            age_phrase(self.last_touched, now),
        ];
        if let Some(ref enc) = self.video_encoder {
            facts.push(format!("exported with {enc}"));
        }
        if let Some(ref cam) = self.video_camera_maker {
            facts.push(format!("filmed on {cam}"));
        }
        let shape = self.video_shape();
        if !shape.is_empty() {
            facts.push(format!("video {shape}"));
        }
        let clues = clue_list(neighbor_clues, &self.name);
        if !clues.is_empty() {
            facts.push(format!("next to {clues}"));
        }
        facts.join(", ")
    }
}

impl FolderSummary {
    /// Plain-English facts shown to the user next to an AI suggestion.
    pub fn plain_facts(&self, now: DateTime<Utc>) -> String {
        let mut exts: Vec<(&String, &u64)> = self.extension_counts.iter().collect();
        exts.sort_by(|a, b| b.1.cmp(a.1));
        let mut files = format!("{} files", self.file_count);
        if !exts.is_empty() {
            let main: Vec<String> = exts
                .iter()
                .take(2)
                .map(|(ext, _)| format!(".{ext}"))
                .collect();
            files.push_str(&format!(" (mostly {})", main.join(", ")));
        }
        let mut facts = vec![
            format_bytes(self.total_size_bytes),
            files,
            age_phrase(self.last_touched, now),
        ];
        let clues = clue_list(&self.neighbor_clues, "");
        if !clues.is_empty() {
            facts.push(format!("contains {clues}"));
        }
        facts.join(", ")
    }
}

fn age_phrase(last_touched: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    last_touched
        .map(|dt| format!("untouched {}d", (now - dt).num_days().max(0)))
        .unwrap_or_else(|| "age unknown".to_string())
}

fn clue_list(clues: &[String], own_name: &str) -> String {
    clues
        .iter()
        .filter(|c| c.as_str() != own_name)
        .take(4)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ")
}

/// Live numbers of a running scan, and the switch that stops it.
#[derive(Debug, Default)]
pub struct ScanProgress {
    step: Mutex<&'static str>,
    checks: AtomicU64,
    stopped: AtomicBool,
}

impl ScanProgress {
    pub(crate) fn start_step(&self, name: &'static str) {
        *self.step.lock().unwrap_or_else(PoisonError::into_inner) = name;
    }

    /// What the scan is looking at now, such as `known app caches`. Empty before it starts.
    pub fn step(&self) -> &'static str {
        *self.step.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add_check(&self) {
        self.checks.fetch_add(1, Ordering::Relaxed);
    }

    /// How many times the scan looked at something. Several steps can look at the same file, so this
    /// shows that the scan is moving, not how many files there are.
    pub fn checks(&self) -> u64 {
        self.checks.load(Ordering::Relaxed)
    }

    /// Ask the scan to stop. It then ends with an error instead of a half-finished report.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }
}

thread_local! {
    /// The scan running on this thread. Folders are measured and checked deep inside every layer, and
    /// this lets all of them show progress and stop.
    static CURRENT_SCAN: RefCell<Option<Arc<ScanProgress>>> = const { RefCell::new(None) };
}

/// Ends the watching when dropped, so checks outside a scan never see an old "stop".
#[must_use]
pub(crate) struct WatchedScan;

impl Drop for WatchedScan {
    fn drop(&mut self) {
        CURRENT_SCAN.set(None);
    }
}

pub(crate) fn watch_scan(progress: &Arc<ScanProgress>) -> WatchedScan {
    CURRENT_SCAN.set(Some(progress.clone()));
    WatchedScan
}

/// Count one more check. Returns false once the scan on this thread was asked to stop: a safety check
/// must then answer "protected", because it did not see everything.
pub(crate) fn keep_going() -> bool {
    CURRENT_SCAN.with_borrow(|scan| {
        scan.as_ref().is_none_or(|progress| {
            progress.add_check();
            !progress.is_stopped()
        })
    })
}

/// Configuration for a local filesystem scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    /// Root directories to scan (e.g. `D:\`, `C:\Users\<me>\Downloads`).
    pub roots: Vec<PathBuf>,
    /// Ignore folders smaller than this threshold when generating AI summaries (default: 50 MB).
    pub min_folder_size_bytes: u64,
    /// Threshold for tracking top individual large files (default: 50 MB).
    pub min_large_file_bytes: u64,
    /// Maximum recursion depth for scanning (default: 16).
    pub max_depth: usize,
    /// User-configured privacy exclusions ("never scan or send to AI").
    pub excluded_paths: Vec<PathBuf>,
    /// Skip folders smaller than `min_folder_size_bytes` for Layer 2 fingerprints too?
    /// Default false so small crash dumps / caches are still visible if requested, controlled by `min_candidate_bytes`.
    pub min_candidate_bytes: u64,
    /// Minimum days untouched for dev/project build artifacts (`node_modules`, `target`, etc.).
    pub dev_artifact_min_age_days: i64,
    /// Shared with whoever started the scan, to show progress or stop it.
    #[serde(skip)]
    pub progress: Arc<ScanProgress>,
}

impl ScanConfig {
    /// One limit for "too small to bother the AI with", for folders and single files alike.
    pub fn set_min_folder_mb(&mut self, mb: u64) {
        self.min_folder_size_bytes = mb.saturating_mul(1024 * 1024);
        self.min_large_file_bytes = self.min_folder_size_bytes;
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_folder_size_bytes: 50 * 1024 * 1024, // 50 MB
            min_large_file_bytes: 50 * 1024 * 1024,  // 50 MB
            max_depth: 16,
            excluded_paths: Vec::new(),
            min_candidate_bytes: 1024 * 1024, // 1 MB
            dev_artifact_min_age_days: 14,
            progress: Arc::default(),
        }
    }
}

/// Statistics collected during a scan pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub total_bytes_seen: u64,
    pub skipped_protected: u64,
    pub skipped_reparse_or_symlink: u64,
    pub skipped_cloud_placeholders: u64,
    pub deduplicated_hardlinks: u64,
    pub skipped_errors: u64,
    /// The whole scan, all layers included.
    pub duration_ms: u128,
}

/// Complete result of a deterministic + structural scan pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub stats: ScanStats,
    pub candidates: Vec<CleanupCandidate>,
    /// Non-empty folders above `min_folder_size_bytes` available for hierarchical AI triage.
    pub folders: BTreeMap<PathBuf, FolderSummary>,
    /// Root folder paths where hierarchical AI traversal begins.
    pub top_level_dirs: Vec<PathBuf>,
    /// Large ambiguous video files eligible for optional Tier 2 contact-sheet AI inspection.
    pub ambiguous_videos: Vec<FileClue>,
    /// Large files sitting directly in a drive root (`D:\old_render.mp4`), outside any folder.
    #[serde(default)]
    pub loose_files: Vec<FileClue>,
    /// Found but not offered: in use, used recently, protected, or an installed program.
    #[serde(default)]
    pub held_back: Vec<HeldBack>,
}

/// Hierarchical AI decision per inspected folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FolderAction {
    Skip,
    GoDeeper,
    SuggestCleanup,
    ReviewRequired,
}

/// Structured verdict returned by the AI model for one folder or file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDecision {
    pub anonymized_path: String,
    pub action: FolderAction,
    pub confidence: f32,
    pub reason: String,
}

/// Hard spend/call guardrails for the user's BYOK API key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostBudget {
    pub max_api_calls: usize,
    pub max_depth: usize,
    pub max_folders_per_batch: usize,
    pub max_estimated_usd: f64,
}

impl Default for CostBudget {
    fn default() -> Self {
        Self {
            max_api_calls: 25,
            max_depth: 10,
            max_folders_per_batch: 30,
            max_estimated_usd: 0.25,
        }
    }
}

/// Format byte sizes cleanly for CLI and QML UI.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_idx = 0;
    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.2} {}", size, UNITS[unit_idx])
    }
}
