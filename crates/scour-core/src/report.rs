//! Reads the JSON report written by `scripts/scour-dryrun.ps1` on somebody's Windows PC: sums it
//! up, checks it for mistakes, and can ask the AI about it again without touching that PC.

use crate::ai::{run_hierarchical_triage, AiBackend, AiTriageResult};
use crate::rulebook::never_touch_words;
use crate::safety::{find_keep_word, is_at_or_below_path, ProtectionReason, SafetyGuard};
use crate::types::{CostBudget, FileClue, FolderSummary};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SCHEMA: &str = "scour-dryrun/v1";
const LEFTOVERS: &str = "Leftovers";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DryRunReport {
    pub schema_version: String,
    pub script_version: String,
    pub dry_run: bool,
    pub generated_at_utc: Option<DateTime<Utc>>,
    pub timings_ms: BTreeMap<String, u64>,
    pub scan_stats: ReportStats,
    pub layer1_known_rules: Vec<ReportItem>,
    pub layer2_structural_fingerprints: Vec<ReportItem>,
    pub layer4_orphan_appdata: Vec<ReportItem>,
    pub layer5_leftovers: Vec<ReportItem>,
    /// Found but not offered, with the reason. Missing in reports before script version 0.6.0.
    pub held_back: Vec<ReportItem>,
    pub top_folder_summaries: Vec<ReportFolder>,
    pub tier1_video_probes: Vec<ReportVideo>,
    pub tier3_ambiguous_videos: Vec<ReportVideo>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ReportStats {
    pub dirs_scanned: u64,
    pub files_scanned: u64,
    pub total_bytes_seen: u64,
    pub skipped_protected: u64,
    pub skipped_reparse_or_symlink: u64,
    pub skipped_cloud_placeholders: u64,
    pub skipped_locked_apps: u64,
    pub deduplicated_hardlinks: u64,
    pub skipped_errors: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ReportItem {
    /// Set by Layer 1.
    pub name: Option<String>,
    /// Set by Layers 2 and 4.
    pub reason: Option<String>,
    pub anonymized_path: String,
    pub size_bytes: u64,
    pub untouched_days: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ReportFolder {
    pub anonymized_path: String,
    pub total_size_bytes: u64,
    pub file_count: u64,
    pub subdir_count: u64,
    pub untouched_days: Option<i64>,
    pub is_cloud_synced: bool,
    pub contains_precious_vault: bool,
    pub neighbor_clues: Vec<String>,
    pub top_files: Vec<ReportTopFile>,
    pub ai_prompt_line: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ReportTopFile {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ReportVideo {
    pub anonymized_path: String,
    pub size_bytes: u64,
    pub untouched_days: Option<i64>,
    pub encoder: Option<String>,
    pub camera_maker: Option<String>,
    pub duration_secs: Option<f64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub is_cloud_synced: bool,
}

/// The scan data rebuilt from a report, in the form the AI step needs.
pub struct ReplayInput {
    pub folders: BTreeMap<PathBuf, FolderSummary>,
    pub top_level_dirs: Vec<PathBuf>,
    pub loose_files: Vec<FileClue>,
}

impl DryRunReport {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("Could not read {path:?}"))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        // Windows PowerShell likes to put an invisible marker at the start of text files.
        let report: Self = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .context("This is not a Scour dry-run report")?;
        if report.schema_version != SCHEMA {
            bail!(
                "Unknown report type {:?} (expected {SCHEMA:?})",
                report.schema_version
            );
        }
        Ok(report)
    }

    /// Every cleanup find, together with the name of the check that found it.
    pub fn finds(&self) -> impl Iterator<Item = (&'static str, &ReportItem)> {
        [
            ("Known Rule", &self.layer1_known_rules),
            ("Cache Fingerprint", &self.layer2_structural_fingerprints),
            ("Orphaned AppData", &self.layer4_orphan_appdata),
            (LEFTOVERS, &self.layer5_leftovers),
        ]
        .into_iter()
        .flat_map(|(label, items)| items.iter().map(move |i| (label, i)))
    }

    /// Things that should never appear in a report. Empty means all is well.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.dry_run {
            out.push("The report is not marked as a dry run.".to_string());
        }

        let guard = SafetyGuard::default();
        for (label, item) in self.finds() {
            let path = Path::new(&item.anonymized_path);
            // The script may offer programs left in Temp and replaced program versions; it checks
            // what is inside by itself.
            let reason = guard.check_protected(path).or_else(|| {
                guard.check_appdata_guard(path).filter(|reason| {
                    let is_program = *reason
                        == ProtectionReason::AppDataNeverTouchExtension("exe".to_string());
                    !is_temp_item(&item.anonymized_path) && !(label == LEFTOVERS && is_program)
                })
            });
            if let Some(reason) = reason {
                out.push(format!(
                    "{label} offered something Scour must not touch: {} ({reason:?})",
                    item.anonymized_path
                ));
            }
            let holds_vault = self.top_folder_summaries.iter().any(|f| {
                f.contains_precious_vault
                    && is_at_or_below_path(Path::new(&f.anonymized_path), path)
            });
            if holds_vault {
                out.push(format!(
                    "{label} offered a folder with a VM disk or vault inside: {}",
                    item.anonymized_path
                ));
            }
        }

        let paths = self
            .finds()
            .map(|(_, i)| &i.anonymized_path)
            .chain(self.held_back.iter().map(|h| &h.anonymized_path))
            .chain(self.top_folder_summaries.iter().map(|f| &f.anonymized_path))
            .chain(self.tier1_video_probes.iter().map(|v| &v.anonymized_path));
        let named = paths.filter(|p| shows_username(p)).count();
        if named > 0 {
            // Deliberately does not repeat the name.
            out.push(format!(
                "{named} path(s) still show a Windows username. Do not share this report."
            ));
        }
        out
    }

    /// Rebuild the folder tree. The report only holds the biggest folders, so a folder is placed
    /// under its nearest listed parent.
    pub fn replay_input(&self, min_file_bytes: u64) -> ReplayInput {
        // Keep the age as it was on the day of the scan.
        let touched = |days: Option<i64>| {
            days.and_then(|d| Duration::try_days(d.max(0)))
                .and_then(|d| Utc::now().checked_sub_signed(d))
        };

        let mut folders: BTreeMap<PathBuf, FolderSummary> = BTreeMap::new();
        for f in &self.top_folder_summaries {
            let path = PathBuf::from(&f.anonymized_path);
            let summary = FolderSummary {
                path: path.clone(),
                anonymized_path: f.anonymized_path.clone(),
                total_size_bytes: f.total_size_bytes,
                direct_size_bytes: 0,
                file_count: f.file_count,
                subdir_count: f.subdir_count,
                depth: 0,
                extension_counts: extensions_of(&f.ai_prompt_line),
                extension_bytes: BTreeMap::new(),
                neighbor_clues: f.neighbor_clues.clone(),
                top_files: Vec::new(),
                last_touched: touched(f.untouched_days),
                is_cloud_synced: f.is_cloud_synced,
                contains_precious_vault: f.contains_precious_vault,
                child_dirs: Vec::new(),
            };
            folders.insert(path, summary);
        }

        // Big files: every listed video, plus other big files known by name and folder.
        let mut files: BTreeMap<String, FileClue> = BTreeMap::new();
        for f in &self.top_folder_summaries {
            for t in f.top_files.iter().filter(|t| t.size_bytes >= min_file_bytes) {
                let path = format!("{}\\{}", f.anonymized_path.trim_end_matches('\\'), t.name);
                let clue = clue(&path, t.size_bytes, touched(f.untouched_days), f.is_cloud_synced);
                files.insert(path, clue);
            }
        }
        for v in self.tier1_video_probes.iter().chain(&self.tier3_ambiguous_videos) {
            if v.size_bytes < min_file_bytes {
                continue;
            }
            files.insert(
                v.anonymized_path.clone(),
                FileClue {
                    video_encoder: v.encoder.clone(),
                    video_camera_maker: v.camera_maker.clone(),
                    video_duration_secs: v.duration_secs,
                    video_dimensions: v.width.zip(v.height),
                    ..clue(
                        &v.anonymized_path,
                        v.size_bytes,
                        touched(v.untouched_days),
                        v.is_cloud_synced,
                    )
                },
            );
        }

        let names: Vec<PathBuf> = folders.keys().cloned().collect();
        let mut top_level_dirs = Vec::new();
        for path in &names {
            match nearest_parent(path, &folders) {
                Some(parent) => {
                    if let Some(p) = folders.get_mut(&parent) {
                        p.child_dirs.push(path.clone());
                    }
                }
                None => top_level_dirs.push(path.clone()),
            }
        }
        let mut loose_files = Vec::new();
        for clue in files.into_values() {
            match nearest_parent(&clue.path, &folders).and_then(|p| folders.get_mut(&p)) {
                Some(parent) => parent.top_files.push(clue),
                None => loose_files.push(clue),
            }
        }

        ReplayInput {
            folders,
            top_level_dirs,
            loose_files,
        }
    }

    /// Ask the AI again, using only what the report says.
    pub fn replay_ai(
        &self,
        backend: &dyn AiBackend,
        rulebook: &str,
        budget: &CostBudget,
        min_file_bytes: u64,
        guard: &SafetyGuard,
    ) -> Result<AiTriageResult> {
        let input = self.replay_input(min_file_bytes);
        let mut result = run_hierarchical_triage(
            backend,
            &input.folders,
            &input.top_level_dirs,
            &input.loose_files,
            rulebook,
            budget,
            guard,
        )?;

        // The normal safety check looks inside folders on disk. These folders are on another PC,
        // so check everything the report says about what is inside them instead.
        let keep_words = never_touch_words(rulebook);
        let must_stay: Vec<&Path> = input
            .folders
            .values()
            .filter(|f| {
                f.contains_precious_vault || find_keep_word(&f.path, &keep_words).is_some()
            })
            .map(|f| f.path.as_path())
            .chain(
                input
                    .folders
                    .values()
                    .flat_map(|f| &f.top_files)
                    .map(|c| c.path.as_path())
                    .filter(|p| find_keep_word(p, &keep_words).is_some()),
            )
            .collect();
        let before = result.candidates.len();
        result
            .candidates
            .retain(|c| !must_stay.iter().any(|p| is_at_or_below_path(p, &c.path)));
        let blocked = before - result.candidates.len();
        result.stats.suggestions_accepted -= blocked;
        result.stats.suggestions_blocked_by_safety += blocked;
        Ok(result)
    }
}

fn clue(
    path: &str,
    size_bytes: u64,
    last_touched: Option<DateTime<Utc>>,
    is_cloud_synced: bool,
) -> FileClue {
    let name = path.rsplit('\\').next().unwrap_or(path);
    FileClue {
        path: PathBuf::from(path),
        name: name.to_string(),
        extension: name
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_lowercase())
            .unwrap_or_else(|| "none".into()),
        size_bytes,
        last_touched,
        is_cloud_synced,
        video_encoder: None,
        video_camera_maker: None,
        video_duration_secs: None,
        video_dimensions: None,
    }
}

/// Reports always hold Windows paths, so this splits on `\` even when read on Linux or macOS.
fn nearest_parent(path: &Path, folders: &BTreeMap<PathBuf, FolderSummary>) -> Option<PathBuf> {
    let full = path.to_string_lossy().to_string();
    let mut current = full.trim_end_matches('\\');
    while let Some((parent, _)) = current.rsplit_once('\\') {
        let found = [parent.to_string(), format!("{parent}\\")]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| folders.contains_key(p));
        if found.is_some() {
            return found;
        }
        current = parent;
    }
    None
}

/// Read `.mp4(12), .jpg(3)` out of the one-line summary.
fn extensions_of(line: &str) -> BTreeMap<String, u64> {
    let Some((_, after)) = line.split_once(" subdirs (") else {
        return BTreeMap::new();
    };
    after
        .split(", ")
        .map_while(|part| {
            let (ext, count) = part.strip_prefix('.')?.split_once('(')?;
            let digits: String = count.chars().take_while(char::is_ascii_digit).collect();
            Some((ext.to_string(), digits.parse().ok()?))
        })
        .collect()
}

fn is_temp_item(path: &str) -> bool {
    path.to_lowercase().contains("\\appdata\\local\\temp\\")
}

fn shows_username(path: &str) -> bool {
    let lower = path.to_lowercase();
    let Some((_, rest)) = lower.split_once(":\\users\\") else {
        return false;
    };
    let name = rest.split('\\').next().unwrap_or("");
    !matches!(name, "" | "%user%" | "public" | "default" | "all users")
}
