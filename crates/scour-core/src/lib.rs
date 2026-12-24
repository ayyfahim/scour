//! `scour-core` — UI-agnostic core engine for Scour.
//!
//! Combines 4 deterministic safety/cache layers with a hierarchical BYOK AI decision model,
//! 3-tier video inspection, and same-drive Quarantine with one-click restore.

pub mod ai;
pub mod benchmark;
pub mod config;
pub mod decision_api;
pub mod fingerprints;
pub mod frames;
pub mod orphans;
pub mod overview;
pub mod quarantine;
pub mod report;
pub mod rulebook;
pub mod rules;
pub mod safety;
pub mod scanner;
pub mod secrets;
pub mod types;
pub mod video;

use crate::ai::{AiBackend, AiConfig, AiTriageResult, HttpAiBackend};
use crate::quarantine::{QuarantineEntry, QuarantineManager};
use crate::safety::SafetyGuard;
use crate::types::{CleanupCandidate, Confidence, ScanConfig, ScanReport};
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// High-level orchestrator used by both `scour-cli` and `scour-ui` (QML/cxx-qt).
pub struct ScourEngine {
    pub guard: SafetyGuard,
    pub quarantine: QuarantineManager,
}

impl Default for ScourEngine {
    fn default() -> Self {
        Self {
            guard: SafetyGuard::default(),
            quarantine: QuarantineManager::default(),
        }
    }
}

impl ScourEngine {
    pub fn with_exclusions(exclusions: Vec<PathBuf>) -> Self {
        Self {
            guard: SafetyGuard::default().with_exclusions(exclusions),
            quarantine: QuarantineManager::default(),
        }
    }

    /// Run a full deterministic scan (zero AI tokens):
    /// - Layer 1: Community TOML cache rules (optional when scanning default OS targets)
    /// - Layer 2: Byte-verified structural cache fingerprints across scanned roots
    /// - Layer 4: Orphaned AppData detection (when `include_system_rules` is true)
    /// - Hierarchical `FolderSummary` tree + Tier 1 video container probe
    pub fn scan(&self, config: &ScanConfig, include_system_rules: bool) -> Result<ScanReport> {
        if let Some(root) = config.roots.iter().find(|r| safety::is_cloud_drive(r)) {
            bail!(
                "{} is a cloud drive (such as Google Drive), not a real disk. Scanning it would download your files, so Scour leaves it alone.",
                root.display()
            );
        }
        let stop_if_asked = || {
            if config.progress.is_stopped() {
                bail!("Scan stopped. Nothing was changed.");
            }
            Ok(())
        };
        let mut candidates: Vec<CleanupCandidate> = Vec::new();
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();

        // Layer 1: Known Windows/OS cache rules
        if include_system_rules {
            let known_rules = rules::load_rules(None)?;
            for cand in rules::evaluate_rules(&known_rules, &self.guard, config.min_candidate_bytes)
            {
                if seen_paths.insert(cand.path.clone()) {
                    candidates.push(cand);
                }
            }
        }

        // Fast safe filesystem walk
        stop_if_asked()?;
        let walk = scanner::scan_roots(config, &self.guard);
        stop_if_asked()?;

        // Layer 2: Byte-verified structural cache fingerprints
        let mut dirs = walk.all_dirs;
        if include_system_rules {
            dirs.extend(scanner::appdata_dirs(&default_appdata_roots(), &self.guard));
        }
        for cand in fingerprints::detect_structural_caches(
            &dirs,
            &self.guard,
            config.min_candidate_bytes,
            config.dev_artifact_min_age_days,
            &config.progress,
        ) {
            if seen_paths.insert(cand.path.clone()) {
                candidates.push(cand);
            }
        }

        stop_if_asked()?;
        // Layer 4: Orphaned AppData check (only when scanning system/AppData locations)
        if include_system_rules {
            let appdata_roots = default_appdata_roots();
            if !appdata_roots.is_empty() {
                let inv = orphans::collect_installed_apps();
                for cand in orphans::detect_orphan_appdata_folders(
                    &appdata_roots,
                    &inv,
                    &self.guard,
                    config.min_folder_size_bytes,
                    90,
                ) {
                    if seen_paths.insert(cand.path.clone()) {
                        candidates.push(cand);
                    }
                }
            }
        }

        drop_covered_candidates(&mut candidates);
        let cloud_roots = scanner::detect_cloud_sync_roots();
        for cand in &mut candidates {
            cand.is_cloud_synced |= cloud_roots.iter().any(|r| cand.path.starts_with(r));
        }

        // Sort largest reclaimable candidates first
        candidates.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

        Ok(ScanReport {
            stats: walk.stats,
            candidates,
            folders: walk.folders,
            top_level_dirs: walk.top_level_dirs,
            ambiguous_videos: walk.ambiguous_videos,
            loose_files: walk.loose_files,
        })
    }

    /// Run hierarchical BYOK AI triage on the folder summaries produced by `scan()`.
    pub fn run_ai_triage(
        &self,
        report: &ScanReport,
        rulebook: &str,
        ai_config: AiConfig,
    ) -> Result<AiTriageResult> {
        let backend = HttpAiBackend::new(ai_config.clone())?;
        self.run_ai_triage_with_backend(&backend, report, rulebook, &ai_config.budget)
    }

    pub fn run_ai_triage_with_backend(
        &self,
        backend: &dyn AiBackend,
        report: &ScanReport,
        rulebook: &str,
        budget: &crate::types::CostBudget,
    ) -> Result<AiTriageResult> {
        ai::run_hierarchical_triage(
            backend,
            &report.folders,
            &report.top_level_dirs,
            &report.loose_files,
            rulebook,
            budget,
            &self.guard,
        )
    }

    /// Move approved cleanup candidates into same-drive Quarantine (never permanently deletes!).
    pub fn quarantine_selected(
        &self,
        candidates: &[CleanupCandidate],
    ) -> Vec<Result<QuarantineEntry>> {
        candidates
            .iter()
            .map(|c| self.quarantine.quarantine_candidate(c, &self.guard))
            .collect()
    }

    /// Resolve the default quarantine root for display in CLI/UI.
    pub fn quarantine_root_for(&self, sample_path: &Path) -> PathBuf {
        self.quarantine.quarantine_root_for(sample_path)
    }
}

/// Drop items that sit inside another item of the same confidence (such as `Code Cache\js` inside
/// `Code Cache`), so their size is not counted twice.
fn drop_covered_candidates(candidates: &mut Vec<CleanupCandidate>) {
    let known: HashMap<PathBuf, Confidence> = candidates
        .iter()
        .map(|c| (c.path.clone(), c.confidence))
        .collect();
    candidates.retain(|c| {
        !c.path
            .ancestors()
            .skip(1)
            .any(|a| known.get(a) == Some(&c.confidence))
    });
}

fn default_appdata_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Ok(v) = std::env::var(var) {
            let p = PathBuf::from(v);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }
    roots
}
