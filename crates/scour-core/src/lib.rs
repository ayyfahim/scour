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
pub mod leftovers;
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
use crate::types::{watch_scan, CleanupCandidate, Confidence, HeldBack, ScanConfig, ScanReport};
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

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
    /// - Layer 5: Leftovers such as replaced app versions and working files (never pre-selected)
    /// - Hierarchical `FolderSummary` tree + Tier 1 video container probe
    pub fn scan(&self, config: &ScanConfig, include_system_rules: bool) -> Result<ScanReport> {
        if let Some(root) = config.roots.iter().find(|r| safety::is_cloud_drive(r)) {
            bail!(
                "{} is a cloud drive (such as Google Drive), not a real disk. Scanning it would download your files, so Scour leaves it alone.",
                root.display()
            );
        }
        let start = Instant::now();
        let progress = &config.progress;
        let _watched = watch_scan(progress);
        let stop_if_asked = || {
            if progress.is_stopped() {
                bail!("Scan stopped. Nothing was changed.");
            }
            Ok(())
        };
        let mut candidates: Vec<CleanupCandidate> = Vec::new();
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();
        let mut held_back: Vec<HeldBack> = Vec::new();

        // Layer 1: Known Windows/OS cache rules
        if include_system_rules {
            progress.start_step("known app caches");
            let known_rules = rules::load_rules(None)?;
            let (found, held) = rules::evaluate_rules_with_held(
                &known_rules,
                &self.guard,
                config.min_candidate_bytes,
            );
            held_back.extend(held);
            for cand in found {
                if seen_paths.insert(cand.path.clone()) {
                    candidates.push(cand);
                }
            }
        }

        // Fast safe filesystem walk
        stop_if_asked()?;
        progress.start_step("the folders you chose");
        let mut walk = scanner::scan_roots(config, &self.guard);
        stop_if_asked()?;

        // Layer 2: Byte-verified structural cache fingerprints
        progress.start_step("other caches");
        let mut dirs = walk.all_dirs;
        if include_system_rules {
            dirs.extend(scanner::appdata_dirs(&default_appdata_roots(), &self.guard));
        }
        for cand in fingerprints::detect_structural_caches_with_held(
            &dirs,
            &self.guard,
            config.min_candidate_bytes,
            config.dev_artifact_min_age_days,
            progress,
            &mut held_back,
        ) {
            if seen_paths.insert(cand.path.clone()) {
                candidates.push(cand);
            }
        }

        stop_if_asked()?;
        // Layer 4: Orphaned AppData check (only when scanning system/AppData locations)
        if include_system_rules {
            progress.start_step("data of removed apps");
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

        stop_if_asked()?;
        // Layer 5: Leftovers, exact copies, and the size of installed programs
        progress.start_step("old versions and leftovers");
        let leftovers = leftovers::detect_leftovers(
            &dirs,
            &walk.folders,
            &self.guard,
            config.min_candidate_bytes,
            progress,
        );
        held_back.extend(leftovers.held_back);
        for cand in leftovers.offered {
            if seen_paths.insert(cand.path.clone()) {
                candidates.push(cand);
            }
        }
        let big_files: Vec<(PathBuf, u64)> = walk
            .folders
            .values()
            .flat_map(|f| &f.top_files)
            .chain(&walk.loose_files)
            .map(|f| (f.path.clone(), f.size_bytes))
            .collect();
        progress.start_step("exact copies of big files");
        held_back.extend(leftovers::find_exact_copies(
            &big_files,
            &self.guard,
            progress,
        ));
        if include_system_rules && scans_program_drive(&config.roots) {
            progress.start_step("installed programs");
            held_back.extend(leftovers::installed_places(
                &self.guard,
                config.min_folder_size_bytes,
            ));
        }
        stop_if_asked()?;

        drop_covered_candidates(&mut candidates);
        drop_covered_held(&mut held_back, &candidates);
        let cloud_roots = scanner::detect_cloud_sync_roots();
        for cand in &mut candidates {
            cand.is_cloud_synced |= cloud_roots.iter().any(|r| cand.path.starts_with(r));
        }

        // Sort largest reclaimable candidates first
        candidates.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

        walk.stats.duration_ms = start.elapsed().as_millis();
        Ok(ScanReport {
            stats: walk.stats,
            candidates,
            folders: walk.folders,
            top_level_dirs: walk.top_level_dirs,
            ambiguous_videos: walk.ambiguous_videos,
            loose_files: walk.loose_files,
            held_back,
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
        ai::run_triage_with_hints(
            backend,
            &report.folders,
            &report.top_level_dirs,
            &report.loose_files,
            rulebook,
            budget,
            &self.guard,
            &ai::RuleHints::from_report(report),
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

/// Largest first, without anything that is already part of an offer or of another line.
fn drop_covered_held(held_back: &mut Vec<HeldBack>, candidates: &[CleanupCandidate]) {
    let offered: HashSet<&Path> = candidates.iter().map(|c| c.path.as_path()).collect();
    let held: HashSet<PathBuf> = held_back.iter().map(|h| h.path.clone()).collect();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    held_back.retain(|h| {
        !offered.contains(h.path.as_path())
            && !h
                .path
                .ancestors()
                .skip(1)
                .any(|a| offered.contains(a) || held.contains(a))
            && seen.insert(h.path.clone())
    });
    held_back.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
}

/// True when the whole drive that holds `Program Files` is being scanned.
fn scans_program_drive(roots: &[PathBuf]) -> bool {
    std::env::var_os("ProgramFiles").is_some_and(|p| {
        Path::new(&p)
            .ancestors()
            .last()
            .is_some_and(|drive| roots.iter().any(|r| r == drive))
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leftovers::holds_logins;
    use crate::scanner::measure_tree;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn slow_checks_count_and_stop_and_a_stopped_check_is_never_safe() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            fs::write(tmp.path().join(name), "data").unwrap();
        }
        let guard = SafetyGuard::default();
        let config = ScanConfig::default();
        let progress: &Arc<_> = &config.progress;
        {
            let _watched = watch_scan(progress);
            assert_eq!(measure_tree(tmp.path()).1, 3);
            assert!(guard.check_subtree(tmp.path(), &[]).is_none());
            assert!(!holds_logins(tmp.path()));
            assert!(progress.checks() >= 9, "{}", progress.checks());

            progress.stop();
            assert_eq!(measure_tree(tmp.path()).1, 0);
            assert!(guard.check_subtree(tmp.path(), &[]).is_some());
            assert!(holds_logins(tmp.path()));
        }
        // The stop belongs to that scan only. Later checks, such as before moving, work as always.
        assert_eq!(measure_tree(tmp.path()).1, 3);
        assert!(guard.check_subtree(tmp.path(), &[]).is_none());
    }
}
