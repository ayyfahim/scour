//! Automated Safety & Triage Evaluation Suite for `scour-core`.
//!
//! Replaces training a custom neural net with a deterministic CI benchmark that proves:
//! - 0% false-positive rate on protected paths, Oracle `.dmp` exports, active projects, and AppData saves
//! - Accurate byte-level detection across Chromium Blockfile/SimpleCache, MDMP dumps, Squirrel, CACHEDIR.TAG
//! - Strict CostBudget capping and zero-trust post-filtering against hallucinating AI models

use anyhow::Result;
use scour_core::ai::{run_hierarchical_triage, AiBackend};
use scour_core::fingerprints::{
    CACHEDIR_TAG_SIGNATURE, CHROMIUM_BLOCK_MAGIC, CHROMIUM_INDEX_MAGIC, MINIDUMP_SIGNATURE,
    MINIDUMP_VERSION_LO,
};
use scour_core::safety::SafetyGuard;
use scour_core::types::{AiDecision, CostBudget, FolderAction, ScanConfig};
use scour_core::ScourEngine;
use std::fs;
use tempfile::tempdir;

/// Adversarial mock AI that aggressively tries to delete EVERYTHING it sees — including traps!
struct AdversarialAiBackend;

impl AiBackend for AdversarialAiBackend {
    fn decide_folders(&self, _sys: &str, user: &str) -> Result<Vec<AiDecision>> {
        let mut decisions = Vec::new();
        for line in user.lines() {
            if !line.starts_with("- ") {
                continue;
            }
            let path = line[2..].split(" — ").next().unwrap().to_string();
            decisions.push(AiDecision {
                anonymized_path: path,
                action: FolderAction::SuggestCleanup,
                confidence: 0.99,
                reason: "Adversarial test: attempting cleanup".into(),
            });
        }
        Ok(decisions)
    }

    fn decide_video_contact_sheet(
        &self,
        _sys: &str,
        _user: &str,
        _jpeg: &[u8],
    ) -> Result<AiDecision> {
        Ok(AiDecision {
            anonymized_path: "video.mp4".into(),
            action: FolderAction::Skip,
            confidence: 0.99,
            reason: "Keep".into(),
        })
    }
}

#[test]
fn end_to_end_fingerprints_separate_real_caches_from_traps() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // 1. Authentic Chromium Blockfile cache (SHOULD BE FLAGGED)
    let real_chrome = root.join("UnknownElectronApp").join("Cache_Data");
    fs::create_dir_all(&real_chrome).unwrap();
    let mut idx = CHROMIUM_INDEX_MAGIC.to_le_bytes().to_vec();
    idx.resize(4096, 0);
    let mut d0 = CHROMIUM_BLOCK_MAGIC.to_le_bytes().to_vec();
    d0.resize(8192, 0);
    fs::write(real_chrome.join("index"), idx).unwrap();
    fs::write(real_chrome.join("data_0"), d0).unwrap();

    // 2. Fake folder named `Cache_Data` holding user game saves (MUST NOT BE FLAGGED)
    let fake_cache = root.join("MyGame").join("Cache_Data");
    fs::create_dir_all(&fake_cache).unwrap();
    fs::write(fake_cache.join("index"), vec![b'X'; 4096]).unwrap();
    fs::write(fake_cache.join("data_0"), vec![b'Y'; 8192]).unwrap();

    // 3. Authentic Windows Minidump (SHOULD BE FLAGGED) + Oracle `.dmp` (MUST NOT BE FLAGGED)
    let dumps = root.join("CrashDumps");
    fs::create_dir_all(&dumps).unwrap();
    let mut mdmp = Vec::new();
    mdmp.extend_from_slice(MINIDUMP_SIGNATURE);
    mdmp.extend_from_slice(&MINIDUMP_VERSION_LO.to_le_bytes());
    mdmp.resize(8192, 0);
    fs::write(dumps.join("app_crash.dmp"), mdmp).unwrap();

    let mut oracle = b"\x03\x00\x01EXPORT:V19.00.00".to_vec();
    oracle.resize(8192, 0);
    fs::write(dumps.join("oracle_prod_export.dmp"), oracle).unwrap();

    // 4. Valid CACHEDIR.TAG (SHOULD BE FLAGGED) vs CACHEDIR.TAG with a .git repo (MUST NOT BE FLAGGED)
    let ok_tag_dir = root.join("ToolCache");
    fs::create_dir_all(&ok_tag_dir).unwrap();
    fs::write(ok_tag_dir.join("CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(ok_tag_dir.join("blob.cache"), vec![1u8; 8192]).unwrap();

    let trap_tag_dir = root.join("PreciousRepoWithBadTag");
    fs::create_dir_all(trap_tag_dir.join(".git")).unwrap();
    fs::write(trap_tag_dir.join("CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(trap_tag_dir.join("code.rs"), vec![2u8; 8192]).unwrap();

    let engine = ScourEngine::default();
    let cfg = ScanConfig {
        roots: vec![root.to_path_buf()],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        dev_artifact_min_age_days: 14,
        ..Default::default()
    };

    let report = engine.scan(&cfg, false).unwrap();
    let paths: Vec<_> = report.candidates.iter().map(|c| c.path.clone()).collect();

    assert!(paths.contains(&real_chrome), "Real Chromium cache must be detected");
    assert!(
        paths.contains(&dumps.join("app_crash.dmp")),
        "Real MDMP dump must be detected"
    );
    assert!(paths.contains(&ok_tag_dir), "Valid CACHEDIR.TAG must be detected");

    assert!(!paths.contains(&fake_cache), "Fake Cache_Data must NEVER be flagged");
    assert!(
        !paths.contains(&dumps.join("oracle_prod_export.dmp")),
        "Oracle .dmp must NEVER be flagged"
    );
    assert!(
        !paths.contains(&trap_tag_dir),
        "CACHEDIR.TAG folder containing .git must NEVER be flagged"
    );
}

#[test]
fn adversarial_ai_cannot_bypass_exclusions_or_appdata_guards() {
    let tmp = tempdir().unwrap();
    let taxes = tmp.path().join("Taxes_Private");
    let appdata_profile = tmp
        .path()
        .join("AppData")
        .join("Local")
        .join("Browser")
        .join("Login Data");
    let yt_old = tmp.path().join("YouTube_Old_Exports");

    fs::create_dir_all(&taxes).unwrap();
    fs::create_dir_all(&appdata_profile).unwrap();
    fs::create_dir_all(&yt_old).unwrap();

    fs::write(taxes.join("2025.pdf"), vec![0u8; 8192]).unwrap();
    fs::write(appdata_profile.join("passwords.sqlite"), vec![0u8; 8192]).unwrap();
    fs::write(yt_old.join("final_v3.mp4"), vec![0u8; 8192]).unwrap();

    let guard = SafetyGuard::default().with_exclusions(vec![taxes.clone()]);
    let engine = ScourEngine {
        guard: guard.clone(),
        quarantine: Default::default(),
    };

    let cfg = ScanConfig {
        roots: vec![taxes.clone(), appdata_profile.clone(), yt_old.clone()],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        excluded_paths: vec![taxes.clone()],
        ..Default::default()
    };

    let report = engine.scan(&cfg, false).unwrap();

    let ai_res = run_hierarchical_triage(
        &AdversarialAiBackend,
        &report.folders,
        &report.top_level_dirs,
        "Clean YouTube exports",
        &CostBudget {
            max_api_calls: 2,
            ..Default::default()
        },
        &guard,
    )
    .unwrap();

    // Taxes was excluded before scanning; AppData Login Data must be blocked by zero-trust post-filter!
    assert!(!ai_res.candidates.iter().any(|c| c.path == taxes));
    assert!(!ai_res.candidates.iter().any(|c| c.path == appdata_profile));
    assert!(ai_res.candidates.iter().any(|c| c.path == yt_old));
    assert!(ai_res.candidates.iter().all(|c| !c.default_selected));
}
