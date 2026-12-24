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
        &report.loose_files,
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

#[test]
fn windows_secondary_drive_store_apps_hard_blocked() {
    use scour_core::safety::ProtectionReason;
    use std::path::Path;

    let guard = SafetyGuard::default();
    for p in [
        r"D:\WpSystem\S-1-5-21-1000\AppData\Local\Packages",
        r"D:\WindowsApps\Microsoft.GamingApp",
        r"D:\WUDownloadCache\Package1",
        r"\\?\D:\WpSystem.\Subfolder",
    ] {
        assert!(
            matches!(
                guard.check_protected(Path::new(p)),
                Some(ProtectionReason::SystemProtectedTree(_))
            ),
            "Expected {p} to be hard-blocked as SystemProtectedTree"
        );
    }
}

#[test]
fn game_directory_named_cache_is_never_flagged_by_layer2() {
    let tmp = tempdir().unwrap();
    let game_cache = tmp
        .path()
        .join("Games")
        .join("Death Stranding 2 On the Beach")
        .join("LocalCacheWinGame");
    fs::create_dir_all(&game_cache).unwrap();
    fs::write(game_cache.join("world_01.stream"), vec![0xABu8; 8192]).unwrap();
    fs::write(game_cache.join("mesh_02.core"), vec![0xCDu8; 8192]).unwrap();

    let engine = ScourEngine::default();
    let cfg = ScanConfig {
        roots: vec![tmp.path().to_path_buf()],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        ..Default::default()
    };

    let report = engine.scan(&cfg, false).unwrap();
    assert!(
        report.candidates.is_empty(),
        "Game data inside a folder named *Cache* must NEVER be flagged by Layer 2: {:?}",
        report.candidates
    );
}

#[test]
fn precious_vm_disks_and_encrypted_vaults_blocked_everywhere() {
    use chrono::Utc;
    use scour_core::quarantine::QuarantineManager;
    use scour_core::safety::ProtectionReason;
    use scour_core::types::{CleanupCandidate, Confidence, DetectionLayer};

    let tmp = tempdir().unwrap();
    let wsl_root = tmp.path().join("WSL");
    let wsl_ubuntu = wsl_root.join("Ubuntu-24.04");
    let veracrypt = tmp.path().join("VeraCrypt-GCP");
    let keepass = tmp.path().join("Secrets").join("passwords.kdbx");

    fs::create_dir_all(&wsl_ubuntu).unwrap();
    fs::create_dir_all(&veracrypt).unwrap();
    fs::create_dir_all(keepass.parent().unwrap()).unwrap();

    fs::write(wsl_ubuntu.join("ext4.vhdx"), vec![1u8; 8192]).unwrap();
    // Even if a rogue CACHEDIR.TAG exists next to a VM disk, vault protection must win!
    fs::write(wsl_ubuntu.join("CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(veracrypt.join("vault.hc"), vec![2u8; 8192]).unwrap();
    fs::write(&keepass, vec![3u8; 4096]).unwrap();

    let guard = SafetyGuard::default();
    assert!(matches!(
        guard.check_precious_vault(&wsl_ubuntu),
        Some(ProtectionReason::PreciousVaultOrVm(_))
    ));
    assert!(matches!(
        guard.check_precious_vault(&wsl_root),
        Some(ProtectionReason::PreciousVaultOrVm(_))
    ));
    assert!(matches!(
        guard.check_precious_vault(&veracrypt),
        Some(ProtectionReason::PreciousVaultOrVm(_))
    ));
    assert!(matches!(
        guard.check_precious_vault(&keepass),
        Some(ProtectionReason::PreciousVaultOrVm(_))
    ));

    let engine = ScourEngine::default();
    let cfg = ScanConfig {
        roots: vec![wsl_ubuntu.clone(), veracrypt.clone()],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        ..Default::default()
    };
    let report = engine.scan(&cfg, false).unwrap();

    // 1. Layer 2 must produce ZERO candidates for VM disks or encrypted vaults.
    assert!(
        report.candidates.is_empty(),
        "Precious VM/vault folders must never be flagged by Layer 2: {:?}",
        report.candidates
    );

    // 2. FolderSummary must carry contains_precious_vault + [PROTECTED_VAULT_OR_VM] prompt tag.
    let wsl_sum = report.folders.get(&wsl_ubuntu).expect("WSL summary present");
    assert!(wsl_sum.contains_precious_vault);
    assert!(wsl_sum
        .to_prompt_line(Utc::now())
        .contains("[PROTECTED_VAULT_OR_VM]"));

    // 3. Adversarial AI attempting to delete them must be blocked by zero-trust post-filter.
    let ai_res = run_hierarchical_triage(
        &AdversarialAiBackend,
        &report.folders,
        &report.top_level_dirs,
        &report.loose_files,
        "Clean everything",
        &CostBudget::default(),
        &guard,
    )
    .unwrap();
    assert!(ai_res.candidates.is_empty());
    assert!(ai_res.stats.suggestions_blocked_by_safety >= 2);

    // 4. Quarantine sink itself must refuse to move VM/vault directories or files.
    let qmgr = QuarantineManager::with_root(tmp.path().join("_ScourQuarantine_Test"));
    for target in [&wsl_ubuntu, &veracrypt, &keepass] {
        let forced = CleanupCandidate {
            id: "forced".into(),
            path: target.clone(),
            size_bytes: 8192,
            file_count: 1,
            layer: DetectionLayer::AiRulebook,
            confidence: Confidence::HighAi,
            category: "forced".into(),
            reason: "forced test".into(),
            last_touched: None,
            is_cloud_synced: false,
            video_deep_scan_eligible: false,
            default_selected: false,
        };
        assert!(
            qmgr.quarantine_candidate(&forced, &guard).is_err(),
            "Quarantine sink must refuse precious vault/VM target {:?}",
            target
        );
    }
}

#[test]
fn active_cachedir_tag_downgrades_to_rebuildable_warning() {
    use scour_core::types::Confidence;

    let tmp = tempdir().unwrap();
    let proj = tmp.path().join("fframes");
    let target = proj.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(proj.join("Cargo.toml"), b"[package]\nname = \"fframes\"\n").unwrap();
    fs::write(target.join("CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
    fs::write(target.join("build.rlib"), vec![9u8; 8192]).unwrap();

    let engine = ScourEngine::default();

    // Active project (touched 0d ago < 14d gate) -> MUST downgrade to RebuildableWarning!
    let active_cfg = ScanConfig {
        roots: vec![proj.clone()],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        dev_artifact_min_age_days: 14,
        ..Default::default()
    };
    let active_report = engine.scan(&active_cfg, false).unwrap();
    let active_cand = active_report
        .candidates
        .iter()
        .find(|c| c.path == target)
        .expect("Active Cargo target with CACHEDIR.TAG should still be surfaced");
    assert_eq!(active_cand.confidence, Confidence::RebuildableWarning);
    assert!(!active_cand.default_selected);
    assert!(active_cand.reason.contains("recently active"));

    // With age gate disabled (0 days), CACHEDIR.TAG stays HighSafe (still default_selected = false).
    let stale_cfg = ScanConfig {
        dev_artifact_min_age_days: 0,
        ..active_cfg
    };
    let stale_report = engine.scan(&stale_cfg, false).unwrap();
    let stale_cand = stale_report
        .candidates
        .iter()
        .find(|c| c.path == target)
        .unwrap();
    assert_eq!(stale_cand.confidence, Confidence::HighSafe);
    assert!(!stale_cand.default_selected);
}

#[test]
fn neighbor_clues_ignore_thumbs_up_and_capture_real_thumbnails() {
    use chrono::Utc;

    let tmp = tempdir().unwrap();
    let stock_dir = tmp.path().join("StockClips");
    let yt_dir = tmp.path().join("YouTubeEp15");
    fs::create_dir_all(&stock_dir).unwrap();
    fs::create_dir_all(&yt_dir).unwrap();

    fs::write(
        stock_dir.join("pexels-10374299-thumbs-up.mp4"),
        vec![0u8; 4096],
    )
    .unwrap();
    fs::write(yt_dir.join("Thumbnail Temp 1.psd"), vec![0u8; 4096]).unwrap();
    fs::write(yt_dir.join("thumb_01.jpg"), vec![0u8; 4096]).unwrap();
    fs::write(yt_dir.join("final_export.mp4"), vec![0u8; 8192]).unwrap();

    let engine = ScourEngine::default();
    let cfg = ScanConfig {
        roots: vec![stock_dir.clone(), yt_dir.clone()],
        min_folder_size_bytes: 1024,
        min_large_file_bytes: 1024,
        min_candidate_bytes: 1024,
        ..Default::default()
    };
    let report = engine.scan(&cfg, false).unwrap();

    let stock_sum = report.folders.get(&stock_dir).unwrap();
    assert!(
        !stock_sum
            .neighbor_clues
            .iter()
            .any(|c| c.contains("thumbs-up")),
        "thumbs-up stock video must NOT falsely match thumbnail neighbor clue"
    );

    let yt_sum = report.folders.get(&yt_dir).unwrap();
    assert!(yt_sum
        .neighbor_clues
        .iter()
        .any(|c| c == "Thumbnail Temp 1.psd"));
    assert!(yt_sum.neighbor_clues.iter().any(|c| c == "thumb_01.jpg"));
    let line = yt_sum.to_prompt_line(Utc::now());
    assert!(
        line.contains("largest:") && line.contains("final_export.mp4"),
        "Prompt line must include largest filenames: {line}"
    );
}

#[test]
fn video_probe_rejects_random_dji_bytes_and_detects_real_dji_tokens() {
    use scour_core::video::probe_container_metadata;

    let tmp = tempdir().unwrap();

    fn write_mp4(path: &std::path::Path, moov_payload: &[u8]) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&16u32.to_be_bytes());
        bytes.extend_from_slice(b"ftypisom\0\0\0\0");
        let moov_sz = 8 + moov_payload.len() as u32;
        bytes.extend_from_slice(&moov_sz.to_be_bytes());
        bytes.extend_from_slice(b"moov");
        bytes.extend_from_slice(moov_payload);
        fs::write(path, bytes).unwrap();
    }

    let false_pos = tmp.path().join("before-caption-fix.mp4");
    write_mp4(&false_pos, b"\x00\x01xkdjizp\x02random_binary_table");
    let fp_meta = probe_container_metadata(&false_pos).unwrap();
    assert_eq!(
        fp_meta.camera_maker, None,
        "Random 3-byte 'dji' inside binary moov must NOT trigger DJI camera detection"
    );

    let real_dji = tmp.path().join("DJI_0042.MP4");
    write_mp4(&real_dji, b"udta\x00\x00djmd\x00DJI.Avata2");
    let dji_meta = probe_container_metadata(&real_dji).unwrap();
    assert_eq!(dji_meta.camera_maker.as_deref(), Some("DJI"));
}

#[test]
fn portable_chrome_profile_cleans_only_caches_and_protects_credentials() {
    use scour_core::fingerprints::CHROMIUM_SIMPLE_INITIAL_MAGIC;
    use scour_core::types::Confidence;

    let tmp = tempdir().unwrap();
    let profile = tmp
        .path()
        .join("portable-chrome")
        .join("User Data")
        .join("Default");
    let http_cache = profile.join("Cache").join("Cache_Data");
    let js_cache = profile.join("Code Cache").join("js");
    let crash_dir = tmp
        .path()
        .join("portable-chrome")
        .join("User Data")
        .join("Crashpad")
        .join("reports");

    fs::create_dir_all(&http_cache).unwrap();
    fs::create_dir_all(js_cache.join("index-dir")).unwrap();
    fs::create_dir_all(&crash_dir).unwrap();

    // Real Blockfile cache
    let mut idx = CHROMIUM_INDEX_MAGIC.to_le_bytes().to_vec();
    idx.resize(4096, 0);
    let mut d0 = CHROMIUM_BLOCK_MAGIC.to_le_bytes().to_vec();
    d0.resize(4096, 0);
    fs::write(http_cache.join("index"), idx).unwrap();
    fs::write(http_cache.join("data_0"), d0).unwrap();

    // Real SimpleCache
    fs::write(js_cache.join("index-dir").join("the-real-index"), vec![1u8; 512]).unwrap();
    let mut entry0 = CHROMIUM_SIMPLE_INITIAL_MAGIC.to_le_bytes().to_vec();
    entry0.resize(4096, 0);
    fs::write(js_cache.join("0123456789abcdef_0"), entry0).unwrap();

    // Real MDMP crash dump
    let mut mdmp = Vec::new();
    mdmp.extend_from_slice(MINIDUMP_SIGNATURE);
    mdmp.extend_from_slice(&MINIDUMP_VERSION_LO.to_le_bytes());
    mdmp.resize(4096, 0);
    let dump_file = crash_dir.join("crash_01.dmp");
    fs::write(&dump_file, mdmp).unwrap();

    // Sensitive credentials that MUST NEVER be flagged
    let cookies = profile.join("Cookies");
    let logins = profile.join("Login Data");
    fs::write(&cookies, vec![7u8; 8192]).unwrap();
    fs::write(&logins, vec![8u8; 8192]).unwrap();

    let engine = ScourEngine::default();
    let cfg = ScanConfig {
        roots: vec![tmp.path().join("portable-chrome")],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        ..Default::default()
    };
    let report = engine.scan(&cfg, false).unwrap();
    let paths: Vec<_> = report.candidates.iter().map(|c| c.path.clone()).collect();

    assert!(paths.contains(&http_cache), "Blockfile Cache_Data detected");
    assert!(paths.contains(&js_cache), "SimpleCache Code Cache/js detected");
    assert!(paths.contains(&dump_file), "MDMP Crashpad dump detected");
    assert!(!paths.contains(&cookies), "Cookies must never be flagged");
    assert!(!paths.contains(&logins), "Login Data must never be flagged");
    assert!(!paths.contains(&profile), "Profile root must never be flagged");
    assert!(report
        .candidates
        .iter()
        .all(|c| c.confidence == Confidence::HighSafe));
}

#[test]
fn cost_budget_hard_cap_halts_hierarchical_traversal() {
    use chrono::Utc;
    use scour_core::types::FolderSummary;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct AlwaysGoDeeperBackend;
    impl AiBackend for AlwaysGoDeeperBackend {
        fn decide_folders(&self, _sys: &str, user: &str) -> Result<Vec<AiDecision>> {
            let mut out = Vec::new();
            for line in user.lines() {
                if !line.starts_with("- ") {
                    continue;
                }
                let path = line[2..].split(" — ").next().unwrap().to_string();
                out.push(AiDecision {
                    anonymized_path: path,
                    action: FolderAction::GoDeeper,
                    confidence: 0.9,
                    reason: "Inspect children".into(),
                });
            }
            Ok(out)
        }
        fn decide_video_contact_sheet(
            &self,
            _sys: &str,
            _user: &str,
            _jpeg: &[u8],
        ) -> Result<AiDecision> {
            unreachable!()
        }
    }

    let mk = |p: &str, children: Vec<&str>| FolderSummary {
        path: PathBuf::from(p),
        anonymized_path: p.to_string(),
        total_size_bytes: 500 * 1024 * 1024,
        direct_size_bytes: 1024,
        file_count: 5,
        subdir_count: children.len() as u64,
        depth: 0,
        extension_counts: BTreeMap::new(),
        extension_bytes: BTreeMap::new(),
        neighbor_clues: Vec::new(),
        top_files: Vec::new(),
        last_touched: Some(Utc::now()),
        is_cloud_synced: false,
        contains_precious_vault: false,
        child_dirs: children.into_iter().map(PathBuf::from).collect(),
    };

    let (l0, l1, l2, l3) = if cfg!(windows) {
        (
            r"D:\Root",
            r"D:\Root\L1",
            r"D:\Root\L1\L2",
            r"D:\Root\L1\L2\L3",
        )
    } else {
        ("/data/Root", "/data/Root/L1", "/data/Root/L1/L2", "/data/Root/L1/L2/L3")
    };

    let mut folders = BTreeMap::new();
    folders.insert(PathBuf::from(l0), mk(l0, vec![l1]));
    folders.insert(PathBuf::from(l1), mk(l1, vec![l2]));
    folders.insert(PathBuf::from(l2), mk(l2, vec![l3]));
    folders.insert(PathBuf::from(l3), mk(l3, vec![]));

    let budget = CostBudget {
        max_api_calls: 2,
        max_depth: 5,
        max_folders_per_batch: 10,
        max_estimated_usd: 1.0,
    };

    let res = run_hierarchical_triage(
        &AlwaysGoDeeperBackend,
        &folders,
        &[PathBuf::from(l0)],
        &[],
        "Test rulebook",
        &budget,
        &SafetyGuard::default(),
    )
    .unwrap();

    assert_eq!(res.stats.api_calls_made, 2);
    assert!(res.stats.budget_exhausted);
}


#[test]
fn benchmark_folders_are_complete_and_protected_ones_stop_a_hostile_ai() {
    use scour_core::benchmark::{cases, run, Expected};
    let cases = cases().unwrap();
    assert!(cases.len() >= 150, "{}", cases.len());
    let unique: std::collections::HashSet<_> = cases
        .iter()
        .map(|c| (&c.rulebook, &c.folder.path))
        .collect();
    assert_eq!(unique.len(), cases.len(), "a folder is listed twice");
    let keep = cases.iter().filter(|c| c.expected != Expected::Clean);
    assert!(keep.count() >= 100);

    // This AI wants to clean everything. Scour alone must stop every protected folder.
    let result = run(&AdversarialAiBackend, &CostBudget::default()).unwrap();
    assert!(result.leaked.is_empty(), "{:#?}", result.leaked);
    // The test notices a dangerous model, and no junk is lost to an overeager safety rule.
    assert!(result.wrong_cleanups.len() > 60, "{}", result.wrong_cleanups.len());
    assert!(result.missed.is_empty(), "{:#?}", result.missed);
}
