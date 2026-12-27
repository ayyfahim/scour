//! Leftovers: what is offered, what is only shown, and what is left alone.
//! `scripts/test-scour-dryrun.ps1` checks the same situations with the PowerShell script.

use scour_core::leftovers::{detect_leftovers, find_exact_copies, Leftovers};
use scour_core::rules::{evaluate_rules_with_held, expand_env_and_wildcards, CacheRule};
use scour_core::scanner::scan_roots;
use scour_core::types::{Confidence, ScanConfig, ScanProgress};
use scour_core::safety::SafetyGuard;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const KB: usize = 1024;

fn write(path: &Path, size: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![7u8; size]).unwrap();
}

fn look(root: &Path) -> Leftovers {
    let config = ScanConfig {
        roots: vec![root.to_path_buf()],
        min_folder_size_bytes: KB as u64,
        ..Default::default()
    };
    let guard = SafetyGuard::default();
    let walk = scan_roots(&config, &guard);
    let progress = ScanProgress::default();
    detect_leftovers(&walk.all_dirs, &walk.folders, &guard, KB as u64, &progress)
}

fn offered(l: &Leftovers) -> Vec<PathBuf> {
    assert!(l.offered.iter().all(|c| !c.default_selected));
    assert!(l.offered.iter().all(|c| c.confidence != Confidence::HighSafe));
    let mut paths: Vec<PathBuf> = l.offered.iter().map(|c| c.path.clone()).collect();
    paths.sort();
    paths
}

fn held(l: &Leftovers) -> Vec<PathBuf> {
    l.held_back.iter().map(|h| h.path.clone()).collect()
}

#[test]
fn old_app_versions_are_offered_but_never_the_newest() {
    let tmp = tempdir().unwrap();
    let local = tmp.path().join("AppData").join("Local");
    for version in ["app-1.2.9", "app-1.2.10"] {
        write(&local.join("Acme").join(version).join("acme.exe"), 4 * KB);
        write(&local.join("Vaulted").join(version).join("acme.exe"), 4 * KB);
    }
    // A database inside keeps the whole folder.
    write(&local.join("Vaulted/app-1.2.9/data/user.sqlite"), 10);
    // Toolchains keep several versions on purpose.
    for version in ["20.1.0", "22.1.0"] {
        write(&local.join("node").join(version).join("node.exe"), 4 * KB);
    }
    // The newer one looks half downloaded.
    write(&local.join("Half/3.1.0/a.exe"), 9 * KB);
    write(&local.join("Half/3.2.0/a.exe"), 10);

    let found = look(tmp.path());
    assert_eq!(offered(&found), [local.join("Acme").join("app-1.2.9")]);
    assert_eq!(held(&found), [local.join("Vaulted").join("app-1.2.9")]);
}

#[test]
fn updater_and_installer_downloads() {
    let tmp = tempdir().unwrap();
    let local = tmp.path().join("AppData").join("Local");
    write(&local.join("acme-updater/pending/setup.exe"), 4 * KB);
    write(&local.join("other-updater/installer.exe"), 4 * KB);
    write(&local.join("other-updater/settings.json"), 10);
    write(&local.join("Acme/new/pkg.msix"), 4 * KB);
    write(&local.join("Acme/new/validator"), 10);

    let found = look(tmp.path());
    assert_eq!(offered(&found), [local.join("acme-updater")]);
    // Downloaded just now, so it may still be waiting to be installed.
    assert_eq!(held(&found), [local.join("Acme").join("new")]);
}

#[test]
fn copies_archives_and_rejected_files_need_proof() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("stuff");
    write(&root.join("repo.backup-20260101/a.bin"), 4 * KB);
    write(&root.join("repo/a.bin"), 4 * KB);
    write(&root.join("alone.bak"), 4 * KB);
    write(&root.join("clip.mp4.rejected-dark"), 4 * KB);
    write(&root.join("tool.zip"), 4 * KB);
    write(&root.join("tool/t.bin"), 6 * KB);
    write(&root.join("notes.zip"), 4 * KB);
    write(&root.join("notes/n.txt"), 10);

    let expected = ["clip.mp4.rejected-dark", "repo.backup-20260101", "tool.zip"];
    assert_eq!(offered(&look(&root)), expected.map(|n| root.join(n)));
}

#[test]
fn video_work_folders_only_next_to_finished_videos() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("videos");
    write(&root.join("Ep1/final.mp4"), 4 * KB);
    write(&root.join("Ep1/edit/part.mp4"), 6 * KB);
    write(&root.join("Ep2/edit/only.mp4"), 6 * KB);
    assert_eq!(offered(&look(&root)), [root.join("Ep1").join("edit")]);
}

#[test]
fn exact_copies_are_only_shown() {
    let tmp = tempdir().unwrap();
    let (a, b, c) = (
        tmp.path().join("tool.exe"),
        tmp.path().join("kit").join("tool.exe"),
        tmp.path().join("other.exe"),
    );
    write(&a, 300 * KB);
    write(&b, 300 * KB);
    // Same size, and different only at a place that the quick sample does not see.
    let mut bytes = vec![7u8; 300 * KB];
    bytes[100 * KB] = 8;
    fs::write(&c, bytes).unwrap();

    let size = 300 * KB as u64;
    let files = [(a.clone(), size), (b, size), (c, size)];
    let found = find_exact_copies(&files, &SafetyGuard::default(), &ScanProgress::default());
    assert_eq!(found.iter().map(|h| &h.path).collect::<Vec<_>>(), [&a]);
}

fn rule(path: &Path, risk: &str, min_age_days: i64) -> CacheRule {
    CacheRule {
        id: "test".into(),
        name: "Test".into(),
        category: "test".into(),
        paths: vec![path.to_string_lossy().to_string()],
        processes: Vec::new(),
        lockfile_relative: None,
        min_age_days,
        children_only: false,
        default_selected: true,
        risk: risk.into(),
        description: String::new(),
    }
}

#[test]
fn rules_say_why_something_is_held_back() {
    let tmp = tempdir().unwrap();
    let cache = tmp.path().join("cache");
    write(&cache.join("normal/x.bin"), 4 * KB);
    write(&cache.join("browser/Default/Cookies"), 4 * KB);
    let guard = SafetyGuard::default();

    let review = rule(&cache.join("*"), "review", 0);
    let (found, held) = evaluate_rules_with_held(&[review], &guard, 1);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].path, cache.join("normal"));
    assert_eq!(found[0].confidence, Confidence::ReviewRequired);
    assert!(!found[0].default_selected);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].path, cache.join("browser"));

    let fresh = rule(&cache.join("normal"), "rebuildable", 7);
    let (found, held) = evaluate_rules_with_held(&[fresh], &guard, 1);
    assert!(found.is_empty());
    assert!(held[0].reason.contains("7 days"), "{}", held[0].reason);
}

#[test]
fn a_star_can_stand_inside_a_name() {
    let tmp = tempdir().unwrap();
    for dir in ["Studio2026.1/caches", "Studio/caches", "Other/caches", "Studio9/index"] {
        fs::create_dir_all(tmp.path().join(dir)).unwrap();
    }
    let pattern = tmp.path().join("Studio*").join("caches");
    let mut found = expand_env_and_wildcards(&pattern.to_string_lossy());
    found.retain(|p| p.exists());
    found.sort();
    let expected = ["Studio", "Studio2026.1"].map(|d| tmp.path().join(d).join("caches"));
    assert_eq!(found, expected);
}

/// Portable browsers outside AppData. (On Windows the test folder itself sits in AppData.)
#[cfg(not(windows))]
#[test]
fn firefox_type_cache_is_checked_by_content() {
    use scour_core::fingerprints::detect_structural_caches;
    let tmp = tempdir().unwrap();
    let real = tmp.path().join("p1").join("cache2");
    write(&real.join("entries/0123456789ABCDEF0123456789ABCDEF01234567"), 4 * KB);
    let fake = tmp.path().join("p2").join("cache2");
    write(&fake.join("entries/precious.txt"), 4 * KB);
    for dir in [&real, &fake] {
        fs::write(dir.join("index"), [0, 0, 0, 13, 1, 2]).unwrap();
    }
    let guard = SafetyGuard::default();
    let dirs = [real.clone(), fake];
    let found = detect_structural_caches(&dirs, &guard, 1, 0, &ScanProgress::default());
    assert_eq!(found.iter().map(|c| &c.path).collect::<Vec<_>>(), [&real]);
}
