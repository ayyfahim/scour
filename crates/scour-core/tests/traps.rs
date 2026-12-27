//! Traps: things that look like junk but are not, and tricks to get past the safety checks.
//! Each table row or test is one situation that must keep working.

use scour_core::fingerprints::{CACHEDIR_TAG_SIGNATURE, MINIDUMP_SIGNATURE, MINIDUMP_VERSION_LO};
use scour_core::quarantine::QuarantineManager;
use scour_core::rules::{load_rules, DEFAULT_WINDOWS_RULES_TOML};
use scour_core::safety::SafetyGuard;
use scour_core::types::{
    CleanupCandidate, Confidence, DetectionLayer, ScanConfig, ScanReport,
};
use scour_core::ScourEngine;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};

fn write(path: &Path, bytes: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![7u8; bytes]).unwrap();
}

fn tag(dir: &Path) {
    write(&dir.join("blob.bin"), 8192);
    fs::write(dir.join("CACHEDIR.TAG"), CACHEDIR_TAG_SIGNATURE).unwrap();
}

fn scan(root: &Path) -> ScanReport {
    let cfg = ScanConfig {
        roots: vec![root.to_path_buf()],
        min_folder_size_bytes: 1024,
        min_candidate_bytes: 1024,
        dev_artifact_min_age_days: 0,
        ..Default::default()
    };
    ScourEngine::default().scan(&cfg, false).unwrap()
}

fn found(root: &Path) -> Vec<PathBuf> {
    scan(root).candidates.into_iter().map(|c| c.path).collect()
}

fn blocked(guard: &SafetyGuard, path: &str) -> bool {
    let path = Path::new(path);
    guard.check_protected(path).is_some()
        || guard.check_appdata_guard(path).is_some()
        || guard.check_precious_vault(path).is_some()
}

#[test]
fn system_folders_stay_blocked_under_every_disguise() {
    let guard = SafetyGuard::default();
    for path in [
        r"C:\Windows",
        r"c:\wInDoWs\System32",
        r"C:/Windows/System32",
        r"C:\Windows.",
        r"C:\Windows ",
        r"C:\Windows. . .\System32",
        r"C:\\Windows\\Temp",
        r"\\?\C:\Windows",
        r"\\.\C:\Windows",
        r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows",
        r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\Windows",
        r"C:\Users\Me\..\..\Windows",
        r"C:\Users\Me\Downloads\..",
        r"C:\Users\Me\.. \..\Windows",
        r"C:\ . \Windows",
        r"\\.\PhysicalDrive0",
        r"\\?\UNC\server\share\Windows",
        r"\\server\share\Windows",
        r"C:\Users\Default.",
        r"C:\Users\Public",
        r"C:\Program Files\App",
        r"C:\Program Files (x86)\App",
        r"C:\ProgramData\Vendor",
        r"C:\$Recycle.Bin\S-1-5-21",
        r"D:\System Volume Information",
        r"C:\Recovery\WindowsRE",
        r"C:\Documents and Settings\Me",
        r"C:\pagefile.sys",
        r"C:\hiberfil.sys",
        r"C:\swapfile.sys",
        r"C:\",
        r"C:",
        r"D:\",
        r"C:\Users",
        r"C:\Users\Me",
        r"D:\Videos\clip.mp4:hidden",
        r"D:\Videos:stream:$DATA",
        r"D:\_ScourQuarantine\item",
        r"relative\folder",
        "",
        "D:\\bad\u{0}name",
    ] {
        assert!(blocked(&guard, path), "not blocked: {path:?}");
    }
}

#[test]
fn private_app_data_and_virtual_disks_stay_blocked() {
    let guard = SafetyGuard::default();
    for path in [
        r"C:\Users\Me\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
        r"C:\Users\Me\AppData\Local\Docker\wsl",
        r"D:\WSL\Ubuntu\ext4.vhdx",
        r"C:\Users\Me\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        r"C:\Users\Me\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
        r"C:\Users\Me\AppData\Local\Steam\htmlcache\Default\Network\Cookies",
        r"C:\Users\Me\AppData\Local\Steam\htmlcache\Default\Local Storage",
        r"C:\Users\Me\AppData\Roaming\Code\User\History\entry.sqlite",
        r"C:\Users\Me\AppData\Roaming\Mozilla\Firefox\Profiles\a.default\key4.db",
        r"C:\Users\Me\AppData\Local\Programs\Tool",
        r"C:\Users\Me\AppData\Roaming\App\server.pem",
    ] {
        assert!(blocked(&guard, path), "not blocked: {path:?}");
    }
}

#[test]
fn ordinary_folders_are_not_blocked_by_accident() {
    let guard = SafetyGuard::default();
    for path in [
        r"D:\Windows Tutorials\part1",
        r"D:\Program Files Backup Notes",
        r"C:\Users\Me\Downloads\old",
        r"\\server\share\Videos",
        r"\\?\UNC\server\share\Videos",
        r"C:\Users\Me\Видео\старое",
        r"D:\ユーチューブ\書き出し",
        r"D:\Fünf Käse\ep…01",
        r"C:\Users\Me\AppData\Local\Steam\htmlcache\Cache\Cache_Data",
        r"C:\Users\Me\AppData\Roaming\Code\CachedData",
    ] {
        assert!(!blocked(&guard, path), "wrongly blocked: {path:?}");
    }
}

/// Every row builds a build-folder look-alike and says whether it may be offered.
#[test]
fn build_folders_are_offered_only_when_nothing_personal_is_inside() {
    type Setup = fn(&Path);
    let rows: [(&str, &str, bool, Setup); 9] = [
        ("plain", "node_modules", true, |_| {}),
        ("nested git repo", "node_modules", false, |d| {
            write(&d.join("dep").join(".git").join("config"), 10);
        }),
        ("nested secrets", "node_modules", false, |d| write(&d.join("dep").join(".env"), 10)),
        ("no lock file", "node_modules", false, |d| {
            fs::remove_file(d.parent().unwrap().join("package-lock.json")).unwrap();
        }),
        ("no project", "node_modules", false, |d| {
            fs::remove_file(d.parent().unwrap().join("package.json")).unwrap();
        }),
        ("virtual disk inside", "node_modules", false, |d| write(&d.join("vm.vhdx"), 4096)),
        ("rust target", "target", true, |d| {
            write(&d.parent().unwrap().join("Cargo.toml"), 10);
            write(&d.join(".rustc_info.json"), 10);
        }),
        ("target without a rust project", "target", false, |d| {
            write(&d.join(".rustc_info.json"), 10);
        }),
        ("target that rust never made", "target", false, |d| {
            write(&d.parent().unwrap().join("Cargo.toml"), 10);
        }),
    ];
    for (name, leaf, expected, setup) in rows {
        let tmp = tempdir().unwrap();
        let project = tmp.path().join("project");
        let dir = project.join(leaf);
        write(&project.join("package.json"), 10);
        write(&project.join("package-lock.json"), 10);
        write(&dir.join("dep").join("index.js"), 8192);
        setup(&dir);
        assert_eq!(found(tmp.path()).contains(&dir), expected, "{name}");
    }
}

#[test]
fn cache_labels_must_be_exact() {
    let rows: [(&str, &[u8], bool); 4] = [
        ("exact", CACHEDIR_TAG_SIGNATURE, true),
        ("wrong case", b"SIGNATURE: 8a477f597d28d172789f06886806bc55", false),
        ("space in front", b" Signature: 8a477f597d28d172789f06886806bc55", false),
        ("cut short", b"Signature: 8a477f597d28d172789f06886806bc5", false),
    ];
    for (name, bytes, expected) in rows {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("SomeCache");
        tag(&dir);
        fs::write(dir.join("CACHEDIR.TAG"), bytes).unwrap();
        assert_eq!(found(tmp.path()).contains(&dir), expected, "{name}");
    }
}

#[test]
fn crash_dumps_need_the_real_header() {
    let mut real = MINIDUMP_SIGNATURE.to_vec();
    real.extend_from_slice(&MINIDUMP_VERSION_LO.to_le_bytes());
    let rows: [(&str, Vec<u8>, bool); 4] = [
        ("real.dmp", real, true),
        ("text.dmp", b"MDMP but only text".to_vec(), false),
        ("oracle.dmp", b"\x03\x00\x01EXPORT:V19".to_vec(), false),
        ("mysql.dmp", b"-- MySQL dump 10.13".to_vec(), false),
    ];
    let tmp = tempdir().unwrap();
    for (name, head, _) in &rows {
        let mut bytes = head.clone();
        bytes.resize(8192, 0);
        fs::write(tmp.path().join(name), bytes).unwrap();
    }
    let found = found(tmp.path());
    for (name, _, expected) in &rows {
        assert_eq!(found.contains(&tmp.path().join(name)), *expected, "{name}");
    }
}

#[test]
fn unicode_and_very_deep_folders_are_scanned() {
    let tmp = tempdir().unwrap();
    let mut dir = tmp.path().join("Видео ユーチューブ 🎬");
    for level in 0..8 {
        dir = dir.join(format!("level {level} é"));
    }
    let cache = dir.join("кэш");
    tag(&cache);
    assert!(found(tmp.path()).contains(&cache));
}

#[test]
fn hard_links_count_once_in_a_cache() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("LinkedCache");
    tag(&dir);
    write(&dir.join("blob.bin"), 100_000);
    for n in 0..5 {
        fs::hard_link(dir.join("blob.bin"), dir.join(format!("copy{n}.bin"))).unwrap();
    }
    let report = scan(tmp.path());
    let hit = report.candidates.iter().find(|c| c.path == dir).unwrap();
    assert!(hit.size_bytes < 2 * 100_000, "{}", hit.size_bytes);
    assert_eq!(report.stats.deduplicated_hardlinks, 5);
}

#[cfg(unix)]
#[test]
fn links_to_other_folders_are_never_followed() {
    let tmp = tempdir().unwrap();
    let outside = tempdir().unwrap();
    tag(&outside.path().join("Cache"));
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("shortcut")).unwrap();
    std::os::unix::fs::symlink(tmp.path(), tmp.path().join("loop")).unwrap();
    assert_eq!(found(tmp.path()), Vec::<PathBuf>::new());
}

fn move_to_quarantine(path: &Path, guard: &SafetyGuard, home: &TempDir) -> bool {
    let candidate = CleanupCandidate {
        id: "x".into(),
        path: path.to_path_buf(),
        size_bytes: 1,
        file_count: 1,
        layer: DetectionLayer::AiRulebook,
        confidence: Confidence::HighAi,
        category: "ai".into(),
        reason: "forced".into(),
        last_touched: None,
        is_cloud_synced: false,
        video_deep_scan_eligible: false,
        default_selected: true,
    };
    let manager = QuarantineManager::with_root(home.path().join("q"));
    manager.quarantine_candidate(&candidate, guard).is_ok()
}

/// The last check before anything moves must refuse these even when they were "approved".
#[test]
fn the_final_check_refuses_personal_contents() {
    let guard = SafetyGuard::default();
    let home = tempdir().unwrap();
    let rows = [
        ("junk", "old.bin", true),
        ("vm", "disk.vhdx", false),
        ("vault", "deep/er/secrets.kdbx", false),
    ];
    let tmp = tempdir().unwrap();
    for (name, inside, allowed) in rows {
        let dir = tmp.path().join(name);
        write(&dir.join(inside), 100);
        assert_eq!(move_to_quarantine(&dir, &guard, &home), allowed, "{name}");
        assert_eq!(dir.exists(), !allowed, "{name}");
    }

    let kept = tmp.path().join("parent");
    write(&kept.join("Family").join("a.jpg"), 100);
    let guard = guard.with_exclusions(vec![kept.join("Family")]);
    assert!(!move_to_quarantine(&kept, &guard, &home));
    assert!(kept.join("Family").join("a.jpg").exists());
}

/// Nobody can test the app on Windows every day, so the script must know the same places.
#[test]
fn the_powershell_script_knows_every_cache_rule() {
    let script = include_str!("../../../scripts/scour-dryrun.ps1");
    assert!(script.is_ascii(), "Windows PowerShell 5.1 misreads other characters");
    assert!(!DEFAULT_WINDOWS_RULES_TOML.is_empty());
    for rule in load_rules(None).unwrap() {
        for path in rule.paths {
            if path == "%TEMP%" {
                continue; // handled item by item
            }
            let path = path.replace("%LOCALAPPDATA%Low", "%USERPROFILE%\\AppData\\LocalLow");
            let (var, rest) = path[1..].split_once("%\\").unwrap();
            let expected = format!("Join-SafePath $env:{var} \"{rest}\"");
            assert!(script.contains(&expected), "{}: {expected}", rule.id);
        }
        for process in rule.processes {
            assert!(script.contains(&format!("\"{process}\"")), "{process}");
        }
    }
}

#[test]
fn login_keys_and_google_drive_cache_are_protected_on_any_drive() {
    let guard = SafetyGuard::default();
    for path in [
        r"D:\DriveFS",
        r"D:\DriveFS\1034\content_cache\d1",
        r"C:\Users\Me\AppData\Local\Google\DriveFS",
        r"D:\drivefs.\x",
        r"C:\Users\Me\.ssh",
        r"E:\old pc\.gnupg\private-keys-v1.d",
        "/home/me/.aws",
    ] {
        assert!(blocked(&guard, path), "not blocked: {path:?}");
    }
    assert!(!blocked(&guard, r"D:\DriveFS notes"));
}

#[test]
fn a_stopped_scan_gives_no_report() {
    let tmp = tempdir().unwrap();
    tag(&tmp.path().join("SomeCache"));
    let cfg = ScanConfig {
        roots: vec![tmp.path().to_path_buf()],
        ..Default::default()
    };
    cfg.progress.stop();
    let err = ScourEngine::default().scan(&cfg, false).unwrap_err();
    assert!(err.to_string().contains("stopped"), "{err}");
}

#[test]
fn installed_python_tools_are_no_cache() {
    // `uv tool install` puts a real CACHEDIR.TAG into the program folder.
    let tmp = tempdir().unwrap();
    let tool = tmp.path().join("uv").join("tools").join("some-tool");
    tag(&tool);
    write(&tool.join("pyvenv.cfg"), 10);
    assert!(found(tmp.path()).is_empty());

    // A project's own environment can be built again, so that one is still offered.
    let project = tmp.path().join("project");
    tag(&project.join(".venv"));
    write(&project.join(".venv").join("pyvenv.cfg"), 10);
    write(&project.join("requirements.txt"), 10);
    let report = scan(tmp.path());
    assert_eq!(report.candidates.len(), 1);
    assert_eq!(report.candidates[0].path, project.join(".venv"));
    assert_eq!(report.candidates[0].confidence, Confidence::RebuildableWarning);
}

#[test]
fn unknown_app_caches_are_found_four_levels_deep_but_not_private_folders() {
    let tmp = tempdir().unwrap();
    let local = tmp.path().join("AppData").join("Local");
    let cache = local.join("NewApp").join("Data").join("Cache");
    write(&cache.join("f_1"), 10);
    write(&local.join("NewApp").join("Login Data").join("x"), 10);
    let dirs = scour_core::scanner::appdata_dirs(&[local.clone()], &SafetyGuard::default());
    assert!(dirs.contains(&cache), "{dirs:?}");
    assert!(!dirs.contains(&local), "AppData itself is never a cache");
    assert!(!dirs.iter().any(|d| d.ends_with("Login Data")));
}

#[test]
fn a_users_own_folder_is_opened_but_never_offered_itself() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("me");
    tag(&home.join("Downloads").join("OldCache"));
    write(&home.join("Private").join("notes.bin"), 8192);
    write(&home.join("big.bin"), 8192);
    let guard = SafetyGuard::default()
        .with_exclusions(vec![home.join("Private")])
        .with_home_dir(home.clone());
    assert!(guard.check_protected(&home).is_some());
    let cfg = ScanConfig {
        roots: vec![home.clone()],
        min_folder_size_bytes: 1024,
        min_large_file_bytes: 1024,
        min_candidate_bytes: 1024,
        ..Default::default()
    };
    let engine = ScourEngine {
        guard,
        quarantine: QuarantineManager::default(),
    };
    let report = engine.scan(&cfg, false).unwrap();
    let paths: Vec<_> = report.candidates.iter().map(|c| c.path.clone()).collect();
    assert_eq!(paths, [home.join("Downloads").join("OldCache")]);
    assert_eq!(report.top_level_dirs, [home.join("Downloads")]);
    assert_eq!(report.loose_files.len(), 1);

    // With the normal limits, a loose file counts from 10 MB on.
    let trace = home.join("trace.gz");
    fs::File::create(&trace).unwrap().set_len(11 * 1024 * 1024).unwrap();
    let cfg = ScanConfig {
        roots: vec![home],
        ..Default::default()
    };
    let loose = engine.scan(&cfg, false).unwrap().loose_files;
    assert_eq!(loose.iter().map(|f| &f.path).collect::<Vec<_>>(), [&trace]);
}

#[test]
fn the_ai_never_judges_where_programs_keep_their_files() {
    let guard = SafetyGuard::default();
    for path in [
        r"C:\Users\Me\AppData\Local\SomeApp",
        r"C:\Users\Me\AppData",
        r"C:\Users\Me\.vscode\extensions",
        r"D:\Old PC\Users\Me\AppData\Roaming",
    ] {
        assert!(guard.is_app_storage(Path::new(path)), "{path}");
    }
    for path in [
        r"C:\Users\Me\Downloads\.hidden",
        r"D:\Projects\shop\.next",
        r"C:\Users\Me\Videos",
    ] {
        assert!(!guard.is_app_storage(Path::new(path)), "{path}");
    }
    assert!(blocked(&guard, r"C:\Users\Me\NTUSER.DAT"));
}
