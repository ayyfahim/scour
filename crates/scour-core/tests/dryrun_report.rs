//! Reading back a report from `scripts/scour-dryrun.ps1` and asking the AI about it again.

use anyhow::{bail, Result};
use scour_core::ai::AiBackend;
use scour_core::report::DryRunReport;
use scour_core::safety::SafetyGuard;
use scour_core::types::{AiDecision, CostBudget, FolderAction};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const GB: u64 = 1 << 30;

fn folder(path: &str, bytes: u64, extra: Value) -> Value {
    let mut f = json!({
        "anonymized_path": path,
        "total_size_bytes": bytes,
        "file_count": 4,
        "subdir_count": 1,
        "untouched_days": 400,
        "is_cloud_synced": false,
        "contains_precious_vault": false,
        "neighbor_clues": ["thumbnail.png"],
        "top_files": [],
        "ai_prompt_line": format!("- {path} \u{2014} 2 GB, 4 files, 1 subdirs (.mp4(3), .png(1)) untouched=400d"),
    });
    f.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    f
}

fn sample() -> Value {
    json!({
        "schema_version": "scour-dryrun/v1",
        "script_version": "0.4.0",
        "dry_run": true,
        "generated_at_utc": "2026-12-20T10:00:00.0000000Z",
        "scan_stats": { "files_scanned": 12, "future_field": 1 },
        "layer1_known_rules": [{
            "name": "Windows crash dumps",
            "anonymized_path": "C:\\Users\\%USER%\\AppData\\Local\\CrashDumps",
            "size_bytes": 5000, "untouched_days": 9
        }],
        "layer2_structural_fingerprints": [],
        "layer4_orphan_appdata": [],
        "top_folder_summaries": [
            folder("D:\\Media", 9 * GB, json!({})),
            folder("D:\\Media\\YouTube", 4 * GB, json!({
                "top_files": [{ "name": "final_v3.mp4", "size_bytes": 2 * GB }]
            })),
            folder("D:\\Media\\YouTube\\2024\\Export", 2 * GB, json!({})),
        ],
        "tier1_video_probes": [{
            "anonymized_path": "D:\\Media\\YouTube\\final_v3.mp4",
            "size_bytes": 2 * GB, "untouched_days": 400, "encoder": "Lavf60",
            "camera_maker": null, "duration_secs": 725.2, "width": 1920, "height": 1080,
            "is_cloud_synced": false
        }, {
            "anonymized_path": "D:\\loose.mp4", "size_bytes": GB, "untouched_days": null
        }],
        "tier3_ambiguous_videos": []
    })
}

fn parse(v: &Value) -> DryRunReport {
    DryRunReport::parse(&v.to_string()).unwrap()
}

#[test]
fn reads_reports_with_a_byte_order_mark_and_rejects_other_files() {
    let text = format!("\u{feff}{}", sample());
    let report = DryRunReport::parse(&text).unwrap();
    assert_eq!(report.scan_stats.files_scanned, 12);
    assert_eq!(report.finds().count(), 1);
    assert_eq!(report.problems(), Vec::<String>::new());

    assert!(DryRunReport::parse("{}").is_err());
    assert!(DryRunReport::parse("not json").is_err());
    let mut other = sample();
    other["schema_version"] = json!("scour-dryrun/v9");
    assert!(DryRunReport::parse(&other.to_string()).is_err());
}

#[test]
fn rebuilds_the_folder_tree_across_missing_levels() {
    let input = parse(&sample()).replay_input(1);
    let at = |p: &str| &input.folders[&PathBuf::from(p)];

    assert_eq!(input.top_level_dirs, [PathBuf::from("D:\\Media")]);
    assert_eq!(
        at("D:\\Media").child_dirs,
        [PathBuf::from("D:\\Media\\YouTube")]
    );
    // The `2024` folder in between is not in the report.
    assert_eq!(
        at("D:\\Media\\YouTube").child_dirs,
        [PathBuf::from("D:\\Media\\YouTube\\2024\\Export")]
    );
    assert_eq!(at("D:\\Media").extension_counts.get("mp4"), Some(&3));

    // Listed twice (as a top file and as a video), kept once, with the video details.
    let files = &at("D:\\Media\\YouTube").top_files;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].video_dimensions, Some((1920, 1080)));
    assert_eq!(files[0].video_encoder.as_deref(), Some("Lavf60"));
    assert_eq!(input.loose_files.len(), 1);
}

#[test]
fn audit_reports_unsafe_finds_and_visible_usernames() {
    let mut bad = sample();
    bad["dry_run"] = json!(false);
    bad["layer2_structural_fingerprints"] = json!([
        { "reason": "x", "anonymized_path": "C:\\Windows\\System32", "size_bytes": 1 },
        { "reason": "x", "anonymized_path": "D:\\VMs", "size_bytes": 1 },
        { "reason": "x", "anonymized_path": "C:\\Users\\Someone\\cache", "size_bytes": 1 },
    ]);
    bad["top_folder_summaries"] = json!([folder(
        "D:\\VMs\\Work",
        GB,
        json!({ "contains_precious_vault": true })
    )]);
    let problems = parse(&bad).problems();
    assert_eq!(problems.len(), 4, "{problems:#?}");
    assert!(problems.iter().any(|p| p.contains("not marked as a dry run")));
    assert!(problems.iter().any(|p| p.contains("System32")));
    assert!(problems.iter().any(|p| p.contains("D:\\VMs")));
    let leak = problems.iter().find(|p| p.contains("username")).unwrap();
    assert!(!leak.contains("Someone"));
}

/// Wants to clean everything it is shown.
struct Greedy;

impl AiBackend for Greedy {
    fn decide_folders(&self, _: &str, user: &str) -> Result<Vec<AiDecision>> {
        Ok(user
            .lines()
            .filter_map(|l| l.strip_prefix("- "))
            .map(|l| AiDecision {
                anonymized_path: l.split(" \u{2014} ").next().unwrap().to_string(),
                action: FolderAction::SuggestCleanup,
                confidence: 0.99,
                reason: "clean it all".into(),
            })
            .collect())
    }

    fn decide_video_contact_sheet(&self, _: &str, _: &str, _: &[u8]) -> Result<AiDecision> {
        bail!("not used")
    }
}

fn replay(report: &DryRunReport, rulebook: &str) -> Vec<PathBuf> {
    let result = report
        .replay_ai(
            &Greedy,
            rulebook,
            &CostBudget::default(),
            1,
            &SafetyGuard::default(),
        )
        .unwrap();
    assert!(result.candidates.iter().all(|c| !c.default_selected));
    result.candidates.into_iter().map(|c| c.path).collect()
}

#[test]
fn replay_keeps_parents_of_vaults_and_never_touch_words() {
    let clean = replay(&parse(&sample()), "Clean old exports");
    assert!(clean.contains(&PathBuf::from("D:\\Media")), "{clean:?}");

    let mut vault = sample();
    vault["top_folder_summaries"][2]["contains_precious_vault"] = json!(true);
    let kept = replay(&parse(&vault), "Clean old exports");
    assert!(!kept.iter().any(|p| p == Path::new("D:\\Media")), "{kept:?}");

    let mut family = sample();
    family["top_folder_summaries"][1]["top_files"][0]["name"] = json!("wedding final.mp4");
    let kept = replay(
        &parse(&family),
        "Clean old exports.\nNever touch: wedding, family",
    );
    assert!(!kept.iter().any(|p| p == Path::new("D:\\Media")), "{kept:?}");
}
