//! Layer 1: Deterministic, community-editable TOML cache rules.

use crate::fingerprints::dir_contains_precious_markers;
use crate::leftovers::{holds_logins, protected_contents, WHY_IN_USE, WHY_PROTECTED};
use crate::safety::{is_cache_owner_idle, SafetyGuard};
use crate::scanner::measure_tree;
use crate::types::{keep_going, CleanupCandidate, Confidence, DetectionLayer, HeldBack};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Embedded default Layer 1 Windows cache definitions.
pub const DEFAULT_WINDOWS_RULES_TOML: &str = include_str!("../../../rules/windows_caches.toml");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleFile {
    pub rule: Vec<CacheRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CacheRule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub lockfile_relative: Option<String>,
    #[serde(default)]
    pub min_age_days: i64,
    /// Evaluate each item directly inside `%TEMP%` instead of the folder as a whole.
    #[serde(default)]
    pub children_only: bool,
    #[serde(default)]
    pub default_selected: bool,
    #[serde(default = "default_risk")]
    pub risk: String,
    #[serde(default)]
    pub description: String,
}

fn default_risk() -> String {
    "safe".to_string()
}

/// Load the embedded ruleset (and optionally merge a custom user TOML file).
pub fn load_rules(custom_toml: Option<&Path>) -> anyhow::Result<Vec<CacheRule>> {
    let mut parsed: RuleFile = toml::from_str(DEFAULT_WINDOWS_RULES_TOML)?;
    if let Some(custom_path) = custom_toml {
        let content = fs::read_to_string(custom_path)?;
        let extra: RuleFile = toml::from_str(&content)?;
        parsed.rule.extend(extra.rule);
    }
    Ok(parsed.rule)
}

/// Items inside Temp are often in use. Only the big ones are worth a line in the "held back" list.
const MIN_HELD_TEMP_BYTES: u64 = 50 * 1024 * 1024;

/// Evaluate Layer 1 deterministic cache rules safely against the local filesystem.
pub fn evaluate_rules(
    rules: &[CacheRule],
    guard: &SafetyGuard,
    min_candidate_bytes: u64,
) -> Vec<CleanupCandidate> {
    evaluate_rules_with_held(rules, guard, min_candidate_bytes).0
}

/// Like `evaluate_rules`, and also tells what the rules found but do not offer, and why.
pub fn evaluate_rules_with_held(
    rules: &[CacheRule],
    guard: &SafetyGuard,
    min_candidate_bytes: u64,
) -> (Vec<CleanupCandidate>, Vec<HeldBack>) {
    let mut candidates = Vec::new();
    let mut held_back = Vec::new();
    let now = Utc::now();

    for rule in rules {
        let mut matched_paths = Vec::new();
        for pattern in &rule.paths {
            matched_paths.extend(expand_env_and_wildcards(pattern));
        }

        if rule.children_only {
            matched_paths = matched_paths
                .iter()
                .filter(|p| guard.is_user_temp_root(p))
                .flat_map(|p| temp_children(p))
                .collect();
        }

        for target in matched_paths {
            if !keep_going() {
                return (candidates, held_back);
            }
            if !target.exists() {
                continue;
            }
            if guard.check_protected(&target).is_some() || guard.contains_user_exclusion(&target) {
                continue;
            }

            let lock_path = rule
                .lockfile_relative
                .as_ref()
                .map(|rel| target.join(rel));

            // Fail-closed: if owning app is running or lockfile is locked, it is only shown.
            let mut held = if protected_contents(guard, &target).is_some() {
                Some(WHY_PROTECTED.to_string())
            } else if rule.risk == "review" && holds_logins(&target) {
                Some("A browser login is stored inside.".to_string())
            } else if !is_cache_owner_idle(&rule.processes, lock_path.as_deref()) {
                Some(WHY_IN_USE.to_string())
            } else {
                None
            };

            let (size_bytes, file_count, newest_touch) = measure_tree(&target);
            if size_bytes < min_candidate_bytes {
                continue;
            }

            let is_young = newest_touch.is_some_and(|t| (now - t).num_days() < rule.min_age_days);
            if held.is_none() && rule.min_age_days > 0 && is_young {
                held = Some(format!("Used in the last {} days.", rule.min_age_days));
            }
            if let Some(held) = held {
                if !rule.children_only || size_bytes >= MIN_HELD_TEMP_BYTES {
                    held_back.push(HeldBack {
                        path: target,
                        size_bytes,
                        file_count,
                        last_touched: newest_touch,
                        reason: format!("{}. {held}", rule.name),
                    });
                }
                continue;
            }

            let confidence = match rule.risk.as_str() {
                "rebuildable_stutter" | "rebuildable" => Confidence::RebuildableWarning,
                "review" => Confidence::ReviewRequired,
                _ => Confidence::HighSafe,
            };

            candidates.push(CleanupCandidate {
                id: Uuid::new_v4().to_string(),
                path: target,
                size_bytes,
                file_count,
                layer: DetectionLayer::KnownRule,
                confidence,
                category: rule.category.clone(),
                reason: format!("{} — {}", rule.name, rule.description),
                last_touched: newest_touch,
                is_cloud_synced: false,
                video_deep_scan_eligible: false,
                default_selected: rule.default_selected && confidence == Confidence::HighSafe,
            });
        }
    }

    (candidates, held_back)
}

/// Items directly inside Temp that may be offered. Links are ignored, and so is anything holding a
/// Git repository or keys, because people do park real work in Temp.
fn temp_children(temp: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(temp) else {
        return Vec::new();
    };
    entries
        .flatten()
        .take_while(|_| keep_going())
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
        .map(|e| e.path())
        .filter(|p| !p.is_dir() || !dir_contains_precious_markers(p))
        .collect()
}

/// Expand Windows `%VAR%` environment placeholders and bounded `*` wildcards. A `*` stands for a whole
/// folder name or for a part of one (`AndroidStudio*`), never for several levels.
pub fn expand_env_and_wildcards(pattern: &str) -> Vec<PathBuf> {
    let expanded = expand_windows_env_vars(pattern);
    if expanded.contains('%') {
        // Unresolved env var (e.g. Windows rule evaluated on Linux) -> nothing matched.
        return Vec::new();
    }

    let normalized = if cfg!(windows) {
        expanded
    } else {
        expanded.replace('\\', "/")
    };

    if !normalized.contains('*') {
        return vec![PathBuf::from(normalized)];
    }

    // Bounded single-segment wildcard expansion (max 256 matches per folder, never follows symlinks).
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let parts: Vec<&str> = normalized.split(sep).collect();
    let mut current = vec![PathBuf::new()];

    for (idx, part) in parts.iter().enumerate() {
        if let Some((starts, ends)) = part.split_once('*') {
            let (starts, ends) = (starts.to_lowercase(), ends.to_lowercase());
            let fits = |name: &str| {
                let name = name.to_lowercase();
                name.len() >= starts.len() + ends.len()
                    && name.starts_with(&starts)
                    && name.ends_with(&ends)
            };
            let mut next = Vec::new();
            for base in &current {
                if let Ok(rd) = fs::read_dir(base) {
                    let hits = rd.flatten().filter(|e| fits(&e.file_name().to_string_lossy()));
                    for entry in hits.take(256) {
                        if let Ok(ft) = entry.file_type() {
                            if ft.is_dir() && !ft.is_symlink() {
                                next.push(entry.path());
                            }
                        }
                    }
                }
            }
            current = next;
        } else {
            for base in &mut current {
                if idx == 0 && cfg!(windows) && part.ends_with(':') {
                    *base = PathBuf::from(format!("{}\\", part));
                } else if idx == 0 && part.is_empty() && !cfg!(windows) {
                    *base = PathBuf::from("/");
                } else if !part.is_empty() {
                    base.push(part);
                }
            }
        }
    }

    current
}

fn expand_windows_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    let replacements = [
        ("%TEMP%", std::env::var("TEMP").or_else(|_| std::env::var("TMP")).ok()),
        ("%LOCALAPPDATA%", std::env::var("LOCALAPPDATA").ok()),
        ("%APPDATA%", std::env::var("APPDATA").ok()),
        (
            "%USERPROFILE%",
            std::env::var("USERPROFILE")
                .ok()
                .or_else(|| dirs::home_dir().map(|p| p.to_string_lossy().to_string())),
        ),
    ];

    for (token, val) in replacements {
        if let Some(v) = val {
            out = out.replace(token, &v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_windows_rules_parse_cleanly() {
        let rules = load_rules(None).expect("embedded rules must parse");
        assert!(rules.len() >= 10);
        // An open Chrome must not hold back the other browsers.
        for browser in ["chrome", "msedge", "brave", "vivaldi"] {
            let own: Vec<_> = rules
                .iter()
                .filter(|r| r.processes.iter().any(|p| p == browser))
                .collect();
            assert!(!own.is_empty(), "{browser}");
            assert!(own.iter().all(|r| r.processes.len() == 1), "{browser}");
        }
        assert!(rules.iter().any(|r| r.id == "gpu-shader-caches"));
        assert!(rules
            .iter()
            .any(|r| r.id == "windows-user-temp" && r.children_only));
    }

    fn rule(path: &Path, children_only: bool) -> CacheRule {
        CacheRule {
            id: "test".into(),
            name: "Test".into(),
            category: "system".into(),
            paths: vec![path.to_string_lossy().to_string()],
            processes: Vec::new(),
            lockfile_relative: None,
            min_age_days: 0,
            children_only,
            default_selected: true,
            risk: "safe".into(),
            description: String::new(),
        }
    }

    #[test]
    fn temp_rule_offers_old_items_but_never_temp_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let temp = tmp.path().join("AppData").join("Local").join("Temp");
        for dir in ["installer", "browser_profile", "my_repo/.git"] {
            fs::create_dir_all(temp.join(dir)).unwrap();
        }
        // A leftover installer is full of .exe/.dll files and must still be offered.
        fs::write(temp.join("installer").join("setup.exe"), vec![0u8; 4096]).unwrap();
        fs::write(temp.join("installer").join("helper.dll"), vec![0u8; 4096]).unwrap();
        fs::write(temp.join("dump.db"), vec![0u8; 4096]).unwrap();
        fs::write(temp.join("browser_profile").join("Cookies"), vec![0u8; 4096]).unwrap();
        fs::write(temp.join("my_repo").join("main.rs"), vec![0u8; 4096]).unwrap();

        let guard = SafetyGuard::default().with_user_temp(&temp);
        let found: Vec<PathBuf> = evaluate_rules(&[rule(&temp, true)], &guard, 1024)
            .into_iter()
            .map(|c| c.path)
            .collect();

        assert!(found.contains(&temp.join("installer")), "{found:?}");
        assert!(!found.contains(&temp.join("dump.db")), "{found:?}");
        assert_eq!(found.len(), 1, "{found:?}");

        // The same folder contents outside Temp stay protected.
        let other = tmp.path().join("AppData").join("Local").join("SomeApp");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("app.exe"), vec![0u8; 4096]).unwrap();
        assert!(evaluate_rules(&[rule(&other, false)], &guard, 1024).is_empty());
    }

    #[test]
    fn firefox_cache_rule_finds_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp
            .path()
            .join("AppData/Local/Mozilla/Firefox/Profiles/ab12.default/cache2");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("index"), vec![0u8; 4096]).unwrap();
        let guard = SafetyGuard::default();
        let found = evaluate_rules(&[rule(&cache, false)], &guard, 1024);
        assert_eq!(found.len(), 1);
    }
}
