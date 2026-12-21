//! Layer 1: Deterministic, community-editable TOML cache rules.

use crate::safety::{is_cache_owner_idle, SafetyGuard};
use crate::scanner::effective_touch_time;
use crate::types::{CleanupCandidate, Confidence, DetectionLayer};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use walkdir::WalkDir;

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

/// Evaluate Layer 1 deterministic cache rules safely against the local filesystem.
pub fn evaluate_rules(
    rules: &[CacheRule],
    guard: &SafetyGuard,
    min_candidate_bytes: u64,
) -> Vec<CleanupCandidate> {
    let mut candidates = Vec::new();
    let now = Utc::now();

    for rule in rules {
        let mut matched_paths = Vec::new();
        for pattern in &rule.paths {
            matched_paths.extend(expand_env_and_wildcards(pattern));
        }

        for target in matched_paths {
            if !target.exists() {
                continue;
            }
            if guard.check_protected(&target).is_some()
                || guard.check_appdata_guard(&target).is_some()
                || guard.check_precious_vault(&target).is_some()
            {
                continue;
            }

            let lock_path = rule
                .lockfile_relative
                .as_ref()
                .map(|rel| target.join(rel));

            // Fail-closed: if owning app is running or lockfile is locked, skip cleanly.
            if !is_cache_owner_idle(&rule.processes, lock_path.as_deref()) {
                continue;
            }

            let (size_bytes, file_count, newest_touch) = measure_dir_safe(&target);
            if size_bytes < min_candidate_bytes {
                continue;
            }

            if rule.min_age_days > 0 {
                if let Some(dt) = newest_touch {
                    if (now - dt).num_days() < rule.min_age_days {
                        continue;
                    }
                }
            }

            let confidence = match rule.risk.as_str() {
                "rebuildable_stutter" | "rebuildable" => Confidence::RebuildableWarning,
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

    candidates
}

/// Expand Windows `%VAR%` environment placeholders and bounded single-level `*` wildcards.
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

    // Bounded single-segment wildcard expansion (max 128 profiles, never follows symlinks).
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let parts: Vec<&str> = normalized.split(sep).collect();
    let mut current = vec![PathBuf::new()];

    for (idx, part) in parts.iter().enumerate() {
        if *part == "*" {
            let mut next = Vec::new();
            for base in &current {
                if let Ok(rd) = fs::read_dir(base) {
                    for entry in rd.flatten().take(128) {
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

fn measure_dir_safe(path: &Path) -> (u64, u64, Option<chrono::DateTime<Utc>>) {
    if path.is_file() {
        if let Ok(meta) = fs::symlink_metadata(path) {
            return (meta.len(), 1, effective_touch_time(&meta));
        }
        return (0, 0, None);
    }

    let mut total = 0u64;
    let mut count = 0u64;
    let mut newest: Option<chrono::DateTime<Utc>> = None;

    for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
                count += 1;
                if let Some(t) = effective_touch_time(&meta) {
                    newest = Some(newest.map_or(t, |cur| cur.max(t)));
                }
            }
        }
    }

    (total, count, newest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_windows_rules_parse_cleanly() {
        let rules = load_rules(None).expect("embedded rules must parse");
        assert!(rules.len() >= 10);
        assert!(rules.iter().any(|r| r.id == "chromium-browsers-cache"));
        assert!(rules.iter().any(|r| r.id == "gpu-shader-caches"));
    }
}
