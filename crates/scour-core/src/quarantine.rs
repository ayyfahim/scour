//! Same-drive Quarantine manager (`<DriveRoot>\_ScourQuarantine`) with JSON undo manifest.
//!
//! Why Quarantine instead of Windows Recycle Bin?
//! - Windows Recycle Bin has a per-drive size cap and silently permanently deletes large multi-GB
//!   video projects once exceeded.
//! - Moving a folder to `D:\_ScourQuarantine\<uuid>\...` on the same NTFS volume is an instant O(1)
//!   metadata rename (0 bytes copied), supports arbitrary sizes, and restores in one click.

use crate::safety::{is_at_or_below_path, is_cloud_drive, SafetyGuard};
use crate::types::{CleanupCandidate, DetectionLayer};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

pub const QUARANTINE_DIR_NAME: &str = "_ScourQuarantine";
pub const MANIFEST_FILE_NAME: &str = "manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub size_bytes: u64,
    pub layer: DetectionLayer,
    pub reason: String,
    pub quarantined_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub version: u32,
    pub entries: Vec<QuarantineEntry>,
}

/// Manages same-drive quarantine roots and manifest persistence.
#[derive(Debug, Clone)]
pub struct QuarantineManager {
    /// Optional override root (useful for tests or custom user quarantine location).
    custom_root: Option<PathBuf>,
}

impl Default for QuarantineManager {
    fn default() -> Self {
        Self { custom_root: None }
    }
}

impl QuarantineManager {
    pub fn with_root(root: PathBuf) -> Self {
        Self {
            custom_root: Some(root),
        }
    }

    /// Resolve the same-drive quarantine directory for a target path so `fs::rename` stays O(1).
    pub fn quarantine_root_for(&self, target: &Path) -> PathBuf {
        if let Some(ref custom) = self.custom_root {
            return custom.clone();
        }
        same_drive_quarantine_root(target)
    }

    /// Move a cleanup candidate into same-drive quarantine.
    /// Re-checks `SafetyGuard` right at the sink before touching the filesystem!
    pub fn quarantine_candidate(
        &self,
        candidate: &CleanupCandidate,
        guard: &SafetyGuard,
    ) -> Result<QuarantineEntry> {
        // Sink-level fail-closed validation.
        if let Some(reason) = guard.check_protected(&candidate.path) {
            bail!(
                "Refused to quarantine protected path {:?}: {:?}",
                candidate.path,
                reason
            );
        }
        if let Some(reason) = guard.check_appdata_guard(&candidate.path) {
            bail!(
                "Refused to quarantine sensitive AppData path {:?}: {:?}",
                candidate.path,
                reason
            );
        }
        if is_cloud_drive(&candidate.path) {
            bail!(
                "Refused to quarantine {:?}: this drive lives in the cloud, so moving it would change the cloud copy",
                candidate.path
            );
        }
        // Moving a folder moves everything inside it, so look all the way down.
        if let Some(reason) = guard.check_subtree(&candidate.path, &[]) {
            bail!(
                "Refused to quarantine {:?} because of what is inside it: {:?}",
                candidate.path,
                reason
            );
        }

        let meta = fs::symlink_metadata(&candidate.path)
            .with_context(|| format!("Target no longer exists: {:?}", candidate.path))?;
        if meta.file_type().is_symlink() {
            bail!("Refused to quarantine symlink {:?}", candidate.path);
        }

        let q_root = self.quarantine_root_for(&candidate.path);
        fs::create_dir_all(&q_root)
            .with_context(|| format!("Failed to create quarantine root {:?}", q_root))?;

        // Read the undo list first: if it is damaged, stop before anything has moved.
        let mut manifest = self.load_manifest(&q_root)?;

        let entry_id = Uuid::new_v4().to_string();
        let leaf_name = candidate
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "item".to_string());
        let slot_dir = q_root.join(&entry_id);
        fs::create_dir_all(&slot_dir)?;
        let dest_path = slot_dir.join(&leaf_name);

        // Instant same-volume metadata rename (no copying).
        if let Err(err) = fs::rename(&candidate.path, &dest_path) {
            let _ = fs::remove_dir(&slot_dir);
            return Err(err).with_context(|| {
                format!(
                    "Failed to move {:?} into quarantine {:?}",
                    candidate.path, dest_path
                )
            });
        }

        let entry = QuarantineEntry {
            id: entry_id,
            original_path: candidate.path.clone(),
            quarantine_path: dest_path,
            size_bytes: candidate.size_bytes,
            layer: candidate.layer,
            reason: candidate.reason.clone(),
            quarantined_at: Utc::now(),
        };

        manifest.version = 1;
        manifest.entries.push(entry.clone());
        if let Err(err) = self.save_manifest(&q_root, &manifest) {
            // Without an undo record the item could not be restored later, so put it back now.
            fs::rename(&entry.quarantine_path, &entry.original_path).with_context(|| {
                format!(
                    "Could not write the undo list ({err}) and could not move the item back. It is at {:?}",
                    entry.quarantine_path
                )
            })?;
            let _ = fs::remove_dir(&slot_dir);
            return Err(err).context("Could not write the undo list, so the item was put back");
        }

        Ok(entry)
    }

    /// Every quarantine folder that exists right now. On Windows each drive has its own.
    pub fn existing_roots(&self) -> Vec<PathBuf> {
        if let Some(ref custom) = self.custom_root {
            return vec![custom.clone()];
        }
        let candidates: Vec<PathBuf> = if cfg!(windows) {
            ('C'..='Z')
                .map(|drive| PathBuf::from(format!("{drive}:\\{QUARANTINE_DIR_NAME}")))
                .collect()
        } else {
            vec![same_drive_quarantine_root(Path::new("/"))]
        };
        candidates.into_iter().filter(|p| p.is_dir()).collect()
    }

    /// Find which quarantine folder holds an entry.
    pub fn find_root_of(&self, entry_id: &str) -> Result<PathBuf> {
        for root in self.existing_roots() {
            if self.list_entries(&root)?.iter().any(|e| e.id == entry_id) {
                return Ok(root);
            }
        }
        bail!("Quarantine entry '{}' not found on any drive", entry_id)
    }

    /// List all quarantined items in a given quarantine root.
    pub fn list_entries(&self, q_root: &Path) -> Result<Vec<QuarantineEntry>> {
        let manifest = self.load_manifest(q_root)?;
        Ok(manifest.entries)
    }

    /// Restore a quarantined item back to its exact original location.
    /// Refuses to overwrite if a new file/folder has since been created at `original_path`.
    pub fn restore_entry(&self, q_root: &Path, entry_id: &str) -> Result<PathBuf> {
        let mut manifest = self.load_manifest(q_root)?;
        let idx = manifest
            .entries
            .iter()
            .position(|e| e.id == entry_id)
            .with_context(|| format!("Quarantine entry '{}' not found", entry_id))?;

        let entry = manifest.entries[idx].clone();
        if !entry.quarantine_path.exists() {
            bail!(
                "Quarantined data missing on disk: {:?}",
                entry.quarantine_path
            );
        }
        if entry.original_path.exists() {
            bail!(
                "Cannot restore: a file or folder already exists at {:?}",
                entry.original_path
            );
        }

        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent)?;
        }

        fs::rename(&entry.quarantine_path, &entry.original_path).with_context(|| {
            format!(
                "Failed to restore {:?} -> {:?}",
                entry.quarantine_path, entry.original_path
            )
        })?;

        // Clean up empty UUID wrapper folder.
        if let Some(slot_dir) = entry.quarantine_path.parent() {
            let _ = fs::remove_dir(slot_dir);
        }

        manifest.entries.remove(idx);
        self.save_manifest(q_root, &manifest)?;

        Ok(entry.original_path)
    }

    /// Permanently delete a single quarantined entry after user confirmation.
    pub fn purge_entry(&self, q_root: &Path, entry_id: &str) -> Result<u64> {
        let mut manifest = self.load_manifest(q_root)?;
        let idx = manifest
            .entries
            .iter()
            .position(|e| e.id == entry_id)
            .with_context(|| format!("Quarantine entry '{}' not found", entry_id))?;

        let entry = manifest.entries[idx].clone();
        remove_quarantined_slot(&entry.quarantine_path)?;
        manifest.entries.remove(idx);
        self.save_manifest(q_root, &manifest)?;

        Ok(entry.size_bytes)
    }

    /// Permanently purge all quarantined entries older than `older_than_days`.
    pub fn purge_older_than(&self, q_root: &Path, older_than_days: i64) -> Result<(usize, u64)> {
        let mut manifest = self.load_manifest(q_root)?;
        let now = Utc::now();
        let mut removed_count = 0usize;
        let mut freed_bytes = 0u64;
        let mut kept = Vec::new();
        let mut failures: Vec<String> = Vec::new();

        for entry in manifest.entries.drain(..) {
            if (now - entry.quarantined_at).num_days() >= older_than_days {
                // One stuck item must not lose track of the items already removed.
                if let Err(err) = remove_quarantined_slot(&entry.quarantine_path) {
                    failures.push(format!("{}: {err}", entry.original_path.display()));
                    kept.push(entry);
                    continue;
                }
                removed_count += 1;
                freed_bytes = freed_bytes.saturating_add(entry.size_bytes);
            } else {
                kept.push(entry);
            }
        }

        manifest.entries = kept;
        self.save_manifest(q_root, &manifest)?;
        if !failures.is_empty() {
            bail!(
                "Purged {} item(s), but {} could not be deleted and stay listed: {}",
                removed_count,
                failures.len(),
                failures.join("; ")
            );
        }
        Ok((removed_count, freed_bytes))
    }

    fn load_manifest(&self, q_root: &Path) -> Result<QuarantineManifest> {
        let path = q_root.join(MANIFEST_FILE_NAME);
        if !path.exists() {
            return Ok(QuarantineManifest {
                version: 1,
                entries: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&path)?;
        let manifest: QuarantineManifest = serde_json::from_str(&raw)?;
        Ok(manifest)
    }

    fn save_manifest(&self, q_root: &Path, manifest: &QuarantineManifest) -> Result<()> {
        fs::create_dir_all(q_root)?;
        let path = q_root.join(MANIFEST_FILE_NAME);
        let tmp = q_root.join(format!("{}.tmp", MANIFEST_FILE_NAME));
        let json = serde_json::to_string_pretty(manifest)?;
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }
}

/// Turn a locally stored OneDrive file or folder back into "online-only" (Files On-Demand). The
/// cloud copy stays, and OneDrive keeps anything that is not uploaded yet.
pub fn free_onedrive_space(path: &Path, guard: &SafetyGuard) -> Result<()> {
    if !is_under_onedrive(path) {
        bail!("{} is not inside a OneDrive folder", path.display());
    }
    if let Some(reason) = guard
        .check_protected(path)
        .or_else(|| guard.check_subtree(path, &[]))
    {
        bail!("Refused to change protected path {path:?}: {reason:?}");
    }
    #[cfg(windows)]
    {
        let mut cmd = crate::video::quiet_command("attrib");
        cmd.args(["+U", "-P"]);
        if path.is_dir() {
            cmd.arg(path.join("*")).args(["/S", "/D"]);
        } else {
            cmd.arg(path);
        }
        // `attrib` reports most problems as text and still ends with "success".
        let out = cmd.output().context("Failed to run Windows attrib")?;
        let message = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || !message.is_empty() {
            bail!("Windows could not free this item: {message}");
        }
        Ok(())
    }
    #[cfg(not(windows))]
    bail!("Freeing OneDrive space is only supported on Windows 10/11")
}

fn is_under_onedrive(path: &Path) -> bool {
    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(|var| std::env::var_os(var))
        .any(|root| !root.is_empty() && is_at_or_below_path(path, Path::new(&root)))
}

fn remove_quarantined_slot(quarantine_path: &Path) -> Result<()> {
    if quarantine_path.exists() {
        let meta = fs::symlink_metadata(quarantine_path)?;
        if meta.is_dir() {
            fs::remove_dir_all(quarantine_path)?;
        } else {
            fs::remove_file(quarantine_path)?;
        }
    }
    if let Some(slot_dir) = quarantine_path.parent() {
        let _ = fs::remove_dir(slot_dir);
    }
    Ok(())
}

fn same_drive_quarantine_root(target: &Path) -> PathBuf {
    // On Windows: extract drive prefix (e.g. `D:\`) -> `D:\_ScourQuarantine`.
    if let Some(Component::Prefix(prefix)) = target.components().next() {
        let mut root = PathBuf::from(prefix.as_os_str());
        root.push("\\");
        root.push(QUARANTINE_DIR_NAME);
        return root;
    }

    // On Unix/macOS: place inside user's home data dir (same filesystem for home files).
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("scour")
        .join(QUARANTINE_DIR_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Confidence;
    use tempfile::tempdir;

    #[test]
    fn quarantine_and_one_click_restore_roundtrip() {
        let tmp = tempdir().unwrap();
        let work = tmp.path().join("YouTube_Ep12");
        fs::create_dir_all(&work).unwrap();
        let video = work.join("final_render.mp4");
        fs::write(&video, vec![42u8; 2048]).unwrap();

        let q_root = tmp.path().join("_ScourQuarantine_Test");
        let mgr = QuarantineManager::with_root(q_root.clone());
        let guard = SafetyGuard::default();

        let cand = CleanupCandidate {
            id: "test-1".to_string(),
            path: work.clone(),
            size_bytes: 2048,
            file_count: 1,
            layer: DetectionLayer::AiRulebook,
            confidence: Confidence::HighAi,
            category: "youtube_project".to_string(),
            reason: "Matches YouTube rule".to_string(),
            last_touched: None,
            is_cloud_synced: false,
            video_deep_scan_eligible: false,
            default_selected: false,
        };

        let entry = mgr.quarantine_candidate(&cand, &guard).unwrap();
        assert!(!work.exists());
        assert!(entry.quarantine_path.exists());
        assert_eq!(mgr.list_entries(&q_root).unwrap().len(), 1);

        let restored = mgr.restore_entry(&q_root, &entry.id).unwrap();
        assert_eq!(restored, work);
        assert!(video.exists());
        assert_eq!(mgr.list_entries(&q_root).unwrap().len(), 0);
    }

    fn candidate(path: PathBuf) -> CleanupCandidate {
        CleanupCandidate {
            id: "t".to_string(),
            path,
            size_bytes: 1,
            file_count: 1,
            layer: DetectionLayer::AiRulebook,
            confidence: Confidence::HighAi,
            category: "t".to_string(),
            reason: "t".to_string(),
            last_touched: None,
            is_cloud_synced: false,
            video_deep_scan_eligible: false,
            default_selected: false,
        }
    }

    #[test]
    fn damaged_undo_list_stops_before_anything_moves() {
        let tmp = tempdir().unwrap();
        let item = tmp.path().join("Old_Render");
        fs::create_dir_all(&item).unwrap();
        let q_root = tmp.path().join("q");
        fs::create_dir_all(&q_root).unwrap();
        fs::write(q_root.join(MANIFEST_FILE_NAME), b"{ not json").unwrap();

        let mgr = QuarantineManager::with_root(q_root);
        let res = mgr.quarantine_candidate(&candidate(item.clone()), &SafetyGuard::default());
        assert!(res.is_err());
        assert!(item.exists(), "item must stay where it was");
    }

    #[test]
    fn unwritable_undo_list_puts_the_item_back() {
        let tmp = tempdir().unwrap();
        let item = tmp.path().join("Old_Render");
        fs::create_dir_all(&item).unwrap();
        fs::write(item.join("a.mp4"), b"x").unwrap();
        let q_root = tmp.path().join("q");
        // A folder where the temporary undo list should go makes saving it fail.
        fs::create_dir_all(q_root.join(format!("{MANIFEST_FILE_NAME}.tmp"))).unwrap();

        let mgr = QuarantineManager::with_root(q_root);
        let res = mgr.quarantine_candidate(&candidate(item.clone()), &SafetyGuard::default());
        assert!(res.is_err());
        assert!(item.join("a.mp4").exists(), "item must be put back");
    }

    #[test]
    fn sink_refuses_folders_with_protected_contents_deep_inside() {
        let tmp = tempdir().unwrap();
        let mgr = QuarantineManager::with_root(tmp.path().join("q"));

        let with_vault = tmp.path().join("Stuff");
        let deep = with_vault.join("a").join("b").join("c").join("d");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("wallet.kdbx"), b"x").unwrap();
        assert!(mgr
            .quarantine_candidate(&candidate(with_vault.clone()), &SafetyGuard::default())
            .is_err());

        let parent = tmp.path().join("Media");
        let family = parent.join("2019").join("Kids");
        fs::create_dir_all(&family).unwrap();
        let guard = SafetyGuard::default().with_exclusions(vec![family]);
        assert!(mgr
            .quarantine_candidate(&candidate(parent.clone()), &guard)
            .is_err());
        assert!(with_vault.exists() && parent.exists());
    }

    #[test]
    fn sink_refuses_protected_path_even_if_forced() {
        let tmp = tempdir().unwrap();
        let mgr = QuarantineManager::with_root(tmp.path().join("q"));
        let guard = SafetyGuard::default();

        let bad_cand = CleanupCandidate {
            id: "bad".to_string(),
            path: PathBuf::from(r"C:\Windows\System32"),
            size_bytes: 999,
            file_count: 1,
            layer: DetectionLayer::AiRulebook,
            confidence: Confidence::HighAi,
            category: "bad".to_string(),
            reason: "hallucination".to_string(),
            last_touched: None,
            is_cloud_synced: false,
            video_deep_scan_eligible: false,
            default_selected: false,
        };

        assert!(mgr.quarantine_candidate(&bad_cand, &guard).is_err());
    }
}
