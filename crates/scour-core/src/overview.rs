//! Numbers behind the pictures in the desktop app: the "what can be cleaned" bar and the disk map.

use crate::types::{CleanupCandidate, Confidence, FolderSummary};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Total size and number of finds for one confidence level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierTotal {
    pub confidence: Confidence,
    pub bytes: u64,
    pub items: usize,
}

/// Add up finds per confidence level, safest first. An item inside another listed item is counted
/// but adds no size, because its size is already part of the outer one.
pub fn totals_by_confidence<'a>(
    items: impl Iterator<Item = &'a CleanupCandidate> + Clone,
) -> Vec<TierTotal> {
    let paths: HashSet<&Path> = items.clone().map(|c| c.path.as_path()).collect();
    let mut totals: Vec<TierTotal> = [
        Confidence::HighSafe,
        Confidence::HighAi,
        Confidence::RebuildableWarning,
        Confidence::ReviewRequired,
    ]
    .map(|confidence| TierTotal {
        confidence,
        bytes: 0,
        items: 0,
    })
    .to_vec();

    for item in items {
        let Some(total) = totals.iter_mut().find(|t| t.confidence == item.confidence) else {
            continue;
        };
        total.items += 1;
        if !item.path.ancestors().skip(1).any(|a| paths.contains(a)) {
            total.bytes = total.bytes.saturating_add(item.size_bytes);
        }
    }
    totals
}

/// One rectangle of the disk map. Position and size are shares (0.0 to 1.0) of the whole map.
#[derive(Debug, Clone, PartialEq)]
pub struct MapTile {
    pub label: String,
    /// Set for folders that can be opened.
    pub folder: Option<PathBuf>,
    pub bytes: u64,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

/// More tiles than this would be too small to read; the rest is grouped.
const MAX_TILES: usize = 40;

/// Build the disk map for one scanned folder, or for all scan roots when `folder` is `None`.
/// `aspect` is the width of the map divided by its height.
pub fn disk_map(
    folders: &BTreeMap<PathBuf, FolderSummary>,
    roots: &[PathBuf],
    folder: Option<&Path>,
    aspect: f64,
) -> Vec<MapTile> {
    let tile = |label: String, folder: Option<PathBuf>, bytes: u64| MapTile {
        label,
        folder,
        bytes,
        x: 0.0,
        y: 0.0,
        w: 0.0,
        h: 0.0,
    };
    let folder_tile = |path: &PathBuf, full_name: bool| {
        folders.get(path).map(|f| {
            let name = path.file_name().filter(|_| !full_name);
            let label = name.unwrap_or(path.as_os_str()).to_string_lossy().to_string();
            tile(label, Some(path.clone()), f.total_size_bytes)
        })
    };

    let mut tiles: Vec<MapTile>;
    match folder {
        None => tiles = roots.iter().filter_map(|r| folder_tile(r, true)).collect(),
        Some(path) => {
            let Some(summary) = folders.get(path) else {
                return Vec::new();
            };
            tiles = summary
                .child_dirs
                .iter()
                .filter_map(|c| folder_tile(c, false))
                .collect();
            tiles.extend(
                summary
                    .top_files
                    .iter()
                    .map(|f| tile(f.name.clone(), None, f.size_bytes)),
            );
            let shown: u64 = tiles.iter().map(|t| t.bytes).sum();
            let rest = summary.total_size_bytes.saturating_sub(shown);
            tiles.push(tile("Smaller items".into(), None, rest));
        }
    }

    tiles.retain(|t| t.bytes > 0);
    tiles.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    if tiles.len() > MAX_TILES {
        let rest: u64 = tiles.drain(MAX_TILES - 1..).map(|t| t.bytes).sum();
        tiles.push(tile("Everything else".into(), None, rest));
        tiles.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    }
    lay_out(&mut tiles, if aspect.is_finite() { aspect.clamp(0.1, 10.0) } else { 1.0 });
    tiles
}

/// "Squarified" layout: fill the free area strip by strip, along its shorter side, and close a
/// strip as soon as one more tile would make its tiles thinner. Tiles must be sorted by size.
fn lay_out(tiles: &mut [MapTile], aspect: f64) {
    let total: f64 = tiles.iter().map(|t| t.bytes as f64).sum();
    // Work in real proportions (aspect x 1) so "square" means square on screen.
    let (mut x, mut y, mut w, mut h) = (0.0, 0.0, aspect, 1.0);
    let areas: Vec<f64> = tiles.iter().map(|t| t.bytes as f64 / total * aspect).collect();

    let mut start = 0;
    while start < tiles.len() {
        let side = f64::min(w, h);
        let mut end = start + 1;
        while end < tiles.len()
            && worst_shape(&areas[start..=end], side) <= worst_shape(&areas[start..end], side)
        {
            end += 1;
        }

        let strip: f64 = areas[start..end].iter().sum();
        let thickness = strip / side;
        let mut along = 0.0;
        for (tile, area) in tiles[start..end].iter_mut().zip(&areas[start..end]) {
            let length = area / thickness;
            let (tx, ty, tw, th) = if w >= h {
                (x, y + along, thickness, length)
            } else {
                (x + along, y, length, thickness)
            };
            (tile.x, tile.y, tile.w, tile.h) = (tx / aspect, ty, tw / aspect, th);
            along += length;
        }
        if w >= h {
            x += thickness;
            w -= thickness;
        } else {
            y += thickness;
            h -= thickness;
        }
        start = end;
    }
}

/// How far the thinnest tile of a strip is from a square (1.0 is a square).
fn worst_shape(areas: &[f64], side: f64) -> f64 {
    let sum: f64 = areas.iter().sum();
    let thickness = sum / side;
    areas
        .iter()
        .map(|area| {
            let length = area / thickness;
            f64::max(length / thickness, thickness / length)
        })
        .fold(0.0, f64::max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::scan_roots;
    use crate::types::{DetectionLayer, ScanConfig};
    use crate::SafetyGuard;
    use std::fs;

    fn find(path: &str, size_bytes: u64, confidence: Confidence) -> CleanupCandidate {
        CleanupCandidate {
            id: path.into(),
            path: path.into(),
            size_bytes,
            file_count: 1,
            layer: DetectionLayer::KnownRule,
            confidence,
            category: String::new(),
            reason: String::new(),
            last_touched: None,
            is_cloud_synced: false,
            video_deep_scan_eligible: false,
            default_selected: false,
        }
    }

    #[test]
    fn nested_finds_do_not_count_twice() {
        let items = [
            find("/d/app", 100, Confidence::ReviewRequired),
            find("/d/app/cache", 40, Confidence::HighSafe),
            find("/d/other", 7, Confidence::HighSafe),
        ];
        let totals = totals_by_confidence(items.iter());
        assert_eq!((totals[0].bytes, totals[0].items), (7, 2));
        assert_eq!(totals.iter().map(|t| t.bytes).sum::<u64>(), 107);
    }

    #[test]
    fn map_fills_the_area_without_overlap_and_can_be_opened() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        for (name, size) in [("a", 60_000), ("b", 30_000), ("c", 9_000), ("tiny", 100)] {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join("f.bin"), vec![0u8; size]).unwrap();
        }
        fs::write(root.join("big.iso"), vec![0u8; 20_000]).unwrap();
        let cfg = ScanConfig {
            roots: vec![root.clone()],
            min_folder_size_bytes: 1024,
            min_large_file_bytes: 1024,
            ..Default::default()
        };
        let walk = scan_roots(&cfg, &SafetyGuard::default());

        let top = disk_map(&walk.folders, &walk.top_level_dirs, None, 2.0);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].folder.as_deref(), Some(root.as_path()));

        let tiles = disk_map(&walk.folders, &[], Some(&root), 2.0);
        assert_eq!(tiles.len(), 5, "{tiles:?}");
        let area: f64 = tiles.iter().map(|t| t.w * t.h).sum();
        assert!((area - 1.0).abs() < 1e-6);
        for (i, a) in tiles.iter().enumerate() {
            assert!(a.x >= -1e-9 && a.y >= -1e-9 && a.x + a.w <= 1.0 + 1e-6 && a.y + a.h <= 1.0 + 1e-6);
            for b in &tiles[i + 1..] {
                let apart = a.x + a.w <= b.x + 1e-9
                    || b.x + b.w <= a.x + 1e-9
                    || a.y + a.h <= b.y + 1e-9
                    || b.y + b.h <= a.y + 1e-9;
                assert!(apart, "{a:?} overlaps {b:?}");
            }
        }
        assert!(tiles.iter().any(|t| t.label == "big.iso" && t.folder.is_none()));
        assert!(disk_map(&walk.folders, &[], Some(Path::new("/nope")), 1.0).is_empty());
    }
}
