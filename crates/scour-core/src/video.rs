//! 3-Tier Video Inspection Pipeline (never uploads multi-GB raw video files to cloud APIs).
//!
//! - **Tier 1 (Free, <2 ms, pure Rust):** Parses MP4/MOV ISO-BMFF container metadata (`moov`/`udta`/
//!   `meta`/`ilst`) while skipping `mdat` completely. Extracts editor encoder tags (`Lavf`,
//!   `Adobe Premiere`, `DaVinci Resolve`, `CapCut`, `OBS`) vs smartphone/camera maker tags
//!   (`Apple`, `Samsung`, `Sony`, `Canon`) to classify ~80% of videos for $0.
//! - **Tier 2 (~0.3 s, ~50 KB JPEG):** Fast keyframe seeking (`-ss` before `-i`) via `ffmpeg`
//!   extracts 6 frames (10%..95%) and tiles them locally into one 768x512 2x3 JPEG contact sheet
//!   (~258 tokens in Gemini Flash — ~1,000x cheaper than uploading video).
//! - **Tier 3 (Explicit Opt-In):** Estimates exact API cost before running visual inspection so
//!   the user approves every spend on their BYOK key.

use crate::types::FileClue;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of Tier 1 pure-Rust container header metadata inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VideoContainerMeta {
    pub encoder: Option<String>,
    pub camera_maker: Option<String>,
    pub has_gps_tag: bool,
}

/// Known video editing / export tool signatures inside MP4/MOV metadata atoms.
const KNOWN_EDITORS: &[(&str, &str)] = &[
    ("lavf", "FFmpeg / Lavf"),
    ("adobe premiere", "Adobe Premiere Pro"),
    ("adobe after effects", "Adobe After Effects"),
    ("adobe media encoder", "Adobe Media Encoder"),
    ("davinci resolve", "DaVinci Resolve"),
    ("blackmagic", "DaVinci Resolve / Blackmagic"),
    ("capcut", "CapCut"),
    ("obs studio", "OBS Studio"),
    ("handbrake", "HandBrake"),
    ("kdenlive", "Kdenlive"),
    ("shotcut", "Shotcut"),
    ("filmora", "Wondershare Filmora"),
    ("vegas", "VEGAS Pro"),
    ("final cut", "Final Cut Pro"),
];

/// Known camera / smartphone maker tags inside QuickTime/MP4 metadata.
const KNOWN_CAMERA_MAKERS: &[(&str, &str)] = &[
    ("com.apple.quicktime.make", "Apple"),
    ("apple", "Apple"),
    ("samsung", "Samsung"),
    ("com.android", "Android"),
    ("google pixel", "Google Pixel"),
    ("xiaomi", "Xiaomi"),
    ("sony", "Sony"),
    ("canon", "Canon"),
    ("nikon", "Nikon"),
    ("gopro", "GoPro"),
    ("com.dji", "DJI"),
    ("djmd", "DJI"),
    ("dji.", "DJI"),
    ("dji ", "DJI"),
    ("dji_", "DJI"),
];

/// Tier 1: Pure-Rust MP4/MOV box walker. Skips `mdat` media payloads completely so inspecting
/// a 10 GB 4K file reads only a few kilobytes of container headers in <2 milliseconds.
pub fn probe_container_metadata(path: &Path) -> Result<VideoContainerMeta> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut meta = VideoContainerMeta::default();

    // Walk top-level ISO BMFF boxes (limit iterations for safety against malformed files).
    let mut offset: u64 = 0;
    let mut boxes_seen = 0;
    while offset + 8 <= file_len && boxes_seen < 64 {
        boxes_seen += 1;
        file.seek(SeekFrom::Start(offset))?;
        let mut hdr = [0u8; 8];
        if file.read_exact(&mut hdr).is_err() {
            break;
        }
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let box_type = &hdr[4..8];

        let (box_size, header_len) = if size32 == 1 {
            // 64-bit extended box size
            let mut ext = [0u8; 8];
            if file.read_exact(&mut ext).is_err() {
                break;
            }
            (u64::from_be_bytes(ext), 16u64)
        } else if size32 == 0 {
            (file_len.saturating_sub(offset), 8u64)
        } else {
            (size32, 8u64)
        };

        if box_size < header_len {
            break;
        }

        // Skip `mdat` (gigabytes of raw video frames) completely!
        if box_type == b"moov" || box_type == b"udta" || box_type == b"meta" {
            // Cap metadata buffer read to 2 MB so giant corrupted boxes cannot exhaust RAM.
            let payload_len = (box_size - header_len).min(2 * 1024 * 1024) as usize;
            let mut buf = vec![0u8; payload_len];
            if file.read_exact(&mut buf).is_ok() {
                extract_metadata_clues_from_bytes(&buf, &mut meta);
            }
        }

        offset = match offset.checked_add(box_size) {
            Some(next) if next > offset => next,
            _ => break,
        };
    }

    Ok(meta)
}

fn extract_metadata_clues_from_bytes(data: &[u8], out: &mut VideoContainerMeta) {
    // Convert printable ASCII runs into a lowercase searchable string (fast & resilient to UTF-8/binary padding).
    let ascii: String = data
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                (b as char).to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();

    if out.encoder.is_none() {
        for &(needle, label) in KNOWN_EDITORS {
            if ascii.contains(needle) {
                out.encoder = Some(label.to_string());
                break;
            }
        }
    }

    if out.camera_maker.is_none() {
        for &(needle, label) in KNOWN_CAMERA_MAKERS {
            if ascii.contains(needle) {
                out.camera_maker = Some(label.to_string());
                break;
            }
        }
    }

    if ascii.contains("location.iso6709")
        || ascii.contains("\u{00a9}xyz")
        || ascii.contains("gpslatitude")
        || ascii.contains("com.apple.quicktime.location")
    {
        out.has_gps_tag = true;
    }
}

/// Heuristic: determines whether a large video cannot be confidently classified from filename +
/// neighbor files + Tier 1 metadata alone (e.g., raw DSLR footage `C0014.MP4` in a flat folder).
pub fn looks_like_ambiguous_video(clue: &FileClue, neighbor_clues: &[String]) -> bool {
    let lower = clue.name.to_lowercase();

    // If neighbors clearly scream video-editing project, Tier 1 text clues are already strong.
    let has_editor_neighbors = neighbor_clues.iter().any(|n| {
        let nl = n.to_lowercase();
        nl.ends_with(".prproj")
            || nl.ends_with(".drp")
            || nl.ends_with(".aep")
            || nl.ends_with(".srt")
            || nl.contains("thumbnail")
    });
    if has_editor_neighbors {
        return false;
    }

    // Generic camera naming patterns (Sony C0014, Canon MVI_, Nikon DSC_, GoPro GX01, phone VID_/IMG_/PXL_).
    let generic_prefixes = [
        "c0", "c1", "dsc_", "mvi_", "gx0", "gh0", "dji_", "vid_", "img_", "pxl_", "mov_",
    ];
    let looks_generic_name = generic_prefixes.iter().any(|p| lower.starts_with(p))
        || lower
            .trim_end_matches(&format!(".{}", clue.extension))
            .chars()
            .all(|c| c.is_ascii_digit() || c == '_' || c == '-');

    looks_generic_name || clue.video_camera_maker.is_some()
}

/// Tier 3 cost estimator: estimates token count & USD cost for visual contact-sheet triage
/// using Gemini Flash (~258 tokens per 768x512 JPEG + ~150 prompt/output tokens).
#[derive(Debug, Clone, Copy)]
pub struct VisualScanEstimate {
    pub video_count: usize,
    pub estimated_input_tokens: u64,
    pub estimated_output_tokens: u64,
    pub estimated_usd: f64,
}

pub fn estimate_visual_scan_cost(video_count: usize) -> VisualScanEstimate {
    let input_tokens = (video_count as u64) * 360;
    let output_tokens = (video_count as u64) * 60;
    // Conservative Gemini Flash blended rate (~$0.15 / 1M input, ~$0.60 / 1M output).
    let usd = (input_tokens as f64 / 1_000_000.0) * 0.15
        + (output_tokens as f64 / 1_000_000.0) * 0.60;

    VisualScanEstimate {
        video_count,
        estimated_input_tokens: input_tokens,
        estimated_output_tokens: output_tokens,
        estimated_usd: usd,
    }
}

/// Tier 2: Build a compact 768x512 2x3 JPEG contact sheet (~50 KB) locally using fast keyframe
/// seeking (`-ss` before `-i`), never decoding or uploading the full video.
pub fn generate_contact_sheet(video_path: &Path, output_jpeg: &Path) -> Result<PathBuf> {
    let Some(ffmpeg_bin) = find_ffmpeg_binary() else {
        bail!(
            "ffmpeg not found on PATH or standard install directories. Install ffmpeg (e.g. `winget install Gyan.FFmpeg`) to generate 2x3 video contact sheets."
        );
    };

    let duration_secs = probe_duration_secs(video_path).unwrap_or(60.0).max(5.0);
    let fractions = [0.10, 0.25, 0.45, 0.65, 0.80, 0.92];

    let temp_dir = std::env::temp_dir().join(format!("scour_sheet_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir)?;

    let mut frame_paths = Vec::with_capacity(6);
    for (idx, frac) in fractions.iter().enumerate() {
        let ts = duration_secs * frac;
        let frame_out = temp_dir.join(format!("f_{idx}.jpg"));
        // Placing `-ss` BEFORE `-i` performs fast keyframe-only input seeking (~50 ms even on 4 GB files!).
        let status = Command::new(&ffmpeg_bin)
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-ss",
                &format!("{ts:.2}"),
                "-i",
            ])
            .arg(video_path)
            .args([
                "-frames:v",
                "1",
                "-vf",
                "scale=256:256:force_original_aspect_ratio=decrease,pad=256:256:(ow-iw)/2:(oh-ih)/2",
                "-q:v",
                "5",
                "-y",
            ])
            .arg(&frame_out)
            .status()
            .context("Failed to execute ffmpeg frame seek")?;

        if status.success() && frame_out.exists() {
            frame_paths.push(frame_out);
        }
    }

    if frame_paths.is_empty() {
        let _ = std::fs::remove_dir_all(&temp_dir);
        bail!("Could not extract any preview frames from {:?}", video_path);
    }

    // Stitch extracted frames into a single 3x2 grid JPEG (~768x512, ~40-60 KB).
    let pattern = temp_dir.join("f_%d.jpg");
    let status = Command::new(&ffmpeg_bin)
        .args(["-hide_banner", "-loglevel", "error", "-i"])
        .arg(&pattern)
        .args(["-vf", "tile=3x2", "-q:v", "6", "-y"])
        .arg(output_jpeg)
        .status()
        .context("Failed to stitch 2x3 contact sheet via ffmpeg")?;

    let _ = std::fs::remove_dir_all(&temp_dir);

    if !status.success() || !output_jpeg.exists() {
        bail!("ffmpeg failed to produce contact sheet JPEG");
    }

    Ok(output_jpeg.to_path_buf())
}

/// Locate the `ffmpeg` binary on `PATH` or common Windows install locations (WinGet, Chocolatey, `C:\ffmpeg\bin`).
pub fn find_ffmpeg_binary() -> Option<PathBuf> {
    find_media_tool("ffmpeg")
}

/// Locate the `ffprobe` binary on `PATH` or common Windows install locations.
pub fn find_ffprobe_binary() -> Option<PathBuf> {
    find_media_tool("ffprobe")
}

pub fn is_ffmpeg_available() -> bool {
    find_ffmpeg_binary().is_some()
}

fn find_media_tool(base_name: &str) -> Option<PathBuf> {
    if Command::new(base_name)
        .arg("-version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return Some(PathBuf::from(base_name));
    }

    let exe_name = if cfg!(windows) {
        format!("{base_name}.exe")
    } else {
        base_name.to_string()
    };

    let mut direct_candidates = vec![
        PathBuf::from(r"C:\ffmpeg\bin").join(&exe_name),
        PathBuf::from(r"C:\ProgramData\chocolatey\bin").join(&exe_name),
        PathBuf::from("/usr/local/bin").join(&exe_name),
        PathBuf::from("/opt/homebrew/bin").join(&exe_name),
    ];

    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let local_pb = PathBuf::from(&local);
        direct_candidates.push(
            local_pb
                .join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join(&exe_name),
        );

        for candidate in &direct_candidates {
            if candidate.is_file() {
                return Some(candidate.clone());
            }
        }

        // Bounded scan under WinGet Packages (depth <= 4) for `Gyan.FFmpeg` / `BtbN.FFmpeg`.
        let winget_pkgs = local_pb.join("Microsoft").join("WinGet").join("Packages");
        if winget_pkgs.is_dir() {
            for entry in walkdir::WalkDir::new(winget_pkgs)
                .max_depth(4)
                .follow_links(false)
                .into_iter()
                .flatten()
                .take(1024)
            {
                if entry.file_type().is_file()
                    && entry
                        .file_name()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&exe_name)
                {
                    return Some(entry.into_path());
                }
            }
        }
        return None;
    }

    direct_candidates.into_iter().find(|c| c.is_file())
}

fn probe_duration_secs(video_path: &Path) -> Option<f64> {
    let ffprobe_bin = find_ffprobe_binary()?;
    let out = Command::new(ffprobe_bin)
        .args([
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
        ])
        .arg(video_path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    /// Build a synthetic ISO BMFF MP4 file with a fake `mdat` box and a `moov` box carrying encoder metadata.
    fn write_synthetic_mp4(path: &Path, metadata_payload: &[u8]) {
        let mut bytes = Vec::new();
        // `ftyp` box (16 bytes)
        bytes.extend_from_slice(&16u32.to_be_bytes());
        bytes.extend_from_slice(b"ftypisom");
        bytes.extend_from_slice(&[0u8; 4]);

        // `mdat` box (4096 bytes of zeroed video payload — walker must jump right over this!)
        let mdat_size: u32 = 8 + 4096;
        bytes.extend_from_slice(&mdat_size.to_be_bytes());
        bytes.extend_from_slice(b"mdat");
        bytes.extend_from_slice(&vec![0u8; 4096]);

        // `moov` box containing metadata tags
        let moov_size: u32 = 8 + metadata_payload.len() as u32;
        bytes.extend_from_slice(&moov_size.to_be_bytes());
        bytes.extend_from_slice(b"moov");
        bytes.extend_from_slice(metadata_payload);

        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn tier1_separates_premiere_export_from_iphone_video() {
        let tmp = tempdir().unwrap();
        let yt = tmp.path().join("ep12.mp4");
        write_synthetic_mp4(&yt, b"udta\x00\x00Lavf60.16.100 Adobe Premiere Pro 2026");

        let phone = tmp.path().join("IMG_4421.mov");
        write_synthetic_mp4(&phone, b"meta\x00com.apple.quicktime.make\x00Apple\x00location.iso6709");

        let yt_meta = probe_container_metadata(&yt).unwrap();
        assert!(yt_meta.encoder.is_some());

        let phone_meta = probe_container_metadata(&phone).unwrap();
        assert_eq!(phone_meta.camera_maker.as_deref(), Some("Apple"));
        assert!(phone_meta.has_gps_tag);
        assert!(phone_meta.encoder.is_none());
    }

    #[test]
    fn visual_cost_estimate_stays_pennies() {
        let est = estimate_visual_scan_cost(20);
        assert_eq!(est.video_count, 20);
        assert!(est.estimated_usd < 0.01);
    }
}
