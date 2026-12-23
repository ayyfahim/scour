//! 3-Tier Video Inspection Pipeline (never uploads multi-GB raw video files to cloud APIs).
//!
//! - **Tier 1 (Free, <2 ms, pure Rust):** Parses MP4/MOV ISO-BMFF container metadata (`moov`/`udta`/
//!   `meta`/`ilst`) and MKV/WebM headers while skipping the picture data completely, including
//!   the video's length and picture size. Extracts editor encoder tags (`Lavf`,
//!   `Adobe Premiere`, `DaVinci Resolve`, `CapCut`, `OBS`) vs smartphone/camera maker tags
//!   (`Apple`, `Samsung`, `Sony`, `Canon`) to classify ~80% of videos for $0.
//! - **Tier 2 (~0.3 s, ~50 KB JPEG):** Grabs 6 frames (10%..92%) and tiles them locally into one
//!   768x512 2x3 JPEG contact sheet. See `frames.rs` (ffmpeg, or the decoder built into Windows).
//! - **Tier 3 (Explicit Opt-In):** Estimates exact API cost before running visual inspection so
//!   the user approves every spend on their BYOK key.

use crate::frames;
use crate::types::FileClue;
use anyhow::Result;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of Tier 1 pure-Rust container header metadata inspection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VideoContainerMeta {
    pub encoder: Option<String>,
    pub camera_maker: Option<String>,
    pub has_gps_tag: bool,
    pub duration_secs: Option<f64>,
    /// Width and height as shown on screen (a phone video held upright is taller than wide).
    pub dimensions: Option<(u32, u32)>,
}

/// Most header bytes ever read from one end of a metadata block.
const MAX_HEADER_BYTES: u64 = 2 * 1024 * 1024;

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

/// Tier 1: Pure-Rust MP4/MOV box walker (MKV/WebM headers are handled too). Skips `mdat` media payloads completely so inspecting
/// a 10 GB 4K file reads only a few kilobytes of container headers in <2 milliseconds.
pub fn probe_container_metadata(path: &Path) -> Result<VideoContainerMeta> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut meta = VideoContainerMeta::default();

    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_ok() && magic == EBML_MAGIC {
        file.seek(SeekFrom::Start(0))?;
        let mut head = Vec::new();
        file.take(MAX_HEADER_BYTES).read_to_end(&mut head)?;
        parse_matroska(&head, 0, &mut meta);
        return Ok(meta);
    }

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
            // Cap the read so giant corrupted boxes cannot exhaust RAM.
            let payload_len = (box_size - header_len).min(file_len - offset - header_len);
            let mut buf = vec![0u8; payload_len.min(MAX_HEADER_BYTES) as usize];
            if file.read_exact(&mut buf).is_ok() {
                extract_metadata_clues_from_bytes(&buf, &mut meta);
                if box_type == b"moov" {
                    parse_moov(&buf, &mut meta);
                }
            }
            // Long videos have a big `moov`, and the editor and camera tags sit at its end.
            let unread = payload_len - buf.len() as u64;
            if unread > 0 {
                let tail = unread.min(MAX_HEADER_BYTES);
                file.seek(SeekFrom::Start(offset + header_len + payload_len - tail))?;
                buf.resize(tail as usize, 0);
                if file.read_exact(&mut buf).is_ok() {
                    extract_metadata_clues_from_bytes(&buf, &mut meta);
                }
            }
        }

        offset = match offset.checked_add(box_size) {
            Some(next) if next > offset => next,
            _ => break,
        };
    }

    Ok(meta)
}

/// Child boxes of an MP4 box, as (type, payload). Stops at the first malformed one.
fn child_boxes(mut data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    std::iter::from_fn(move || {
        let size = be_uint(data.get(..4)?) as usize;
        let kind = data.get(4..8)?;
        let payload = data.get(8..size.min(data.len()))?;
        data = &data[size.min(data.len())..];
        Some((kind, payload))
    })
}

fn be_uint(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |acc, b| (acc << 8) | u64::from(*b))
}

/// Read the length (`mvhd`) and picture size (`tkhd`) from a `moov` payload.
fn parse_moov(moov: &[u8], out: &mut VideoContainerMeta) {
    for (kind, body) in child_boxes(moov) {
        // Version 1 stores times as 64-bit numbers, which shifts everything after them.
        let long = body.first() == Some(&1);
        if kind == b"mvhd" {
            let (scale, length) = if long { (20..24, 24..32) } else { (12..16, 16..20) };
            if let (Some(scale), Some(length)) = (body.get(scale), body.get(length)) {
                let unknown = length.iter().all(|b| *b == 0xFF);
                let scale = be_uint(scale) as f64;
                if scale > 0.0 && !unknown {
                    out.duration_secs = Some(be_uint(length) as f64 / scale);
                }
            }
        } else if kind == b"trak" {
            for (kind, body) in child_boxes(body) {
                let long = body.first() == Some(&1);
                let size_at = if long { 88 } else { 76 };
                if kind != b"tkhd" || body.len() < size_at + 8 {
                    continue;
                }
                // 16.16 fixed point; the first entry of the matrix is 0 when turned sideways.
                let width = be_uint(&body[size_at..size_at + 2]) as u32;
                let height = be_uint(&body[size_at + 4..size_at + 6]) as u32;
                let sideways = be_uint(&body[size_at - 36..size_at - 32]) == 0;
                keep_largest(out, if sideways { (height, width) } else { (width, height) });
            }
        }
    }
}

fn keep_largest(out: &mut VideoContainerMeta, (w, h): (u32, u32)) {
    let area = |(w, h): (u32, u32)| u64::from(w) * u64::from(h);
    if area((w, h)) > out.dimensions.map_or(0, area) {
        out.dimensions = Some((w, h));
    }
}

const EBML_MAGIC: [u8; 4] = [0x1A, 0x45, 0xDF, 0xA3];

/// Read length, picture size and writing app from the start of an MKV/WebM file.
fn parse_matroska(mut data: &[u8], depth: usize, out: &mut VideoContainerMeta) {
    let mut scale_ns = 1_000_000.0;
    let mut length = None;
    let mut size = (0, 0);

    while let Some((id, body, rest)) = next_ebml(data) {
        data = rest;
        match id {
            // Segment, Tracks, TrackEntry, Video, Info
            0x1853_8067 | 0x1654_AE6B | 0xAE | 0xE0 | 0x1549_A966 if depth < 5 => {
                parse_matroska(body, depth + 1, out);
            }
            0x1F43_B675 => break, // first Cluster: picture data starts here
            0x2A_D7B1 => scale_ns = be_uint(body) as f64,
            0x4489 if body.len() == 4 => {
                length = Some(f64::from(f32::from_bits(be_uint(body) as u32)));
            }
            0x4489 if body.len() == 8 => length = Some(f64::from_bits(be_uint(body))),
            0x4D80 | 0x5741 => extract_metadata_clues_from_bytes(body, out),
            0xB0 => size.0 = be_uint(body) as u32,
            0xBA => size.1 = be_uint(body) as u32,
            _ => {}
        }
    }

    if let Some(secs) = length.map(|l| l * scale_ns / 1e9) {
        if secs.is_finite() && secs > 0.0 {
            out.duration_secs = Some(secs);
        }
    }
    keep_largest(out, size);
}

/// Split off the next EBML element as (id, payload, rest). The payload is cut at the end of `data`.
fn next_ebml(data: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    let id_len = data.first()?.leading_zeros() as usize + 1;
    if id_len > 4 {
        return None;
    }
    let id = be_uint(data.get(..id_len)?) as u32;
    let data = &data[id_len..];
    let size_len = data.first()?.leading_zeros() as usize + 1;
    if size_len > 8 {
        return None;
    }
    let mask = (1u64 << (7 * size_len)) - 1;
    let size = be_uint(data.get(..size_len)?) & mask;
    let data = &data[size_len..];
    // All ones means "unknown size": everything up to the end belongs to it.
    let end = if size == mask {
        data.len()
    } else {
        usize::try_from(size).unwrap_or(usize::MAX).min(data.len())
    };
    Some((id, &data[..end], &data[end..]))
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

/// Tier 2: write a compact 768x512 2x3 JPEG contact sheet (~50 KB), made locally.
pub fn generate_contact_sheet(video_path: &Path, output_jpeg: &Path) -> Result<PathBuf> {
    let duration = probe_container_metadata(video_path)
        .ok()
        .and_then(|m| m.duration_secs);
    std::fs::write(output_jpeg, frames::contact_sheet_jpeg(video_path, duration)?)?;
    Ok(output_jpeg.to_path_buf())
}

/// A command that never flashes a console window over the desktop app.
pub(crate) fn quiet_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Locate the `ffmpeg` binary on `PATH` or common Windows install locations (WinGet, Chocolatey, `C:\ffmpeg\bin`).
pub fn find_ffmpeg_binary() -> Option<PathBuf> {
    find_media_tool("ffmpeg")
}

/// Locate the `ffprobe` binary on `PATH` or common Windows install locations.
pub fn find_ffprobe_binary() -> Option<PathBuf> {
    find_media_tool("ffprobe")
}

fn find_media_tool(base_name: &str) -> Option<PathBuf> {
    if quiet_command(base_name)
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

pub(crate) fn ffprobe_duration_secs(video_path: &Path) -> Option<f64> {
    let ffprobe_bin = find_ffprobe_binary()?;
    let out = quiet_command(ffprobe_bin)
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

    fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn mp4_length_and_upright_phone_size_are_read() {
        let mut mvhd = vec![0u8; 100];
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&90_500u32.to_be_bytes());
        let mut tkhd = vec![0u8; 84]; // matrix stays zero: turned sideways
        tkhd[76..78].copy_from_slice(&1920u16.to_be_bytes());
        tkhd[80..82].copy_from_slice(&1080u16.to_be_bytes());
        let moov = [
            mp4_box(b"mvhd", &mvhd),
            mp4_box(b"trak", &mp4_box(b"tkhd", &tkhd)),
        ]
        .concat();
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("a.mp4");
        write_synthetic_mp4(&file, &moov);
        let meta = probe_container_metadata(&file).unwrap();
        assert_eq!(meta.duration_secs, Some(90.5));
        assert_eq!(meta.dimensions, Some((1080, 1920)));
    }

    #[test]
    fn editor_tag_at_the_end_of_a_huge_header_is_found() {
        let mut payload = vec![0u8; 5 * 1024 * 1024];
        payload.extend_from_slice(b"Lavf60.16.100");
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("long.mp4");
        write_synthetic_mp4(&file, &payload);
        assert!(probe_container_metadata(&file).unwrap().encoder.is_some());
    }

    #[test]
    fn broken_headers_never_crash() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("x.mkv");
        let good = [&EBML_MAGIC[..], &[0x80, 0x18, 0x53, 0x80, 0x67, 0xFF, 0x15, 0x49]].concat();
        for len in 0..good.len() {
            fs::write(&file, &good[..len]).unwrap();
            let _ = probe_container_metadata(&file);
        }
        for size in [0u32, 1, 7, 8, 9, u32::MAX] {
            let inner = [&size.to_be_bytes()[..], b"trak", &[1, 2, 3]].concat();
            write_synthetic_mp4(&file, &inner);
            let _ = probe_container_metadata(&file);
        }
    }

    /// Real clips made by ffmpeg (two seconds, 160x120).
    #[test]
    fn real_clips_give_length_size_and_a_contact_sheet() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        for name in ["clip.mp4", "clip.mkv"] {
            let meta = probe_container_metadata(&fixtures.join(name)).unwrap();
            assert_eq!(meta.dimensions, Some((160, 120)), "{name}");
            assert!((meta.duration_secs.unwrap() - 2.0).abs() < 0.2, "{name}");
            assert!(meta.encoder.is_some(), "{name}");
        }
        if cfg!(windows) || find_ffmpeg_binary().is_some() {
            let sheet = frames::contact_sheet_jpeg(&fixtures.join("clip.mp4"), None).unwrap();
            assert!(sheet.starts_with(&[0xFF, 0xD8]) && sheet.len() > 3_000);
        }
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
}
