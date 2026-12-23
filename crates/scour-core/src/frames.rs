//! Tier 2 preview frames: grab a few frames from a video and tile them into one small JPEG.
//!
//! Two interchangeable ways to grab frames:
//! - [`FfmpegExtractor`]: works everywhere `ffmpeg` is installed and understands nearly every format.
//! - `MediaFoundationExtractor` (Windows only): uses the video decoder built into Windows, so the
//!   visual check works without installing anything.

use crate::video::{find_ffmpeg_binary, quiet_command};
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Stdio;

/// Side of one square cell in the contact sheet.
const CELL: usize = 256;
const COLUMNS: usize = 3;
const ROWS: usize = 2;
/// Where in the video the frames are taken (as a share of its length).
const FRACTIONS: [f64; COLUMNS * ROWS] = [0.10, 0.25, 0.45, 0.65, 0.80, 0.92];
const JPEG_QUALITY: u8 = 60;

/// One decoded picture, top row first, three bytes (red, green, blue) per pixel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbFrame {
    pub width: usize,
    pub height: usize,
    pub rgb: Vec<u8>,
}

pub trait FrameExtractor {
    fn name(&self) -> &'static str;

    /// Grab one frame per entry in `fractions` (0.0 = start, 1.0 = end). Frames that cannot be
    /// read are left out. `duration_secs` is the length from the file header, when known.
    fn extract(
        &self,
        video: &Path,
        fractions: &[f64],
        duration_secs: Option<f64>,
    ) -> Result<Vec<RgbFrame>>;
}

/// Every extractor usable on this PC, best first.
fn available_extractors() -> Vec<Box<dyn FrameExtractor>> {
    let mut all: Vec<Box<dyn FrameExtractor>> = Vec::new();
    if let Some(binary) = find_ffmpeg_binary() {
        all.push(Box::new(FfmpegExtractor { binary }));
    }
    #[cfg(windows)]
    all.push(Box::new(media_foundation::MediaFoundationExtractor));
    all
}

/// Build the 768x512 contact sheet (six frames, about 50 KB) as JPEG bytes. The video itself
/// never leaves this PC and is never decoded as a whole.
pub fn contact_sheet_jpeg(video: &Path, duration_secs: Option<f64>) -> Result<Vec<u8>> {
    let extractors = available_extractors();
    if extractors.is_empty() {
        bail!("ffmpeg was not found, and it is needed on this system to look inside videos");
    }
    let mut problems = Vec::new();
    for extractor in extractors {
        match extractor.extract(video, &FRACTIONS, duration_secs) {
            Ok(frames) if !frames.is_empty() => return encode_sheet(&frames),
            Ok(_) => problems.push(format!("{}: no frames", extractor.name())),
            Err(err) => problems.push(format!("{}: {err:#}", extractor.name())),
        }
    }
    bail!("Could not read any frame ({})", problems.join("; "))
}

fn encode_sheet(frames: &[RgbFrame]) -> Result<Vec<u8>> {
    let (width, height) = (CELL * COLUMNS, CELL * ROWS);
    let mut sheet = vec![0u8; width * height * 3];
    for (idx, frame) in frames.iter().take(COLUMNS * ROWS).enumerate() {
        draw_cell(&mut sheet, width, idx % COLUMNS * CELL, idx / COLUMNS * CELL, frame);
    }
    let mut jpeg = Vec::new();
    jpeg_encoder::Encoder::new(&mut jpeg, JPEG_QUALITY).encode(
        &sheet,
        width as u16,
        height as u16,
        jpeg_encoder::ColorType::Rgb,
    )?;
    Ok(jpeg)
}

/// Scale a frame into its cell, keeping its shape and leaving black bars around it.
fn draw_cell(sheet: &mut [u8], sheet_width: usize, left: usize, top: usize, frame: &RgbFrame) {
    let (fw, fh) = (frame.width, frame.height);
    if fw == 0 || fh == 0 || frame.rgb.len() < fw * fh * 3 {
        return;
    }
    let longest = fw.max(fh);
    let (w, h) = ((fw * CELL / longest).max(1), (fh * CELL / longest).max(1));
    let (off_x, off_y) = ((CELL - w) / 2, (CELL - h) / 2);

    for y in 0..h {
        let (y0, y1) = source_span(y, h, fh);
        for x in 0..w {
            let (x0, x1) = source_span(x, w, fw);
            let mut sum = [0usize; 3];
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let at = (sy * fw + sx) * 3;
                    for (total, value) in sum.iter_mut().zip(&frame.rgb[at..at + 3]) {
                        *total += *value as usize;
                    }
                }
            }
            let pixels = (y1 - y0) * (x1 - x0);
            let at = ((top + off_y + y) * sheet_width + left + off_x + x) * 3;
            for (out, total) in sheet[at..at + 3].iter_mut().zip(sum) {
                *out = (total / pixels) as u8;
            }
        }
    }
}

/// Which source rows (or columns) are averaged into output row `i`. Never empty.
fn source_span(i: usize, out_len: usize, src_len: usize) -> (usize, usize) {
    let start = i * src_len / out_len;
    let end = ((i + 1) * src_len / out_len).max(start + 1);
    (start, end.min(src_len))
}

pub struct FfmpegExtractor {
    pub binary: std::path::PathBuf,
}

impl FrameExtractor for FfmpegExtractor {
    fn name(&self) -> &'static str {
        "ffmpeg"
    }

    fn extract(
        &self,
        video: &Path,
        fractions: &[f64],
        duration_secs: Option<f64>,
    ) -> Result<Vec<RgbFrame>> {
        let duration = duration_secs
            .or_else(|| crate::video::ffprobe_duration_secs(video))
            .unwrap_or(60.0)
            .max(0.1);
        let filter = format!(
            "scale={CELL}:{CELL}:force_original_aspect_ratio=decrease,pad={CELL}:{CELL}:(ow-iw)/2:(oh-ih)/2"
        );

        let mut frames = Vec::new();
        for fraction in fractions {
            // `-ss` before `-i` jumps straight to the nearest keyframe, fast even in huge files.
            let out = quiet_command(&self.binary)
                .args(["-hide_banner", "-loglevel", "error", "-ss"])
                .arg(format!("{:.2}", duration * fraction))
                .arg("-i")
                .arg(video)
                .args(["-frames:v", "1", "-vf", &filter])
                .args(["-f", "rawvideo", "-pix_fmt", "rgb24", "pipe:1"])
                .stdin(Stdio::null())
                .output()
                .context("Failed to run ffmpeg")?;
            if out.status.success() && out.stdout.len() == CELL * CELL * 3 {
                frames.push(RgbFrame {
                    width: CELL,
                    height: CELL,
                    rgb: out.stdout,
                });
            }
        }
        Ok(frames)
    }
}

/// Turn a decoder's 32-bit picture (blue, green, red, unused) into an [`RgbFrame`]. A negative
/// `stride` means the bottom row comes first in memory.
#[cfg_attr(not(windows), allow(dead_code))]
fn frame_from_bgrx(data: &[u8], width: usize, height: usize, stride: isize) -> Option<RgbFrame> {
    let row_len = stride.unsigned_abs();
    if width == 0 || height == 0 || row_len < width * 4 || data.len() < row_len * height {
        return None;
    }
    let mut rgb = Vec::with_capacity(width * height * 3);
    for y in 0..height {
        let row = if stride < 0 { height - 1 - y } else { y };
        let start = row * row_len;
        for px in data[start..start + width * 4].chunks_exact(4) {
            rgb.extend_from_slice(&[px[2], px[1], px[0]]);
        }
    }
    Some(RgbFrame { width, height, rgb })
}

#[cfg(windows)]
pub mod media_foundation {
    //! Frame grabbing with Windows Media Foundation, the decoder that ships with Windows.
    //!
    //! The Media Foundation DLLs are loaded only when needed: "N" editions of Windows do not have
    //! them, and linking them normally would stop Scour from starting there.

    use super::{frame_from_bgrx, FrameExtractor, RgbFrame};
    use anyhow::{Context, Result};
    use std::ffi::c_void;
    use std::path::Path;
    use windows::core::{s, w, Interface, GUID, HRESULT, PCSTR, PCWSTR};
    use windows::Win32::Media::MediaFoundation::{
        IMFAttributes, IMFMediaType, IMFSample, IMFSourceReader, MFMediaType_Video,
        MFVideoFormat_RGB32, MFSTARTUP_LITE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_SIZE,
        MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE, MF_PD_DURATION, MF_SOURCE_READERF_ENDOFSTREAM,
        MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, MF_SOURCE_READER_FIRST_VIDEO_STREAM,
        MF_SOURCE_READER_MEDIASOURCE, MF_VERSION,
    };
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const VIDEO: u32 = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;
    const WHOLE_FILE: u32 = MF_SOURCE_READER_MEDIASOURCE.0 as u32;
    /// The decoder may need a few steps before the first picture after a jump.
    const MAX_READS_PER_FRAME: usize = 64;
    /// Media Foundation counts time in steps of 100 nanoseconds.
    const TICKS_PER_SEC: f64 = 10_000_000.0;

    type StartupFn = unsafe extern "system" fn(u32, u32) -> HRESULT;
    type ShutdownFn = unsafe extern "system" fn() -> HRESULT;
    type CreateAttributesFn = unsafe extern "system" fn(*mut *mut c_void, u32) -> HRESULT;
    type CreateMediaTypeFn = unsafe extern "system" fn(*mut *mut c_void) -> HRESULT;
    type CreateReaderFn =
        unsafe extern "system" fn(PCWSTR, *mut c_void, *mut *mut c_void) -> HRESULT;

    struct Api {
        startup: StartupFn,
        shutdown: ShutdownFn,
        create_attributes: CreateAttributesFn,
        create_media_type: CreateMediaTypeFn,
        create_reader: CreateReaderFn,
    }

    impl Api {
        fn load() -> Result<Self> {
            const MISSING: &str = "this edition of Windows has no built-in video support";
            // SAFETY: the names and signatures below are the documented Media Foundation exports.
            unsafe {
                let plat = LoadLibraryExW(w!("mfplat.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                    .context(MISSING)?;
                let rw = LoadLibraryExW(w!("mfreadwrite.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                    .context(MISSING)?;
                let find = |dll, name: PCSTR| GetProcAddress(dll, name).context(MISSING);
                Ok(Self {
                    startup: std::mem::transmute::<_, StartupFn>(find(plat, s!("MFStartup"))?),
                    shutdown: std::mem::transmute::<_, ShutdownFn>(find(plat, s!("MFShutdown"))?),
                    create_attributes: std::mem::transmute::<_, CreateAttributesFn>(find(
                        plat,
                        s!("MFCreateAttributes"),
                    )?),
                    create_media_type: std::mem::transmute::<_, CreateMediaTypeFn>(find(
                        plat,
                        s!("MFCreateMediaType"),
                    )?),
                    create_reader: std::mem::transmute::<_, CreateReaderFn>(find(
                        rw,
                        s!("MFCreateSourceReaderFromURL"),
                    )?),
                })
            }
        }
    }

    pub struct MediaFoundationExtractor;

    impl FrameExtractor for MediaFoundationExtractor {
        fn name(&self) -> &'static str {
            "Windows Media Foundation"
        }

        fn extract(
            &self,
            video: &Path,
            fractions: &[f64],
            duration_secs: Option<f64>,
        ) -> Result<Vec<RgbFrame>> {
            // A thread of its own keeps COM set-up away from whatever the caller already did.
            std::thread::scope(|scope| {
                scope
                    .spawn(|| run_session(video, fractions, duration_secs))
                    .join()
                    .unwrap_or_else(|_| anyhow::bail!("the Windows video decoder crashed"))
            })
        }
    }

    fn run_session(
        video: &Path,
        fractions: &[f64],
        duration_secs: Option<f64>,
    ) -> Result<Vec<RgbFrame>> {
        let api = Api::load()?;
        // SAFETY: start-up and shut-down calls are paired, and `read_frames` releases every
        // Media Foundation object before it returns.
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
            let result = match (api.startup)(MF_VERSION, MFSTARTUP_LITE).ok() {
                Ok(()) => {
                    let frames = read_frames(&api, video, fractions, duration_secs);
                    let _ = (api.shutdown)();
                    frames
                }
                Err(err) => Err(err.into()),
            };
            CoUninitialize();
            result
        }
    }

    unsafe fn read_frames(
        api: &Api,
        video: &Path,
        fractions: &[f64],
        duration_secs: Option<f64>,
    ) -> Result<Vec<RgbFrame>> {
        use std::os::windows::ffi::OsStrExt;
        let url: Vec<u16> = video.as_os_str().encode_wide().chain([0]).collect();

        let mut raw = std::ptr::null_mut();
        (api.create_attributes)(&mut raw, 1).ok()?;
        let options = IMFAttributes::from_raw(raw);
        options.SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1)?;

        let mut raw = std::ptr::null_mut();
        (api.create_reader)(PCWSTR(url.as_ptr()), options.as_raw(), &mut raw)
            .ok()
            .context("Windows cannot open this video format")?;
        let reader = IMFSourceReader::from_raw(raw);

        let mut raw = std::ptr::null_mut();
        (api.create_media_type)(&mut raw).ok()?;
        let wanted = IMFMediaType::from_raw(raw);
        wanted.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        wanted.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)?;
        reader
            .SetCurrentMediaType(VIDEO, None, &wanted)
            .context("Windows has no decoder for this video")?;

        let ticks = reader
            .GetPresentationAttribute(WHOLE_FILE, &MF_PD_DURATION)
            .ok()
            .and_then(|value| u64::try_from(&value).ok())
            .map(|ticks| ticks as f64)
            .or(duration_secs.map(|secs| secs * TICKS_PER_SEC))
            .unwrap_or(0.0);

        let mut frames = Vec::new();
        for fraction in fractions {
            let position = PROPVARIANT::from((ticks * fraction) as i64);
            if reader.SetCurrentPosition(&GUID::zeroed(), &position).is_err() {
                continue;
            }
            if let Some(frame) = next_frame(&reader)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    unsafe fn next_frame(reader: &IMFSourceReader) -> Result<Option<RgbFrame>> {
        for _ in 0..MAX_READS_PER_FRAME {
            let mut flags = 0u32;
            let mut sample: Option<IMFSample> = None;
            reader.ReadSample(VIDEO, 0, None, Some(&mut flags), None, Some(&mut sample))?;
            if let Some(sample) = sample {
                return copy_frame(reader, &sample);
            }
            if flags & MF_SOURCE_READERF_ENDOFSTREAM.0 as u32 != 0 {
                break;
            }
        }
        Ok(None)
    }

    unsafe fn copy_frame(reader: &IMFSourceReader, sample: &IMFSample) -> Result<Option<RgbFrame>> {
        // Asked for on every frame, because the decoder may change the size while reading.
        let format = reader.GetCurrentMediaType(VIDEO)?;
        let size = format.GetUINT64(&MF_MT_FRAME_SIZE)?;
        let (width, height) = ((size >> 32) as usize, (size & 0xFFFF_FFFF) as usize);
        let stride = format
            .GetUINT32(&MF_MT_DEFAULT_STRIDE)
            .map_or(width as isize * 4, |s| s as i32 as isize);

        let buffer = sample.ConvertToContiguousBuffer()?;
        let mut data = std::ptr::null_mut();
        let mut len = 0u32;
        buffer.Lock(&mut data, None, Some(&mut len))?;
        let frame = frame_from_bgrx(
            std::slice::from_raw_parts(data, len as usize),
            width,
            height,
            stride,
        );
        buffer.Unlock()?;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid(width: usize, height: usize, color: [u8; 3]) -> RgbFrame {
        RgbFrame {
            width,
            height,
            rgb: color.repeat(width * height),
        }
    }

    #[test]
    fn frames_keep_their_shape_inside_the_sheet() {
        let mut sheet = vec![0u8; CELL * COLUMNS * CELL * ROWS * 3];
        // A wide picture in the middle cell of the top row.
        draw_cell(&mut sheet, CELL * COLUMNS, CELL, 0, &solid(1920, 1080, [200, 10, 10]));
        let pixel = |x: usize, y: usize| {
            let at = (y * CELL * COLUMNS + x) * 3;
            [sheet[at], sheet[at + 1], sheet[at + 2]]
        };
        assert_eq!(pixel(CELL + CELL / 2, CELL / 2), [200, 10, 10]);
        assert_eq!(pixel(CELL + CELL / 2, 5), [0, 0, 0], "bar above");
        assert_eq!(pixel(CELL / 2, CELL / 2), [0, 0, 0], "neighbour untouched");
    }

    #[test]
    fn sheet_is_a_small_jpeg_and_odd_frames_do_not_crash() {
        let frames = vec![solid(4000, 3, [1, 2, 3]), solid(3, 4000, [9, 9, 9]), solid(0, 0, [0; 3])];
        let jpeg = encode_sheet(&frames).unwrap();
        assert!(jpeg.starts_with(&[0xFF, 0xD8]));
        assert!(jpeg.len() < 100_000);
    }

    #[test]
    fn bottom_up_pictures_are_turned_the_right_way() {
        // Two rows of one pixel: memory holds blue first, then red.
        let data = [255, 0, 0, 0, 0, 0, 255, 0];
        let top_down = frame_from_bgrx(&data, 1, 2, 4).unwrap();
        assert_eq!(top_down.rgb, [0, 0, 255, 255, 0, 0]);
        let bottom_up = frame_from_bgrx(&data, 1, 2, -4).unwrap();
        assert_eq!(bottom_up.rgb, [255, 0, 0, 0, 0, 255]);
        assert!(frame_from_bgrx(&data, 2, 2, 8).is_none(), "too little data");
    }
}
