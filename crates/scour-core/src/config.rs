//! Folders the user told Scour to leave alone, remembered between runs.
//!
//! Stored as plain text (one path per line) in the user's config folder, shared by CLI and app.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

const EXCLUSIONS_FILE_NAME: &str = "exclusions.txt";

fn exclusions_path() -> Option<PathBuf> {
    dirs::config_local_dir().map(|d| d.join("scour").join(EXCLUSIONS_FILE_NAME))
}

/// Turn "one path per line" text into a clean list. Relative paths are ignored because they could
/// not be matched reliably against scanned folders.
pub fn parse_exclusions(text: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim().trim_matches('"').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let path = PathBuf::from(trimmed);
        if path.is_absolute() && !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// Load the saved exclusions. A missing file means none were saved; an unreadable file is an error
/// so a scan never silently ignores folders the user asked to protect.
pub fn load_exclusions() -> Result<Vec<PathBuf>> {
    match exclusions_path() {
        Some(path) => load_exclusions_from(&path),
        None => Ok(Vec::new()),
    }
}

fn load_exclusions_from(path: &Path) -> Result<Vec<PathBuf>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse_exclusions(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("Could not read saved exclusions {path:?}")),
    }
}

pub fn save_exclusions(paths: &[PathBuf]) -> Result<()> {
    let path = exclusions_path().context("Could not locate local config directory")?;
    save_exclusions_to(&path, paths)
}

fn save_exclusions_to(path: &Path, paths: &[PathBuf]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text: String = paths.iter().map(|p| format!("{}\n", p.display())).collect();
    fs::write(path, text)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn exclusions_roundtrip_and_drop_junk_lines() {
        let tmp = tempdir().unwrap();
        let keep = tmp.path().join("Family");
        let text = format!("# note\n\n  \"{0}\"  \n{0}\nrelative/path\n", keep.display());
        let parsed = parse_exclusions(&text);
        assert_eq!(parsed, vec![keep]);

        let file = tmp.path().join("cfg").join("exclusions.txt");
        assert!(load_exclusions_from(&file).unwrap().is_empty());
        save_exclusions_to(&file, &parsed).unwrap();
        assert_eq!(load_exclusions_from(&file).unwrap(), parsed);
    }
}
