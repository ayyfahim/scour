//! What Scour remembers between runs, shared by the CLI and the desktop app.
//!
//! - `exclusions.txt`: folders the user told Scour to leave alone, one path per line.
//! - `settings.toml`: the Rulebook, size limits, AI provider and spend limits. Never the API key,
//!   which lives encrypted in `secrets.rs`.

use crate::ai::{
    AiConfig, AiProvider, DEFAULT_GEMINI_MODEL, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL,
    DEFAULT_OPENROUTER_MODEL,
};
use crate::rulebook::load_rulebook_preset;
use crate::types::{CostBudget, ScanConfig};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const EXCLUSIONS_FILE_NAME: &str = "exclusions.txt";
const SETTINGS_FILE_NAME: &str = "settings.toml";
const OLLAMA_URL: &str = "http://localhost:11434/v1";

fn config_file(name: &str) -> Option<PathBuf> {
    dirs::config_local_dir().map(|d| d.join("scour").join(name))
}

/// Everything the user can set, apart from excluded folders and the API key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `gemini`, `openai`, `openrouter` or `ollama`.
    pub provider: String,
    pub model: String,
    /// Empty for the provider's normal address.
    pub base_url: String,
    pub max_api_calls: usize,
    pub max_usd: f64,
    /// Folders and single files smaller than this are not shown to the AI.
    pub min_folder_mb: u64,
    /// Cleanup finds smaller than this are not listed.
    pub min_candidate_kb: u64,
    /// Build folders touched more recently than this are left alone.
    pub dev_min_age_days: i64,
    pub include_system_rules: bool,
    pub rulebook: String,
}

impl Default for Settings {
    fn default() -> Self {
        let budget = CostBudget::default();
        Self {
            provider: "gemini".into(),
            model: DEFAULT_GEMINI_MODEL.into(),
            base_url: String::new(),
            max_api_calls: budget.max_api_calls,
            max_usd: budget.max_estimated_usd,
            min_folder_mb: 50,
            min_candidate_kb: 1024,
            dev_min_age_days: 14,
            include_system_rules: true,
            rulebook: load_rulebook_preset("youtube-creator").unwrap_or("").into(),
        }
    }
}

impl Settings {
    /// Pull hand-edited or damaged numbers back into a sane range.
    fn clamped(mut self) -> Self {
        let default = Self::default();
        self.max_api_calls = self.max_api_calls.clamp(1, 1000);
        self.max_usd = if self.max_usd.is_finite() {
            self.max_usd.clamp(0.01, 100.0)
        } else {
            default.max_usd
        };
        self.min_folder_mb = self.min_folder_mb.clamp(1, 1_000_000);
        self.min_candidate_kb = self.min_candidate_kb.clamp(1, 1_000_000_000);
        self.dev_min_age_days = self.dev_min_age_days.clamp(0, 3650);
        self
    }

    pub fn load() -> Result<Self> {
        match config_file(SETTINGS_FILE_NAME) {
            Some(path) => Self::load_from(&path),
            None => Ok(Self::default()),
        }
    }

    fn load_from(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("Could not read {path:?}")),
        };
        toml::from_str::<Self>(&text)
            .map(Self::clamped)
            .with_context(|| format!("The saved settings in {path:?} are damaged"))
    }

    pub fn save(&self) -> Result<()> {
        let path = config_file(SETTINGS_FILE_NAME).context("Could not locate config directory")?;
        self.save_to(&path)
    }

    fn save_to(&self, path: &Path) -> Result<()> {
        // Keep a file we could not understand, so a Rulebook inside it is never lost.
        if path.exists() && Self::load_from(path).is_err() {
            fs::copy(path, path.with_extension("toml.bak"))?;
        }
        write_whole(path, &toml::to_string(self)?)
    }

    pub fn provider_kind(&self) -> AiProvider {
        match self.provider.as_str() {
            "openai" | "ollama" => AiProvider::OpenAiCompatible,
            "openrouter" => AiProvider::OpenRouter,
            _ => AiProvider::Gemini,
        }
    }

    /// A model that works with a provider when the user has not picked one.
    pub fn default_model(provider: &str) -> &'static str {
        match provider {
            "openai" => DEFAULT_OPENAI_MODEL,
            "openrouter" => DEFAULT_OPENROUTER_MODEL,
            "ollama" => DEFAULT_OLLAMA_MODEL,
            _ => DEFAULT_GEMINI_MODEL,
        }
    }

    pub fn scan_config(&self, roots: Vec<PathBuf>, excluded_paths: Vec<PathBuf>) -> ScanConfig {
        let mut config = ScanConfig {
            roots,
            excluded_paths,
            min_candidate_bytes: self.min_candidate_kb * 1024,
            dev_artifact_min_age_days: self.dev_min_age_days,
            ..Default::default()
        };
        config.set_min_folder_mb(self.min_folder_mb);
        config
    }

    /// Connection and spend limits for an AI run. The API key is left empty.
    pub fn ai_config(&self) -> AiConfig {
        let custom = self.base_url.trim();
        AiConfig {
            provider: self.provider_kind(),
            model: self.model.clone(),
            base_url: if !custom.is_empty() {
                Some(custom.to_string())
            } else if self.provider == "ollama" {
                Some(OLLAMA_URL.to_string())
            } else {
                None
            },
            api_key: String::new(),
            budget: CostBudget {
                max_api_calls: self.max_api_calls,
                max_estimated_usd: self.max_usd,
                ..Default::default()
            },
        }
    }
}

/// Write a file in one step, so a crash halfway never leaves half a file.
fn write_whole(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)?;
    Ok(())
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
    match config_file(EXCLUSIONS_FILE_NAME) {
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
    let path = config_file(EXCLUSIONS_FILE_NAME).context("Could not locate local config directory")?;
    save_exclusions_to(&path, paths)
}

fn save_exclusions_to(path: &Path, paths: &[PathBuf]) -> Result<()> {
    let text: String = paths.iter().map(|p| format!("{}\n", p.display())).collect();
    write_whole(path, &text)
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

    #[test]
    fn settings_roundtrip_with_a_multi_line_rulebook() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("cfg").join("settings.toml");
        assert_eq!(Settings::load_from(&file).unwrap(), Settings::default());

        let mine = Settings {
            rulebook: "Never touch \"Family\".\n'''\nD:\\Old\n".into(),
            provider: "ollama".into(),
            max_usd: 1.5,
            ..Default::default()
        };
        mine.save_to(&file).unwrap();
        assert_eq!(Settings::load_from(&file).unwrap(), mine);
        assert_eq!(mine.ai_config().base_url.as_deref(), Some(OLLAMA_URL));
        assert_eq!(mine.ai_config().budget.max_estimated_usd, 1.5);
    }

    #[test]
    fn damaged_settings_are_reported_and_kept_as_a_copy() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("settings.toml");
        fs::write(&file, "rulebook = \"Never touch Family").unwrap();
        assert!(Settings::load_from(&file).is_err());
        Settings::default().save_to(&file).unwrap();
        let copy = fs::read_to_string(tmp.path().join("settings.toml.bak")).unwrap();
        assert!(copy.contains("Family"));
        assert!(Settings::load_from(&file).is_ok());
    }

    #[test]
    fn old_or_odd_settings_still_load_safely() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("settings.toml");
        fs::write(&file, "max_usd = nan\nmax_api_calls = 999999\nsome_new_thing = 1\n").unwrap();
        let loaded = Settings::load_from(&file).unwrap();
        assert_eq!(loaded.max_usd, Settings::default().max_usd);
        assert_eq!(loaded.max_api_calls, 1000);
        assert!(!loaded.rulebook.is_empty());
    }
}
