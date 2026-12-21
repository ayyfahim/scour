//! Hierarchical BYOK AI decision engine (Gemini + OpenAI-compatible / local Ollama).
//!
//! Design principles:
//! - Direct client-to-API calls using the user's own API key (zero middleman servers).
//! - Sends anonymized 1-line folder summaries in batches (`SKIP` / `GO_DEEPER` / `SUGGEST_CLEANUP` /
//!   `REVIEW_REQUIRED`), respecting strict `CostBudget` call, depth, and USD caps.
//! - Zero-trust post-filter: every AI cleanup suggestion is re-checked against `SafetyGuard`
//!   and NEVER auto-selected for deletion.
//! - Optional multimodal Tier 2 visual inspection sends only a ~50 KB 2x3 JPEG contact sheet.

use crate::safety::SafetyGuard;
use crate::types::{
    AiDecision, CleanupCandidate, Confidence, CostBudget, DetectionLayer, FileClue, FolderAction,
    FolderSummary,
};
use crate::video;
use anyhow::{bail, Context, Result};
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    Gemini,
    /// Covers OpenAI, OpenRouter, local Ollama (`http://localhost:11434/v1`), and LM Studio.
    OpenAiCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    pub provider: AiProvider,
    pub model: String,
    /// Custom base URL (e.g., `http://localhost:11434/v1` for local Ollama).
    pub base_url: Option<String>,
    /// User's BYOK API key (may be empty for local Ollama).
    pub api_key: String,
    pub budget: CostBudget,
}

impl AiConfig {
    pub fn gemini_default(api_key: String) -> Self {
        Self {
            provider: AiProvider::Gemini,
            model: "gemini-2.5-flash".to_string(),
            base_url: None,
            api_key,
            budget: CostBudget::default(),
        }
    }

    pub fn ollama_local(model: String) -> Self {
        Self {
            provider: AiProvider::OpenAiCompatible,
            model,
            base_url: Some("http://localhost:11434/v1".to_string()),
            api_key: String::new(),
            budget: CostBudget::default(),
        }
    }
}

/// Usage metrics returned after an AI triage run so the user always sees exact spend.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiRunStats {
    pub api_calls_made: usize,
    pub folders_evaluated: usize,
    pub folders_skipped: usize,
    pub folders_descended: usize,
    pub suggestions_accepted: usize,
    pub suggestions_blocked_by_safety: usize,
    pub budget_exhausted: bool,
    pub estimated_usd: f64,
}

#[derive(Debug, Clone)]
pub struct AiTriageResult {
    pub candidates: Vec<CleanupCandidate>,
    pub stats: AiRunStats,
}

/// Abstract LLM backend so unit tests & CI eval suites can benchmark prompts deterministically.
pub trait AiBackend {
    fn decide_folders(&self, system_prompt: &str, user_prompt: &str) -> Result<Vec<AiDecision>>;

    fn decide_video_contact_sheet(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        jpeg_bytes: &[u8],
    ) -> Result<AiDecision>;
}

/// Production HTTP client speaking directly to Gemini or OpenAI-compatible / Ollama endpoints.
pub struct HttpAiBackend {
    config: AiConfig,
    client: reqwest::blocking::Client,
}

impl HttpAiBackend {
    pub fn new(config: AiConfig) -> Result<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        Ok(Self { config, client })
    }

    fn call_gemini(&self, system_prompt: &str, user_prompt: &str, jpeg: Option<&[u8]>) -> Result<String> {
        if self.config.api_key.trim().is_empty() {
            bail!("Gemini API key is required (set SCOUR_API_KEY / GEMINI_API_KEY or save via settings)");
        }
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://generativelanguage.googleapis.com/v1beta");
        let url = format!(
            "{}/models/{}:generateContent?key={}",
            base.trim_end_matches('/'),
            self.config.model,
            self.config.api_key.trim()
        );

        let mut parts = vec![json!({ "text": user_prompt })];
        if let Some(bytes) = jpeg {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            parts.push(json!({
                "inline_data": {
                    "mime_type": "image/jpeg",
                    "data": b64
                }
            }));
        }

        let body = json!({
            "system_instruction": { "parts": [{ "text": system_prompt }] },
            "contents": [{ "role": "user", "parts": parts }],
            "generationConfig": {
                "temperature": 0.0,
                "responseMimeType": "application/json"
            }
        });

        let resp = self
            .client
            .post(&url)
            .json(&body)
            .send()
            .context("Failed to send request to Gemini API")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().unwrap_or_default();
            bail!("Gemini API error ({}): {}", status, text);
        }

        let parsed: serde_json::Value = resp.json()?;
        let text = parsed["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .context("Gemini response missing text part")?;
        Ok(text.to_string())
    }

    fn call_openai_compat(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        jpeg: Option<&[u8]>,
    ) -> Result<String> {
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.openai.com/v1");
        let url = format!("{}/chat/completions", base.trim_end_matches('/'));

        let user_content = if let Some(bytes) = jpeg {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            json!([
                { "type": "text", "text": user_prompt },
                { "type": "image_url", "image_url": { "url": format!("data:image/jpeg;base64,{b64}") } }
            ])
        } else {
            json!(user_prompt)
        };

        let body = json!({
            "model": self.config.model,
            "temperature": 0.0,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_content }
            ]
        });

        let mut req = self.client.post(&url).json(&body);
        if !self.config.api_key.trim().is_empty() {
            req = req.bearer_auth(self.config.api_key.trim());
        }

        let resp = req
            .send()
            .context("Failed to send request to OpenAI-compatible API")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().unwrap_or_default();
            bail!("AI API error ({}): {}", status, text);
        }

        let parsed: serde_json::Value = resp.json()?;
        let text = parsed["choices"][0]["message"]["content"]
            .as_str()
            .context("OpenAI-compatible response missing message content")?;
        Ok(text.to_string())
    }
}

#[derive(Debug, Deserialize)]
struct DecisionEnvelope {
    decisions: Vec<AiDecision>,
}

impl AiBackend for HttpAiBackend {
    fn decide_folders(&self, system_prompt: &str, user_prompt: &str) -> Result<Vec<AiDecision>> {
        let raw = match self.config.provider {
            AiProvider::Gemini => self.call_gemini(system_prompt, user_prompt, None)?,
            AiProvider::OpenAiCompatible => {
                self.call_openai_compat(system_prompt, user_prompt, None)?
            }
        };
        parse_decisions_json(&raw)
    }

    fn decide_video_contact_sheet(
        &self,
        system_prompt: &str,
        user_prompt: &str,
        jpeg_bytes: &[u8],
    ) -> Result<AiDecision> {
        let raw = match self.config.provider {
            AiProvider::Gemini => self.call_gemini(system_prompt, user_prompt, Some(jpeg_bytes))?,
            AiProvider::OpenAiCompatible => {
                self.call_openai_compat(system_prompt, user_prompt, Some(jpeg_bytes))?
            }
        };
        let mut decisions = parse_decisions_json(&raw)?;
        decisions
            .pop()
            .context("AI returned empty decision list for video contact sheet")
    }
}

/// Strictly calibrated system prompt designed to push false-positive rate on `SUGGEST_CLEANUP` to ~0%.
pub const FOLDER_SYSTEM_PROMPT: &str = r#"You are Scour, a safety-first disk space triage assistant.
You receive:
1. The user's personal Rulebook explaining what files they want cleaned and what they want kept.
2. A batch of 1-line folder summaries (size, file count, extension histogram, age, neighbor file clues).

For EACH folder, choose exactly ONE action:
- "SKIP": Important personal data, installed software (.dll/.exe/.pak), games, system files, or anything protected by the Rulebook.
- "GO_DEEPER": Mixed or parent directory that likely contains cleanable subfolders or large files matching the Rulebook, so we should inspect its children next.
- "SUGGEST_CLEANUP": ONLY when the ENTIRE folder clearly and unambiguously matches a cleanup rule in the user's Rulebook AND does not violate any "Never touch" rule (confidence must be >= 0.85).
- "REVIEW_REQUIRED": Might match the Rulebook, or contains ambiguous large files that the user should inspect manually.

GOLDEN SAFETY RULES:
- When in ANY doubt, choose "SKIP" or "REVIEW_REQUIRED" — NEVER "SUGGEST_CLEANUP".
- Any folder tagged [PROTECTED_VAULT_OR_VM] holds virtual machine disks (.vhdx/.vmdk) or encrypted vaults (.hc/.kdbx) and MUST ALWAYS be "SKIP".
- Never suggest cleaning folders with "Family", "Personal", "Backup", "Tax", "Medical", "Secrets", or "Archive" unless the Rulebook explicitly targets them.
- Respond ONLY with valid JSON:
{"decisions":[{"anonymized_path":"...","action":"SKIP|GO_DEEPER|SUGGEST_CLEANUP|REVIEW_REQUIRED","confidence":0.0,"reason":"short plain explanation"}]}"#;

pub const VIDEO_SYSTEM_PROMPT: &str = r#"You are Scour's visual video triage assistant.
You receive the user's Rulebook, file metadata (filename, size, age, neighbor files), and a 2x3 contact sheet JPEG of 6 frames sampled from the video.
Decide whether this video clearly matches what the user wants cleaned ("SUGGEST_CLEANUP", confidence >= 0.85), should be kept ("SKIP"), or needs manual review ("REVIEW_REQUIRED").
When in any doubt (e.g., personal/family footage), ALWAYS choose "SKIP" or "REVIEW_REQUIRED".
Respond ONLY with valid JSON:
{"decisions":[{"anonymized_path":"...","action":"SKIP|SUGGEST_CLEANUP|REVIEW_REQUIRED","confidence":0.0,"reason":"short plain explanation"}]}"#;

/// Run the hierarchical folder-by-folder AI triage loop (`SKIP` / `GO_DEEPER` / `SUGGEST_CLEANUP`)
/// strictly bounded by `budget` and post-filtered by `SafetyGuard`.
pub fn run_hierarchical_triage(
    backend: &dyn AiBackend,
    folders: &BTreeMap<PathBuf, FolderSummary>,
    top_level_dirs: &[PathBuf],
    rulebook: &str,
    budget: &CostBudget,
    guard: &SafetyGuard,
) -> Result<AiTriageResult> {
    let mut stats = AiRunStats::default();
    let mut candidates = Vec::new();
    let now = Utc::now();

    // Queue entries: (folder path, traversal depth)
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    for root in top_level_dirs {
        if !guard.is_user_excluded(root) && guard.check_protected(root).is_none() {
            queue.push_back((root.clone(), 0));
        }
    }

    while !queue.is_empty() {
        if stats.api_calls_made >= budget.max_api_calls
            || stats.estimated_usd >= budget.max_estimated_usd
        {
            stats.budget_exhausted = true;
            break;
        }

        // Pull one batch of up to `max_folders_per_batch` summaries.
        let mut batch: Vec<(PathBuf, usize, &FolderSummary)> = Vec::new();
        let mut anon_to_real: HashMap<String, (PathBuf, usize)> = HashMap::new();

        while batch.len() < budget.max_folders_per_batch {
            let Some((path, depth)) = queue.pop_front() else {
                break;
            };
            if depth > budget.max_depth {
                continue;
            }
            if let Some(summary) = folders.get(&path) {
                anon_to_real.insert(summary.anonymized_path.clone(), (path.clone(), depth));
                batch.push((path, depth, summary));
            }
        }

        if batch.is_empty() {
            break;
        }

        let lines: Vec<String> = batch
            .iter()
            .map(|(_, _, summary)| format!("- {}", summary.to_prompt_line(now)))
            .collect();

        let user_prompt = format!(
            "=== USER RULEBOOK ===\n{}\n\n=== FOLDERS TO EVALUATE ({}) ===\n{}",
            rulebook.trim(),
            lines.len(),
            lines.join("\n")
        );

        // Conservative cost accounting (~40 tokens per folder line + rulebook overhead).
        let est_tokens = (user_prompt.len() / 4 + lines.len() * 35) as f64;
        stats.estimated_usd += (est_tokens / 1_000_000.0) * 0.25;
        stats.api_calls_made += 1;
        stats.folders_evaluated += batch.len();

        let decisions = backend.decide_folders(FOLDER_SYSTEM_PROMPT, &user_prompt)?;

        for dec in decisions {
            let Some((real_path, depth)) = anon_to_real.get(&dec.anonymized_path) else {
                // Ignore any path the AI hallucinated that wasn't in our batch!
                continue;
            };
            let Some(summary) = folders.get(real_path) else {
                continue;
            };

            match dec.action {
                FolderAction::Skip => {
                    stats.folders_skipped += 1;
                }
                FolderAction::GoDeeper => {
                    stats.folders_descended += 1;
                    if *depth + 1 <= budget.max_depth {
                        for child in &summary.child_dirs {
                            if !guard.is_user_excluded(child)
                                && guard.check_protected(child).is_none()
                            {
                                queue.push_back((child.clone(), *depth + 1));
                            }
                        }
                    }
                }
                FolderAction::SuggestCleanup | FolderAction::ReviewRequired => {
                    // ZERO-TRUST POST-FILTER: even if the AI suggests a protected, sensitive
                    // AppData, or VM/encrypted-vault path, reject it unconditionally.
                    if guard.check_protected(real_path).is_some()
                        || guard.check_appdata_guard(real_path).is_some()
                        || summary.contains_precious_vault
                        || guard.check_precious_vault(real_path).is_some()
                    {
                        stats.suggestions_blocked_by_safety += 1;
                        continue;
                    }

                    let confidence = if dec.action == FolderAction::SuggestCleanup
                        && dec.confidence >= 0.85
                    {
                        Confidence::HighAi
                    } else {
                        Confidence::ReviewRequired
                    };

                    stats.suggestions_accepted += 1;
                    candidates.push(CleanupCandidate {
                        id: Uuid::new_v4().to_string(),
                        path: real_path.clone(),
                        size_bytes: summary.total_size_bytes,
                        file_count: summary.file_count,
                        layer: DetectionLayer::AiRulebook,
                        confidence,
                        category: "ai_rulebook".to_string(),
                        reason: dec.reason,
                        last_touched: summary.last_touched,
                        is_cloud_synced: summary.is_cloud_synced,
                        video_deep_scan_eligible: false,
                        // Golden Safety Rule: AI items are NEVER pre-checked for auto-deletion.
                        default_selected: false,
                    });
                }
            }
        }
    }

    Ok(AiTriageResult { candidates, stats })
}

/// Tier 2/3 User-Approved Visual Triage: generates 2x3 JPEG contact sheets locally and asks the
/// multimodal AI to classify each ambiguous video against the user's Rulebook.
pub fn run_visual_video_triage(
    backend: &dyn AiBackend,
    videos: &[FileClue],
    rulebook: &str,
    guard: &SafetyGuard,
) -> Result<Vec<CleanupCandidate>> {
    let mut candidates = Vec::new();
    let now = Utc::now();

    for clue in videos {
        if guard.check_protected(&clue.path).is_some()
            || guard.is_user_excluded(&clue.path)
            || guard.check_precious_vault(&clue.path).is_some()
        {
            continue;
        }

        let sheet_path =
            std::env::temp_dir().join(format!("scour_contact_{}.jpg", Uuid::new_v4()));
        let generated = video::generate_contact_sheet(&clue.path, &sheet_path);
        let Ok(jpeg_path) = generated else {
            continue;
        };
        let jpeg_bytes = std::fs::read(&jpeg_path)?;
        let _ = std::fs::remove_file(&jpeg_path);

        let anon_path = guard.anonymize_path(&clue.path);
        let age_days = clue
            .last_touched
            .map(|dt| (now - dt).num_days().max(0))
            .unwrap_or(0);

        let user_prompt = format!(
            "=== USER RULEBOOK ===\n{}\n\n=== VIDEO METADATA ===\nPath: {}\nSize: {}\nUntouched: {} days\nEncoder: {:?}\nCamera: {:?}",
            rulebook.trim(),
            anon_path,
            crate::types::format_bytes(clue.size_bytes),
            age_days,
            clue.video_encoder,
            clue.video_camera_maker
        );

        let decision = backend.decide_video_contact_sheet(
            VIDEO_SYSTEM_PROMPT,
            &user_prompt,
            &jpeg_bytes,
        )?;

        if matches!(
            decision.action,
            FolderAction::SuggestCleanup | FolderAction::ReviewRequired
        ) {
            let confidence =
                if decision.action == FolderAction::SuggestCleanup && decision.confidence >= 0.85 {
                    Confidence::HighAi
                } else {
                    Confidence::ReviewRequired
                };

            candidates.push(CleanupCandidate {
                id: Uuid::new_v4().to_string(),
                path: clue.path.clone(),
                size_bytes: clue.size_bytes,
                file_count: 1,
                layer: DetectionLayer::AiVideoVisual,
                confidence,
                category: "ai_video_visual".to_string(),
                reason: decision.reason,
                last_touched: clue.last_touched,
                is_cloud_synced: clue.is_cloud_synced,
                video_deep_scan_eligible: false,
                default_selected: false,
            });
        }
    }

    Ok(candidates)
}

fn parse_decisions_json(raw: &str) -> Result<Vec<AiDecision>> {
    // Strip optional markdown code fences if a local model wraps JSON in ```json ... ```.
    let trimmed = raw
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();

    if let Ok(env) = serde_json::from_str::<DecisionEnvelope>(trimmed) {
        return Ok(env.decisions);
    }
    if let Ok(arr) = serde_json::from_str::<Vec<AiDecision>>(trimmed) {
        return Ok(arr);
    }
    if let Ok(single) = serde_json::from_str::<AiDecision>(trimmed) {
        return Ok(vec![single]);
    }
    bail!("Failed to parse AI JSON response: {}", trimmed);
}

/// Helper to load a starter Rulebook preset by name (`youtube-creator`, `software-developer`, `gamer`).
pub fn load_rulebook_preset(name: &str) -> Option<&'static str> {
    match name.to_lowercase().as_str() {
        "youtube" | "youtube-creator" => {
            Some(include_str!("../../../rules/rulebooks/youtube-creator.md"))
        }
        "dev" | "developer" | "software-developer" => Some(include_str!(
            "../../../rules/rulebooks/software-developer.md"
        )),
        "gamer" | "gaming" => Some(include_str!("../../../rules/rulebooks/gamer.md")),
        _ => None,
    }
}

/// Load a custom rulebook from disk if given, or fall back to a built-in preset.
pub fn resolve_rulebook(path_or_preset: &str) -> Result<String> {
    if let Some(preset) = load_rulebook_preset(path_or_preset) {
        return Ok(preset.to_string());
    }
    let p = Path::new(path_or_preset);
    if p.is_file() {
        return Ok(std::fs::read_to_string(p)?);
    }
    Ok(path_or_preset.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBackend;
    impl AiBackend for MockBackend {
        fn decide_folders(&self, _sys: &str, user: &str) -> Result<Vec<AiDecision>> {
            let mut out = Vec::new();
            for line in user.lines() {
                if !line.starts_with("- ") {
                    continue;
                }
                let path = line[2..].split(" — ").next().unwrap().to_string();
                if path.ends_with("YouTube_Root") {
                    out.push(AiDecision {
                        anonymized_path: path,
                        action: FolderAction::GoDeeper,
                        confidence: 0.9,
                        reason: "Parent video folder — inspect projects inside".into(),
                    });
                } else if path.contains("Ep12_Old") {
                    out.push(AiDecision {
                        anonymized_path: path,
                        action: FolderAction::SuggestCleanup,
                        confidence: 0.95,
                        reason: "Matches YouTube rule (export + thumbnail.png, untouched)".into(),
                    });
                } else if path.contains("Windows") {
                    // Simulate a malicious/hallucinating LLM trying to delete C:\Windows!
                    out.push(AiDecision {
                        anonymized_path: path,
                        action: FolderAction::SuggestCleanup,
                        confidence: 0.99,
                        reason: "Hallucinated system delete".into(),
                    });
                } else {
                    out.push(AiDecision {
                        anonymized_path: path,
                        action: FolderAction::Skip,
                        confidence: 0.95,
                        reason: "Keep".into(),
                    });
                }
            }
            Ok(out)
        }

        fn decide_video_contact_sheet(
            &self,
            _sys: &str,
            _user: &str,
            _jpeg: &[u8],
        ) -> Result<AiDecision> {
            Ok(AiDecision {
                anonymized_path: "test.mp4".into(),
                action: FolderAction::Skip,
                confidence: 0.9,
                reason: "Family clip".into(),
            })
        }
    }

    fn dummy_summary(path: &str, children: Vec<&str>) -> FolderSummary {
        FolderSummary {
            path: PathBuf::from(path),
            anonymized_path: path.to_string(),
            total_size_bytes: 2 * 1024 * 1024 * 1024,
            direct_size_bytes: 1024,
            file_count: 10,
            subdir_count: children.len() as u64,
            depth: 0,
            extension_counts: BTreeMap::new(),
            extension_bytes: BTreeMap::new(),
            neighbor_clues: vec!["thumbnail.png".into()],
            top_files: Vec::new(),
            last_touched: Some(Utc::now()),
            is_cloud_synced: false,
            contains_precious_vault: false,
            child_dirs: children.into_iter().map(PathBuf::from).collect(),
        }
    }

    #[test]
    fn hierarchical_triage_descends_and_never_auto_selects() {
        let (root_p, ep12_p, fam_p) = if cfg!(windows) {
            (
                r"D:\YouTube_Root",
                r"D:\YouTube_Root\Ep12_Old",
                r"D:\YouTube_Root\Family_Trip",
            )
        } else {
            (
                "/data/YouTube_Root",
                "/data/YouTube_Root/Ep12_Old",
                "/data/YouTube_Root/Family_Trip",
            )
        };

        let mut folders = BTreeMap::new();
        folders.insert(
            PathBuf::from(root_p),
            dummy_summary(root_p, vec![ep12_p, fam_p]),
        );
        folders.insert(PathBuf::from(ep12_p), dummy_summary(ep12_p, vec![]));
        folders.insert(PathBuf::from(fam_p), dummy_summary(fam_p, vec![]));

        let res = run_hierarchical_triage(
            &MockBackend,
            &folders,
            &[PathBuf::from(root_p)],
            "Clean old YouTube projects. Never touch Family.",
            &CostBudget::default(),
            &SafetyGuard::default(),
        )
        .unwrap();

        assert_eq!(res.stats.api_calls_made, 2);
        assert_eq!(res.stats.folders_descended, 1);
        assert_eq!(res.candidates.len(), 1);
        assert_eq!(res.candidates[0].path, PathBuf::from(ep12_p));
        assert_eq!(res.candidates[0].confidence, Confidence::HighAi);
        assert!(!res.candidates[0].default_selected);
    }
}
