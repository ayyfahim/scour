use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use scour_core::ai::{
    resolve_rulebook, run_visual_video_triage, AiConfig, AiProvider, HttpAiBackend,
    DEFAULT_GEMINI_MODEL, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL,
};
use scour_core::config;
use scour_core::rules::measure_dir_safe;
use scour_core::secrets;
use scour_core::types::{format_bytes, CleanupCandidate, Confidence, CostBudget, ScanConfig};
use scour_core::video;
use scour_core::ScourEngine;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "scour",
    version,
    about = "Safety-first cross-platform disk cleaner with byte-verified cache fingerprints, same-drive Quarantine, and BYOK AI Rulebook triage."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan target directories using deterministic rules + byte-verified structural fingerprints (dry-run only).
    Scan {
        /// Directories or drives to scan (e.g. D:\ or ~/Downloads).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Minimum folder size in MB to summarize for AI triage.
        #[arg(long, default_value_t = 50)]
        min_folder_mb: u64,
        /// Minimum candidate size in KB to report.
        #[arg(long, default_value_t = 1024)]
        min_candidate_kb: u64,
        /// Also evaluate Layer 1 known OS/AppData cache rules and Layer 4 orphan detection.
        #[arg(long)]
        system_rules: bool,
        /// Paths to strictly exclude from scanning and AI prompts.
        #[arg(long)]
        exclude: Vec<PathBuf>,
        /// Output full machine-readable JSON report.
        #[arg(long)]
        json: bool,
    },

    /// Run hierarchical BYOK AI triage (SKIP / GO_DEEPER / SUGGEST_CLEANUP) guided by your Rulebook.
    Ai {
        /// Directories or drives to analyze.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Rulebook preset (`youtube-creator`, `software-developer`, `gamer`), file path, or inline text.
        #[arg(long, default_value = "youtube-creator")]
        rulebook: String,
        /// AI provider backend.
        #[arg(long, value_enum, default_value_t = ProviderArg::Gemini)]
        provider: ProviderArg,
        /// Model name (default: gemini-decision-2, gpt-6-luna, or qwen2.5:7b for Ollama).
        #[arg(long)]
        model: Option<String>,
        /// Custom OpenAI-compatible or Ollama base URL (e.g. http://localhost:11434/v1).
        #[arg(long)]
        base_url: Option<String>,
        /// Minimum folder size in MB to show the AI.
        #[arg(long, default_value_t = 50)]
        min_folder_mb: u64,
        /// Maximum API calls allowed (hard cost guardrail).
        #[arg(long, default_value_t = 25)]
        max_calls: usize,
        /// Maximum estimated USD spend allowed.
        #[arg(long, default_value_t = 0.25)]
        max_usd: f64,
        /// Opt in to Tier 2 visual contact-sheet inspection for ambiguous large videos.
        #[arg(long)]
        visual_videos: bool,
        /// Paths to strictly exclude from scanning and AI prompts.
        #[arg(long)]
        exclude: Vec<PathBuf>,
        /// Output JSON instead of formatted table.
        #[arg(long)]
        json: bool,
    },

    /// Manage same-drive Quarantine (_ScourQuarantine): list, move, restore, or purge.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },

    /// Manage locally encrypted BYOK API key (Windows DPAPI / Unix 0600).
    Key {
        #[command(subcommand)]
        action: KeyCmd,
    },

    /// Inspect a video file with Tier 1 container metadata and optional Tier 2 2x3 contact sheet.
    InspectVideo {
        /// Path to a video file (.mp4 / .mov / .mkv).
        file: PathBuf,
        /// Optional output path to generate a 768x512 2x3 JPEG contact sheet via ffmpeg.
        #[arg(long)]
        contact_sheet: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ProviderArg {
    Gemini,
    Openai,
    Ollama,
}

#[derive(Subcommand)]
enum QuarantineCmd {
    /// List quarantined items and their original paths.
    List {
        /// Optional quarantine directory override.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Safely move a specific path into same-drive Quarantine (dry-run unless --apply is passed).
    Move {
        /// Target file or folder to quarantine.
        path: PathBuf,
        /// Plain reason stored in the undo manifest.
        #[arg(long, default_value = "Manual CLI quarantine")]
        reason: String,
        /// Actually execute the move (defaults to dry-run preview).
        #[arg(long)]
        apply: bool,
    },
    /// Restore a quarantined entry back to its exact original path.
    Restore {
        /// Entry UUID from `scour quarantine list`.
        id: String,
        /// Optional quarantine directory override.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Permanently delete quarantined entries older than N days.
    Purge {
        /// Minimum age in days (use 0 to purge all).
        #[arg(long, default_value_t = 14)]
        older_than_days: i64,
        /// Optional quarantine directory override.
        #[arg(long)]
        root: Option<PathBuf>,
        /// Confirm permanent deletion.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Store your BYOK API key securely (Windows DPAPI / Unix 0600).
    Set { api_key: String },
    /// Check whether a BYOK API key is configured.
    Status,
    /// Delete the stored BYOK API key.
    Clear,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            paths,
            min_folder_mb,
            min_candidate_kb,
            system_rules,
            exclude,
            json,
        } => {
            let exclude = all_exclusions(exclude)?;
            let engine = ScourEngine::with_exclusions(exclude.clone());
            let cfg = ScanConfig {
                roots: absolute_all(paths)?,
                min_folder_size_bytes: min_folder_mb * 1024 * 1024,
                min_candidate_bytes: min_candidate_kb * 1024,
                excluded_paths: exclude,
                ..Default::default()
            };

            let report = engine.scan(&cfg, system_rules)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            println!(
                "Scour Dry-Run Scan Complete ({} ms) — {} dirs, {} files ({})",
                report.stats.duration_ms,
                report.stats.dirs_scanned,
                report.stats.files_scanned,
                format_bytes(report.stats.total_bytes_seen)
            );
            println!(
                "Safety skipped: {} protected | {} symlinks/junctions | {} cloud placeholders | {} hardlinks deduped",
                report.stats.skipped_protected,
                report.stats.skipped_reparse_or_symlink,
                report.stats.skipped_cloud_placeholders,
                report.stats.deduplicated_hardlinks
            );
            println!();

            print_candidates(&report.candidates);

            if !report.ambiguous_videos.is_empty() {
                let count = report.ambiguous_videos.len();
                let est = AiConfig::gemini_default(String::new()).estimate_visual_usd(count, "");
                println!(
                    "\n[Tier 3 Opt-In] Found {} ambiguous large video(s) that metadata alone couldn't classify.",
                    count
                );
                println!(
                    "  Run `scour ai <path> --visual-videos` to inspect 2x3 contact sheets (est. cost with the default model: ${:.4}).",
                    est
                );
            }
        }

        Commands::Ai {
            paths,
            rulebook,
            provider,
            model,
            base_url,
            min_folder_mb,
            max_calls,
            max_usd,
            visual_videos,
            exclude,
            json,
        } => {
            let exclude = all_exclusions(exclude)?;
            let engine = ScourEngine::with_exclusions(exclude.clone());
            let cfg = ScanConfig {
                roots: absolute_all(paths)?,
                min_folder_size_bytes: min_folder_mb * 1024 * 1024,
                excluded_paths: exclude,
                ..Default::default()
            };

            let report = engine.scan(&cfg, false)?;
            let rulebook_text = resolve_rulebook(&rulebook)?;

            let api_key = match provider {
                ProviderArg::Gemini => secrets::load_api_key(AiProvider::Gemini),
                ProviderArg::Openai => secrets::load_api_key(AiProvider::OpenAiCompatible),
                ProviderArg::Ollama => None,
            }
            .unwrap_or_default();
            let ai_cfg = match provider {
                ProviderArg::Gemini => AiConfig {
                    provider: AiProvider::Gemini,
                    model: model.unwrap_or_else(|| DEFAULT_GEMINI_MODEL.to_string()),
                    base_url,
                    api_key,
                    budget: CostBudget {
                        max_api_calls: max_calls,
                        max_estimated_usd: max_usd,
                        ..Default::default()
                    },
                },
                ProviderArg::Openai => AiConfig {
                    provider: AiProvider::OpenAiCompatible,
                    model: model.unwrap_or_else(|| DEFAULT_OPENAI_MODEL.to_string()),
                    base_url,
                    api_key,
                    budget: CostBudget {
                        max_api_calls: max_calls,
                        max_estimated_usd: max_usd,
                        ..Default::default()
                    },
                },
                ProviderArg::Ollama => AiConfig {
                    provider: AiProvider::OpenAiCompatible,
                    model: model.unwrap_or_else(|| DEFAULT_OLLAMA_MODEL.to_string()),
                    base_url: Some(
                        base_url.unwrap_or_else(|| "http://localhost:11434/v1".to_string()),
                    ),
                    api_key: String::new(),
                    budget: CostBudget {
                        max_api_calls: max_calls,
                        max_estimated_usd: max_usd,
                        ..Default::default()
                    },
                },
            };

            let backend = HttpAiBackend::new(ai_cfg.clone())?;
            let mut ai_res = engine.run_ai_triage_with_backend(
                &backend,
                &report,
                &rulebook_text,
                &ai_cfg.budget,
            )?;

            if visual_videos && !report.ambiguous_videos.is_empty() {
                // Both passes share one budget.
                match run_visual_video_triage(
                    &backend,
                    &report.ambiguous_videos,
                    &rulebook_text,
                    &ai_cfg.budget.remaining_after(&ai_res.stats),
                    &engine.guard,
                ) {
                    Ok(visual) => {
                        // What the AI saw in the frames replaces its guess from the file name.
                        ai_res
                            .candidates
                            .retain(|c| !visual.candidates.iter().any(|v| v.path == c.path));
                        ai_res.candidates.extend(visual.candidates);
                        ai_res.stats.api_calls_made += visual.stats.api_calls_made;
                        ai_res.stats.estimated_usd += visual.stats.estimated_usd;
                        ai_res.stats.budget_exhausted |= visual.stats.budget_exhausted;
                        ai_res.error = ai_res.error.or(visual.error);
                    }
                    Err(err) => ai_res.error = Some(format!("{err:#}")),
                }
            }
            if let Some(ref err) = ai_res.error {
                eprintln!("The AI run stopped early: {err}. Results so far are shown.");
            }
            if ai_res.stats.budget_exhausted {
                eprintln!("Stopped at your spend/call limit, so some folders were not checked.");
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&ai_res.candidates)?);
                return Ok(());
            }

            println!(
                "AI Triage Complete (Dry-Run Only) — {} API call(s), {} folders/files evaluated, est. ${:.4}",
                ai_res.stats.api_calls_made,
                ai_res.stats.folders_evaluated,
                ai_res.stats.estimated_usd
            );
            if ai_res.stats.suggestions_blocked_by_safety > 0 {
                println!(
                    "SafetyGuard blocked {} unsafe AI suggestion(s).",
                    ai_res.stats.suggestions_blocked_by_safety
                );
            }
            println!();
            print_candidates(&ai_res.candidates);
        }

        Commands::Quarantine { action } => {
            let engine = ScourEngine::with_exclusions(all_exclusions(Vec::new())?);
            match action {
                QuarantineCmd::List { root } => {
                    let mut total = 0;
                    for q_root in quarantine_roots(&engine, root) {
                        let entries = engine.quarantine.list_entries(&q_root)?;
                        if entries.is_empty() {
                            continue;
                        }
                        total += entries.len();
                        println!("Quarantined items in {}:", q_root.display());
                        for e in entries {
                            println!(
                                "  [{}] {} | {} | {} | {}",
                                e.id,
                                format_bytes(e.size_bytes),
                                e.original_path.display(),
                                e.quarantined_at.format("%Y-%m-%d"),
                                e.reason
                            );
                        }
                    }
                    if total == 0 {
                        println!("Quarantine is empty.");
                    }
                }
                QuarantineCmd::Move {
                    path,
                    reason,
                    apply,
                } => {
                    let abs = std::path::absolute(&path)?;
                    std::fs::symlink_metadata(&abs)
                        .with_context(|| format!("Path does not exist: {}", path.display()))?;
                    if let Some(protected) = engine.guard.check_protected(&abs) {
                        anyhow::bail!("SafetyGuard refused {}: {:?}", abs.display(), protected);
                    }
                    let q_root = engine.quarantine_root_for(&abs);
                    if !apply {
                        println!(
                            "[DRY-RUN] Would move {} -> {}\\<uuid>\\... (pass --apply to execute)",
                            abs.display(),
                            q_root.display()
                        );
                        return Ok(());
                    }
                    let (size_bytes, file_count, last_touched) = measure_dir_safe(&abs);
                    let cand = CleanupCandidate {
                        id: "cli-manual".into(),
                        path: abs,
                        size_bytes,
                        file_count,
                        layer: scour_core::types::DetectionLayer::KnownRule,
                        confidence: Confidence::ReviewRequired,
                        category: "manual".into(),
                        reason,
                        last_touched,
                        is_cloud_synced: false,
                        video_deep_scan_eligible: false,
                        default_selected: false,
                    };
                    let entry = engine.quarantine.quarantine_candidate(&cand, &engine.guard)?;
                    println!(
                        "Moved to Quarantine [{}]: {} -> {}",
                        entry.id,
                        entry.original_path.display(),
                        entry.quarantine_path.display()
                    );
                }
                QuarantineCmd::Restore { id, root } => {
                    let q_root = match root {
                        Some(root) => root,
                        None => engine.quarantine.find_root_of(&id)?,
                    };
                    let restored = engine.quarantine.restore_entry(&q_root, &id)?;
                    println!("Restored to {}", restored.display());
                }
                QuarantineCmd::Purge {
                    older_than_days,
                    root,
                    yes,
                } => {
                    let roots = quarantine_roots(&engine, root);
                    if !yes {
                        println!(
                            "[DRY-RUN] Pass --yes to permanently purge entries older than {} day(s) in: {}",
                            older_than_days,
                            roots
                                .iter()
                                .map(|r| r.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                        return Ok(());
                    }
                    let mut problems = Vec::new();
                    for q_root in roots {
                        match engine.quarantine.purge_older_than(&q_root, older_than_days) {
                            Ok((count, freed)) => println!(
                                "{}: permanently purged {} item(s), reclaimed {}.",
                                q_root.display(),
                                count,
                                format_bytes(freed)
                            ),
                            Err(err) => problems.push(format!("{}: {err:#}", q_root.display())),
                        }
                    }
                    if !problems.is_empty() {
                        anyhow::bail!(problems.join("\n"));
                    }
                }
            }
        }

        Commands::Key { action } => match action {
            KeyCmd::Set { api_key } => {
                let saved = secrets::save_api_key(&api_key)?;
                println!("Saved BYOK API key securely to {}", saved.display());
            }
            KeyCmd::Status => match secrets::load_api_key(AiProvider::Gemini)
                .or_else(|| secrets::load_api_key(AiProvider::OpenAiCompatible))
            {
                Some(_) => println!("BYOK API key is configured."),
                None => println!("No BYOK API key configured (set SCOUR_API_KEY or run `scour key set <KEY>`)."),
            },
            KeyCmd::Clear => {
                secrets::clear_api_key()?;
                println!("Cleared stored BYOK API key.");
            }
        },

        Commands::InspectVideo {
            file,
            contact_sheet,
        } => {
            let meta = video::probe_container_metadata(&file)?;
            println!("Tier 1 Container Metadata for {}:", file.display());
            println!("  Encoder:      {:?}", meta.encoder);
            println!("  Camera Maker: {:?}", meta.camera_maker);
            println!("  GPS Tag:      {}", meta.has_gps_tag);

            if let Some(out) = contact_sheet {
                let sheet = video::generate_contact_sheet(&file, &out)?;
                println!("Tier 2 Contact Sheet written to {}", sheet.display());
            }
        }
    }

    Ok(())
}

fn absolute_all(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    paths
        .into_iter()
        .map(|p| std::path::absolute(&p).with_context(|| format!("Invalid path {}", p.display())))
        .collect()
}

/// Folders saved in the app's settings plus the ones given with `--exclude`.
fn all_exclusions(from_args: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let mut all = config::load_exclusions()?;
    all.extend(absolute_all(from_args)?);
    Ok(all)
}

fn quarantine_roots(engine: &ScourEngine, root: Option<PathBuf>) -> Vec<PathBuf> {
    root.map_or_else(|| engine.quarantine.existing_roots(), |r| vec![r])
}

fn print_candidates(candidates: &[CleanupCandidate]) {
    if candidates.is_empty() {
        println!("No cleanup candidates found.");
        return;
    }

    let total: u64 = candidates.iter().map(|c| c.size_bytes).sum();
    println!(
        "Found {} candidate(s) totaling {} (Dry-Run — nothing modified):",
        candidates.len(),
        format_bytes(total)
    );
    for c in candidates {
        let cloud_warn = if c.is_cloud_synced {
            " [CLOUD SYNCED]"
        } else {
            ""
        };
        println!(
            "  [{:<25}] {:>10} | {:<18} | {}{}",
            c.confidence.label(),
            format_bytes(c.size_bytes),
            c.layer.label(),
            c.path.display(),
            cloud_warn
        );
        println!("      Reason: {}", c.reason);
    }
}
