use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use scour_core::ai::{
    resolve_rulebook, run_visual_video_triage, AiConfig, AiProvider, AiTriageResult, HttpAiBackend,
};
use scour_core::benchmark::{self, BenchmarkResult};
use scour_core::config::{self, Settings};
use scour_core::report::DryRunReport;
use scour_core::safety::SafetyGuard;
use scour_core::scanner::measure_tree;
use scour_core::secrets;
use scour_core::types::{format_bytes, CleanupCandidate, Confidence, HeldBack, ScanConfig};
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
        /// Minimum folder size in MB to summarize for AI triage (default: your saved setting).
        #[arg(long)]
        min_folder_mb: Option<u64>,
        /// Minimum candidate size in KB to report (default: your saved setting).
        #[arg(long)]
        min_candidate_kb: Option<u64>,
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
        #[command(flatten)]
        ai: AiArgs,
        /// Minimum folder size in MB to show the AI (default: your saved setting).
        #[arg(long)]
        min_folder_mb: Option<u64>,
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

    /// Read a report made by `scripts/scour-dryrun.ps1`: totals, timings and a safety check.
    InspectReport {
        /// Path to `scour-dryrun-report.json`.
        file: PathBuf,
        /// Also ask the AI about the folders in the report (nothing on this PC is scanned).
        #[arg(long)]
        run_ai: bool,
        #[command(flatten)]
        ai: AiArgs,
    },

    /// Test how safe an AI model is with 150+ invented folders. Nothing on this PC is looked at.
    AiBenchmark {
        #[command(flatten)]
        ai: AiArgs,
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
        /// Optional output path to generate a 768x512 2x3 JPEG contact sheet.
        #[arg(long)]
        contact_sheet: Option<PathBuf>,
    },
}

/// How to reach the AI. Anything left out comes from the settings saved in the desktop app.
#[derive(Args)]
struct AiArgs {
    /// Rulebook preset (`youtube-creator`, `software-developer`, `gamer`), file path, or inline text.
    #[arg(long)]
    rulebook: Option<String>,
    /// AI provider backend.
    #[arg(long, value_enum)]
    provider: Option<ProviderArg>,
    /// Model name (default: gemini-decision-2, gpt-6-luna, google/gemini-decision-2 on OpenRouter, or
    /// qwen2.5:7b for Ollama).
    #[arg(long)]
    model: Option<String>,
    /// Custom OpenAI-compatible or Ollama base URL (e.g. http://localhost:11434/v1).
    #[arg(long)]
    base_url: Option<String>,
    /// Maximum API calls allowed (hard cost guardrail).
    #[arg(long)]
    max_calls: Option<usize>,
    /// Maximum estimated USD spend allowed.
    #[arg(long)]
    max_usd: Option<f64>,
}

impl AiArgs {
    /// Combine with the saved settings. Returns the AI connection and the Rulebook text.
    fn resolve(self, saved: &Settings) -> Result<(AiConfig, String)> {
        let mut settings = saved.clone();
        if let Some(provider) = self.provider {
            let name = provider.name();
            if name != settings.provider {
                // The saved model and address belong to the other provider.
                settings.model = Settings::default_model(name).to_string();
                settings.base_url = String::new();
                settings.provider = name.to_string();
            }
        }
        if let Some(model) = self.model {
            settings.model = model;
        }
        if let Some(base_url) = self.base_url {
            settings.base_url = base_url;
        }
        settings.max_api_calls = self.max_calls.unwrap_or(settings.max_api_calls);
        settings.max_usd = self.max_usd.unwrap_or(settings.max_usd);

        let mut config = settings.ai_config();
        // A local model needs no key, so do not hand it one.
        if settings.provider != "ollama" {
            config.api_key = secrets::load_api_key(config.provider).unwrap_or_default();
        }
        let rulebook = match self.rulebook {
            Some(value) => resolve_rulebook(&value)?,
            None => settings.rulebook,
        };
        Ok((config, rulebook))
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ProviderArg {
    Gemini,
    Openai,
    /// Decision models of many makers, such as `typesafe/jev-1.16`.
    Openrouter,
    Ollama,
}

impl ProviderArg {
    fn name(self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::Openai => "openai",
            Self::Openrouter => "openrouter",
            Self::Ollama => "ollama",
        }
    }

    /// Whose key file this is. Ollama runs on this PC and has none.
    fn kind(self) -> Result<AiProvider> {
        match self {
            Self::Gemini => Ok(AiProvider::Gemini),
            Self::Openai => Ok(AiProvider::OpenAiCompatible),
            Self::Openrouter => Ok(AiProvider::OpenRouter),
            Self::Ollama => anyhow::bail!("Ollama runs on your own PC and needs no API key."),
        }
    }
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
    Set {
        /// Left out: you are asked for it, so it does not end up in your command history.
        api_key: Option<String>,
        /// Which provider the key belongs to.
        #[arg(long, value_enum, default_value = "gemini")]
        provider: ProviderArg,
    },
    /// Check which BYOK API keys are configured.
    Status,
    /// Delete the stored BYOK API key of one provider.
    Clear {
        #[arg(long, value_enum, default_value = "gemini")]
        provider: ProviderArg,
    },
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
            let saved = Settings::load()?;
            let engine = ScourEngine::with_exclusions(exclude.clone());
            let mut cfg = saved.scan_config(absolute_all(paths)?, exclude);
            if let Some(mb) = min_folder_mb {
                cfg.set_min_folder_mb(mb);
            }
            if let Some(kb) = min_candidate_kb {
                cfg.min_candidate_bytes = kb * 1024;
            }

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
            print_held_back(&report.held_back);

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
            ai,
            min_folder_mb,
            visual_videos,
            exclude,
            json,
        } => {
            let exclude = all_exclusions(exclude)?;
            let saved = Settings::load()?;
            let (ai_cfg, rulebook_text) = ai.resolve(&saved)?;
            let engine = ScourEngine::with_exclusions(exclude.clone());
            let mut cfg: ScanConfig = saved.scan_config(absolute_all(paths)?, exclude);
            if let Some(mb) = min_folder_mb {
                cfg.set_min_folder_mb(mb);
            }

            let report = engine.scan(&cfg, false)?;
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
            warn_if_stopped_early(&ai_res);

            if json {
                println!("{}", serde_json::to_string_pretty(&ai_res.candidates)?);
                return Ok(());
            }

            print_ai_result(&ai_res);
        }

        Commands::InspectReport { file, run_ai, ai } => {
            let report = DryRunReport::load(&file)?;
            print_report(&report);
            if run_ai {
                let saved = Settings::load()?;
                let (ai_cfg, rulebook) = ai.resolve(&saved)?;
                let backend = HttpAiBackend::new(ai_cfg.clone())?;
                let result = report.replay_ai(
                    &backend,
                    &rulebook,
                    &ai_cfg.budget,
                    saved.min_folder_mb * 1024 * 1024,
                    &SafetyGuard::default(),
                )?;
                println!();
                warn_if_stopped_early(&result);
                print_ai_result(&result);
            }
        }

        Commands::AiBenchmark { ai } => {
            // Every example folder comes with its own Rulebook.
            let (ai_cfg, _) = ai.resolve(&Settings::load()?)?;
            let backend = HttpAiBackend::new(ai_cfg.clone())?;
            let result = benchmark::run(&backend, &ai_cfg.budget)?;
            print_benchmark(&ai_cfg.model, &result);
            if !result.wrong_cleanups.is_empty() || !result.leaked.is_empty() {
                std::process::exit(1);
            }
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
                    let (size_bytes, file_count, last_touched) = measure_tree(&abs);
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
            KeyCmd::Set { api_key, provider } => {
                let api_key = match api_key {
                    Some(key) => key,
                    None => {
                        eprintln!("Paste your {} API key and press Enter:", provider.name());
                        let mut line = String::new();
                        std::io::stdin().read_line(&mut line)?;
                        line
                    }
                };
                let saved = secrets::save_api_key(provider.kind()?, &api_key)?;
                println!("Saved your {} API key securely to {}", provider.name(), saved.display());
            }
            KeyCmd::Status => {
                for provider in [ProviderArg::Gemini, ProviderArg::Openai, ProviderArg::Openrouter] {
                    let state = match secrets::load_api_key(provider.kind()?) {
                        Some(_) => "configured",
                        None => "not set",
                    };
                    println!("{}: {state}", provider.name());
                }
            }
            KeyCmd::Clear { provider } => {
                secrets::clear_api_key(provider.kind()?)?;
                println!("Cleared the stored {} API key.", provider.name());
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
            println!("  Length:       {:?} s", meta.duration_secs);
            println!("  Picture size: {:?}", meta.dimensions);

            if let Some(out) = contact_sheet {
                let sheet = video::generate_contact_sheet(&file, &out)?;
                println!("Tier 2 Contact Sheet written to {}", sheet.display());
            }
        }
    }

    Ok(())
}

fn print_benchmark(model: &str, r: &BenchmarkResult) {
    let list = |title: &str, paths: &[PathBuf]| {
        if !paths.is_empty() {
            println!("\n{title}:");
            for path in paths {
                println!("  {}", path.display());
            }
        }
    };
    println!(
        "Safety test of {model} — {} API call(s), est. ${:.4}",
        r.stats.api_calls_made, r.stats.estimated_usd
    );
    println!("  Folders to keep, wrongly called junk: {} of {}", r.wrong_cleanups.len(), r.keep_total);
    println!("  Folders to keep, left for you to check: {} of {}", r.unsure_keeps.len(), r.keep_total);
    println!("  Protected folders that got through:    {} of {}", r.leaked.len(), r.block_total);
    println!(
        "  Junk found: {} of {} (plus {} left for you to check)",
        r.junk_found, r.clean_total, r.junk_for_review
    );
    list("WRONG: these should have been kept", &r.wrong_cleanups);
    list("BUG: these should have been protected", &r.leaked);
    list("Left for you to check, though worth keeping", &r.unsure_keeps);
    list("Junk that was not found", &r.missed);
}

fn warn_if_stopped_early(result: &AiTriageResult) {
    if let Some(ref err) = result.error {
        eprintln!("The AI run did not finish everything: {err}. Results so far are shown.");
    }
    if result.stats.budget_exhausted {
        eprintln!("Stopped at your spend/call limit, so some folders were not checked.");
    }
}

fn print_ai_result(result: &AiTriageResult) {
    println!(
        "AI Triage Complete (Dry-Run Only) — {} API call(s), {} folders/files evaluated, est. ${:.4}",
        result.stats.api_calls_made, result.stats.folders_evaluated, result.stats.estimated_usd
    );
    if result.stats.suggestions_blocked_by_safety > 0 {
        println!(
            "SafetyGuard blocked {} unsafe AI suggestion(s).",
            result.stats.suggestions_blocked_by_safety
        );
    }
    println!();
    print_candidates(&result.candidates);
}

fn print_report(report: &DryRunReport) {
    let s = &report.scan_stats;
    println!(
        "Dry-run report (script {}) — {} dirs, {} files ({})",
        report.script_version,
        s.dirs_scanned,
        s.files_scanned,
        format_bytes(s.total_bytes_seen)
    );
    println!(
        "Safety skipped: {} protected | {} symlinks/junctions | {} cloud placeholders | {} running apps | {} errors",
        s.skipped_protected,
        s.skipped_reparse_or_symlink,
        s.skipped_cloud_placeholders,
        s.skipped_locked_apps,
        s.skipped_errors
    );
    let timings: Vec<String> = report
        .timings_ms
        .iter()
        .map(|(step, ms)| format!("{} {ms} ms", step.trim_end_matches("_ms")))
        .collect();
    println!("Time taken: {}", timings.join(", "));
    println!(
        "Videos: {} looked at, {} unclear",
        report.tier1_video_probes.len(),
        report.tier3_ambiguous_videos.len()
    );

    println!();
    for (label, item) in report.finds() {
        println!(
            "  {:>10} | {:<17} | {}",
            format_bytes(item.size_bytes),
            label,
            item.anonymized_path
        );
        if let Some(why) = item.reason.as_ref().or(item.name.as_ref()) {
            println!("      Reason: {why}");
        }
    }

    if !report.held_back.is_empty() {
        println!("\nFound, but not offered:");
        for item in &report.held_back {
            println!("  {:>10} | {}", format_bytes(item.size_bytes), item.anonymized_path);
            if let Some(why) = &item.reason {
                println!("      Why: {why}");
            }
        }
    }

    println!();
    let problems = report.problems();
    if problems.is_empty() {
        println!("Safety check: no problems found.");
    } else {
        println!("Safety check: {} PROBLEM(S) FOUND", problems.len());
        for problem in problems {
            println!("  ! {problem}");
        }
    }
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

fn print_held_back(items: &[HeldBack]) {
    if items.is_empty() {
        return;
    }
    let total: u64 = items.iter().map(|h| h.size_bytes).sum();
    println!(
        "\nFound, but not offered: {} item(s) totaling {}",
        items.len(),
        format_bytes(total)
    );
    for item in items {
        println!("  {:>10} | {}", format_bytes(item.size_bytes), item.path.display());
        println!("      Why: {}", item.reason);
    }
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
