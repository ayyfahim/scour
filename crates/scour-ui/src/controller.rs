//! Main `QAbstractListModel` + threaded controller exposed to QML via KDAB `cxx-qt`.
//!
//! Runs deterministic scans, BYOK hierarchical AI triage, Tier 2 visual video triage,
//! and same-drive Quarantine operations off the UI thread via `cxx_qt::Threading`.

use chrono::Utc;
use core::pin::Pin;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use scour_core::ai::{
    load_rulebook_preset, run_visual_video_triage, AiConfig, AiProvider, AiTriageResult, HttpAiBackend,
    DEFAULT_GEMINI_MODEL, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL,
};
use scour_core::config;
use scour_core::safety::is_at_or_below_path;
use scour_core::secrets;
use scour_core::types::{
    format_bytes, CleanupCandidate, Confidence, CostBudget, DetectionLayer, ScanConfig, ScanReport,
};
use scour_core::ScourEngine;
use std::path::PathBuf;

// Custom Qt::ItemDataRole values starting at Qt::UserRole (0x0100 = 256)
const ROLE_ID: i32 = 256;
const ROLE_PATH: i32 = 257;
const ROLE_SIZE_TEXT: i32 = 258;
const ROLE_LAYER: i32 = 259;
const ROLE_CONFIDENCE: i32 = 260;
const ROLE_CONFIDENCE_CODE: i32 = 261;
const ROLE_REASON: i32 = 262;
const ROLE_CHECKED: i32 = 263;
const ROLE_CLOUD_SYNCED: i32 = 264;
const ROLE_SIZE_RATIO: i32 = 265;
const ROLE_AGE_TEXT: i32 = 266;

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!(<QAbstractListModel>);
        type QAbstractListModel;

        include!("cxx-qt-lib/qmodelindex.h");
        type QModelIndex = cxx_qt_lib::QModelIndex;

        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;

        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;

        include!("cxx-qt-lib/qhash.h");
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;
    }

    impl cxx_qt::Threading for ScourController {}

    #[auto_cxx_name]
    unsafe extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(QString, scan_path)]
        #[qproperty(QString, rulebook_text)]
        #[qproperty(QString, status_text)]
        #[qproperty(QString, total_found_text)]
        #[qproperty(QString, selected_size_text)]
        #[qproperty(bool, busy)]
        #[qproperty(bool, include_system_rules)]
        #[qproperty(i32, candidate_count)]
        #[qproperty(i32, visible_count)]
        #[qproperty(i32, selected_count)]
        #[qproperty(i32, ambiguous_video_count)]
        #[qproperty(QString, video_cost_text)]
        #[qproperty(QString, filter_text)]
        #[qproperty(QString, confidence_filter)]
        #[qproperty(QString, ai_provider)]
        #[qproperty(QString, ai_model)]
        #[qproperty(QString, ai_base_url)]
        #[qproperty(bool, has_api_key)]
        #[qproperty(i32, max_api_calls)]
        #[qproperty(f64, max_usd_budget)]
        #[qproperty(QString, excluded_folders)]
        type ScourController = super::ScourControllerRust;

        #[cxx_override]
        fn row_count(&self, parent: &QModelIndex) -> i32;

        #[cxx_override]
        fn data(&self, index: &QModelIndex, role: i32) -> QVariant;

        #[cxx_override]
        fn role_names(&self) -> QHash_i32_QByteArray;

        #[inherit]
        fn begin_reset_model(self: Pin<&mut Self>);

        #[inherit]
        fn end_reset_model(self: Pin<&mut Self>);

        #[qinvokable]
        fn start_scan(self: Pin<&mut Self>);

        #[qinvokable]
        fn run_ai_triage(self: Pin<&mut Self>);

        #[qinvokable]
        fn run_visual_video_scan(self: Pin<&mut Self>);

        #[qinvokable]
        fn toggle_checked(self: Pin<&mut Self>, row: i32);

        #[qinvokable]
        fn select_safe_only(self: Pin<&mut Self>);

        #[qinvokable]
        fn clear_selection(self: Pin<&mut Self>);

        #[qinvokable]
        fn set_filter_query(self: Pin<&mut Self>, query: &QString);

        #[qinvokable]
        fn set_confidence_filter_mode(self: Pin<&mut Self>, mode: &QString);

        #[qinvokable]
        fn quarantine_selected(self: Pin<&mut Self>);

        #[qinvokable]
        fn load_rulebook_preset(self: Pin<&mut Self>, preset_name: &QString);

        #[qinvokable]
        fn save_api_key(self: Pin<&mut Self>, key: &QString);

        #[qinvokable]
        fn clear_api_key(self: Pin<&mut Self>);

        #[qinvokable]
        fn select_provider(self: Pin<&mut Self>, provider: &QString);

        #[qinvokable]
        fn refresh_video_cost(self: Pin<&mut Self>);

        #[qinvokable]
        fn save_excluded_folders(self: Pin<&mut Self>, folders: &QString);

        #[qsignal]
        fn quarantine_updated(self: Pin<&mut Self>);
    }
}

pub struct CandidateRow {
    pub item: CleanupCandidate,
    pub checked: bool,
}

pub struct ScourControllerRust {
    scan_path: QString,
    rulebook_text: QString,
    status_text: QString,
    total_found_text: QString,
    selected_size_text: QString,
    busy: bool,
    include_system_rules: bool,
    candidate_count: i32,
    visible_count: i32,
    selected_count: i32,
    ambiguous_video_count: i32,
    video_cost_text: QString,
    filter_text: QString,
    confidence_filter: QString,
    ai_provider: QString,
    ai_model: QString,
    ai_base_url: QString,
    has_api_key: bool,
    max_api_calls: i32,
    max_usd_budget: f64,
    excluded_folders: QString,

    /// `None` when the saved list could not be read: scanning stays off until it is saved again.
    exclusions: Option<Vec<PathBuf>>,
    all_rows: Vec<CandidateRow>,
    visible_indices: Vec<usize>,
    max_candidate_bytes: u64,
    last_report: Option<ScanReport>,
}

impl Default for ScourControllerRust {
    fn default() -> Self {
        let default_path = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .to_string_lossy()
            .to_string();

        let default_rulebook = load_rulebook_preset("youtube-creator").unwrap_or("");
        let has_key = secrets::load_api_key(AiProvider::Gemini).is_some();
        let (exclusions, status) = match config::load_exclusions() {
            Ok(list) => (
                Some(list),
                "Ready — Dry-run safe mode active. Nothing deletes without confirmation.".to_string(),
            ),
            Err(err) => (None, format!("{EXCLUSIONS_UNREADABLE} ({err:#})")),
        };
        let excluded_text = join_paths(exclusions.as_deref().unwrap_or_default());

        Self {
            scan_path: QString::from(&default_path),
            rulebook_text: QString::from(default_rulebook),
            status_text: QString::from(&status),
            total_found_text: QString::from("0 B"),
            selected_size_text: QString::from("0 B"),
            busy: false,
            include_system_rules: true,
            candidate_count: 0,
            visible_count: 0,
            selected_count: 0,
            ambiguous_video_count: 0,
            video_cost_text: QString::from("$0.0000"),
            filter_text: QString::from(""),
            confidence_filter: QString::from("all"),
            ai_provider: QString::from("gemini"),
            ai_model: QString::from(DEFAULT_GEMINI_MODEL),
            ai_base_url: QString::from(""),
            has_api_key: has_key,
            max_api_calls: 25,
            max_usd_budget: 0.25,
            excluded_folders: QString::from(&excluded_text),
            exclusions,
            all_rows: Vec::new(),
            visible_indices: Vec::new(),
            max_candidate_bytes: 1,
            last_report: None,
        }
    }
}

const EXCLUSIONS_UNREADABLE: &str =
    "Your list of excluded folders could not be read. Save it again in Settings before scanning.";

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Add AI results to the list. A repeated run replaces the earlier answers for the same items, and
/// anything already covered by another row is left out so its size is not counted twice.
fn merge_ai_rows(rows: &mut Vec<CandidateRow>, new: Vec<CleanupCandidate>, layer: DetectionLayer) {
    rows.retain(|r| {
        let is_ai = matches!(
            r.item.layer,
            DetectionLayer::AiRulebook | DetectionLayer::AiVideoVisual
        );
        r.item.layer != layer && !(is_ai && new.iter().any(|n| n.path == r.item.path))
    });
    for item in new {
        if !rows
            .iter()
            .any(|r| is_at_or_below_path(&item.path, &r.item.path))
        {
            // Never auto-select AI items!
            rows.push(CandidateRow {
                item,
                checked: false,
            });
        }
    }
    rows.sort_by(|a, b| b.item.size_bytes.cmp(&a.item.size_bytes));
}

fn early_stop_note(result: &AiTriageResult) -> String {
    if let Some(ref err) = result.error {
        format!(" Stopped early: {err}")
    } else if result.stats.budget_exhausted {
        " Stopped at your spend/call limit, so some items were not checked.".to_string()
    } else {
        String::new()
    }
}

fn confidence_code_for(c: Confidence) -> &'static str {
    match c {
        Confidence::HighSafe => "high_safe",
        Confidence::HighAi => "high_ai",
        Confidence::ReviewRequired => "review",
        Confidence::RebuildableWarning => "rebuildable",
    }
}

impl qobject::ScourController {
    fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.visible_indices.len() as i32
    }

    fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some(&real_idx) = self.visible_indices.get(index.row() as usize) else {
            return QVariant::default();
        };
        let Some(entry) = self.all_rows.get(real_idx) else {
            return QVariant::default();
        };

        match role {
            ROLE_ID => QVariant::from(&QString::from(&entry.item.id)),
            ROLE_PATH => QVariant::from(&QString::from(entry.item.path.to_string_lossy().as_ref())),
            ROLE_SIZE_TEXT => QVariant::from(&QString::from(&format_bytes(entry.item.size_bytes))),
            ROLE_LAYER => QVariant::from(&QString::from(entry.item.layer.label())),
            ROLE_CONFIDENCE => QVariant::from(&QString::from(entry.item.confidence.label())),
            ROLE_CONFIDENCE_CODE => {
                QVariant::from(&QString::from(confidence_code_for(entry.item.confidence)))
            }
            ROLE_REASON => QVariant::from(&QString::from(&entry.item.reason)),
            ROLE_CHECKED => QVariant::from(&entry.checked),
            ROLE_CLOUD_SYNCED => QVariant::from(&entry.item.is_cloud_synced),
            ROLE_SIZE_RATIO => {
                let ratio = (entry.item.size_bytes as f64)
                    / (self.max_candidate_bytes.max(1) as f64);
                QVariant::from(&ratio.clamp(0.0, 1.0))
            }
            ROLE_AGE_TEXT => {
                let age = entry
                    .item
                    .last_touched
                    .map(|dt| format!("{}d ago", (Utc::now() - dt).num_days().max(0)))
                    .unwrap_or_else(|| "age unknown".to_string());
                QVariant::from(&QString::from(&age))
            }
            _ => QVariant::default(),
        }
    }

    fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(ROLE_ID, QByteArray::from("itemId"));
        roles.insert(ROLE_PATH, QByteArray::from("itemPath"));
        roles.insert(ROLE_SIZE_TEXT, QByteArray::from("sizeText"));
        roles.insert(ROLE_LAYER, QByteArray::from("layerLabel"));
        roles.insert(ROLE_CONFIDENCE, QByteArray::from("confidenceLabel"));
        roles.insert(ROLE_CONFIDENCE_CODE, QByteArray::from("confidenceCode"));
        roles.insert(ROLE_REASON, QByteArray::from("reasonText"));
        roles.insert(ROLE_CHECKED, QByteArray::from("isChecked"));
        roles.insert(ROLE_CLOUD_SYNCED, QByteArray::from("cloudSynced"));
        roles.insert(ROLE_SIZE_RATIO, QByteArray::from("sizeRatio"));
        roles.insert(ROLE_AGE_TEXT, QByteArray::from("ageText"));
        roles
    }

    fn start_scan(mut self: Pin<&mut Self>) {
        if *self.busy() {
            return;
        }
        let Some(exclusions) = self.exclusions_or_warn() else {
            return;
        };
        let target_str = self.scan_path().to_string();
        let include_sys = *self.include_system_rules();
        self.as_mut().set_busy(true);
        self.as_mut()
            .set_status_text(QString::from(&format!("Scanning {} ...", target_str)));

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::with_exclusions(exclusions.clone());
            let cfg = ScanConfig {
                excluded_paths: exclusions,
                roots: vec![PathBuf::from(&target_str)],
                min_folder_size_bytes: 50 * 1024 * 1024,
                min_candidate_bytes: 512 * 1024,
                ..Default::default()
            };
            let result = engine.scan(&cfg, include_sys);

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                match result {
                    Ok(report) => {
                        let video_count = report.ambiguous_videos.len() as i32;
                        let status = format!(
                            "Scanned {} dirs & {} files in {} ms (skipped {} protected, {} cloud placeholders)",
                            report.stats.dirs_scanned,
                            report.stats.files_scanned,
                            report.stats.duration_ms,
                            report.stats.skipped_protected,
                            report.stats.skipped_cloud_placeholders
                        );

                        let rows: Vec<CandidateRow> = report
                            .candidates
                            .iter()
                            .cloned()
                            .map(|item| {
                                let checked = item.default_selected;
                                CandidateRow { item, checked }
                            })
                            .collect();

                        {
                            let mut rust = qobj.as_mut().rust_mut();
                            rust.all_rows = rows;
                            rust.last_report = Some(report);
                        }

                        qobj.as_mut().rebuild_visible_model();
                        qobj.as_mut().set_ambiguous_video_count(video_count);
                        qobj.as_mut().refresh_video_cost();
                        qobj.as_mut().set_status_text(QString::from(&status));
                    }
                    Err(err) => {
                        qobj.as_mut()
                            .set_status_text(QString::from(&format!("Scan failed: {err}")));
                    }
                }
            });
        });
    }

    fn run_ai_triage(mut self: Pin<&mut Self>) {
        if *self.busy() {
            return;
        }
        let Some(report) = self.last_report.clone() else {
            self.as_mut()
                .set_status_text(QString::from("Run a folder scan first before AI triage."));
            return;
        };

        let Some(exclusions) = self.exclusions_or_warn() else {
            return;
        };
        let ai_cfg = match self.build_ai_config() {
            Ok(cfg) => cfg,
            Err(msg) => {
                self.as_mut().set_status_text(QString::from(&msg));
                return;
            }
        };
        let rulebook = self.rulebook_text().to_string();

        self.as_mut().set_busy(true);
        self.as_mut()
            .set_status_text(QString::from("Running hierarchical BYOK AI triage..."));

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::with_exclusions(exclusions);
            let result = engine.run_ai_triage(&report, &rulebook, ai_cfg);

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                match result {
                    Ok(ai_res) => {
                        let mut status = format!(
                            "AI Triage done: {} call(s), {} folders/files evaluated, {} suggestion(s) (est. ${:.4})",
                            ai_res.stats.api_calls_made,
                            ai_res.stats.folders_evaluated,
                            ai_res.candidates.len(),
                            ai_res.stats.estimated_usd
                        );
                        status.push_str(&early_stop_note(&ai_res));

                        {
                            let mut rust = qobj.as_mut().rust_mut();
                            merge_ai_rows(
                                &mut rust.all_rows,
                                ai_res.candidates,
                                DetectionLayer::AiRulebook,
                            );
                        }

                        qobj.as_mut().rebuild_visible_model();
                        qobj.as_mut().set_status_text(QString::from(&status));
                    }
                    Err(err) => {
                        qobj.as_mut()
                            .set_status_text(QString::from(&format!("AI Triage error: {err}")));
                    }
                }
            });
        });
    }

    fn run_visual_video_scan(mut self: Pin<&mut Self>) {
        if *self.busy() {
            return;
        }
        let Some(report) = self.last_report.clone() else {
            return;
        };
        if report.ambiguous_videos.is_empty() {
            return;
        }

        let Some(exclusions) = self.exclusions_or_warn() else {
            return;
        };
        let ai_cfg = match self.build_ai_config() {
            Ok(cfg) => cfg,
            Err(msg) => {
                self.as_mut().set_status_text(QString::from(&msg));
                return;
            }
        };
        let rulebook = self.rulebook_text().to_string();

        self.as_mut().set_busy(true);
        self.as_mut().set_status_text(QString::from(
            "Generating 2x3 contact sheets locally and inspecting ambiguous videos...",
        ));

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::with_exclusions(exclusions);
            let budget = ai_cfg.budget.clone();
            let res = HttpAiBackend::new(ai_cfg).and_then(|backend| {
                run_visual_video_triage(
                    &backend,
                    &report.ambiguous_videos,
                    &rulebook,
                    &budget,
                    &engine.guard,
                )
            });

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                match res {
                    Ok(visual) => {
                        let count = visual.candidates.len();
                        let note = early_stop_note(&visual);
                        let finished = note.is_empty();
                        {
                            let mut rust = qobj.as_mut().rust_mut();
                            merge_ai_rows(
                                &mut rust.all_rows,
                                visual.candidates,
                                DetectionLayer::AiVideoVisual,
                            );
                        }
                        qobj.as_mut().rebuild_visible_model();
                        if finished {
                            qobj.as_mut().set_ambiguous_video_count(0);
                        }
                        qobj.as_mut().set_status_text(QString::from(&format!(
                            "Visual video triage finished: {} suggestion(s) added for review.{}",
                            count, note
                        )));
                    }
                    Err(err) => {
                        qobj.as_mut()
                            .set_status_text(QString::from(&format!("Visual scan error: {err}")));
                    }
                }
            });
        });
    }

    fn toggle_checked(mut self: Pin<&mut Self>, row: i32) {
        if row < 0 {
            return;
        }
        let Some(&real_idx) = self.visible_indices.get(row as usize) else {
            return;
        };
        self.as_mut().begin_reset_model();
        if let Some(entry) = self.as_mut().rust_mut().all_rows.get_mut(real_idx) {
            entry.checked = !entry.checked;
        }
        self.as_mut().end_reset_model();
        self.as_mut().recompute_totals();
    }

    fn select_safe_only(mut self: Pin<&mut Self>) {
        self.as_mut().begin_reset_model();
        for entry in &mut self.as_mut().rust_mut().all_rows {
            entry.checked = entry.item.confidence == Confidence::HighSafe;
        }
        self.as_mut().end_reset_model();
        self.as_mut().recompute_totals();
    }

    fn clear_selection(mut self: Pin<&mut Self>) {
        self.as_mut().begin_reset_model();
        for entry in &mut self.as_mut().rust_mut().all_rows {
            entry.checked = false;
        }
        self.as_mut().end_reset_model();
        self.as_mut().recompute_totals();
    }

    fn set_filter_query(mut self: Pin<&mut Self>, query: &QString) {
        if self.filter_text() == query {
            return;
        }
        self.as_mut().set_filter_text(query.clone());
        self.as_mut().rebuild_visible_model();
    }

    fn set_confidence_filter_mode(mut self: Pin<&mut Self>, mode: &QString) {
        if self.confidence_filter() == mode {
            return;
        }
        self.as_mut().set_confidence_filter(mode.clone());
        self.as_mut().rebuild_visible_model();
    }

    fn quarantine_selected(mut self: Pin<&mut Self>) {
        if *self.busy() {
            return;
        }
        let Some(exclusions) = self.exclusions_or_warn() else {
            return;
        };
        let chosen: Vec<CleanupCandidate> = self
            .all_rows
            .iter()
            .filter(|r| r.checked)
            .map(|r| r.item.clone())
            .collect();

        if chosen.is_empty() {
            self.as_mut()
                .set_status_text(QString::from("No items selected to move to Quarantine."));
            return;
        }

        self.as_mut().set_busy(true);
        self.as_mut().set_status_text(QString::from(&format!(
            "Moving {} selected item(s) into same-drive Quarantine...",
            chosen.len()
        )));

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::with_exclusions(exclusions);
            let results = engine.quarantine_selected(&chosen);
            let mut moved_ids = Vec::new();
            let mut freed = 0u64;
            let mut errors = 0usize;
            let mut first_error = String::new();

            for (cand, res) in chosen.iter().zip(results) {
                match res {
                    Ok(entry) => {
                        moved_ids.push(cand.id.clone());
                        freed = freed.saturating_add(entry.size_bytes);
                    }
                    Err(err) => {
                        errors += 1;
                        if first_error.is_empty() {
                            first_error = format!(" First problem: {err:#}");
                        }
                    }
                }
            }

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                qobj.as_mut()
                    .rust_mut()
                    .all_rows
                    .retain(|r| !moved_ids.contains(&r.item.id));
                qobj.as_mut().rebuild_visible_model();

                qobj.as_mut().set_status_text(QString::from(&format!(
                    "Quarantined {} item(s) ({}) safely — {} error(s). Restore anytime from the Quarantine tab.{}",
                    moved_ids.len(),
                    format_bytes(freed),
                    errors,
                    first_error
                )));
                qobj.as_mut().quarantine_updated();
            });
        });
    }

    fn load_rulebook_preset(mut self: Pin<&mut Self>, preset_name: &QString) {
        if let Some(txt) = load_rulebook_preset(&preset_name.to_string()) {
            self.as_mut().set_rulebook_text(QString::from(txt));
            self.as_mut().set_status_text(QString::from(&format!(
                "Loaded '{}' Rulebook preset.",
                preset_name
            )));
        }
    }

    fn save_api_key(mut self: Pin<&mut Self>, key: &QString) {
        let raw = key.to_string();
        if raw.trim().is_empty() {
            return;
        }
        match secrets::save_api_key(&raw) {
            Ok(_) => {
                self.as_mut().set_has_api_key(true);
                self.as_mut().set_status_text(QString::from(
                    "BYOK API key saved securely (Windows DPAPI / 0600 local store).",
                ));
            }
            Err(err) => {
                self.as_mut()
                    .set_status_text(QString::from(&format!("Failed to save API key: {err}")));
            }
        }
    }

    fn clear_api_key(mut self: Pin<&mut Self>) {
        let _ = secrets::clear_api_key();
        self.as_mut().set_has_api_key(false);
        self.as_mut()
            .set_status_text(QString::from("Cleared saved BYOK API key."));
    }

    /// Switch provider and fill in a model that works with it.
    fn select_provider(mut self: Pin<&mut Self>, provider: &QString) {
        if self.ai_provider() == provider {
            return;
        }
        let model = match provider.to_string().as_str() {
            "openai" => DEFAULT_OPENAI_MODEL,
            "ollama" => DEFAULT_OLLAMA_MODEL,
            _ => DEFAULT_GEMINI_MODEL,
        };
        self.as_mut().set_ai_provider(provider.clone());
        self.as_mut().set_ai_model(QString::from(model));
        self.as_mut().set_ai_base_url(QString::from(""));
        let has_key = secrets::load_api_key(self.provider_kind()).is_some();
        self.as_mut().set_has_api_key(has_key);
        self.as_mut().refresh_video_cost();
    }

    /// Show what the visual check would cost with the current model and Rulebook.
    fn refresh_video_cost(mut self: Pin<&mut Self>) {
        let videos = self
            .last_report
            .as_ref()
            .map_or(0, |r| r.ambiguous_videos.len());
        let usd = self
            .ai_config()
            .estimate_visual_usd(videos, &self.rulebook_text().to_string());
        self.as_mut()
            .set_video_cost_text(QString::from(&format!("${usd:.4}")));
    }

    fn save_excluded_folders(mut self: Pin<&mut Self>, folders: &QString) {
        let text = folders.to_string();
        let list = config::parse_exclusions(&text);
        let ignored = text
            .lines()
            .map(|l| l.trim().trim_matches('"').trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !PathBuf::from(l).is_absolute())
            .count();
        let status = match config::save_exclusions(&list) {
            Ok(()) if ignored > 0 => format!(
                "Saved {} excluded folder(s). {ignored} line(s) were ignored because they are not full paths.",
                list.len()
            ),
            Ok(()) => format!(
                "Saved {} excluded folder(s). Scan again to apply the change.",
                list.len()
            ),
            Err(err) => format!(
                "Could not save the excluded folders, so they only apply until you close Scour: {err:#}"
            ),
        };
        self.as_mut()
            .set_excluded_folders(QString::from(&join_paths(&list)));
        self.as_mut().rust_mut().exclusions = Some(list);
        self.as_mut().set_status_text(QString::from(&status));
    }

    fn exclusions_or_warn(self: &mut Pin<&mut Self>) -> Option<Vec<PathBuf>> {
        let list = self.exclusions.clone();
        if list.is_none() {
            self.as_mut()
                .set_status_text(QString::from(EXCLUSIONS_UNREADABLE));
        }
        list
    }

    fn provider_kind(&self) -> AiProvider {
        match self.ai_provider().to_string().to_lowercase().as_str() {
            "ollama" | "openai" | "openai_compatible" => AiProvider::OpenAiCompatible,
            _ => AiProvider::Gemini,
        }
    }

    fn build_ai_config(&self) -> Result<AiConfig, String> {
        let mut config = self.ai_config();
        // A local model needs no key, so do not hand it one.
        if self.ai_provider().to_string().to_lowercase() != "ollama" {
            config.api_key = secrets::load_api_key(config.provider).unwrap_or_default();
        }
        if config.provider == AiProvider::Gemini && config.api_key.is_empty() {
            return Err("No API key saved. Add your Gemini BYOK key in Settings or switch to local Ollama.".into());
        }
        Ok(config)
    }

    /// The current AI settings, without the key.
    fn ai_config(&self) -> AiConfig {
        let provider_str = self.ai_provider().to_string().to_lowercase();
        let provider = self.provider_kind();
        let base_str = self.ai_base_url().to_string();
        let base_url = if base_str.trim().is_empty() {
            if provider_str == "ollama" {
                Some("http://localhost:11434/v1".to_string())
            } else {
                None
            }
        } else {
            Some(base_str.trim().to_string())
        };

        AiConfig {
            provider,
            model: self.ai_model().to_string(),
            base_url,
            api_key: String::new(),
            budget: CostBudget {
                max_api_calls: (*self.max_api_calls()).max(1) as usize,
                max_estimated_usd: (*self.max_usd_budget()).max(0.01),
                ..Default::default()
            },
        }
    }

    fn rebuild_visible_model(mut self: Pin<&mut Self>) {
        let query = self.filter_text().to_string().trim().to_lowercase();
        let conf_mode = self.confidence_filter().to_string().to_lowercase();

        self.as_mut().begin_reset_model();
        {
            let mut rust = self.as_mut().rust_mut();
            rust.max_candidate_bytes = rust
                .all_rows
                .iter()
                .map(|r| r.item.size_bytes)
                .max()
                .unwrap_or(1)
                .max(1);

            let mut next_visible = Vec::with_capacity(rust.all_rows.len());
            for (idx, row) in rust.all_rows.iter().enumerate() {
                if conf_mode != "all" && !conf_mode.is_empty() {
                    if confidence_code_for(row.item.confidence) != conf_mode {
                        continue;
                    }
                }
                if !query.is_empty() {
                    let path_l = row.item.path.to_string_lossy().to_lowercase();
                    let reason_l = row.item.reason.to_lowercase();
                    let cat_l = row.item.category.to_lowercase();
                    let layer_l = row.item.layer.label().to_lowercase();
                    if !path_l.contains(&query)
                        && !reason_l.contains(&query)
                        && !cat_l.contains(&query)
                        && !layer_l.contains(&query)
                    {
                        continue;
                    }
                }
                next_visible.push(idx);
            }
            rust.visible_indices = next_visible;
        }
        self.as_mut().end_reset_model();
        self.as_mut().recompute_totals();
    }

    fn recompute_totals(mut self: Pin<&mut Self>) {
        let total_bytes: u64 = self.all_rows.iter().map(|r| r.item.size_bytes).sum();
        let sel_bytes: u64 = self
            .all_rows
            .iter()
            .filter(|r| r.checked)
            .map(|r| r.item.size_bytes)
            .sum();
        let total_count = self.all_rows.len() as i32;
        let vis_count = self.visible_indices.len() as i32;
        let sel_count = self.all_rows.iter().filter(|r| r.checked).count() as i32;

        self.as_mut().set_candidate_count(total_count);
        self.as_mut().set_visible_count(vis_count);
        self.as_mut().set_selected_count(sel_count);
        self.as_mut()
            .set_total_found_text(QString::from(&format_bytes(total_bytes)));
        self.as_mut()
            .set_selected_size_text(QString::from(&format_bytes(sel_bytes)));
    }
}
