//! Main `QAbstractListModel` + threaded controller exposed to QML via KDAB `cxx-qt`.
//!
//! Runs deterministic scans, BYOK hierarchical AI triage, Tier 2 visual video triage,
//! and same-drive Quarantine operations off the UI thread via `cxx_qt::Threading`.

use chrono::Utc;
use core::pin::Pin;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use scour_core::ai::{
    load_rulebook_preset, run_visual_video_triage, AiConfig, AiProvider, HttpAiBackend,
};
use scour_core::secrets;
use scour_core::types::{
    format_bytes, CleanupCandidate, Confidence, CostBudget, ScanConfig, ScanReport,
};
use scour_core::{video, ScourEngine};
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
        let has_key = secrets::load_api_key().is_some();

        Self {
            scan_path: QString::from(&default_path),
            rulebook_text: QString::from(default_rulebook),
            status_text: QString::from("Ready — Dry-run safe mode active. Nothing deletes without confirmation."),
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
            ai_model: QString::from("gemini-2.5-flash"),
            ai_base_url: QString::from(""),
            has_api_key: has_key,
            max_api_calls: 25,
            max_usd_budget: 0.25,
            all_rows: Vec::new(),
            visible_indices: Vec::new(),
            max_candidate_bytes: 1,
            last_report: None,
        }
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
        let target_str = self.scan_path().to_string();
        let include_sys = *self.include_system_rules();
        self.as_mut().set_busy(true);
        self.as_mut()
            .set_status_text(QString::from(&format!("Scanning {} ...", target_str)));

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::default();
            let cfg = ScanConfig {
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
                        let est = video::estimate_visual_scan_cost(report.ambiguous_videos.len());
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
                        qobj.as_mut()
                            .set_video_cost_text(QString::from(&format!("${:.4}", est.estimated_usd)));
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
            let engine = ScourEngine::default();
            let result = engine.run_ai_triage(&report, &rulebook, ai_cfg);

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                match result {
                    Ok(ai_res) => {
                        let status = format!(
                            "AI Triage done: {} call(s), {} folders evaluated, +{} suggestions (est. ${:.4})",
                            ai_res.stats.api_calls_made,
                            ai_res.stats.folders_evaluated,
                            ai_res.candidates.len(),
                            ai_res.stats.estimated_usd
                        );

                        {
                            let mut rust = qobj.as_mut().rust_mut();
                            for item in ai_res.candidates {
                                rust.all_rows.push(CandidateRow {
                                    item,
                                    checked: false, // Never auto-select AI items!
                                });
                            }
                            rust.all_rows
                                .sort_by(|a, b| b.item.size_bytes.cmp(&a.item.size_bytes));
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
            let engine = ScourEngine::default();
            let res = HttpAiBackend::new(ai_cfg).and_then(|backend| {
                run_visual_video_triage(
                    &backend,
                    &report.ambiguous_videos,
                    &rulebook,
                    &engine.guard,
                )
            });

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                match res {
                    Ok(cands) => {
                        let count = cands.len();
                        {
                            let mut rust = qobj.as_mut().rust_mut();
                            for item in cands {
                                rust.all_rows.push(CandidateRow {
                                    item,
                                    checked: false,
                                });
                            }
                            rust.all_rows
                                .sort_by(|a, b| b.item.size_bytes.cmp(&a.item.size_bytes));
                        }
                        qobj.as_mut().rebuild_visible_model();
                        qobj.as_mut().set_ambiguous_video_count(0);
                        qobj.as_mut().set_status_text(QString::from(&format!(
                            "Visual video triage finished: {} suggestion(s) added for review.",
                            count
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
            let engine = ScourEngine::default();
            let results = engine.quarantine_selected(&chosen);
            let mut moved_ids = Vec::new();
            let mut freed = 0u64;
            let mut errors = 0usize;

            for (cand, res) in chosen.iter().zip(results) {
                match res {
                    Ok(entry) => {
                        moved_ids.push(cand.id.clone());
                        freed = freed.saturating_add(entry.size_bytes);
                    }
                    Err(_) => {
                        errors += 1;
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
                    "Quarantined {} item(s) ({}) safely — {} error(s). Restore anytime from the Quarantine tab.",
                    moved_ids.len(),
                    format_bytes(freed),
                    errors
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

    fn build_ai_config(&self) -> Result<AiConfig, String> {
        let provider_str = self.ai_provider().to_string().to_lowercase();
        let provider = match provider_str.as_str() {
            "ollama" | "openai" | "openai_compatible" => AiProvider::OpenAiCompatible,
            _ => AiProvider::Gemini,
        };

        let api_key = secrets::load_api_key().unwrap_or_default();
        if provider == AiProvider::Gemini && api_key.is_empty() {
            return Err("No API key saved. Add your Gemini BYOK key in Settings or switch to local Ollama.".into());
        }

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

        Ok(AiConfig {
            provider,
            model: self.ai_model().to_string(),
            base_url,
            api_key,
            budget: CostBudget {
                max_api_calls: (*self.max_api_calls()).max(1) as usize,
                max_estimated_usd: (*self.max_usd_budget()).max(0.01),
                ..Default::default()
            },
        })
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
