//! Main `QAbstractListModel` + threaded controller exposed to QML via KDAB `cxx-qt`.
//!
//! Runs deterministic scans, BYOK hierarchical AI triage, Tier 2 visual video triage,
//! and same-drive Quarantine operations off the UI thread via `cxx_qt::Threading`.

use chrono::Utc;
use core::pin::Pin;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{
    QByteArray, QHash, QHashPair_i32_QByteArray, QList, QModelIndex, QString, QUrl, QVariant,
};
use scour_core::ai::{
    load_rulebook_preset, run_visual_video_triage, AiConfig, AiProvider, AiTriageResult, HttpAiBackend,
};
use scour_core::config::{self, Settings};
use scour_core::overview::{disk_map, totals_by_confidence};
use scour_core::quarantine::free_onedrive_space;
use scour_core::safety::is_at_or_below_path;
use scour_core::scanner::{list_drives, parse_roots};
use scour_core::secrets;
use scour_core::types::{
    format_bytes, CleanupCandidate, Confidence, DetectionLayer, HeldBack, ScanProgress, ScanReport,
};
use scour_core::ScourEngine;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

        include!("cxx-qt-lib/qurl.h");
        type QUrl = cxx_qt_lib::QUrl;

        include!("cxx-qt-lib/qlist.h");
        type QList_i32 = cxx_qt_lib::QList<i32>;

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
        #[qproperty(bool, scanning)]
        #[qproperty(QString, drives_json)]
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
        #[qproperty(i32, min_folder_mb)]
        #[qproperty(i32, min_candidate_kb)]
        #[qproperty(i32, dev_min_age_days)]
        #[qproperty(QString, breakdown_json)]
        #[qproperty(QString, held_back_json)]
        #[qproperty(i32, held_back_count)]
        #[qproperty(QString, map_json)]
        #[qproperty(QString, map_folder)]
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

        #[inherit]
        #[qsignal]
        fn data_changed(
            self: Pin<&mut Self>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QList_i32,
        );

        #[inherit]
        fn index(&self, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;

        #[qinvokable]
        fn start_scan(self: Pin<&mut Self>);

        #[qinvokable]
        fn stop_scan(self: Pin<&mut Self>);

        /// Show how far the running scan is. The window asks for this twice a second.
        #[qinvokable]
        fn refresh_progress(self: Pin<&mut Self>);

        /// Use the folder chosen in the folder window as the scan target.
        #[qinvokable]
        fn choose_folder(self: Pin<&mut Self>, folder: &QUrl);

        /// Show an item in Explorer / Finder / the file manager.
        #[qinvokable]
        fn show_in_folder(self: Pin<&mut Self>, row: i32);

        /// The same for an item of the "held back" list.
        #[qinvokable]
        fn show_held_back(self: Pin<&mut Self>, row: i32);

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

        /// Remember the Rulebook and settings for the next start.
        #[qinvokable]
        fn save_settings(self: Pin<&mut Self>);

        /// Show a scanned folder on the disk map. An empty path shows everything scanned.
        #[qinvokable]
        fn open_map(self: Pin<&mut Self>, folder: &QString, aspect: f64);

        #[qinvokable]
        fn open_map_parent(self: Pin<&mut Self>, aspect: f64);

        /// Make a OneDrive item online-only instead of removing it.
        #[qinvokable]
        fn free_cloud_space(self: Pin<&mut Self>, row: i32);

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
    scanning: bool,
    drives_json: QString,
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
    min_folder_mb: i32,
    min_candidate_kb: i32,
    dev_min_age_days: i32,
    breakdown_json: QString,
    held_back_json: QString,
    held_back_count: i32,
    map_json: QString,
    map_folder: QString,

    /// What is on disk now, to skip saving when nothing changed.
    saved_settings: Option<Settings>,
    /// `None` when the saved list could not be read: scanning stays off until it is saved again.
    exclusions: Option<Vec<PathBuf>>,
    all_rows: Vec<CandidateRow>,
    visible_indices: Vec<usize>,
    max_candidate_bytes: u64,
    last_report: Option<ScanReport>,
    /// The scan that is running, if any.
    progress: Arc<ScanProgress>,
}

impl Default for ScourControllerRust {
    fn default() -> Self {
        let default_path = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .to_string_lossy()
            .to_string();

        let (settings, settings_problem) = match Settings::load() {
            Ok(settings) => (settings, None),
            Err(err) => (Settings::default(), Some(err)),
        };
        let has_key = secrets::load_api_key(settings.provider_kind()).is_some();
        let (exclusions, mut status) = match config::load_exclusions() {
            Ok(list) => (
                Some(list),
                "Ready — Dry-run safe mode active. Nothing deletes without confirmation.".to_string(),
            ),
            Err(err) => (None, format!("{EXCLUSIONS_UNREADABLE} ({err:#})")),
        };
        if let (Some(err), Some(_)) = (&settings_problem, &exclusions) {
            status = format!(
                "Your saved Rulebook and settings could not be read, so the defaults are shown. Check your Rulebook before using AI. ({err:#})"
            );
        }
        let excluded_text = join_paths(exclusions.as_deref().unwrap_or_default());

        Self {
            scan_path: QString::from(&default_path),
            rulebook_text: QString::from(&settings.rulebook),
            status_text: QString::from(&status),
            total_found_text: QString::from("0 B"),
            selected_size_text: QString::from("0 B"),
            busy: false,
            scanning: false,
            drives_json: QString::from(&drives_json()),
            include_system_rules: settings.include_system_rules,
            candidate_count: 0,
            visible_count: 0,
            selected_count: 0,
            ambiguous_video_count: 0,
            video_cost_text: QString::from("$0.0000"),
            filter_text: QString::from(""),
            confidence_filter: QString::from("all"),
            ai_provider: QString::from(&settings.provider),
            ai_model: QString::from(&settings.model),
            ai_base_url: QString::from(&settings.base_url),
            has_api_key: has_key,
            max_api_calls: settings.max_api_calls as i32,
            max_usd_budget: settings.max_usd,
            excluded_folders: QString::from(&excluded_text),
            min_folder_mb: i32::try_from(settings.min_folder_mb).unwrap_or(i32::MAX),
            min_candidate_kb: i32::try_from(settings.min_candidate_kb).unwrap_or(i32::MAX),
            dev_min_age_days: i32::try_from(settings.dev_min_age_days).unwrap_or(i32::MAX),
            breakdown_json: QString::from("[]"),
            held_back_json: QString::from("[]"),
            held_back_count: 0,
            map_json: QString::from("[]"),
            map_folder: QString::from(""),
            saved_settings: settings_problem.is_none().then_some(settings),
            exclusions,
            all_rows: Vec::new(),
            visible_indices: Vec::new(),
            max_candidate_bytes: 1,
            last_report: None,
            progress: Arc::default(),
        }
    }
}

/// Shape of the map until the window reports its real size.
const DEFAULT_MAP_ASPECT: f64 = 1.6;

const EXCLUSIONS_UNREADABLE: &str =
    "Your list of excluded folders could not be read. Save it again in Settings before scanning.";

/// The drive buttons above the list: `[{"path": "D:\\", "free": "60 GB"}]`.
fn drives_json() -> String {
    let drives: Vec<_> = list_drives()
        .iter()
        .map(|(path, free)| json!({ "path": path.to_string_lossy(), "free": format_bytes(*free) }))
        .collect();
    json!(drives).to_string()
}

/// The "held back" list for the window. `row` is the place in the report, also after filtering.
fn held_back_json(held_back: &[HeldBack]) -> String {
    let items: Vec<_> = held_back
        .iter()
        .enumerate()
        .map(|(row, item)| {
            json!({
                "row": row,
                "path": item.path.to_string_lossy(),
                "size": format_bytes(item.size_bytes),
                "reason": item.reason,
            })
        })
        .collect();
    json!(items).to_string()
}

/// Open the file manager with this item selected.
fn reveal(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    let mut command = {
        use std::os::windows::process::CommandExt;
        // Explorer reads its command line in its own way, so the quotes must be exactly here.
        // A Windows path can never contain a quote itself.
        let mut c = std::process::Command::new("explorer.exe");
        c.raw_arg(format!("/select,\"{}\"", path.display()));
        c
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = std::process::Command::new("open");
        c.arg("-R").arg(path);
        c
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut command = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path.parent().unwrap_or(path));
        c
    };
    command.spawn().map(|_| ())
}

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
        // The rules only suspected this one, so add what the AI thinks of it.
        if let Some(row) = rows
            .iter_mut()
            .find(|r| r.item.path == item.path && r.item.confidence == Confidence::ReviewRequired)
        {
            let own = row.item.reason.split(" | AI: ").next().unwrap_or_default();
            row.item.reason = format!("{own} | AI: {}", item.reason);
            continue;
        }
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
        format!(" Not everything was checked: {err}")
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
        let roots = parse_roots(&self.scan_path().to_string());
        if let Some(problem) = match roots.iter().find(|r| !r.is_dir()) {
            Some(missing) => Some(format!("Folder not found: {}", missing.display())),
            None if roots.is_empty() => Some("Choose a drive or folder first.".to_string()),
            None => None,
        } {
            self.as_mut().set_status_text(QString::from(&problem));
            return;
        }
        self.as_mut().save_settings();
        let settings = self.current_settings();
        let mut cfg = settings.scan_config(roots, exclusions.clone());
        cfg.progress = Arc::default();
        self.as_mut().rust_mut().progress = cfg.progress.clone();
        self.as_mut().set_busy(true);
        self.as_mut().set_scanning(true);
        self.as_mut().refresh_progress();

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::with_exclusions(exclusions);
            let result = engine.scan(&cfg, settings.include_system_rules);

            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                qobj.as_mut().set_scanning(false);
                match result {
                    Ok(report) => {
                        let video_count = report.ambiguous_videos.len() as i32;
                        let app_caches = if settings.include_system_rules {
                            ", plus the app caches on this PC"
                        } else {
                            ""
                        };
                        let mut status = format!(
                            "Scan finished in {:.1} seconds: {} folders and {} files where you chose{app_caches} (skipped {} protected, {} online-only).",
                            report.stats.duration_ms as f64 / 1000.0,
                            report.stats.dirs_scanned,
                            report.stats.files_scanned,
                            report.stats.skipped_protected,
                            report.stats.skipped_cloud_placeholders
                        );
                        if !report.held_back.is_empty() {
                            let bytes: u64 = report.held_back.iter().map(|h| h.size_bytes).sum();
                            status.push_str(&format!(
                                " {} more ({}) are not offered. See \"Held back\" for the reasons.",
                                report.held_back.len(),
                                format_bytes(bytes)
                            ));
                        }

                        let rows: Vec<CandidateRow> = report
                            .candidates
                            .iter()
                            .cloned()
                            .map(|item| {
                                let checked = item.default_selected;
                                CandidateRow { item, checked }
                            })
                            .collect();

                        qobj.as_mut()
                            .set_held_back_json(QString::from(&held_back_json(&report.held_back)));
                        qobj.as_mut()
                            .set_held_back_count(report.held_back.len() as i32);

                        {
                            let mut rust = qobj.as_mut().rust_mut();
                            rust.all_rows = rows;
                            rust.last_report = Some(report);
                        }

                        qobj.as_mut().rebuild_visible_model();
                        qobj.as_mut().set_ambiguous_video_count(video_count);
                        qobj.as_mut().refresh_video_cost();
                        qobj.as_mut().show_map(None, DEFAULT_MAP_ASPECT);
                        qobj.as_mut().set_status_text(QString::from(&status));
                    }
                    Err(err) => {
                        qobj.as_mut()
                            .set_status_text(QString::from(&format!("{err:#}")));
                    }
                }
            });
        });
    }

    fn stop_scan(mut self: Pin<&mut Self>) {
        self.progress.stop();
        self.as_mut().refresh_progress();
    }

    fn refresh_progress(mut self: Pin<&mut Self>) {
        if !*self.scanning() {
            return;
        }
        let text = if self.progress.is_stopped() {
            "Stopping...".to_string()
        } else {
            match self.progress.step() {
                "" => "Starting the scan...".to_string(),
                step => format!("Scanning {step}... {} checks so far", self.progress.checks()),
            }
        };
        self.as_mut().set_status_text(QString::from(&text));
    }

    fn choose_folder(mut self: Pin<&mut Self>, folder: &QUrl) {
        if let Some(path) = folder.to_local_file() {
            // Qt gives `D:/Videos`; everything else in the window shows `D:\Videos`.
            let path: PathBuf = Path::new(&path.to_string()).components().collect();
            self.as_mut()
                .set_scan_path(QString::from(path.to_string_lossy().as_ref()));
        }
    }

    fn show_in_folder(mut self: Pin<&mut Self>, row: i32) {
        let path = usize::try_from(row)
            .ok()
            .and_then(|row| self.visible_indices.get(row))
            .and_then(|idx| self.all_rows.get(*idx))
            .map(|r| r.item.path.clone());
        self.as_mut().reveal_or_warn(path);
    }

    fn show_held_back(mut self: Pin<&mut Self>, row: i32) {
        let path = usize::try_from(row)
            .ok()
            .and_then(|row| self.last_report.as_ref()?.held_back.get(row))
            .map(|h| h.path.clone());
        self.as_mut().reveal_or_warn(path);
    }

    fn reveal_or_warn(self: Pin<&mut Self>, path: Option<PathBuf>) {
        if let Some(Err(err)) = path.map(|p| reveal(&p)) {
            self.set_status_text(QString::from(&format!(
                "Could not open the file manager: {err}"
            )));
        }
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
        self.as_mut().save_settings();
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
        if let Some(entry) = self.as_mut().rust_mut().all_rows.get_mut(real_idx) {
            entry.checked = !entry.checked;
        }
        self.ticks_changed(row, row);
    }

    fn select_safe_only(mut self: Pin<&mut Self>) {
        for entry in &mut self.as_mut().rust_mut().all_rows {
            entry.checked = entry.item.confidence == Confidence::HighSafe;
        }
        let last = self.visible_indices.len() as i32 - 1;
        self.ticks_changed(0, last);
    }

    fn clear_selection(mut self: Pin<&mut Self>) {
        for entry in &mut self.as_mut().rust_mut().all_rows {
            entry.checked = false;
        }
        let last = self.visible_indices.len() as i32 - 1;
        self.ticks_changed(0, last);
    }

    /// Redraw the ticks of these rows. The list stays where it is instead of jumping to the top.
    fn ticks_changed(mut self: Pin<&mut Self>, first: i32, last: i32) {
        if last >= first {
            let parent = QModelIndex::default();
            let from = self.index(first, 0, &parent);
            let to = self.index(last, 0, &parent);
            let mut roles = QList::<i32>::default();
            roles.append(ROLE_CHECKED);
            self.as_mut().data_changed(&from, &to, &roles);
        }
        self.recompute_totals();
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
        let checked: Vec<&CleanupCandidate> = self
            .all_rows
            .iter()
            .filter(|r| r.checked)
            .map(|r| &r.item)
            .collect();
        // Something inside another chosen item moves along with it.
        let chosen: Vec<CleanupCandidate> = checked
            .iter()
            .filter(|c| {
                !checked
                    .iter()
                    .any(|o| o.path != c.path && is_at_or_below_path(&c.path, &o.path))
            })
            .map(|c| (*c).clone())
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
            let mut moved: Vec<PathBuf> = Vec::new();
            let mut freed = 0u64;
            let mut errors = 0usize;
            let mut first_error = String::new();

            for (cand, res) in chosen.iter().zip(results) {
                match res {
                    Ok(entry) => {
                        moved.push(cand.path.clone());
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
                    .retain(|r| !moved.iter().any(|m| is_at_or_below_path(&r.item.path, m)));
                qobj.as_mut().rebuild_visible_model();

                qobj.as_mut().set_status_text(QString::from(&format!(
                    "Quarantined {} item(s) ({}) safely — {} error(s). Restore anytime from the Quarantine tab.{}",
                    moved.len(),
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
        match secrets::save_api_key(self.current_settings().provider_kind(), &raw) {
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
        let _ = secrets::clear_api_key(self.current_settings().provider_kind());
        self.as_mut().set_has_api_key(false);
        self.as_mut()
            .set_status_text(QString::from("Cleared saved BYOK API key."));
    }

    /// Switch provider and fill in a model that works with it.
    fn select_provider(mut self: Pin<&mut Self>, provider: &QString) {
        if self.ai_provider() == provider {
            return;
        }
        let model = Settings::default_model(&provider.to_string());
        self.as_mut().set_ai_provider(provider.clone());
        self.as_mut().set_ai_model(QString::from(model));
        self.as_mut().set_ai_base_url(QString::from(""));
        let has_key = secrets::load_api_key(self.current_settings().provider_kind()).is_some();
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

    fn build_ai_config(&self) -> Result<AiConfig, String> {
        let mut config = self.ai_config();
        // A local model needs no key, so do not hand it one.
        if self.ai_provider().to_string().to_lowercase() != "ollama" {
            config.api_key = secrets::load_api_key(config.provider).unwrap_or_default();
        }
        if config.provider != AiProvider::OpenAiCompatible && config.api_key.is_empty() {
            return Err("No API key saved. Add your own key for this provider in Settings or switch to local Ollama.".into());
        }
        Ok(config)
    }

    /// The current AI settings, without the key.
    fn ai_config(&self) -> AiConfig {
        self.current_settings().ai_config()
    }

    /// The settings as shown in the window right now.
    fn current_settings(&self) -> Settings {
        Settings {
            provider: self.ai_provider().to_string(),
            model: self.ai_model().to_string(),
            base_url: self.ai_base_url().to_string(),
            max_api_calls: (*self.max_api_calls()).max(1) as usize,
            max_usd: (*self.max_usd_budget()).max(0.01),
            min_folder_mb: (*self.min_folder_mb()).max(1) as u64,
            min_candidate_kb: (*self.min_candidate_kb()).max(1) as u64,
            dev_min_age_days: (*self.dev_min_age_days()).max(1).into(),
            include_system_rules: *self.include_system_rules(),
            rulebook: self.rulebook_text().to_string(),
        }
    }

    fn save_settings(mut self: Pin<&mut Self>) {
        let settings = self.current_settings();
        if self.saved_settings.as_ref() == Some(&settings) {
            return;
        }
        match settings.save() {
            Ok(()) => self.as_mut().rust_mut().saved_settings = Some(settings),
            Err(err) => self.as_mut().set_status_text(QString::from(&format!(
                "Could not save your Rulebook and settings: {err:#}"
            ))),
        }
    }

    fn open_map(self: Pin<&mut Self>, folder: &QString, aspect: f64) {
        let folder = folder.to_string();
        let folder = (!folder.is_empty()).then(|| PathBuf::from(folder));
        self.show_map(folder, aspect);
    }

    fn open_map_parent(self: Pin<&mut Self>, aspect: f64) {
        let current = PathBuf::from(self.map_folder().to_string());
        let parent = self.last_report.as_ref().and_then(|report| {
            let is_root = report.top_level_dirs.contains(&current);
            let parent = current.parent().filter(|p| report.folders.contains_key(*p));
            parent.filter(|_| !is_root).map(Path::to_path_buf)
        });
        self.show_map(parent, aspect);
    }

    fn show_map(mut self: Pin<&mut Self>, folder: Option<PathBuf>, aspect: f64) {
        let Some(report) = self.last_report.as_ref() else {
            return;
        };
        // With a single scanned folder, one big tile would say nothing, so open it right away.
        let folder = folder.or_else(|| match report.top_level_dirs.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        });
        let tiles = disk_map(
            &report.folders,
            &report.top_level_dirs,
            folder.as_deref(),
            aspect,
        );
        let tiles: Vec<_> = tiles
            .iter()
            .map(|t| {
                json!({
                    "label": t.label,
                    "folder": t.folder.as_ref().map_or_else(String::new, |p| p.to_string_lossy().to_string()),
                    "size": format_bytes(t.bytes),
                    "x": t.x, "y": t.y, "w": t.w, "h": t.h,
                })
            })
            .collect();
        let name = folder.map_or_else(String::new, |p| p.to_string_lossy().to_string());
        self.as_mut().set_map_folder(QString::from(&name));
        self.as_mut()
            .set_map_json(QString::from(&json!(tiles).to_string()));
    }

    fn free_cloud_space(mut self: Pin<&mut Self>, row: i32) {
        if *self.busy() {
            return;
        }
        let item = usize::try_from(row)
            .ok()
            .and_then(|row| self.visible_indices.get(row))
            .and_then(|idx| self.all_rows.get(*idx))
            .map(|r| r.item.clone());
        let (Some(item), Some(exclusions)) = (item, self.exclusions_or_warn()) else {
            return;
        };
        self.as_mut().set_busy(true);
        self.as_mut().set_status_text(QString::from(
            "Asking OneDrive to keep this item online only...",
        ));

        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let engine = ScourEngine::with_exclusions(exclusions);
            let result = free_onedrive_space(&item.path, &engine.guard);
            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                let status = match result {
                    Ok(()) => {
                        qobj.as_mut()
                            .rust_mut()
                            .all_rows
                            .retain(|r| r.item.path != item.path);
                        qobj.as_mut().rebuild_visible_model();
                        format!(
                            "{} is now online only. OneDrive frees the space in the background, and the cloud copy stays.",
                            item.path.display()
                        )
                    }
                    Err(err) => format!("Could not free the space: {err:#}"),
                };
                qobj.as_mut().set_status_text(QString::from(&status));
            });
        });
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
        let tiers = totals_by_confidence(self.all_rows.iter().map(|r| &r.item));
        let total_bytes: u64 = tiers.iter().map(|t| t.bytes).sum();
        let checked = self.all_rows.iter().filter(|r| r.checked);
        let sel_bytes: u64 = totals_by_confidence(checked.map(|r| &r.item))
            .iter()
            .map(|t| t.bytes)
            .sum();
        let breakdown: Vec<_> = tiers
            .iter()
            .filter(|t| t.items > 0)
            .map(|t| {
                json!({
                    "code": confidence_code_for(t.confidence),
                    "size": format_bytes(t.bytes),
                    "items": t.items,
                    "share": t.bytes as f64 / total_bytes.max(1) as f64,
                })
            })
            .collect();
        self.as_mut()
            .set_breakdown_json(QString::from(&json!(breakdown).to_string()));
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
