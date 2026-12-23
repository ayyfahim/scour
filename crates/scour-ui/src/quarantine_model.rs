//! `QAbstractListModel` for inspecting, restoring, and purging Quarantine entries on every drive.

use core::pin::Pin;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use scour_core::quarantine::QuarantineEntry;
use scour_core::types::format_bytes;
use scour_core::ScourEngine;
use chrono::Utc;
use std::path::PathBuf;

const ROLE_ENTRY_ID: i32 = 256;
const ROLE_ORIG_PATH: i32 = 257;
const ROLE_SIZE_TEXT: i32 = 258;
const ROLE_DATE_TEXT: i32 = 259;
const ROLE_REASON: i32 = 260;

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

    impl cxx_qt::Threading for QuarantineModel {}

    #[auto_cxx_name]
    unsafe extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(QString, quarantine_root_text)]
        #[qproperty(QString, quarantine_total_text)]
        #[qproperty(QString, status_message)]
        #[qproperty(i32, entry_count)]
        #[qproperty(bool, busy)]
        type QuarantineModel = super::QuarantineModelRust;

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
        fn refresh(self: Pin<&mut Self>);

        #[qinvokable]
        fn restore_row(self: Pin<&mut Self>, row: i32);

        #[qinvokable]
        fn purge_row(self: Pin<&mut Self>, row: i32);

        /// How many items have been in Quarantine for at least `days` days.
        #[qinvokable]
        fn count_older_than(&self, days: i32) -> i32;

        #[qinvokable]
        fn purge_older_than(self: Pin<&mut Self>, days: i32);
    }
}

pub struct QuarantineModelRust {
    quarantine_root_text: QString,
    quarantine_total_text: QString,
    status_message: QString,
    entry_count: i32,
    busy: bool,
    /// Each entry with the Quarantine folder it is in (every drive has its own).
    entries: Vec<(PathBuf, QuarantineEntry)>,
}

/// Everything in Quarantine on all drives, plus a note about any undo list that cannot be read.
fn list_all() -> (Vec<(PathBuf, QuarantineEntry)>, Option<String>) {
    let quarantine = ScourEngine::default().quarantine;
    let mut entries = Vec::new();
    let mut problem = None;
    for root in quarantine.existing_roots() {
        match quarantine.list_entries(&root) {
            Ok(list) => entries.extend(list.into_iter().map(|e| (root.clone(), e))),
            Err(err) => {
                problem = Some(format!(
                    "The undo list in {} cannot be read ({err:#}). Your files are still in that folder.",
                    root.display()
                ));
            }
        }
    }
    entries.sort_by(|a, b| b.1.quarantined_at.cmp(&a.1.quarantined_at));
    (entries, problem)
}

fn describe(entries: &[(PathBuf, QuarantineEntry)]) -> (String, String) {
    let mut roots: Vec<String> = entries.iter().map(|(r, _)| r.display().to_string()).collect();
    roots.sort();
    roots.dedup();
    let roots = if roots.is_empty() {
        "Nothing in Quarantine".to_string()
    } else {
        roots.join(", ")
    };
    (roots, format_bytes(entries.iter().map(|(_, e)| e.size_bytes).sum()))
}

impl Default for QuarantineModelRust {
    fn default() -> Self {
        let (entries, problem) = list_all();
        let (roots, total) = describe(&entries);
        let status = problem
            .unwrap_or_else(|| "Items in Quarantine can be restored in one click.".to_string());
        Self {
            quarantine_root_text: QString::from(&roots),
            quarantine_total_text: QString::from(&total),
            status_message: QString::from(&status),
            entry_count: entries.len() as i32,
            busy: false,
            entries,
        }
    }
}

impl qobject::QuarantineModel {
    fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.entries.len() as i32
    }

    fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some((_, entry)) = self.entries.get(index.row() as usize) else {
            return QVariant::default();
        };
        match role {
            ROLE_ENTRY_ID => QVariant::from(&QString::from(&entry.id)),
            ROLE_ORIG_PATH => {
                QVariant::from(&QString::from(entry.original_path.to_string_lossy().as_ref()))
            }
            ROLE_SIZE_TEXT => QVariant::from(&QString::from(&format_bytes(entry.size_bytes))),
            ROLE_DATE_TEXT => QVariant::from(&QString::from(
                &entry.quarantined_at.format("%Y-%m-%d %H:%M").to_string(),
            )),
            ROLE_REASON => QVariant::from(&QString::from(&entry.reason)),
            _ => QVariant::default(),
        }
    }

    fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(ROLE_ENTRY_ID, QByteArray::from("entryId"));
        roles.insert(ROLE_ORIG_PATH, QByteArray::from("originalPath"));
        roles.insert(ROLE_SIZE_TEXT, QByteArray::from("sizeText"));
        roles.insert(ROLE_DATE_TEXT, QByteArray::from("dateText"));
        roles.insert(ROLE_REASON, QByteArray::from("reasonText"));
        roles
    }

    fn refresh(mut self: Pin<&mut Self>) {
        let (entries, problem) = list_all();
        let (roots, total) = describe(&entries);
        let count = entries.len() as i32;

        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().entries = entries;
        self.as_mut().end_reset_model();

        self.as_mut().set_quarantine_root_text(QString::from(&roots));
        self.as_mut().set_quarantine_total_text(QString::from(&total));
        self.as_mut().set_entry_count(count);
        if let Some(problem) = problem {
            self.as_mut().set_status_message(QString::from(&problem));
        }
    }

    fn restore_row(self: Pin<&mut Self>, row: i32) {
        let Some((root, entry)) = self.entry_at(row) else {
            return;
        };
        self.run_in_background(move || {
            match ScourEngine::default().quarantine.restore_entry(&root, &entry.id) {
                Ok(restored) => format!("Restored {}", restored.display()),
                Err(err) => format!("Restore failed: {err:#}"),
            }
        });
    }

    fn purge_row(self: Pin<&mut Self>, row: i32) {
        let Some((root, entry)) = self.entry_at(row) else {
            return;
        };
        self.run_in_background(move || {
            match ScourEngine::default().quarantine.purge_entry(&root, &entry.id) {
                Ok(freed) => format!(
                    "Permanently deleted {} ({})",
                    entry.original_path.display(),
                    format_bytes(freed)
                ),
                Err(err) => format!("Delete failed: {err:#}"),
            }
        });
    }

    fn count_older_than(&self, days: i32) -> i32 {
        let now = Utc::now();
        self.entries
            .iter()
            .filter(|(_, e)| (now - e.quarantined_at).num_days() >= i64::from(days))
            .count() as i32
    }

    fn purge_older_than(self: Pin<&mut Self>, days: i32) {
        if days < 1 {
            return;
        }
        self.run_in_background(move || {
            let quarantine = ScourEngine::default().quarantine;
            let (mut items, mut freed, mut problems) = (0, 0u64, Vec::new());
            for root in quarantine.existing_roots() {
                match quarantine.purge_older_than(&root, i64::from(days)) {
                    Ok((count, bytes)) => {
                        items += count;
                        freed += bytes;
                    }
                    Err(err) => problems.push(format!("{err:#}")),
                }
            }
            let mut text = format!(
                "Permanently deleted {items} item(s) older than {days} days ({}).",
                format_bytes(freed)
            );
            if !problems.is_empty() {
                text.push_str(&format!(" Problems: {}", problems.join("; ")));
            }
            text
        });
    }

    fn entry_at(&self, row: i32) -> Option<(PathBuf, QuarantineEntry)> {
        self.entries.get(usize::try_from(row).ok()?).cloned()
    }

    /// Deleting many gigabytes takes a while, so the window must not wait for it.
    fn run_in_background(mut self: Pin<&mut Self>, job: impl FnOnce() -> String + Send + 'static) {
        if *self.busy() {
            return;
        }
        self.as_mut().set_busy(true);
        let qt_thread = self.qt_thread();
        std::thread::spawn(move || {
            let message = job();
            let _ = qt_thread.queue(move |mut qobj| {
                qobj.as_mut().set_busy(false);
                qobj.as_mut().set_status_message(QString::from(&message));
                qobj.as_mut().refresh();
            });
        });
    }
}
