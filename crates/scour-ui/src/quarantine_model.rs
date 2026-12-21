//! `QAbstractListModel` for inspecting, restoring, and purging same-drive Quarantine entries.

use core::pin::Pin;
use cxx_qt::CxxQtType;
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use scour_core::quarantine::QuarantineEntry;
use scour_core::types::format_bytes;
use scour_core::ScourEngine;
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

    #[auto_cxx_name]
    unsafe extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(QString, quarantine_root_text)]
        #[qproperty(QString, quarantine_total_text)]
        #[qproperty(QString, status_message)]
        #[qproperty(i32, entry_count)]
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
        fn refresh_for_path(self: Pin<&mut Self>, sample_path: &QString);

        #[qinvokable]
        fn restore_row(self: Pin<&mut Self>, row: i32);

        #[qinvokable]
        fn purge_row(self: Pin<&mut Self>, row: i32);
    }
}

pub struct QuarantineModelRust {
    quarantine_root_text: QString,
    quarantine_total_text: QString,
    status_message: QString,
    entry_count: i32,
    q_root: PathBuf,
    entries: Vec<QuarantineEntry>,
}

impl Default for QuarantineModelRust {
    fn default() -> Self {
        let engine = ScourEngine::default();
        let sample = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let q_root = engine.quarantine_root_for(&sample);
        let entries = engine.quarantine.list_entries(&q_root).unwrap_or_default();
        let total: u64 = entries.iter().map(|e| e.size_bytes).sum();
        let count = entries.len() as i32;

        Self {
            quarantine_root_text: QString::from(q_root.to_string_lossy().as_ref()),
            quarantine_total_text: QString::from(&format_bytes(total)),
            status_message: QString::from("Items in Quarantine can be restored in one click."),
            entry_count: count,
            q_root,
            entries,
        }
    }
}

impl qobject::QuarantineModel {
    fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.entries.len() as i32
    }

    fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some(entry) = self.entries.get(index.row() as usize) else {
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

    fn refresh_for_path(mut self: Pin<&mut Self>, sample_path: &QString) {
        let engine = ScourEngine::default();
        let sample = PathBuf::from(sample_path.to_string());
        let q_root = engine.quarantine_root_for(&sample);
        let entries = engine.quarantine.list_entries(&q_root).unwrap_or_default();
        let total: u64 = entries.iter().map(|e| e.size_bytes).sum();
        let count = entries.len() as i32;

        self.as_mut().begin_reset_model();
        {
            let mut rust = self.as_mut().rust_mut();
            rust.q_root = q_root.clone();
            rust.entries = entries;
        }
        self.as_mut().end_reset_model();

        self.as_mut()
            .set_quarantine_root_text(QString::from(q_root.to_string_lossy().as_ref()));
        self.as_mut()
            .set_quarantine_total_text(QString::from(&format_bytes(total)));
        self.as_mut().set_entry_count(count);
    }

    fn restore_row(mut self: Pin<&mut Self>, row: i32) {
        let Some(entry) = self.entries.get(row as usize).cloned() else {
            return;
        };
        let q_root = self.q_root.clone();
        let engine = ScourEngine::default();
        match engine.quarantine.restore_entry(&q_root, &entry.id) {
            Ok(restored) => {
                self.as_mut().set_status_message(QString::from(&format!(
                    "Restored {}",
                    restored.display()
                )));
                let path_q = QString::from(entry.original_path.to_string_lossy().as_ref());
                self.as_mut().refresh_for_path(&path_q);
            }
            Err(err) => {
                self.as_mut()
                    .set_status_message(QString::from(&format!("Restore failed: {err}")));
            }
        }
    }

    fn purge_row(mut self: Pin<&mut Self>, row: i32) {
        let Some(entry) = self.entries.get(row as usize).cloned() else {
            return;
        };
        let q_root = self.q_root.clone();
        let engine = ScourEngine::default();
        match engine.quarantine.purge_entry(&q_root, &entry.id) {
            Ok(freed) => {
                self.as_mut().set_status_message(QString::from(&format!(
                    "Permanently purged {} ({})",
                    entry.original_path.display(),
                    format_bytes(freed)
                )));
                let path_q = QString::from(entry.original_path.to_string_lossy().as_ref());
                self.as_mut().refresh_for_path(&path_q);
            }
            Err(err) => {
                self.as_mut()
                    .set_status_message(QString::from(&format!("Purge failed: {err}")));
            }
        }
    }
}
