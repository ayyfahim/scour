use cxx_qt_build::{CxxQtBuilder, QmlModule};

fn main() {
    CxxQtBuilder::new_qml_module(
        QmlModule::new("com.scour.app").qml_file("qml/Main.qml"),
    )
    // Qt Qml requires linking Qt Network on macOS and some Linux distros
    .qt_module("Network")
    .files(["src/controller.rs", "src/quarantine_model.rs"])
    .build();
}
