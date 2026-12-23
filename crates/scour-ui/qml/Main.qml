import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.scour.app

ApplicationWindow {
    id: root
    width: 1120
    height: 720
    minimumWidth: 900
    minimumHeight: 600
    visible: true
    title: "Scour — Safety-First AI Disk Cleaner"
    color: "#0f1117"

    property int currentTab: 0

    ScourController {
        id: scour
        onQuarantineUpdated: quarantineModel.refreshForPath(scour.scanPath)
    }

    QuarantineModel {
        id: quarantineModel
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        // Left Sidebar
        Rectangle {
            Layout.fillHeight: true
            Layout.preferredWidth: 220
            color: "#161922"

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 8

                Text {
                    text: "SCOUR"
                    color: "#f8fafc"
                    font.pixelSize: 22
                    font.bold: true
                    font.letterSpacing: 2
                }
                Text {
                    text: "Rust + QML • Safety-First"
                    color: "#64748b"
                    font.pixelSize: 11
                    Layout.bottomMargin: 16
                }

                Repeater {
                    model: [
                        { label: "Scanner & Review", idx: 0 },
                        { label: "AI Rulebook", idx: 1 },
                        { label: "Quarantine (" + quarantineModel.entryCount + ")", idx: 2 },
                        { label: "BYOK Settings", idx: 3 }
                    ]
                    delegate: Button {
                        required property var modelData
                        Layout.fillWidth: true
                        Layout.preferredHeight: 40
                        text: modelData.label
                        onClicked: {
                            root.currentTab = modelData.idx
                            if (modelData.idx === 2) {
                                quarantineModel.refreshForPath(scour.scanPath)
                            }
                        }
                        background: Rectangle {
                            radius: 8
                            color: root.currentTab === modelData.idx ? "#2563eb" : (parent.hovered ? "#1e2433" : "transparent")
                        }
                        contentItem: Text {
                            text: parent.text
                            color: root.currentTab === modelData.idx ? "#ffffff" : "#cbd5e1"
                            font.pixelSize: 13
                            font.bold: root.currentTab === modelData.idx
                            verticalAlignment: Text.AlignVCenter
                            leftPadding: 10
                        }
                    }
                }

                Item { Layout.fillHeight: true }

                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: 64
                    radius: 8
                    color: "#111827"
                    border.color: "#1f2937"
                    ColumnLayout {
                        anchors.fill: parent
                        anchors.margins: 10
                        spacing: 2
                        Text {
                            text: "Quarantine-First Protection"
                            color: "#34d399"
                            font.pixelSize: 11
                            font.bold: true
                        }
                        Text {
                            text: "Files move to same-drive\n_ScourQuarantine (1-click undo)"
                            color: "#94a3b8"
                            font.pixelSize: 10
                        }
                    }
                }
            }
        }

        // Main Content Pane
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            // Top Status Header
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 54
                color: "#131722"
                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 20
                    anchors.rightMargin: 20
                    spacing: 12

                    BusyIndicator {
                        running: scour.busy
                        visible: scour.busy
                        Layout.preferredWidth: 22
                        Layout.preferredHeight: 22
                    }

                    Text {
                        text: scour.statusText
                        color: "#cbd5e1"
                        font.pixelSize: 13
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }

                    Text {
                        text: "Found: " + scour.totalFoundText
                        color: "#38bdf8"
                        font.pixelSize: 13
                        font.bold: true
                    }
                }
            }

            // Tab Stack
            StackLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                currentIndex: root.currentTab

                // TAB 0: Scanner & Dry-Run Review
                ColumnLayout {
                    Layout.margins: 20
                    spacing: 12

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10

                        TextField {
                            id: pathInput
                            Layout.fillWidth: true
                            text: scour.scanPath
                            placeholderText: "Target drive or folder (e.g. D:\\ or C:\\Users\\You\\Downloads)"
                            color: "#f8fafc"
                            onTextChanged: scour.scanPath = text
                            background: Rectangle {
                                radius: 6
                                color: "#1e2433"
                                border.color: "#334155"
                            }
                        }

                        CheckBox {
                            text: "System/AppData Rules"
                            checked: scour.includeSystemRules
                            onToggled: scour.includeSystemRules = checked
                            contentItem: Text {
                                text: parent.text
                                color: "#cbd5e1"
                                font.pixelSize: 12
                                leftPadding: parent.indicator.width + 6
                                verticalAlignment: Text.AlignVCenter
                            }
                        }

                        Button {
                            text: scour.busy ? "Scanning..." : "Scan (Dry-Run)"
                            enabled: !scour.busy
                            onClicked: scour.startScan()
                            background: Rectangle {
                                radius: 6
                                color: parent.enabled ? "#2563eb" : "#334155"
                            }
                            contentItem: Text {
                                text: parent.text
                                color: "#ffffff"
                                font.bold: true
                                leftPadding: 14
                                rightPadding: 14
                                verticalAlignment: Text.AlignVCenter
                            }
                        }

                        Button {
                            text: "Run AI Triage"
                            enabled: !scour.busy
                            onClicked: scour.runAiTriage()
                            background: Rectangle {
                                radius: 6
                                color: parent.enabled ? "#7c3aed" : "#334155"
                            }
                            contentItem: Text {
                                text: parent.text
                                color: "#ffffff"
                                font.bold: true
                                leftPadding: 14
                                rightPadding: 14
                                verticalAlignment: Text.AlignVCenter
                            }
                        }
                    }

                    // Tier 3 Explicit Opt-In Banner for Ambiguous Large Videos
                    Rectangle {
                        visible: scour.ambiguousVideoCount > 0
                        Layout.fillWidth: true
                        Layout.preferredHeight: 48
                        radius: 8
                        color: "#1e1b4b"
                        border.color: "#4f46e5"

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            Text {
                                text: "Found " + scour.ambiguousVideoCount + " ambiguous large video(s) that metadata alone couldn't classify (est. 2x3 contact-sheet cost: " + scour.videoCostText + ")."
                                color: "#e0e7ff"
                                font.pixelSize: 12
                                Layout.fillWidth: true
                            }
                            Button {
                                text: "Inspect Videos Visually"
                                enabled: !scour.busy
                                onClicked: scour.runVisualVideoScan()
                                background: Rectangle {
                                    radius: 6
                                    color: "#6366f1"
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: "#ffffff"
                                    font.pixelSize: 12
                                    font.bold: true
                                    leftPadding: 12
                                    rightPadding: 12
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }
                    }

                    // Search & Confidence Tier Filter Bar
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8

                        TextField {
                            id: filterInput
                            Layout.fillWidth: true
                            Layout.maximumWidth: 340
                            text: scour.filterText
                            placeholderText: "Filter by path, layer, or reason..."
                            color: "#f8fafc"
                            onTextChanged: scour.setFilterQuery(text)
                            background: Rectangle {
                                radius: 6
                                color: "#161922"
                                border.color: "#252b3b"
                            }
                        }

                        Repeater {
                            model: [
                                { label: "All", code: "all" },
                                { label: "Safe", code: "high_safe" },
                                { label: "AI Match", code: "high_ai" },
                                { label: "Rebuildable", code: "rebuildable" },
                                { label: "Review", code: "review" }
                            ]
                            delegate: Button {
                                required property var modelData
                                Layout.preferredHeight: 30
                                text: modelData.label
                                onClicked: scour.setConfidenceFilterMode(modelData.code)
                                background: Rectangle {
                                    radius: 6
                                    color: scour.confidenceFilter === modelData.code ? "#2563eb" : "#161922"
                                    border.color: scour.confidenceFilter === modelData.code ? "#3b82f6" : "#252b3b"
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: scour.confidenceFilter === modelData.code ? "#ffffff" : "#94a3b8"
                                    font.pixelSize: 11
                                    font.bold: scour.confidenceFilter === modelData.code
                                    leftPadding: 10
                                    rightPadding: 10
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }

                        Item { Layout.fillWidth: true }

                        Text {
                            visible: scour.candidateCount > 0
                            text: scour.visibleCount === scour.candidateCount
                                ? (scour.candidateCount + " item(s)")
                                : ("Showing " + scour.visibleCount + " of " + scour.candidateCount)
                            color: "#64748b"
                            font.pixelSize: 12
                        }
                    }

                    // Virtualized Candidate ListView bound directly to Rust QAbstractListModel
                    Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        ListView {
                            id: candidateList
                            anchors.fill: parent
                            clip: true
                            spacing: 6
                            model: scour

                            delegate: Rectangle {
                                required property int index
                                required property string itemPath
                                required property string sizeText
                                required property string layerLabel
                                required property string confidenceLabel
                                required property string confidenceCode
                                required property string reasonText
                                required property bool isChecked
                                required property bool cloudSynced
                                required property real sizeRatio
                                required property string ageText

                                width: candidateList.width
                                height: 84
                                radius: 8
                                color: isChecked ? "#172554" : "#161922"
                                border.color: isChecked ? "#3b82f6" : "#252b3b"

                                RowLayout {
                                    anchors.fill: parent
                                    anchors.margins: 12
                                    spacing: 12

                                    CheckBox {
                                        checked: isChecked
                                        onToggled: scour.toggleChecked(index)
                                    }

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 4

                                        RowLayout {
                                            spacing: 8
                                            Text {
                                                text: itemPath
                                                color: "#f8fafc"
                                                font.pixelSize: 13
                                                font.bold: true
                                                elide: Text.ElideMiddle
                                                Layout.fillWidth: true
                                            }
                                            Rectangle {
                                                radius: 4
                                                implicitHeight: 20
                                                implicitWidth: badgeText.implicitWidth + 12
                                                color: confidenceCode === "high_safe" ? "#064e3b"
                                                     : confidenceCode === "high_ai" ? "#312e81"
                                                     : confidenceCode === "rebuildable" ? "#78350f"
                                                     : "#3f3f46"
                                                Text {
                                                    id: badgeText
                                                    anchors.centerIn: parent
                                                    text: confidenceLabel
                                                    color: "#f8fafc"
                                                    font.pixelSize: 10
                                                    font.bold: true
                                                }
                                            }
                                            Rectangle {
                                                visible: cloudSynced
                                                radius: 4
                                                implicitHeight: 20
                                                implicitWidth: cloudLbl.implicitWidth + 10
                                                color: "#7f1d1d"
                                                Text {
                                                    id: cloudLbl
                                                    anchors.centerIn: parent
                                                    text: "CLOUD SYNCED"
                                                    color: "#fecaca"
                                                    font.pixelSize: 10
                                                    font.bold: true
                                                }
                                            }
                                        }

                                        Text {
                                            text: "[" + layerLabel + " • " + ageText + "] " + reasonText
                                            color: "#94a3b8"
                                            font.pixelSize: 12
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                        }

                                        // Proportional visual size bar relative to largest candidate
                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.preferredHeight: 4
                                            radius: 2
                                            color: "#1e2433"

                                            Rectangle {
                                                width: Math.max(6, parent.width * Math.min(1.0, Math.max(0.02, sizeRatio)))
                                                height: parent.height
                                                radius: 2
                                                color: confidenceCode === "high_safe" ? "#10b981"
                                                     : confidenceCode === "high_ai" ? "#818cf8"
                                                     : confidenceCode === "rebuildable" ? "#f59e0b"
                                                     : "#64748b"
                                            }
                                        }
                                    }

                                    Text {
                                        text: sizeText
                                        color: "#38bdf8"
                                        font.pixelSize: 14
                                        font.bold: true
                                        Layout.preferredWidth: 88
                                        horizontalAlignment: Text.AlignRight
                                    }
                                }
                            }
                        }

                        // Empty state before first scan or when filters match 0 rows
                        ColumnLayout {
                            anchors.centerIn: parent
                            spacing: 10
                            visible: !scour.busy && scour.visibleCount === 0

                            Text {
                                Layout.alignment: Qt.AlignHCenter
                                text: scour.candidateCount === 0
                                    ? "Dry-Run Ready — Zero Files Modified"
                                    : "No candidates match your current filter"
                                color: "#e2e8f0"
                                font.pixelSize: 16
                                font.bold: true
                            }
                            Text {
                                Layout.alignment: Qt.AlignHCenter
                                text: scour.candidateCount === 0
                                    ? "Choose a drive or folder above and click Scan (Dry-Run) to preview caches, build artifacts, and AI suggestions."
                                    : "Try clearing the search query or switching back to All categories."
                                color: "#64748b"
                                font.pixelSize: 12
                            }
                            Button {
                                Layout.alignment: Qt.AlignHCenter
                                visible: scour.candidateCount > 0
                                text: "Reset Filters"
                                onClicked: {
                                    scour.setFilterQuery("")
                                    scour.setConfidenceFilterMode("all")
                                }
                            }
                        }
                    }

                    // Bottom Action Bar
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 56
                        radius: 8
                        color: "#161922"
                        border.color: "#252b3b"

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            spacing: 10

                            Button {
                                text: "Select Safe Only"
                                onClicked: scour.selectSafeOnly()
                            }
                            Button {
                                text: "Clear"
                                onClicked: scour.clearSelection()
                            }
                            Item { Layout.fillWidth: true }
                            Text {
                                text: scour.selectedCount + " selected (" + scour.selectedSizeText + ")"
                                color: "#e2e8f0"
                                font.pixelSize: 13
                                font.bold: true
                            }
                            Button {
                                text: "Move Selected to Quarantine"
                                enabled: !scour.busy && scour.selectedCount > 0
                                onClicked: scour.quarantineSelected()
                                background: Rectangle {
                                    radius: 6
                                    color: parent.enabled ? "#059669" : "#334155"
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: "#ffffff"
                                    font.bold: true
                                    leftPadding: 16
                                    rightPadding: 16
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }
                    }
                }

                // TAB 1: User AI Rulebook Editor
                ColumnLayout {
                    Layout.margins: 20
                    spacing: 12

                    RowLayout {
                        Text {
                            text: "Your Personal AI Rulebook"
                            color: "#f8fafc"
                            font.pixelSize: 18
                            font.bold: true
                            Layout.fillWidth: true
                        }
                        Button { text: "YouTube Creator"; onClicked: scour.loadRulebookPreset("youtube-creator") }
                        Button { text: "Software Developer"; onClicked: scour.loadRulebookPreset("software-developer") }
                        Button { text: "PC Gamer"; onClicked: scour.loadRulebookPreset("gamer") }
                    }

                    Text {
                        text: "Write plain-English notes about what is disposable vs. sacred on your drives. Scour sends anonymized folder summaries alongside this Rulebook."
                        color: "#94a3b8"
                        font.pixelSize: 12
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        radius: 8
                        color: "#161922"
                        border.color: "#334155"
                        clip: true

                        Flickable {
                            id: rulebookFlick
                            anchors.fill: parent
                            anchors.margins: 6
                            clip: true
                            boundsBehavior: Flickable.StopAtBounds

                            TextArea.flickable: TextArea {
                                text: scour.rulebookText
                                onTextChanged: {
                                    if (scour.rulebookText !== text) {
                                        scour.rulebookText = text
                                    }
                                }
                                wrapMode: TextEdit.Wrap
                                color: "#f8fafc"
                                selectionColor: "#2563eb"
                                selectedTextColor: "#ffffff"
                                font.pixelSize: 13
                                padding: 8
                                background: null
                            }

                            ScrollBar.vertical: ScrollBar {}
                        }
                    }
                }

                // TAB 2: Same-Drive Quarantine & One-Click Restore
                ColumnLayout {
                    Layout.margins: 20
                    spacing: 12

                    RowLayout {
                        ColumnLayout {
                            Layout.fillWidth: true
                            Text {
                                text: "Same-Drive Quarantine (" + quarantineModel.quarantineTotalText + ")"
                                color: "#f8fafc"
                                font.pixelSize: 18
                                font.bold: true
                            }
                            Text {
                                text: quarantineModel.quarantineRootText + " — " + quarantineModel.statusMessage
                                color: "#94a3b8"
                                font.pixelSize: 12
                            }
                        }
                        Button {
                            text: "Refresh"
                            onClicked: quarantineModel.refreshForPath(scour.scanPath)
                        }
                    }

                    ListView {
                        id: quarantineList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 6
                        model: quarantineModel

                        delegate: Rectangle {
                            required property int index
                            required property string originalPath
                            required property string sizeText
                            required property string dateText
                            required property string reasonText

                            width: quarantineList.width
                            height: 68
                            radius: 8
                            color: "#161922"
                            border.color: "#252b3b"

                            RowLayout {
                                anchors.fill: parent
                                anchors.margins: 12
                                spacing: 12
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    Text {
                                        text: originalPath
                                        color: "#f8fafc"
                                        font.bold: true
                                        font.pixelSize: 13
                                        elide: Text.ElideMiddle
                                        Layout.fillWidth: true
                                    }
                                    Text {
                                        text: dateText + " • " + sizeText + " • " + reasonText
                                        color: "#94a3b8"
                                        font.pixelSize: 11
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                    }
                                }
                                Button {
                                    text: "Restore"
                                    onClicked: quarantineModel.restoreRow(index)
                                }
                                Button {
                                    text: "Purge Forever"
                                    onClicked: quarantineModel.purgeRow(index)
                                }
                            }
                        }
                    }
                }

                // TAB 3: BYOK Privacy & Cost Cap Settings
                ColumnLayout {
                    Layout.margins: 20
                    spacing: 14

                    Text {
                        text: "BYOK AI Provider & Privacy Guardrails"
                        color: "#f8fafc"
                        font.pixelSize: 18
                        font.bold: true
                    }
                    Text {
                        text: "Direct PC-to-API calls only — no Scour backend server ever sees your paths or key. Keys are encrypted locally via Windows DPAPI."
                        color: "#94a3b8"
                        font.pixelSize: 12
                    }

                    GridLayout {
                        columns: 2
                        columnSpacing: 14
                        rowSpacing: 12
                        Layout.maximumWidth: 680

                        Text { text: "Provider:"; color: "#cbd5e1" }
                        ComboBox {
                            Layout.fillWidth: true
                            model: ["gemini", "openai", "ollama"]
                            currentIndex: Math.max(0, model.indexOf(scour.aiProvider))
                            onActivated: scour.selectProvider(currentText)
                        }

                        Text { text: "Model:"; color: "#cbd5e1" }
                        TextField {
                            Layout.fillWidth: true
                            text: scour.aiModel
                            onTextEdited: {
                                scour.aiModel = text
                                scour.refreshVideoCost()
                            }
                            color: "#f8fafc"
                            background: Rectangle { radius: 6; color: "#1e2433"; border.color: "#334155" }
                        }

                        Text { text: "Custom Base URL (for Ollama/LM Studio):"; color: "#cbd5e1" }
                        TextField {
                            Layout.fillWidth: true
                            text: scour.aiBaseUrl
                            placeholderText: "Optional (e.g. http://localhost:11434/v1)"
                            onTextEdited: {
                                scour.aiBaseUrl = text
                                scour.refreshVideoCost()
                            }
                            color: "#f8fafc"
                            background: Rectangle { radius: 6; color: "#1e2433"; border.color: "#334155" }
                        }

                        Text { text: "BYOK API Key (" + (scour.hasApiKey ? "Saved" : "Not set") + "):"; color: "#cbd5e1" }
                        RowLayout {
                            Layout.fillWidth: true
                            TextField {
                                id: apiKeyField
                                Layout.fillWidth: true
                                echoMode: TextInput.Password
                                placeholderText: "Enter Gemini or OpenAI API key..."
                                color: "#f8fafc"
                                background: Rectangle { radius: 6; color: "#1e2433"; border.color: "#334155" }
                            }
                            Button {
                                text: "Save Key"
                                onClicked: {
                                    scour.saveApiKey(apiKeyField.text)
                                    apiKeyField.text = ""
                                }
                            }
                            Button {
                                text: "Clear"
                                onClicked: scour.clearApiKey()
                            }
                        }

                        Text { text: "Hard Cap — Max API Calls:"; color: "#cbd5e1" }
                        SpinBox {
                            from: 1
                            to: 200
                            value: scour.maxApiCalls
                            onValueModified: scour.maxApiCalls = value
                        }

                        Text {
                            text: "Never scan or send to AI\n(one full folder path per line):"
                            color: "#cbd5e1"
                            Layout.alignment: Qt.AlignTop
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            ScrollView {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 90
                                TextArea {
                                    id: excludedField
                                    text: scour.excludedFolders
                                    placeholderText: "D:\\Family\nD:\\Work\\Clients"
                                    color: "#f8fafc"
                                    background: Rectangle { radius: 6; color: "#1e2433"; border.color: "#334155" }
                                }
                            }
                            Button {
                                text: "Save"
                                Layout.alignment: Qt.AlignTop
                                onClicked: scour.saveExcludedFolders(excludedField.text)
                            }
                        }
                    }

                    Item { Layout.fillHeight: true }
                }
            }
        }
    }
}
