import QtQuick
// One fixed look everywhere: the native Windows style ignores our colours.
import QtQuick.Controls.Fusion
import QtQuick.Dialogs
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

    palette {
        window: "#161922"
        windowText: "#e2e8f0"
        base: "#1e2330"
        alternateBase: "#161922"
        text: "#f8fafc"
        placeholderText: "#7c8aa0"
        button: "#2a3142"
        buttonText: "#f1f5f9"
        highlight: "#2563eb"
        highlightedText: "#ffffff"
        toolTipBase: "#1e2330"
        toolTipText: "#f8fafc"
    }

    property int currentTab: 0
    onCurrentTabChanged: scour.saveSettings()
    onClosing: scour.saveSettings()

    readonly property var tiers: ({
        "high_safe": { label: "Safe", color: "#10b981" },
        "high_ai": { label: "AI Match", color: "#818cf8" },
        "rebuildable": { label: "Rebuildable", color: "#f59e0b" },
        "review": { label: "Review", color: "#64748b" }
    })

    ScourController {
        id: scour
        onQuarantineUpdated: quarantineModel.refresh()
    }

    QuarantineModel {
        id: quarantineModel
    }

    Timer {
        interval: 500
        repeat: true
        running: scour.scanning
        onTriggered: scour.refreshProgress()
    }

    FolderDialog {
        id: folderDialog
        title: "Choose a folder to scan"
        onAccepted: scour.chooseFolder(selectedFolder)
    }

    // Deleting for good always asks first.
    Dialog {
        id: confirmDialog
        property string message: ""
        property var action: null

        function ask(heading, text, onYes) {
            title = heading
            message = text
            action = onYes
            open()
        }

        anchors.centerIn: parent
        width: 460
        modal: true
        standardButtons: Dialog.Yes | Dialog.Cancel
        onAccepted: action()

        contentItem: Label {
            text: confirmDialog.message
            wrapMode: Text.Wrap
        }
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
                        { label: "Disk Map", idx: 4 },
                        { label: "AI Rulebook", idx: 1 },
                        { label: "Quarantine (" + quarantineModel.entryCount + ")", idx: 2 },
                        { label: "Settings", idx: 3 }
                    ]
                    delegate: Button {
                        required property var modelData
                        Layout.fillWidth: true
                        Layout.preferredHeight: 40
                        text: modelData.label
                        onClicked: {
                            root.currentTab = modelData.idx
                            if (modelData.idx === 2) {
                                quarantineModel.refresh()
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
                        id: statusLine
                        text: scour.statusText
                        // It can hold names from the disk, which must never be read as formatting.
                        textFormat: Text.PlainText
                        color: "#cbd5e1"
                        font.pixelSize: 13
                        wrapMode: Text.Wrap
                        maximumLineCount: 2
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                        HoverHandler { id: statusHover }
                        ToolTip.visible: statusHover.hovered && statusLine.truncated
                        ToolTip.delay: 400
                        ToolTip.text: scour.statusText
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
                Layout.margins: 20
                Layout.fillWidth: true
                Layout.fillHeight: true
                currentIndex: root.currentTab

                // TAB 0: Scanner & Dry-Run Review
                ColumnLayout {
                    id: reviewTab
                    spacing: 12

                    // The list of what Scour found but does not offer, instead of the normal one.
                    property bool wantsHeldBack: false
                    readonly property bool showsHeldBack: wantsHeldBack && scour.heldBackCount > 0

                    function showTier(code) {
                        wantsHeldBack = false
                        scour.setConfidenceFilterMode(code)
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10

                        TextField {
                            id: pathInput
                            Layout.fillWidth: true
                            text: scour.scanPath
                            placeholderText: "Drive or folder to scan. Put ; between several, e.g. D:\\Videos; D:\\Games"
                            color: "#f8fafc"
                            onTextChanged: scour.scanPath = text
                            background: Rectangle {
                                radius: 6
                                color: "#1e2433"
                                border.color: "#334155"
                            }
                        }

                        Button {
                            text: "Choose Folder..."
                            enabled: !scour.busy
                            onClicked: folderDialog.open()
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
                            text: scour.scanning ? "Stop" : "Scan (Dry-Run)"
                            enabled: scour.scanning || !scour.busy
                            onClicked: scour.scanning ? scour.stopScan() : scour.startScan()
                            background: Rectangle {
                                radius: 6
                                color: scour.scanning ? "#b91c1c" : parent.enabled ? "#2563eb" : "#334155"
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

                    // One button per real disk (Windows). Cloud drives are never listed.
                    Row {
                        id: driveRow
                        readonly property var drives: JSON.parse(scour.drivesJson)
                        visible: drives.length > 0
                        spacing: 8
                        Repeater {
                            model: driveRow.drives
                            delegate: Button {
                                required property var modelData
                                text: modelData.path + "  (" + modelData.free + " free)"
                                enabled: !scour.busy
                                onClicked: scour.scanPath = modelData.path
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

                    // What can be cleaned, by how sure Scour is. Click a part to show only that.
                    ColumnLayout {
                        id: breakdown
                        readonly property var parts: JSON.parse(scour.breakdownJson)
                        visible: parts.length > 0
                        Layout.fillWidth: true
                        spacing: 6

                        Row {
                            id: breakdownBar
                            Layout.fillWidth: true
                            Layout.preferredHeight: 14
                            clip: true
                            Repeater {
                                model: breakdown.parts
                                delegate: Rectangle {
                                    required property var modelData
                                    width: breakdownBar.width * modelData.share
                                    height: breakdownBar.height
                                    color: root.tiers[modelData.code].color
                                    TapHandler { onTapped: reviewTab.showTier(modelData.code) }
                                }
                            }
                        }
                        Row {
                            spacing: 18
                            Repeater {
                                model: breakdown.parts
                                delegate: Row {
                                    required property var modelData
                                    spacing: 6
                                    Rectangle {
                                        width: 10
                                        height: 10
                                        radius: 2
                                        anchors.verticalCenter: parent.verticalCenter
                                        color: root.tiers[modelData.code].color
                                    }
                                    Text {
                                        text: root.tiers[modelData.code].label + ": " + modelData.size + " (" + modelData.items + ")"
                                        color: "#cbd5e1"
                                        font.pixelSize: 12
                                    }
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
                                { label: "Review", code: "review" },
                                { label: "Held back", code: "held_back" }
                            ]
                            delegate: Button {
                                required property var modelData
                                readonly property bool active: modelData.code === "held_back"
                                    ? reviewTab.showsHeldBack
                                    : !reviewTab.showsHeldBack && scour.confidenceFilter === modelData.code
                                visible: modelData.code !== "held_back" || scour.heldBackCount > 0
                                Layout.preferredHeight: 30
                                text: modelData.code === "held_back"
                                    ? modelData.label + " (" + scour.heldBackCount + ")"
                                    : modelData.label
                                onClicked: {
                                    if (modelData.code === "held_back") {
                                        reviewTab.wantsHeldBack = true
                                    } else {
                                        reviewTab.showTier(modelData.code)
                                    }
                                }
                                background: Rectangle {
                                    radius: 6
                                    color: parent.active ? "#2563eb" : "#161922"
                                    border.color: parent.active ? "#3b82f6" : "#252b3b"
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: parent.active ? "#ffffff" : "#94a3b8"
                                    font.pixelSize: 11
                                    font.bold: parent.active
                                    leftPadding: 10
                                    rightPadding: 10
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }

                        Item { Layout.fillWidth: true }

                        Text {
                            visible: !reviewTab.showsHeldBack && scour.candidateCount > 0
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
                            visible: !reviewTab.showsHeldBack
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
                                            id: reasonLine
                                            text: "[" + layerLabel + " • " + ageText + "] " + reasonText
                                            // Names on disk must never be read as formatting.
                                            textFormat: Text.PlainText
                                            color: "#94a3b8"
                                            font.pixelSize: 12
                                            elide: Text.ElideRight
                                            Layout.fillWidth: true
                                            HoverHandler { id: reasonHover }
                                            ToolTip.visible: reasonHover.hovered && reasonLine.truncated
                                            ToolTip.delay: 400
                                            ToolTip.text: reasonText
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
                                                color: root.tiers[confidenceCode].color
                                            }
                                        }
                                    }

                                    Button {
                                        text: "Show"
                                        onClicked: scour.showInFolder(index)
                                        ToolTip.visible: hovered
                                        ToolTip.delay: 400
                                        ToolTip.text: "Open the folder and look at it yourself"
                                    }

                                    Button {
                                        visible: cloudSynced && Qt.platform.os === "windows"
                                        text: "Keep Online Only"
                                        enabled: !scour.busy
                                        onClicked: scour.freeCloudSpace(index)
                                        ToolTip.visible: hovered
                                        ToolTip.text: "Frees the space on this PC. The OneDrive copy stays."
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

                        // What was found but is not offered. Nothing here can be selected or moved.
                        ColumnLayout {
                            anchors.fill: parent
                            visible: reviewTab.showsHeldBack
                            spacing: 8

                            Text {
                                text: "Scour found these but does not offer them. Each line says why. They cannot be selected."
                                color: "#94a3b8"
                                font.pixelSize: 12
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }

                            ListView {
                                id: heldBackList
                                readonly property var all: JSON.parse(scour.heldBackJson)
                                readonly property string query: scour.filterText.trim().toLowerCase()
                                Layout.fillWidth: true
                                Layout.fillHeight: true
                                clip: true
                                spacing: 6
                                model: query === "" ? all : all.filter(item =>
                                    item.path.toLowerCase().includes(query) || item.reason.toLowerCase().includes(query))

                                Text {
                                    anchors.centerIn: parent
                                    visible: heldBackList.count === 0
                                    text: "Nothing held back matches your search"
                                    color: "#e2e8f0"
                                    font.pixelSize: 16
                                    font.bold: true
                                }

                                delegate: Rectangle {
                                    id: heldRow
                                    required property var modelData
                                    width: heldBackList.width
                                    height: 64
                                    radius: 8
                                    color: "#161922"
                                    border.color: "#252b3b"

                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.margins: 12
                                        spacing: 12

                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            spacing: 4
                                            Text {
                                                text: heldRow.modelData.path
                                                textFormat: Text.PlainText
                                                color: "#f8fafc"
                                                font.pixelSize: 13
                                                font.bold: true
                                                elide: Text.ElideMiddle
                                                Layout.fillWidth: true
                                            }
                                            Text {
                                                id: heldReason
                                                text: heldRow.modelData.reason
                                                textFormat: Text.PlainText
                                                color: "#94a3b8"
                                                font.pixelSize: 12
                                                elide: Text.ElideRight
                                                Layout.fillWidth: true
                                                HoverHandler { id: heldHover }
                                                ToolTip.visible: heldHover.hovered && heldReason.truncated
                                                ToolTip.delay: 400
                                                ToolTip.text: heldRow.modelData.reason
                                            }
                                        }
                                        Button {
                                            text: "Show"
                                            onClicked: scour.showHeldBack(heldRow.modelData.row)
                                        }
                                        Text {
                                            text: heldRow.modelData.size
                                            color: "#38bdf8"
                                            font.pixelSize: 14
                                            font.bold: true
                                            Layout.preferredWidth: 88
                                            horizontalAlignment: Text.AlignRight
                                        }
                                    }
                                }
                            }
                        }

                        // Empty state before first scan or when filters match 0 rows
                        ColumnLayout {
                            anchors.centerIn: parent
                            spacing: 10
                            visible: !scour.busy && !reviewTab.showsHeldBack && scour.visibleCount === 0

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
                    spacing: 12

                    RowLayout {
                        ColumnLayout {
                            Layout.fillWidth: true
                            Text {
                                text: "Quarantine (" + quarantineModel.quarantineTotalText + ")"
                                color: "#f8fafc"
                                font.pixelSize: 18
                                font.bold: true
                            }
                            Text {
                                text: quarantineModel.quarantineRootText + " — " + quarantineModel.statusMessage
                                color: "#94a3b8"
                                font.pixelSize: 12
                                wrapMode: Text.Wrap
                                Layout.fillWidth: true
                            }
                        }
                        BusyIndicator {
                            visible: quarantineModel.busy
                            running: visible
                            Layout.preferredWidth: 24
                            Layout.preferredHeight: 24
                        }
                        Button {
                            text: "Delete Older Than 30 Days"
                            enabled: !quarantineModel.busy && quarantineModel.entryCount > 0
                            onClicked: {
                                const count = quarantineModel.countOlderThan(30)
                                if (count === 0) {
                                    quarantineModel.statusMessage = "Nothing has been in Quarantine for 30 days yet."
                                    return
                                }
                                confirmDialog.ask("Delete for good?",
                                    count + " item(s) have been in Quarantine for 30 days or more. Delete them permanently? This cannot be undone.",
                                    () => quarantineModel.purgeOlderThan(30))
                            }
                        }
                        Button {
                            text: "Refresh"
                            onClicked: quarantineModel.refresh()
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
                                    enabled: !quarantineModel.busy
                                    onClicked: quarantineModel.restoreRow(index)
                                }
                                Button {
                                    text: "Delete Forever"
                                    enabled: !quarantineModel.busy
                                    onClicked: confirmDialog.ask("Delete for good?",
                                        originalPath + " (" + sizeText + ") will be deleted permanently. This cannot be undone.",
                                        () => quarantineModel.purgeRow(index))
                                }
                            }
                        }
                    }
                }

                // TAB 3: BYOK Privacy & Cost Cap Settings
                ColumnLayout {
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
                            model: ["gemini", "openai", "openrouter", "ollama"]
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
                                placeholderText: "Enter your API key for this provider..."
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

                        Text { text: "Hard Cap — Max Spend per Run (USD):"; color: "#cbd5e1" }
                        SpinBox {
                            // Whole cents inside, dollars on screen.
                            from: 1
                            to: 10000
                            stepSize: 5
                            editable: true
                            value: Math.round(scour.maxUsdBudget * 100)
                            onValueModified: scour.maxUsdBudget = value / 100
                            textFromValue: (value) => (value / 100).toFixed(2)
                            valueFromText: (text) => Math.round(parseFloat(text) * 100) || 1
                            validator: RegularExpressionValidator { regularExpression: /\d{1,3}(\.\d{0,2})?/ }
                        }

                        Text { text: "Ignore folders smaller than (MB):"; color: "#cbd5e1" }
                        SpinBox {
                            from: 1
                            to: 100000
                            stepSize: 10
                            editable: true
                            value: scour.minFolderMb
                            onValueModified: scour.minFolderMb = value
                        }

                        Text { text: "Hide finds smaller than (KB):"; color: "#cbd5e1" }
                        SpinBox {
                            from: 1
                            to: 10000000
                            stepSize: 256
                            editable: true
                            value: scour.minCandidateKb
                            onValueModified: scour.minCandidateKb = value
                        }

                        Text { text: "Build folders count as old after (days):"; color: "#cbd5e1" }
                        SpinBox {
                            from: 1
                            to: 3650
                            editable: true
                            value: scour.devMinAgeDays
                            onValueModified: scour.devMinAgeDays = value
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

                // TAB 4: Disk Map of the last scan
                ColumnLayout {
                    spacing: 12

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 10
                        Button {
                            text: "Up"
                            enabled: scour.mapFolder !== ""
                            onClicked: scour.openMapParent(mapArea.aspect)
                        }
                        Text {
                            text: scour.mapFolder !== "" ? scour.mapFolder : "Everything scanned"
                            color: "#f8fafc"
                            font.pixelSize: 18
                            font.bold: true
                            elide: Text.ElideMiddle
                            Layout.fillWidth: true
                        }
                    }
                    Text {
                        text: "Bigger box = more space used, as of the last scan. Click a blue folder to look inside. Grey boxes are files."
                        color: "#94a3b8"
                        font.pixelSize: 12
                    }

                    Item {
                        id: mapArea
                        readonly property real aspect: height > 0 ? width / height : 1.6
                        readonly property var tiles: JSON.parse(scour.mapJson)
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        // Redraw for the real window shape, once resizing has settled.
                        onAspectChanged: relayout.restart()
                        Timer {
                            id: relayout
                            interval: 150
                            onTriggered: scour.openMap(scour.mapFolder, mapArea.aspect)
                        }

                        Text {
                            anchors.centerIn: parent
                            visible: mapArea.tiles.length === 0
                            text: "Run a scan first, then see here what takes up the space."
                            color: "#64748b"
                            font.pixelSize: 14
                        }

                        Repeater {
                            model: mapArea.tiles
                            delegate: Rectangle {
                                id: mapTile
                                required property var modelData
                                readonly property bool canOpen: modelData.folder !== ""
                                x: modelData.x * mapArea.width
                                y: modelData.y * mapArea.height
                                width: modelData.w * mapArea.width
                                height: modelData.h * mapArea.height
                                color: !canOpen ? "#334155" : (mapHover.hovered ? "#2563eb" : "#1e3a8a")
                                border.color: "#0f1117"
                                border.width: 2

                                Text {
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    visible: mapTile.width > 60 && mapTile.height > 40
                                    text: mapTile.modelData.label + "\n" + mapTile.modelData.size
                                    color: "#f8fafc"
                                    font.pixelSize: 12
                                    elide: Text.ElideRight
                                    wrapMode: Text.WrapAnywhere
                                }
                                HoverHandler { id: mapHover }
                                ToolTip.visible: mapHover.hovered
                                ToolTip.text: mapTile.modelData.label + " (" + mapTile.modelData.size + ")"
                                TapHandler {
                                    enabled: mapTile.canOpen
                                    onTapped: scour.openMap(mapTile.modelData.folder, mapArea.aspect)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
