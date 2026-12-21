# PRODUCT.md — Scour Product Architecture & Engineering Guide

> For plain-English rules and guardrails for AI contributors, see [`AGENTS.md`](AGENTS.md).

---

## 1. Product Overview

**Scour** is an open-source (GPL-3.0), cross-platform, safety-first disk space cleaner designed primarily for **Windows 10/11** (with full macOS and Linux support).

Traditional cleaners (CCleaner, BleachBit, Mole) only clean fixed OS/app paths and have zero understanding of personal drives. Scour bridges that gap by pairing **deterministic, byte-verified cleanup rules** with a **BYOK (Bring Your Own Key) hierarchical AI decision model** driven by the user's plain-English **Rulebook**.

---

## 2. Why We Chose Rust + Qt 6 / QML (`cxx-qt`)

| Decision | Why We Chose It | Why We Rejected Alternatives |
| :--- | :--- | :--- |
| **Rust (`scour-core`)** | Blazing-fast NTFS/filesystem traversal, memory safety, direct Win32 bindings (`windows-sys`), zero runtime dependency, clean unit/eval testing across OSes. | Python is slower to walk 1M+ files and ships bloated ~150 MB bundled runtimes; PowerShell alone cannot scale cleanly to a cross-platform GUI. |
| **Qt 6 / QML (`scour-ui`)** | True native GPU rendering across Windows (Direct3D), macOS (Metal), and Linux (Vulkan/OpenGL) with identical look & feel, low RAM (~40–70 MB), and virtualized `QAbstractItemModel` lists that handle 100k+ scanned paths effortlessly. | **Electron** ships ~200 MB of Chromium (ironic for a disk cleaner). **Tauri v2** suffers from WebKitGTK rendering quirks on Linux and browser-engine RAM overhead. |
| **KDAB `cxx-qt` (`0.10`)** | Battle-tested in production for years, MIT/Apache-2.0 licensed, full `QAbstractListModel` + `QSortFilterProxyModel` + `cxx_qt::Threading` support, and full `qmlls` / `qmlcachegen` QML tooling compatibility. | Qt's official **Qt Bridges for Rust** (`0.4`) is still a Technology Preview with changing APIs, limited Qt API surface, and no `qmlls`/`qmlcachegen` support yet (and internally builds on `cxx-qt` anyway). |
| **GPL-3.0 License** | Cleanest compatibility with Qt 6 open-source and open-source rule ecosystems (BleachBit CleanerML, `tw93/Mole`). | Avoids complex LGPLv3 dynamic-linking compliance traps for an open-source community project. |
| **BYOK AI (No Custom Trained Model)** | Zero server hosting cost, zero user-data liability, immediate world knowledge of 50,000+ apps + arbitrary natural-language Rulebooks. | Training a custom neural net from scratch cannot read arbitrary Rulebooks, lacks privacy-safe training data, and "90% accuracy" creates unacceptable false positives. |

---

## 3. How the Whole Product Works Today

```text
Target Drives / AppData
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ Step 1: Trap-Proof Scanner + Layer 3 SafetyGuard         │
│ • Hard-blocks OS roots, GLOBALROOT, ADS, trailing dots   │
│ • Skips OneDrive placeholders BEFORE calling open()      │
│ • Never follows symlinks, junctions, or AppExecLinks     │
│ • Deduplicates hard links & loops by File ID             │
│ • Uses max(ModifiedTime, CreationTime)                   │
└───────────────┬──────────────────────────────────────────┘
                │
   ┌────────────┼─────────────────────┐
   ▼            ▼                     ▼
Layer 1      Layer 2               Layer 4
Known Rules  Byte-Verified         Orphaned AppData
(TOML +      Fingerprints          (Registry Uninstall
idle lock    (CACHEDIR.TAG,         + Program Files
checks)      Chromium magic,        cross-check ->
             MDMP dumps,            Review Only)
             Squirrel RELEASES,
             dev/Unity/Unreal)
                │
                ▼
┌──────────────────────────────────────────────────────────┐
│ Step 2: Hierarchical BYOK AI Triage (Folders >= 50 MB)   │
│ • Anonymizes username (%USER%), skips user exclusions    │
│ • Batches 1-line folder summaries + neighbor clues       │
│ • AI picks: SKIP | GO_DEEPER | SUGGEST_CLEANUP | REVIEW  │
│ • Enforces hard max API-call & max USD budget caps       │
│ • Zero-trust SafetyGuard post-filter rejects bad outputs │
└───────────────┬──────────────────────────────────────────┘
                │
                ▼
┌──────────────────────────────────────────────────────────┐
│ Step 3: 3-Tier Video Inspection (Ambiguous Big Videos)   │
│ • Tier 1 ($0): Pure-Rust MP4/MOV header encoder/camera   │
│ • Tier 2 (~$0.0005): Fast-seek 6 frames -> 2x3 JPEG grid │
│ • Tier 3: Explicit opt-in banner showing exact cost est. │
└───────────────┬──────────────────────────────────────────┘
                │
                ▼
┌──────────────────────────────────────────────────────────┐
│ Step 4: Dry-Run Preview -> Same-Drive Quarantine         │
│ • Nothing auto-deletes; AI items are never pre-checked   │
│ • Approved items move O(1) to <Drive>\_ScourQuarantine\  │
│ • JSON undo manifest enables instant 1-click Restore     │
└──────────────────────────────────────────────────────────┘
```

---

## 4. Repository & Directory Map

```text
scour/
├── AGENTS.md                        # Plain-English rules & locked-in decisions for AI agents
├── PRODUCT.md                       # This file: architecture, stack rationale, directory map, roadmap
├── README.md                        # Public GitHub overview and build instructions
├── LICENSE                          # GNU General Public License v3.0
├── Cargo.toml                       # Rust workspace manifest (scour-core, scour-cli, scour-ui)
│
├── scripts/                         # Lightweight zero-compile Windows testing workflow
│   ├── scour-dryrun.ps1             # Self-contained PowerShell 5.1 read-only script mirroring core logic -> JSON report
│   └── run-scour-dryrun.cmd         # Double-click Windows launcher for scour-dryrun.ps1
│
├── rules/                           # Community-editable declarative definitions & starter Rulebooks
│   ├── windows_caches.toml          # Layer 1 known Windows/browser/app/dev/GPU cache rules
│   ├── protected_paths.toml         # Hard-blocked OS trees & AppData never-touch names/extensions
│   └── rulebooks/                   # Built-in AI Rulebook templates
│       ├── youtube-creator.md
│       ├── software-developer.md
│       └── gamer.md
│
├── crates/
│   ├── scour-core/                  # 100% UI-agnostic core engine library
│   │   ├── src/lib.rs               # High-level ScourEngine orchestrator
│   │   ├── src/types.rs             # FolderSummary, CleanupCandidate, CostBudget, Confidence
│   │   ├── src/safety.rs            # Fail-closed Win32/Unix SafetyGuard, AppData guard, lock/process checks
│   │   ├── src/scanner.rs           # OneDrive/reparse-safe walker, File ID dedup, neighbor clues
│   │   ├── src/rules.rs             # Layer 1 TOML rule loader & evaluator
│   │   ├── src/fingerprints.rs      # Layer 2 byte-verified cache & dev/game artifact detectors
│   │   ├── src/orphans.rs           # Layer 4 Windows Registry + Program Files AppData orphan detector
│   │   ├── src/quarantine.rs        # Same-drive _ScourQuarantine, JSON manifest, restore, purge, OneDrive dehydrate
│   │   ├── src/video.rs             # Tier 1 MP4/MOV box parser, Tier 2 ffmpeg 2x3 contact sheet, Tier 3 cost estimator
│   │   ├── src/ai.rs                # Hierarchical BYOK engine (Gemini / OpenAI / Ollama) + visual video triage
│   │   ├── src/secrets.rs           # Windows DPAPI / Unix 0600 BYOK API key store
│   │   └── tests/safety_eval.rs     # Adversarial AI & cache-trap evaluation benchmark
│   │
│   ├── scour-cli/                   # Companion CLI (`scour scan|ai|quarantine|key|inspect-video`)
│   │   └── src/main.rs
│   │
│   └── scour-ui/                    # Cross-platform Qt 6 / QML desktop app via KDAB cxx-qt
│       ├── build.rs                 # CxxQtBuilder::new_qml_module("com.scour.app")
│       ├── qml/Main.qml             # Dark-mode Qt Quick Controls 2 UI (Scanner, Rulebook, Quarantine, Settings)
│       └── src/
│           ├── main.rs              # QGuiApplication + QQmlApplicationEngine bootstrap
│           ├── controller.rs        # ScourController QAbstractListModel + cxx_qt::Threading worker bridge
│           └── quarantine_model.rs  # QuarantineModel QAbstractListModel (list, restore, purge)
│
└── .github/workflows/ci.yml         # Cross-platform CI matrix (Windows MSVC, Ubuntu, macOS)
```

---

## 5. Current Status & Active Work

### Completed (v0.1 Foundation)
* Full Rust workspace (`scour-core`, `scour-cli`, `scour-ui` with Qt 6 + KDAB `cxx-qt 0.10`).
* All 4 deterministic safety/cache layers, OneDrive & reparse-point defenses, same-drive Quarantine + restore, Tier 1 pure-Rust MP4/MOV metadata parser, Tier 2 contact-sheet pipeline, and hierarchical BYOK AI engine.
* 20/20 unit + adversarial safety evaluation tests passing, plus verified Qt 6 QML compilation and headless startup smoke test.
* Standalone PowerShell 5.1 dry-run script (`scripts/scour-dryrun.ps1`) containing the full read-only core logic so real-world Windows testing requires **zero compiling or installing**.

### What We Are Working On Right Now
1. **Real-Windows Field Validation via `scripts/scour-dryrun.ps1`:** Running dry-run scans on real Windows 10/11 drives and analyzing the anonymized `scour-dryrun-report.json` outputs to tune thresholds, catch real-world `%AppData%` / OneDrive / video edge cases, and validate Layer 1/2/4 accuracy before writing a single file mutation on user PCs.
2. **Windows Native CI Verification:** Running `.github/workflows/ci.yml` on `windows-latest` (MSVC + Qt 6) to verify all `#[cfg(windows)]` Win32 code paths natively.
3. **Upcoming v0.2 Milestones:**
   * Native Windows Media Foundation (`IMFSourceReader`) frame extraction fallback (0 MB dependency for Tier 2 contact sheets).
   * Visual disk-usage treemap component in QML.
   * Expanded safety eval benchmark (150+ real-world anonymized snapshots) and SignPath open-source Windows code signing.
