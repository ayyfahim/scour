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
│ Layer 5: Leftovers (review only) + "Held back" list      │
│ • Old app versions, used downloads, copies, work folders │
│ • In use / recent / protected items: shown with a reason │
└───────────────┬──────────────────────────────────────────┘
                │
                ▼
┌──────────────────────────────────────────────────────────┐
│ Step 2: Hierarchical BYOK AI Triage (Folders >= 50 MB)   │
│ • Anonymizes username (%USER%), skips user exclusions    │
│ • Batches 1-line folder summaries, biggest first         │
│ • Skips what the rules settled, passes on their hints    │
│ • AI picks: SKIP | GO_DEEPER | SUGGEST_CLEANUP | REVIEW  │
│ • Enforces hard max API-call & max USD budget caps       │
│ • Zero-trust SafetyGuard post-filter rejects bad outputs │
└───────────────┬──────────────────────────────────────────┘
                │
                ▼
┌──────────────────────────────────────────────────────────┐
│ Step 3: 3-Tier Video Inspection (Ambiguous Big Videos)   │
│ • Tier 1 ($0): MP4/MOV/MKV header: editor/camera, length │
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
│   ├── test-scour-dryrun.ps1        # Fake-folder, fake-AI test of the script (run in CI)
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
│   │   ├── src/leftovers.rs         # Layer 5 old versions, downloads, copies, work folders + installed program sizes
│   │   ├── src/quarantine.rs        # Same-drive _ScourQuarantine, JSON manifest, restore, purge, OneDrive "online only"
│   │   ├── src/video.rs             # Tier 1 MP4/MOV/MKV header reader, ambiguity check, finding ffmpeg
│   │   ├── src/frames.rs            # Tier 2 frames (ffmpeg or Windows Media Foundation) -> 2x3 JPEG sheet
│   │   ├── src/ai.rs                # Hierarchical BYOK engine (Gemini / OpenAI / OpenRouter / Ollama) + visual video triage
│   │   ├── src/decision_api.rs      # Gemini + OpenAI Decisions API requests, answers and confidence thresholds
│   │   ├── src/rulebook.rs          # Rulebook presets + "never touch" names enforced in code
│   │   ├── src/config.rs            # Saved excluded folders, Rulebook, AI settings, sizes and caps
│   │   ├── src/overview.rs          # Totals per confidence tier and the disk map layout
│   │   ├── src/report.rs            # Reads, audits and replays a report from scour-dryrun.ps1
│   │   ├── src/benchmark.rs         # Safety test for AI models: 153 invented folders with known answers
│   │   ├── src/secrets.rs           # Windows DPAPI / Unix 0600 BYOK API key store, one key per provider
│   │   └── tests/                   # safety_eval.rs + traps.rs (safety), dryrun_report.rs (reports)
│   │
│   ├── scour-cli/                   # Companion CLI (`scour scan|ai|ai-benchmark|quarantine|key|inspect-video|inspect-report`)
│   │   └── src/main.rs
│   │
│   └── scour-ui/                    # Cross-platform Qt 6 / QML desktop app via KDAB cxx-qt
│       ├── build.rs                 # CxxQtBuilder::new_qml_module("com.scour.app")
│       ├── qml/Main.qml             # Dark-mode Qt Quick Controls 2 UI (Scanner, Disk Map, Rulebook, Quarantine, Settings)
│       └── src/
│           ├── main.rs              # QGuiApplication + QQmlApplicationEngine bootstrap
│           ├── controller.rs        # ScourController QAbstractListModel + cxx_qt::Threading worker bridge
│           └── quarantine_model.rs  # QuarantineModel QAbstractListModel (list, restore, purge)
│
└── .github/workflows/               # ci.yml: tests on Windows, Ubuntu, macOS; release.yml: downloadable builds
```

---

## 5. Current Status & Active Work

### Completed (v0.2 Hardening & Field Validation)
* **Full Rust + Qt 6 / QML Workspace:** `scour-core`, `scour-cli`, and `scour-ui` (Qt 6 + KDAB `cxx-qt 0.10`) compiling cleanly across Ubuntu, Windows MSVC, and macOS with zero QML runtime warnings.
* **Real-Windows 11 Field Validation (`C:\` + Full 465.8 GB / 356,352-file `D:\` Dry-Runs):**
  * Safely scanned 54,209 directories and 356,352 files with **0 errors**, skipping protected trees and 72 junctions/symlinks without hydrating OneDrive placeholders.
  * Accurately discovered `981.86 MB` Layer 1 browser/Outlook caches, auto-discovered unknown Electron caches (Claude Desktop, Gemini Desktop) plus `12.00 GB` of Layer 2 dev/portable-browser caches & verified `MDMP` dumps, and had **zero false positives** on a `115.40 GB` game directory named `LocalCacheWinGame`.
* **Field-Driven v0.2 Safety & Accuracy Upgrades (Synced 1:1 across `scour-core` & `scripts/scour-dryrun.ps1`):**
  * Hard-blocked secondary-drive Windows Store/Game Pass trees (`\WpSystem`, `\WindowsApps`, `\WUDownloadCache`).
  * Added **Precious VM & Encrypted Vault Protection** (`.vhdx`, `.vhd`, `.vmdk`, `.vdi`, `.qcow2`, `.hc`, `.tc`, `.kdbx`) across Layer 1, Layer 2, Layer 4, AI zero-trust post-filtering (`[PROTECTED_VAULT_OR_VM]`), and the Quarantine sink.
  * Age-gated active `CACHEDIR.TAG` build directories (such as active Rust `target/` folders) to `RebuildableWarning` instead of `HighSafe`.
  * Split Chromium `Cache\Cache_Data` (`..\..\..\lockfile`), `Code Cache`/`GPUCache` (`..\..\lockfile`), and root `ShaderCache`/`GrShaderCache` (`..\lockfile`) lockfile checks.
  * Eliminated false-positive `thumb` neighbor matches (e.g. `thumbs-up.mp4`) and 3-byte `dji` binary `moov` camera matches; enriched AI folder prompt lines with the largest direct filenames and Windows `winget` `ffmpeg` discovery.
  * Rebuilt `scripts/scour-dryrun.ps1` (`v0.2.0`) with single-pass inline Layer 2 fingerprinting, `.git`/cache pruning, `top_files`, and per-phase `timings_ms`.
* **Expanded Automated Eval & Polished QML UI:**
  * **28/28** unit + real-world safety evaluation tests passing in `scour-core` (`safety_eval.rs`).
  * Reactive search & confidence-tier filtering, proportional size bars, last-touched age labels, and zero-warning QML layout in `scour-ui`.

### Completed (After v0.2)
* **AI:** Decision models (`gemini-decision-2`, `gpt-6-luna`), "never touch" names enforced in code, single big files judged one by one.
* **Desktop app:** Space breakdown bar, clickable Disk Map, saved Rulebook and settings, Quarantine list across all drives, "Delete Older Than 30 Days", a question before anything is deleted for good, and "Keep Online Only" for OneDrive items (Windows).
* **Detection:** Hard links counted once everywhere; cache rules for VS Code, Cursor, Windsurf, Steam, new Teams, Cargo and pnpm.
* **Video:** Length and picture size from MP4/MOV/MKV headers; frames through Windows Media Foundation when `ffmpeg` is missing.
* **Dry-run reports:** `scour inspect-report` sums up and audits a report, and can replay the AI step on it.
* **Safety:** Paths that cannot be parsed are refused. `traps.rs` holds tables of trap situations and fails when `scour-dryrun.ps1` misses a cache rule.
* **Downloads:** `release.yml` packs a portable Windows zip and a Linux tarball, and starts both programs from the packed files.
* **Real AI test:** `scour ai-benchmark` with `gemini-decision-2` (2026-12-24, about $0.004): 0 of 76 folders worth keeping were called junk, 0 of 27 protected folders got through, 44 of 50 junk folders were found and the other 6 were left for the user to check. A run on a real drive report suggested nothing wrong either.
* **Quieter AI list:** Items the AI itself gives less than a 10% chance of being junk are no longer shown for review.
* **Whole-drive scans:** `C:\Users` and the user's own folder are opened and looked at piece by piece. AppData and hidden settings folders never go to the AI. Google Drive's virtual drive, its `DriveFS` cache and login-key folders (`.ssh`, `.gnupg`, `.aws`) are off limits everywhere.
* **Desktop app:** Folder picker, drive buttons, several folders at once, live progress with Stop, and "Show" for each item.
* **Leftovers and "held back" (script v0.6.0):** Compared with a hand-made report of both drives of a real PC. Added Layer 5, cache rules for more programs (Chrome/Edge downloads and offline sites, Firefox relatives, NuGet, Bun, Telegram, Adobe, Android Studio, JetBrains and others), review-only rules for old AI chats, and a list that says why something big is not offered. Scour still never offers `Program Files`, `ProgramData`, Store apps, VM disks, vaults or databases, and never even lists Google Drive's `DriveFS`.
* **Broader AI step:** Works with every decision model on OpenRouter as well as Gemini and OpenAI. A third question finds leftovers the Rulebook does not mention (review only). Biggest items first, up to 10 levels deep, one retry after a temporary error, and nothing the rules already settled is asked again. OpenRouter requests refuse providers that keep the data and models above the price Scour estimates with.

* **Clearer scans in the desktop app:** Every slow step counts, says its name and can be stopped, the scan time covers the whole scan, and a read-only "Held back" list shows what is not offered and why. Not tried in the real app yet.

Known bugs are listed in [`CHECKPOINT.md`](CHECKPOINT.md).

### Upcoming Milestones
1. **Code Signing:** SignPath signing for the Windows downloads (needs the project owner to apply).
2. **First Release:** Publish a version (steps in `README.md`).
3. **OneDrive "Keep Online Only":** Try it on a real OneDrive folder.
