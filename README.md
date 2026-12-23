# Scour

**Scour** is an open-source (GPL-3.0), safety-first, cross-platform disk space cleaner built with **Rust + Qt 6 / QML (via KDAB `cxx-qt`)** and a fast companion CLI.

It combines deterministic OS/app cache rules and byte-verified structural cache fingerprinting with a **BYOK (Bring Your Own Key) hierarchical AI triage engine** guided by your own plain-English **Rulebook**.

---

## Key Safety & Architecture Pillars

1. **Deterministic Rules First, AI Only for Messy Folders:**
   * **Layer 1 (`rules/windows_caches.toml`):** Community-editable known Windows & app caches (browsers, Discord, Spotify, New Outlook WebView2, dev package managers, optional GPU shader caches) with fail-closed owner-process & lockfile checks.
   * **Layer 2 (`fingerprints.rs`):** Byte-verified structural fingerprints that detect unknown app caches without guessing by folder name:
     * Universal `CACHEDIR.TAG` (exact 43-byte signature)
     * Chromium / Electron / WebView2 Blockfile (`0xC103CAC3` / `0xC104CAC3`) & SimpleCache (`0xfcfb6d1ba7725c30`)
     * Authentic Windows Crash Dumps (`MDMP` + `0xA793` / `PAGEDU64`, never touching Oracle `.dmp` exports)
     * Squirrel.Windows / Velopack superseded `.nupkg` files (preserving the latest full package in `RELEASES`)
     * Anchored, age-gated, Git-safe dev & game-engine build artifacts (`node_modules`, Cargo `target`, Python `.venv`, Unity `Library`, Unreal `Intermediate`/`DerivedDataCache`)
   * **Layer 3 (`safety.rs`):** Fail-closed Win32 & Unix guardrails — blocks system roots, secondary-drive Store trees (`\WpSystem`, `\WindowsApps`), `\GLOBALROOT`, Alternate Data Streams, Win32 trailing-dot path spoofing, Docker Desktop state, VM disks/encrypted vaults (`.vhdx`, `.vmdk`, `.hc`, `.kdbx`), and sensitive `%AppData%` profiles/databases/keys/installs.
   * **Layer 4 (`orphans.rs`):** Cross-references stale `%AppData%` folders against Windows Registry `Uninstall` keys + `Program Files` to surface uninstalled app leftovers for manual review.

2. **Trap-Proof Windows Traversal (`scanner.rs`):**
   * Checks `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `RECALL_ON_OPEN` / `OFFLINE` **before** ever opening files so OneDrive cloud placeholders never hydrate or inflate disk counts.
   * Never follows symlinks, NTFS junctions (`IO_REPARSE_TAG_MOUNT_POINT`), or `AppExecLink`s; deduplicates directories and hard links by NTFS/Unix File ID.
   * Uses `max(LastWriteTime, CreationTime)` instead of unreliable `LastAccessTime`.

3. **Same-Drive Quarantine (`quarantine.rs`):**
   * Never auto-deletes and never triggers Windows Recycle Bin's silent permanent-deletion cap on multi-GB video folders.
   * Moves approved items instantaneously on the same volume to `<Drive>\_ScourQuarantine\` with a JSON undo manifest for one-click restore.

4. **3-Tier Video Inspection (`video.rs`) + BYOK Privacy (`ai.rs`, `secrets.rs`):**
   * **Tier 1 (Free, pure Rust):** Parses MP4/MOV container headers (skipping `mdat`) to separate editing exports (`Lavf`, Premiere, DaVinci, OBS, CapCut) from phone/camera clips (`Apple`, `Samsung`, GPS tags).
   * **Tier 2/3 (Opt-in):** Fast-seeks 6 frames locally into a single ~50 KB 2×3 JPEG contact sheet instead of uploading gigabytes of raw video, with an explicit cost estimate before running.
   * **Decision models:** Defaults to `gemini-decision-2` (or `gpt-6-luna` on OpenAI), which return a probability per choice instead of free text. Scour also asks separately whether each item looks worth keeping, and only suggests cleanup when both answers agree. Folders and single big files are both covered.
   * **BYOK Privacy:** Direct PC-to-API calls only (Gemini, OpenAI-compatible, or local Ollama), Windows DPAPI encrypted key storage, automatic `%USER%` path anonymization, and hard API-call / USD caps.

---

## Quick Test on Windows (Zero Install, Zero Compile, 100% Read-Only)

You do **not** need Rust, Qt, or any installer to test Scour's core logic on your Windows PC. Run our standalone PowerShell 5.1 dry-run script—it never deletes or moves anything and writes a single anonymized `scour-dryrun-report.json`:

```powershell
# Download into your Downloads folder and run the read-only dry-run script in PowerShell:
$s = "$env:USERPROFILE\Downloads\scour-dryrun.ps1"
irm https://raw.githubusercontent.com/ayyfahim/scour/main/scripts/scour-dryrun.ps1 -OutFile $s
powershell -NoProfile -ExecutionPolicy Bypass -File $s
```

Or download both [`scripts/scour-dryrun.ps1`](scripts/scour-dryrun.ps1) and [`scripts/run-scour-dryrun.cmd`](scripts/run-scour-dryrun.cmd) into the same folder and double-click `run-scour-dryrun.cmd`.

---

## Documentation

* **[`PRODUCT.md`](PRODUCT.md)** — Full architecture, why we chose Rust + Qt 6/QML (`cxx-qt`), directory map, and active roadmap.
* **[`AGENTS.md`](AGENTS.md)** — Plain-English project rules, locked-in decisions, and workflow guidelines for AI agents and contributors.

---

## Workspace Layout

```text
scour/
├── AGENTS.md               # Plain-English rules & locked-in decisions for AI agents
├── PRODUCT.md              # Product architecture, stack rationale, directory map & roadmap
├── scripts/                # Standalone Windows PowerShell 5.1 dry-run script + CMD launcher
├── rules/                  # Community TOML cache rules, protected paths & Rulebook presets
├── crates/
│   ├── scour-core/         # 100% UI-agnostic Rust engine (scanner, safety, fingerprints, quarantine, video, AI)
│   ├── scour-cli/          # Fast CLI (`scour scan`, `scour ai`, `scour quarantine`, `scour key`, `scour inspect-video`)
│   └── scour-ui/           # Native cross-platform Qt 6 / QML desktop GUI powered by KDAB cxx-qt
└── .github/workflows/ci.yml
```

---

## Building From Source

### Prerequisites
* Rust 1.85+ (`rustup`)
* For `scour-ui`: Qt 6 (`qt6-base-dev` + `qt6-declarative-dev` on Ubuntu/Linux, or Qt 6 MSVC on Windows) + C++ compiler (`g++`/`clang++` or MSVC 2022)
* Optional: `ffmpeg` & `ffprobe` on `PATH` for Tier 2 video contact sheets

### Commands
```bash
# Run core + CLI + safety evaluation tests
cargo test -p scour-core -p scour-cli

# Dry-run scan a folder or drive via CLI
cargo run -p scour-cli -- scan ~/Downloads

# Build & launch the Qt 6 / QML desktop app
cargo run -p scour-ui
```

---

## License

GNU General Public License v3.0 or later ([LICENSE](LICENSE)).
