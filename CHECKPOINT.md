# Scour Autonomous Checkpoint & Milestone Queue

> Updated automatically at the end of every work cycle so scheduled runs always resume cleanly from the latest verified state.

## Current Checkpoint
- **Last verified commit:** `b1dd133` (`main`, 2026-12-21)
- **Version:** `v0.2.0`
- **Status:**
  - `scour-core`: **28/28** unit + real-world safety evaluation tests passing.
  - `scour-ui`: Qt 6 + KDAB `cxx-qt 0.10` compiling cleanly on Linux & Windows MSVC, **0 QML warnings** under `QT_QPA_PLATFORM=offscreen`.
  - `scripts/scour-dryrun.ps1`: `v0.3.0`, 100% pure ASCII, read-only, single-pass inline Layer 2 + `.git`/cache pruning, verified end-to-end on real Windows PowerShell 5.1 in CI (`632 ms` scan).
  - **GitHub Actions CI:** 5/5 green (`Core & CLI` on Windows/Ubuntu/macOS + `Desktop UI Qt 6` on Windows/Ubuntu).
- **Processed user dry-run reports:**
  - `/home/antigravity/upload/a48cd830-e5a6-49a0-ad76-37c9ae80c927/scour-dryrun-report.json` (`C:\` default folders + AppData)
  - `/home/antigravity/upload/0108a781-41df-4919-b0f7-9c8220be76d9/scour-dryrun-report.json` (Full `D:\`, 465.8 GB / 356,352 files)

---

## Standard Cycle Protocol (Every 6-Hour Run)
1. **Check for new user inputs / uploads first:** Inspect `/home/antigravity/upload/` and `git status` / `git log -n 5`. If the user uploaded a new `scour-dryrun-report*.json`, analyze it first and turn any real-world findings into lockstep fixes + regression tests before picking from the queue below.
2. **Respect locked-in decisions in `AGENTS.md`:** Rust + Qt 6 / QML (`cxx-qt 0.10`), GPL-3.0, BYOK privacy, quarantine-first, no custom neural net, and strict 1:1 lockstep with `scripts/scour-dryrun.ps1` (100% pure ASCII, PowerShell 5.1 safe, 100% read-only).
3. **Execute ONE concrete milestone** from the queue below (marked `[ ]` -> `[x]`).
4. **Verify thoroughly before pushing:**
   - `cargo test --workspace`
   - `cargo build --workspace`
   - `QT_QPA_PLATFORM=offscreen timeout 2s ./target/debug/scour-ui 2>&1 || true` (0 QML warnings)
   - Static PowerShell 5.1 ASCII / brace / read-only / no-`@($list)` lint on `scripts/scour-dryrun.ps1`
5. **Update `CHECKPOINT.md` and `PRODUCT.md`**, commit cleanly, push to `origin main`, and confirm GitHub Actions CI passes green (especially `Core & CLI (windows-latest)` + PowerShell 5.1 E2E and `Desktop UI Qt 6`).

---

## Autonomous Milestone Queue

- [ ] **M1 — Hard-Link Deduplicated Sizing in Layer 1/2 + Expanded Windows App Cache Rules**
  - Deduplicate hard links by File ID in `fingerprints.rs` (`measure_dir`) and `rules.rs` (`measure_dir_safe`) so sizes match `scanner.rs` exactly (e.g. Cargo hard-linked `target/`).
  - Add safe, idle-checked Layer 1 rules in `rules/windows_caches.toml` and in lockstep in `scripts/scour-dryrun.ps1` for VS Code / Cursor / Windsurf (`Cache\Cache_Data`, `CachedData`), Steam `htmlcache`, Teams (New) WebView2 cache, and age-gated Cargo/pnpm package caches.
  - Add regression tests in `crates/scour-core/tests/safety_eval.rs`.

- [ ] **(partly done: excluded folders are saved, editable in Settings, and mirrored as `-Exclude`; Rulebook text, thresholds and caps are not saved yet)** **M2 — Persistent User Config & Exclusions Manager (`config.rs` + QML Settings + PS1 `-Exclude`)**
  - Add `crates/scour-core/src/config.rs` to persist user-excluded folders, custom Rulebook text, scan thresholds, and cost caps to the OS config dir (`%APPDATA%\scour\config.toml` / `~/.config/scour/config.toml`).
  - Wire exclusions & persistent Rulebook/settings into `ScourController` and `Main.qml` (add/remove exclusion paths in Settings tab, 0 QML warnings).
  - Mirror `-Exclude` parameter support in `scripts/scour-dryrun.ps1` and verify in Windows CI E2E.

- [ ] **M3 — QML Visual Category Breakdown Bar & Quarantine Retention Controls (`scour-ui`)**
  - Expose per-category / per-confidence-tier reclaimable size summaries in `ScourController` and render a clean visual storage breakdown bar at the top of the Scanner tab in `Main.qml`.
  - Add "Purge Older Than 30 Days" + confirmation dialog and OneDrive "Free Local Space (Dehydrate)" action wired to `quarantine::purge_older_than` and `quarantine::dehydrate_onedrive_file`.

- [ ] **M4 — Offline Dry-Run Report Inspector & AI Replay (`scour inspect-report`)**
  - Add `scour inspect-report <path-to-scour-dryrun-report.json>` in `scour-cli` to summarize any Windows dry-run JSON report, audit safety counters/timings, and optionally run BYOK AI Rulebook triage directly against the saved anonymized folder summaries without re-scanning disk.
  - Add integration tests using a synthetic `scour-dryrun/v1` JSON fixture.

- [ ] **M5 — Expanded Safety & Adversarial Eval Suite (50+ Scenarios)**
  - Expand `crates/scour-core/tests/safety_eval.rs` covering NTFS ADS, `\\?\Volume{GUID}`, Win32 trailing spaces/dots, nested `.git`/`.env` inside dev caches, Steam game installs vs `htmlcache`, Docker Desktop WSL2, malformed/wrapped LLM JSON responses (Gemini/OpenAI/Ollama), Unicode/deep paths, and hard-link dedup across Layer 1 & Layer 2.

- [ ] **M6 — Modular Video Frame Extractor & Native Windows Fallback**
  - Refactor `crates/scour-core/src/video.rs` around a clean `FrameExtractor` trait with `FfmpegExtractor` + native Windows fallback research/implementation (verified compiling cleanly on `windows-latest` MSVC CI) and richer Tier 1 MP4/MOV/MKV resolution/duration parsing.

- [ ] **M7 — Portable Windows & Linux Release Packaging Workflow (`.github/workflows/release.yml`)**
  - Add a tag-triggered (`v*`) GitHub Actions release workflow bundling `scour.exe` + `scour-ui.exe` (via `windeployqt`) into a portable Windows `.zip` with SHA-256 checksums, plus Ubuntu tarball, and document installation/release steps in `README.md`.
