# Scour Autonomous Checkpoint & Milestone Queue

> Updated automatically at the end of every work cycle so scheduled runs always resume cleanly from the latest verified state.

## Current Checkpoint
- **Last updated:** 2026-12-27
- **Status:** M1 to M9 are finished, plus the disk map. `scripts/scour-dryrun.ps1` is at `v0.6.0` (Layer 5 leftovers and the "held back" list).
- **Not tested yet:** "Keep Online Only" on a real OneDrive folder. The new AI step has only run against a fake AI, not a real provider.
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

- [x] **M1** Hard links counted once, more Windows cache rules
- [x] **M2** Saved Rulebook, settings and excluded folders
- [x] **M3** Space breakdown bar and Quarantine clean-out controls
- [x] **M4** `scour inspect-report` with AI replay
- [x] **M5** Safety tests for 50+ situations (`safety_eval.rs`, `traps.rs`)
- [x] **M6** Video frames without ffmpeg on Windows, length and picture size from headers
- [x] **M7** Windows zip and Linux tarball (`release.yml`)
- [x] **M8** AI safety test with 153 invented folders (`scour ai-benchmark`)
- [x] **M9** First real AI run, whole-drive scans, folder picker, live progress and Stop
- [x] Disk map in the desktop app
- [x] Layer 5 leftovers, more cache rules, and the "held back" list with reasons
- [x] AI step: OpenRouter decision models, a question about leftovers, biggest first, one retry

What comes next is listed under "Upcoming Milestones" in `PRODUCT.md`.
