# AGENTS.md — Plain-English Guide for AI Agents Working on Scour

> **Read [`PRODUCT.md`](PRODUCT.md) first.** It explains why we chose Rust + Qt 6/QML (`cxx-qt`), how the whole product works right now, what we are actively working on, and what every folder in this repository does.

---

## What Scour Is (In Everyday English)

**Scour** is an open-source (GPL-3.0) disk space junk cleaner built for **Windows first**, with cross-platform support for macOS and Linux.

Normal cleaners like CCleaner or Mole only know how to clean fixed system folders (like `%TEMP%` or browser caches). They have no idea what is sitting on a user's messy `D:\` drive, `Downloads`, or `Videos` folders—for example, gigabytes of old YouTube project videos that the user already uploaded and does not need anymore, sitting next to family clips that must never be touched.

Scour solves this in two stages:
1. **Simple, fast, free rules handle the obvious junk first** (known Windows caches, byte-verified app caches, and safety blocks).
2. **A Decision Model (AI) guided by the user's plain-English Rulebook handles the messy human folders**—working folder by folder instead of blindly reading every file on the drive.

---

## Locked-In Choices (Do NOT Change These Without Asking)

1. **Core Language & Desktop UI Stack:**
   * Core engine & CLI: **Rust** (`crates/scour-core`, `crates/scour-cli`).
   * Desktop UI: **Qt 6 / QML** connected to Rust using **KDAB `cxx-qt`** (`crates/scour-ui`).
   * **Do NOT** replace `cxx-qt` with Qt's new `Qt Bridges` (still Technology Preview), and do **NOT** switch the UI to Electron, Tauri, or Python.
2. **License:** **GPL-3.0** (`LICENSE`). Keep all contributions GPL-3.0 compatible.
3. **No Custom-Trained Neural Model:**
   * **Do NOT** propose or build a custom-trained neural network from scratch to classify files. "90% accuracy" is dangerously bad for a file cleaner (20 mistakes per 200 folders destroys trust).
   * Instead, use existing decision models (`gemini-decision-2`, OpenAI `gpt-6-luna` on the Decisions API) or multimodal LLMs (OpenAI-compatible, local Ollama) plus our automated **Safety Eval Suite** (`crates/scour-core/tests/safety_eval.rs`) tuned for **0% false positives** on protected data.
4. **BYOK Privacy Only (Bring Your Own Key):**
   * Users always supply their own API key (or point Scour at local Ollama / LM Studio).
   * **Never** build a middleman backend server that receives user file paths or API keys. All AI requests go straight from the user's PC to the AI provider.
   * Store keys encrypted locally with **Windows DPAPI** (or `0600` file on Unix). Never store plaintext keys on Windows.
   * Always mask the Windows username (`C:\Users\Name` -> `C:\Users\%USER%`) before sending anything to an external AI, respect user exclusion folders, and enforce hard API-call and USD spend caps.

---

## How the Decision Model Works (And Must Always Work)

* **Never feed every file or every `.dll` to the AI.** That is slow and burns the user's API money.
* **Skip small folders:** Ignore folders smaller than ~50 MB when asking the AI.
* **Go folder by folder:** Summarize each folder in one compact line—path, total size, file count, top extensions (like `.dll, .exe, .pak`), age, and neighbor file clues (like `thumbnail.png`, `.srt`, `script.txt`, `IMG_2025.jpg`).
* **Let the AI pick one of four choices:**
  * `SKIP` — Don't open this folder at all (installed apps, games, personal/family folders).
  * `GO_DEEPER` — Open this folder and inspect its subfolders next.
  * `SUGGEST_CLEANUP` — Whole folder clearly matches the user's Rulebook (still never auto-deleted).
  * `REVIEW_REQUIRED` — Not sure; put it in the manual review list for the user.
* **3-Tier Video Inspection (Never upload raw multi-GB videos to Gemini):**
  * **Tier 1 (Free, local):** Read the video's container header metadata (`Lavf`, Premiere, DaVinci, OBS, CapCut vs. Apple/Samsung/GPS phone camera tags) without reading the gigabytes of video payload (`mdat`).
  * **Tier 2 (Cheap, local contact sheet):** For truly ambiguous big videos (like raw camera files `C0014.MP4`), fast-seek 6 frames locally and stitch them into **one small 2×3 JPEG grid (~50 KB)** and send only that single image.
  * **Tier 3 (Explicit Opt-In):** Always show the estimated cost (e.g., *"Inspect 18 ambiguous videos visually — est. cost: $0.004"*) and wait for the user to click approve before sending frames.

---

## Non-Negotiable Safety Rules

1. **Golden Rule — Dry-Run First, Quarantine First, Never Auto-Delete:**
   * Every scan starts as a dry-run preview with plain-English reasons next to each item.
   * **Never** pre-check AI suggestions for deletion.
   * **Never** rely on the Windows Recycle Bin for large folders (Windows silently permanently deletes big files when Recycle Bin hits its size cap). Always move approved items on the **same drive** to `<Drive>\_ScourQuarantine\` with an undo `manifest.json` so moving is instant (0 bytes copied) and restoring is one click.
   * Re-run `SafetyGuard` right at the quarantine/deletion sink—even if the AI hallucinates `C:\Windows`, the sink must reject it.
2. **4-Layer Protection for System & `%AppData%`:**
   * Hard-block OS roots (`C:\Windows`, `Program Files`, `ProgramData`, `Recovery`, `System Volume Information`, `$Recycle.Bin`, `Documents and Settings`, paging files, `%LOCALAPPDATA%\Docker`).
   * Defend against Windows path tricks: strip trailing dots/spaces (`C:\Users\Default.`), block `\GLOBALROOT`, block Alternate Data Streams (`:`), and block `..` traversal.
   * Inside `%AppData%`, never delete browser cookies/logins/storage, game saves, keys, SQLite databases, or apps installed inside `%LocalAppData%\Programs`.
   * Fail closed on running apps: check process names and exclusive lockfiles (`FileShare::None`) right before touching an app's cache; if you can't tell whether it's running, skip it.
3. **Never Trust Bare Names — Verify Bytes (Layer 2):**
   * Verify `CACHEDIR.TAG` exact 43-byte ASCII header (`Signature: 8a477f597d28d172789f06886806bc55`) and still skip if `.git`/keys exist.
   * Verify Chromium/Electron/WebView2 caches by magic headers (`0xC103CAC3` / `0xC104CAC3` for Blockfile, `0xfcfb6d1ba7725c30` for SimpleCache).
   * Verify Windows `.dmp` crash dumps by magic header (`MDMP` + `0xA793`, or `PAGEDU64`/`PAGEDUMP`) so Oracle database `.dmp` backups are never touched.
   * For Squirrel/Velopack updaters, parse `packages\RELEASES` and always keep the latest `*-full.nupkg`.
   * For dev/game build caches (`node_modules`, `target`, `.venv`, Unity `Library`, Unreal `Intermediate`/`DerivedDataCache`), require sibling project anchor files and an untouched age gate.
4. **Windows Filesystem Traps:**
   * Check `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` (`0x00400000`), `FILE_ATTRIBUTE_RECALL_ON_OPEN` (`0x00040000`), and `FILE_ATTRIBUTE_OFFLINE` (`0x00001000`) **before opening any file** so OneDrive cloud placeholders never start downloading.
   * Never follow symlinks, NTFS junctions (`IO_REPARSE_TAG_MOUNT_POINT`), or `AppExecLink`s; deduplicate hard links and directory loops by File ID.
   * Use `max(LastWriteTime, CreationTime)` instead of `LastAccessTime`.

---

## Script-First Windows Testing Workflow (IMPORTANT!)

The project owner tests Scour on their Windows machine **without compiling Rust/Qt or installing an app every day**.

* The standalone dry-run script lives at **[`scripts/scour-dryrun.ps1`](scripts/scour-dryrun.ps1)** (with a double-clickable launcher at **[`scripts/run-scour-dryrun.cmd`](scripts/run-scour-dryrun.cmd)**).
* **That script MUST contain the real core scanning, safety, Layer 1/2/4 detection, Tier 1 video metadata probing, and folder-summary logic.**
* It MUST ALWAYS stay:
  * **100% read-only dry-run** (never deletes or moves user files; only saves one anonymized JSON report `scour-dryrun-report.json` that the user can share back for debugging/verification).
 
* **100% compatible with built-in Windows PowerShell 5.1** (no PowerShell 7-only syntax like `??`, `?:`, `&&`, or `||`, so it runs immediately on any stock Windows 10/11 PC with zero installs).
  * **Username-anonymized** (`C:\Users\Name` -> `C:\Users\%USER%`) in its JSON output so reports are safe to share.
* **Lockstep Maintenance Rule:** Whenever you add or fix detection logic, safety rules, cache fingerprints, or video heuristics in `crates/scour-core`, **update `scripts/scour-dryrun.ps1` in the same PR/commit** so the user can test the exact new behavior on Windows right away just by downloading and running the script.
 

---

## Initial Request by user:

`Hey, I'm thinking about making a disk space junk cleaner for Windows for now. It's kind of like the CCleaner software or a GitHub repo called Mole, which is very popular.
For this, we will use decision models, right? It's not like we are going to feed every single file to a decision model. That would be costly, okay?
First, we will have an initial reason where Windows caching mostly happens, like the usual places. That would be the initial point, and we can ask the decision model, "Is this file important or not?" Yes, edit. No, don't do it. Fine, okay, that's fine, okay.
Then we have to do something like make a rule book, right, for the user. Let's, for example, say there are lots of big video files on my drive, and obviously you don't know what videos are there except me, right? I know those videos are YouTube projects, and I have definitely uploaded all of them, so I don't need them, but the AI doesn't know.
What should we do in this case? How can you use the decision model in this case? In the rule book, the user can write, "I have many YouTube videos. I don't need them. They are scattered around this drive." The decision model will decide, "Is this really a YouTube video?" Obviously, it can't watch. I know the Gemini decision model can watch, but that would be very costly.
I think it's just the file name and directory name. Also, for some cases, I don't want every file. Let's say a software has many DLL files. I don't want to feed every DLL file name to the AI, so basically it will go directory by directory. I have a directory inside Program Files, C:\Program Files, and here I have a folder named Adobe Photoshop. Now this information is already enough, but the decision is mostly on the decision model to go deeper. Yes, we should go deeper. No, we shouldn't. You get what I'm saying?`

