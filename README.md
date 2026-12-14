# LUMINOL

**Windows endpoint AI evidence and retention-window check.**  
Forensic suites show what AI evidence is on a computer today. **LUMINOL** shows how long each record stays there before routine use, rolling logs, or vendor retention schedules age it out.

Published under **Apache License 2.0** by [Shadow AI Forensics](https://shadowaiforensics.com). Runs offline on Windows PowerShell 5.1 without administrator rights or installation, and outputs both a human-readable HTML report and machine-readable JSON.

---

## What LUMINOL Checks (v0.1.2)

LUMINOL inspects **19 evidence classes** across **22 AI web services** and **13 desktop AI apps, coding agents, and local model runtimes** in the active Windows user account (full catalogue: [shadowaiforensics.com/coverage](https://shadowaiforensics.com/coverage) and [src/catalog.json](src/catalog.json)):

| Surface | Covered Tools and Stores | What LUMINOL Reports |
| :--- | :--- | :--- |
| **Desktop AI Apps & CLI / IDE Coding Agents** | **ChatGPT Desktop** (`OpenAI.Codex` `.codex-global-state.json`, app logs), **Codex Agent** (`sessions`, `archived_sessions`, `logs_*.sqlite`, `state_*.sqlite`, `thread_history_*.sqlite` + `-wal`/`-shm`), **Claude Desktop**, **Claude Code** (`~/.claude/projects` transcripts & retention setting), **Cursor** (`state.vscdb`), **VS Code Agents** (`Cline`, `Roo`, `Kilo`) | Record presence, file counts, last-modified timestamps, detected app versions, and sourced local retention clocks (no prompt or transcript text read) |
| **Local LLM Runtimes** | **Ollama**, **LM Studio**, **GPT4All**, **Jan**, **AnythingLLM** | Local model/storage presence, last-modified dates, and preservation guidance |
| **Multi-Browser AI Visits & Origin Storage** | **Chrome** (Stable/Beta/Dev/Canary), **Edge** (Stable/Beta/Dev/Canary), **Brave**, **Vivaldi**, **Opera**, **Firefox** (`profiles.ini`) across **22 AI domains** (`chatgpt.com`, `claude.ai`, `gemini.google.com`, `copilot.microsoft.com`, `perplexity.ai`, `chat.deepseek.com`, `grok.com`, `chat.mistral.ai`, `aistudio.google.com`, `notebooklm.google.com`, `poe.com`, `v0.app`, `bolt.new`, `lovable.dev`, `replit.com`, and 7 more) + `chatgpt.com` / `claude.ai` Chromium IndexedDB storage folders | Visited-URL host matches read from hash-checked temporary copies of `History` / `places.sqlite` and uncommitted `-wal` frames, with surrounding URL paths and page titles discarded |
| **Windows OS & File-Origin Traces** | **Windows Notification DB** (`wpndatabase.db` + `-wal`), **Mark of the Web** (`Zone.Identifier` on `Downloads`, `Desktop`, `Documents`), **Recent file shortcuts** (`Recent\*.lnk`) | AI notification matches (~2.4 to 3.9 day measured window), AI-origin download marks, and preservation timing |
| **Cloud Account Retention Clocks** | **ChatGPT (OpenAI)**, **Claude (Anthropic)**, **Gemini (Google)** | Dated vendor-policy retention windows and immediate account-export steps when corresponding local activity is present |

Every report includes:
- **Sourced Evidence Clocks** distinguishing dated lab measurements, published vendor documentation, Windows design specifications, and unmeasured stores ([shadowaiforensics.com/evidence-clock](https://shadowaiforensics.com/evidence-clock));
- **Explicit `could not check` / `partial` reporting** whenever a profile, locked file, damaged `-wal`, or permission wall prevents a complete read;
- **Draft Preservation Notice** ready for internal IT, security, or legal counsel to adapt.

---

## Quickstart

Official releases are published exclusively at `github.com/adilshadowaiforensics/luminol`. Verify the release `SHA-256` before running.

1. Download `LUMINOL-Check-<version>.zip` and `LUMINOL-Check-<version>.zip.sha256` from **Releases**, and verify the archive hash (see [Verify the Release and Source](#verify-the-release-and-source)).
2. **Unblock the verified ZIP:** right-click the `.zip`, select **Properties**, tick **Unblock**, and click **OK** (if no Unblock checkbox is shown, the archive is already unblocked). Windows marks files extracted from internet ZIPs with a Zone mark that causes Smart App Control to block `.cmd` launchers; unblocking the verified ZIP removes that mark cleanly. Because LUMINOL 0.1.2 is not code-signed yet, Windows SmartScreen may display *"Windows protected your PC"* or *"The publisher could not be verified"*; click **Run** after confirming the `SHA-256` hash.
3. Right-click the ZIP and choose **Extract All**.
4. Close open web browsers if safe to do so: **check beforehand whether any browser is configured to clear history or site data on exit** (if so, leave that browser open so closing it does not erase records; LUMINOL notes open browsers and runs either way).
5. Double-click **`LUMINOL.cmd`** and select **Check this computer** (or run **`Run LUMINOL Check.cmd`** for console mode).
6. Review the findings in the LUMINOL window or open the generated report saved in `Documents\LUMINOL` (with an automatic, reported fallback to `Desktop\LUMINOL` or `%TEMP%` if `Documents` cannot be written).

> **OneDrive Note:** If Windows backs up `Documents` or `Desktop` to OneDrive, move the generated report folder out of the synced directory before sharing it, as reports list local folder names and `%USERPROFILE%`-masked evidence paths.

---

## Architecture and Privacy Design

- **Offline, Zero-Install Execution:** Runs under inbox Windows PowerShell 5.1 without administrator privileges, background agents, auto-updaters, telemetry, or crash uploads.
- **Metadata & Host Matching Without Content Capture:** LUMINOL checks file presence, sizes, timestamps, app versions, visited AI domain names, notification database matches, and `Zone.Identifier` host marks. For example, our 2 October 2026 lab observation examined the ChatGPT desktop Store package `OpenAI.Codex` `26.928` and `.codex\.codex-global-state.json`; LUMINOL reports whether that typed-prompt record exists and when its file last changed, never what was typed or answered. Account paths in console and report error messages are masked (`%USERPROFILE%` / `%USERNAME%`).
- **Hash-Checked Temporary SQLite + WAL Reader:** Browser databases and their `-wal` / `-journal` companions are copied to a private temporary folder, verified, queried via Windows' inbox `winsqlite3.dll`, and deleted upon completion.
- **Optional OpenTimestamps Proof:** A standard check opens zero network connections. Selecting the optional **Seal** sends one randomized 32-byte fingerprint derived from the report to public OpenTimestamps calendars and saves `.seal.json` and pending `.ots` files beside the report (a pending `.ots` proof requires later calendar upgrade and verification before supporting a Bitcoin-anchored timestamp claim, and exposes ordinary HTTP connection metadata such as IP address to the calendar server).
- **Transparent 57-Line Launcher (`src/LUMINOL.cmd`):** `LUMINOL.cmd` hides the background console behind the WPF window and passes `-ExecutionPolicy Bypass` to that single PowerShell process without altering machine settings. Organization Group Policy outranks it (LUMINOL names the active policy and stops), Constrained Language Mode stops cleanly, and `Unrestricted` leaves the console visible for Windows' confirmation prompt.
- **Measured Observer Footprint:** LUMINOL does not modify the contents, sizes, creation/modification timestamps, or attributes of checked evidence files; Windows may update file/folder last-access timestamps when read. Full before/after synthetic probe and USN-journal measurements are published in [WHAT-IT-CHANGES.md](WHAT-IT-CHANGES.md).

---

## Verify the Release and Source

Compare the downloaded ZIP against its `.sha256` sidecar, then verify extracted files against `SHA256SUMS.txt`:

```powershell
Get-FileHash .\LUMINOL-Check-0.1.2.zip -Algorithm SHA256
```

- **Core check engine:** [src/Luminol-Check.ps1](src/Luminol-Check.ps1)
- **Evidence catalogue & retention clocks:** [src/catalog.json](src/catalog.json)
- **Report field dictionary:** [docs/FIELD-MEANINGS.json](docs/FIELD-MEANINGS.json)
- **Observer-effect disclosure & probe:** [WHAT-IT-CHANGES.md](WHAT-IT-CHANGES.md) and [tools/measure_changes.py](tools/measure_changes.py)
- **Synthetic test suite:** Positive and negative synthetic tests covering all 19 evidence classes under `tests/`.

---

## Scope and Known Limits (v0.1.2)

- **Authorised use and evidentiary status:** Run LUMINOL solely on a computer you own or have authority to examine; handle the output as confidential user data. The report records what the checked Windows account shows on the day of the run. It is not legal advice, and no report guarantees acceptance by a court or regulator.
- **Absence of a hit is not proof of non-use:** A missing result does not prove AI was not used. Cleared history, private windows and use on another account or device may leave no trace for this check. If you suspect a specific person on an organizational endpoint, do not ask them to self-check; have IT run collection or contact us before altering the machine.
- **Current-account & path scope:** LUMINOL checks known locations in the Windows account it runs in; run it in the account of the person whose computer it is. Files with full paths longer than 260 characters are searched. A location that cannot be opened is reported as could not check, with its reason, never as not found. It cannot show what vendors hold in an account, what is on another device, or what was deleted before the check.
- **Browser profile scope:** LUMINOL 0.1.2 reads Chrome, Edge, Brave, Vivaldi and Opera from their standard profile folders, and every Firefox profile listed in Firefox's profiles.ini, including profiles stored outside the default folder; a Firefox profile on a drive that is not connected is reported as could not check, and one on a network share is not read. Browsers installed from the Microsoft Store, portable copies, and Chrome, Edge, Brave, Vivaldi or Opera set to use a custom profile folder are outside this version's scope.
- **ChatGPT desktop app scope (v0.1.2):**
  - The ChatGPT desktop app has a built-in browser that keeps its own history; LUMINOL 0.1.2 does not check it, so browsing done inside the app is not covered by this version.
  - LUMINOL 0.1.2 does not check the older ChatGPT desktop app, installed as the package OpenAI.ChatGPT-Desktop; on a computer that still has that version, the report can say the ChatGPT desktop app was not found while it is there.
  - Under `.codex`, LUMINOL 0.1.2 reads `.codex-global-state.json` (and `.bak`), session files in `sessions` and `archived_sessions`, and `logs_*.sqlite`, `state_*.sqlite`, and `thread_history_*.sqlite` databases with their `-wal` and `-shm` files; `history.jsonl` and `sqlite\codex-dev.db` are not read in this version.
- **Retention-clock basis & environment:** Lifetime estimates combine dated single-machine lab observations (app versions named where recorded; other versions and machines may differ), published vendor documentation (subject to vendor-stated exceptions), and Windows specifications; unmeasured items are explicitly marked. Tested on Windows 11 Pro (build 26300) with Windows PowerShell 5.1; measured runtime on 30–31 October 2026 was under one minute per account (scaling with AI app cache count). Endpoint script policies or security controls may block unsigned PowerShell scripts.
- **Live check vs. forensic acquisition:** This is a live user-mode check. LUMINOL does not change the contents, size, dates or attributes of any file it checks, except that Windows may update the last-access time of files and folders it reads. Read the [measured changes and limits](WHAT-IT-CHANGES.md) before treating the report as forensic evidence.

---

## Enterprise & Multi-Endpoint Assessments

For multi-endpoint organizational baselines, pre-wipe employee offboarding checks, or isolated offline forensic examinations (including cleared-history and deleted-record analysis beyond live user-mode checks), visit [shadowaiforensics.com](https://shadowaiforensics.com) or contact **contact@shadowaiforensics.com**.

Security and privacy vulnerability reporting: [SECURITY.md](SECURITY.md).  
Copyright 2026 Adil Ali, trading as Shadow AI Forensics. Licensed under the Apache License, Version 2.0.  
LUMINOL is independent and is not affiliated with or endorsed by OpenAI, Anthropic, Google, Microsoft, Cursor, or any vendor named in its catalogue. Product names belong to their respective owners.
