# Changelog

## 0.1.2 (December 2026)
Browser history
- AI sites are identified from the visited-page records in each browser's history database (Chromium: urls and visits; Firefox: moz_places and moz_historyvisits), read from a hash-checked private copy. The raw byte search is removed.
- The catalogue covers 22 AI sites and 13 AI apps, listed at shadowaiforensics.com/coverage. Every report states these counts.
- Chrome and Edge Beta, Dev and Canary profiles are read. Firefox profiles are found from profiles.ini, including custom paths. Arc, Comet and Zen are listed as not read.
- A profile without a History file, an unreadable History file, or a failed profile discovery is reported as "could not check", with its reason, never as "not found".
- Unsaved changes in the -wal file are read where it is safe: a WAL without its main database, a WAL damaged part-way (the frames before the damage), and a WAL with an invalid header or one that does not fit its database (the main database alone). Each case is marked partial, with its reason.
Apps and files
- Paths longer than 260 characters are searched.
- Downloads: a folder that cannot be opened, or a link that is not followed, makes the result partial. Cloud-only OneDrive placeholders are counted, not opened.
- Codex agent logs and threads include their -wal and -shm files. Site names are also matched in UTF-16 text.
- App versions are read from the app's own files. A version not tested in the lab is never reported as "not found".
- Impossible dates (before 1970, after 2100, or later than the check) are flagged and get no age-out date.
Report and privacy
- Error and partial messages never print a Windows account name, an unmasked path, a web address or an external profile path.
- New design for the app window and the report.
Fixes
- A Firefox profile listed on a drive that is not connected is now reported as could not check; the check carries on and writes its report.
- Messages about the report folder no longer show the full folder path or the Windows account name.
- If the report cannot be saved to Documents, it is saved to the Desktop, then to the temporary folder, as the README describes.
- A temporary history copy left by a stopped run is deleted at the next start.
Scope of this version
- LUMINOL 0.1.2 reads Chrome, Edge, Brave, Vivaldi and Opera from their standard profile folders, and every Firefox profile listed in Firefox's profiles.ini, including profiles stored outside the default folder; a Firefox profile on a drive that is not connected is reported as could not check, and one on a network share is not read. Browsers installed from the Microsoft Store, portable copies, and Chrome, Edge, Brave, Vivaldi or Opera set to use a custom profile folder are outside this version's scope.
- The ChatGPT desktop app has a built-in browser that keeps its own history; LUMINOL 0.1.2 does not check it, so browsing done inside the app is not covered by this version.
- LUMINOL 0.1.2 does not check the older ChatGPT desktop app, installed as the package OpenAI.ChatGPT-Desktop; on a computer that still has that version, the report can say the ChatGPT desktop app was not found while it is there.
- Visits made on this computer are not yet separated from visits synced from another device.
- history.jsonl and sqlite\codex-dev.db under .codex are not read.

## 0.1.1 (2026-11-02)

Initial public release.

- Each of the 19 catalogue evidence kinds has a positive and a negative synthetic test.
- The report identifies partial scans and unreadable locations. Repeat scans use distinct report names, preserving earlier sealed reports.
- The check discloses last-access updates. On a synthetic profile on Windows 11 build 26300.9711, three 24 October 2026 runs recorded 5 files and 23 to 25 folders with changed last-access times; other measured fields were unchanged. See [What LUMINOL changes](WHAT-IT-CHANGES.md).
- A normal check works offline. The optional OpenTimestamps request sends one randomized 32-byte fingerprint to public calendars and saves pending proof files. A pending proof requires later upgrade and verification.
- The preservation notice is a draft for counsel to adapt. Lifetime estimates name their lab or vendor basis and the limits of that basis.

## 0.1.0 (2026-10-20, internal test build, never published)

- `LUMINOL.cmd` opened the app window, which ran the check and displayed the findings, clocks, sources, limits and a draft preservation notice.
- `Luminol-Check.ps1` ran under Windows PowerShell 5.1 without administrator rights where endpoint policy permitted scripts. It produced HTML and JSON reports in `Documents\LUMINOL`, with reported fallback locations.
- The catalogue covered 19 evidence kinds. Some lifetimes were based on one-machine lab observations, some on vendor pages or Windows behavior, and others were marked unmeasured.
- The check read file metadata and site-name matches without reading conversation text. The optional timestamp action sent a 32-byte report fingerprint to public OpenTimestamps calendars; proof files started pending.
