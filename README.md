# PhantomTrace

A Windows Event Log analyzer and incident case-management tool, built from scratch in Python. It doesn't just read logs — it lets you turn a real troubleshooting session into a structured, timestamped investigation with a chronological timeline, decoded evidence, root cause, resolution, and a one-command export to Markdown or PDF.

Built as a from-scratch alternative to relying on Event Viewer + a text file for real incident documentation — no external SIEM, no framework overhead, just SQLite and the Windows Event Log API.

## Why this exists

Event Viewer shows you logs. It doesn't help you *investigate* — there's no way to link findings together, note what you did between events, or generate something you could hand to someone else afterward. PhantomTrace treats a real incident (starting with my own GPU failure, see [case study](#case-study) below) the way a SOC analyst would: timeline, evidence, hypotheses, root cause, resolution, lessons learned.

## Features

- **Incremental import** — pulls Windows Event Log channels (`System`, `Application`, `Security`, etc.) into a local SQLite database. Only new events are pulled on repeat imports (bookmarked by RecordId), so re-running `import` on a 40,000-event log takes milliseconds, not minutes.
- **Fast, flexible search** — filter by event ID, provider, keyword, level, or date. Date filtering correctly handles the local-timezone-vs-UTC boundary problem (Windows stores UTC, Event Viewer shows local time — PhantomTrace reconciles both).
- **Case management** — create investigation cases, link specific events into them by row ID (including bulk ranges: `link 3372 3373 3376-3380`), and attach free-text analyst notes — either to a specific event or standalone.
- **Chronological timeline, not entry-order** — every note/link has its own real-world timestamp (`--at`), independent of when you typed it. You can document an incident hours or days later, out of order, and the timeline still reconstructs correctly.
- **Root cause / resolution / lessons learned** — structured fields on every case, not just free text buried in a note.
- **One-command report export** — `case export` (Markdown) or `case convert` (PDF, pure-Python, no LaTeX/Pandoc dependency) generates a complete incident report straight from the case data.
- **Event ID knowledge base** — document what an event ID actually means (`kb add 219 "Driver failed to load" --provider Kernel-PnP`), and PhantomTrace automatically cross-references every case where you've actually seen it — no manually-maintained "seen in" list to go stale.
- **Two interfaces, one database** — a full interactive shell (`python phantomtrace.py`) for exploratory work, and a scriptable CLI (`python phantomtrace.py search --event-id 219`) for automation. Both read/write the same SQLite file.

## Architecture

```
phantomtrace.py
├── SQLite storage       events, cases, case_entries, import_bookmarks, event_kb, meta
├── Windows Event reader  win32evtlog -> XML parse -> incremental insert
├── Search/query engine   parameterized SQL, indexed on event_id/provider/time/level
├── Case management       active-case concept (like `use` in msfconsole), chronological
│                         timeline via a real-world event_at timestamp per entry
├── Report generation     Markdown -> optional PDF (markdown + xhtml2pdf)
└── Two frontends         interactive shell (argparse-free REPL) + argparse CLI
```

Design choices worth calling out:
- **Row ID vs. Windows RecordId** — RecordId is only unique *within a channel*, and duplicate Event IDs (e.g. multiple `219`s across different times) make RecordId alone unreliable for referencing a specific event. PhantomTrace assigns its own global `row_id` (SQLite autoincrement) so `link 47` is always unambiguous.
- **UTC storage, local display** — raw event timestamps stay UTC (unambiguous, DST-safe) in the database; conversion to local time happens only at display time.
- **event_at vs. created_at** — `created_at` is when you typed the command; `event_at` is when the thing you're describing actually happened. Case timelines sort by the latter, so you can build an accurate report well after the fact.

## Installation

```bash
git clone https://github.com/ankurdas-cyberphantom/PhantomTrace
cd phantomtrace
pip install pywin32 rich markdown xhtml2pdf
python phantomtrace.py
```

`pywin32` is required for the `import` command (Windows Event Log API access) — everything else (search, case management, reports) works cross-platform once data is imported. `rich` gives pretty terminal tables (optional, falls back to plain text). `markdown` + `xhtml2pdf` are only needed for `case convert` (PDF export).

## Usage

### Interactive shell
```
$ python phantomtrace.py

trace (no case)> import System
trace (no case)> search --event-id 219 --date 2026-07-29
trace (no case)> case new "GPU Investigation"
trace (case:1)> link 3372 3373 3376-3380
trace (case:1)> note --at "2026-07-29 08:20" "GPU showed Code 45 in Device Manager"
trace (case:1)> case close 1 --root-cause "..." --resolution "..."
trace (case:1)> case export 1
```

### Scripted / CLI
```bash
python phantomtrace.py import --channel System
python phantomtrace.py search --event-id 219 --date 2026-07-29
python phantomtrace.py case create "GPU Investigation"
python phantomtrace.py link --row-id 47
python phantomtrace.py note --text "Ran DDU in safe mode" --link_notes_with_rowid 47
python phantomtrace.py case close 1 --root-cause "..." --resolution "..."
python phantomtrace.py case convert 1
```

Full command reference: `python phantomtrace.py --help`, or `help` inside the interactive shell.

## Case study

The tool was built and stress-tested against a real incident: an RTX 3050 that disappeared from Device Manager (Code 45) after a failed NVIDIA driver update. The investigation is reconstructed entirely from PhantomTrace's own case data — real Event IDs, decoded raw XML, corrected false leads (an initially mislabeled `nvrtxvad` audio-driver event that turned out to be unrelated to the GPU failure), and a full root-cause/resolution writeup.

See [`examples/case_2_RTX_3050_GPU_Failure.pdf`](examples/) for the generated report.

## Known limitations

Built while learning — being upfront about what's not yet production-grade for multi-analyst SOC use:
- No audit trail on deletion (`case delete`/`entry delete` are hard deletes)
- No analyst/user identity tracking (assumes single user)
- No per-host separation if importing logs from multiple machines
- Keyword search does a full table scan (fine at tens of thousands of rows, would benefit from SQLite FTS5 at much larger scale)

## License

MIT (see LICENSE)
