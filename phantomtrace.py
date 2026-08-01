#!/usr/bin/env python3
"""
phantomtrace.py
===========
Windows Event Log analyzer + case/investigation tool. Single file by design
so it's one thing to run, submit, and demo.

TWO WAYS TO RUN:
  1. Interactive:   python phantomtrace.py
                     -> menu-driven REPL (create case, import, search, link, note, report)
  2. CLI/scripted:  python phantomtrace.py <command> --flags
                     -> for automation / quick one-liners / screenshots in your report

CORE IDEAS:
  - row_id:      Our own sequential, globally-unique id for every stored event
                  (SQLite AUTOINCREMENT). This is what you reference to link an
                  event into a case, NOT the raw Windows RecordId - because
                  RecordId + EventID alone can't disambiguate "which 219, on
                  which date, from which channel" when there are many.
  - active_case:  Like `use` in Metasploit / active graph in Maltego. Once you
                  `case use <id>`, every `link` / `note` call applies to that
                  case unless you override with --case.
  - Incremental import: each channel remembers the last Windows RecordId it
                  imported (bookmark), so re-importing only pulls new events.

REQUIRES ON WINDOWS (for the actual import step):
    pip install pywin32
    pip install rich      (optional, prettier tables)

NOTE: win32evtlog is Windows-only. In any non-Windows sandbox this script
still runs fully for search/case/note/report against already-imported or
manually inserted data - only `import` needs real Windows.
"""

import argparse
import shutil
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path

try:
    import win32evtlog
    HAVE_WIN32 = True
except ImportError:
    HAVE_WIN32 = False

try:
    from rich.console import Console
    from rich.table import Table
    HAVE_RICH = True
except ImportError:
    HAVE_RICH = False


DB_PATH = Path.home() / ".phantomtrace" / "events.db"
LEGACY_DB_PATH = Path.home() / ".mini_edr" / "events.db"  # pre-rename location, auto-migrated once

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
LEVEL_MAP = {"1": "Critical", "2": "Error", "3": "Warning", "4": "Information",
             "5": "Verbose", "0": "LogAlways"}


# ============================================================
# DATABASE LAYER
# ============================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    row_id         INTEGER PRIMARY KEY AUTOINCREMENT,  -- OUR id, always unique, use this to reference an event
    record_id      INTEGER NOT NULL,   -- Windows RecordId (unique only within a channel)
    channel        TEXT NOT NULL,
    event_id       INTEGER NOT NULL,
    provider       TEXT,
    level          TEXT,
    time_created   TEXT NOT NULL,      -- ISO8601, sortable as text
    computer       TEXT,
    message        TEXT,
    raw_xml        TEXT,
    UNIQUE(channel, record_id)
);
CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_provider ON events(provider);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(time_created);
CREATE INDEX IF NOT EXISTS idx_events_level ON events(level);

CREATE TABLE IF NOT EXISTS import_bookmarks (
    channel        TEXT PRIMARY KEY,
    last_record_id INTEGER NOT NULL DEFAULT 0,
    last_run_at    TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    case_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    created_at  TEXT NOT NULL,
    closed_at   TEXT
);

CREATE TABLE IF NOT EXISTS case_entries (
    entry_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(case_id),
    entry_type  TEXT NOT NULL,     -- 'note' | 'event_link'
    content     TEXT,              -- note text (for 'note' entries)
    row_id      INTEGER,           -- linked event's row_id (for 'event_link' / annotated events)
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_kb (
    kb_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    INTEGER NOT NULL,
    provider    TEXT,
    meaning     TEXT NOT NULL,
    questions   TEXT,             -- pipe-separated: "Which driver?|Which device?|..."
    created_at  TEXT NOT NULL,
    UNIQUE(event_id, provider)
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


@contextmanager
def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _migrate_legacy_storage():
    """
    One-time move: if data exists at the old ~/.mini_edr location (from
    before the PhantomTrace rename) and nothing exists yet at the new
    ~/.phantomtrace location, copy it over so no case history is lost.
    """
    if not DB_PATH.exists() and LEGACY_DB_PATH.exists():
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(LEGACY_DB_PATH, DB_PATH)
        print(f"[i] Migrated existing case data from {LEGACY_DB_PATH} -> {DB_PATH}")


def init_db():
    _migrate_legacy_storage()
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        # migrations: columns added after the initial schema, safe to re-run
        for col in ("root_cause", "resolution", "lessons_learned"):
            try:
                conn.execute(f"ALTER TABLE cases ADD COLUMN {col} TEXT")
            except sqlite3.OperationalError:
                pass  # column already exists
        try:
            # event_at = the REAL-WORLD time this entry describes (local time string).
            # Different from created_at, which is just when you typed the command.
            # For linked events this is set automatically from the event's own
            # timestamp; for notes you can set it explicitly with --at so your
            # timeline sorts by what actually happened, not by typing order.
            conn.execute("ALTER TABLE case_entries ADD COLUMN event_at TEXT")
        except sqlite3.OperationalError:
            pass


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


# ---- bookmarks (incremental import) ----

def get_bookmark(channel: str) -> int:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT last_record_id FROM import_bookmarks WHERE channel = ?", (channel,)
        ).fetchone()
        return row["last_record_id"] if row else 0


def set_bookmark(channel: str, record_id: int):
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO import_bookmarks (channel, last_record_id, last_run_at)
               VALUES (?, ?, ?)
               ON CONFLICT(channel) DO UPDATE SET
                   last_record_id = excluded.last_record_id,
                   last_run_at = excluded.last_run_at""",
            (channel, record_id, now_iso()),
        )


def insert_events(rows: list[dict]) -> int:
    """Returns number of NEW rows actually inserted (dupes are ignored)."""
    if not rows:
        return 0
    with get_conn() as conn:
        before = conn.total_changes
        conn.executemany(
            """INSERT OR IGNORE INTO events
               (record_id, channel, event_id, provider, level, time_created, computer, message, raw_xml)
               VALUES (:record_id, :channel, :event_id, :provider, :level, :time_created, :computer, :message, :raw_xml)""",
            rows,
        )
        return conn.total_changes - before


# ---- search ----

def search_events(channel=None, event_id=None, provider=None, keyword=None,
                   level=None, since=None, until=None, date=None, limit=50):
    clauses, params = [], {}

    if channel:
        clauses.append("channel = :channel"); params["channel"] = channel
    if event_id is not None:
        clauses.append("event_id = :event_id"); params["event_id"] = event_id
    if provider:
        clauses.append("provider LIKE :provider"); params["provider"] = f"%{provider}%"
    if keyword:
        clauses.append("(message LIKE :kw OR raw_xml LIKE :kw)"); params["kw"] = f"%{keyword}%"
    if level:
        clauses.append("level = :level"); params["level"] = level
    if since:
        clauses.append("time_created >= :since"); params["since"] = since
    if until:
        clauses.append("time_created <= :until"); params["until"] = until
    if date:
        # date is already normalized to YYYY-MM-DD by normalize_date().
        # Convert LOCAL calendar day -> UTC bounds so this matches what
        # you'd see for that day in Event Viewer (local time), not
        # whatever UTC day the raw timestamp happens to fall in.
        start_utc, end_utc = local_day_to_utc_bounds(date)
        clauses.append("time_created >= :date_start AND time_created < :date_end")
        params["date_start"] = start_utc
        params["date_end"] = end_utc

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""SELECT row_id, channel, record_id, event_id, provider, level, time_created, message
              FROM events {where} ORDER BY time_created DESC LIMIT :limit"""
    params["limit"] = limit

    with get_conn() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def count_events(channel=None, event_id=None, provider=None, keyword=None,
                  level=None, since=None, until=None, date=None):
    """Same filters as search_events but returns the TOTAL match count,
    ignoring limit. Used so we can tell the user 'showing 50 of 340' instead
    of silently cutting off results."""
    clauses, params = [], {}
    if channel:
        clauses.append("channel = :channel"); params["channel"] = channel
    if event_id is not None:
        clauses.append("event_id = :event_id"); params["event_id"] = event_id
    if provider:
        clauses.append("provider LIKE :provider"); params["provider"] = f"%{provider}%"
    if keyword:
        clauses.append("(message LIKE :kw OR raw_xml LIKE :kw)"); params["kw"] = f"%{keyword}%"
    if level:
        clauses.append("level = :level"); params["level"] = level
    if since:
        clauses.append("time_created >= :since"); params["since"] = since
    if until:
        clauses.append("time_created <= :until"); params["until"] = until
    if date:
        start_utc, end_utc = local_day_to_utc_bounds(date)
        clauses.append("time_created >= :date_start AND time_created < :date_end")
        params["date_start"] = start_utc
        params["date_end"] = end_utc

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT COUNT(*) as n FROM events {where}"
    with get_conn() as conn:
        return conn.execute(sql, params).fetchone()["n"]


DATE_FORMATS = [
    "%Y-%m-%d",   # 2026-07-29 (ISO, what's actually stored)
    "%d-%m-%Y",   # 29-07-2026
    "%d/%m/%Y",   # 29/07/2026
    "%Y/%m/%d",   # 2026/07/29
    "%d %b %Y",   # 29 Jul 2026
    "%d %B %Y",   # 29 July 2026
]


def to_local(iso_utc: str) -> str:
    """
    Windows Event Log XML always stores TimeCreated in UTC (trailing 'Z').
    Event Viewer displays local time instead, which is what caused the
    apparent mismatch. Convert for display so it matches what you see
    in Event Viewer, while raw_xml/time_created in the DB stay UTC
    (the correct thing to store - unambiguous, no DST issues).
    """
    if not iso_utc:
        return ""
    try:
        dt_utc = datetime.fromisoformat(iso_utc.replace("Z", "+00:00"))
        dt_local = dt_utc.astimezone()  # converts to this machine's local tz
        return dt_local.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return iso_utc  # fall back to raw value if parsing fails


def local_day_to_utc_bounds(date_str: str):
    """
    Given a YYYY-MM-DD calendar date IN LOCAL TIME, return the UTC
    [start, end) timestamps that bound that local day. This is what
    makes --date match what you'd actually see for that day in
    Event Viewer (which shows local time), instead of matching
    whatever UTC day the raw timestamp happens to fall on.
    """
    local_tz = datetime.now().astimezone().tzinfo
    start_local = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=local_tz)
    end_local = start_local + timedelta(days=1)
    start_utc = start_local.astimezone(timezone.utc)
    end_utc = end_local.astimezone(timezone.utc)
    # Stored format is like '2026-07-29T03:03:36.9782484Z' - match that shape
    fmt = "%Y-%m-%dT%H:%M:%S.000000Z"
    return start_utc.strftime(fmt), end_utc.strftime(fmt)


def normalize_date(raw: str) -> str:
    """
    Accepts a date in several common formats and returns it as YYYY-MM-DD,
    which is what's needed to match the stored ISO timestamps.
    Raises ValueError with a clear message if nothing matches.
    """
    raw = raw.strip()
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(raw, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    raise ValueError(
        f"Couldn't understand date '{raw}'. Try one of: "
        f"2026-07-29, 29-07-2026, 29/07/2026, 29 Jul 2026"
    )


def kb_add(event_id: int, meaning: str, provider: str = None, questions: str = None):
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO event_kb (event_id, provider, meaning, questions, created_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(event_id, provider) DO UPDATE SET
                   meaning = excluded.meaning,
                   questions = excluded.questions""",
            (event_id, provider, meaning, questions, now_iso()),
        )


def kb_list():
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM event_kb ORDER BY event_id ASC").fetchall()]


def kb_get(event_id: int, provider: str = None):
    with get_conn() as conn:
        if provider:
            rows = conn.execute(
                "SELECT * FROM event_kb WHERE event_id = ? AND provider LIKE ?",
                (event_id, f"%{provider}%"),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM event_kb WHERE event_id = ?", (event_id,)
            ).fetchall()
        return [dict(r) for r in rows]


def kb_seen_in_investigations(event_id: int):
    """
    LIVE cross-reference: every case where this event_id was actually
    linked via `link`, pulled from real case data - not manually typed,
    so it can never go stale the way a hardcoded 'seen in: X' field would.
    """
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT DISTINCT c.case_id, c.title, c.status, e.time_created, e.row_id
               FROM case_entries ce
               JOIN events e ON e.row_id = ce.row_id
               JOIN cases c ON c.case_id = ce.case_id
               WHERE ce.entry_type = 'event_link' AND e.event_id = ?
               ORDER BY e.time_created DESC""",
            (event_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def print_kb_entry(event_id: int, provider: str = None):
    entries = kb_get(event_id, provider)
    if not entries:
        print(f"No knowledge base entry for Event ID {event_id}"
              + (f" / {provider}" if provider else "") + ". Add one with 'kb add'.")
        return
    for kb in entries:
        print(f"\nEvent ID {kb['event_id']}")
        print(f"Provider: {kb['provider'] or '(any)'}")
        print(f"Meaning:  {kb['meaning']}")
        if kb["questions"]:
            print("Questions to ask:")
            for q in kb["questions"].split("|"):
                q = q.strip()
                if q:
                    print(f"  - {q}")

    seen = kb_seen_in_investigations(event_id)
    if seen:
        print(f"\nSeen in your investigations:")
        for s in seen:
            print(f"  - Case #{s['case_id']} \"{s['title']}\" ({s['status']}) "
                  f"- {to_local(s['time_created'])} local, row {s['row_id']}")
    else:
        print("\nSeen in your investigations: not yet linked to any case.")
    print()


def get_event_by_row(row_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM events WHERE row_id = ?", (row_id,)).fetchone()
        return dict(row) if row else None


# ---- cases / active case ----

def create_case(title: str) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO cases (title, status, created_at) VALUES (?, 'open', ?)",
            (title, now_iso()),
        )
        return cur.lastrowid


def list_cases():
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM cases ORDER BY case_id DESC").fetchall()]


def get_active_case():
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = 'active_case'").fetchone()
        return int(row["value"]) if row else None


def clear_active_case():
    """Drop the active case pointer entirely - lets you browse/search freely
    without any case implicitly attached. link/note will require --case
    explicitly until you `case use` something again."""
    with get_conn() as conn:
        conn.execute("DELETE FROM meta WHERE key = 'active_case'")


def set_active_case(case_id: int):
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO meta (key, value) VALUES ('active_case', ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
            (str(case_id),),
        )


def _resolve_case(explicit_case_id):
    case_id = explicit_case_id or get_active_case()
    if case_id is None:
        raise ValueError("No case specified and no active case set. Use `case use <id>` first.")
    return case_id


def parse_row_ids(tokens: list[str]) -> list[int]:
    """
    Accepts a mix of single ids and ranges: ['3372','3373','3376-3380']
    -> [3372, 3373, 3376, 3377, 3378, 3379, 3380]
    """
    ids = []
    for tok in tokens:
        if "-" in tok:
            start, end = tok.split("-", 1)
            ids.extend(range(int(start), int(end) + 1))
        else:
            ids.append(int(tok))
    return ids


def link_rows_to_case(row_ids: list[int], case_id: int = None):
    """Bulk version of link_row_to_case. Skips (and reports) rows that don't exist
    instead of aborting the whole batch on one bad id."""
    case_id = _resolve_case(case_id)
    linked, missing = [], []
    for row_id in row_ids:
        event = get_event_by_row(row_id)
        if not event:
            missing.append(row_id)
            continue
        with get_conn() as conn:
            conn.execute(
                """INSERT INTO case_entries (case_id, entry_type, row_id, created_at, event_at)
                   VALUES (?, 'event_link', ?, ?, ?)""",
                (case_id, row_id, now_iso(), to_local(event["time_created"])),
            )
        linked.append(row_id)
    return case_id, linked, missing


def link_row_to_case(row_id: int, case_id: int = None):
    case_id = _resolve_case(case_id)
    event = get_event_by_row(row_id)
    if not event:
        raise ValueError(f"No event with row_id={row_id}")
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO case_entries (case_id, entry_type, row_id, created_at, event_at)
               VALUES (?, 'event_link', ?, ?, ?)""",
            (case_id, row_id, now_iso(), to_local(event["time_created"])),
        )
    return case_id, event


NOTE_TIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%d-%m-%Y %H:%M",
    "%d/%m/%Y %H:%M",
]


def normalize_note_time(raw: str) -> str:
    """Parse a real-world timestamp for a note, e.g. '2026-07-29 08:20'."""
    raw = raw.strip()
    for fmt in NOTE_TIME_FORMATS:
        try:
            return datetime.strptime(raw, fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    raise ValueError(
        f"Couldn't understand time '{raw}'. Try: '2026-07-29 08:20' or '29-07-2026 08:20'"
    )


def add_note(text: str, row_id: int = None, case_id: int = None, at: str = None):
    case_id = _resolve_case(case_id)
    event_at = normalize_note_time(at) if at else now_iso()
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO case_entries (case_id, entry_type, content, row_id, created_at, event_at)
               VALUES (?, 'note', ?, ?, ?, ?)""",
            (case_id, text, row_id, now_iso(), event_at),
        )
    return case_id


def close_case(case_id: int, root_cause: str = None, resolution: str = None, lessons_learned: str = None):
    with get_conn() as conn:
        row = conn.execute("SELECT case_id FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            raise ValueError(f"No such case: {case_id}")
        conn.execute(
            """UPDATE cases SET status = 'resolved', closed_at = ?,
               root_cause = COALESCE(?, root_cause),
               resolution = COALESCE(?, resolution),
               lessons_learned = COALESCE(?, lessons_learned)
               WHERE case_id = ?""",
            (now_iso(), root_cause, resolution, lessons_learned, case_id),
        )


def rename_case(case_id: int, new_title: str):
    with get_conn() as conn:
        cur = conn.execute("UPDATE cases SET title = ? WHERE case_id = ?", (new_title, case_id))
        if cur.rowcount == 0:
            raise ValueError(f"No such case: {case_id}")


def set_lessons_learned(case_id: int, text: str):
    """Set/update lessons learned independently of closing - useful since you
    often think of these AFTER closing, while reviewing the final timeline."""
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE cases SET lessons_learned = ? WHERE case_id = ?", (text, case_id)
        )
        if cur.rowcount == 0:
            raise ValueError(f"No such case: {case_id}")


def generate_report(case_id: int) -> str:
    """Builds a Markdown incident report string for a case."""
    with get_conn() as conn:
        case = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if not case:
        raise ValueError(f"No such case: {case_id}")
    case = dict(case)

    lines = []
    lines.append(f"# {case['title']}")
    lines.append("")
    lines.append(f"- **Case ID:** {case['case_id']}")
    lines.append(f"- **Status:** {case['status']}")
    lines.append(f"- **Opened:** {case['created_at']}")
    lines.append(f"- **Closed:** {case['closed_at'] or '-'}")
    lines.append(f"- **Root Cause:** {case['root_cause'] or '_not recorded_'}")
    lines.append(f"- **Resolution:** {case['resolution'] or '_not recorded_'}")
    lines.append("")
    lines.append("## Timeline")
    lines.append("")

    for e in get_case_timeline(case_id):
        ts = e["event_at"] or e["created_at"]
        if e["entry_type"] == "note":
            note_ref = f" (re: row {e['row_id']})" if e["row_id"] else ""
            lines.append(f"- `{ts} local` **[NOTE]** {e['content']}{note_ref}")
        elif e["entry_type"] == "event_link":
            ev = e["event"]
            if ev:
                lines.append(
                    f"- `{ts} local` **[EVENT row {ev['row_id']}]** "
                    f"{ev['channel']} EventID={ev['event_id']} {ev['provider']} "
                    f":: {ev['message']}"
                )
    lines.append("")

    if case["lessons_learned"]:
        lines.append("## Lessons Learned")
        lines.append("")
        for point in case["lessons_learned"].split("|"):
            point = point.strip()
            if point:
                lines.append(f"- {point}")
        lines.append("")

    return "\n".join(lines)


def export_report(case_id: int, out_dir: str = ".") -> str:
    """Writes the report to a .md file and returns the path written."""
    report = generate_report(case_id)
    with get_conn() as conn:
        title = conn.execute("SELECT title FROM cases WHERE case_id = ?", (case_id,)).fetchone()["title"]
    safe_title = "".join(c if c.isalnum() or c in " -_" else "_" for c in title).strip().replace(" ", "_")
    path = Path(out_dir) / f"case_{case_id}_{safe_title}.md"
    path.write_text(report, encoding="utf-8")
    return str(path)


def convert_report_to_pdf(case_id: int, out_dir: str = ".") -> str:
    """
    Generates the report and converts it to PDF using markdown + xhtml2pdf -
    both pure-Python (pip install markdown xhtml2pdf), no LaTeX or external
    binaries required. Simpler cross-platform path than pandoc for this.
    """
    try:
        import markdown
        from xhtml2pdf import pisa
    except ImportError:
        raise ValueError(
            "PDF conversion needs two extra packages. Install them once with:\n"
            "    pip install markdown xhtml2pdf\n"
            "then run 'case convert' again."
        )

    md_path = export_report(case_id, out_dir=out_dir)
    md_text = Path(md_path).read_text(encoding="utf-8")
    html_body = markdown.markdown(md_text, extensions=["extra"])

    # Minimal styling so it looks like a report, not a raw HTML dump
    html = f"""
    <html><head><style>
        body {{ font-family: Helvetica, Arial, sans-serif; font-size: 11px; line-height: 1.4; }}
        h1 {{ font-size: 18px; border-bottom: 2px solid #333; padding-bottom: 6px; }}
        h2 {{ font-size: 14px; margin-top: 18px; color: #222; }}
        ul {{ margin: 4px 0; }}
        li {{ margin-bottom: 4px; }}
        code {{ background: #f0f0f0; padding: 1px 4px; font-family: Courier, monospace; }}
    </style></head><body>{html_body}</body></html>
    """

    pdf_path = str(Path(md_path).with_suffix(".pdf"))
    with open(pdf_path, "wb") as f:
        result = pisa.CreatePDF(html, dest=f)
    if result.err:
        raise ValueError("PDF conversion failed - check console output above for details.")
    return pdf_path


def get_case_timeline(case_id: int):
    """All entries for a case, joined with event details where relevant.
    Sorted by event_at (the real-world time being described) so the
    timeline reflects what actually happened, not the order you typed
    commands in. Falls back to created_at for older rows without event_at."""
    with get_conn() as conn:
        entries = conn.execute(
            """SELECT * FROM case_entries WHERE case_id = ?
               ORDER BY COALESCE(event_at, created_at) ASC""",
            (case_id,),
        ).fetchall()
        out = []
        for e in entries:
            e = dict(e)
            if e["row_id"]:
                ev = get_event_by_row(e["row_id"])
                e["event"] = ev
            out.append(e)
        return out


def delete_case(case_id: int, force: bool = False):
    """
    Delete a case and everything linked to it (notes + event links).
    Does NOT touch the events table itself - only removes the case's
    own records (cases + case_entries). If this was the active case,
    clears the active case pointer too.

    force=False will refuse to delete if the case doesn't exist, so you
    get a clear error instead of silently doing nothing.
    """
    with get_conn() as conn:
        row = conn.execute("SELECT case_id FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not row and not force:
            raise ValueError(f"No such case: {case_id}")

        conn.execute("DELETE FROM case_entries WHERE case_id = ?", (case_id,))
        conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))

    if get_active_case() == case_id:
        with get_conn() as conn:
            conn.execute("DELETE FROM meta WHERE key = 'active_case'")


def delete_entry(entry_id: int):
    """
    Remove a single case_entries row - i.e. undo one mistaken `link` or `note`
    without wiping the whole case. entry_id is shown in `case show` if you
    add it to the display (see print_timeline).
    """
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM case_entries WHERE entry_id = ?", (entry_id,))
        if cur.rowcount == 0:
            raise ValueError(f"No such entry: {entry_id}")


# ============================================================
# WINDOWS EVENT LOG READER (real import - Windows only)
# ============================================================

def _parse_event_xml(xml_str: str) -> dict:
    root = ET.fromstring(xml_str)
    system = root.find("e:System", NS)

    def _get(tag):
        el = system.find(f"e:{tag}", NS)
        return el

    event_id_el = _get("EventID")
    event_id = int(event_id_el.text) if event_id_el is not None else -1

    provider_el = _get("Provider")
    provider = provider_el.get("Name") if provider_el is not None else None

    level_el = _get("Level")
    level = LEVEL_MAP.get(level_el.text, level_el.text) if level_el is not None else None

    time_el = _get("TimeCreated")
    time_created = time_el.get("SystemTime") if time_el is not None else None

    record_id_el = _get("EventRecordID")
    record_id = int(record_id_el.text) if record_id_el is not None else -1

    computer_el = _get("Computer")
    computer = computer_el.text if computer_el is not None else None

    event_data = root.find("e:EventData", NS)
    message = None
    if event_data is not None:
        parts = [d.text for d in event_data.findall("e:Data", NS) if d.text]
        message = " | ".join(parts) if parts else None

    # Fallback: some providers (e.g. Microsoft-Windows-UserPnp) put their
    # payload under <UserData> instead of <EventData>. If EventData gave us
    # nothing, grab all text nodes under UserData as a readable summary.
    if not message:
        user_data = root.find("e:UserData", NS)
        if user_data is not None:
            texts = [el.text.strip() for el in user_data.iter() if el.text and el.text.strip()]
            message = " | ".join(texts) if texts else None

    return {"record_id": record_id, "event_id": event_id, "provider": provider,
            "level": level, "time_created": time_created, "computer": computer,
            "message": message, "raw_xml": xml_str}


def index_channel(channel: str, batch_size: int = 500) -> int:
    """
    Incrementally pulls new events (RecordId > bookmark) from a Windows channel.

    Inserts and bookmarks PER BATCH, not all at once at the end. This matters:
    on a large first import (tens of thousands of events), if something goes
    wrong partway through (malformed XML, process killed, etc.), you keep
    everything successfully processed so far instead of losing the whole run.
    Individual malformed events are skipped and counted, not fatal.
    """
    if not HAVE_WIN32:
        raise RuntimeError("pywin32 not available. Run this on Windows: pip install pywin32")

    last_seen = get_bookmark(channel)
    query = win32evtlog.EvtQuery(
        channel, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    )

    total_inserted = 0
    skipped = 0
    highest = last_seen

    while True:
        events = win32evtlog.EvtNext(query, batch_size)
        if not events:
            break

        batch_rows = []
        stop = False
        for evt in events:
            try:
                xml_str = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
                parsed = _parse_event_xml(xml_str)
            except ET.ParseError:
                skipped += 1
                continue
            except Exception:
                # Don't let one weird event kill the whole import - log and move on.
                skipped += 1
                continue

            parsed["channel"] = channel
            if parsed["record_id"] <= last_seen:
                stop = True
                break

            batch_rows.append(parsed)
            highest = max(highest, parsed["record_id"])

        # Insert and bookmark THIS batch immediately, not at the very end.
        # If the process dies on the next batch, this one is already safe on disk.
        if batch_rows:
            total_inserted += insert_events(batch_rows)
            set_bookmark(channel, highest)

        if stop:
            break

    if skipped:
        print(f"[!] Skipped {skipped} malformed event(s) during import.")
    return total_inserted


# ============================================================
# OUTPUT HELPERS
# ============================================================

def print_events(rows: list[dict], total: int = None):
    if not rows:
        print("No matching events.")
        return
    if HAVE_RICH:
        console = Console()
        table = Table(show_lines=False)
        for col in ["row_id", "time (local)", "channel", "event_id", "provider", "level", "message"]:
            table.add_column(col)
        for r in rows:
            table.add_row(str(r["row_id"]), to_local(r["time_created"]),
                           str(r["channel"]), str(r["event_id"]), str(r["provider"] or ""),
                           str(r["level"] or ""), (str(r["message"] or ""))[:55])
        console.print(table)
    else:
        for r in rows:
            print(f"[row {r['row_id']}] {to_local(r['time_created'])} local "
                  f"{r['channel']} EventID={r['event_id']} {r['provider']} ({r['level']}) :: {r['message']}")

    if total is not None:
        if total > len(rows):
            print(f"Showing {len(rows)} of {total} total matches. "
                  f"Use --limit {total} (or higher) to see the rest.")
        else:
            print(f"Showing all {total} match(es).")


def print_event_detail(row_id: int):
    ev = get_event_by_row(row_id)
    if not ev:
        print(f"No event with row_id={row_id}")
        return
    print(f"\nrow_id:       {ev['row_id']}")
    print(f"channel:      {ev['channel']}")
    print(f"record_id:    {ev['record_id']}")
    print(f"event_id:     {ev['event_id']}")
    print(f"provider:     {ev['provider']}")
    print(f"level:        {ev['level']}")
    print(f"time_created: {ev['time_created']} (UTC)")
    print(f"local_time:   {to_local(ev['time_created'])}")
    print(f"computer:     {ev['computer']}")
    print(f"message:      {ev['message']}")
    print(f"\nraw_xml:\n{ev['raw_xml']}\n")


def print_cases(cases: list[dict]):
    active = get_active_case()
    for c in cases:
        marker = " *ACTIVE*" if c["case_id"] == active else ""
        print(f"[{c['case_id']}] {c['title']} - {c['status']} (created {c['created_at']}){marker}")


def print_timeline(case_id: int):
    case = next((c for c in list_cases() if c["case_id"] == case_id), None)
    if not case:
        print(f"No such case: {case_id}")
        return
    print(f"\n=== Case #{case_id}: {case['title']} ({case['status']}) ===\n")
    for e in get_case_timeline(case_id):
        ts = e["event_at"] or e["created_at"]
        if e["entry_type"] == "note":
            print(f"[entry {e['entry_id']}] {ts}  [NOTE] {e['content']}" +
                  (f"  (re: row {e['row_id']})" if e["row_id"] else ""))
        elif e["entry_type"] == "event_link":
            ev = e["event"]
            if ev:
                print(f"[entry {e['entry_id']}] {ts}  [EVENT row {ev['row_id']}] "
                      f"{ev['channel']} EventID={ev['event_id']} {ev['provider']} :: {ev['message']}")
    print()


# ============================================================
# CLI (argparse) MODE
# ============================================================

def cmd_import(args):
    n = index_channel(args.channel)
    print(f"[+] Imported {n} new event(s) from '{args.channel}'")


def cmd_search(args):
    date = normalize_date(args.date) if args.date else None
    rows = search_events(channel=args.channel, event_id=args.event_id, provider=args.provider,
                          keyword=args.keyword, level=args.level, since=args.since,
                          until=args.until, date=date, limit=args.limit)
    total = count_events(channel=args.channel, event_id=args.event_id, provider=args.provider,
                          keyword=args.keyword, level=args.level, since=args.since,
                          until=args.until, date=date)
    print_events(rows, total=total)


def cmd_watch(args):
    print(f"[*] Watching '{args.channel}' every {args.interval}s. Ctrl+C to stop.")
    try:
        while True:
            n = index_channel(args.channel)
            if n:
                print_events(search_events(channel=args.channel, limit=n))
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[*] Stopped.")


def cmd_show(args):
    print_event_detail(args.row_id)


def cmd_kb(args):
    if args.kb_action == "add":
        kb_add(args.event_id, args.meaning, provider=args.provider, questions=args.questions)
        print(f"[+] Knowledge base entry added for Event ID {args.event_id}")
    elif args.kb_action == "show":
        print_kb_entry(args.event_id, provider=args.provider)
    elif args.kb_action == "list":
        entries = kb_list()
        if not entries:
            print("Knowledge base is empty.")
        else:
            for kb in entries:
                print(f"  Event ID {kb['event_id']} ({kb['provider'] or 'any provider'}): {kb['meaning']}")


def cmd_case(args):
    if args.case_action == "create":
        cid = create_case(args.title)
        set_active_case(cid)
        print(f"[+] Created case #{cid}: {args.title} (now active)")
    elif args.case_action == "use":
        set_active_case(args.case_id)
        print(f"[+] Case #{args.case_id} is now active")
    elif args.case_action == "none":
        clear_active_case()
        print("[+] No case active")
    elif args.case_action == "list":
        print_cases(list_cases())
    elif args.case_action == "show":
        print_timeline(args.case_id)
    elif args.case_action == "delete":
        delete_case(args.case_id)
        print(f"[+] Deleted case #{args.case_id}")
    elif args.case_action == "close":
        close_case(args.case_id, root_cause=args.root_cause, resolution=args.resolution,
                   lessons_learned=args.lessons)
        print(f"[+] Case #{args.case_id} marked resolved")
    elif args.case_action == "export":
        path = export_report(args.case_id, out_dir=args.out_dir)
        print(f"[+] Report written to {path}")
    elif args.case_action == "convert":
        path = convert_report_to_pdf(args.case_id, out_dir=args.out_dir)
        print(f"[+] PDF written to {path}")
    elif args.case_action == "rename":
        rename_case(args.case_id, args.title)
        print(f"[+] Case #{args.case_id} renamed to: {args.title}")
    elif args.case_action == "lessons":
        set_lessons_learned(args.case_id, args.text)
        print(f"[+] Lessons learned updated for case #{args.case_id}")


def cmd_entry(args):
    if args.entry_action == "delete":
        delete_entry(args.entry_id)
        print(f"[+] Deleted entry #{args.entry_id}")


def cmd_link(args):
    row_ids = parse_row_ids(args.row_ids)
    if len(row_ids) == 1:
        case_id, event = link_row_to_case(row_ids[0], args.case)
        print(f"[+] Linked row {row_ids[0]} (EventID {event['event_id']}, {event['time_created']}) "
              f"to case #{case_id}")
    else:
        case_id, linked, missing = link_rows_to_case(row_ids, args.case)
        print(f"[+] Linked {len(linked)} row(s) to case #{case_id}")
        if missing:
            print(f"[!] Skipped (not found): {missing}")


def cmd_note(args):
    case_id = add_note(args.text, row_id=args.link_notes_with_rowid, case_id=args.case, at=args.at)
    ref = f" (linked to row {args.link_notes_with_rowid})" if args.link_notes_with_rowid else ""
    print(f"[+] Note added to case #{case_id}{ref}")


CLI_EXAMPLES = """
examples:
  phantomtrace.py import --channel System
  phantomtrace.py search --event-id 219 --date 2026-07-29
  phantomtrace.py search --keyword nvlddmkm --limit 20
  phantomtrace.py case create "GPU Investigation"
  phantomtrace.py case use 1
  phantomtrace.py link --row-id 47
  phantomtrace.py note --text "Ran DDU in safe mode" --link_notes_with_rowid 47
  phantomtrace.py case show 1

run with no arguments at all for interactive shell mode.
"""


def build_parser():
    p = argparse.ArgumentParser(
        prog="phantomtrace",
        description="Windows Event Log analyzer & case investigation tool",
        epilog=CLI_EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="command")

    p_imp = sub.add_parser("import", help="Pull new events from a Windows channel")
    p_imp.add_argument("--channel", default="System")
    p_imp.set_defaults(func=cmd_import)

    p_s = sub.add_parser("search", help="Search indexed events")
    p_s.add_argument("--channel")
    p_s.add_argument("--event-id", type=int, dest="event_id")
    p_s.add_argument("--provider")
    p_s.add_argument("--keyword")
    p_s.add_argument("--level", choices=["Information", "Warning", "Error", "Critical", "Verbose"])
    p_s.add_argument("--since", help="ISO timestamp, e.g. 2026-07-29T18:30:00")
    p_s.add_argument("--until", help="ISO timestamp")
    p_s.add_argument("--date", help="Just a date, e.g. 2026-07-29 (matches that whole day)")
    p_s.add_argument("--limit", type=int, default=50)
    p_s.set_defaults(func=cmd_search)

    p_show = sub.add_parser("show", help="Show full untruncated detail for one event")
    p_show.add_argument("row_id", type=int)
    p_show.set_defaults(func=cmd_show)

    p_w = sub.add_parser("watch", help="Continuously import and show new events")
    p_w.add_argument("--channel", default="System")
    p_w.add_argument("--interval", type=int, default=10)
    p_w.set_defaults(func=cmd_watch)

    p_c = sub.add_parser("case", help="Manage investigation cases")
    csub = p_c.add_subparsers(dest="case_action", required=True)
    c_create = csub.add_parser("create"); c_create.add_argument("title")
    c_use = csub.add_parser("use"); c_use.add_argument("case_id", type=int)
    csub.add_parser("none")
    csub.add_parser("list")
    c_show = csub.add_parser("show"); c_show.add_argument("case_id", type=int)
    c_delete = csub.add_parser("delete"); c_delete.add_argument("case_id", type=int)
    c_close = csub.add_parser("close")
    c_close.add_argument("case_id", type=int)
    c_close.add_argument("--root-cause", dest="root_cause")
    c_close.add_argument("--resolution")
    c_close.add_argument("--lessons", help="Pipe-separated points: 'point one|point two'")
    c_export = csub.add_parser("export")
    c_export.add_argument("case_id", type=int)
    c_export.add_argument("--out-dir", dest="out_dir", default=".")
    c_convert = csub.add_parser("convert")
    c_convert.add_argument("case_id", type=int)
    c_convert.add_argument("--out-dir", dest="out_dir", default=".")
    c_rename = csub.add_parser("rename")
    c_rename.add_argument("case_id", type=int)
    c_rename.add_argument("title")
    c_lessons = csub.add_parser("lessons")
    c_lessons.add_argument("case_id", type=int)
    c_lessons.add_argument("text", help="Pipe-separated points: 'point one|point two'")
    p_c.set_defaults(func=cmd_case)

    p_entry = sub.add_parser("entry", help="Manage individual case entries (notes/links)")
    esub = p_entry.add_subparsers(dest="entry_action", required=True)
    e_delete = esub.add_parser("delete"); e_delete.add_argument("entry_id", type=int)
    p_entry.set_defaults(func=cmd_entry)

    p_kb = sub.add_parser("kb", help="Windows Event ID knowledge base")
    kbsub = p_kb.add_subparsers(dest="kb_action", required=True)
    kb_add_p = kbsub.add_parser("add")
    kb_add_p.add_argument("event_id", type=int)
    kb_add_p.add_argument("meaning")
    kb_add_p.add_argument("--provider")
    kb_add_p.add_argument("--questions", help="Pipe-separated: 'Which driver?|Which device?'")
    kb_show_p = kbsub.add_parser("show")
    kb_show_p.add_argument("event_id", type=int)
    kb_show_p.add_argument("--provider")
    kbsub.add_parser("list")
    p_kb.set_defaults(func=cmd_kb)

    p_link = sub.add_parser("link", help="Link one or more event rows into a case (active case if --case omitted)")
    p_link.add_argument("--row-id", nargs="+", required=True, dest="row_ids",
                         help="One or more row ids, or ranges like 3372-3380")
    p_link.add_argument("--case", type=int, help="Case id (defaults to active case)")
    p_link.set_defaults(func=cmd_link)

    p_note = sub.add_parser("note", help="Add an analyst note (active case if --case omitted)")
    p_note.add_argument("--text", required=True)
    p_note.add_argument("--link_notes_with_rowid", type=int, help="Attach note to a specific event row")
    p_note.add_argument("--at", help="Real-world time this note describes, e.g. '2026-07-29 08:20'")
    p_note.add_argument("--case", type=int, help="Case id (defaults to active case)")
    p_note.set_defaults(func=cmd_note)

    return p


# ============================================================
# INTERACTIVE MODE (shell-style, not a repeating menu)
# ============================================================

BANNER = r"""
 ____  _                 _                _____
|  _ \| |__   __ _ _ __ | |_ ___  _ __ __|_   _|_ __ __ _  ___ ___
| |_) | '_ \ / _` | '_ \| __/ _ \| '_ ` _ \| || '__/ _` |/ __/ _ \
|  __/| | | | (_| | | | | || (_) | | | | | | || | | (_| | (_|  __/
|_|   |_| |_|\__,_|_| |_|\__\___/|_| |_| |_|_||_|  \__,_|\___\___|

 Windows Event Log Analyzer & Case Manager
 Type 'help' for commands, 'exit' to quit.
"""

HELP_TEXT = """
Commands:
  cases                          List all cases
  case new <title>               Create a case and make it active
  case use <id>                  Set active case
  case none                       Clear active case - browse freely, no case attached
  case show [id]                 Show timeline for a case (default: active)
  case delete <id>                Delete a case and all its notes/links
  case close <id>                 Mark case resolved (prompts for root cause/resolution)
  case export <id>                Write the case as a Markdown report to disk
  case convert <id>               Same, but as a PDF (needs: pip install markdown xhtml2pdf)

  import [channel]                Import new events from a Windows channel (default: System)

  search [--id N] [--kw TEXT] [--provider TEXT] [--date YYYY-MM-DD] [--limit N]
                                  Search indexed events (results show a row_id)
  show <row_id>                   Show full, untruncated detail for one event

  link <row_id> [more...]         Link event row(s) into the active case, e.g:
                                     link 3372 3373 3376-3380
  note <text>                     Add a note to the active case (timestamped to right now)
  note --at "2026-07-29 08:20" <text>
                                  Add a note timestamped to WHEN IT ACTUALLY HAPPENED,
                                  not when you typed it - this is what keeps 'case show'
                                  in real chronological order
  note --row <row_id> <text>      Add a note linked to a specific event row
  entry delete <entry_id>         Undo a single link/note (id shown in 'case show')

  kb add <event_id> <meaning>     Add/update a knowledge base entry for an Event ID
  kb show <event_id>              Show KB entry + every case you've seen it in
  kb list                         List all knowledge base entries

  help                            Show this help
  exit                            Quit
"""


def _shlex_like(s):
    """Very small arg splitter: respects quoted substrings."""
    import shlex
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()


def _prompt_str():
    active = get_active_case()
    tag = f"case:{active}" if active else "no case"
    return f"trace ({tag})> "


def interactive_mode():
    init_db()
    print(BANNER)
    last_interrupt = [0.0]

    while True:
        try:
            raw = input(_prompt_str()).strip()
        except KeyboardInterrupt:
            now = time.time()
            if now - last_interrupt[0] < 2:
                print("\nBye.")
                break
            last_interrupt[0] = now
            print("\n[!] Press Ctrl+C again within 2s to exit, or keep typing.")
            continue
        except EOFError:
            print("\nBye.")
            break

        if not raw:
            continue

        parts = _shlex_like(raw)
        cmd, rest = parts[0].lower(), parts[1:]

        try:
            if cmd in ("help", "?"):
                print(HELP_TEXT)

            elif cmd in ("exit", "quit"):
                print("Bye.")
                break

            elif cmd == "cases":
                print_cases(list_cases())

            elif cmd == "case" and rest and rest[0] == "new":
                title = " ".join(rest[1:]) or input("Case title: ").strip()
                cid = create_case(title)
                set_active_case(cid)
                print(f"[+] Created case #{cid}: {title} (now active)")

            elif cmd == "case" and rest and rest[0] == "use":
                cid = int(rest[1])
                set_active_case(cid)
                print(f"[+] Case #{cid} is now active")

            elif cmd == "case" and rest and rest[0] == "none":
                clear_active_case()
                print("[+] No case active - browsing freely (link/note will need --case)")

            elif cmd == "case" and rest and rest[0] == "show":
                cid = int(rest[1]) if len(rest) > 1 else get_active_case()
                if cid is None:
                    print("[!] No active case and no id given.")
                else:
                    print_timeline(cid)

            elif cmd == "case" and rest and rest[0] == "delete":
                cid = int(rest[1])
                confirm = input(f"Delete case #{cid} and all its notes/links? [y/N]: ").strip().lower()
                if confirm == "y":
                    delete_case(cid)
                    print(f"[+] Deleted case #{cid}")
                else:
                    print("Cancelled.")

            elif cmd == "case" and rest and rest[0] == "close":
                cid = int(rest[1])
                root_cause = resolution = lessons = None
                i = 2
                while i < len(rest):
                    if rest[i] == "--root-cause":
                        root_cause = rest[i + 1]; i += 2
                    elif rest[i] == "--resolution":
                        resolution = rest[i + 1]; i += 2
                    elif rest[i] == "--lessons":
                        lessons = rest[i + 1]; i += 2
                    else:
                        i += 1
                # Only prompt for whatever wasn't already supplied on the command line
                if root_cause is None:
                    root_cause = input("Root cause (blank to skip): ").strip() or None
                if resolution is None:
                    resolution = input("Resolution (blank to skip): ").strip() or None
                close_case(cid, root_cause=root_cause, resolution=resolution, lessons_learned=lessons)
                print(f"[+] Case #{cid} marked resolved")

            elif cmd == "case" and rest and rest[0] == "export":
                cid = int(rest[1])
                path = export_report(cid)
                print(f"[+] Report written to {path}")

            elif cmd == "case" and rest and rest[0] == "convert":
                cid = int(rest[1])
                path = convert_report_to_pdf(cid)
                print(f"[+] PDF written to {path}")

            elif cmd == "case" and rest and rest[0] == "rename":
                cid = int(rest[1])
                new_title = " ".join(rest[2:])
                if not new_title:
                    print("[!] Usage: case rename <id> <new title>")
                else:
                    rename_case(cid, new_title)
                    print(f"[+] Case #{cid} renamed to: {new_title}")

            elif cmd == "case" and rest and rest[0] == "lessons":
                cid = int(rest[1])
                text = " ".join(rest[2:])
                if not text:
                    print("[!] Usage: case lessons <id> <point1> | <point2> | ...")
                else:
                    set_lessons_learned(cid, text)
                    print(f"[+] Lessons learned updated for case #{cid}")

            elif cmd == "entry" and rest and rest[0] == "delete":
                eid = int(rest[1])
                delete_entry(eid)
                print(f"[+] Deleted entry #{eid}")

            elif cmd == "kb" and rest and rest[0] == "add":
                event_id = int(rest[1])
                meaning = " ".join(rest[2:])
                if not meaning:
                    print("[!] Usage: kb add <event_id> <meaning text>")
                else:
                    kb_add(event_id, meaning)
                    print(f"[+] Knowledge base entry added for Event ID {event_id}")

            elif cmd == "kb" and rest and rest[0] == "show":
                print_kb_entry(int(rest[1]))

            elif cmd == "kb" and rest and rest[0] == "list":
                entries = kb_list()
                if not entries:
                    print("Knowledge base is empty. Add entries with 'kb add <event_id> <meaning>'.")
                else:
                    for kb in entries:
                        print(f"  Event ID {kb['event_id']} ({kb['provider'] or 'any provider'}): {kb['meaning']}")

            elif cmd == "import":
                channel = rest[0] if rest else "System"
                print(f"[*] Importing from '{channel}'... (this may take a moment on large logs)")
                n = index_channel(channel)
                print(f"[+] Imported {n} new event(s)")

            elif cmd == "search":
                event_id = keyword = provider = date = None
                limit = 50
                i = 0
                while i < len(rest):
                    if rest[i] == "--id":
                        event_id = int(rest[i + 1]); i += 2
                    elif rest[i] == "--kw":
                        keyword = rest[i + 1]; i += 2
                    elif rest[i] == "--provider":
                        provider = rest[i + 1]; i += 2
                    elif rest[i] == "--date":
                        date = normalize_date(rest[i + 1]); i += 2
                    elif rest[i] == "--limit":
                        limit = int(rest[i + 1]); i += 2
                    else:
                        i += 1
                rows = search_events(event_id=event_id, keyword=keyword,
                                      provider=provider, date=date, limit=limit)
                total = count_events(event_id=event_id, keyword=keyword,
                                      provider=provider, date=date)
                print_events(rows, total=total)

            elif cmd == "show":
                print_event_detail(int(rest[0]))

            elif cmd == "link":
                row_ids = parse_row_ids(rest)
                if len(row_ids) == 1:
                    case_id, ev = link_row_to_case(row_ids[0])
                    print(f"[+] Linked row {row_ids[0]} (EventID {ev['event_id']}) to case #{case_id}")
                else:
                    case_id, linked, missing = link_rows_to_case(row_ids)
                    print(f"[+] Linked {len(linked)} row(s) to case #{case_id}")
                    if missing:
                        print(f"[!] Skipped (not found): {missing}")

            elif cmd == "note":
                row_id, at, text_parts = None, None, []
                i = 0
                while i < len(rest):
                    if rest[i] == "--row":
                        row_id = int(rest[i + 1]); i += 2
                    elif rest[i] == "--at":
                        # --at takes two tokens: "2026-07-29 08:20" (quoted) or date+time as one arg
                        at = rest[i + 1]; i += 2
                    else:
                        text_parts.append(rest[i]); i += 1
                text = " ".join(text_parts)
                if not text:
                    print("[!] Note text can't be empty.")
                else:
                    case_id = add_note(text, row_id=row_id, at=at)
                    print(f"[+] Note added to case #{case_id}"
                          + (f" (timestamped {normalize_note_time(at)})" if at else ""))

            else:
                print(f"[!] Unknown command '{cmd}'. Type 'help' for the command list.")

        except KeyboardInterrupt:
            print("\n[!] Cancelled.")
        except ValueError as e:
            print(f"[!] {e}")
        except (IndexError, TypeError):
            print("[!] Missing or malformed argument. Type 'help' for usage.")



# ============================================================
# ENTRY POINT
# ============================================================

def main():
    init_db()
    if len(sys.argv) == 1:
        interactive_mode()
        return
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except ValueError as e:
        print(f"[!] {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
