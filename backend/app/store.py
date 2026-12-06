"""Scan storage for Ghost: SQLite index + JSON files per scan.

Layout under backend/data/:
    ghost.db                  SQLite index (one row per scan)
    <scan_id>/scan.json       full scan record (steps, findings, triage, fixes)
    <scan_id>/report.md       Day 8 Markdown report
    <scan_id>/llm_triage_raw.txt   raw Day 4 LLM reply
    <scan_id>/llm_fixes_raw.txt    raw Day 5 LLM reply
    <scan_id>/audit.log       audit trail: target, time, tools run, findings
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from . import config


def scan_dir(scan_id: str) -> Path:
    d = config.DATA_DIR / scan_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
               scan_id TEXT PRIMARY KEY,
               target TEXT,
               status TEXT,
               started_at TEXT,
               updated_at TEXT,
               error TEXT
           )"""
    )
    return conn


def index_scan(scan: dict) -> None:
    conn = _db()
    try:
        conn.execute(
            """INSERT INTO scans (scan_id, target, status, started_at,
                                  updated_at, error)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(scan_id) DO UPDATE SET
                 status=excluded.status,
                 updated_at=excluded.updated_at,
                 error=excluded.error""",
            (scan["scan_id"], scan["target"], scan["status"],
             scan.get("started_at", ""), scan.get("updated_at", ""),
             scan.get("error", "")),
        )
        conn.commit()
    finally:
        conn.close()


def save_scan(scan: dict) -> None:
    """Write scan.json and update the SQLite index."""
    d = scan_dir(scan["scan_id"])
    (d / "scan.json").write_text(
        json.dumps(scan, indent=2), encoding="utf-8")
    index_scan(scan)


def load_scan(scan_id: str) -> dict | None:
    path = config.DATA_DIR / scan_id / "scan.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def save_text(scan_id: str, filename: str, text: str) -> Path:
    path = scan_dir(scan_id) / filename
    path.write_text(text, encoding="utf-8")
    return path


def audit(scan_id: str, line: str) -> None:
    from .report import now_iso
    path = scan_dir(scan_id) / "audit.log"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"{now_iso()} {line}\n")
