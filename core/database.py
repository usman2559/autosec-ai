"""
=================================================================================
 AutoSec AI — core/database.py
 Developed by Hadi_X_Hacker | Powered by AutoSec AI Core
 License: MIT — see LICENSE.md
=================================================================================

DEEP LOGIC
----------
Real persistence, real multi-tenancy. Every previous version of this project
kept scan results in a Python list in memory (`_LAST_FINDINGS` in app.py) —
that means: one shared list for ALL visitors, and it's wiped on every server
restart. That is a toy, not a product. This file fixes both problems:

  1. SQLite by default (zero setup, one file, works on Termux/a laptop/a
     $5 VPS identically) — but every query goes through a thin `get_conn()`
     so swapping to Postgres in production later is a one-line change
     (set DATABASE_URL and swap the connector; the SQL below is standard
     enough to port with minor tweaks).
  2. Every table that holds user data has a `user_id` foreign key, and every
     query function that reads findings/scans REQUIRES a user_id argument.
     There is no "get all findings" function that isn't scoped to a user —
     this is the actual mechanism that makes it safe for "har banda" to use
     without seeing each other's scan results.

SECURITY NOTES
--------------
  - All queries use parameterized placeholders (`?`), never string
    formatting — this is what prevents SQL injection in this file itself
    (it would be embarrassing for a security product to be SQL-injectable).
  - Passwords are NEVER stored here in plaintext — this module only ever
    stores `password_hash` (see core/auth.py for the PBKDF2 hashing).
"""

from __future__ import annotations

import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from typing import Optional

DB_PATH = os.environ.get("AUTOSEC_DB_PATH", os.path.join(os.path.dirname(__file__), "..", "autosec.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    subscription_tier TEXT NOT NULL DEFAULT 'free',
    stripe_customer_id TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    target_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'complete',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    user_id TEXT NOT NULL REFERENCES users(id),
    source TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    cwe TEXT,
    severity TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line_start INTEGER DEFAULT 0,
    line_end INTEGER DEFAULT 0,
    message TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    patch_diff TEXT,
    patch_confidence TEXT,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_user ON findings(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
"""


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #
def create_user(email: str, password_hash: str) -> str:
    user_id = str(uuid.uuid4())
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO users (id, email, password_hash, subscription_tier, created_at) "
            "VALUES (?, ?, ?, 'free', ?)",
            (user_id, email.lower().strip(), password_hash, time.time()),
        )
    return user_id


def get_user_by_email(email: str) -> Optional[sqlite3.Row]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email.lower().strip(),)
        ).fetchone()
    return row


def get_user_by_id(user_id: str) -> Optional[sqlite3.Row]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return row


def set_subscription_tier(user_id: str, tier: str, stripe_customer_id: Optional[str] = None) -> None:
    with get_conn() as conn:
        if stripe_customer_id:
            conn.execute(
                "UPDATE users SET subscription_tier = ?, stripe_customer_id = ? WHERE id = ?",
                (tier, stripe_customer_id, user_id),
            )
        else:
            conn.execute("UPDATE users SET subscription_tier = ? WHERE id = ?", (tier, user_id))


# --------------------------------------------------------------------------- #
# Scans & Findings
# --------------------------------------------------------------------------- #
def create_scan(user_id: str, target_path: str) -> str:
    scan_id = str(uuid.uuid4())
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO scans (id, user_id, target_path, status, created_at) "
            "VALUES (?, ?, ?, 'complete', ?)",
            (scan_id, user_id, target_path, time.time()),
        )
    return scan_id


def save_findings(scan_id: str, user_id: str, findings: list) -> None:
    """`findings` is a list of core.scanner.Finding objects."""
    with get_conn() as conn:
        for f in findings:
            conn.execute(
                """INSERT INTO findings
                   (id, scan_id, user_id, source, rule_id, cwe, severity, file_path,
                    line_start, line_end, message, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)""",
                (str(uuid.uuid4()), scan_id, user_id, f.source, f.rule_id, f.cwe,
                 f.severity, f.file_path, f.line_start, f.line_end, f.message, time.time()),
            )


def get_findings_for_user(user_id: str) -> list[sqlite3.Row]:
    """Every read of findings goes through this — always scoped to one user."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE user_id = ? ORDER BY created_at DESC", (user_id,)
        ).fetchall()
    return rows


def get_finding_for_user(finding_id: str, user_id: str) -> Optional[sqlite3.Row]:
    """Scoped lookup — used before patching, so User A can never patch User B's finding."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM findings WHERE id = ? AND user_id = ?", (finding_id, user_id)
        ).fetchone()
    return row


def save_patch(finding_id: str, patch_diff: str, confidence: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE findings SET status = 'patched', patch_diff = ?, patch_confidence = ? WHERE id = ?",
            (patch_diff, confidence, finding_id),
        )
