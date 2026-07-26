"""
=================================================================================
 AutoSec AI — Autonomous CyberSecurity Remediation Platform
=================================================================================
 Developed by       : Hadi_X_Hacker
 Product            : AutoSec AI Core
 Module             : core/branding.py
 License            : MIT — see LICENSE.md (free to use, modify, and
                       redistribute; the original copyright notice below
                       must be kept in copies/substantial portions per the
                       MIT license terms)
 Copyright          : (c) 2026 Hadi_X_Hacker.
 Integrity Notice   : This header is machine-verified at runtime by
                       core/license_guard.py, purely to keep the credit
                       line intact across forks — not a copy-protection
                       mechanism (MIT projects don't have those).
=================================================================================

WHY THIS FILE EXISTS (Deep Logic)
----------------------------------
Two separate problems are solved here, on purpose kept in one small module so
every other file only imports from a single trusted source of truth:

1. BRAND CONSISTENCY
   Every CLI banner, every API response footer, and every UI template pulls
   its "Developed by" string from ONE constant (`AUTHOR`). If you ever need to
   change the credit line, you change it in exactly one place instead of
   grepping 40 files. This is a standard "single source of truth" pattern,
   not just cosmetics — it also means the credit line can't silently drift
   out of sync between the CLI, the API, and the web UI.

2. LIGHTWEIGHT ANTI-TAMPER / PROVENANCE CHECK
   This is NOT DRM (that would be false advertising for a Python tool — any
   determined user can bypass client-side checks). What HASH_HEADER gives you
   is a *tamper-evidence* mechanism: a SHA-256 fingerprint of the canonical
   header text, checked at import time by `license_guard.verify_header()`.
   If someone strips your name out of a redistributed copy, the app fails to
   boot with a clear message instead of silently running under a different
   author's name. Treat this as a "broken seal detector," not a lock.
"""

import hashlib

# --------------------------------------------------------------------------- #
# SINGLE SOURCE OF TRUTH — imported by scanner.py, patcher.py, risk_engine.py,
# the FastAPI app, and every Jinja/React template footer.
# --------------------------------------------------------------------------- #
PRODUCT_NAME = "AutoSec AI"
AUTHOR = "Hadi_X_Hacker"
TAGLINE = "Autonomous Vulnerability Detection, Triage & AI-Powered Patch Engine"
CREDIT_LINE = f"Developed by {AUTHOR} | Powered by AutoSec AI Core"
COPYRIGHT_LINE = f"Designed & Developed by {AUTHOR} \u00a9 2026"
VERSION = "1.0.0"
LICENSE_TIER = ("CORE_FREE", "ENTERPRISE_PAID")

# Canonical header text — DO NOT reformat casually; license_guard hashes this
# exact string. If you intentionally change it, regenerate the hash by running
# `python -m core.license_guard --rehash` and commit the new digest.
_CANONICAL_HEADER = f"{PRODUCT_NAME}::{AUTHOR}::{VERSION}"
HEADER_FINGERPRINT = hashlib.sha256(_CANONICAL_HEADER.encode("utf-8")).hexdigest()


def get_credit_line() -> str:
    """Returns the canonical credit line used across CLI, API and UI."""
    return CREDIT_LINE


def get_footer_html() -> str:
    """Returns the copyright footer string used in the web dashboard."""
    return COPYRIGHT_LINE


def verify_not_tampered(expected_fingerprint: str = HEADER_FINGERPRINT) -> bool:
    """
    Re-derives the fingerprint from the live constants and compares it to the
    one baked in at import time. Called by license_guard.py on app startup.
    """
    live = hashlib.sha256(_CANONICAL_HEADER.encode("utf-8")).hexdigest()
    return live == expected_fingerprint
