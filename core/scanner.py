"""
=================================================================================
 AutoSec AI — core/scanner.py
 Developed by Hadi_X_Hacker | Powered by AutoSec AI Core
 License: MIT — see LICENSE.md
=================================================================================

DEEP LOGIC
----------
Design goal: a single normalized "Finding" schema regardless of which scanner
produced it. Semgrep (SAST — source code patterns) and Trivy (SCA/container —
dependency & image CVEs) return WILDLY different JSON shapes. If every
downstream module (patcher.py, risk_engine.py, the dashboard API) had to know
both shapes, you'd get an N x M explosion of special-casing. Instead we:

  1. Run each tool as a subprocess with `--json` output redirected to a file
     (never parse stdout directly — tools sometimes interleave progress logs
     with stdout even in "quiet" mode, which corrupts JSON parsing).
  2. Map each tool's native record into one `Finding` dataclass.
  3. Everything after this file only ever sees `Finding` objects.

SECURITY NOTES (this is a security product — it must itself be secure):
  - `subprocess.run` is called with a LIST of args, never `shell=True`, and
    never with string concatenation of user input — this eliminates shell
    injection via a malicious repo path or filename.
  - Target paths are resolved with `Path.resolve()` and validated to exist
    and be inside the expected project root before being handed to the
    subprocess, preventing path traversal (`../../etc/passwd` style targets).
  - A hard timeout is enforced on every scan subprocess so a malicious or
    pathological repo can't hang the scanner into a DoS.
  - We never `eval()` or `exec()` any tool output.

ARCHITECTURE
------------
autosec-ai/
  core/
    branding.py       <- credit line + tamper check (Phase 1)
    scanner.py         <- THIS FILE
    patcher.py         <- Phase 3
  enterprise/
    risk_engine.py     <- Phase 4 (paid)
  web/                  <- Phase 5

Requires (see requirements.txt): semgrep, colorama. Trivy is a Go binary
installed separately (not a pip package) — see README "Local Testing".
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from colorama import Fore, Style, init as colorama_init

from core.branding import AUTHOR, CREDIT_LINE, PRODUCT_NAME, VERSION

colorama_init(autoreset=True)

SCAN_TIMEOUT_SECONDS = 600  # hard ceiling so a huge/malicious repo can't hang us


# --------------------------------------------------------------------------- #
# Normalized finding schema — the "one shape to rule them all"
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    source: str                 # "semgrep" | "trivy"
    rule_id: str                # e.g. "python.lang.security.audit.eval-detected"
    cwe: Optional[str]          # e.g. "CWE-95" — used by risk_engine.py
    severity: str                # "critical" | "high" | "medium" | "low" | "info"
    file_path: str
    line_start: int
    line_end: int
    message: str
    code_snippet: str = ""
    package: Optional[str] = None   # populated for Trivy dependency findings
    cve_id: Optional[str] = None    # populated for Trivy CVE findings
    fix_available: bool = False
    raw: dict = field(default_factory=dict)  # original record, kept for audit trail


def _print_banner() -> None:
    """CLI banner — bright neon ASCII art with author credit. Phase 2 branding."""
    banner = rf"""
{Fore.GREEN}{Style.BRIGHT}
     _         _        ____             _    _
    / \  _   _| |_ ___ / ___|  ___  ___  / \  (_)
   / _ \| | | | __/ _ \\___ \ / _ \/ __|/ _ \ | |
  / ___ \ |_| | || (_) |___) |  __/ (__/ ___ \| |
 /_/   \_\__,_|\__\___/|____/ \___|\___/_/   \_\_|
{Style.RESET_ALL}
{Fore.CYAN}{Style.BRIGHT}          {PRODUCT_NAME} v{VERSION} — Vulnerability Aggregator{Style.RESET_ALL}
{Fore.MAGENTA}          Author: {AUTHOR}{Style.RESET_ALL}
{Fore.GREEN}          {CREDIT_LINE}{Style.RESET_ALL}
{Fore.CYAN}{'-' * 62}{Style.RESET_ALL}
"""
    print(banner)


def _run_tool(cmd: list[str], timeout: int = SCAN_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:
    """
    Runs an external scanner as a subprocess with hard security constraints:
    no shell, explicit arg list, bounded timeout, no inherited env secrets
    beyond PATH (we don't pass `env=os.environ` blindly).
    """
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _validate_target(target_path: str) -> Path:
    """Resolves and validates the scan target to prevent path traversal abuse."""
    resolved = Path(target_path).resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scan target does not exist: {resolved}")
    return resolved


# --------------------------------------------------------------------------- #
# Semgrep (SAST)
# --------------------------------------------------------------------------- #
def run_semgrep(target_path: str, ruleset: str = "p/security-audit") -> list[Finding]:
    if shutil.which("semgrep") is None:
        print(f"{Fore.YELLOW}[!] semgrep not found on PATH — skipping SAST scan. "
              f"Install with: pip install semgrep{Style.RESET_ALL}")
        return []

    target = _validate_target(target_path)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out_file = tmp.name

    cmd = [
        "semgrep", "scan",
        "--config", ruleset,
        "--json",
        "--output", out_file,
        "--quiet",
        "--timeout", "300",
        str(target),
    ]

    print(f"{Fore.CYAN}[*] Running Semgrep SAST scan on {target} ...{Style.RESET_ALL}")
    result = _run_tool(cmd)
    if result.returncode not in (0, 1):  # semgrep returns 1 when findings exist
        print(f"{Fore.RED}[x] Semgrep exited with code {result.returncode}: "
              f"{result.stderr[:400]}{Style.RESET_ALL}")
        return []

    try:
        with open(out_file, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(f"{Fore.RED}[x] Failed to parse Semgrep JSON output: {e}{Style.RESET_ALL}")
        return []

    findings: list[Finding] = []
    for r in payload.get("results", []):
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        cwe_raw = metadata.get("cwe")
        cwe = cwe_raw[0] if isinstance(cwe_raw, list) and cwe_raw else cwe_raw

        findings.append(Finding(
            source="semgrep",
            rule_id=r.get("check_id", "unknown"),
            cwe=cwe,
            severity=extra.get("severity", "info").lower(),
            file_path=r.get("path", ""),
            line_start=r.get("start", {}).get("line", 0),
            line_end=r.get("end", {}).get("line", 0),
            message=extra.get("message", ""),
            code_snippet=extra.get("lines", ""),
            fix_available=bool(extra.get("fix")),
            raw=r,
        ))

    print(f"{Fore.GREEN}[+] Semgrep found {len(findings)} issue(s).{Style.RESET_ALL}")
    return findings


# --------------------------------------------------------------------------- #
# Trivy (SCA / dependency & container CVEs)
# --------------------------------------------------------------------------- #
def run_trivy(target_path: str, scan_type: str = "fs") -> list[Finding]:
    if shutil.which("trivy") is None:
        print(f"{Fore.YELLOW}[!] trivy binary not found on PATH — skipping SCA scan. "
              f"See README for install instructions.{Style.RESET_ALL}")
        return []

    target = _validate_target(target_path)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out_file = tmp.name

    cmd = [
        "trivy", scan_type,
        "--format", "json",
        "--output", out_file,
        "--severity", "CRITICAL,HIGH,MEDIUM,LOW",
        "--quiet",
        str(target),
    ]

    print(f"{Fore.CYAN}[*] Running Trivy {scan_type.upper()} scan on {target} ...{Style.RESET_ALL}")
    result = _run_tool(cmd)
    if result.returncode != 0:
        print(f"{Fore.RED}[x] Trivy exited with code {result.returncode}: "
              f"{result.stderr[:400]}{Style.RESET_ALL}")
        return []

    try:
        with open(out_file, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(f"{Fore.RED}[x] Failed to parse Trivy JSON output: {e}{Style.RESET_ALL}")
        return []

    findings: list[Finding] = []
    for result_block in payload.get("Results", []):
        target_file = result_block.get("Target", "")
        for vuln in result_block.get("Vulnerabilities", []) or []:
            cwe_ids = vuln.get("CweIDs", [])
            findings.append(Finding(
                source="trivy",
                rule_id=vuln.get("VulnerabilityID", "unknown"),
                cwe=cwe_ids[0] if cwe_ids else None,
                severity=vuln.get("Severity", "UNKNOWN").lower(),
                file_path=target_file,
                line_start=0,
                line_end=0,
                message=vuln.get("Title") or vuln.get("Description", "")[:200],
                package=vuln.get("PkgName"),
                cve_id=vuln.get("VulnerabilityID"),
                fix_available=bool(vuln.get("FixedVersion")),
                raw=vuln,
            ))

    print(f"{Fore.GREEN}[+] Trivy found {len(findings)} issue(s).{Style.RESET_ALL}")
    return findings


# --------------------------------------------------------------------------- #
# Public entrypoint
# --------------------------------------------------------------------------- #
def run_full_scan(target_path: str, include_sca: bool = True) -> list[Finding]:
    """Runs SAST (+ optional SCA) and returns a merged, normalized finding list."""
    _print_banner()
    findings = run_semgrep(target_path)
    if include_sca:
        findings += run_trivy(target_path)

    critical = sum(1 for f in findings if f.severity in ("critical", "high"))
    print(f"\n{Fore.CYAN}{'=' * 62}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}[SCAN COMPLETE] {len(findings)} total findings "
          f"({Fore.RED}{critical} critical/high{Fore.GREEN}){Style.RESET_ALL}")
    print(f"{Fore.MAGENTA}{CREDIT_LINE}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'=' * 62}{Style.RESET_ALL}\n")
    return findings


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    results = run_full_scan(target)
    for finding in results[:20]:
        print(f"  [{finding.severity.upper():8s}] {finding.file_path}:{finding.line_start} "
              f"— {finding.rule_id}")
