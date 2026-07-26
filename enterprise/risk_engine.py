"""
=================================================================================
 AutoSec AI ENTERPRISE — enterprise/risk_engine.py
 Developed by Hadi_X_Hacker | Powered by AutoSec AI Core
 License: Proprietary — ENTERPRISE TIER, paid module. See LICENSE.md
=================================================================================

DEEP LOGIC (Business + Methodology)
------------------------------------
FAIR (Factor Analysis of Information Risk) expresses risk as:

    Risk (annualized $) = Loss Event Frequency (LEF) x Loss Magnitude (LM)

Where:
    LEF = Threat Event Frequency (TEF) x Vulnerability (Vuln %)
    LM  = Primary Loss + Secondary Loss (fines, churn, remediation, legal)

This module is intentionally NOT presented as a certified actuarial FAIR
calculation — it is a *defensible estimation heuristic* built on FAIR's
structure, using industry-published reference rates as inputs. That
distinction matters commercially: selling it as "the precise financial
impact" would be misleading; selling it as "a FAIR-methodology-based
estimate to prioritize remediation and justify security spend to the board"
is honest, useful, and exactly what buyers actually want (a defensible
number for a Jira ticket / board slide, not a legal guarantee).

WHERE THE NUMBERS COME FROM (make these configurable — do not hardcode
as gospel in a real product; ship them as an editable YAML/JSON config so
Enterprise customers can plug in their own actuarial data or cyber-insurance
loss tables):
  - Base breach cost benchmarks: industry breach-cost reports (e.g. IBM
    Cost of a Data Breach) publish average per-record and average total
    breach costs, broken down by data type and region.
  - Regulatory exposure: GDPR (up to 4% global annual turnover or €20M,
    whichever is greater, for the most severe infringements), PCI-DSS
    (contractual fines from card networks, typically $5,000–$100,000/month
    while non-compliant, plus forensic audit costs), SOC 2 (indirect —
    loss of enterprise deals / customer churn rather than a statutory fine).
  - CWE -> compliance-relevance mapping: e.g. CWE-89 (SQL Injection) and
    CWE-798 (Hardcoded Credentials) are classic drivers of PII exposure ->
    GDPR relevance; CWE-311/CWE-327 (weak/missing crypto) is a PCI-DSS
    encryption-requirement driver.

This file ships DEFENSIBLE DEFAULT reference constants below, clearly
labeled as illustrative/configurable — a real deployment MUST let the
customer override them (see `RiskConfig`).

ARCHITECTURE
------------
Finding (+ CWE) -> classify_compliance_exposure() -> estimate_fair_risk()
-> FinancialRiskReport (per finding) -> aggregate_portfolio_risk() (per repo/org)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from core.branding import CREDIT_LINE
from core.scanner import Finding


# --------------------------------------------------------------------------- #
# Configurable reference data — ILLUSTRATIVE DEFAULTS.
# Enterprise customers should override via RiskConfig with their own
# cyber-insurance loss tables / actuarial data for a jurisdiction-accurate
# number. Ship this as a loadable JSON/YAML in production, not hardcoded.
# --------------------------------------------------------------------------- #
@dataclass
class RiskConfig:
    # Threat Event Frequency: estimated attempts/year against this class of
    # weakness for an internet-facing app of typical size (illustrative).
    threat_event_frequency_per_year: float = 12.0

    # Vulnerability %: probability an attempt against this weakness succeeds,
    # by severity band (illustrative — tune per your threat model).
    vuln_probability_by_severity: dict = field(default_factory=lambda: {
        "critical": 0.65,
        "high": 0.40,
        "medium": 0.15,
        "low": 0.04,
        "info": 0.01,
    })

    # Average primary loss (incident response, remediation, downtime) by
    # severity band, in USD (illustrative — align to your org's breach-cost
    # benchmark data in production).
    primary_loss_usd_by_severity: dict = field(default_factory=lambda: {
        "critical": 250_000,
        "high": 90_000,
        "medium": 25_000,
        "low": 5_000,
        "info": 500,
    })

    # Secondary loss multipliers by compliance framework triggered — applied
    # on top of primary loss to model fines/legal/churn (illustrative).
    secondary_loss_multiplier: dict = field(default_factory=lambda: {
        "GDPR": 3.0,     # statutory fines can dwarf remediation cost
        "PCI-DSS": 1.6,  # card-network fines + forced re-audit
        "SOC2": 1.2,     # deal loss / customer churn, less direct than fines
        "NONE": 1.0,
    })


# CWE -> most relevant compliance framework (extend this table freely).
CWE_COMPLIANCE_MAP: dict[str, str] = {
    "CWE-89": "GDPR",     # SQL Injection -> PII exposure
    "CWE-79": "GDPR",     # XSS -> session/PII theft
    "CWE-798": "PCI-DSS", # Hardcoded credentials -> cardholder data access
    "CWE-321": "PCI-DSS", # Hardcoded crypto key
    "CWE-327": "PCI-DSS", # Broken/weak crypto -> PCI encryption requirements
    "CWE-311": "PCI-DSS", # Missing encryption of sensitive data
    "CWE-284": "SOC2",    # Improper access control -> availability/security trust criteria
    "CWE-287": "SOC2",    # Improper authentication
    "CWE-522": "GDPR",    # Insufficiently protected credentials
}


@dataclass
class FinancialRiskReport:
    rule_id: str
    cwe: Optional[str]
    severity: str
    compliance_framework: str
    threat_event_frequency: float
    vulnerability_probability: float
    loss_event_frequency: float
    primary_loss_usd: float
    secondary_loss_multiplier: float
    estimated_annualized_risk_usd: float
    methodology_note: str


def classify_compliance_exposure(cwe: Optional[str]) -> str:
    """Maps a CWE ID to its most relevant compliance framework, or NONE."""
    if not cwe:
        return "NONE"
    return CWE_COMPLIANCE_MAP.get(cwe.upper(), "NONE")


def estimate_fair_risk(finding: Finding, config: Optional[RiskConfig] = None) -> FinancialRiskReport:
    """
    Core FAIR-structured calculation:
        LEF = TEF x Vuln%
        LM  = PrimaryLoss x SecondaryLossMultiplier(framework)
        AnnualizedRisk = LEF x LM
    """
    cfg = config or RiskConfig()
    severity = finding.severity if finding.severity in cfg.vuln_probability_by_severity else "info"

    framework = classify_compliance_exposure(finding.cwe)

    tef = cfg.threat_event_frequency_per_year
    vuln_prob = cfg.vuln_probability_by_severity[severity]
    lef = tef * vuln_prob

    primary_loss = cfg.primary_loss_usd_by_severity[severity]
    secondary_multiplier = cfg.secondary_loss_multiplier.get(framework, 1.0)
    loss_magnitude = primary_loss * secondary_multiplier

    annualized_risk = lef * loss_magnitude

    return FinancialRiskReport(
        rule_id=finding.rule_id,
        cwe=finding.cwe,
        severity=severity,
        compliance_framework=framework,
        threat_event_frequency=tef,
        vulnerability_probability=vuln_prob,
        loss_event_frequency=round(lef, 3),
        primary_loss_usd=primary_loss,
        secondary_loss_multiplier=secondary_multiplier,
        estimated_annualized_risk_usd=round(annualized_risk, 2),
        methodology_note=(
            "FAIR-structured estimate (LEF x LM) using illustrative reference "
            "rates. Override RiskConfig with your own actuarial / cyber-"
            "insurance loss data for a jurisdiction-accurate figure. Not a "
            "certified actuarial valuation."
        ),
    )


def aggregate_portfolio_risk(
    findings: list[Finding], config: Optional[RiskConfig] = None
) -> dict:
    """
    Rolls up per-finding risk into a portfolio-level number for the
    Enterprise dashboard's headline "Estimated Financial Risk in USD" card.
    """
    cfg = config or RiskConfig()
    reports = [estimate_fair_risk(f, cfg) for f in findings]

    total = round(sum(r.estimated_annualized_risk_usd for r in reports), 2)
    by_framework: dict[str, float] = {}
    for r in reports:
        by_framework[r.compliance_framework] = round(
            by_framework.get(r.compliance_framework, 0.0) + r.estimated_annualized_risk_usd, 2
        )

    return {
        "total_estimated_annualized_risk_usd": total,
        "risk_by_compliance_framework": by_framework,
        "finding_count": len(reports),
        "per_finding_reports": reports,
        "credit": CREDIT_LINE,
    }


if __name__ == "__main__":
    # Smoke-test with synthetic findings (no live scan required).
    demo_findings = [
        Finding(source="semgrep", rule_id="python.sql-injection", cwe="CWE-89",
                severity="critical", file_path="app/db.py", line_start=42,
                line_end=44, message="SQL built via string concat"),
        Finding(source="trivy", rule_id="CVE-2023-1234", cwe="CWE-327",
                severity="high", file_path="requirements.txt", line_start=0,
                line_end=0, message="Weak crypto in dependency", package="oldcrypto"),
    ]
    report = aggregate_portfolio_risk(demo_findings)
    print(f"Total Estimated Annualized Risk: ${report['total_estimated_annualized_risk_usd']:,.2f}")
    print(f"By framework: {report['risk_by_compliance_framework']}")
    print(report["credit"])
