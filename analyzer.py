"""Safe, offline parsing helpers for MobSF JSON reports."""
from __future__ import annotations

from typing import Any

SEVERITY_ORDER = ("Critical", "High", "Warning", "Medium", "Low", "Info")
SEVERITY_ALIASES = {
    "critical": "Critical", "crit": "Critical",
    "high": "High", "danger": "High",
    "warning": "Warning", "warn": "Warning",
    "medium": "Medium", "moderate": "Medium",
    "low": "Low",
    "info": "Info", "informational": "Info", "notice": "Info",
}


def normalize_severity(value: Any) -> str:
    """Map common scanner labels to a stable severity vocabulary."""
    raw = str(value or "Info").strip().lower()
    return SEVERITY_ALIASES.get(raw, raw.title() if raw else "Info")


def extract_findings(report: Any) -> list[dict[str, str]]:
    """Extract finding-like records without assuming one MobSF schema version.

    The parser is intentionally conservative: a record needs a title plus a
    description or explicit severity, which reduces false positives from
    ordinary metadata in a report.
    """
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()

    title_keys = ("title", "name", "issue", "finding", "rule")
    severity_keys = ("severity", "level", "risk", "stat")
    description_keys = ("description", "details", "summary", "message", "recommendation")

    def walk(node: Any, path: str = "") -> None:
        if isinstance(node, dict):
            lowered = {str(key).lower(): key for key in node}
            title_key = next((lowered[k] for k in title_keys if k in lowered), None)
            severity_key = next((lowered[k] for k in severity_keys if k in lowered), None)
            description_key = next((lowered[k] for k in description_keys if k in lowered), None)

            if title_key is not None and (severity_key is not None or description_key is not None):
                title = str(node.get(title_key, "")).strip()
                description = str(node.get(description_key, "No description provided.") if description_key else "No description provided.").strip()
                severity = normalize_severity(node.get(severity_key, "Info") if severity_key else "Info")
                location = path or "Report"
                key = (title, severity, description, location)
                if title and key not in seen:
                    seen.add(key)
                    findings.append({
                        "title": title[:500],
                        "severity": severity,
                        "description": description[:5000],
                        "location": location[:1000],
                    })

            for key, value in node.items():
                child_path = f"{path}.{key}" if path else str(key)
                walk(value, child_path)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, f"{path}[{index}]")

    walk(report)
    return findings


def severity_counts(findings: list[dict[str, str]]) -> dict[str, int]:
    """Return counts for each known severity, including zero values."""
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for item in findings:
        severity = normalize_severity(item.get("severity"))
        counts[severity] = counts.get(severity, 0) + 1
    return counts
