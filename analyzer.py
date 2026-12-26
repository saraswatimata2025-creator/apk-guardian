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
TITLE_KEYS = ("title", "name", "issue", "finding", "rule", "vulnerability", "check")
SEVERITY_KEYS = ("severity", "level", "risk", "rating")
DESCRIPTION_KEYS = (
    "description", "details", "summary", "message", "recommendation", "impact", "info"
)
LOCATION_KEYS = ("location", "file_path", "file", "path", "component")


def _text(value: Any, default: str = "") -> str:
    """Convert report values to bounded, readable text without leaking exceptions."""
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return str(value).strip()
    return str(value).strip()


def normalize_severity(value: Any) -> str:
    """Map common scanner labels to a stable severity vocabulary."""
    raw = _text(value, "Info").lower()
    return SEVERITY_ALIASES.get(raw, raw.title() if raw else "Info")


def extract_findings(report: Any, *, max_nodes: int = 200_000, max_depth: int = 80) -> list[dict[str, str]]:
    """Extract finding-like records from nested MobSF JSON structures.

    A record needs a non-empty title and either severity or descriptive text.
    Traversal is bounded to avoid pathological/deep JSON causing excessive work.
    """
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()
    stack: list[tuple[Any, str, int]] = [(report, "", 0)]
    visited = 0

    while stack and visited < max_nodes:
        node, path, depth = stack.pop()
        visited += 1
        if depth > max_depth:
            continue

        if isinstance(node, dict):
            lowered = {str(key).strip().lower(): key for key in node}
            title_key = next((lowered[key] for key in TITLE_KEYS if key in lowered), None)
            severity_key = next((lowered[key] for key in SEVERITY_KEYS if key in lowered), None)
            description_key = next((lowered[key] for key in DESCRIPTION_KEYS if key in lowered), None)

            if title_key is not None and (severity_key is not None or description_key is not None):
                title = _text(node.get(title_key))[:500]
                description = _text(
                    node.get(description_key), "No description provided."
                ) if description_key is not None else "No description provided."
                severity = normalize_severity(node.get(severity_key)) if severity_key is not None else "Info"
                location_key = next((lowered[key] for key in LOCATION_KEYS if key in lowered), None)
                location = _text(node.get(location_key)) if location_key is not None else (path or "Report")
                description = description[:5000]
                location = location[:1000]
                identity = (title, severity, description, location)
                if title and identity not in seen:
                    seen.add(identity)
                    findings.append({
                        "title": title,
                        "severity": severity,
                        "description": description,
                        "location": location,
                    })

            for key, value in reversed(list(node.items())):
                child_path = f"{path}.{key}" if path else str(key)
                stack.append((value, child_path, depth + 1))

        elif isinstance(node, list):
            for index in range(len(node) - 1, -1, -1):
                stack.append((node[index], f"{path}[{index}]", depth + 1))

    return findings


def severity_counts(findings: list[dict[str, str]]) -> dict[str, int]:
    """Return counts for known and unrecognized severities."""
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for item in findings:
        severity = normalize_severity(item.get("severity"))
        counts[severity] = counts.get(severity, 0) + 1
    return counts
