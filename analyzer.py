"""Bounded parser for common MobSF Android JSON report sections."""
from __future__ import annotations

from typing import Any

SEVERITY_ORDER = ("Critical", "High", "Warning", "Medium", "Low", "Info", "Secure")
SEVERITY_ALIASES = {
    "critical": "Critical", "crit": "Critical",
    "high": "High", "danger": "High",
    "warning": "Warning", "warn": "Warning",
    "medium": "Medium", "moderate": "Medium",
    "low": "Low",
    "info": "Info", "informational": "Info", "notice": "Info",
    "secure": "Secure", "good": "Secure",
}
TITLE_KEYS = ("title", "name", "issue", "finding", "rule", "vulnerability", "check")
SEVERITY_KEYS = ("severity", "level", "risk", "rating")
DESCRIPTION_KEYS = ("description", "details", "summary", "message", "recommendation", "impact", "info")
LOCATION_KEYS = ("location", "file_path", "file", "path", "component")


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, (dict, list, tuple)):
        return str(value).strip()
    return str(value).strip()


def normalize_severity(value: Any) -> str:
    raw = _text(value, "Info").lower()
    return SEVERITY_ALIASES.get(raw, raw.title() if raw else "Info")


def _make_finding(title: Any, severity: Any, description: Any, location: Any = "Report") -> dict[str, str] | None:
    title_text = _text(title)[:500]
    if not title_text:
        return None
    return {
        "title": title_text,
        "severity": normalize_severity(severity),
        "description": _text(description, "No description provided.")[:5000],
        "location": _text(location, "Report")[:1000],
    }


def _mobsf_section_findings(report: dict[str, Any]) -> list[dict[str, str]]:
    """Read MobSF's section-specific structures before generic nested records."""
    result: list[dict[str, str]] = []

    manifest = report.get("manifest_analysis")
    if isinstance(manifest, list):
        manifest_items = manifest
    elif isinstance(manifest, dict):
        manifest_items = manifest.get("manifest_findings", manifest.get("manifest_anal", manifest.get("findings", [])))
    else:
        manifest_items = []
    if isinstance(manifest_items, list):
        for item in manifest_items:
            if isinstance(item, dict):
                finding = _make_finding(
                    item.get("title") or item.get("name"),
                    item.get("severity", "Info"),
                    item.get("description") or item.get("details"),
                    item.get("file") or item.get("location") or "Android Manifest",
                )
                if finding:
                    result.append(finding)

    code = report.get("code_analysis")
    if isinstance(code, dict):
        code_findings = code.get("findings", code)
        if isinstance(code_findings, dict):
            for rule, details in code_findings.items():
                if rule == "summary" or not isinstance(details, dict):
                    continue
                metadata = details.get("metadata", details)
                if not isinstance(metadata, dict):
                    continue
                files = details.get("files") or {}
                location = ", ".join(str(path) for path in files) if isinstance(files, dict) else "Code analysis"
                finding = _make_finding(
                    metadata.get("description") or str(rule),
                    metadata.get("severity", "Info"),
                    metadata.get("description") or metadata.get("message"),
                    location or "Code analysis",
                )
                if finding:
                    result.append(finding)

    network = report.get("network_security")
    if isinstance(network, dict):
        network_findings = network.get("network_findings", [])
        if isinstance(network_findings, list):
            for item in network_findings:
                if not isinstance(item, dict):
                    continue
                scopes = item.get("scope", [])
                location = ", ".join(str(scope) for scope in scopes) if isinstance(scopes, list) else _text(scopes)
                description = item.get("description", "")
                finding = _make_finding(
                    item.get("title") or (description[:120] if description else "Network security finding"),
                    item.get("severity", "Info"),
                    description,
                    location or "Network security",
                )
                if finding:
                    result.append(finding)

    certificate = report.get("certificate_analysis")
    if isinstance(certificate, dict):
        cert_findings = certificate.get("certificate_findings", [])
        if isinstance(cert_findings, list):
            for item in cert_findings:
                if isinstance(item, (list, tuple)) and len(item) >= 3:
                    severity, description, title = item[0], item[1], item[2]
                elif isinstance(item, dict):
                    severity = item.get("severity", "Info")
                    description = item.get("description", "")
                    title = item.get("title") or item.get("name")
                else:
                    continue
                finding = _make_finding(title, severity, description, "Certificate analysis")
                if finding:
                    result.append(finding)

    return result


def extract_findings(report: Any, *, max_nodes: int = 200_000, max_depth: int = 80) -> list[dict[str, str]]:
    """Extract findings from MobSF sections and generic nested JSON, within traversal limits."""
    if not isinstance(report, (dict, list)):
        return []
    findings = _mobsf_section_findings(report) if isinstance(report, dict) else []
    seen = {
        (item["title"], item["severity"], item["description"], item["location"])
        for item in findings
    }

    # A bounded depth-first walk. Only a limited number of children are queued,
    # so a very wide JSON object cannot create an unbounded pending-node stack.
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
                finding = _make_finding(
                    node.get(title_key),
                    node.get(severity_key) if severity_key is not None else "Info",
                    node.get(description_key) if description_key is not None else "No description provided.",
                    node.get(next((lowered[key] for key in LOCATION_KEYS if key in lowered), None))
                    if any(key in lowered for key in LOCATION_KEYS) else (path or "Report"),
                )
                if finding:
                    identity = tuple(finding[key] for key in ("title", "severity", "description", "location"))
                    if identity not in seen:
                        seen.add(identity)
                        findings.append(finding)

            children = [
                (key, value) for key, value in node.items()
                if not (path == "" and key in {
                    "manifest_analysis", "code_analysis", "network_security", "certificate_analysis"
                })
            ]
            remaining = max_nodes - visited - len(stack)
            for key, value in reversed(children[:max(0, remaining)]):
                child_path = f"{path}.{key}" if path else str(key)
                stack.append((value, child_path, depth + 1))

        elif isinstance(node, list):
            remaining = max_nodes - visited - len(stack)
            for index in range(min(len(node), max(0, remaining)) - 1, -1, -1):
                stack.append((node[index], f"{path}[{index}]", depth + 1))

    return findings


def severity_counts(findings: list[dict[str, str]]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for item in findings:
        severity = normalize_severity(item.get("severity"))
        counts[severity] = counts.get(severity, 0) + 1
    return counts
