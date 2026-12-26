"""APK Guardian — offline MobSF report viewer."""
from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone

import streamlit as st

from analyzer import SEVERITY_ORDER, extract_findings, severity_counts

MAX_UPLOAD_BYTES = 20 * 1024 * 1024

st.set_page_config(page_title="APK Guardian", page_icon="🛡️", layout="wide")
st.title("🛡️ APK Guardian")
st.caption("Android APK Security Report Analyzer · MobSF JSON")
st.info(
    "APK Guardian reads an existing MobSF JSON report. It does not execute, "
    "install, modify, or dynamically test an APK, and it cannot guarantee security."
)

uploaded = st.file_uploader(
    "Upload a MobSF JSON report",
    type=["json"],
    help="Maximum file size: 20 MB",
)

if uploaded is None:
    st.markdown("### Get started")
    st.write("Export a JSON report from MobSF, then upload it here for a clearer, filterable summary.")
    st.markdown(
        "- Findings grouped by severity\n"
        "- Search and severity filters\n"
        "- CSV and HTML exports\n"
        "- Processing stays in this Streamlit session"
    )
    st.stop()

if uploaded.size > MAX_UPLOAD_BYTES:
    st.error("This report is larger than the 20 MB upload limit.")
    st.stop()

try:
    report = json.loads(uploaded.getvalue().decode("utf-8-sig"))
except (UnicodeDecodeError, json.JSONDecodeError):
    st.error("The uploaded file is not valid UTF-8 JSON. Export the report again from MobSF and retry.")
    st.stop()

if not isinstance(report, (dict, list)):
    st.error("The JSON root must be an object or array.")
    st.stop()

findings = extract_findings(report)
counts = severity_counts(findings)

st.subheader("Scan overview")
metric_labels = ("Total findings", "Critical", "High", "Warning", "Medium", "Low", "Info", "Secure")
cols = st.columns(len(metric_labels))
for col, label in zip(cols, metric_labels):
    value = len(findings) if label == "Total findings" else counts.get(label, 0)
    col.metric(label, value)

if not findings:
    st.warning("No finding records were recognized in this JSON structure. This does not mean the APK is secure.")
else:
    st.subheader("Findings")
    filter_col, search_col = st.columns([1, 2])
    available_severities = list(SEVERITY_ORDER) + sorted(
        {item["severity"] for item in findings} - set(SEVERITY_ORDER)
    )
    selected = filter_col.multiselect(
        "Severity", options=available_severities, default=available_severities
    )
    query = search_col.text_input("Search findings", placeholder="Search title, description, or location")

    filtered = [
        item for item in findings
        if item["severity"] in selected
        and query.casefold() in " ".join(item.values()).casefold()
    ]
    st.caption(f"Showing {len(filtered)} of {len(findings)} recognized findings")

    for item in filtered:
        with st.expander(f'{item["severity"].upper()} · {item["title"]}'):
            st.write(item["description"])
            st.caption(f'Location: {item["location"]}')

    csv_buffer = io.StringIO()
    writer = csv.DictWriter(
        csv_buffer, fieldnames=["severity", "title", "description", "location"]
    )
    writer.writeheader()
    writer.writerows(filtered)
    st.download_button(
        "Download filtered findings (CSV)",
        data=csv_buffer.getvalue(),
        file_name="apk-guardian-findings.csv",
        mime="text/csv",
    )

    rows = "".join(
        "<tr>"
        f"<td>{html.escape(item['severity'])}</td>"
        f"<td>{html.escape(item['title'])}</td>"
        f"<td>{html.escape(item['description'])}</td>"
        f"<td>{html.escape(item['location'])}</td>"
        "</tr>"
        for item in filtered
    )
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    html_report = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>APK Guardian Report</title>
<style>body{{font:15px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#20242a}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ddd;padding:.65rem;text-align:left;vertical-align:top}}
th{{background:#f2f4f7}}td{{overflow-wrap:anywhere}}.note{{color:#555}}</style></head>
<body><h1>APK Guardian Security Report</h1><p class="note">Generated {html.escape(generated)} · {len(filtered)} findings shown</p>
<p class="note">This report summarizes recognized records from a MobSF JSON export; it is not a complete security assessment.</p>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Description</th><th>Location</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""
    st.download_button(
        "Download HTML report",
        data=html_report,
        file_name="apk-guardian-report.html",
        mime="text/html",
    )

with st.expander("View original JSON"):
    st.json(report)

st.divider()
st.caption(
    "Privacy: report parsing happens in the running app session. Do not upload "
    "reports containing secrets to an untrusted hosting service."
)
