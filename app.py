import json
import html
import streamlit as st

st.set_page_config(
page_title="APK Guardian",
layout="wide"
)

st.title("APK Guardian")
st.subheader("Android APK Security Report Analyzer")

st.write(
"Upload a MobSF JSON report to understand "
"Android application security findings."
)

st.warning(
"This tool analyzes existing reports. "
"It does not guarantee that an APK is secure."
)

def find_findings(data, path=""):
findings = []

if isinstance(data, dict):
    keys = {str(k).lower(): k for k in data}

    title_key = next(
        (keys[k] for k in ("title", "name", "issue", "finding") if k in keys),
        None
    )

    severity_key = next(
        (keys[k] for k in ("severity", "level", "risk") if k in keys),
        None
    )

    description_key = next(
        (keys[k] for k in ("description", "details", "summary", "message") if k in keys),
        None
    )

    if title_key and (severity_key or description_key):
        findings.append({
            "title": str(data[title_key]),
            "severity": str(
                data.get(severity_key, "Info")
                if severity_key else "Info"
            ),
            "description": str(
                data.get(description_key, "No description available.")
                if description_key else "No description available."
            ),
            "location": path or "Report"
        })

    for key, value in data.items():
        findings.extend(
            find_findings(
                value,
                f"{path}.{key}" if path else str(key)
            )
        )

elif isinstance(data, list):
    for index, item in enumerate(data):
        findings.extend(
            find_findings(item, f"{path}[{index}]")
        )

return findings

uploaded_file = st.file_uploader(
"Upload MobSF JSON Report",
type=["json"]
)

if uploaded_file:
try:
report = json.load(uploaded_file)
findings = find_findings(report)

    if findings:
        st.success(
            f"Found {len(findings)} recognized findings."
        )

        for item in findings:
            with st.expander(
                f'{item["severity"].upper()} - {item["title"]}'
            ):
                st.write(item["description"])
                st.caption(
                    f'Location: {item["location"]}'
                )

        rows = ""

        for item in findings:
            rows += (
                "<tr>"
                f"<td>{html.escape(item['severity'])}</td>"
                f"<td>{html.escape(item['title'])}</td>"
                f"<td>{html.escape(item['description'])}</td>"
                "</tr>"
            )

        html_report = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>APK Guardian Report</title>
        </head>
        <body>
            <h1>APK Guardian Security Report</h1>
            <table border="1" cellpadding="8">
                <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Description</th>
                </tr>
                {rows}
            </table>
        </body>
        </html>
        """

        st.download_button(
            "Download HTML Report",
            data=html_report,
            file_name="apk-guardian-report.html",
            mime="text/html"
        )

    else:
        st.info(
            "No recognized findings found. "
            "This does not mean the APK is secure."
        )

    with st.expander("View Original JSON"):
        st.json(report)

except json.JSONDecodeError:
    st.error("Invalid JSON file. Please upload a valid MobSF report.")

except Exception as error:
    st.error(f"An unexpected error occurred: {error}")

else:
st.info(
"Upload a MobSF JSON report to get started."
)
