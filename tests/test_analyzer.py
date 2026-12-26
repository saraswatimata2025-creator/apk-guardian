import unittest

from analyzer import extract_findings, normalize_severity, severity_counts


class AnalyzerTests(unittest.TestCase):
    def test_extracts_generic_nested_findings(self):
        report = {"manifest_analysis": {"findings": [{
            "title": "Cleartext traffic", "severity": "warning",
            "description": "Review network security configuration.",
        }]}}
        findings = extract_findings(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Warning")

    def test_supports_manifest_findings_list(self):
        report = {"manifest_analysis": {"manifest_findings": [{
            "title": "Debuggable application", "severity": "high",
            "description": "Application is debuggable.",
        }]}}
        findings = extract_findings(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Debuggable application")
        self.assertEqual(findings[0]["location"], "Android Manifest")

    def test_supports_manifest_analysis_as_list(self):
        report = {"manifest_analysis": [{
            "title": "Exported component", "severity": "warning", "description": "Review exposure."
        }]}
        self.assertEqual(len(extract_findings(report)), 1)

    def test_supports_code_analysis_rule_metadata_and_files(self):
        report = {"code_analysis": {"findings": {
            "InsecureWebView": {
                "metadata": {"description": "Insecure WebView settings", "severity": "high"},
                "files": {"src/Main.java": [12, 13]},
            }
        }}}
        findings = extract_findings(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "High")
        self.assertIn("src/Main.java", findings[0]["location"])

    def test_supports_network_security_findings(self):
        report = {"network_security": {"network_findings": [{
            "scope": ["example.org"], "severity": "high", "description": "Cleartext traffic permitted"
        }]}}
        findings = extract_findings(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Cleartext traffic permitted")
        self.assertEqual(findings[0]["location"], "example.org")

    def test_supports_certificate_findings_as_tuples(self):
        report = {"certificate_analysis": {"certificate_findings": [
            ["high", "Certificate issue description", "Weak certificate configuration"]
        ]}}
        findings = extract_findings(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Weak certificate configuration")

    def test_normalizes_severity_aliases_and_secure_status(self):
        self.assertEqual(normalize_severity("critical"), "Critical")
        self.assertEqual(normalize_severity("moderate"), "Medium")
        self.assertEqual(normalize_severity("secure"), "Secure")
        self.assertEqual(normalize_severity(""), "Info")

    def test_counts_unknown_and_secure_severity(self):
        counts = severity_counts([{"severity": "blocker"}, {"severity": "secure"}])
        self.assertEqual(counts["Blocker"], 1)
        self.assertEqual(counts["Secure"], 1)

    def test_ignores_unrelated_metadata_and_empty_titles(self):
        report = {"package_name": "com.example", "version": "1",
                  "findings": [{"title": " ", "severity": "high", "description": "empty"}]}
        self.assertEqual(extract_findings(report), [])

    def test_preserves_distinct_locations_and_deduplicates_exact_records(self):
        record = {"title": "Debug logging", "severity": "info", "description": "Review logs."}
        findings = extract_findings({"one": record, "two": record})
        self.assertEqual(len(findings), 2)

    def test_bounds_depth_and_node_traversal(self):
        report = {"a": {"b": {"c": {"title": "Too deep", "severity": "high"}}}}
        self.assertEqual(extract_findings(report, max_depth=2), [])
        self.assertEqual(extract_findings({"items": [1, 2, 3]}, max_nodes=2), [])

    def test_accepts_list_root(self):
        findings = extract_findings([
            {"title": "Exported activity", "severity": "medium", "description": "Review exposure."}
        ])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Medium")


if __name__ == "__main__":
    unittest.main()
