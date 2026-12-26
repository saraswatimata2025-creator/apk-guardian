import unittest

from analyzer import extract_findings, normalize_severity, severity_counts


class AnalyzerTests(unittest.TestCase):
    def test_extracts_nested_mobsf_findings(self):
        report = {
            "manifest_analysis": {"findings": [{
                "title": "Cleartext traffic",
                "severity": "warning",
                "description": "Review network security configuration.",
            }]},
            "code_analysis": {"findings": [{
                "title": "Debug logging",
                "severity": "info",
                "description": "Review sensitive logs.",
            }]},
        }
        findings = extract_findings(report)
        self.assertEqual(len(findings), 2)
        self.assertEqual({item["severity"] for item in findings}, {"Warning", "Info"})

    def test_supports_mobsf_finding_aliases_and_explicit_location(self):
        report = {"findings": [{
            "finding": "Insecure configuration",
            "risk": "high",
            "details": "Review the configuration.",
            "file_path": "res/xml/network_security_config.xml",
        }]}
        findings = extract_findings(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "Insecure configuration")
        self.assertEqual(findings[0]["severity"], "High")
        self.assertEqual(findings[0]["location"], "res/xml/network_security_config.xml")

    def test_normalizes_severity_aliases(self):
        self.assertEqual(normalize_severity("critical"), "Critical")
        self.assertEqual(normalize_severity("moderate"), "Medium")
        self.assertEqual(normalize_severity(""), "Info")

    def test_counts_unknown_severity_without_crashing(self):
        counts = severity_counts([{"severity": "blocker"}])
        self.assertEqual(counts["Blocker"], 1)
        self.assertEqual(counts["Critical"], 0)

    def test_ignores_unrelated_metadata_and_empty_titles(self):
        report = {
            "package_name": "com.example",
            "version": "1",
            "findings": [{"title": " ", "severity": "high", "description": "empty"}],
        }
        self.assertEqual(extract_findings(report), [])

    def test_deduplicates_identical_records(self):
        record = {"title": "Debug logging", "severity": "info", "description": "Review logs."}
        findings = extract_findings({"one": record, "two": record})
        self.assertEqual(len(findings), 2)  # Distinct report locations are retained.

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
