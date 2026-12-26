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

    def test_normalizes_severity_aliases(self):
        self.assertEqual(normalize_severity("critical"), "Critical")
        self.assertEqual(normalize_severity("moderate"), "Medium")

    def test_counts_unknown_severity_without_crashing(self):
        counts = severity_counts([{"severity": "blocker"}])
        self.assertEqual(counts["Blocker"], 1)
        self.assertEqual(counts["Critical"], 0)

    def test_ignores_unrelated_metadata(self):
        self.assertEqual(extract_findings({"package_name": "com.example", "version": "1"}), [])


if __name__ == "__main__":
    unittest.main()
