"""Detection files, offline audit results, privacy and the unmodified original tests."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from shutil import copytree

from psinvestigator.sanitize import find_leaks

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "detections/wazuh"
AUDIT = json.loads((ROOT / "reports/offline-rule-audit.json").read_text(encoding="utf-8"))


def patterns(folder):
    """Positive Script Block or command line pattern of every rule."""
    found = {}
    for path in sorted((RULES / folder).glob("*.xml")):
        for rule in ET.parse(path).iter("rule"):  # noqa: S314 - files of this repository
            for field in rule.iter("field"):
                if field.get("type") == "pcre2" and field.get("negate") != "yes":
                    found[rule.get("id")] = re.compile(field.text)
    return found


class DetectionTests(unittest.TestCase):
    """Checks the patterns with Python's re module. This is not the Wazuh engine."""

    def test_deployed_patterns(self):
        rules = patterns("historical")
        self.assertEqual(set(rules), {"100200", "100201"})
        self.assertTrue(rules["100200"].search("x; get-ciminstance Win32_OperatingSystem | y"))
        self.assertTrue(rules["100201"].search("Get-CimInstance -ClassName Win32_Process"))
        for text in ("Get-Date", "gcim Win32_Process", "Get-CimInstance Win32_ProcessStartup"):
            self.assertFalse(any(rule.search(text) for rule in rules.values()), text)

    def test_proposed_patterns(self):
        rules = patterns("proposed")
        self.assertEqual(set(rules), {"100200", "100201", "100202", "100203", "100210"})
        for text in (
            "gcim Win32_Process",
            "\\tgwmi 'Win32_Process'",
            "Get-CimInstance -Query 'select * from Win32_Process'",
        ):
            self.assertTrue(rules["100201"].search(text), text)
        for text in ("Get-Date", "gcim Win32_ProcessStartup", "gcim Foo | Out-File Win32_Process"):
            self.assertFalse(rules["100201"].search(text), text)
        self.assertTrue(rules["100210"].search("powershell.exe -enc VwByAA=="))
        self.assertFalse(rules["100210"].search("powershell.exe -ExecutionPolicy Bypass"))

    def test_rule_ids_are_in_the_custom_range(self):
        for folder in ("historical", "proposed"):
            self.assertTrue(all(100000 <= int(rule) <= 120000 for rule in patterns(folder)))


class OfflineAuditTests(unittest.TestCase):
    """The documentation quotes these results of the offline engine run."""

    def test_replay_equals_live(self):
        replay = AUDIT["live_alert_replay"]
        self.assertEqual(len(replay), 13)
        self.assertTrue(all(row["deployed_v1"] == row["observed_live"] for row in replay))

    def test_regression_and_proposed_fix(self):
        row = AUDIT["sibling_rules_combined_with_cim_query"]["91844"]
        self.assertEqual(row["stock"], {"rule": 91844, "level": 12})
        self.assertEqual(row["deployed_v1"], {"rule": 100200, "level": 4})
        self.assertEqual(row["proposed_v2"], row["stock"])
        self.assertEqual(AUDIT["random_scripts"]["proposed_v2"]["existing_alerts_replaced"], 0)


class PrivacyTests(unittest.TestCase):
    def test_no_private_identifiers(self):
        skip = {".git", "build", "dist", "__pycache__", ".venv", ".ruff_cache", ".mypy_cache"}
        suffixes = {".md", ".json", ".csv", ".txt", ".xml", ".py", ".toml", ".yml", ".svg"}
        for path in ROOT.rglob("*"):
            if path.suffix in suffixes and not skip & set(path.relative_to(ROOT).parts):
                leaks = find_leaks(path.read_text(encoding="utf-8"))
                self.assertEqual(leaks, [], path)


class OriginalToolTests(unittest.TestCase):
    """The lab scripts, byte for byte, run on a temporary copy."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.copy = Path(holder.name) / "original"
        copytree(ROOT / "original", self.copy)
        copytree(ROOT / "evidence/sanitized/wazuh", self.copy / "evidence")

    def python(self, *arguments):
        command = [sys.executable, "-B", "-X", "utf8", *arguments]
        return subprocess.run(command, cwd=self.copy, capture_output=True, text=True, encoding="utf-8", timeout=60)

    def test_original_21_tests(self):
        result = self.python("-m", "unittest", "discover", "-s", "tests")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ran 21 tests", result.stderr)

    def test_original_pipeline_reproduces_its_reports(self):
        for name in ("investigate.py", "generate_report.py"):
            result = self.python(f"scripts/{name}")
            self.assertEqual(result.returncode, 0, result.stderr)
        for path in (ROOT / "original/reports").iterdir():
            new = (self.copy / "reports" / path.name).read_text(encoding="utf-8")
            self.assertEqual(new, path.read_text(encoding="utf-8"), path.name)
