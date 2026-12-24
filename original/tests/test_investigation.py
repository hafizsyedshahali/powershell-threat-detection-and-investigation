import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from investigate import (
    decode_command,
    normalize,
    event_key,
    correlate_processes,
    validate,
)


class InvestigationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.events = json.loads(
            (ROOT / "reports/normalized-events.json")
            .read_text(encoding="utf-8")
        )

    def test_valid_base64(self):
        text = "Write-Output 'SOC-Test'"
        encoded = base64.b64encode(
            text.encode("utf-16-le")
        ).decode()
        self.assertEqual(
            decode_command("-EncodedCommand " + encoded),
            text,
        )

    def test_invalid_base64(self):
        self.assertIsNone(
            decode_command("-EncodedCommand !!!")
        )

    def test_invalid_utf16(self):
        self.assertIsNone(
            decode_command("-EncodedCommand QQ==")
        )

    def test_normal_command(self):
        self.assertIsNone(decode_command("Get-Date"))

    def test_empty_command(self):
        self.assertIsNone(decode_command(""))

    def test_null_command(self):
        self.assertIsNone(decode_command(None))

    def test_case_insensitive_flag(self):
        self.assertEqual(
            decode_command("-ENCODEDCOMMAND QQAAAA=="),
            "A\x00",
        )

    def test_total_events(self):
        self.assertEqual(len(self.events), 13)

    def test_unique_event_keys(self):
        self.assertEqual(
            len({event_key(e) for e in self.events}),
            13,
        )

    def test_decoded_command_count(self):
        self.assertEqual(
            sum(e["decoded_command"] is not None
                for e in self.events),
            2,
        )

    def test_decoded_validation_marker(self):
        event = next(
            e for e in self.events
            if e["record_id"] == "243467"
        )
        self.assertEqual(
            event["decoded_command"],
            "Write-Output 'SOC-P03-VAL-20261224-200042-T04'",
        )

    def test_process_relationship_count(self):
        self.assertEqual(
            len(correlate_processes(self.events)), 2
        )

    def test_validation_process_relationship(self):
        pairs = {
            (r["parent_record"], r["child_record"])
            for r in correlate_processes(self.events)
        }
        self.assertIn(("243542", "243615"), pairs)

    def test_initial_process_relationship(self):
        pairs = {
            (r["parent_record"], r["child_record"])
            for r in correlate_processes(self.events)
        }
        self.assertIn(("242205", "242278"), pairs)

    def test_empty_process_relationships(self):
        self.assertEqual(correlate_processes([]), [])

    def test_all_validation_checks(self):
        checks = validate(self.events)
        self.assertEqual(len(checks), 6)
        self.assertTrue(all(checks.values()))

    def test_missing_os_detection(self):
        events = [
            e for e in self.events
            if e["rule_id"] != "100200"
        ]
        self.assertFalse(
            validate(events)["T01_os_discovery"]
        )

    def test_missing_encoded_detection(self):
        events = [
            e for e in self.events
            if e["record_id"] != "243467"
        ]
        self.assertFalse(
            validate(events)["T04_encoded_regression"]
        )

    def test_unexpected_custom_detection(self):
        unexpected = dict(next(
            e for e in self.events
            if e["rule_id"] == "100200"
        ))
        unexpected["record_id"] = "2444"
        checks = validate(self.events + [unexpected])
        self.assertFalse(checks["T03_negative_control"])
        self.assertFalse(checks["custom_alert_scope"])

    def test_malformed_alert(self):
        with self.assertRaises(KeyError):
            normalize({}, "test")

    def test_mitre_coverage(self):
        techniques = {
            t for e in self.events for t in e["mitre"]
        }
        self.assertEqual(techniques, {
            "T1059.001", "T1059.003",
            "T1082", "T1057",
        })


if __name__ == "__main__":
    unittest.main()
