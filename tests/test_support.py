"""Manifest checks, integrity, sanitizer, report and command line."""

import contextlib
import csv
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from psinvestigator import cli
from psinvestigator.errors import InvestigationError
from psinvestigator.events import load_alerts
from psinvestigator.integrity import verify
from psinvestigator.manifest import evaluate, load_manifest
from psinvestigator.report import cell, code_block, inert
from psinvestigator.sanitize import find_leaks, sanitize
from tests.fixtures.synthetic import encode, lines, script

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "config/validation-manifest.json"
EVIDENCE = ROOT / "evidence/sanitized"


def run(*arguments):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in arguments])
    return code, out.getvalue(), err.getvalue()


class TemporaryDirectory(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name).resolve()


class CheckTests(unittest.TestCase):
    base = {"id": "X", "title": "x", "dataset": "test", "event_id": "4104", "record_id": "1"}

    def check(self, alerts, local, **fields):
        return evaluate([{**self.base, **fields}], alerts, local)[0].passed

    def setUp(self):
        self.alerts, _ = load_alerts(lines(script()), "test", "synthetic")
        self.local = [a.event for a in self.alerts]

    def test_expected_alert(self):
        want = {"type": "expect_alert", "rule_id": "100200", "level": 4, "technique": "T1082"}
        self.assertTrue(self.check(self.alerts, [], **want))
        for change in ({"rule_id": "1"}, {"level": 5}, {"technique": "T1"}, {"dataset": "other"}, {"event_id": "1"}):
            self.assertFalse(self.check(self.alerts, [], **{**want, **change}), change)

    def test_negative_control_needs_the_endpoint_record(self):
        want = {"type": "expect_no_alert", "rule_ids": ["100200"]}
        self.assertTrue(self.check([], self.local, **want))
        self.assertFalse(self.check([], [], **want))
        self.assertFalse(self.check(self.alerts, self.local, **want))

    def test_rule_scope(self):
        want = {"type": "only_records", "rule_ids": ["100200"]}
        self.assertTrue(self.check(self.alerts, [], record_ids=["1"], **want))
        self.assertFalse(self.check(self.alerts, [], record_ids=["1", "2"], **want))


class ManifestTests(TemporaryDirectory):
    def test_invalid_manifests(self):
        good = json.loads(MANIFEST.read_text(encoding="utf-8"))
        first = good["checks"][0]
        changes = [
            {"schema_version": 2},
            {"windows_utc_offset": "PKT"},
            {"datasets": good["datasets"] * 2},
            {"checks": [{**first, "type": "guess"}]},
            {"checks": [{**first, "dataset": "none"}]},
            {"checks": [{k: v for k, v in first.items() if k != "level"}]},
        ]
        path = self.dir / "m.json"
        for change in changes:
            path.write_text(json.dumps({**good, **change}), encoding="utf-8")
            with self.subTest(change=list(change)), self.assertRaises(InvestigationError):
                load_manifest(path)


class IntegrityTests(TemporaryDirectory):
    def test_statuses_in_both_formats(self):
        (self.dir / "a").write_bytes(b"data")
        (self.dir / "b").write_bytes(b"changed")
        good = hashlib.sha256(b"data").hexdigest()
        text = self.dir / "sums.txt"
        text.write_text(f"{good}  a\n{good}  b\n{good}  c\n", encoding="utf-8")
        self.assertEqual([r.status for r in verify(text, self.dir)], ["ok", "hash_mismatch", "missing"])
        table = self.dir / "sums.csv"
        table.write_text(
            f'\ufeff"FileName","SHA256","SizeBytes"\n"a","{good.upper()}","4"\n"b","{good}","4"\n', "utf-8"
        )
        self.assertEqual([r.status for r in verify(table, self.dir)], ["ok", "size_mismatch"])
        self.assertEqual(run("verify", text)[0], 1)

    def test_unusable_manifests(self):
        path = self.dir / "sums.txt"
        for text in ("", "nonsense\n", "0" * 64 + "  ../outside\n"):
            path.write_text(text, encoding="utf-8")
            with self.subTest(text=text[:10]), self.assertRaises(InvestigationError):
                verify(path, self.dir)


class SanitizerTests(unittest.TestCase):
    def test_replacement(self):
        mapping = {"host-a": "lab-1", "host-a.example": "lab-2", "lab-1": "never-again"}
        self.assertEqual(sanitize("HOST-A host-a.example Host-a", mapping), "LAB-1 lab-2 lab-1")
        with self.assertRaises(ValueError):
            sanitize("x", {"": "y"})
        with self.assertRaises(ValueError):
            sanitize("x", {"A": "1", "a": "2"})

    def test_leaks_are_found(self):
        samples = {
            "email address": "someone" + "@" + "mail.example",
            "IPv4 address": ".".join(["10", "1", "2", "3"]),
            "account SID": "S-1-5-21" + "-1-2-3-1001",
            "home directory": "C:\\Users\\" + "someone",
            "credential assignment": "pass" + "word=hunter22",
        }
        for kind, text in samples.items():
            with self.subTest(kind=kind):
                self.assertEqual([k for k, _ in find_leaks(f"x {text} y")], [kind])

    def test_placeholders_and_versions_are_allowed(self):
        self.assertEqual(find_leaks("192.0.2.10 10.0.26100.9549 C:\\Users\\" + "Public v1.0"), [])


class ReportTests(TemporaryDirectory):
    def test_text_cannot_break_out_of_the_report(self):
        self.assertEqual(cell("a|b\n<i>"), "a\\|b \\<i\\>")
        self.assertEqual(inert("a\x1b[0m\u202eb"), "a\\u001b[0m\\u202eb")
        self.assertEqual(code_block("```\nx")[0], "````text")

    def test_end_to_end_and_deterministic(self):
        for name in ("one", "two"):
            code, out, _ = run(
                "investigate", "--evidence-dir", EVIDENCE, "--manifest", MANIFEST, "--output-dir", self.dir / name
            )
            self.assertEqual(code, 0, out)
        for path in (self.dir / "one").iterdir():
            self.assertEqual(path.read_bytes(), (self.dir / "two" / path.name).read_bytes())
            self.assertEqual(path.read_bytes(), (ROOT / "reports" / path.name).read_bytes(), "reports/ is stale")

    def test_published_results(self):
        data = json.loads((ROOT / "reports/investigation.json").read_text(encoding="utf-8"))
        total = data["summary"]
        self.assertEqual(total["alerts_by_dataset"], {"initial": 5, "validation": 8})
        self.assertEqual(total["alerts_by_event_id"], {"1": 11, "4104": 2})
        self.assertEqual(total["alerts_by_rule"], {"92004": 2, "92027": 7, "92057": 2, "100200": 1, "100201": 1})
        self.assertEqual(total["reconciliation"], {"matched": 13, "no_alert": 7})
        self.assertEqual((total["decoded_commands"], total["process_links"]), (2, 2))
        self.assertEqual(total["techniques"], ["T1057", "T1059.001", "T1059.003", "T1082"])
        with (ROOT / "reports/reconciliation.csv").open(encoding="utf-8", newline="") as handle:
            self.assertEqual(len(list(csv.DictReader(handle))), 20)

    def test_altered_evidence_fails(self):
        for path in EVIDENCE.rglob("*.*"):
            target = self.dir / "e" / path.relative_to(EVIDENCE)
            target.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes()
            if path.name == "live-validation-alerts.json":
                data = data.replace(b"Win32_Process ", b"Win32_Service ")
            target.write_bytes(data)
        code, out, _ = run(
            "investigate", "--evidence-dir", self.dir / "e", "--manifest", MANIFEST, "--output-dir", self.dir / "o"
        )
        self.assertEqual(code, 1)
        self.assertIn("'mismatched': 2", out)


class CommandLineTests(TemporaryDirectory):
    def test_output_inside_evidence_is_refused(self):
        code, _, err = run(
            "investigate", "--evidence-dir", self.dir, "--manifest", MANIFEST, "--output-dir", self.dir / "x"
        )
        self.assertEqual((code, list(self.dir.iterdir())), (2, []))
        self.assertIn("outside the evidence directory", err)

    def test_missing_evidence(self):
        code, _, err = run(
            "investigate", "--evidence-dir", self.dir / "none", "--manifest", MANIFEST, "--output-dir", self.dir / "x"
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_decode(self):
        self.assertEqual(run("decode", f"powershell -enc {encode('Get-Date')}")[:2], (0, "Get-Date\n"))
        self.assertEqual(run("decode", "powershell")[:2], (1, "absent\n"))
