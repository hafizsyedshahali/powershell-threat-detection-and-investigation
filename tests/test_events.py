import csv
import io
import json
import unittest
from datetime import datetime, timedelta, timezone

from psinvestigator.events import (
    alert_from_json,
    deduplicate,
    load_alerts,
    load_windows,
    normalize_guid,
    parse_offset,
    parse_utc,
    unescape,
)
from tests.fixtures.synthetic import lines, process, script

ZONE = timezone(timedelta(hours=5))


def load(*alerts):
    return load_alerts(lines(*alerts), "test", "synthetic")


def rows(*records):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerows([("TimeCreated", "Id", "RecordId", "Message"), *records])
    return io.StringIO(buffer.getvalue())


BLOCK = "Creating Scriptblock text (1 of 1):\n{}\n\nScriptBlock ID: aaaaaaaa-0000-0000-0000-000000000001\nPath: "
TIME = "1/1/2030 5:00:00 AM"


class AlertParsingTests(unittest.TestCase):
    def test_valid_alerts(self):
        alerts, issues = load(process(record=1), script(record=2))
        self.assertEqual([a.event.record_id for a in alerts], ["1", "2"])
        self.assertEqual(issues, [])

    def test_malformed_lines_are_reported_with_their_line_number(self):
        source = ["{broken\n", "\n", *lines(process()), "[]\n", "null\n"]
        alerts, issues = load_alerts(source, "test", "synthetic")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            [(i.kind, i.location) for i in issues],
            [("malformed_json", 1), ("invalid_record", 4), ("invalid_record", 5)],
        )

    def test_missing_required_fields(self):
        paths = ["timestamp", "rule.id", "rule.level", "agent.id", "data.win.system.eventRecordID"]
        paths += ["data.win.system.systemTime", "data.win.eventdata", "data.win.eventdata.processGuid"]
        for path in paths:
            with self.subTest(path=path):
                raw = process()
                target = raw
                *parents, last = path.split(".")
                for part in parents:
                    target = target[part]
                del target[last]
                with self.assertRaisesRegex(ValueError, last):
                    alert_from_json(raw, "test", "synthetic", 1)

    def test_wrong_types(self):
        for change in ({"level": "4"}, {"level": True}, {"mitre": {"id": "T1082"}}, {"mitre": []}):
            with self.subTest(change=change):
                raw = process()
                raw["rule"].update(change)
                _, issues = load(raw)
                self.assertEqual(issues[0].kind, "invalid_record")

    def test_unsupported_event(self):
        raw = process()
        raw["data"]["win"]["system"]["eventID"] = "3"
        self.assertIn("unsupported event 3", load(raw)[1][0].detail)

    def test_unescape_removes_one_level(self):
        self.assertEqual(unescape('\\"C:\\\\a\\\\new.exe\\" x '), '"C:\\a\\new.exe" x')


class NormalizationTests(unittest.TestCase):
    def test_timestamps_become_utc(self):
        expected = datetime(2030, 1, 1, tzinfo=timezone.utc)
        for value in ("2030-01-01T00:00:00.0000000Z", "2030-01-01T05:00:00.000+0500", "2029-12-31T19:00:00-05:00"):
            self.assertEqual(parse_utc(value), expected)

    def test_timestamp_without_offset_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "no UTC offset"):
            parse_utc("2030-01-01T00:00:00")

    def test_offsets(self):
        self.assertEqual(parse_offset("-03:30").utcoffset(None), -timedelta(hours=3, minutes=30))
        with self.assertRaises(ValueError):
            parse_offset("5")

    def test_guid_case_and_braces(self):
        value = "{ABCDEF01-0000-0000-0000-00000000000A}"
        self.assertEqual(normalize_guid(value), normalize_guid(value.lower().strip("{}")))
        self.assertIsNone(normalize_guid("{00000000-0000-0000-0000-000000000000}".replace("0", "")))
        with self.assertRaises(ValueError):
            normalize_guid("not-a-guid")


class DuplicateTests(unittest.TestCase):
    def dedupe(self, *alerts):
        return deduplicate(load(*alerts)[0])

    def test_exact_duplicate_is_dropped(self):
        result = self.dedupe(process(), process())
        self.assertEqual((len(result.alerts), result.duplicates, result.issues), (1, 1, []))

    def test_same_record_with_other_content_is_a_conflict(self):
        result = self.dedupe(process(), process(commandLine="powershell.exe -other"))
        self.assertEqual(len(result.alerts), 1)
        self.assertEqual([(i.kind, i.severity) for i in result.issues], [("conflicting_identity", "error")])

    def test_two_rules_on_one_event_are_both_kept(self):
        self.assertEqual(len(self.dedupe(process(), process(rule="92057")).alerts), 2)

    def test_same_record_on_another_agent_or_channel_is_a_different_event(self):
        result = self.dedupe(process(), process(agent="002"), script(record=1))
        self.assertEqual((len(result.alerts), result.issues), (3, []))

    def test_order_does_not_depend_on_input_order(self):
        items = [process(record=n, number=n, second=n) for n in (3, 1, 2)]
        self.assertEqual([a.event.record_id for a in self.dedupe(*items).alerts], ["1", "2", "3"])


class WindowsExportTests(unittest.TestCase):
    def test_script_block_with_blank_lines(self):
        events, issues = load_windows(rows((TIME, "4104", "1", BLOCK.format("a\n\nb"))), ZONE, "test", "synthetic")
        self.assertEqual(issues, [])
        self.assertEqual(events[0].script_block_text, "a\n\nb")
        self.assertEqual(events[0].event_time, datetime(2030, 1, 1, tzinfo=timezone.utc))

    def test_bad_rows_are_reported(self):
        table = rows(
            (TIME, "4104", "1", "nonsense"), ("yesterday", "4104", "2", "x"), (TIME, "1", "3", "Process Create:")
        )
        events, issues = load_windows(table, ZONE, "test", "synthetic")
        self.assertEqual((events, [i.location for i in issues]), ([], [1, 2, 3]))

    def test_repeated_and_conflicting_rows(self):
        table = rows(*[(TIME, "4104", "1", BLOCK.format(text)) for text in ("a", "a", "b")])
        _, issues = load_windows(table, ZONE, "test", "synthetic")
        self.assertEqual([i.kind for i in issues], ["duplicate_record", "conflicting_identity"])

    def test_json_numbers_are_not_accepted_as_strings(self):
        raw = json.loads(json.dumps(process()))
        raw["data"]["win"]["system"]["eventRecordID"] = 1
        self.assertEqual(load(raw)[1][0].kind, "invalid_record")
