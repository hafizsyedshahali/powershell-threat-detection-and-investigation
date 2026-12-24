import unittest
from dataclasses import replace
from datetime import timedelta

from psinvestigator.correlation import assemble_scripts, link_processes, link_script_blocks, reconcile
from psinvestigator.events import load_alerts
from tests.fixtures.synthetic import encode, guid, lines, process, script


def alerts(*raw):
    loaded, issues = load_alerts(lines(*raw), "test", "synthetic")
    assert not issues, issues  # noqa: S101
    return loaded


def events(*raw):
    return [a.event for a in alerts(*raw)]


class AncestryTests(unittest.TestCase):
    def statuses(self, *raw):
        return [link.status for link in link_processes(events(*raw))]

    def child(self, **changes):
        return process(**{"record": 2, "number": 2, "parent": 1, "pid": 200, "ppid": 100, "second": 5, **changes})

    def test_parent_and_child(self):
        self.assertEqual(self.statuses(process(), self.child()), ["parent_not_observed", "linked"])

    def test_guid_case_does_not_matter(self):
        upper = self.child(parentProcessGuid=guid(1).upper())
        self.assertEqual(self.statuses(process(), upper)[1], "linked")

    def test_agents_are_isolated(self):
        self.assertEqual(self.statuses(process(), self.child(agent="002"))[1], "parent_not_observed")

    def test_matching_pid_alone_never_links(self):
        self.assertEqual(self.statuses(process(), self.child(parent=42))[1], "parent_not_observed")

    def test_missing_parent_guid(self):
        raw = self.child()
        del raw["data"]["win"]["eventdata"]["parentProcessGuid"]
        self.assertEqual(self.statuses(process(), raw)[1], "parent_unknown")

    def test_contradictions_are_not_linked(self):
        self.assertEqual(self.statuses(process(), self.child(ppid=101))[1], "conflicting")
        self.assertEqual(self.statuses(process(second=9), self.child())[1], "conflicting")


class ScriptBlockTests(unittest.TestCase):
    def link(self, *raw, **options):
        (result,) = link_script_blocks(events(*raw), **options)
        return result.status, result.process.record_id if result.process else None

    def test_content_agrees(self):
        plain = process(commandLine="powershell.exe -Command Get-Date")
        encoded = process(commandLine=f"powershell.exe -enc {encode('Get-Date')}")
        for raw in (plain, encoded):
            self.assertEqual(self.link(raw, script(record=5)), ("corroborated", "1"))

    def test_content_unknown(self):
        self.assertEqual(self.link(process(), script(record=5)), ("pid_and_time_only", "1"))

    def test_reused_pid_takes_the_latest_earlier_process(self):
        reused = [process(record=n, number=n, second=n) for n in (1, 3, 9)]
        self.assertEqual(self.link(*reused, script(record=5, second=5)), ("pid_and_time_only", "3"))

    def test_unresolved(self):
        for raw in (process(pid=1), process(agent="002"), process(second=30)):
            self.assertEqual(self.link(raw, script(record=5)), ("unresolved", None))

    def test_window(self):
        pair = (process(), script(record=5, second=30))
        self.assertEqual(self.link(*pair, window=timedelta(seconds=10)), ("unresolved", None))

    def test_without_pid_only_a_unique_text_match_counts(self):
        first, second, block = events(
            process(commandLine="powershell.exe -Command Get-Date"),
            process(record=2, number=2, commandLine="powershell.exe -Command Get-Date"),
            script(record=5),
        )
        block = replace(block, process_id=None)
        self.assertEqual([x.status for x in link_script_blocks([first, block])], ["content_only"])
        self.assertEqual([x.status for x in link_script_blocks([first, second, block])], ["ambiguous"])


class FragmentTests(unittest.TestCase):
    def test_parts_in_any_order(self):
        parts = events(*[script(record=n, text=t, part=n, total=3) for n, t in ((3, "C"), (1, "A"), (2, "B"))])
        (result,) = assemble_scripts(parts)
        self.assertEqual((result.text, result.complete), ("ABC", True))

    def test_gap_is_marked(self):
        parts = events(*[script(record=n, text=str(n), part=n, total=3) for n in (1, 3)])
        (result,) = assemble_scripts(parts)
        self.assertEqual((result.received, result.complete), ((1, 3), False))

    def test_contradicting_parts_are_incomplete(self):
        for second in (script(record=2, text="B"), script(record=2, text="A", total=2)):
            self.assertFalse(assemble_scripts(events(script(text="A"), second))[0].complete)

    def test_agents_are_isolated(self):
        self.assertEqual(len(assemble_scripts(events(script(), script(agent="002")))), 2)


class ReconciliationTests(unittest.TestCase):
    def test_all_statuses(self):
        found = alerts(process(record=1), process(record=2), process(record=4))
        local = [replace(a.event, agent_id=None) for a in found[:2]]
        local[1] = replace(local[1], command_line="other", hashes="x")
        local.append(replace(local[0], record_id="3"))
        result = {(r.local or r.alert.event).record_id: r for r in reconcile(local, found)}
        self.assertEqual(
            {k: r.status for k, r in result.items()},
            {"1": "matched", "2": "mismatched", "3": "no_alert", "4": "alert_only"},
        )
        self.assertEqual(result["2"].differences, ("command line", "file hash"))

    def test_time_difference_is_reported(self):
        (alert,) = alerts(process())
        late = replace(alert.event, event_time=alert.event.event_time + timedelta(hours=5))
        self.assertEqual(reconcile([late], [alert])[0].differences, ("event time",))
