"""Shallot 的單元測試。執行方式：python -m unittest discover -s tests"""

import copy
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from consensus import Snapshot, parse_snapshot  # noqa: E402
from embeds import batch_embeds, embed_to_text, event_embed, status_embed  # noqa: E402
from events import (  # noqa: E402
    CRITICAL,
    INFO,
    RECOVERY,
    WARNING,
    Event,
    Thresholds,
    diff_snapshots,
    find_issues,
    update_issues,
)
from relays import diff_relay, watch_record  # noqa: E402
from state import State, load_state, save_state  # noqa: E402


FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "consensus-head.html")
# 範例頁面的 consensus 發布於 2026-03-19 05:00 UTC
NOW = datetime(2026, 3, 19, 5, 30, tzinfo=timezone.utc)


def load_fixture() -> Snapshot:
    with open(FIXTURE, encoding="utf-8", errors="replace") as file:
        return parse_snapshot(file.read())


class ParseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot = load_fixture()

    def test_valid_after(self) -> None:
        self.assertEqual(self.snapshot.valid_after, "2026-03-19 05:00:00")

    def test_known_flags(self) -> None:
        self.assertEqual(len(self.snapshot.known_flags), 10)
        self.assertIn("BadExit", self.snapshot.known_flags["moria1"])
        self.assertNotIn("BadExit", self.snapshot.known_flags["dizum"])
        self.assertIn("NoEdConsensus", self.snapshot.known_flags["consensus"])

    def test_signatures(self) -> None:
        self.assertEqual(len(self.snapshot.signatures), 9)
        self.assertEqual(self.snapshot.signatures["moria1"], "")
        self.assertIn("Missing Signature", self.snapshot.signatures["tor26"])

    def test_bwauth(self) -> None:
        self.assertEqual(self.snapshot.bwauth["moria1"], 9600)
        self.assertIsNone(self.snapshot.bwauth["longclaw"])

    def test_other_sections(self) -> None:
        self.assertEqual(self.snapshot.relays_running["consensus"], 9497)
        self.assertEqual(self.snapshot.key_expiry["dizum"], "2026-04-07 13:52:45")
        self.assertEqual(self.snapshot.clock_skew["moria1"], -0.78)
        self.assertEqual(self.snapshot.authority_versions["tor26"], "0.4.8.22")
        self.assertEqual(self.snapshot.consensus_method, "35")
        self.assertEqual(self.snapshot.server_versions[0], "0.4.8.21")
        self.assertEqual(self.snapshot.params["cc_alg"], "2")
        self.assertEqual(self.snapshot.fallback_dirs["Running"], 179)

    def test_missing_known_flags_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            parse_snapshot("<html><body>maintenance</body></html>")

    def test_round_trip(self) -> None:
        restored = Snapshot.from_dict(self.snapshot.to_dict())
        self.assertEqual(restored, self.snapshot)


class IssueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = load_fixture()
        self.thresholds = Thresholds()

    def keys(self, now: datetime = NOW) -> dict:
        return {issue.key: issue for issue in find_issues(self.snapshot, now, self.thresholds)}

    def test_fixture_issues(self) -> None:
        self.assertEqual(
            set(self.keys()),
            {"signature:tor26", "bwauth:longclaw", "bwauth:faravahar"},
        )

    def test_stale_consensus(self) -> None:
        self.assertEqual(self.keys(NOW + timedelta(hours=2))["freshness"].severity, WARNING)
        self.assertEqual(self.keys(NOW + timedelta(hours=3))["freshness"].severity, CRITICAL)

    def test_signature_quorum(self) -> None:
        for authority in ("moria1", "dizum", "gabelmoo"):
            self.snapshot.signatures[authority] = "Missing Signature!"
        self.assertEqual(self.keys()["signature:quorum"].severity, CRITICAL)

    def test_missing_vote(self) -> None:
        del self.snapshot.known_flags["bastet"]
        self.assertIn("vote:bastet", self.keys())

    def test_bwauth_quorum(self) -> None:
        for authority in ("moria1", "tor26", "gabelmoo"):
            self.snapshot.bwauth[authority] = None
        self.assertEqual(self.keys()["bwauth:quorum"].severity, CRITICAL)

    def test_key_expiry_levels(self) -> None:
        # dizum 的金鑰在 2026-04-07 13:52:45 到期
        self.assertNotIn("key:dizum", self.keys())
        in_ten_days = self.keys(datetime(2026, 3, 28, 14, 0, tzinfo=timezone.utc))["key:dizum"]
        in_two_days = self.keys(datetime(2026, 4, 5, 14, 0, tzinfo=timezone.utc))["key:dizum"]
        expired = self.keys(datetime(2026, 4, 8, tzinfo=timezone.utc))["key:dizum"]
        self.assertEqual(in_ten_days.severity, WARNING)
        self.assertEqual(in_two_days.severity, CRITICAL)
        self.assertLess(in_ten_days.level, in_two_days.level)
        self.assertLess(in_two_days.level, expired.level)

    def test_clock_skew(self) -> None:
        self.snapshot.clock_skew["bastet"] = -12.5
        self.assertIn("clock:bastet", self.keys())

    def test_notified_once_then_recovery(self) -> None:
        active: dict = {}
        issues = find_issues(self.snapshot, NOW, self.thresholds)
        first = update_issues(active, issues, NOW)
        second = update_issues(active, issues, NOW + timedelta(minutes=10))
        self.assertEqual(len(first), 3)
        self.assertEqual(second, [])

        self.snapshot.signatures["tor26"] = ""
        later = NOW + timedelta(hours=1)
        recovered = update_issues(active, find_issues(self.snapshot, later, self.thresholds), later)
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].severity, RECOVERY)
        self.assertIn("tor26", recovered[0].title)
        self.assertIn("1 小時", recovered[0].description)
        self.assertNotIn("signature:tor26", active)

    def test_escalation_notifies_again(self) -> None:
        active: dict = {}
        delayed = NOW + timedelta(hours=2)
        stale = NOW + timedelta(hours=3)
        self.snapshot.signatures["tor26"] = ""
        self.snapshot.bwauth = {}
        first = update_issues(active, find_issues(self.snapshot, delayed, self.thresholds), delayed)
        second = update_issues(active, find_issues(self.snapshot, stale, self.thresholds), stale)
        self.assertEqual([event.severity for event in first], [WARNING])
        self.assertEqual([event.severity for event in second], [CRITICAL])
        self.assertEqual(active["freshness"]["since"], delayed.isoformat())


class DiffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.old = load_fixture()
        self.new = copy.deepcopy(self.old)
        self.thresholds = Thresholds()

    def diff(self) -> list:
        return diff_snapshots(self.old, self.new, self.thresholds)

    def test_no_change(self) -> None:
        self.assertEqual(self.diff(), [])

    def test_flag_changes_are_grouped(self) -> None:
        for authority in ("dizum", "maatuska"):
            self.new.known_flags[authority].append("BadExit")
        self.new.known_flags["moria1"].remove("Sybil")
        events = self.diff()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].severity, INFO)
        fields = dict(events[0].fields)
        self.assertIn("dizum、maatuska", fields)
        self.assertIn("➕ `BadExit`", fields["dizum、maatuska"])
        self.assertIn("➖ `Sybil`", fields["moria1"])

    def test_consensus_flag_change_is_warning(self) -> None:
        self.new.known_flags["consensus"].append("NewFlag")
        self.assertEqual(self.diff()[0].severity, WARNING)

    def test_relay_count(self) -> None:
        self.new.relays_running["consensus"] = 9300
        self.assertEqual(self.diff(), [])
        self.new.relays_running["consensus"] = 8500
        events = self.diff()
        self.assertEqual(len(events), 1)
        self.assertIn("減少", events[0].title)
        self.assertIn("-10.5%", events[0].description)

    def test_versions_params_and_keys(self) -> None:
        self.new.server_versions = self.new.server_versions[1:] + ["0.4.9.6"]
        self.new.authority_versions["tor26"] = "0.4.9.5"
        self.new.consensus_method = "36"
        self.new.params["cc_alg"] = "3"
        self.new.params["new_param"] = "1"
        self.new.key_expiry["dizum"] = "2027-04-07 13:52:45"
        titles = [event.title for event in self.diff()]
        self.assertEqual(
            titles,
            [
                "建議的 Tor 版本變更",
                "Authority 的 Tor 版本變更",
                "Consensus method 變更",
                "Consensus 參數變更",
                "dizum 已更新簽署金鑰",
            ],
        )

    def test_empty_section_is_not_a_change(self) -> None:
        # 頁面某個區段解析不到時，不應該被當成大量變更
        self.new.params = {}
        self.new.server_versions = []
        self.new.client_versions = []
        self.assertEqual(self.diff(), [])


class RelayWatchTests(unittest.TestCase):
    FINGERPRINT = "A" * 40

    def relay(self, **overrides) -> dict:
        relay = {
            "nickname": "example",
            "fingerprint": self.FINGERPRINT,
            "running": True,
            "flags": ["Fast", "Guard", "Running", "Stable", "Valid"],
            "recommended_version": True,
            "version": "0.4.9.13",
        }
        relay.update(overrides)
        return relay

    def test_no_change(self) -> None:
        old = watch_record(self.relay())
        self.assertEqual(diff_relay(self.FINGERPRINT, old, self.relay()), [])

    def test_offline_and_back(self) -> None:
        online = watch_record(self.relay())
        offline_relay = self.relay(running=False, flags=["Valid"])
        down = diff_relay(self.FINGERPRINT, online, offline_relay)
        self.assertEqual([event.severity for event in down], [CRITICAL])

        up = diff_relay(self.FINGERPRINT, watch_record(offline_relay), self.relay())
        self.assertEqual([event.severity for event in up], [RECOVERY])

    def test_flag_loss(self) -> None:
        old = watch_record(self.relay())
        events = diff_relay(self.FINGERPRINT, old, self.relay(flags=["Fast", "Running", "Stable", "Valid"]))
        self.assertEqual([event.severity for event in events], [WARNING])
        self.assertIn("`Guard`", events[0].description)

    def test_disappeared_only_notifies_once(self) -> None:
        old = watch_record(self.relay())
        self.assertEqual(len(diff_relay(self.FINGERPRINT, old, None)), 1)
        old["found"] = False
        self.assertEqual(diff_relay(self.FINGERPRINT, old, None), [])


class EmbedTests(unittest.TestCase):
    def test_event_embed(self) -> None:
        snapshot = load_fixture()
        event = Event(
            category="flags",
            severity=WARNING,
            title="known-flags 變更",
            description="x" * 5000,
            fields=[("moria1", "y" * 2000)],
        )
        embed = event_embed(event, snapshot)
        self.assertEqual(len(embed.description), 4096)
        self.assertEqual(len(embed.fields[0].value), 1024)
        self.assertTrue(embed.url.endswith("#knownflags"))
        self.assertIn("2026-03-19 05:00 UTC", embed.footer.text)
        self.assertLessEqual(len(embed_to_text(embed)), 2000)

    def test_status_embed(self) -> None:
        snapshot = load_fixture()
        issues = find_issues(snapshot, NOW, Thresholds())
        embed = status_embed(snapshot, issues, last_check=NOW)
        fields = {embed_field.name: embed_field.value for embed_field in embed.fields}
        self.assertEqual(fields["簽章"], "8 / 9")
        self.assertEqual(fields["Running relay"], "9,497")
        self.assertEqual(fields["頻寬測量來源"], "5 / 7")
        self.assertIn("tor26 沒有簽署 consensus", fields["目前異常"])

    def test_batching(self) -> None:
        events = [
            Event(category="params", severity=INFO, title=f"事件 {index}", description="z" * 1500)
            for index in range(12)
        ]
        batches = batch_embeds([event_embed(event) for event in events])
        self.assertEqual(sum(len(batch) for batch in batches), 12)
        for batch in batches:
            self.assertLessEqual(len(batch), 10)
            self.assertLessEqual(sum(len(embed) for embed in batch), 6000)


class StateTests(unittest.TestCase):
    def test_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.json")
            state = State(
                snapshot=load_fixture(),
                etag='"abc"',
                issues={"signature:tor26": {"level": 1, "title": "t", "since": NOW.isoformat()}},
                watch={"A" * 40: {"nickname": "example", "running": True}},
                history=[{"time": NOW.isoformat(), "title": "t", "severity": INFO}],
                last_summary_date="2026-03-19",
            )
            save_state(path, state)
            self.assertEqual(load_state(path), state)

    def test_missing_or_corrupt_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.json")
            self.assertEqual(load_state(path), State())
            with open(path, "w", encoding="utf-8") as file:
                file.write("{not json")
            with self.assertLogs(level="ERROR"):
                self.assertEqual(load_state(path), State())


if __name__ == "__main__":
    unittest.main()
