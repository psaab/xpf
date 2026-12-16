#!/usr/bin/env python3

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "lib"))
from load_subject import load_subject  # noqa: E402


MODULE_PATH = Path(__file__).with_name("policy_scheduler_validate.py")
policy_validate = load_subject("policy_scheduler_validate", MODULE_PATH)


RULE_ID = "trust->untrust/scheduled-allow"
FALLTHROUGH_ID = "trust->untrust/allow-all"


def _status(
    packets: int,
    bytes_: int | None = None,
    fallthrough_packets: int | None = None,
    extra_counters: list[dict] | None = None,
) -> dict:
    if bytes_ is None:
        bytes_ = packets * 64
    counters = [{"rule_id": RULE_ID, "packets": packets, "bytes": bytes_}]
    if fallthrough_packets is not None:
        counters.append(
            {
                "rule_id": FALLTHROUGH_ID,
                "packets": fallthrough_packets,
                "bytes": fallthrough_packets * 64,
            }
        )
    if extra_counters:
        counters.extend(extra_counters)
    return {
        "ok": True,
        "status": {
            "config_snapshot_protocol_version": 2,
            "enabled": True,
            "forwarding_armed": True,
            "dataplane_mode": "userspace_strict",
            "capabilities": {"forwarding_supported": True},
            "entry_programs": {"4": "xdp_userspace_prog"},
            "policy_rule_counters": counters,
        },
    }


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


def _ping_stats(transmitted: int, received: int, loss: str = "0%") -> str:
    return (
        "PING 172.16.80.200 (172.16.80.200) 56(84) bytes of data.\n"
        "--- 172.16.80.200 ping statistics ---\n"
        f"{transmitted} packets transmitted, {received} received, "
        f"{loss} packet loss, time 2035ms\n"
    )


def _write_artifacts(
    root: Path,
    *,
    active_packets: int = 3,
    rebuild_packets: int = 3,
    inactive_packets: int = 3,
    failover_packets: int = 4,
    rebuild_fallthrough_packets: int | None = 3,
    inactive_fallthrough_packets: int | None = 4,
    rebuild_extra_counters: list[dict] | None = None,
    inactive_extra_counters: list[dict] | None = None,
    inactive_traffic: str | None = None,
    missing_text: str = 'policy "scheduled-allow" references undefined scheduler "missing"',
) -> None:
    _write_json(root / "active-status.json", _status(active_packets))
    _write_json(
        root / "rebuild-status.json",
        _status(
            rebuild_packets,
            fallthrough_packets=rebuild_fallthrough_packets,
            extra_counters=rebuild_extra_counters,
        ),
    )
    _write_json(
        root / "inactive-status.json",
        _status(
            inactive_packets,
            fallthrough_packets=inactive_fallthrough_packets,
            extra_counters=inactive_extra_counters,
        ),
    )
    _write_json(root / "failover-status.json", _status(failover_packets))
    (root / "inactive-traffic.stdout").write_text(
        _ping_stats(3, 3) if inactive_traffic is None else inactive_traffic,
        encoding="utf-8",
    )
    (root / "missing-scheduler-commit.txt").write_text(
        missing_text + "\n", encoding="utf-8"
    )


class PolicySchedulerValidateTests(unittest.TestCase):
    def test_passes_full_userspace_scheduler_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)

            summary = policy_validate.validate_artifacts(root, rule_id=RULE_ID)

            self.assertEqual(summary["verdict"], "PASS")
            self.assertEqual(summary["active"]["packets"], 3)
            self.assertEqual(summary["inactive"]["packets"], 3)
            self.assertEqual(summary["failover"]["packets"], 4)
            self.assertEqual(summary["inactive_traffic"]["transmitted"], 3)
            self.assertEqual(summary["inactive_traffic"]["outcome"], "allowed")

    def test_fails_when_inactive_scheduler_allows_counter_increment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root, rebuild_packets=3, inactive_packets=4)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "counter changed while scheduler was inactive",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_allowed_inactive_traffic_has_no_counter_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=3,
                inactive_fallthrough_packets=3,
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "fall-through policy counters did not advance",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_policy_counter_rule_id_is_duplicated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            duplicate = _status(3)
            duplicate["status"]["policy_rule_counters"].append(
                {"rule_id": RULE_ID, "packets": 3, "bytes": 192}
            )
            _write_json(root / "inactive-status.json", duplicate)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "duplicate policy_rule_counters entry",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_inactive_traffic_witness_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            (root / "inactive-traffic.stdout").unlink()

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                r"missing artifact: .*inactive-traffic\.stdout",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_inactive_window_has_zero_probe_traffic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root, inactive_traffic=_ping_stats(0, 0))

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "offered 0 packets",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_inactive_traffic_witness_is_ambiguous(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root, inactive_traffic=_ping_stats(3, 1, loss="66%"))

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "not decisive",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_inactive_traffic_witness_lacks_statistics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                inactive_traffic="PING 172.16.80.200: no summary was printed\n",
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "expected exactly one ping statistics block",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_accepts_full_deny_with_default_policy_counter_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                rebuild_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                ],
                inactive_extra_counters=[
                    {"rule_id": "default-policy", "packets": 13, "bytes": 832},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            summary = policy_validate.validate_artifacts(root, rule_id=RULE_ID)

            self.assertEqual(summary["verdict"], "PASS")
            self.assertEqual(summary["inactive_traffic"]["outcome"], "denied")
            self.assertEqual(summary["inactive_traffic"]["deny_counter_delta"], 3)

    def test_accepts_full_deny_with_unzoned_denied_counter_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                rebuild_extra_counters=[
                    {"rule_id": "unzoned-ingress-denied", "packets": 2, "bytes": 0},
                ],
                inactive_extra_counters=[
                    {"rule_id": "unzoned-ingress-denied", "packets": 5, "bytes": 0},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            summary = policy_validate.validate_artifacts(root, rule_id=RULE_ID)

            self.assertEqual(summary["verdict"], "PASS")
            self.assertEqual(summary["inactive_traffic"]["outcome"], "denied")
            self.assertEqual(summary["inactive_traffic"]["deny_counter_delta"], 3)

    def test_accepts_full_deny_with_explicit_deny_rule_id_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                rebuild_extra_counters=[
                    {"rule_id": "trust->untrust/deny-all", "packets": 1, "bytes": 64},
                ],
                inactive_extra_counters=[
                    {"rule_id": "trust->untrust/deny-all", "packets": 4, "bytes": 256},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            summary = policy_validate.validate_artifacts(
                root,
                rule_id=RULE_ID,
                deny_rule_ids=("trust->untrust/deny-all",),
            )

            self.assertEqual(summary["verdict"], "PASS")
            self.assertEqual(summary["inactive_traffic"]["outcome"], "denied")
            self.assertEqual(summary["inactive_traffic"]["deny_counter_delta"], 3)

    def test_fails_when_only_sibling_permit_rule_advances_on_denied_window(self) -> None:
        # Sibling allow-all advancing must NEVER certify a 100%-loss dead target
        # as a firewall deny when default-policy is flat and no explicit deny rule
        # was supplied (#20506).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=3,
                inactive_fallthrough_packets=6,
                rebuild_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                ],
                inactive_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "deny-side policy counters did not advance",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_deny_counter_missing_rebuild_baseline(self) -> None:
        # Stale default-policy present only in inactive-status.json without a
        # rebuild baseline must fail closed, never substitute 0 (#20506).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                rebuild_extra_counters=[],
                inactive_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "missing a rebuild baseline",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_deny_counter_vanishes_in_inactive(self) -> None:
        # A deny counter present at rebuild that disappears in inactive must
        # fail closed rather than silently skipping (#20506).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                rebuild_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                    {"rule_id": "unzoned-ingress-denied", "packets": 1, "bytes": 0},
                ],
                inactive_extra_counters=[
                    {"rule_id": "unzoned-ingress-denied", "packets": 4, "bytes": 0},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "vanished in inactive snapshot",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_min_thresholds_are_non_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            for kwargs in (
                {"min_inactive_packets": 0},
                {"min_active_packets": 0},
                {"min_failover_packet_delta": 0},
            ):
                with self.assertRaisesRegex(
                    policy_validate.ValidationFailure,
                    "must be >= 1",
                ):
                    policy_validate.validate_artifacts(root, rule_id=RULE_ID, **kwargs)

    def test_fails_when_denied_inactive_window_has_flat_counters(self) -> None:
        # #20506: 100% loss with flat counters is indistinguishable from a dead
        # target, broken route, or unreached firewall and must NEVER pass.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=3,
                inactive_fallthrough_packets=3,
                rebuild_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                    {"rule_id": "unzoned-ingress-denied", "packets": 0, "bytes": 0},
                    {"rule_id": "unzoned-egress-denied", "packets": 0, "bytes": 0},
                ],
                inactive_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                    {"rule_id": "unzoned-ingress-denied", "packets": 0, "bytes": 0},
                    {"rule_id": "unzoned-egress-denied", "packets": 0, "bytes": 0},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "deny-side policy counters did not advance",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_denied_inactive_window_has_no_deny_counters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "deny-side policy counters did not advance",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_deny_counter_goes_backward(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                rebuild_fallthrough_packets=None,
                inactive_fallthrough_packets=None,
                rebuild_extra_counters=[
                    {"rule_id": "default-policy", "packets": 10, "bytes": 640},
                    {"rule_id": "unzoned-ingress-denied", "packets": 0, "bytes": 0},
                ],
                inactive_extra_counters=[
                    {"rule_id": "default-policy", "packets": 8, "bytes": 512},
                    {"rule_id": "unzoned-ingress-denied", "packets": 5, "bytes": 0},
                ],
                inactive_traffic=_ping_stats(3, 0, loss="100%"),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "went backward",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_runtime_is_legacy_ebpf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            active = _status(3)
            active["status"]["dataplane_mode"] = "ebpf_only"
            _write_json(root / "active-status.json", active)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "dataplane_mode is ebpf_only",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_entry_programs_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            active = _status(3)
            del active["status"]["entry_programs"]
            _write_json(root / "active-status.json", active)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "entry_programs must be a non-empty object",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_entry_programs_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            active = _status(3)
            active["status"]["entry_programs"] = {}
            _write_json(root / "active-status.json", active)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "entry_programs must be a non-empty object",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_rebuild_resets_counter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root, active_packets=3, rebuild_packets=0, inactive_packets=0)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "policy counter went backward",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_missing_scheduler_commit_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(
                root,
                missing_text=(
                    'policy "scheduled-allow" references undefined scheduler "missing"\n'
                    "commit complete"
                ),
            )

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "looks like a successful commit",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_packet_counter_is_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            _write_json(root / "active-status.json", _status(True))

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "must be a non-negative integer, got True",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_byte_counter_is_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            rebuild = _status(3)
            rebuild["status"]["policy_rule_counters"][0]["bytes"] = "192"
            _write_json(root / "rebuild-status.json", rebuild)

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "must be a non-negative integer, got '192'",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)

    def test_fails_when_failover_bytes_regress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_artifacts(root)
            _write_json(root / "failover-status.json", _status(4, 100))

            with self.assertRaisesRegex(
                policy_validate.ValidationFailure,
                "failover: policy bytes went backward",
            ):
                policy_validate.validate_artifacts(root, rule_id=RULE_ID)


if __name__ == "__main__":
    unittest.main()
