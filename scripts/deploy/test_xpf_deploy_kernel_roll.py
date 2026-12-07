#!/usr/bin/env python3
"""Unit tests for kernel-roll reboot detection (#4905-A, #19398).

In the LANE-1 HA kernel roll, a node is DRAINED (ForceSecondary, both leases
released to the peer), then armed to reboot into a candidate kernel. The driver
polls until the node promotes the candidate; if the arm FAILED its preflight
(no reboot), the node stays drained-but-running and the `finally` must REJOIN
it (and preserve leases so KernelSelfRecovery stays armed if rejoin fails).

#4905-A: `_running_kernel` used to return "" on ANY transport failure (an
SSH/incus drop, control-socket contention) and the loop set `rebooted = True`
on that empty read, making a still-drained node look like a completed revert.

#19398: `_reboot_confirmed` still treated `running == version` as proof of a
reboot even when `cur_boot_id == pre_boot_id` (and `roll_one` did not check
`uname -r` before draining/arming). A node ALREADY running the candidate kernel
before `arm` (arm refused with exit 1, no reboot, `promoted=none`,
`armed=none`, same `boot_id`) therefore forged `rebooted = True`, spun the full
`--boot-deadline` (600s), set `completed = True` on timeout, skipped the
finally-rejoin, and deleted both roll leases — leaving the never-rebooted node
permanently ForceSecondary-drained with KernelSelfRecovery disabled (`leaseNone`
is a permanent no-op).

The fix:
1. `_reboot_confirmed` treats `boot_id` as authoritative whenever both reads
   succeed (`cur_boot_id == pre_boot_id` returns False even if
   `running == version`), and falls back to `running == version` ONLY when
   `boot_id` is unavailable AND `pre_running` was positively observed to differ
   from `version`.
2. `roll_one` checks `uname -r` before draining (and retries before `arm` if
   the pre-drain read blipped) so an already-on-candidate node is refused
   without needless drain/arm.
3. In the poll loop, promotion requires `rebooted == True`, and the pre-reboot
   arm-failure early break no longer gates on `running != version`, so a
   post-drain arm refusal on an already-candidate node exits on tick 1, rejoins
   the drained node, and preserves both leases.

RED on revert:
- Restore `if running and version and running == version: return True` in
  `_reboot_confirmed`: `RebootConfirmedTests` and
  `KernelRollAlreadyOnCandidateTests` flip (false `rebooted=True`, 600s spin,
  skipped rejoin, deleted leases).
- Restore `if not running: rebooted = True` in the poll loop:
  `test_transient_blip_still_rejoins_drained_node` flips.
"""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

xpf_deploy = load_subject("xpf_deploy", Path(__file__).with_name("xpf-deploy.py"))

R = xpf_deploy.NodeExecResult
KNOWN_GOOD = "6.17.0-good"
CANDIDATE = "6.99.0-cand"


class RebootConfirmedTests(unittest.TestCase):
    """The affirmative boot-relative reboot predicate (#4905-A, #19398)."""

    def test_transient_read_is_not_a_reboot(self):
        # boot_id unchanged, running still known-good -> NOT a reboot.
        self.assertFalse(
            xpf_deploy._reboot_confirmed("AAAA", "AAAA", KNOWN_GOOD, CANDIDATE))

    def test_unknown_boot_id_is_not_a_reboot(self):
        # A failed boot_id read ("") must never be treated as a reboot.
        self.assertFalse(
            xpf_deploy._reboot_confirmed("AAAA", "", KNOWN_GOOD, CANDIDATE))
        self.assertFalse(
            xpf_deploy._reboot_confirmed("", "", "", CANDIDATE))

    def test_changed_boot_id_is_a_reboot(self):
        self.assertTrue(
            xpf_deploy._reboot_confirmed("AAAA", "BBBB", KNOWN_GOOD, CANDIDATE))
        self.assertTrue(
            xpf_deploy._reboot_confirmed("AAAA", "BBBB", CANDIDATE, CANDIDATE))

    def test_same_boot_id_with_candidate_running_is_not_a_reboot(self):
        # #19398 RED on revert: unchanged boot_id affirmatively disproves a
        # reboot even when `running == version` (node was already on candidate
        # before arm and arm refused without rebooting).
        self.assertFalse(
            xpf_deploy._reboot_confirmed("AAAA", "AAAA", CANDIDATE, CANDIDATE))
        self.assertFalse(
            xpf_deploy._reboot_confirmed(
                "AAAA", "AAAA", CANDIDATE, CANDIDATE, CANDIDATE))
        self.assertFalse(
            xpf_deploy._reboot_confirmed(
                "AAAA", "AAAA", CANDIDATE, CANDIDATE, KNOWN_GOOD))

    def test_candidate_running_fallback_requires_known_different_pre_running(self):
        # When boot_id is unavailable (""), `running == version` confirms a
        # reboot ONLY when `pre_running` was positively known to be a DIFFERENT
        # kernel. Unknown ("") or already-candidate `pre_running` cannot prove
        # a reboot (#19398).
        self.assertFalse(
            xpf_deploy._reboot_confirmed("", "", CANDIDATE, CANDIDATE))
        self.assertFalse(
            xpf_deploy._reboot_confirmed("", "", CANDIDATE, CANDIDATE, CANDIDATE))
        self.assertFalse(
            xpf_deploy._reboot_confirmed("AAAA", "", CANDIDATE, CANDIDATE, ""))
        self.assertFalse(
            xpf_deploy._reboot_confirmed(
                "AAAA", "", CANDIDATE, CANDIDATE, CANDIDATE))
        self.assertTrue(
            xpf_deploy._reboot_confirmed(
                "AAAA", "", CANDIDATE, CANDIDATE, KNOWN_GOOD))
        self.assertTrue(
            xpf_deploy._reboot_confirmed(
                "", "BBBB", CANDIDATE, CANDIDATE, KNOWN_GOOD))


class NodeExecResultTests(unittest.TestCase):
    """The structured wrapper preserves rc/stderr (#4905-A)."""

    def test_failure_is_not_ok_and_keeps_stderr(self):
        fake = types.SimpleNamespace(returncode=255, stdout="",
                                     stderr="ssh: connect timeout")
        runner = xpf_deploy.Runner(False)
        with mock.patch.object(xpf_deploy.subprocess, "run", return_value=fake):
            res = xpf_deploy._node_exec_result(runner, "ssh", "fw0",
                                               ["uname", "-r"])
        self.assertFalse(res.ok)
        self.assertEqual(res.rc, 255)
        self.assertIn("connect timeout", res.err)

    def test_success_is_ok(self):
        fake = types.SimpleNamespace(returncode=0, stdout=KNOWN_GOOD + "\n",
                                     stderr="")
        runner = xpf_deploy.Runner(False)
        with mock.patch.object(xpf_deploy.subprocess, "run", return_value=fake):
            res = xpf_deploy._node_exec_result(runner, "incus", "fw0",
                                               ["uname", "-r"])
        self.assertTrue(res.ok)
        self.assertEqual(res.out.strip(), KNOWN_GOOD)


class _VirtualClock:
    """Deterministic virtual clock so poll-loop tests assert elapsed time
    (no 600s --boot-deadline spin) without real wall-clock waits."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = 0

    def time(self):
        return self.now

    def sleep(self, secs):
        self.now += secs
        self.sleeps += 1


class _ArmFailedFake:
    """Scripted node backend for the arm-FAILED-plus-transient-blip scenario.

    The arm preflight fails without rebooting: the node stays on the known-good
    kernel with an unchanged boot_id and status armed=none. The FIRST post-arm
    `uname` poll fails transiently (transport drop); the second succeeds. A
    correct driver must NOT classify this as a reboot/revert, MUST rejoin the
    still-drained node in the finally, and MUST preserve both leases."""

    def __init__(self):
        self.armed_called = False
        self.post_arm_uname_calls = 0
        self.rejoin_calls = 0
        self.clears = []
        self.lease_present = set()

    def __call__(self, runner, backend, node, argv):
        if argv[:3] == ["xpfd", "upgrade", "kernel"]:
            verb = argv[3]
            if verb == "status":
                return R(0, f"promoted={KNOWN_GOOD} armed=none\n", "", True)
            if verb == "rejoin":
                self.rejoin_calls += 1
                return R(0, "", "", True)
            if verb == "arm":
                self.armed_called = True
                return R(1, "", "upgrade kernel arm: preflight failed", False)
            return R(0, "", "", True)
        if argv[:1] == ["cat"] and "boot_id" in argv[-1]:
            return R(0, "AAAA\n", "", True)   # boot_id never changes (no reboot)
        if argv == ["uname", "-r"]:
            if self.armed_called:
                self.post_arm_uname_calls += 1
                if self.post_arm_uname_calls == 1:
                    return R(255, "", "ssh: connect timeout", False)
            return R(0, KNOWN_GOOD + "\n", "", True)
        if argv[:2] == ["sh", "-c"]:
            script = argv[-1]
            if "RENEWED" in script:
                return R(0, "RENEWED\n", "", True)
            if "rm -f" in script:
                self.clears.append(node)
                self.lease_present.discard(node)
                return R(0, "", "", True)
            self.lease_present.add(node)
            return R(0, "ACQUIRED\n", "", True)
        return R(0, "", "", True)


def _roll_args():
    return types.SimpleNamespace(
        dry_run=False, backend="ssh", nodes=["fw0", "fw1"],
        version=CANDIDATE, node0_id=0, node1_id=1,
        lease_ttl=1800, boot_deadline=600)


class KernelRollTransientBlipTests(unittest.TestCase):
    def test_transient_blip_still_rejoins_drained_node(self):
        fake = _ArmFailedFake()
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        msg = str(cm.exception)
        # The node never actually rebooted, so it must NOT be called a revert...
        self.assertNotIn("REVERTED", msg,
                         "a transient status blip was misread as a reboot/revert")
        self.assertIn("rebooted=False", msg)
        # ...and the drained node MUST be rejoined so it resumes forwarding...
        self.assertGreaterEqual(
            fake.rejoin_calls, 1,
            "the still-drained node was left ForceSecondary (no rejoin) — #4905-A")
        # ...and both roll leases MUST stay preserved for KernelSelfRecovery.
        self.assertEqual(fake.clears, [])
        self.assertEqual(fake.lease_present, {"fw0", "fw1"})
        # And the second node must NOT be touched (roll stopped at node 0),
        # with no full-deadline hang (2 post-arm uname polls = 20s << 600s).
        self.assertEqual(fake.post_arm_uname_calls, 2)
        self.assertLess(clock.now, 600)


class _AlreadyOnCandidateFake:
    """Scripted node backend for #19398: node already runs CANDIDATE with
    unchanged boot_id, `arm` refuses with exit 1 without rebooting.

    `fail_pre_arm_uname_count` lets tests inject transient `uname -r` blips
    before drain/arm so both the pre-drain refusal AND the post-drain/poll-loop
    defense-in-depth paths are exercised."""

    def __init__(self, *, fail_pre_arm_uname_count=0,
                 boot_id="AAAA", promoted="none", armed="none"):
        self.fail_pre_arm_uname_count = fail_pre_arm_uname_count
        self.boot_id = boot_id
        self.promoted = promoted
        self.armed = armed
        self.uname_calls = 0
        self.verbs = []            # (node, verb) for drain/arm/rejoin
        self.clears = []           # nodes whose lease was cleared
        self.lease_present = set()

    def __call__(self, runner, backend, node, argv):
        if argv[:2] == ["sh", "-c"]:
            script = argv[-1]
            if "RENEWED" in script:
                return R(0, "RENEWED\n", "", True)
            if "rm -f" in script:
                self.clears.append(node)
                self.lease_present.discard(node)
                return R(0, "", "", True)
            self.lease_present.add(node)
            return R(0, "ACQUIRED\n", "", True)
        if argv[:3] == ["xpfd", "upgrade", "kernel"]:
            verb = argv[3]
            if verb == "status":
                return R(0, f"promoted={self.promoted} armed={self.armed}\n",
                         "", True)
            self.verbs.append((node, verb))
            if verb == "arm":
                return R(1, "",
                         f"upgrade kernel arm: kernel-upgrade preflight: "
                         f"candidate {CANDIDATE} is already the running kernel",
                         False)
            return R(0, "", "", True)
        if argv[:1] == ["cat"] and "boot_id" in argv[-1]:
            if not self.boot_id:
                return R(1, "", "boot_id unavailable", False)
            return R(0, self.boot_id + "\n", "", True)
        if argv == ["uname", "-r"]:
            self.uname_calls += 1
            if self.uname_calls <= self.fail_pre_arm_uname_count:
                return R(255, "", "ssh: transient timeout", False)
            return R(0, CANDIDATE + "\n", "", True)
        return R(0, "", "", True)


class KernelRollAlreadyOnCandidateTests(unittest.TestCase):
    """#19398: node already running CANDIDATE must never forge a reboot, hang
    for --boot-deadline, skip rejoin, or delete roll leases while drained."""

    def test_already_on_candidate_before_drain_refuses_cleanly(self):
        fake = _AlreadyOnCandidateFake()
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        msg = str(cm.exception)
        self.assertIn("already running", msg)
        self.assertNotIn("REVERTED", msg)
        self.assertNotIn("rebooted=True", msg)
        # Never drained, never armed, never touched peer, zero poll spin.
        self.assertEqual(fake.verbs, [])
        self.assertEqual(clock.sleeps, 0)
        # Nothing was drained -> leases cleanly released (not stranded).
        self.assertEqual(set(fake.clears), {"fw0", "fw1"})
        self.assertEqual(fake.lease_present, set())

    def test_already_on_candidate_detected_after_drain_before_arm(self):
        # Pre-drain `uname -r` blips transiently once so drain runs; the
        # pre-arm retry observes CANDIDATE and aborts BEFORE calling `arm`.
        fake = _AlreadyOnCandidateFake(fail_pre_arm_uname_count=1)
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        msg = str(cm.exception)
        self.assertIn("already running", msg)
        self.assertEqual(fake.verbs, [("fw0", "drain"), ("fw0", "rejoin")])
        self.assertEqual(clock.sleeps, 0)
        # Drained + incomplete -> both leases preserved for KernelSelfRecovery.
        self.assertEqual(fake.clears, [])
        self.assertEqual(fake.lease_present, {"fw0", "fw1"})

    def test_already_on_candidate_arm_refused_same_boot_id_rejoins_and_preserves_leases(self):
        # Exact #19398 post-drain path: both pre-drain and pre-arm `uname -r`
        # fail transiently, so `drain` + `arm` run (`arm` exits 1 without
        # rebooting). In the poll loop: `uname -r == CANDIDATE`, `boot_id` is
        # unchanged ("AAAA"), `promoted=none`, `armed=none`.
        #
        # RED on revert: `_reboot_confirmed("AAAA","AAAA",CANDIDATE,CANDIDATE)`
        # returned True -> spun full 600s deadline -> `completed=True` ->
        # skipped rejoin -> deleted both leases (KernelSelfRecovery disabled).
        fake = _AlreadyOnCandidateFake(fail_pre_arm_uname_count=2)
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        msg = str(cm.exception)
        self.assertNotIn("REVERTED", msg)
        self.assertIn("rebooted=False", msg)
        self.assertIn("already the running kernel", msg)
        # Exited on first poll tick (10s), NOT after spinning the 600s deadline.
        self.assertEqual(clock.sleeps, 1)
        self.assertLess(clock.now, 600)
        # Drained node MUST be rejoined, peer NEVER touched.
        self.assertEqual(
            fake.verbs,
            [("fw0", "drain"), ("fw0", "arm"), ("fw0", "rejoin")])
        # Both leases MUST be preserved so KernelSelfRecovery stays armed.
        self.assertEqual(fake.clears, [])
        self.assertEqual(fake.lease_present, {"fw0", "fw1"})

    def test_already_on_candidate_stale_promoted_marker_does_not_false_promote(self):
        # Even if `arm` failed before clearing an older `promoted=CANDIDATE`
        # marker (e.g. lock contention / already-running refusal), unchanged
        # `boot_id` keeps `rebooted=False` so the loop must NOT falsely treat
        # `promoted==CANDIDATE && running==CANDIDATE` as a completed roll.
        fake = _AlreadyOnCandidateFake(
            fail_pre_arm_uname_count=2, promoted=CANDIDATE, armed="none")
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        msg = str(cm.exception)
        self.assertIn("rebooted=False", msg)
        self.assertEqual(clock.sleeps, 1)
        self.assertEqual(
            fake.verbs,
            [("fw0", "drain"), ("fw0", "arm"), ("fw0", "rejoin")])
        self.assertEqual(fake.clears, [])
        self.assertEqual(fake.lease_present, {"fw0", "fw1"})

    def test_already_on_candidate_without_boot_id_rejoins_and_preserves_leases(self):
        # Even when `/proc/sys/kernel/random/boot_id` is unreadable (""), an
        # unknown pre-arm kernel + `running == CANDIDATE` must NOT forge a
        # reboot; exits on tick 1, rejoins, and preserves both leases.
        fake = _AlreadyOnCandidateFake(
            fail_pre_arm_uname_count=2, boot_id="")
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        msg = str(cm.exception)
        self.assertIn("rebooted=False", msg)
        self.assertEqual(clock.sleeps, 1)
        self.assertEqual(
            fake.verbs,
            [("fw0", "drain"), ("fw0", "arm"), ("fw0", "rejoin")])
        self.assertEqual(fake.clears, [])
        self.assertEqual(fake.lease_present, {"fw0", "fw1"})


class _GenuineRebootSshDropFake:
    """Models a real HA kernel roll where `arm` triggers a reboot and SSH
    disconnects mid-call (rc=255), the rolled node is unreachable for 1 poll
    tick while rebooting (peer lease keepalive still succeeds), and on the next
    tick the node returns with a NEW boot_id, `uname -r == CANDIDATE`, and
    `promoted=CANDIDATE armed=none`."""

    def __init__(self, *, revert_first_node=False, blip_first_revert_boot_id=False):
        self.revert_first_node = revert_first_node
        self.blip_first_revert_boot_id = blip_first_revert_boot_id
        self.armed_nodes = set()
        self.poll_ticks = {}        # node -> uname polls observed post-arm
        self.boot_id_blipped = False
        self.verbs = []
        self.clears = []
        self.lease_present = set()

    def _node_back(self, node):
        return self.poll_ticks.get(node, 0) >= 2

    def __call__(self, runner, backend, node, argv):
        if argv[:2] == ["sh", "-c"]:
            script = argv[-1]
            if "RENEWED" in script:
                # While `node` is mid-reboot (tick 1), renewal on `node` fails
                # transiently — `_keepalive_leases` treats unreachable as non-loss.
                if node in self.armed_nodes and not self._node_back(node):
                    return R(255, "", "ssh: connect timeout", False)
                return R(0, "RENEWED\n", "", True)
            if "rm -f" in script:
                self.clears.append(node)
                self.lease_present.discard(node)
                return R(0, "", "", True)
            self.lease_present.add(node)
            return R(0, "ACQUIRED\n", "", True)
        if argv[:3] == ["xpfd", "upgrade", "kernel"]:
            verb = argv[3]
            if verb == "status":
                if node not in self.armed_nodes:
                    return R(0, f"promoted={KNOWN_GOOD} armed=none\n", "", True)
                self.poll_ticks[node] += 1
                if not self._node_back(node):
                    return R(255, "", "ssh: connect timeout", False)
                if self.revert_first_node and node == "fw0":
                    return R(0, "promoted=none armed=none\n", "", True)
                return R(0, f"promoted={CANDIDATE} armed=none\n", "", True)
            self.verbs.append((node, verb))
            if verb == "arm":
                self.armed_nodes.add(node)
                self.poll_ticks[node] = 0
                # Genuine reboot kills ssh mid-arm with exit 255.
                return R(255, "",
                         f"Connection to {node} closed by remote host.", False)
            return R(0, "", "", True)
        if argv == ["uname", "-r"]:
            if node not in self.armed_nodes:
                return R(0, KNOWN_GOOD + "\n", "", True)
            if not self._node_back(node):
                return R(255, "", "ssh: connect timeout", False)
            if self.revert_first_node and node == "fw0":
                return R(0, KNOWN_GOOD + "\n", "", True)
            return R(0, CANDIDATE + "\n", "", True)
        if argv[:1] == ["cat"] and "boot_id" in argv[-1]:
            if node not in self.armed_nodes:
                return R(0, f"BOOT-A-{node}\n", "", True)
            if not self._node_back(node):
                return R(255, "", "ssh: connect timeout", False)
            if (self.revert_first_node and self.blip_first_revert_boot_id
                    and node == "fw0" and not self.boot_id_blipped):
                self.boot_id_blipped = True
                return R(255, "", "ssh: transient boot_id blip", False)
            return R(0, f"BOOT-B-{node}\n", "", True)
        return R(0, "", "", True)


class KernelRollGenuineRebootTests(unittest.TestCase):
    """Genuine reboot paths (SSH disconnect during arm, new boot_id, promote
    and revert) must continue to behave cleanly."""

    def test_genuine_reboot_mid_ssh_drop_during_arm_succeeds(self):
        fake = _GenuineRebootSshDropFake()
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            rc = xpf_deploy.cmd_kernel_roll(_roll_args())
        self.assertEqual(rc, 0)
        self.assertEqual(
            fake.verbs,
            [("fw0", "drain"), ("fw0", "arm"), ("fw0", "rejoin"),
             ("fw1", "drain"), ("fw1", "arm"), ("fw1", "rejoin")])
        # Clean completion clears leases on both nodes.
        self.assertEqual(fake.lease_present, set())
        self.assertEqual(len(fake.clears), 4)

    def test_genuine_revert_with_transient_boot_id_blip_still_detects_revert(self):
        # Node genuinely rebooted and reverted to KNOWN_GOOD; the first post-
        # boot `boot_id` read fails transiently, the second returns the new
        # boot_id ("BOOT-B-fw0"). Tick 1 must NOT prematurely break as a
        # pre-reboot arm failure; tick 2 must report REVERTED with no rejoin
        # and cleared leases.
        fake = _GenuineRebootSshDropFake(
            revert_first_node=True, blip_first_revert_boot_id=True)
        clock = _VirtualClock()
        with mock.patch.object(xpf_deploy, "_node_exec_result", fake), \
             mock.patch("time.time", clock.time), \
             mock.patch("time.sleep", clock.sleep):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_kernel_roll(_roll_args())
        self.assertIn("REVERTED", str(cm.exception))
        self.assertTrue(fake.boot_id_blipped,
                        "test invariant: transient boot_id blip must have fired")
        # Drain state was cleared by the revert reboot -> NO rejoin, leases
        # cleared, and peer fw1 untouched.
        self.assertEqual(fake.verbs, [("fw0", "drain"), ("fw0", "arm")])
        self.assertEqual(fake.lease_present, set())


if __name__ == "__main__":
    unittest.main()
