#!/usr/bin/env python3
"""Hermetic unit tests for the #6547 image-seal gate.

`scripts/image/validate.py` is the gate `bake.py`'s `finalize_artifacts` runs
STRICTLY BEFORE `sign_step` (#4017). It asserted NOTHING about image sealing,
so a clone-identity regression shipped SIGNED and passed the publish gate.

The acute risk was bounded — bake's `run()` is `subprocess.run(argv,
check=True)`, so an outright `virt-sysprep` failure raises. The real exposure
is DRIFT: the `--enable` list was a hand-maintained string literal, and the
identity purge is a `rm -rf ... 2>/dev/null || true` whose failure is swallowed
by construction. Nothing would have caught a member falling out of either, or
the step being refactored away. The consequence is fleet-wide shared SSH host
keys, machine-id and SNMPv3 EngineID.

Two things these tests are careful about:

  * THE VERDICT IS CALIBRATED ON KNOWN-BAD INPUT BEFORE ANY GREEN IS TRUSTED.
    Each identity gets its own failing case, asserting the reason names both
    the path and the seal step that produced it — a verdict that passes a
    sealed image proves nothing until it is shown to reject an unsealed one.

  * A MISSING OBSERVATION IS A FAILURE, NOT A PASS. The single most likely way
    for this gate to go vacuous again is for the inventory read to come back
    empty (unreadable image, renamed path, tool change) and for the verdict to
    read "nothing found" as "nothing present". `test_unobserved_check_fails`
    pins the opposite.

The last class binds the gate to the bake. `_SEAL_IDENTITY_CHECKS` entries name
the seal step that produces their outcome; those names must all exist in
`bake.SYSPREP_ENABLE_OPS` or `bake.SYSPREP_PURGE_PATHS`. That is the
acceptance-criterion test in its runnable form: remove one `--enable` member
from the bake and this file goes RED, without needing a VM or a real image.
"""

from __future__ import annotations

import ast
import contextlib
import io
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_HERE = Path(__file__).resolve().parent



validate = load_subject("validate", _HERE / "validate.py")
bake = load_subject("bake", _HERE / "bake.py")


def sealed_inventory():
    """The inventory a correctly sealed image produces: every 'absent' glob
    matches nothing, and /etc/machine-id is present but zero-length (which is
    what virt-sysprep's machine-id op leaves behind — it truncates rather than
    deletes)."""
    found = {c["glob"]: [] for c in validate._SEAL_IDENTITY_CHECKS}
    found["/etc/machine-id"] = ["/etc/machine-id"]
    found["/etc/machine-id:size"] = 0
    return found


class SealVerdictTests(unittest.TestCase):
    def test_sealed_image_passes(self):
        ok, reason = validate._image_seal_verdict(sealed_inventory())
        self.assertTrue(ok, reason)

    def test_absent_machine_id_also_passes(self):
        # virt-sysprep truncates; a deleted file is equally sealed and must
        # not be a false red.
        found = sealed_inventory()
        found["/etc/machine-id"] = []
        found.pop("/etc/machine-id:size")
        ok, reason = validate._image_seal_verdict(found)
        self.assertTrue(ok, reason)

    def test_populated_machine_id_fails(self):
        found = sealed_inventory()
        found["/etc/machine-id:size"] = 32
        ok, reason = validate._image_seal_verdict(found)
        self.assertFalse(ok)
        self.assertIn("/etc/machine-id", reason)
        self.assertIn("machine-id", reason)

    def test_shipped_ssh_host_key_fails(self):
        found = sealed_inventory()
        found["/etc/ssh/ssh_host_*"] = [
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssh/ssh_host_ed25519_key.pub",
        ]
        ok, reason = validate._image_seal_verdict(found)
        self.assertFalse(ok)
        self.assertIn("ssh_host_ed25519_key", reason)
        self.assertIn("ssh-hostkeys", reason)

    def test_shipped_snmp_engine_id_fails(self):
        found = sealed_inventory()
        found["/var/lib/xpf/snmp-engine-id"] = ["/var/lib/xpf/snmp-engine-id"]
        ok, reason = validate._image_seal_verdict(found)
        self.assertFalse(ok)
        self.assertIn("snmp-engine-id", reason)

    def test_shipped_engineboots_fails(self):
        found = sealed_inventory()
        found["/var/lib/xpf/snmp-engineboots"] = ["/var/lib/xpf/snmp-engineboots"]
        ok, reason = validate._image_seal_verdict(found)
        self.assertFalse(ok)
        self.assertIn("snmp-engineboots", reason)

    def test_shipped_random_seed_fails(self):
        found = sealed_inventory()
        found["/var/lib/systemd/random-seed"] = ["/var/lib/systemd/random-seed"]
        ok, reason = validate._image_seal_verdict(found)
        self.assertFalse(ok)
        self.assertIn("random-seed", reason)

    def test_every_purge_path_populated_fails_verdict(self):
        """Every single SYSPREP_PURGE_PATHS entry must fail the offline seal
        verdict when present, including the 6 xpf factory-state paths and any
        stray entry under /var/lib/apt/lists/* (#19526)."""
        samples = {
            "/etc/xpf/.configdb": ["/etc/xpf/.configdb"],
            "/etc/xpf/xpf.conf": ["/etc/xpf/xpf.conf"],
            "/etc/xpf/.day0-config-applied": ["/etc/xpf/.day0-config-applied"],
            "/etc/xpf/.day0-config-rejected": ["/etc/xpf/.day0-config-rejected"],
            "/etc/xpf/.root-grown": ["/etc/xpf/.root-grown"],
            "/var/lib/xpf/snmp-engine-id": ["/var/lib/xpf/snmp-engine-id"],
            "/var/lib/xpf/snmp-engineboots": ["/var/lib/xpf/snmp-engineboots"],
            "/var/lib/xpf/uefi-bootorder-front": ["/var/lib/xpf/uefi-bootorder-front"],
            "/var/lib/systemd/random-seed": ["/var/lib/systemd/random-seed"],
            "/var/lib/apt/lists/*": [
                "/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_resolute_InRelease",
            ],
        }
        self.assertEqual(set(samples), set(bake.SYSPREP_PURGE_PATHS))
        for glob, hits in samples.items():
            with self.subTest(glob=glob):
                found = sealed_inventory()
                found[glob] = hits
                ok, reason = validate._image_seal_verdict(found)
                self.assertFalse(ok, f"{glob} populated but verdict passed")
                self.assertIn(glob, reason)
                self.assertIn(hits[0], reason)

    def test_unobserved_check_fails(self):
        """A glob with NO entry in the inventory must FAIL. This is the
        vacuous-gate guard: an unreadable image, a renamed path, or a tool
        change that returns nothing must not read as 'nothing present'."""
        for c in validate._SEAL_IDENTITY_CHECKS:
            with self.subTest(glob=c["glob"]):
                found = sealed_inventory()
                found.pop(c["glob"])
                found.pop(f"{c['glob']}:size", None)
                ok, reason = validate._image_seal_verdict(found)
                self.assertFalse(ok, f"{c['glob']} unobserved but verdict passed")
                self.assertIn("NOT OBSERVED", reason)

    def test_empty_inventory_fails(self):
        ok, reason = validate._image_seal_verdict({})
        self.assertFalse(ok)
        self.assertIn("NOT OBSERVED", reason)

    def test_every_failure_is_reported_not_just_the_first(self):
        found = sealed_inventory()
        found["/etc/ssh/ssh_host_*"] = ["/etc/ssh/ssh_host_rsa_key"]
        found["/var/lib/systemd/random-seed"] = ["/var/lib/systemd/random-seed"]
        ok, reason = validate._image_seal_verdict(found)
        self.assertFalse(ok)
        self.assertIn("ssh_host_rsa_key", reason)
        self.assertIn("random-seed", reason)


class SealBakeAgreementTests(unittest.TestCase):
    """The gate's identity table and the bake's seal must not drift apart.

    This is the acceptance-criterion test: removing one `--enable` member from
    bake.py makes it RED, with no VM and no real image.
    """

    def test_every_identity_check_is_sealed_by_the_bake(self):
        ops = set(bake.SYSPREP_ENABLE_OPS)
        purged = set(bake.SYSPREP_PURGE_PATHS)
        for c in validate._SEAL_IDENTITY_CHECKS:
            with self.subTest(glob=c["glob"]):
                sealed_by = c["sealed_by"]
                self.assertTrue(
                    sealed_by in ops or sealed_by in purged,
                    f"{c['glob']} claims to be sealed by {sealed_by!r}, but the "
                    "bake neither enables that virt-sysprep operation nor "
                    "purges that path — the seal and the gate that verifies it "
                    "have drifted apart")

    def test_dropping_an_enable_member_is_detected(self):
        """Calibration of the agreement check itself: with `ssh-hostkeys`
        removed from the bake, the check must report the ssh host-key entry as
        unsealed. Without this, a green agreement test proves only that the
        assertion runs, not that it can fail."""
        ops = set(bake.SYSPREP_ENABLE_OPS) - {"ssh-hostkeys"}
        purged = set(bake.SYSPREP_PURGE_PATHS)
        unsealed = [c["glob"] for c in validate._SEAL_IDENTITY_CHECKS
                    if c["sealed_by"] not in ops and c["sealed_by"] not in purged]
        self.assertEqual(unsealed, ["/etc/ssh/ssh_host_*"])

    def test_dropping_a_purge_path_is_detected(self):
        ops = set(bake.SYSPREP_ENABLE_OPS)
        purged = set(bake.SYSPREP_PURGE_PATHS) - {"/var/lib/systemd/random-seed"}
        unsealed = [c["glob"] for c in validate._SEAL_IDENTITY_CHECKS
                    if c["sealed_by"] not in ops and c["sealed_by"] not in purged]
        self.assertEqual(unsealed, ["/var/lib/systemd/random-seed"])

    def test_every_bake_purge_path_is_verified_by_seal_gate(self):
        """Bidirectional lock (#19526): every SYSPREP_PURGE_PATHS entry must
        have an offline check in validate._SEAL_IDENTITY_CHECKS so a dead or
        skipped purge cannot go unnoticed."""
        checked = {c["sealed_by"] for c in validate._SEAL_IDENTITY_CHECKS}
        missing = [p for p in bake.SYSPREP_PURGE_PATHS if p not in checked]
        self.assertEqual(
            missing, [],
            f"bake.SYSPREP_PURGE_PATHS has entries with no offline seal gate "
            f"check in validate._SEAL_IDENTITY_CHECKS: {missing}")

    def test_adding_unverified_purge_path_is_detected(self):
        """Calibration of the bidirectional purge lock: adding a new purge
        path without a matching gate check must be reported."""
        checked = {c["sealed_by"] for c in validate._SEAL_IDENTITY_CHECKS}
        purged = list(bake.SYSPREP_PURGE_PATHS) + ["/var/lib/xpf/unverified-state"]
        missing = [p for p in purged if p not in checked]
        self.assertEqual(missing, ["/var/lib/xpf/unverified-state"])

    def test_bake_still_purges_the_factory_state_paths(self):
        """The purge tuple also carries the non-identity factory-state paths.
        They are verified offline by the seal gate and must remain in
        SYSPREP_PURGE_PATHS."""
        for p in ("/etc/xpf/.configdb", "/etc/xpf/xpf.conf",
                  "/etc/xpf/.day0-config-applied",
                  "/etc/xpf/.day0-config-rejected", "/etc/xpf/.root-grown",
                  # #16449: a shipped recorded front would make every
                  # clone trust a front it never wrote.
                  "/var/lib/xpf/uefi-bootorder-front",
                  "/var/lib/apt/lists/*"):
            self.assertIn(p, bake.SYSPREP_PURGE_PATHS)


class BakeSealCommandTests(unittest.TestCase):
    """Pin the constructed offline seal commands in bake.py (#19526).

    Checking only tuple membership in SYSPREP_ENABLE_OPS / SYSPREP_PURGE_PATHS
    missed that virt-sysprep silently skipped --run-command whenever --enable
    omitted `customize`. And appending `customize` to virt-sysprep's --enable
    list is ALSO unsafe in guestfs-tools: `customize` runs at order 99 (after
    `machine-id` at order 0) and Customize_run.run re-populates an empty
    /etc/machine-id. The seal therefore runs the purge via virt-customize FIRST
    and virt-sysprep --enable <SYSPREP_ENABLE_OPS> SECOND.
    """

    _CUSTOMIZE_FLAGS = (
        "--run-command",
        "--delete",
        "--write",
        "--copy-in",
        "--run",
        "--edit",
        "--upload",
        "--mkdir",
        "--commands-from-file",
    )

    def test_sysprep_enable_ops_stays_pure(self):
        """SYSPREP_ENABLE_OPS is the wipe-parity SSOT for
        pkg/factoryreset/seal_parity_test.go; neither `customize` nor
        `random-seed` may be placed in it."""
        self.assertNotIn("customize", bake.SYSPREP_ENABLE_OPS)
        self.assertNotIn("random-seed", bake.SYSPREP_ENABLE_OPS)

    def test_build_seal_cmds_purges_via_virt_customize_before_virt_sysprep(self):
        cmds = bake.build_seal_cmds("work.qcow2")
        self.assertEqual(len(cmds), 2, f"expected [virt-customize, virt-sysprep], got {cmds}")
        purge_cmd, sysprep_cmd = cmds

        # Step 5a: virt-customize purge runs BEFORE virt-sysprep.
        self.assertEqual(purge_cmd[0], "virt-customize")
        self.assertIn("-a", purge_cmd)
        self.assertEqual(purge_cmd[purge_cmd.index("-a") + 1], "work.qcow2")
        self.assertIn("--no-network", purge_cmd)
        self.assertIn("--run-command", purge_cmd)
        run_script = purge_cmd[purge_cmd.index("--run-command") + 1]
        self.assertTrue(run_script.startswith("rm -rf -- "), run_script)
        self.assertNotIn("|| true", run_script)
        self.assertNotIn("2>/dev/null", run_script)
        purge_tokens = run_script.split()[3:]
        self.assertEqual(tuple(purge_tokens), bake.SYSPREP_PURGE_PATHS)

        # Step 5b: virt-sysprep runs ONLY SYSPREP_ENABLE_OPS (no customize op,
        # no random-seed op, no customize CLI flags).
        self.assertEqual(sysprep_cmd[0], "virt-sysprep")
        self.assertIn("-a", sysprep_cmd)
        self.assertEqual(sysprep_cmd[sysprep_cmd.index("-a") + 1], "work.qcow2")
        self.assertIn("--enable", sysprep_cmd)
        enabled = sysprep_cmd[sysprep_cmd.index("--enable") + 1].split(",")
        self.assertEqual(tuple(enabled), bake.SYSPREP_ENABLE_OPS)
        self.assertNotIn("customize", enabled)
        self.assertNotIn("random-seed", enabled)
        for flag in self._CUSTOMIZE_FLAGS:
            self.assertNotIn(flag, sysprep_cmd,
                             f"virt-sysprep must not carry {flag} without customize")

    def test_virt_sysprep_never_passes_customize_option_without_enabling_customize(self):
        for cmd in bake.build_seal_cmds("work.qcow2"):
            if cmd[0] != "virt-sysprep":
                continue
            has_customize_opt = any(f in cmd for f in self._CUSTOMIZE_FLAGS)
            if has_customize_opt:
                self.assertIn("--enable", cmd)
                enabled = cmd[cmd.index("--enable") + 1].split(",")
                self.assertIn("customize", enabled)

    def test_build_seal_cmds_empty_purge_paths_omits_virt_customize(self):
        cmds = bake.build_seal_cmds("work.qcow2", purge_paths=())
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0][0], "virt-sysprep")

    def test_bake_main_wires_step5_through_build_seal_cmds(self):
        src = (_HERE / "bake.py").read_text()
        tree = ast.parse(src)
        main_fn = next(
            n for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "main"
        )
        called_names = {
            n.func.id for n in ast.walk(main_fn)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        self.assertIn("build_seal_cmds", called_names,
                      "bake.main() must dispatch step 5 through build_seal_cmds")
        inline_sysprep_runs = []
        for n in ast.walk(main_fn):
            if (isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Name)
                    and n.func.id == "run"
                    and n.args
                    and isinstance(n.args[0], (ast.List, ast.Tuple))
                    and n.args[0].elts
                    and isinstance(n.args[0].elts[0], ast.Constant)
                    and n.args[0].elts[0].value == "virt-sysprep"):
                inline_sysprep_runs.append(n.lineno)
        self.assertEqual(
            inline_sysprep_runs, [],
            f"bake.main() still hardcodes run(['virt-sysprep', ...]) at lines "
            f"{inline_sysprep_runs}; route through build_seal_cmds")


class SealHarnessOfflineTests(unittest.TestCase):
    """Drive Harness.assert_image_sealed with a fake runner over all 12 checks
    (#19526), including dotfiles in /etc/xpf and entries in /var/lib/apt/lists."""

    def _run_assert_sealed(self, dirs, machine_id_body=""):
        ls_calls = []

        def fake_runner(argv, **_kwargs):
            if argv[0] == "virt-ls":
                directory = argv[-1]
                ls_calls.append(directory)
                if directory not in dirs:
                    return types.SimpleNamespace(
                        returncode=1, stdout="",
                        stderr=f"virt-ls: {directory}: No such file or directory")
                entries = dirs[directory]
                stdout = ("\n".join(entries) + "\n") if entries else ""
                return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")
            if argv[0] == "virt-cat":
                return types.SimpleNamespace(returncode=0, stdout=machine_id_body, stderr="")
            raise AssertionError(f"unexpected command: {argv!r}")

        with tempfile.TemporaryDirectory() as d:
            qcow = Path(d) / "img.qcow2"
            meta = Path(d) / "meta.tar.gz"
            qcow.write_bytes(b"qcow")
            meta.write_bytes(b"meta")
            h = validate.Harness(str(qcow), str(meta), "unused-net", False,
                                 verify_sig=False, runner=fake_runner)
            self.addCleanup(shutil.rmtree, h.work, ignore_errors=True)
            out = io.StringIO()
            err = io.StringIO()
            with mock.patch.object(validate.shutil, "which", return_value="/usr/bin/tool"), \
                    contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                try:
                    h.assert_image_sealed()
                except SystemExit as exc:
                    return False, err.getvalue(), ls_calls, exc.code
            return True, out.getvalue(), ls_calls, 0

    def _clean_dirs(self):
        return {
            "/etc": ["machine-id", "hostname"],
            "/etc/ssh": ["sshd_config"],
            "/etc/xpf": ["appliance", "image-inventory"],
            "/var/lib/xpf": ["versions"],
            "/var/lib/systemd": ["catalog"],
            "/var/lib/apt/lists": [],
        }

    def test_clean_image_with_appliance_marker_passes_and_caches_virt_ls(self):
        ok, msg, ls_calls, rc = self._run_assert_sealed(self._clean_dirs())
        self.assertTrue(ok, msg)
        self.assertEqual(rc, 0)
        self.assertIn("image seal verified", msg)
        # Each unique directory is queried once (e.g. /etc/xpf once, not 5x).
        self.assertEqual(len(ls_calls), len(set(ls_calls)), ls_calls)
        self.assertIn("/etc/xpf", ls_calls)
        self.assertIn("/var/lib/apt/lists", ls_calls)

    def test_absent_apt_lists_dir_also_passes(self):
        dirs = self._clean_dirs()
        dirs.pop("/var/lib/apt/lists")
        ok, msg, _ls_calls, rc = self._run_assert_sealed(dirs)
        self.assertTrue(ok, msg)
        self.assertEqual(rc, 0)

    def test_each_purge_path_residue_fails_assert_image_sealed(self):
        dirty_cases = (
            ("/etc/xpf", ".configdb", "/etc/xpf/.configdb"),
            ("/etc/xpf", "xpf.conf", "/etc/xpf/xpf.conf"),
            ("/etc/xpf", ".day0-config-applied", "/etc/xpf/.day0-config-applied"),
            ("/etc/xpf", ".day0-config-rejected", "/etc/xpf/.day0-config-rejected"),
            ("/etc/xpf", ".root-grown", "/etc/xpf/.root-grown"),
            ("/var/lib/xpf", "snmp-engine-id", "/var/lib/xpf/snmp-engine-id"),
            ("/var/lib/xpf", "snmp-engineboots", "/var/lib/xpf/snmp-engineboots"),
            ("/var/lib/xpf", "uefi-bootorder-front", "/var/lib/xpf/uefi-bootorder-front"),
            ("/var/lib/systemd", "random-seed", "/var/lib/systemd/random-seed"),
            ("/var/lib/apt/lists",
             "archive.ubuntu.com_ubuntu_dists_resolute_InRelease",
             "/var/lib/apt/lists/*"),
            ("/var/lib/apt/lists", "auxfiles", "/var/lib/apt/lists/*"),
            ("/var/lib/apt/lists", "stray file with spaces", "/var/lib/apt/lists/*"),
        )
        for directory, entry, expected_glob in dirty_cases:
            with self.subTest(directory=directory, entry=entry):
                dirs = self._clean_dirs()
                dirs[directory] = list(dirs[directory]) + [entry]
                ok, err, _ls_calls, rc = self._run_assert_sealed(dirs)
                self.assertFalse(ok, f"{directory}/{entry} unexpectedly passed seal gate")
                self.assertEqual(rc, 1)
                self.assertIn("image is NOT sealed", err)
                self.assertIn(expected_glob, err)
                self.assertIn(entry, err)


class SealWiringTests(unittest.TestCase):
    """The gate must actually be CALLED, and called before anything boots.

    A test that only asserts `Harness.assert_image_sealed` EXISTS is exactly
    the vacuous shape #6547 is about: deleting the one line in `main()` that
    calls it leaves the method, its verdict function and every unit test above
    green while the gate asserts nothing again. These drive the real `main()`
    against a recording Harness double and bind the CALL SITE.
    """

    def _drive_main(self, scenario="all", seal_only=False):
        calls = []

        class RecordingHarness:
            def __init__(self, *a, **kw):
                # #7347: main() reads the skip LEDGER after running scenarios.
                # __getattr__ below answers EVERY attribute with a recording
                # callable, so without a real list here h.skipped comes back
                # as a function and _skip_verdict raises TypeError.
                #
                # Modelling it is the right fix rather than making the verdict
                # tolerant of a non-list: Harness genuinely has this list.
                self.skipped = []

            def __getattr__(self, name):
                def record(*a, **kw):
                    calls.append(name)
                return record

        with tempfile.TemporaryDirectory() as d:
            qcow = Path(d) / "img.qcow2"
            meta = Path(d) / "meta.tar.gz"
            qcow.write_bytes(b"")
            meta.write_bytes(b"")
            orig_harness = validate.Harness
            orig_reexec = validate.maybe_reexec_incus_admin
            orig_argv = sys.argv
            validate.Harness = RecordingHarness
            validate.maybe_reexec_incus_admin = lambda: calls.append("maybe_reexec")
            sys.argv = ["validate.py", "--qcow2", str(qcow),
                        "--metadata", str(meta)]
            if seal_only:
                sys.argv.append("--seal-only")
            else:
                sys.argv.append(scenario)
            try:
                rc = validate.main()
            finally:
                validate.Harness = orig_harness
                validate.maybe_reexec_incus_admin = orig_reexec
                sys.argv = orig_argv
        self.assertEqual(rc, 0)
        return calls

    def test_seal_only_cli_stops_before_import_or_scenarios(self):
        calls = self._drive_main(seal_only=True)
        self.assertIn("freeze_artifacts", calls)
        self.assertIn("assert_image_sealed", calls)
        self.assertIn("cleanup", calls)
        self.assertNotIn("maybe_reexec", calls)
        self.assertNotIn("ensure_network", calls)
        self.assertNotIn("import_image", calls)
        for method in validate.SCENARIO_METHODS.values():
            self.assertNotIn(method, calls)

    def test_main_calls_the_seal_gate(self):
        calls = self._drive_main("all")
        self.assertIn("assert_image_sealed", calls,
                      "main() never calls the image-seal gate — it is dead "
                      "code and the artifact is signed unverified")

    def test_seal_gate_runs_before_the_image_is_imported_or_booted(self):
        calls = self._drive_main("all")
        seal = calls.index("assert_image_sealed")
        self.assertLess(seal, calls.index("import_image"),
                        f"seal gate must precede the image import: {calls}")
        for scenario_method in validate.SCENARIO_METHODS.values():
            self.assertLess(seal, calls.index(scenario_method),
                            f"seal gate must precede {scenario_method}: {calls}")

    def test_seal_gate_runs_for_a_single_scenario_run_too(self):
        """It is a pre-scenario step, not a scenario, so `validate.py … b`
        is gated by it as well — otherwise a targeted re-run would sign an
        unverified artifact."""
        for key, method in validate.SCENARIO_METHODS.items():
            with self.subTest(scenario=key):
                calls = self._drive_main(key)
                self.assertIn("assert_image_sealed", calls)
                self.assertLess(calls.index("assert_image_sealed"),
                                calls.index(method))

    def test_cleanup_still_runs(self):
        """Negative control on the driver itself: if the harness double were
        never exercised these assertions would be vacuous."""
        calls = self._drive_main("a")
        self.assertIn("cleanup", calls)
        self.assertIn("ensure_network", calls)


if __name__ == "__main__":
    unittest.main()
