#!/usr/bin/env python3
"""Unit tests for scripts/mutate_score_lib.py and all 11 scripts/mutate-9*.py scorers (#20494)."""

import importlib.util
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent

import sys
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import mutate_score_lib as lib


def _load_script(name):
    path = SCRIPTS_DIR / name
    mod_name = name[:-3].replace("-", "_")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_go_json(target_name, total=1050, fail_names=(), skip_names=(), extra_lines=()):
    lines = []
    # Include target test plus enough synthetic tests to satisfy MIN_GO / MIN_TESTS.
    names = [target_name, "TestOtherCollateral"] + [f"TestFiller{i}" for i in range(total)]
    fail_set = set(fail_names)
    skip_set = set(skip_names)
    for t in names:
        lines.append(json.dumps({"Action": "run", "Package": "pkg/x", "Test": t}))
        if t in skip_set:
            lines.append(json.dumps({"Action": "skip", "Package": "pkg/x", "Test": t}))
        elif t in fail_set:
            lines.append(json.dumps({"Action": "fail", "Package": "pkg/x", "Test": t}))
        else:
            lines.append(json.dumps({"Action": "pass", "Package": "pkg/x", "Test": t}))
    lines.extend(extra_lines)
    return "\n".join(lines) + "\n"


class TestMutateScoreLib(unittest.TestCase):
    def test_go_canonical_verdicts(self):
        # 1. Target kill -> KILLED
        out = _make_go_json("TestTarget9999", total=5, fail_names=("TestTarget9999",))
        v, k, o = lib.score_go_test_json(out, "", 1, r"TestTarget9999", min_tests=5)
        self.assertEqual(v, "KILLED")
        self.assertEqual(k, ["TestTarget9999"])
        self.assertEqual(o, [])

        # 2. Collateral-only failure -> ESCAPED(other tests failed: ...), never KILLED
        out = _make_go_json("TestTarget9999", total=5, fail_names=("TestOtherCollateral",))
        v, k, o = lib.score_go_test_json(out, "", 1, r"TestTarget9999", min_tests=5)
        self.assertEqual(v, "ESCAPED(other tests failed: TestOtherCollateral)")
        self.assertEqual(k, [])
        self.assertEqual(o, ["TestOtherCollateral"])
        self.assertEqual(lib.aggregate_final_verdict([v]), "ESCAPED")

        # 3. Inner go -timeout panic with no Test-level fail event -> VOID(hang)
        out = _make_go_json(
            "TestTarget9999",
            total=5,
            extra_lines=(
                json.dumps({"Action": "output", "Package": "pkg/x", "Output": "panic: test timed out after 30s\n"}),
                json.dumps({"Action": "fail", "Package": "pkg/x"}),
            ),
        )
        v, _, _ = lib.score_go_test_json(out, "", 2, r"TestTarget9999", min_tests=5)
        self.assertEqual(v, "VOID(hang)")

        # 4. Binary crash / nonzero exit without Test-level fail event -> VOID(crash...)
        out = _make_go_json("TestTarget9999", total=5)
        v, _, _ = lib.score_go_test_json(out, "SIGSEGV: segmentation violation\n", 2, r"TestTarget9999", min_tests=5)
        self.assertTrue(v.startswith("VOID(crash"), v)

        # 5. Clean pass -> ESCAPED
        out = _make_go_json("TestTarget9999", total=5)
        v, k, o = lib.score_go_test_json(out, "", 0, r"TestTarget9999", min_tests=5)
        self.assertEqual(v, "ESCAPED")
        self.assertEqual((k, o), ([], []))

        # 6. Real ENOSPC -> VOID; injected ENOSPC fixture does not void
        v, _, _ = lib.score_go_test_json(out, "write: no space left on device\n", 1, r"TestTarget9999", min_tests=5)
        self.assertTrue(v.startswith("VOID(infrastructure"), v)
        inj = out + json.dumps({"Action": "output", "Package": "pkg/x", "Output": "injected: no space left on device\n"}) + "\n"
        v, _, _ = lib.score_go_test_json(inj, "", 0, r"TestTarget9999", min_tests=5)
        self.assertEqual(v, "ESCAPED")

    def test_all_go_mutate_9xxx_scripts_agree_on_shared_fixtures(self):
        go_scripts = [
            ("mutate-9177.py", "run_tests", "TestCell9177", r"9177"),
            ("mutate-9364.py", "run_tests", "TestCell9364", r"9364"),
            ("mutate-9412.py", "run_go", "TestCell9412", r"9412"),
            ("mutate-9452.py", "run_tests", "TestCell9452", r"9452"),
            ("mutate-9482.py", "run_tests", "TestCell9482", r"9482"),
            ("mutate-9507.py", "run_go", "TestCell9507", r"9507"),
            ("mutate-9508.py", "run_go", "TestCell9508", r"TestCell9508"),
            ("mutate-9509.py", "run_go", "TestCell9509", r"9509"),
            ("mutate-9546.py", "run_go", "TestCell9546", r"9546"),
        ]
        for filename, fn_name, target_test, target_pat in go_scripts:
            mod = _load_script(filename)
            scorer = getattr(mod, fn_name)

            # (a) Target kill -> KILLED
            cp = subprocess.CompletedProcess(
                ["go"], 1, _make_go_json(target_test, fail_names=(target_test,)), ""
            )
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                res = scorer(target_pat)
            self.assertEqual(res[0], "KILLED", f"{filename} target kill")

            # (b) Collateral-only failure -> ESCAPED(other tests failed: ...)
            cp = subprocess.CompletedProcess(
                ["go"], 1, _make_go_json(target_test, fail_names=("TestOtherCollateral",)), ""
            )
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                res = scorer(target_pat)
            self.assertEqual(
                res[0],
                "ESCAPED(other tests failed: TestOtherCollateral)",
                f"{filename} collateral-only failure",
            )

            # (c) Go inner timeout panic without Test-level fail -> VOID(hang)
            timeout_out = _make_go_json(
                target_test,
                extra_lines=(
                    json.dumps({"Action": "output", "Package": "pkg/x", "Output": "panic: test timed out after 10s\n"}),
                    json.dumps({"Action": "fail", "Package": "pkg/x"}),
                ),
            )
            cp = subprocess.CompletedProcess(["go"], 2, timeout_out, "")
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                res = scorer(target_pat)
            self.assertEqual(res[0], "VOID(hang)", f"{filename} go timeout panic")

            # (d) Binary crash / nonzero exit with zero Test fails -> VOID(crash...)
            cp = subprocess.CompletedProcess(["go"], 2, _make_go_json(target_test), "fatal error: crash\n")
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                res = scorer(target_pat)
            self.assertTrue(res[0].startswith("VOID(crash"), f"{filename} crash: {res[0]}")

            # (e) Clean pass -> ESCAPED
            cp = subprocess.CompletedProcess(["go"], 0, _make_go_json(target_test), "")
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                res = scorer(target_pat)
            self.assertEqual(res[0], "ESCAPED", f"{filename} clean pass")

    def test_rust_and_python_mutate_9xxx_scripts(self):
        # Rust scorers: 9412, 9546, 9582
        for filename, target_pat, target_name in [
            ("mutate-9412.py", r"9412", "tests::cell_9412"),
            ("mutate-9546.py", r"9546", "tests::cell_9546"),
            ("mutate-9582.py", r"9582", "tests::cell_9582"),
        ]:
            mod = _load_script(filename)
            # Collateral only -> ESCAPED(other tests failed: ...)
            collateral_out = f"test {target_name} ... ok\ntest tests::other ... FAILED\n"
            cp = subprocess.CompletedProcess(["cargo"], 101, collateral_out, "")
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                v, _ = mod.run_rust(target_pat)
            self.assertEqual(v, "ESCAPED(other tests failed: tests::other)", filename)

            # Crash (nonzero exit with zero FAILED lines) -> VOID(crash...)
            ok_out = f"test {target_name} ... ok\n"
            cp = subprocess.CompletedProcess(["cargo"], 139, ok_out, "SIGSEGV\n")
            with mock.patch.object(mod.subprocess, "run", return_value=cp):
                v, _ = mod.run_rust(target_pat)
            self.assertTrue(v.startswith("VOID(crash"), f"{filename}: {v}")

        # Python unittest scorer: 9551
        mod9551 = _load_script("mutate-9551.py")
        collateral_py = (
            "test_target (scripts.test_foo.Cls.test_target) ... ok\n"
            "test_other (scripts.test_foo.Cls.test_other) ... FAIL\n"
            "FAIL: test_other (scripts.test_foo.Cls.test_other)\n"
            "Ran 60 tests in 0.1s\n"
            "FAILED (failures=1)\n"
        )
        cp = subprocess.CompletedProcess(["python3"], 1, "", collateral_py)
        with mock.patch.object(mod9551.subprocess, "run", return_value=cp):
            v, _, _ = mod9551.run_cells(expect_test="Cls.test_target")
        self.assertEqual(v, "ESCAPED(other tests failed: Cls.test_other)")

        crash_py = "Ran 60 tests in 0.1s\n"
        cp = subprocess.CompletedProcess(["python3"], 139, "", crash_py)
        with mock.patch.object(mod9551.subprocess, "run", return_value=cp):
            v, _, _ = mod9551.run_cells(expect_test="Cls.test_target")
        self.assertTrue(v.startswith("VOID(crash"), v)

        # #20913: skipped or absent target cells and under-min executed count must VOID.
        skipped_target_py = (
            "test_target (scripts.test_foo.Cls.test_target) ... skipped 'env missing'\n"
            "Ran 60 tests in 0.1s\n"
            "OK (skipped=1)\n"
        )
        v, _, executed = lib.score_python_unittest_output(
            "", skipped_target_py, 0, expect_test="Cls.test_target", min_tests=50
        )
        self.assertTrue(v.startswith("VOID(target cell skipped"), v)
        self.assertEqual(executed, 59)

        absent_target_py = (
            "test_other (scripts.test_foo.Cls.test_other) ... ok\n"
            "Ran 60 tests in 0.1s\n"
            "OK\n"
        )
        v, _, _ = lib.score_python_unittest_output(
            "", absent_target_py, 0, expect_test="Cls.test_target", min_tests=50
        )
        self.assertTrue(v.startswith("VOID(target cell did not execute"), v)

        many_skips_py = (
            "test_target (scripts.test_foo.Cls.test_target) ... ok\n"
            "Ran 60 tests in 0.1s\n"
            "OK (skipped=20)\n"
        )
        v, _, executed = lib.score_python_unittest_output(
            "", many_skips_py, 0, expect_test="Cls.test_target", min_tests=50
        )
        self.assertTrue(v.startswith("VOID(executed=40"), v)
        self.assertEqual(executed, 40)

        observed_pass_py = (
            "test_target (scripts.test_foo.Cls.test_target)\n"
            "Docstring description ... ok\n"
            "Ran 60 tests in 0.1s\n"
            "OK\n"
        )
        v, _, executed = lib.score_python_unittest_output(
            "", observed_pass_py, 0, expect_test="Cls.test_target", min_tests=50
        )
        self.assertEqual(v, "ESCAPED")
        self.assertEqual(executed, 60)


if __name__ == "__main__":
    unittest.main()
