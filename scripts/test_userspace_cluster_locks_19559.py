#!/usr/bin/env python3
"""Hermetic behavioral & regression tests for #19559 cluster locks and guards.

Verifies:
  1. scripts/userspace-phase-cycle.sh:
     - refuses --push on master, main, detached HEAD, and dirty trees before locking;
     - refuses empty/missing --env before locking (also verified for GRE validator);
     - works when invoked via relative path from scripts/ (non-repo CWD);
     - never pushes by default;
     - never pushes when validation fails even with --push;
     - pushes a feature branch only AFTER deploy + validation succeed (origin empty
       during VALIDATE) and refuses if HEAD or branch changed mid-run;
     - executes deploy + validation inside ONE continuous #1875 cluster lock cell
       (identical XPF_CLUSTER_LOCK_HELD and XPF_CLUSTER_EPOCH across both);
     - aborts before validation if the deployed xpfd build SHA changes.
  2. All five scripts/userspace-*.sh validators serialize under the #1875 cluster
     lock (queue + exit 75 under XPF_CLUSTER_LOCK_TIMEOUT=1 when the lock is held),
     direct execution of userspace-ha-failover-validation.sh cannot bypass the
     lock even with HA_ASSURANCE_SOURCE_ONLY=1 (while sourcing remains lock-free),
     and userspace-ha-validation.sh --dry-run-matrix remains lock-free.
  3. scripts/userspace-perf-compare.sh aborts before iperf3/perf sampling when
     xpfd's SHA256 changes after lock acquisition.
  4. Static pins on all five scripts (cluster-cell.sh, cluster-build-identity.sh,
     absolute SCRIPT_DIR self-reexec path, no lock-stripping sg wrapper around
     apply-cos-config.sh), both .codex/skills docs, and docs/userspace-ha-validation.md.
"""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
INCUS_DIR = PROJECT_ROOT / "test" / "incus"
SHIMS_DIR = PROJECT_ROOT / "test" / "support" / "host-bin-shims"

USERSPACE_SCRIPTS = (
    "scripts/userspace-phase-cycle.sh",
    "scripts/userspace-ha-validation.sh",
    "scripts/userspace-native-gre-validation.sh",
    "scripts/userspace-ha-failover-validation.sh",
    "scripts/userspace-perf-compare.sh",
)

CLEAN_LOCK_ENV_KEYS = (
    "BPFRX_CLUSTER_ENV",
    "XPF_CLUSTER_LOCK",
    "XPF_CLUSTER_OWNER",
    "XPF_CLUSTER_EPOCH",
    "XPF_CLUSTER_LOCK_HELD",
    "XPF_CLUSTER_CELL_LOCK_CHECKED",
    "XPF_CLUSTER_SETUP_LOCK_CHECKED",
    "XPF_APPLY_COS_LOCK_CHECKED",
    "XPF_CLUSTER_BUILD_BASELINE",
    "XPF_CLUSTER_BUILD_BIN",
    "XPF_CLUSTER_BUILD_PROBE",
    "XPF_CLUSTER_WRAPPER_TARGETS",
    "XPF_CLUSTER_APT_QUIET",
    "XPF_CLUSTER_LOCK_TIMEOUT",
    "XPF_WITH_CLUSTER_TEST_MODE",
    "XPF_WITH_CLUSTER_TEST_ROOT",
    "HA_ASSURANCE_SOURCE_ONLY",
)


def _write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _clean_env(bin_dir: Path, lock_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in CLEAN_LOCK_ENV_KEYS:
        env.pop(key, None)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    env["XPF_CLUSTER_LOCK"] = str(lock_dir / "cluster.lock")
    env["XPF_CLUSTER_OWNER"] = str(lock_dir / "cluster.owner")
    env["XPF_CLUSTER_EPOCH"] = str(lock_dir / "cluster.epoch")
    env["XPF_WITH_CLUSTER_TEST_MODE"] = "1"
    return env


def _write_mock_incus(
    bin_dir: Path,
    *,
    sha_file: Path | None = None,
    sha_snippet: str | None = None,
    static_sha: str = "1" * 64,
    log_file: Path | None = None,
    extra_case: str = "",
) -> None:
    if sha_snippet is not None:
        resolved_sha = sha_snippet
    elif sha_file is not None:
        resolved_sha = f'cat "{sha_file}"'
    else:
        resolved_sha = f'printf "{static_sha}  /usr/local/sbin/xpfd\\n"'
    log_snippet = f'printf "%s\\n" "$*" >> "{log_file}"' if log_file else ":"
    body = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"{log_snippet}\n"
        'if [[ "${1:-}" == "list" ]]; then\n'
        '    if [[ "${2:-}" == *: ]]; then name="${3:-}"; else name="${2#*:}"; fi\n'
        '    printf \'[{"name":"%s","type":"virtual-machine"}]\\n\' "$name"\n'
        "    exit 0\n"
        "fi\n"
        'if [[ "$*" == *"/proc/sys/kernel/random/boot_id"* ]]; then\n'
        "    printf '00000000-0000-0000-0000-000000000001\\n'\n"
        "    exit 0\n"
        "fi\n"
        'if [[ "$*" == *"sha256sum /usr/local/sbin/xpfd"* ]]; then\n'
        f"    {resolved_sha}\n"
        "    exit 0\n"
        "fi\n"
        'if [[ "${1:-}" == "file" ]]; then\n'
        "    exit 0\n"
        "fi\n"
        'target="${2:-}"\n'
        'cmd="${6:-}"\n'
        'case "$cmd" in\n'
        f"{extra_case}\n"
        "*)\n"
        "    ;;\n"
        "esac\n"
        "exit 0\n"
    )
    _write_executable(bin_dir / "incus", body)


def _event_field(line: str, name: str) -> str:
    for tok in line.split():
        if tok.startswith(f"{name}="):
            return tok.split("=", 1)[1]
    return ""


def _setup_phase_cycle_sandbox(
    tmp_path: Path,
    *,
    branch: str = "fix/19559-test",
    detached: bool = False,
    validation_rc: int = 0,
    mutate_sha_after_deploy: bool = False,
    validation_hook: str = "",
) -> tuple[Path, Path, Path, Path]:
    """Build a hermetic repo copy for userspace-phase-cycle.sh."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "test" / "incus").mkdir(parents=True)
    (repo / "test" / "support" / "host-bin-shims").mkdir(parents=True)

    shutil.copy2(
        SCRIPTS_DIR / "userspace-phase-cycle.sh",
        repo / "scripts" / "userspace-phase-cycle.sh",
    )
    shutil.copy2(SCRIPTS_DIR / "mark-test-vm.sh", repo / "scripts" / "mark-test-vm.sh")
    for name in (
        "cluster-cell.sh",
        "cluster-lock.sh",
        "cluster-build-identity.sh",
        "with-cluster.sh",
        "vm-target-guard.sh",
        "cluster-env.sh",
        "loss-userspace-cluster.env",
        "xpf-testguard-boot-proof.service",
    ):
        shutil.copy2(INCUS_DIR / name, repo / "test" / "incus" / name)
    for shim in SHIMS_DIR.iterdir():
        if shim.is_file():
            shutil.copy2(
                shim, repo / "test" / "support" / "host-bin-shims" / shim.name
            )

    events_log = tmp_path / "events.log"
    sha_file = tmp_path / "xpfd.sha"
    sha_file.write_text(f"{'a' * 64}  /usr/local/sbin/xpfd\n", encoding="utf-8")

    origin = tmp_path / "origin.git"

    mutate_block = ""
    if mutate_sha_after_deploy:
        mutate_block = f'printf "{"c" * 64}  /usr/local/sbin/xpfd\\n" > "{sha_file}"\n'
    _write_executable(
        repo / "test" / "incus" / "cluster-setup.sh",
        textwrap.dedent(
            f"""\
            #!/usr/bin/env bash
            set -euo pipefail
            SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
            source "${{SCRIPT_DIR}}/cluster-lock.sh"
            source "${{SCRIPT_DIR}}/cluster-build-identity.sh"
            xpf_cluster_lock_held || {{ echo "deploy ran unlocked!" >&2; exit 91; }}
            epoch="$(cat "${{XPF_CLUSTER_EPOCH}}" 2>/dev/null || true)"
            printf 'DEPLOY args=%s held=%s epoch=%s env=%s\\n' "$*" "${{XPF_CLUSTER_LOCK_HELD:-}}" "$epoch" "${{BPFRX_CLUSTER_ENV:-}}" >> "{events_log}"
            printf '{"b" * 64}  /usr/local/sbin/xpfd\\n' > "{sha_file}"
            xpf_cluster_rebaseline_build
            {mutate_block}
            """
        ),
    )

    _write_executable(
        repo / "scripts" / "userspace-ha-validation.sh",
        textwrap.dedent(
            f"""\
            #!/usr/bin/env bash
            set -euo pipefail
            PROJECT_ROOT="$(cd "$(dirname "${{BASH_SOURCE[0]}}")/.." && pwd)"
            source "${{PROJECT_ROOT}}/test/incus/cluster-lock.sh"
            xpf_cluster_lock_held || {{ echo "validation ran unlocked!" >&2; exit 92; }}
            epoch="$(cat "${{XPF_CLUSTER_EPOCH}}" 2>/dev/null || true)"
            origin_refs="$(git --git-dir "{origin}" for-each-ref | wc -l | tr -d ' ')"
            printf 'VALIDATE args=%s held=%s epoch=%s origin_refs=%s env=%s\\n' "$*" "${{XPF_CLUSTER_LOCK_HELD:-}}" "$epoch" "$origin_refs" "${{BPFRX_CLUSTER_ENV:-}}" >> "{events_log}"
            {validation_hook}
            exit {validation_rc}
            """
        ),
    )

    subprocess.run(
        ["git", "init", "--bare", str(origin)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["git", "init", "-b", branch, str(repo)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "remote", "add", "origin", str(origin)], check=True
    )
    (repo / "README.md").write_text("sandbox\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if detached:
        subprocess.run(
            ["git", "-C", str(repo), "checkout", "--detach", "HEAD"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_executable(bin_dir / "getent", "#!/bin/sh\nexit 2\n")
    _write_mock_incus(bin_dir, sha_file=sha_file)
    return repo, origin, bin_dir, events_log


def _origin_refs(origin: Path) -> str:
    return subprocess.run(
        ["git", "--git-dir", str(origin), "for-each-ref"],
        text=True,
        stdout=subprocess.PIPE,
        check=True,
    ).stdout.strip()


class UserspaceClusterLocks19559Tests(unittest.TestCase):
    def test_phase_cycle_refuses_push_on_protected_detached_and_dirty_trees_before_lock(self) -> None:
        cases = (
            ("master", False, False, "refusing --push on protected or detached branch"),
            ("main", False, False, "refusing --push on protected or detached branch"),
            ("feature-detached", True, False, "refusing --push on protected or detached branch"),
            ("fix/19559-dirty", False, True, "refusing --push with a dirty working tree"),
        )
        for branch, detached, dirty, expected_err in cases:
            with self.subTest(branch=branch, detached=detached, dirty=dirty):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    repo, origin, bin_dir, events_log = _setup_phase_cycle_sandbox(
                        tmp_path, branch=branch, detached=detached
                    )
                    if dirty:
                        (repo / "uncommitted.txt").write_text("dirty\n", encoding="utf-8")
                    lock_dir = tmp_path / "locks"
                    lock_dir.mkdir()
                    env = _clean_env(bin_dir, lock_dir)

                    res = subprocess.run(
                        [str(repo / "scripts" / "userspace-phase-cycle.sh"), "--push"],
                        cwd=repo,
                        env=env,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(
                        res.returncode, 2, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
                    )
                    self.assertIn(expected_err, res.stderr)
                    self.assertFalse(
                        events_log.exists(), "must not deploy or validate on refused --push"
                    )
                    self.assertFalse(
                        (lock_dir / "cluster.epoch").exists(),
                        "must refuse before acquiring cluster lock",
                    )
                    self.assertFalse(
                        (lock_dir / "cluster.lock").exists(),
                        "must refuse before creating cluster lock",
                    )
                    self.assertEqual(_origin_refs(origin), "")

    def test_phase_cycle_relative_cwd_invocation_from_scripts_dir(self) -> None:
        for extra_args in (["--fast"], ["--env", "../test/incus/loss-userspace-cluster.env", "--fast"]):
            with self.subTest(args=extra_args):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    repo, _origin, bin_dir, events_log = _setup_phase_cycle_sandbox(
                        tmp_path, branch="fix/19559-relcwd"
                    )
                    lock_dir = tmp_path / "locks"
                    lock_dir.mkdir()
                    env = _clean_env(bin_dir, lock_dir)

                    res = subprocess.run(
                        ["./userspace-phase-cycle.sh", *extra_args],
                        cwd=repo / "scripts",
                        env=env,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(
                        res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
                    )
                    lines = events_log.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(len(lines), 2, f"expected deploy + validate: {lines}")
                    self.assertEqual(_event_field(lines[0], "held"), _event_field(lines[1], "held"))
                    self.assertEqual(_event_field(lines[0], "epoch"), _event_field(lines[1], "epoch"))

    def test_phase_cycle_and_gre_reject_empty_or_missing_env_before_locking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            _write_executable(bin_dir / "getent", "#!/bin/sh\nexit 2\n")
            _write_mock_incus(bin_dir)
            _write_executable(
                bin_dir / "git",
                "#!/usr/bin/env bash\nprintf 'fix/19559-env-check\\n'\n",
            )
            for script_rel in (
                "scripts/userspace-phase-cycle.sh",
                "scripts/userspace-native-gre-validation.sh",
                "scripts/userspace-ha-validation.sh",
                "scripts/userspace-ha-failover-validation.sh",
            ):
                for bad_env in ("", str(tmp_path / "does-not-exist.env")):
                    with self.subTest(script=script_rel, env_arg=bad_env):
                        lock_dir = tmp_path / f"locks-{Path(script_rel).stem}-{len(bad_env)}"
                        lock_dir.mkdir(exist_ok=True)
                        env = _clean_env(bin_dir, lock_dir)
                        res = subprocess.run(
                            ["bash", str(PROJECT_ROOT / script_rel), "--env", bad_env],
                            cwd=PROJECT_ROOT,
                            env=env,
                            text=True,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            check=False,
                            timeout=15,
                        )
                        self.assertEqual(
                            res.returncode,
                            2,
                            f"{script_rel} --env {bad_env!r} expected rc=2, got {res.returncode}\nstderr:\n{res.stderr}",
                        )
                        self.assertIn("missing or empty cluster env file", res.stderr)
                        self.assertFalse((lock_dir / "cluster.lock").exists())
                        self.assertFalse((lock_dir / "cluster.epoch").exists())

    def test_phase_cycle_runs_deploy_and_validation_in_one_lock_cell_without_pushing_by_default(self) -> None:
        for branch in ("master", "fix/19559-feature"):
            with self.subTest(branch=branch):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    repo, origin, bin_dir, events_log = _setup_phase_cycle_sandbox(
                        tmp_path, branch=branch
                    )
                    lock_dir = tmp_path / "locks"
                    lock_dir.mkdir()
                    env = _clean_env(bin_dir, lock_dir)

                    res = subprocess.run(
                        [str(repo / "scripts" / "userspace-phase-cycle.sh"), "--fast", "--perf"],
                        cwd=repo,
                        env=env,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(
                        res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
                    )
                    lines = events_log.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(len(lines), 2, f"expected deploy + validate, got: {lines}")
                    self.assertTrue(lines[0].startswith("DEPLOY args=deploy all "))
                    self.assertTrue(lines[1].startswith("VALIDATE args=--env "))
                    self.assertIn("--fast", lines[1])
                    self.assertIn("--perf", lines[1])

                    self.assertNotEqual(_event_field(lines[0], "held"), "")
                    self.assertEqual(
                        _event_field(lines[0], "held"),
                        _event_field(lines[1], "held"),
                        f"deploy and validation split across lock holders: {lines}",
                    )
                    self.assertNotEqual(_event_field(lines[0], "epoch"), "")
                    self.assertEqual(
                        _event_field(lines[0], "epoch"),
                        _event_field(lines[1], "epoch"),
                        f"deploy and validation split across lock epochs: {lines}",
                    )
                    self.assertEqual(_origin_refs(origin), "")

    def test_phase_cycle_push_flag_pushes_only_after_validation_passes(self) -> None:
        # 1. Validation fails -> no push even with --push.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo, origin, bin_dir, events_log = _setup_phase_cycle_sandbox(
                tmp_path, branch="fix/19559-fail", validation_rc=1
            )
            lock_dir = tmp_path / "locks"
            lock_dir.mkdir()
            env = _clean_env(bin_dir, lock_dir)

            res = subprocess.run(
                [str(repo / "scripts" / "userspace-phase-cycle.sh"), "--push"],
                cwd=repo,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            self.assertEqual(res.returncode, 1, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}")
            lines = events_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(_event_field(lines[1], "origin_refs"), "0")
            self.assertEqual(_origin_refs(origin), "")

        # 2. Validation succeeds -> origin is STILL empty during VALIDATE,
        #    DEPLOY & VALIDATE share held/epoch, and push lands after VALIDATE.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo, origin, bin_dir, events_log = _setup_phase_cycle_sandbox(
                tmp_path, branch="fix/19559-pass", validation_rc=0
            )
            lock_dir = tmp_path / "locks"
            lock_dir.mkdir()
            env = _clean_env(bin_dir, lock_dir)

            res = subprocess.run(
                [str(repo / "scripts" / "userspace-phase-cycle.sh"), "--push"],
                cwd=repo,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}")
            lines = events_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2, f"expected DEPLOY + VALIDATE: {lines}")
            self.assertTrue(lines[0].startswith("DEPLOY "))
            self.assertTrue(lines[1].startswith("VALIDATE "))
            self.assertEqual(_event_field(lines[0], "held"), _event_field(lines[1], "held"))
            self.assertEqual(_event_field(lines[0], "epoch"), _event_field(lines[1], "epoch"))
            self.assertEqual(
                _event_field(lines[1], "origin_refs"),
                "0",
                f"origin must still be empty during VALIDATE: {lines}",
            )
            self.assertIn("refs/heads/fix/19559-pass", _origin_refs(origin))

    def test_phase_cycle_push_refuses_mid_run_head_or_branch_mutation(self) -> None:
        cases = (
            (
                "head-changed",
                'git -C "$PROJECT_ROOT" commit --allow-empty -qm "mid-run-mutation"',
                "HEAD changed during validation",
            ),
            (
                "switched-to-master",
                'git -C "$PROJECT_ROOT" checkout -qb master',
                "refusing post-validation push on protected or detached branch 'master'",
            ),
            (
                "switched-to-detached",
                'git -C "$PROJECT_ROOT" checkout -q --detach HEAD',
                "refusing post-validation push on protected or detached branch 'HEAD'",
            ),
            (
                "switched-to-different-branch-same-sha",
                'git -C "$PROJECT_ROOT" checkout -qb fix/19559-other',
                "branch changed during validation",
            ),
        )
        for label, hook, expected_err in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    repo, origin, bin_dir, _events_log = _setup_phase_cycle_sandbox(
                        tmp_path,
                        branch="fix/19559-orig",
                        validation_rc=0,
                        validation_hook=hook,
                    )
                    lock_dir = tmp_path / "locks"
                    lock_dir.mkdir()
                    env = _clean_env(bin_dir, lock_dir)

                    res = subprocess.run(
                        [str(repo / "scripts" / "userspace-phase-cycle.sh"), "--push"],
                        cwd=repo,
                        env=env,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(
                        res.returncode, 2, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}"
                    )
                    self.assertIn(expected_err, res.stderr)
                    self.assertEqual(_origin_refs(origin), "")

    def test_phase_cycle_aborts_if_build_changes_between_deploy_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo, _origin, bin_dir, events_log = _setup_phase_cycle_sandbox(
                tmp_path, branch="fix/19559-drift", mutate_sha_after_deploy=True
            )
            lock_dir = tmp_path / "locks"
            lock_dir.mkdir()
            env = _clean_env(bin_dir, lock_dir)

            res = subprocess.run(
                [str(repo / "scripts" / "userspace-phase-cycle.sh")],
                cwd=repo,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("BUILD CHANGED", res.stderr)
            self.assertIn("Refusing to measure", res.stderr)
            lines = events_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1, f"validation must not run after build drift: {lines}")
            self.assertTrue(lines[0].startswith("DEPLOY "))

    def test_all_five_userspace_validators_queue_behind_held_cluster_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            lock_dir = tmp_path / "locks"
            bin_dir.mkdir()
            lock_dir.mkdir()
            _write_executable(bin_dir / "getent", "#!/bin/sh\nexit 2\n")
            _write_mock_incus(bin_dir)
            _write_executable(
                bin_dir / "git",
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    if [[ "$*" == *"--abbrev-ref"* ]]; then
                        printf 'fix/19559-queue-test\\n'
                        exit 0
                    fi
                    if [[ "$*" == *"rev-parse HEAD"* ]]; then
                        printf 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\\n'
                        exit 0
                    fi
                    exit 0
                    """
                ),
            )

            lock_path = lock_dir / "cluster.lock"
            lock_path.touch()
            owner_path = lock_dir / "cluster.owner"
            owner_path.write_text(
                f"{os.getpid()} 2026-12-06T00:00:00Z test branch 0:0 held-by-19559-test\n",
                encoding="utf-8",
            )
            env_file = INCUS_DIR / "loss-userspace-cluster.env"

            with open(lock_path, "r") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    cases: list[tuple[str, list[str], dict[str, str]]] = [
                        (
                            "scripts/userspace-phase-cycle.sh",
                            ["--env", str(env_file), "--fast"],
                            {},
                        ),
                        (
                            "scripts/userspace-ha-validation.sh",
                            ["--env", str(env_file), "--fast"],
                            {},
                        ),
                        (
                            "scripts/userspace-native-gre-validation.sh",
                            ["--env", str(env_file)],
                            {},
                        ),
                        (
                            "scripts/userspace-ha-failover-validation.sh",
                            ["--env", str(env_file)],
                            {},
                        ),
                        (
                            "scripts/userspace-ha-failover-validation.sh (direct with HA_ASSURANCE_SOURCE_ONLY=1)",
                            ["--env", str(env_file)],
                            {"HA_ASSURANCE_SOURCE_ONLY": "1"},
                        ),
                        (
                            "scripts/userspace-perf-compare.sh",
                            ["--env", str(env_file), "--duration", "4"],
                            {"OUTPUT_DIR": str(tmp_path / "perf-out")},
                        ),
                    ]
                    for label, args, extra in cases:
                        script_rel = label.split(" ", 1)[0]
                        with self.subTest(script=label):
                            env = _clean_env(bin_dir, lock_dir)
                            env["XPF_CLUSTER_LOCK_TIMEOUT"] = "1"
                            env.update(extra)
                            res = subprocess.run(
                                ["bash", str(PROJECT_ROOT / script_rel), *args],
                                cwd=PROJECT_ROOT,
                                env=env,
                                text=True,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                check=False,
                                timeout=15,
                            )
                            self.assertEqual(
                                res.returncode,
                                75,
                                f"{label} did not queue/timeout behind held lock (rc={res.returncode})\n"
                                f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}",
                            )
                            self.assertIn(
                                "lock not acquired within XPF_CLUSTER_LOCK_TIMEOUT=1s",
                                res.stderr,
                            )

                    # Sourcing userspace-ha-failover-validation.sh with HA_ASSURANCE_SOURCE_ONLY=1
                    # must stay lock-free so ha-assurance-selftest.sh still works under a held lock.
                    env = _clean_env(bin_dir, lock_dir)
                    env["XPF_CLUSTER_LOCK_TIMEOUT"] = "1"
                    env["HA_ASSURANCE_SOURCE_ONLY"] = "1"
                    env["BPFRX_CLUSTER_ENV"] = str(env_file)
                    res_src = subprocess.run(
                        [
                            "bash",
                            "-c",
                            'p="$1"; shift; source "$p"',
                            "_",
                            str(PROJECT_ROOT / "scripts" / "userspace-ha-failover-validation.sh"),
                        ],
                        cwd=PROJECT_ROOT,
                        env=env,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=15,
                    )
                    self.assertEqual(
                        res_src.returncode,
                        0,
                        f"sourcing userspace-ha-failover-validation.sh failed:\n{res_src.stderr}",
                    )

                    # userspace-ha-validation.sh --dry-run-matrix must also stay
                    # lock-free while the cluster lock is held.
                    env_dry = _clean_env(bin_dir, lock_dir)
                    env_dry["XPF_CLUSTER_LOCK_TIMEOUT"] = "1"
                    env_dry.update({"RUNS": "1", "DURATION": "1", "PARALLEL": "1"})
                    res_dry = subprocess.run(
                        [
                            "bash",
                            str(PROJECT_ROOT / "scripts" / "userspace-ha-validation.sh"),
                            "--env",
                            str(env_file),
                            "--dry-run-matrix",
                        ],
                        cwd=PROJECT_ROOT,
                        env=env_dry,
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=15,
                    )
                    self.assertEqual(
                        res_dry.returncode,
                        0,
                        f"--dry-run-matrix blocked under held lock:\n{res_dry.stderr}",
                    )
                    self.assertIn("smoke fast complete: 2/2 cells passed", res_dry.stdout)
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def test_perf_compare_aborts_on_build_drift_before_sampling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            lock_dir = tmp_path / "locks"
            out_dir = tmp_path / "out"
            bin_dir.mkdir()
            lock_dir.mkdir()
            log_file = tmp_path / "incus.log"
            count_file = tmp_path / "sha.count"
            count_file.write_text("0\n", encoding="utf-8")

            _write_executable(bin_dir / "getent", "#!/bin/sh\nexit 2\n")
            _write_executable(bin_dir / "sleep", "#!/bin/sh\nexit 0\n")
            drift_sha = (
                f'c=$(cat "{count_file}"); c=$((c + 1)); printf "%s\\n" "$c" > "{count_file}"; '
                f'if (( c <= 2 )); then printf "{"1" * 64}  /usr/local/sbin/xpfd\\n"; '
                f'else printf "{"2" * 64}  /usr/local/sbin/xpfd\\n"; fi'
            )
            extra_case = textwrap.dedent(
                """\
                *"show chassis cluster data-plane statistics"*)
                    if [[ "$target" == *fw0 ]]; then
                        printf 'Forwarding armed: true\\nHA groups: rg1 active=true rg2 active=true\\n'
                    else
                        printf 'Forwarding armed: true\\nHA groups: rg1 active=false rg2 active=false\\n'
                    fi
                    ;;
                *"show class-of-service interface"*)
                    printf 'No class-of-service interfaces configured\\n'
                    ;;
                """
            )
            _write_mock_incus(
                bin_dir,
                sha_snippet=drift_sha,
                log_file=log_file,
                extra_case=extra_case,
            )

            env = _clean_env(bin_dir, lock_dir)
            env["OUTPUT_DIR"] = str(out_dir)
            res = subprocess.run(
                [
                    "bash",
                    str(PROJECT_ROOT / "scripts" / "userspace-perf-compare.sh"),
                    "--env",
                    str(INCUS_DIR / "loss-userspace-cluster.env"),
                    "--duration",
                    "4",
                ],
                cwd=PROJECT_ROOT,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("BUILD CHANGED", res.stderr)
            self.assertIn("Refusing to measure", res.stderr)
            calls = (
                log_file.read_text(encoding="utf-8").splitlines()
                if log_file.exists()
                else []
            )
            self.assertFalse(
                any("iperf3 " in c or "perf record" in c for c in calls),
                f"must refuse before running iperf3/perf record: {calls}",
            )

    def test_static_pins_for_scripts_and_docs(self) -> None:
        for rel in USERSPACE_SCRIPTS:
            text = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
            base = Path(rel).name
            with self.subTest(script=rel):
                self.assertIn('source "${_CELL_DIR}/cluster-cell.sh"', text)
                self.assertIn('source "${_CELL_DIR}/cluster-build-identity.sh"', text)
                self.assertIn(f'"${{SCRIPT_DIR}}/{base}"', text)
                self.assertIn("xpf_enter_destructive_cluster_cell ", text)
                self.assertIn("xpf_assert_cluster_build_unchanged", text)

        ha_val = (PROJECT_ROOT / "scripts" / "userspace-ha-validation.sh").read_text(
            encoding="utf-8"
        )
        self.assertNotIn(
            'printf -v cmd \'%q \' "${PROJECT_ROOT}/test/incus/apply-cos-config.sh"',
            ha_val,
        )

        ha_skill = (
            PROJECT_ROOT / ".codex" / "skills" / "userspace-ha-validation" / "SKILL.md"
        ).read_text(encoding="utf-8")
        self.assertNotIn("pushes the current branch, deploys", ha_skill)
        self.assertIn("#1875", ha_skill)
        self.assertIn("with-cluster.sh", ha_skill)
        self.assertIn("xpf_assert_cluster_build_unchanged", ha_skill)

        gre_skill = (
            PROJECT_ROOT / ".codex" / "skills" / "userspace-native-gre-iperf" / "SKILL.md"
        ).read_text(encoding="utf-8")
        self.assertIn("#1875", gre_skill)
        self.assertIn("with-cluster.sh", gre_skill)
        self.assertIn("xpf_assert_cluster_build_unchanged", gre_skill)

        ha_doc = PROJECT_ROOT / "docs" / "userspace-ha-validation.md"
        if ha_doc.exists():
            doc_text = ha_doc.read_text(encoding="utf-8")
            self.assertNotIn("2. push the current branch to GitHub", doc_text)
            self.assertIn("xpf_assert_cluster_build_unchanged", doc_text)

    def test_native_gre_arm_supported_runtime_arms_primary_vm_20575(self) -> None:
        gre_script = PROJECT_ROOT / "scripts" / "userspace-native-gre-validation.sh"
        src = gre_script.read_text(encoding="utf-8")
        m = re.search(r"^arm_supported_runtime\(\) \{.*?\n\}", src, re.M | re.S)
        self.assertIsNotNone(m, f"arm_supported_runtime not found in {gre_script}")
        fn_body = m.group(0)

        for primary_vm, standby_vm in (("loss:fw1", "loss:fw0"), ("loss:fw0", "loss:fw1")):
            with self.subTest(primary_vm=primary_vm):
                with tempfile.TemporaryDirectory() as tmp:
                    calls_file = Path(tmp) / "calls.txt"
                    armed_file = Path(tmp) / "armed.txt"
                    harness = textwrap.dedent(
                        f"""\
                        set -euo pipefail
                        FW0="loss:fw0"
                        FW1="loss:fw1"
                        PREFERRED_ACTIVE_RGS="1 2"
                        GRE_OUTER_REMOTE="172.16.80.1"
                        info() {{ :; }}
                        die() {{ echo "$*" >&2; exit 1; }}
                        primary_vm_for_rg() {{ echo "{primary_vm}"; }}
                        derive_outer_dev() {{ echo "ge-0-0-1"; }}
                        wait_for_userspace_vm() {{
                            local vm="$1"
                            [[ -f "{armed_file}" && "$(cat "{armed_file}")" == "$vm" ]]
                        }}
                        run_vm() {{
                            local vm="$1"
                            shift
                            printf '%s|%s\\n' "$vm" "$*" >> "{calls_file}"
                            if [[ "$*" == *"userspace forwarding arm"* ]]; then
                                printf '%s' "$vm" > "{armed_file}"
                            fi
                        }}
                        {fn_body}
                        arm_supported_runtime
                        printf 'ACTIVE_FW=%s\\n' "$ACTIVE_FW"
                        """
                    )
                    res = subprocess.run(
                        ["bash", "-c", harness],
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, f"stderr:\n{res.stderr}")
                    self.assertIn(f"ACTIVE_FW={primary_vm}", res.stdout)
                    calls = calls_file.read_text(encoding="utf-8").splitlines()
                    self.assertTrue(
                        any(c.startswith(f"{primary_vm}|") and "forwarding arm" in c for c in calls),
                        f"expected forwarding arm on {primary_vm}, got: {calls}",
                    )
                    self.assertFalse(
                        any(c.startswith(f"{standby_vm}|") for c in calls),
                        f"must never arm standby {standby_vm}, got: {calls}",
                    )


if __name__ == "__main__":
    unittest.main()
