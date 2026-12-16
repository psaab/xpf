#!/usr/bin/env python3
"""#13069 (deep-review D10-14): CoS fairness harness cluster-targeting
and capture-cleanup regressions.

Three defects are pinned here:

1. ``fairness-cos-throughput-headroom.sh`` and
   ``fairness-cos-class-sweep.sh`` hardcoded ``loss:xpf-userspace-fw0``,
   so whenever fw1 held the active RG (any failover) CoS was applied to
   — and dataplane telemetry was snapshot from — the STANDBY node. Both
   scripts must now resolve an unset target by probing the cluster
   candidates and fail closed when no active primary answers.
2. ``fairness-cos-class-sweep.sh`` installed no signal traps, so an
   interrupted sweep leaked the background ``/metrics`` scraper loop
   indefinitely (async commands ignore SIGINT/SIGQUIT, so even a
   terminal Ctrl-C on the process group left it alive).
3. The headroom restore path carried the sweep's ``--symmetric``
   direction flags, leaving reverse source-port classification terms
   installed for every later test suite (covered together with the
   active-primary selection in ``cos_port_grid_test.py``).

Every test here runs the REAL shell scripts against fake ``incus`` /
``apply-cos-config.sh`` / wrapper binaries, so each one is red on
pristine master and green only once the mechanisms above are gone.
"""

from __future__ import annotations

import os
import pathlib
import signal
import subprocess
import tempfile
import textwrap
import time
import unittest


HERE = pathlib.Path(__file__).resolve().parent
HEADROOM = HERE / "fairness-cos-throughput-headroom.sh"
CLASS_SWEEP = HERE / "fairness-cos-class-sweep.sh"

_ACTIVE_STATS = "\n".join(
    (
        "Enabled: true",
        "Forwarding supported: true",
        "HA groups: rg1 active=true",
    )
)
_STANDBY_STATS = "\n".join(
    (
        "Enabled: true",
        "Forwarding supported: false",
        "HA groups: rg1 active=false",
    )
)

_GREEN_WRAPPER = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    set -euo pipefail
    out_dir=
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --out-dir) out_dir=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
        esac
    done
    capture_file="$(dirname "$out_dir")/equal-flow/metrics-raw.prom"
    for _ in {1..100}; do
        if grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file" 2>/dev/null; then
            break
        fi
        sleep 0.02
    done
    if ! grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file"; then
        echo "class-sweep fixture did not observe a complete equal-flow scrape" >&2
        exit 1
    fi
    ts=$(($(date +%s) - 5))
    for sample in 1 2; do
        sample_dir="$out_dir/sample-$sample"
        mkdir -p "$sample_dir/artifacts"
        cat > "$sample_dir/artifacts/iperf-single.json" <<JSON
    {"start":{"timestamp":{"timesecs":$ts},"test_start":{"duration":120}}}
    JSON
    done
    cat > "$out_dir/summary.json" <<JSON
    {
      "verdict": "PASS",
      "observed_cov": {"mean": 0.1, "max": 0.2, "sample_stdev": 0.01},
      "cstruct": {"mean": 0.3},
      "gap": {"mean": -0.2, "max": -0.1},
      "samples": [
        {"sample": 1, "sample_dir": "$out_dir/sample-1", "verdict": "PASS", "aggregate_mbps": 500.0, "starved_flow_count": 0},
        {"sample": 2, "sample_dir": "$out_dir/sample-2", "verdict": "PASS", "aggregate_mbps": 500.0, "starved_flow_count": 0}
      ]
    }
    JSON
    """
)

# The interrupted-run wrapper: once the scraper writes a complete record
# it BLOCKS, so the sweep is provably mid-class (scraper live, wrapper
# foreground) when the test delivers its signal.
_BLOCKING_WRAPPER = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    set -euo pipefail
    out_dir=
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --out-dir) out_dir=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
        esac
    done
    capture_file="$(dirname "$out_dir")/equal-flow/metrics-raw.prom"
    for _ in {1..500}; do
        if grep -q '^# xpf_fairness_scrape_end timestamp=' "$capture_file" 2>/dev/null; then
            break
        fi
        sleep 0.02
    done
    sleep 5
    """
)

_FAKE_CURL = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    set -euo pipefail
    cat <<'PROM'
    xpf_userspace_cos_no_owner_binding_drops_total 0
    xpf_fairness_cos_active_flow_counts_truncated 0
    xpf_userspace_cos_active_flow_count{ifindex="14",queue_id="2"} 1
    xpf_fairness_equal_flow_estimate_valid{ifindex="14",queue_id="2"} 1
    xpf_fairness_equal_flow_sampled_active_workers{ifindex="14",queue_id="2"} 2
    xpf_fairness_equal_flow_unsampled_active_workers{ifindex="14",queue_id="2"} 0
    xpf_fairness_equal_flow_target_per_flow_bps{ifindex="14",queue_id="2"} 1000
    xpf_fairness_equal_flow_observed_bps{ifindex="14",queue_id="2"} 3000
    xpf_fairness_equal_flow_capped_bps{ifindex="14",queue_id="2"} 2000
    xpf_fairness_equal_flow_suppressed_bps{ifindex="14",queue_id="2"} 1000
    xpf_fairness_equal_flow_throughput_loss_ratio{ifindex="14",queue_id="2"} 0.3333333333
    xpf_fairness_equal_flow_worker_observed_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
    xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
    xpf_fairness_equal_flow_worker_cap_bps{ifindex="14",queue_id="2",worker_id="0"} 1000
    xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="14",queue_id="2",worker_id="0"} 0
    xpf_fairness_equal_flow_worker_observed_bps{ifindex="14",queue_id="2",worker_id="1"} 2000
    xpf_fairness_equal_flow_worker_observed_per_flow_bps{ifindex="14",queue_id="2",worker_id="1"} 2000
    xpf_fairness_equal_flow_worker_cap_bps{ifindex="14",queue_id="2",worker_id="1"} 1000
    xpf_fairness_equal_flow_worker_suppressed_bps{ifindex="14",queue_id="2",worker_id="1"} 1000
    PROM
    """
)


def _write_exec(path: pathlib.Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _has_complete_scrape(out_root: pathlib.Path) -> bool:
    for raw in out_root.glob("*/equal-flow/metrics-raw.prom"):
        try:
            if "# xpf_fairness_scrape_end timestamp=" in raw.read_text(encoding="utf-8"):
                return True
        except OSError:
            continue
    return False


class FairnessCosActiveFwTests(unittest.TestCase):
    maxDiff = None

    # ---- shared fakes -------------------------------------------------

    def _make_headroom_fakes(self, tmp_path: pathlib.Path) -> dict[str, pathlib.Path]:
        apply_log = tmp_path / "apply-args.txt"
        fake_apply = tmp_path / "apply-cos-config.sh"
        fake_sweep = tmp_path / "fairness-cos-class-sweep.sh"
        artifact_root = tmp_path / "artifacts"
        _write_exec(
            fake_apply,
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$APPLY_LOG\"\n",
        )
        _write_exec(
            fake_sweep,
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                mkdir -p "$ARTIFACT_ROOT"
                cat > "$ARTIFACT_ROOT/summary.tsv" <<'TSV'
                class\tport\tqueue_id\trate_bps\texit_status\tverdict\tmean_observed_cov\tmax_observed_cov\tstdev_observed_cov\tavg_mbps\tavg_rate_utilization\tavg_cstruct\tmean_gap\tmax_gap\tstarved_flows\tper_run_verdicts
                q8-iperf-18g\t5208\t8\t18000000000\t0\tPASS\t0.1\t0.1\t0\t1000\t0.1\t0.1\t0\t0\t0\tPASS
                TSV
                """
            ),
        )
        return {
            "apply_log": apply_log,
            "fake_apply": fake_apply,
            "fake_sweep": fake_sweep,
            "artifact_root": artifact_root,
        }

    def _make_fake_incus_detecting_fw1(
        self, tmp_path: pathlib.Path
    ) -> tuple[pathlib.Path, pathlib.Path]:
        """An incus stub that reports fw1 as the active primary."""
        incus_log = tmp_path / "incus-args.txt"
        fake_incus = tmp_path / "incus"
        _write_exec(
            fake_incus,
            textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                printf '%s\\n' "$*" >> "$INCUS_LOG"
                case "$*" in
                    *"show chassis cluster data-plane statistics"*)
                        case "$2" in
                            *fw1) printf '%s\\n' '{_ACTIVE_STATS}' ;;
                            *) printf '%s\\n' '{_STANDBY_STATS}' ;;
                        esac
                        ;;
                    *"cat "*) printf '{{}}\\n' ;;
                esac
                """
            ),
        )
        return fake_incus, incus_log

    def _make_fake_incus_failing(
        self, tmp_path: pathlib.Path
    ) -> tuple[pathlib.Path, pathlib.Path]:
        """An incus stub whose ACTIVE-PRIMARY PROBE fails (cluster
        unreachable) while ordinary exec commands still work — isolating
        "cannot tell which node forwards" (must fail closed) from "node
        pinned by the operator" (must run to completion)."""
        incus_log = tmp_path / "incus-args.txt"
        fake_incus = tmp_path / "incus"
        _write_exec(
            fake_incus,
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                printf '%s\\n' "$*" >> "$INCUS_LOG"
                case "$*" in
                    *"sh -lc cli"*) exit 0 ;;
                    *"cli -c show chassis cluster data-plane statistics"*)
                        echo "error: cluster unreachable" >&2
                        exit 1
                        ;;
                    *"cat "*) printf '{}\\n' ;;
                esac
                """
            ),
        )
        return fake_incus, incus_log

    def _make_sweep_fakes(
        self, tmp_path: pathlib.Path, *, wrapper_body: str = _GREEN_WRAPPER
    ) -> dict[str, pathlib.Path]:
        """Wrapper/harness/eval/curl fakes mirroring the green sweep e2e tests."""
        fake_wrapper = tmp_path / "fake-wrapper.sh"
        fake_harness = tmp_path / "fake-harness.sh"
        fake_eval = tmp_path / "fake-eval"
        fake_curl = tmp_path / "curl"
        out_root = tmp_path / "sweep"
        _write_exec(fake_wrapper, wrapper_body)
        _write_exec(fake_harness, "#!/usr/bin/env bash\nexit 0\n")
        _write_exec(fake_eval, "#!/usr/bin/env bash\nexit 0\n")
        _write_exec(fake_curl, _FAKE_CURL)
        return {
            "fake_wrapper": fake_wrapper,
            "fake_harness": fake_harness,
            "fake_eval": fake_eval,
            "fake_curl": fake_curl,
            "out_root": out_root,
        }

    def _sweep_env(
        self, tmp_path: pathlib.Path, fakes: dict[str, pathlib.Path], **extra: str
    ) -> dict[str, str]:
        env = {
            **os.environ,
            # #8136: the REAL sweep runs against FAKE targets, so the
            # harness's live target-service precheck is inapplicable here.
            "SKIP_TARGET_PRECHECK": "1",
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "ARTIFACT_ROOT": str(fakes["out_root"]),
            "CLASS_FILTER": "q2",
            "COS_IFINDEX": "14",
            "IPERF_LAUNCH_ARG_2": "loss:cluster-userspace-host",
            "WRAPPER": str(fakes["fake_wrapper"]),
            "HARNESS": str(fakes["fake_harness"]),
            "FAIRNESS_EVAL": str(fakes["fake_eval"]),
            "WARMUP": "0",
            "EQUAL_FLOW_ESTIMATOR_WINDOW_SECS": "0",
            "FINAL_BURST": "0",
        }
        env.pop("BPFRX_CLUSTER_ENV", None)
        env.pop("DATAPLANE_VM", None)
        env.pop("TARGET_VM", None)
        env.update(extra)
        return env

    # ---- headroom: active-primary targeting ---------------------------

    def test_headroom_fails_closed_when_no_active_primary_answers(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_headroom_fakes(tmp_path)
            fake_incus, incus_log = self._make_fake_incus_failing(tmp_path)
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                "APPLY_LOG": str(fakes["apply_log"]),
                "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                "COS_IFINDEX": "14",
                "METRICS_URL": "http://127.0.0.1:8080/metrics",
                "SWEEP": str(fakes["fake_sweep"]),
                "INCUS_LOG": str(incus_log),
            }
            env.pop("BPFRX_CLUSTER_ENV", None)
            env.pop("TARGET_VM", None)
            result = subprocess.run(
                [str(HEADROOM)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(
                "unable to detect the active primary firewall", result.stderr
            )
            # Fail-closed means the CoS fixture was never spent: no apply
            # ran against a guessed node.
            self.assertFalse(
                fakes["apply_log"].exists(), "apply ran against a guessed node anyway"
            )

    def test_headroom_explicit_target_vm_skips_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_headroom_fakes(tmp_path)
            # No incus on PATH at all: an operator-pinned TARGET_VM must
            # not depend on cluster probing.
            env = {
                **os.environ,
                "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                "APPLY_LOG": str(fakes["apply_log"]),
                "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                "COS_IFINDEX": "14",
                "METRICS_URL": "http://127.0.0.1:8080/metrics",
                "SWEEP": str(fakes["fake_sweep"]),
                "TARGET_VM": "loss:xpf-userspace-fw9",
            }
            env.pop("BPFRX_CLUSTER_ENV", None)
            result = subprocess.run(
                [str(HEADROOM)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = fakes["apply_log"].read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                lines,
                [
                    "--symmetric loss:xpf-userspace-fw9",
                    "--symmetric --surplus-sharing loss:xpf-userspace-fw9",
                    "loss:xpf-userspace-fw9",
                ],
            )

    # ---- sweep: active-primary dataplane telemetry ---------------------

    def test_sweep_snapshots_dataplane_from_detected_active_primary(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            fake_incus, incus_log = self._make_fake_incus_detecting_fw1(tmp_path)
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="1",
                INCUS_LOG=str(incus_log),
            )
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            incus_lines = incus_log.read_text(encoding="utf-8").splitlines()
            # Detection probed fw0 first (it answered standby)...
            self.assertIn(
                "exec loss:xpf-userspace-fw0 -- cli -c show chassis cluster "
                "data-plane statistics",
                incus_lines,
            )
            # ...but every dataplane snapshot came from the active primary.
            self.assertTrue(
                any(
                    line.startswith("exec loss:xpf-userspace-fw1 -- sh -lc")
                    for line in incus_lines
                ),
                f"no fw1 dataplane capture in {incus_lines}",
            )
            self.assertFalse(
                any(
                    line.startswith("exec loss:xpf-userspace-fw0 -- sh -lc")
                    for line in incus_lines
                ),
                f"standby fw0 captured dataplane telemetry: {incus_lines}",
            )
            summary_md = (fakes["out_root"] / "summary.md").read_text(encoding="utf-8")
            self.assertIn("loss:xpf-userspace-fw1", summary_md)

    def test_sweep_fails_closed_when_no_active_primary_answers(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            fake_incus, incus_log = self._make_fake_incus_failing(tmp_path)
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="1",
                INCUS_LOG=str(incus_log),
            )
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(
                "unable to detect the active primary firewall for dataplane capture",
                result.stderr,
            )
            # Fail-closed happens before any class work or dataplane capture is spent.
            self.assertEqual(
                list(fakes["out_root"].glob("q*")),
                [],
                "sweep ran a class despite no primary",
            )
            self.assertFalse(
                (fakes["out_root"] / "dataplane").exists(),
                "sweep captured dataplane telemetry despite no primary",
            )

    def test_sweep_explicit_dataplane_vm_skips_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            fake_incus, incus_log = self._make_fake_incus_failing(tmp_path)
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="1",
                DATAPLANE_VM="loss:xpf-userspace-fw9",
                INCUS_LOG=str(incus_log),
            )
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            incus_lines = incus_log.read_text(encoding="utf-8").splitlines()
            self.assertTrue(
                any(
                    line.startswith("exec loss:xpf-userspace-fw9 -- sh -lc")
                    for line in incus_lines
                ),
                f"no fw9 dataplane capture in {incus_lines}",
            )

    # ---- sweep: interrupted runs must not leak the scraper loop --------

    def _find_scraper_pid(self, sweep_pid: int) -> int | None:
        """The background scrape_equal_flow_metrics subshell: a direct
        child of the sweep whose argv is still the sweep script itself
        (the foreground wrapper has its own fake-wrapper.sh argv)."""
        for entry in pathlib.Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat = entry.joinpath("stat").read_text(encoding="utf-8")
                ppid = int(stat[stat.rfind(")") + 2 :].split()[1])
                if ppid != sweep_pid:
                    continue
                cmdline = entry.joinpath("cmdline").read_bytes()
                if b"fairness-cos-class-sweep.sh" in cmdline:
                    return int(entry.name)
            except (OSError, ValueError, IndexError):
                continue
        return None

    def _assert_process_gone(self, pid: int, timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        self.fail(f"process {pid} (metrics scraper) survived the sweep exit")

    def _run_interrupted_sweep(self, deliver: str) -> int:
        """Start the sweep with the blocking wrapper, wait until the
        scraper loop is live, deliver a signal, assert the scraper exits
        before process-group cleanup, and return the sweep's returncode."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(
                tmp_path, wrapper_body=_BLOCKING_WRAPPER
            )
            env = self._sweep_env(tmp_path, fakes, CAPTURE_DATAPLANE="0")
            proc = subprocess.Popen(
                [str(CLASS_SWEEP)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            scraper_pid: int | None = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if _has_complete_scrape(fakes["out_root"]):
                        scraper_pid = self._find_scraper_pid(proc.pid)
                        if scraper_pid is not None:
                            break
                    if proc.poll() is not None:
                        self.fail("sweep exited before the scraper started")
                    time.sleep(0.02)
                self.assertIsNotNone(scraper_pid, "scraper subshell never found")
                assert scraper_pid is not None
                if deliver == "term-pid":
                    # `timeout <cmd>`-style kill: TERM to the script only.
                    # Bash defers the trap until the foreground wrapper
                    # finishes (it sleeps 5s), so allow for that here.
                    os.kill(proc.pid, signal.SIGTERM)
                    returncode = proc.wait(timeout=15)
                elif deliver == "int-group":
                    # Terminal Ctrl-C style kill: INT to the whole group.
                    os.killpg(proc.pid, signal.SIGINT)
                    returncode = proc.wait(timeout=15)
                else:
                    raise AssertionError(deliver)
                # Assert the scraper exited BEFORE finally: SIGKILLs the
                # process group, so a leaked scraper fails the test rather
                # than being silently reaped by cleanup.
                self._assert_process_gone(scraper_pid)
                return returncode
            finally:
                # Never leak fakes, even when the assertions above fail
                # (pristine master does leak the scraper).
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)

    def test_sweep_sigterm_to_script_stops_metrics_scraper(self):
        returncode = self._run_interrupted_sweep("term-pid")
        self.assertEqual(returncode, 143)

    def test_sweep_sigint_to_group_stops_metrics_scraper(self):
        # Async commands ignore SIGINT, so on pristine master the scraper
        # survives the very Ctrl-C that stops the sweep.
        returncode = self._run_interrupted_sweep("int-group")
        self.assertEqual(returncode, 130)

    # ---- #11769: dynamic COS_IFINDEX auto-resolution & fail-closed ----

    def _make_fake_incus_with_snapshot(
        self, tmp_path: pathlib.Path, snapshot_json: str
    ) -> tuple[pathlib.Path, pathlib.Path]:
        incus_log = tmp_path / "incus-args.txt"
        dp_file = tmp_path / "userspace-dp.json"
        dp_file.write_text(snapshot_json, encoding="utf-8")
        fake_incus = tmp_path / "incus"
        _write_exec(
            fake_incus,
            textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                printf '%s\\n' "$*" >> "$INCUS_LOG"
                case "$*" in
                    *"show chassis cluster data-plane statistics"*)
                        case "$2" in
                            *fw1) printf '%s\\n' '{_ACTIVE_STATS}' ;;
                            *) printf '%s\\n' '{_STANDBY_STATS}' ;;
                        esac
                        ;;
                    *"-- cat "*|*"cat "*)
                        cat "{dp_file}"
                        ;;
                esac
                """
            ),
        )
        return fake_incus, incus_log

    def test_sweep_auto_resolves_cos_ifindex_from_active_primary_11769(self):
        # Active primary is fw1; reth1.0 (reverse default) has non-5 ifindex 17
        # and reth0.80 (forward) has ifindex 14. Both unset and "auto" must
        # resolve dynamically without relying on stale COS_IFINDEX=5.
        snapshot_json = (
            '{"status":{"cos_interfaces":[]},"snapshot":{"interfaces":['
            '{"name":"reth1.0","linux_name":"ge-7-0-1","ifindex":17,"cos_scheduler_map":"bandwidth-limit"},'
            '{"name":"reth0.80","linux_name":"ge-7-0-2.80","ifindex":14,"cos_scheduler_map":"bandwidth-limit"}'
            "]}}\n"
        )
        for label, cos_ifindex_val, reverse_val, want_idx in (
            ("auto-reverse", "auto", "-R", "17"),
            ("unset-forward", "", "", "14"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = pathlib.Path(tmp)
                fakes = self._make_sweep_fakes(tmp_path)
                _write_exec(
                    fakes["fake_curl"],
                    _FAKE_CURL.replace('ifindex="14"', f'ifindex="{want_idx}"'),
                )
                _, incus_log = self._make_fake_incus_with_snapshot(
                    tmp_path, snapshot_json
                )
                env = self._sweep_env(
                    tmp_path,
                    fakes,
                    CAPTURE_DATAPLANE="0",
                    COS_IFINDEX=cos_ifindex_val,
                    REVERSE=reverse_val,
                    INCUS_LOG=str(incus_log),
                )
                result = subprocess.run(
                    [str(CLASS_SWEEP)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(
                    "COS_GATE fairness-cos-class-sweep PASS reason=--", result.stdout
                )
                meas_env = (
                    fakes["out_root"] / "measurement-environment.txt"
                ).read_text(encoding="utf-8")
                self.assertIn(f"cos_ifindex={want_idx}\n", meas_env)

    def test_sweep_auto_resolve_fails_closed_when_cos_not_configured_11769(self):
        # Forward-only fixture: CoS attached ONLY to reth0.80, while sweep
        # defaults to reverse (reth1.0). Must VOID cos-not-configured before
        # running any traffic.
        snapshot_json = (
            '{"status":{"cos_interfaces":[]},"snapshot":{"interfaces":['
            '{"name":"reth1.0","linux_name":"ge-7-0-1","ifindex":17,"cos_scheduler_map":""},'
            '{"name":"reth0.80","linux_name":"ge-7-0-2.80","ifindex":14,"cos_scheduler_map":"bandwidth-limit"}'
            "]}}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            _, incus_log = self._make_fake_incus_with_snapshot(
                tmp_path, snapshot_json
            )
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="0",
                COS_IFINDEX="auto",
                INCUS_LOG=str(incus_log),
            )
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep VOID reason=cos-not-configured",
                result.stdout,
            )
            self.assertEqual(list(fakes["out_root"].glob("q*")), [])

    def test_sweep_rejects_invalid_explicit_cos_ifindex_11769(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="0",
                COS_IFINDEX="0",
            )
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep VOID reason=cos-ifindex-invalid",
                result.stdout,
            )

    def test_headroom_auto_resolves_cos_ifindex_and_forwards_to_sweep_11769(self):
        # Before apply-cos-config.sh runs, snapshot.interfaces has reth1.0 and
        # reth0.80 with empty cos_scheduler_map; headroom must resolve the
        # live ifindex and hand the concrete numeric COS_IFINDEX to sweep.
        snapshot_json = (
            '{"status":{"cos_interfaces":[]},"snapshot":{"interfaces":['
            '{"name":"reth1.0","linux_name":"ge-7-0-1","ifindex":17,"cos_scheduler_map":""},'
            '{"name":"reth0.80","linux_name":"ge-7-0-2.80","ifindex":14,"cos_scheduler_map":""}'
            "]}}\n"
        )
        for label, extra, want_idx in (
            ("auto-reverse", {"COS_IFINDEX": "auto"}, "17"),
            ("unset-forward", {"COS_IFINDEX": "", "REVERSE": ""}, "14"),
            ("explicit-cos-iface", {"COS_IFINDEX": "auto", "COS_IFACE": "ge-7-0-2.80"}, "14"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = pathlib.Path(tmp)
                fakes = self._make_headroom_fakes(tmp_path)
                sweep_idx_log = tmp_path / "sweep-ifindex.txt"
                _write_exec(
                    fakes["fake_sweep"],
                    textwrap.dedent(
                        f"""\
                        #!/usr/bin/env bash
                        set -euo pipefail
                        printf '%s\\n' "$COS_IFINDEX" >> "{sweep_idx_log}"
                        mkdir -p "$ARTIFACT_ROOT"
                        cat > "$ARTIFACT_ROOT/summary.tsv" <<'TSV'
                        class\tport\tqueue_id\trate_bps\texit_status\tverdict\tmean_observed_cov\tmax_observed_cov\tstdev_observed_cov\tavg_mbps\tavg_rate_utilization\tavg_cstruct\tmean_gap\tmax_gap\tstarved_flows\tper_run_verdicts
                        q8-iperf-18g\t5208\t8\t18000000000\t0\tPASS\t0.1\t0.1\t0\t1000\t0.1\t0.1\t0\t0\t0\tPASS
                        TSV
                        """
                    ),
                )
                _, incus_log = self._make_fake_incus_with_snapshot(
                    tmp_path, snapshot_json
                )
                env = {
                    **os.environ,
                    "PATH": f"{tmp_path}:{os.environ['PATH']}",
                    "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                    "APPLY_LOG": str(fakes["apply_log"]),
                    "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                    "METRICS_URL": "http://127.0.0.1:8080/metrics",
                    "SWEEP": str(fakes["fake_sweep"]),
                    "INCUS_LOG": str(incus_log),
                    **extra,
                }
                env.pop("BPFRX_CLUSTER_ENV", None)
                env.pop("TARGET_VM", None)
                result = subprocess.run(
                    [str(HEADROOM)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    sweep_idx_log.read_text(encoding="utf-8").splitlines(),
                    [want_idx, want_idx],
                )
                summary_md = (fakes["artifact_root"] / "summary.md").read_text(
                    encoding="utf-8"
                )
                self.assertIn(f"CoS ifindex: `{want_idx}`", summary_md)

    def test_headroom_fails_closed_before_apply_when_ifindex_unresolvable_11769(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_headroom_fakes(tmp_path)
            # Active primary answers, but userspace-dp.json is empty {}.
            _, incus_log = self._make_fake_incus_detecting_fw1(tmp_path)
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                "APPLY_LOG": str(fakes["apply_log"]),
                "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                "COS_IFINDEX": "auto",
                "METRICS_URL": "http://127.0.0.1:8080/metrics",
                "SWEEP": str(fakes["fake_sweep"]),
                "INCUS_LOG": str(incus_log),
            }
            env.pop("BPFRX_CLUSTER_ENV", None)
            env.pop("TARGET_VM", None)
            result = subprocess.run(
                [str(HEADROOM)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-throughput-headroom VOID reason=cos-ifindex-unresolved",
                result.stdout,
            )
            self.assertFalse(
                fakes["apply_log"].exists(),
                "apply-cos-config ran despite unresolvable COS_IFINDEX",
            )

    def test_headroom_rejects_invalid_explicit_cos_ifindex_11769(self):
        for bad_val in ("0", "-1", "bogus"):
            with self.subTest(cos_ifindex=bad_val), tempfile.TemporaryDirectory() as tmp:
                tmp_path = pathlib.Path(tmp)
                fakes = self._make_headroom_fakes(tmp_path)
                env = {
                    **os.environ,
                    "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                    "APPLY_LOG": str(fakes["apply_log"]),
                    "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                    "COS_IFINDEX": bad_val,
                    "METRICS_URL": "http://127.0.0.1:8080/metrics",
                    "SWEEP": str(fakes["fake_sweep"]),
                    "TARGET_VM": "loss:xpf-userspace-fw9",
                }
                env.pop("BPFRX_CLUSTER_ENV", None)
                result = subprocess.run(
                    [str(HEADROOM)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(
                    "COS_GATE fairness-cos-throughput-headroom VOID reason=cos-ifindex-invalid",
                    result.stdout,
                )
                self.assertFalse(
                    fakes["apply_log"].exists(),
                    "apply-cos-config ran despite invalid COS_IFINDEX",
                )

    def test_headroom_apply_config_zero_fails_closed_when_cos_not_configured_11769(self):
        snapshot_json = (
            '{"status":{"cos_interfaces":[]},"snapshot":{"interfaces":['
            '{"name":"reth1.0","linux_name":"ge-7-0-1","ifindex":17,"cos_scheduler_map":""},'
            '{"name":"reth0.80","linux_name":"ge-7-0-2.80","ifindex":14,"cos_scheduler_map":"bandwidth-limit"}'
            "]}}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_headroom_fakes(tmp_path)
            sweep_ran = tmp_path / "sweep-ran"
            _write_exec(
                fakes["fake_sweep"],
                f'#!/usr/bin/env bash\ntouch "{sweep_ran}"\nexit 0\n',
            )
            _, incus_log = self._make_fake_incus_with_snapshot(
                tmp_path, snapshot_json
            )
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "APPLY_CONFIG": "0",
                "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                "APPLY_LOG": str(fakes["apply_log"]),
                "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                "COS_IFINDEX": "auto",
                "METRICS_URL": "http://127.0.0.1:8080/metrics",
                "SWEEP": str(fakes["fake_sweep"]),
                "INCUS_LOG": str(incus_log),
            }
            env.pop("BPFRX_CLUSTER_ENV", None)
            env.pop("TARGET_VM", None)
            result = subprocess.run(
                [str(HEADROOM)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-throughput-headroom VOID reason=cos-not-configured",
                result.stdout,
            )
            self.assertFalse(
                sweep_ran.exists(),
                "sweep ran despite unconfigured CoS with APPLY_CONFIG=0",
            )

    def test_sweep_auto_resolve_fails_closed_when_ifindex_unresolvable_11769(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            # Active primary answers, but userspace-dp.json is empty {}.
            _, incus_log = self._make_fake_incus_detecting_fw1(tmp_path)
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="0",
                COS_IFINDEX="auto",
                INCUS_LOG=str(incus_log),
            )
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep VOID reason=cos-ifindex-unresolved",
                result.stdout,
            )
            self.assertEqual(list(fakes["out_root"].glob("q*")), [])

    def test_sweep_explicit_cos_ifindex_skips_incus_and_records_explicit_provenance_11769(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_sweep_fakes(tmp_path)
            _, incus_log = self._make_fake_incus_detecting_fw1(tmp_path)
            env = self._sweep_env(
                tmp_path,
                fakes,
                CAPTURE_DATAPLANE="0",
                COS_IFINDEX="14",
                INCUS_LOG=str(incus_log),
            )
            env.pop("COS_IFACE", None)
            result = subprocess.run(
                [str(CLASS_SWEEP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-class-sweep PASS reason=--", result.stdout
            )
            self.assertFalse(
                incus_log.exists(),
                "explicit COS_IFINDEX with CAPTURE_DATAPLANE=0 must not invoke incus",
            )
            meas_env = (
                fakes["out_root"] / "measurement-environment.txt"
            ).read_text(encoding="utf-8")
            self.assertIn("cos_ifindex=14\ncos_iface=explicit\n", meas_env)

    # ---- #20406: split-RG / dual-primary active_fw_detect regressions ----

    def _run_active_fw_detect(
        self,
        tmp_path: pathlib.Path,
        fw0_stats: str,
        fw1_stats: str,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        fake_incus = tmp_path / "incus"
        fw0_file = tmp_path / "fw0.stats"
        fw1_file = tmp_path / "fw1.stats"
        fw0_file.write_text(fw0_stats, encoding="utf-8")
        fw1_file.write_text(fw1_stats, encoding="utf-8")
        _write_exec(
            fake_incus,
            textwrap.dedent(
                f"""\
                #!/usr/bin/env bash
                case "$2" in
                    *fw0) cat "{fw0_file}" ;;
                    *fw1) cat "{fw1_file}" ;;
                    *) exit 1 ;;
                esac
                """
            ),
        )
        args = " ".join(extra_args or [])
        cmd = (
            f'source "{HERE / "active-fw.sh"}"; '
            f"active_fw_detect {args} loss:xpf-userspace-fw0 loss:xpf-userspace-fw1"
        )
        env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
        return subprocess.run(
            ["bash", "-c", cmd],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )

    def test_active_fw_detect_two_rg_split_fails_closed_20406(self):
        split_fw0 = (
            "Enabled: true\n"
            "Forwarding supported: true\n"
            "HA groups: rg0 active=true watchdog=1; rg1 active=true watchdog=1; rg2 active=false watchdog=1\n"
        )
        split_fw1 = (
            "Enabled: true\n"
            "Forwarding supported: true\n"
            "HA groups: rg0 active=false watchdog=1; rg1 active=false watchdog=1; rg2 active=true watchdog=1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            # Both split orders must fail closed for whole-cluster primary detection.
            for label, s0, s1 in (
                ("rg1=fw0,rg2=fw1", split_fw0, split_fw1),
                ("rg1=fw1,rg2=fw0", split_fw1, split_fw0),
            ):
                res = self._run_active_fw_detect(tmp_path, s0, s1)
                self.assertNotEqual(res.returncode, 0, f"{label}: {res.stdout}{res.stderr}")
                self.assertEqual(res.stdout.strip(), "", f"{label}: must print nothing on stdout")
                self.assertIn("split/partial", res.stderr, f"{label}: {res.stderr}")

            # Explicit --rg N selects the exact RG owner on split ownership.
            res_rg1 = self._run_active_fw_detect(
                tmp_path, split_fw0, split_fw1, ["--rg", "1"]
            )
            self.assertEqual(res_rg1.returncode, 0, res_rg1.stderr)
            self.assertEqual(res_rg1.stdout.strip(), "loss:xpf-userspace-fw0")
            res_rg2 = self._run_active_fw_detect(
                tmp_path, split_fw0, split_fw1, ["--rg", "2"]
            )
            self.assertEqual(res_rg2.returncode, 0, res_rg2.stderr)
            self.assertEqual(res_rg2.stdout.strip(), "loss:xpf-userspace-fw1")

    def test_active_fw_detect_dual_primary_and_partial_split_brain_fail_closed_20406(self):
        all_active = (
            "Enabled: true\n"
            "Forwarding supported: true\n"
            "HA groups: rg0 active=true watchdog=1; rg1 active=true watchdog=1; rg2 active=true watchdog=1\n"
        )
        all_standby = (
            "Enabled: true\n"
            "Forwarding supported: false\n"
            "HA groups: rg0 active=false watchdog=1; rg1 active=false watchdog=1; rg2 active=false watchdog=1\n"
        )
        partial = (
            "Enabled: true\n"
            "Forwarding supported: true\n"
            "HA groups: rg0 active=false watchdog=1; rg1 active=true watchdog=1; rg2 active=false watchdog=1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            # Full sole ownership on fw0 passes; on fw1 passes.
            r0 = self._run_active_fw_detect(tmp_path, all_active, all_standby)
            self.assertEqual(r0.returncode, 0, r0.stderr)
            self.assertEqual(r0.stdout.strip(), "loss:xpf-userspace-fw0")
            r1 = self._run_active_fw_detect(tmp_path, all_standby, all_active)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout.strip(), "loss:xpf-userspace-fw1")

            # Dual-primary fails closed (whole-cluster and RG-scoped).
            rd = self._run_active_fw_detect(tmp_path, all_active, all_active)
            self.assertNotEqual(rd.returncode, 0, rd.stdout + rd.stderr)
            self.assertIn("dual-primary", rd.stderr)
            rd_rg2 = self._run_active_fw_detect(
                tmp_path, all_active, all_active, ["--rg", "2"]
            )
            self.assertNotEqual(rd_rg2.returncode, 0, rd_rg2.stdout + rd_rg2.stderr)

            # Partial split-brain (fw0 all active, fw1 partial) fails closed.
            rp = self._run_active_fw_detect(tmp_path, all_active, partial)
            self.assertNotEqual(rp.returncode, 0, rp.stdout + rp.stderr)
            self.assertIn("split/partial", rp.stderr)

            # Invalid stats on peer fails closed even if fw0 is active.
            ri = self._run_active_fw_detect(tmp_path, all_active, "garbage output\n")
            self.assertNotEqual(ri.returncode, 0, ri.stdout + ri.stderr)
            self.assertIn("invalid", ri.stderr)

    def test_headroom_fails_closed_void_on_split_rg_ownership_20406(self):
        split_fw0 = (
            "Enabled: true\n"
            "Forwarding supported: true\n"
            "HA groups: rg0 active=true watchdog=1; rg1 active=true watchdog=1; rg2 active=false watchdog=1\n"
        )
        split_fw1 = (
            "Enabled: true\n"
            "Forwarding supported: true\n"
            "HA groups: rg0 active=false watchdog=1; rg1 active=false watchdog=1; rg2 active=true watchdog=1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fakes = self._make_headroom_fakes(tmp_path)
            fw0_file = tmp_path / "fw0.stats"
            fw1_file = tmp_path / "fw1.stats"
            fw0_file.write_text(split_fw0, encoding="utf-8")
            fw1_file.write_text(split_fw1, encoding="utf-8")
            fake_incus = tmp_path / "incus"
            _write_exec(
                fake_incus,
                textwrap.dedent(
                    f"""\
                    #!/usr/bin/env bash
                    case "$*" in
                        *"show chassis cluster data-plane statistics"*)
                            case "$2" in
                                *fw0) cat "{fw0_file}" ;;
                                *fw1) cat "{fw1_file}" ;;
                            esac
                            ;;
                    esac
                    """
                ),
            )
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "APPLY_CONFIG": "0",
                "APPLY_COS_CONFIG": str(fakes["fake_apply"]),
                "APPLY_LOG": str(fakes["apply_log"]),
                "ARTIFACT_ROOT": str(fakes["artifact_root"]),
                "COS_IFINDEX": "14",
                "METRICS_URL": "http://127.0.0.1:8080/metrics",
                "SWEEP": str(fakes["fake_sweep"]),
            }
            env.pop("BPFRX_CLUSTER_ENV", None)
            env.pop("TARGET_VM", None)
            result = subprocess.run(
                [str(HEADROOM)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn(
                "COS_GATE fairness-cos-throughput-headroom VOID reason=active-primary-unavailable",
                result.stdout,
            )


if __name__ == "__main__":
    unittest.main()
