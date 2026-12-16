#!/usr/bin/env python3
"""Unit tests for psaab/xpf#10123 — build-apt-repo.sh reprepro path must
post-hoc assert the emitted Release carries exactly one Valid-Until equal
to Date + ValidFor.

Follow-up to #9921 item (3): the F-066 flat path pins its Release with a
count==1 + exact-epoch Valid-Until assert, but the reprepro path
(--tool reprepro / XPF_APT_TOOL=reprepro) returned before that assert —
reprepro synthesizes its own Release from its database plus the ValidFor
knob, and nothing post-checked the emitted file.

The assert mirrors the flat one with two legitimate deltas (documented in
the script): the want-epoch derives from the Release's OWN Date (reprepro
generates during includedeb/export, before the check, so a wall-clock
compare would need tolerance — Date-derivation is exact, the same method
as the flat positive cell), and Date itself is pinned to exactly one line
(flat stamps Date via -o; here it is synthesized).

Verified against real reprepro 5.3.1 during development: ValidFor 7d emits
exactly one Valid-Until == Date + 7d to the second; ValidFor 0d emits NO
Valid-Until (fail-closed parity with the flat 0-horizon cell).

Refusal cells use a fake `reprepro` shim on PATH (no reprepro/GPG/deb
needed — the shim synthesizes dists/$SUITE/Release per XPF_TEST_RELEASE_MODE
and the builder's post-hoc assert is what is exercised); the real-binary
class runs the actual reprepro + a throwaway GPG key (selftest.sh section 5
pattern) and is skipped without them.

RED on revert: drop the assert and every refusal cell below exits 0 —
duplicate/missing/skewed Valid-Until ships silently.

The real-binary suite also verifies the signed builder-to-gate path and that a
flat rebuild after reprepro removes the stale mode marker; a byte-tamper check
confirms the flat gate is restored after that transition.
"""

from __future__ import annotations

import email.utils
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_DIST = Path(__file__).resolve().parent
_BUILDER = _DIST / "build-apt-repo.sh"
publish = load_subject("publish_10123", _DIST / "publish.py")

_HAS_REAL_REPREPRO = bool(shutil.which("reprepro")
                          and shutil.which("gpg")
                          and shutil.which("dpkg-deb"))

_SHIM = """\
#!/bin/sh
# Fake reprepro for #10123 tests: implements
#   reprepro -b $APT includedeb $SUITE $deb
# by writing a synthetic dists/$SUITE/Release. XPF_TEST_RELEASE_MODE picks
# the emission: good | dup-vu | missing-vu | skewed-vu | offbyone-vu |
# dup-date | missing-date | missing-file. XPF_TEST_VALID_DAYS mirrors the
# builder's VALID_DAYS (default 30 both sides, #10848).
set -eu
base=""; suite=""
while [ $# -gt 0 ]; do
    case "$1" in
        -b) base="$2"; shift 2 ;;
        includedeb) suite="$2"; shift 2; break ;;
        *) shift ;;
    esac
done
[ -n "$base" ] && [ -n "$suite" ] || { echo "shim: bad argv" >&2; exit 9; }
mode="${XPF_TEST_RELEASE_MODE:-good}"
days="${XPF_TEST_VALID_DAYS:-30}"
[ "$mode" = "missing-file" ] && exit 0
rel="$base/dists/$suite/Release"
mkdir -p "$(dirname "$rel")"
now=$(date -u +%s)
datestr=$(date -u -d "@$now" +"%a, %d %b %Y %H:%M:%S UTC")
goodstr=$(date -u -d "@$((now + days * 86400))" +"%a, %d %b %Y %H:%M:%S UTC")
skewstr=$(date -u -d "@$((now + (days - 1) * 86400))" +"%a, %d %b %Y %H:%M:%S UTC")
offstr=$(date -u -d "@$((now + days * 86400 + 1))" +"%a, %d %b %Y %H:%M:%S UTC")
{
    echo "Origin: xpf"
    echo "Label: xpf"
    echo "Suite: $suite"
    echo "Codename: $suite"
    case "$mode" in
        missing-date) ;;
        dup-date) echo "Date: $datestr"; echo "Date: $datestr" ;;
        *) echo "Date: $datestr" ;;
    esac
    case "$mode" in
        missing-vu) ;;
        dup-vu) echo "Valid-Until: $goodstr"; echo "Valid-Until: $goodstr" ;;
        skewed-vu) echo "Valid-Until: $skewstr" ;;
        offbyone-vu) echo "Valid-Until: $offstr" ;;
        *) echo "Valid-Until: $goodstr" ;;
    esac
    echo "Architectures: amd64"
    echo "Components: main"
} > "$rel"
"""


def _build(outdir, debs, extra_env, path_prefix=None):
    """Run the builder via the reprepro path; return (rc, combined_output)."""
    env = dict(os.environ)
    for var in ("XPF_APT_COMPONENT", "XPF_APT_ARCH", "XPF_APT_ORIGIN",
                "XPF_APT_SUITE", "XPF_APT_TOOL", "XPF_GPG_KEY",
                "XPF_APT_VALID_DAYS", "XPF_TEST_RELEASE_MODE",
                "XPF_TEST_VALID_DAYS"):
        env.pop(var, None)
    env.update(extra_env)
    if path_prefix is not None:
        env["PATH"] = path_prefix + os.pathsep + env.get("PATH", "")
    p = subprocess.run(
        ["sh", str(_BUILDER), "--out", outdir, "--suite", "stable",
         "--debs", debs],
        capture_output=True, text=True, env=env, timeout=180)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _release_text(outdir):
    rel = Path(outdir) / "apt" / "dists" / "stable" / "Release"
    if not rel.is_file():
        return None
    return rel.read_text()


class ShimRepreproTests(unittest.TestCase):
    """Post-hoc assert cells driven by the fake reprepro (run everywhere)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-repo10123-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        bindir = os.path.join(self.dir, "bin")
        os.makedirs(bindir)
        shim = os.path.join(bindir, "reprepro")
        Path(shim).write_text(_SHIM)
        os.chmod(shim, 0o755)
        dpkg_shim = os.path.join(bindir, "dpkg-deb")
        Path(dpkg_shim).write_text(
            "#!/bin/sh\n"
            'case "$3" in\n'
            "  Package) echo xpf ;;\n"
            "  Version) echo 0.0.0-10123 ;;\n"
            "  Architecture) echo amd64 ;;\n"
            "  *) exit 1 ;;\n"
            "esac\n"
        )
        os.chmod(dpkg_shim, 0o755)
        self.bindir = bindir
        # Valid-named fake deb + dpkg-deb shim satisfies shared #12144/#20480
        # pre-include validation so these cells isolate the post-hoc Release
        # assert without requiring real reprepro or dpkg-deb.
        self.fakedeb = os.path.join(self.dir, "xpf_0.0.0-10123_amd64.deb")

    def _run(self, mode, days="7"):
        outdir = os.path.join(self.dir, "out-" + mode)
        os.makedirs(outdir, exist_ok=True)
        return outdir, _build(outdir, self.fakedeb, {
            "XPF_APT_TOOL": "reprepro",
            "XPF_GPG_KEY": "TESTKEY10123",
            "XPF_APT_VALID_DAYS": days,
            "XPF_TEST_RELEASE_MODE": mode,
            "XPF_TEST_VALID_DAYS": days,
        }, path_prefix=self.bindir)

    def test_good_emission_accepted(self):
        outdir, (rc, out) = self._run("good")
        self.assertEqual(rc, 0, out[-800:])
        text = _release_text(outdir)
        self.assertIsNotNone(text, "no Release emitted")
        lines = [ln for ln in text.splitlines()
                 if ln.startswith("Valid-Until:")]
        self.assertEqual(len(lines), 1)
        date_line = next(ln for ln in text.splitlines()
                         if ln.startswith("Date:"))
        vu_epoch = email.utils.parsedate_to_datetime(
            lines[0][len("Valid-Until:"):].strip()).timestamp()
        date_epoch = email.utils.parsedate_to_datetime(
            date_line[len("Date:"):].strip()).timestamp()
        self.assertEqual(vu_epoch, date_epoch + 7 * 86400)

    def test_default_horizon_good_emission_accepted(self):
        # Neither knob set: builder defaults to 30d (#10848), shim mirrors it.
        outdir = os.path.join(self.dir, "out-default")
        os.makedirs(outdir, exist_ok=True)
        rc, out = _build(outdir, self.fakedeb, {
            "XPF_APT_TOOL": "reprepro",
            "XPF_GPG_KEY": "TESTKEY10123",
        }, path_prefix=self.bindir)
        self.assertEqual(rc, 0, out[-800:])
        text = _release_text(outdir)
        self.assertEqual(sum(1 for ln in text.splitlines()
                             if ln.startswith("Valid-Until:")), 1)

    def test_duplicate_valid_until_refused(self):
        _outdir, (rc, out) = self._run("dup-vu")
        self.assertNotEqual(rc, 0,
                            "duplicate Valid-Until shipped silently (no assert?)")
        self.assertIn("exactly 1", out)

    def test_missing_valid_until_refused(self):
        # Mirrors real reprepro ValidFor 0d behavior (emits no Valid-Until):
        # fail closed, never an unstamped repo.
        _outdir, (rc, out) = self._run("missing-vu")
        self.assertNotEqual(rc, 0,
                            "missing Valid-Until shipped silently (no assert?)")
        self.assertIn("exactly 1", out)

    def test_skewed_valid_until_refused(self):
        # Emitted horizon is a day short of the ValidFor knob.
        _outdir, (rc, out) = self._run("skewed-vu")
        self.assertNotEqual(rc, 0,
                            "skewed Valid-Until shipped silently (no assert?)")
        self.assertIn("ValidFor-derived", out)

    def test_offbyone_valid_until_refused(self):
        # Exactness pin: +1s is not equal — the assert allows no tolerance
        # slop (skew is eliminated by Date-derivation, not absorbed).
        _outdir, (rc, out) = self._run("offbyone-vu")
        self.assertNotEqual(rc, 0, "+1s Valid-Until accepted (tolerance slop?)")
        self.assertIn("ValidFor-derived", out)

    def test_duplicate_date_refused(self):
        _outdir, (rc, out) = self._run("dup-date")
        self.assertNotEqual(rc, 0,
                            "duplicate Date shipped silently (no assert?)")
        self.assertIn("exactly 1", out)

    def test_missing_date_refused(self):
        _outdir, (rc, out) = self._run("missing-date")
        self.assertNotEqual(rc, 0,
                            "missing Date shipped silently (no assert?)")
        self.assertIn("exactly 1", out)

    def test_missing_release_file_refused(self):
        _outdir, (rc, out) = self._run("missing-file")
        self.assertNotEqual(rc, 0,
                            "missing Release shipped silently (no assert?)")
        self.assertIn("emitted no Release", out)


@unittest.skipUnless(_HAS_REAL_REPREPRO,
                     "needs reprepro + gpg + dpkg-deb for a real build")
class RealRepreproTests(unittest.TestCase):
    """End-to-end cells against the real reprepro + throwaway GPG key."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-repo10123real-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.gnupg = os.path.join(self.dir, "gnupg")
        os.makedirs(self.gnupg, mode=0o700)
        env = dict(os.environ, GNUPGHOME=self.gnupg)
        batch = os.path.join(self.dir, "gpg-batch")
        Path(batch).write_text(
            "%no-protection\nKey-Type: eddsa\nKey-Curve: ed25519\n"
            "Key-Usage: sign\nName-Real: xpf 10123 test\n"
            "Name-Email: test10123@xpf.invalid\nExpire-Date: 0\n%commit\n")
        subprocess.run(["gpg", "--batch", "--gen-key", batch], check=True,
                       capture_output=True, env=env, timeout=120)
        keys = subprocess.run(
            ["gpg", "--batch", "--list-keys", "--with-colons",
             "test10123@xpf.invalid"],
            capture_output=True, text=True, env=env, timeout=60)
        fpr = next((ln.split(":")[9] for ln in keys.stdout.splitlines()
                    if ln.startswith("fpr:")), "")
        self.assertTrue(fpr, "key generation failed")
        self.fpr = fpr
        self.env = env
        public_key = subprocess.run(
            ["gpg", "--batch", "--armor", "--export", self.fpr],
            capture_output=True, check=True, env=env, timeout=60).stdout
        self.archive_pub = os.path.join(self.dir, "archive.asc")
        Path(self.archive_pub).write_bytes(public_key)
        # reprepro requires a Section field on the .deb (else it skips it).
        pkgdir = os.path.join(self.dir, "pkg")
        debdir = os.path.join(pkgdir, "DEBIAN")
        os.makedirs(debdir, exist_ok=True)
        Path(os.path.join(debdir, "control")).write_text(
            "Package: xpf-appliance\nVersion: 0.0.0-10123\nSection: admin\n"
            "Priority: optional\nArchitecture: amd64\n"
            "Maintainer: t <t@x.invalid>\nDescription: 10123 fixture\n")
        keydir = os.path.join(pkgdir, "usr/share/keyrings")
        os.makedirs(keydir)
        shutil.copyfile(self.archive_pub,
                        os.path.join(keydir, "xpf-archive-keyring.asc"))
        self.deb = os.path.join(self.dir, "xpf-appliance_0.0.0-10123_amd64.deb")
        subprocess.run(["dpkg-deb", "--build", pkgdir, self.deb], check=True,
                       capture_output=True, timeout=60)


    def _build_suite(self, outdir, suite, tool):
        env = dict(self.env)
        env.update({"XPF_APT_TOOL": tool, "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})
        built = subprocess.run(
            ["sh", str(_BUILDER), "--out", outdir, "--suite", suite,
             "--debs", self.deb],
            capture_output=True, text=True, env=env, timeout=180)
        self.assertEqual(built.returncode, 0, (built.stdout or "") +
                         (built.stderr or ""))
        return env

    def _gate_apt(self, outdir, expected_versions):
        with patch.dict(os.environ,
                        {"XPF_ARCHIVE_PUBKEY": self.archive_pub}):
            publish.gate_apt(outdir, "stable", expected_versions)

    @unittest.skipUnless(shutil.which("apt-ftparchive"),
                         "needs apt-ftparchive for a flat target suite")
    def test_mixed_tree_enforces_flat_target_version_binding(self):
        outdir = os.path.join(self.dir, "out-mixed-version")
        self._build_suite(outdir, "stable", "flat")
        self._build_suite(outdir, "edge", "reprepro")
        marker = Path(outdir, "apt/conf/distributions")
        self.assertIn("Codename: edge", marker.read_text())
        with self.assertRaisesRegex(
                SystemExit, "outside the verified target image version"):
            self._gate_apt(outdir, {"9.9.9"})

    @unittest.skipUnless(shutil.which("apt-ftparchive"),
                         "needs apt-ftparchive for a flat target suite")
    def test_mixed_tree_rejects_same_identity_package_substitution(self):
        outdir = os.path.join(self.dir, "out-mixed-bytes")
        self._build_suite(outdir, "stable", "flat")
        self._build_suite(outdir, "edge", "reprepro")
        flat_pool = Path(outdir, "apt/pool/stable/main/x/xpf",
                         Path(self.deb).name)
        with flat_pool.open("ab") as package:
            package.write(b"substituted same-identity package bytes\n")
        with self.assertRaisesRegex(SystemExit, "Size/SHA256"):
            self._gate_apt(outdir, {"0.0.0-10123"})

    @unittest.skipUnless(shutil.which("apt-ftparchive"),
                         "needs apt-ftparchive for a flat target suite")
    def test_empty_distributions_marker_does_not_disable_flat_binding(self):
        outdir = os.path.join(self.dir, "out-empty-marker")
        self._build_suite(outdir, "stable", "flat")
        marker = Path(outdir, "apt/conf/distributions")
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("")
        flat_pool = Path(outdir, "apt/pool/stable/main/x/xpf",
                         Path(self.deb).name)
        with flat_pool.open("ab") as package:
            package.write(b"planted-marker substitution\n")
        with self.assertRaisesRegex(SystemExit, "Size/SHA256"):
            self._gate_apt(outdir, {"0.0.0-10123"})

    @unittest.skipUnless(shutil.which("apt-ftparchive"),
                         "needs apt-ftparchive for a flat target suite")
    def test_flat_rebuild_retains_foreign_suite_marker(self):
        outdir = os.path.join(self.dir, "out-reverse-mixed")
        self._build_suite(outdir, "edge", "reprepro")
        self._build_suite(outdir, "stable", "flat")
        marker = Path(outdir, "apt/conf/distributions")
        self.assertIn("Codename: edge", marker.read_text())
        with self.assertRaisesRegex(
                SystemExit, "outside the verified target image version"):
            self._gate_apt(outdir, {"9.9.9"})
    def test_real_reprepro_repo_passes_publish_gate(self):
        outdir = os.path.join(self.dir, "out-gate")
        env = dict(self.env)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})
        built = subprocess.run(
            ["sh", str(_BUILDER), "--out", outdir, "--suite", "stable",
             "--debs", self.deb],
            capture_output=True, text=True, env=env, timeout=180)
        self.assertEqual(built.returncode, 0, (built.stdout or "") +
                         (built.stderr or ""))
        self.assertTrue(Path(outdir, "apt/conf/distributions").is_file())
        self.assertFalse(Path(outdir, "apt/pool/stable").exists(),
                         "reprepro must not create a flat suite pool")
        # Legacy builder output has this empty suite pool beside reprepro's
        # retained pool; the gate must classify conf/distributions first.
        Path(outdir, "apt/pool/stable/main/x/xpf").mkdir(parents=True)
        gated = subprocess.run(
            ["python3", str(_DIST / "publish.py"), "--dist", outdir,
             "--channel", "stable", "--no-image"],
            capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(gated.returncode, 0, (gated.stdout or "") +
                         (gated.stderr or ""))
        self.assertIn("gate PASSED", gated.stdout)


    @unittest.skipUnless(shutil.which("apt-ftparchive"),
                         "needs apt-ftparchive for a flat transition")
    def test_flat_rebuild_removes_reprepro_marker_and_restores_gate(self):
        outdir = os.path.join(self.dir, "out-transition")
        env = dict(self.env)
        env.pop("XPF_DEB_VERSION", None)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})
        reprepro = subprocess.run(
            ["sh", str(_BUILDER), "--out", outdir, "--suite", "stable",
             "--debs", self.deb],
            capture_output=True, text=True, env=env, timeout=180)
        self.assertEqual(reprepro.returncode, 0,
                         (reprepro.stdout or "") + (reprepro.stderr or ""))
        marker = Path(outdir, "apt/conf/distributions")
        self.assertTrue(marker.is_file())

        flat_env = dict(env, XPF_APT_TOOL="flat")
        flat = subprocess.run(
            ["sh", str(_BUILDER), "--out", outdir, "--suite", "stable",
             "--debs", self.deb],
            capture_output=True, text=True, env=flat_env, timeout=180)
        self.assertEqual(flat.returncode, 0,
                         (flat.stdout or "") + (flat.stderr or ""))
        self.assertFalse(marker.exists(), "flat rebuild left reprepro marker")

        gate_cmd = ["python3", str(_DIST / "publish.py"), "--dist", outdir,
                    "--channel", "stable", "--no-image"]
        gated = subprocess.run(gate_cmd, capture_output=True, text=True,
                               env=flat_env, timeout=120)
        self.assertEqual(gated.returncode, 0,
                         (gated.stdout or "") + (gated.stderr or ""))

        tampered_pkg = Path(self.dir, "tampered-pkg")
        shutil.copytree(Path(self.dir, "pkg"), tampered_pkg)
        payload = tampered_pkg / "usr/share/doc/xpf"
        payload.mkdir(parents=True)
        (payload / "tampered.txt").write_text("same identity, changed bytes\\n")
        altered = Path(self.dir, "tampered.deb")
        subprocess.run(["dpkg-deb", "--build", str(tampered_pkg), str(altered)],
                       check=True, capture_output=True, timeout=60)
        flat_pool = Path(outdir, "apt/pool/stable/main/x/xpf",
                         Path(self.deb).name)
        shutil.copyfile(altered, flat_pool)
        rejected = subprocess.run(gate_cmd, capture_output=True, text=True,
                                  env=flat_env, timeout=120)
        self.assertNotEqual(rejected.returncode, 0,
                            "flat gate accepted substituted package bytes")
        self.assertIn("Size/SHA256",
                      (rejected.stdout or "") + (rejected.stderr or ""))

    def _run_real(self, days):
        outdir = os.path.join(self.dir, "out-" + days)
        os.makedirs(outdir, exist_ok=True)
        env = dict(self.env)
        for var in ("XPF_APT_COMPONENT", "XPF_APT_ARCH", "XPF_APT_ORIGIN",
                    "XPF_APT_SUITE", "XPF_APT_TOOL", "XPF_GPG_KEY",
                    "XPF_APT_VALID_DAYS"):
            env.pop(var, None)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_APT_VALID_DAYS": days})
        p = subprocess.run(
            ["sh", str(_BUILDER), "--out", outdir, "--suite", "stable",
             "--debs", self.deb],
            capture_output=True, text=True, env=env, timeout=180)
        return outdir, p.returncode, (p.stdout or "") + (p.stderr or "")

    def test_real_reprepro_emission_passes_assert(self):
        outdir, rc, out = self._run_real("7")
        self.assertEqual(rc, 0, out[-800:])
        text = _release_text(outdir)
        self.assertIsNotNone(text, "no Release emitted")
        lines = [ln for ln in text.splitlines()
                 if ln.startswith("Valid-Until:")]
        self.assertEqual(len(lines), 1,
                         f"want exactly one Valid-Until, got {lines}")
        date_line = next(ln for ln in text.splitlines()
                         if ln.startswith("Date:"))
        vu_epoch = email.utils.parsedate_to_datetime(
            lines[0][len("Valid-Until:"):].strip()).timestamp()
        date_epoch = email.utils.parsedate_to_datetime(
            date_line[len("Date:"):].strip()).timestamp()
        self.assertEqual(vu_epoch, date_epoch + 7 * 86400)
        suite_dir = Path(outdir) / "apt" / "dists" / "stable"
        self.assertTrue((suite_dir / "InRelease").is_file(),
                        "reprepro did not sign (no InRelease)")
        self.assertTrue((suite_dir / "Release.gpg").is_file(),
                        "reprepro did not sign (no Release.gpg)")

    def test_real_reprepro_zero_horizon_refused(self):
        # ValidFor 0d: real reprepro emits NO Valid-Until and the count
        # assert refuses — fail-closed parity with the flat 0-horizon cell.
        _outdir, rc, out = self._run_real("0")
        self.assertNotEqual(rc, 0, "unstamped real repo shipped silently")
        self.assertIn("exactly 1", out)

    def test_two_channel_reprepro_retains_both_stanzas_and_passes_gate_20569(self):
        """Regression for #20569: stable then edge reprepro builds keep both stanzas."""
        outdir = os.path.join(self.dir, "out-two-channel")
        env = dict(self.env)
        env.pop("XPF_DEB_VERSION", None)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})

        for suite in ("stable", "edge", "stable"):
            built = subprocess.run(
                ["sh", str(_BUILDER), "--out", outdir, "--suite", suite,
                 "--debs", self.deb],
                capture_output=True, text=True, env=env, timeout=180)
            self.assertEqual(built.returncode, 0,
                             f"reprepro build failed for {suite}:\n"
                             + (built.stdout or "") + (built.stderr or ""))

        dist_conf = Path(outdir, "apt/conf/distributions").read_text(encoding="utf-8")
        codenames = [
            line.split(":", 1)[1].strip()
            for line in dist_conf.splitlines()
            if line.startswith("Codename:")
        ]
        self.assertEqual(sorted(codenames), ["edge", "stable"],
                         f"expected exactly stable+edge stanzas, got {codenames}\n{dist_conf}")

        for channel in ("stable", "edge"):
            gated = subprocess.run(
                ["python3", str(_DIST / "publish.py"), "--dist", outdir,
                 "--channel", channel, "--no-image"],
                capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(gated.returncode, 0,
                             f"gate_apt failed for {channel}:\n"
                             + (gated.stdout or "") + (gated.stderr or ""))
            self.assertIn("gate PASSED", gated.stdout)

    @unittest.skipUnless(shutil.which("apt-ftparchive"),
                         "needs apt-ftparchive for mixed flat/reprepro test")
    def test_flat_rebuild_one_suite_keeps_foreign_reprepro_stanza_20569(self):
        """Mixed-tree flat rebuild of edge preserves stable's reprepro stanza."""
        outdir = os.path.join(self.dir, "out-mixed-20569")
        env = dict(self.env)
        env.pop("XPF_DEB_VERSION", None)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})
        for suite in ("stable", "edge"):
            built = subprocess.run(
                ["sh", str(_BUILDER), "--out", outdir, "--suite", suite,
                 "--debs", self.deb],
                capture_output=True, text=True, env=env, timeout=180)
            self.assertEqual(built.returncode, 0,
                             (built.stdout or "") + (built.stderr or ""))

        flat_env = dict(env, XPF_APT_TOOL="flat")
        flat = subprocess.run(
            ["sh", str(_BUILDER), "--out", outdir, "--suite", "edge",
             "--debs", self.deb],
            capture_output=True, text=True, env=flat_env, timeout=180)
        self.assertEqual(flat.returncode, 0,
                         (flat.stdout or "") + (flat.stderr or ""))
        dist_conf = Path(outdir, "apt/conf/distributions").read_text(encoding="utf-8")
        codenames = [
            line.split(":", 1)[1].strip()
            for line in dist_conf.splitlines()
            if line.startswith("Codename:")
        ]
        self.assertEqual(codenames, ["stable"])
        for channel in ("stable", "edge"):
            gated = subprocess.run(
                ["python3", str(_DIST / "publish.py"), "--dist", outdir,
                 "--channel", channel, "--no-image"],
                capture_output=True, text=True, env=flat_env, timeout=120)
            self.assertEqual(gated.returncode, 0,
                             (gated.stdout or "") + (gated.stderr or ""))
            self.assertIn("gate PASSED", gated.stdout)

    def _make_deb(self, name: str, pkg: str, ver: str, arch: str = "amd64") -> str:
        pkgdir = Path(self.dir, f"pkg-{name}")
        (pkgdir / "DEBIAN").mkdir(parents=True, exist_ok=True)
        (pkgdir / "DEBIAN").chmod(0o755)
        (pkgdir / "DEBIAN" / "control").write_text(
            f"Package: {pkg}\n"
            f"Version: {ver}\n"
            f"Architecture: {arch}\n"
            "Section: net\n"
            "Priority: optional\n"
            "Maintainer: test <test@example.invalid>\n"
            "Description: test fixture\n",
            encoding="utf-8",
        )
        out = Path(self.dir, f"{name}.deb")
        subprocess.run(["dpkg-deb", "--build", str(pkgdir), str(out)],
                       check=True, capture_output=True, timeout=60)
        return str(out)

    def test_reprepro_enforces_shared_dpkg_identity_allowlist_and_single_version_20480(self):
        """Regression for #20480: reprepro rejects mismatched, rogue, duplicate, and mixed sets."""
        env = dict(self.env)
        env.pop("XPF_DEB_VERSION", None)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})

        # 1. Filename claims 0.0.0-10123 but dpkg control Version is 9.9.9.
        mismatched = self._make_deb("xpf_0.0.0-10123_amd64", "xpf", "9.9.9")
        out1 = os.path.join(self.dir, "out-20480-mismatch")
        r1 = subprocess.run(
            ["sh", str(_BUILDER), "--out", out1, "--suite", "stable",
             "--debs", mismatched],
            capture_output=True, text=True, env=env, timeout=120)
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn("package identity mismatch", r1.stderr)
        self.assertFalse(Path(out1, "apt/dists/stable/InRelease").exists())

        # 2. Unsupported package name outside allowlist (rogue_1.0.0_amd64.deb).
        rogue = self._make_deb("rogue_1.0.0_amd64", "rogue", "1.0.0")
        out2 = os.path.join(self.dir, "out-20480-rogue")
        r2 = subprocess.run(
            ["sh", str(_BUILDER), "--out", out2, "--suite", "stable",
             "--debs", rogue],
            capture_output=True, text=True, env=env, timeout=120)
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("unsupported package filename", r2.stderr)

        # 3. Mixed versions in the same selected set.
        xpf_v2 = self._make_deb("xpf_0.0.0-20480_amd64", "xpf", "0.0.0-20480")
        out3 = os.path.join(self.dir, "out-20480-mixed")
        r3 = subprocess.run(
            ["sh", str(_BUILDER), "--out", out3, "--suite", "stable",
             "--debs", self.deb, xpf_v2],
            capture_output=True, text=True, env=env, timeout=120)
        self.assertNotEqual(r3.returncode, 0)
        self.assertIn("package versions differ", r3.stderr)

        # 4. Duplicate (Package, Architecture) in the same selected set.
        out4 = os.path.join(self.dir, "out-20480-dup")
        r4 = subprocess.run(
            ["sh", str(_BUILDER), "--out", out4, "--suite", "stable",
             "--debs", self.deb, self.deb],
            capture_output=True, text=True, env=env, timeout=120)
        self.assertNotEqual(r4.returncode, 0)
        self.assertIn("duplicate package identity", r4.stderr)

    def test_publish_gate_validates_reprepro_package_set_and_retains_two_suites_20480(self):
        """Regression for #20480: gate_apt binds reprepro indexed sets while keeping retained pools."""
        outdir = os.path.join(self.dir, "out-20480-gate")
        env = dict(self.env)
        env.pop("XPF_DEB_VERSION", None)
        env.update({"XPF_APT_TOOL": "reprepro", "XPF_GPG_KEY": self.fpr,
                    "XPF_ARCHIVE_PUBKEY": self.archive_pub})

        # Build stable with 0.0.0-10123 and edge with 0.0.0-20480 into the same
        # shared reprepro pool so both versions coexist in pool/main.
        edge_deb = self._make_deb("xpf-appliance_0.0.0-20480_amd64",
                                  "xpf-appliance", "0.0.0-20480")
        for suite, deb in (("stable", self.deb), ("edge", edge_deb)):
            built = subprocess.run(
                ["sh", str(_BUILDER), "--out", outdir, "--suite", suite,
                 "--debs", deb],
                capture_output=True, text=True, env=env, timeout=180)
            self.assertEqual(built.returncode, 0,
                             (built.stdout or "") + (built.stderr or ""))

        # Matching expected_versions passes for each suite despite the other
        # suite's retained version sitting in the shared component pool.
        with patch.dict(os.environ, {"XPF_ARCHIVE_PUBKEY": self.archive_pub}):
            publish.gate_apt(outdir, "stable", {"0.0.0-10123"})
            publish.gate_apt(outdir, "edge", {"0.0.0-20480"})

            # Wrong expected_versions on a reprepro target suite MUST fail.
            with self.assertRaisesRegex(
                    SystemExit, "outside the verified target image version"):
                publish.gate_apt(outdir, "stable", {"9.9.9"})

        # Substituting a structurally valid same-identity .deb with altered
        # payload bytes into reprepro's shared pool MUST fail Size/SHA256.
        pooled = list(Path(outdir, "apt/pool/main").rglob(Path(self.deb).name))
        self.assertEqual(len(pooled), 1)
        tampered_pkg = Path(self.dir, "tampered-reprepro-20480")
        shutil.copytree(Path(self.dir, "pkg"), tampered_pkg)
        extra = tampered_pkg / "usr/share/doc/xpf"
        extra.mkdir(parents=True)
        (extra / "tampered.txt").write_text("same identity, changed bytes\n")
        altered = Path(self.dir, "tampered-reprepro.deb")
        subprocess.run(["dpkg-deb", "--build", str(tampered_pkg), str(altered)],
                       check=True, capture_output=True, timeout=60)
        shutil.copyfile(altered, pooled[0])
        with patch.dict(os.environ, {"XPF_ARCHIVE_PUBKEY": self.archive_pub}):
            with self.assertRaisesRegex(SystemExit, "Size/SHA256"):
                publish.gate_apt(outdir, "stable", {"0.0.0-10123"})


if __name__ == "__main__":
    unittest.main()
