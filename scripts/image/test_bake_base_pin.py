#!/usr/bin/env python3
"""Unit tests for #4904 B — the Ubuntu base image is authenticated against a
repo-PINNED SHA256 trust anchor, not just a checksum fetched from the SAME
mirror endpoint as the image.

`scripts/image/bake.py` fetched the cloud image AND its SHA256SUMS from the
same configurable base_url, so a compromised/custom mirror (or a TLS/DNS/CA
compromise) could serve matching malicious bytes+hash and XPF would sign the
result with its release key. The fix pins the expected base-image digest in
reviewed repo metadata (`PINNED_BASE_SHA256`, Canonical-GPG-verified) and
enforces it in `authenticate_base_digest`, and binds the pin-provenance flag
into the signed manifest (`build_manifest_text`).

These tests are hermetic (no network, no libguestfs). On revert (drop the pin
enforcement / return True unconditionally) the mismatch + unpinned tests go RED.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

bake = load_subject("bake", Path(__file__).with_name("bake.py"))

# A distinct, syntactically-valid digest that is NOT any real pin.
FAKE = "a" * 64


class _EnvGuard(unittest.TestCase):
    """Isolate the env vars this feature reads so tests never leak state."""

    _KEYS = (
        "XPF_BASE_SHA256", "XPF_ALLOW_UNPINNED_BASE",
        "XPF_BASE_URL", "XPF_BASE_RELEASE", "XPF_UBUNTU_RELEASES_URL",
    )

    def setUp(self):
        self._saved = {k: os.environ.pop(k, None) for k in self._KEYS}

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class PinnedConstantTests(_EnvGuard):
    """The reviewed repo pin exists for the pinned release and is a real
    sha256. Guards against a truncated/whitespaced pin slipping in."""

    def test_pinned_release_has_a_pin(self):
        pin = bake.PINNED_BASE_SHA256.get(bake.PINNED_BASE_RELEASE)
        self.assertIsNotNone(
            pin, f"no PINNED_BASE_SHA256 entry for the pinned release "
                 f"{bake.PINNED_BASE_RELEASE!r} — the default `make image` base "
                 "would be unauthenticated against a trust anchor (#4904 B).")
        self.assertRegex(pin.lower(), r"^[0-9a-f]{64}$",
                         "the pinned base digest must be a bare sha256 hex.")

    def test_2604_pin_matches_canonical_gpg_verified_value(self):
        # The 26.04 pin is authored by verifying Canonical's SHA256SUMS.gpg
        # against the UEC signing key D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81.
        # Current value is Canonical's 2026-08 respin (bumped in bake.py by
        # 5fb53d7a1); re-verified here independently:
        #   gpg: Signature made Tue 04 Aug 2026 01:46:14 PM PDT
        #   gpg:                using RSA key D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
        #   gpg: Good signature from "UEC Image Automatic Signing Key <cdimage@ubuntu.com>"
        # The constant is duplicated here ON PURPOSE: the trust anchor must not
        # be able to move without a reviewer seeing it in a diff. Both places
        # move together, or this test is what says so.
        self.assertEqual(
            bake.PINNED_BASE_SHA256.get("26.04"),
            "9dc7c5363c0146a08ba0c9aa834d82c2c6dfbb1c471ad9a2f0aba1189e21be05")

    def test_2604_pin_uses_the_serial_directory_that_holds_its_bytes(self):
        self.assertEqual(
            bake.PINNED_BASE_SERIAL.get("26.04"), "release-20260731")


class ResolveBasePinTests(_EnvGuard):
    def test_repo_constant(self):
        self.assertEqual(bake.resolve_base_pin("26.04"),
                         bake.PINNED_BASE_SHA256["26.04"])

    def test_unpinned_release_is_none(self):
        self.assertIsNone(bake.resolve_base_pin("99.99"))

    def test_env_override_wins_and_is_normalized(self):
        os.environ["XPF_BASE_SHA256"] = "  " + FAKE.upper() + "  "
        # Even for a release with a repo pin, the reviewed env override wins.
        self.assertEqual(bake.resolve_base_pin("26.04"), FAKE)


class AuthenticateBaseDigestTests(_EnvGuard):
    def test_matching_pin_authenticates(self):
        pin = bake.PINNED_BASE_SHA256["26.04"]
        self.assertTrue(bake.authenticate_base_digest("26.04", pin))
        # Case/whitespace-insensitive on the actual side too.
        self.assertTrue(bake.authenticate_base_digest("26.04", pin.upper()))

    def test_mismatch_aborts(self):
        # RED on revert: without pin enforcement this would return True.
        with self.assertRaises(SystemExit) as ctx:
            bake.authenticate_base_digest("26.04", FAKE)
        self.assertNotEqual(ctx.exception.code, 0)

    def test_unpinned_without_escape_hatch_aborts(self):
        with self.assertRaises(SystemExit) as ctx:
            bake.authenticate_base_digest("99.99", FAKE)
        self.assertNotEqual(ctx.exception.code, 0)

    def test_unpinned_with_escape_hatch_returns_false(self):
        os.environ["XPF_ALLOW_UNPINNED_BASE"] = "1"
        # Explicit dev opt-out: proceeds but marks the base UNPINNED.
        self.assertFalse(bake.authenticate_base_digest("99.99", FAKE))

    def test_env_pin_match_and_mismatch(self):
        os.environ["XPF_BASE_SHA256"] = FAKE
        self.assertTrue(bake.authenticate_base_digest("99.99", FAKE))
        with self.assertRaises(SystemExit):
            bake.authenticate_base_digest("99.99", "b" * 64)



class FetchBaseTests(_EnvGuard):
    def test_operator_urls_must_be_secure_before_any_fetch(self):
        for env_name, value in (
                ("XPF_BASE_URL", "http://mirror.invalid/base"),
                ("XPF_UBUNTU_RELEASES_URL", "http://mirror.invalid/releases")):
            with self.subTest(env_name=env_name), tempfile.TemporaryDirectory() as tmp:
                cache_dir = Path(tmp) / "cache"
                work_dir = Path(tmp) / "work"
                cache_dir.mkdir()
                work_dir.mkdir()
                with mock.patch.dict(os.environ, {env_name: value}), \
                        mock.patch.object(
                            bake, "discover_base_release", return_value="26.04"), \
                        mock.patch.object(bake, "run") as run:
                    with self.assertRaises(SystemExit):
                        bake.fetch_base(str(cache_dir), str(work_dir))
                run.assert_not_called()

    def test_fetch_uses_the_pinned_serial_url(self):
        image = b"verified serial image"
        digest = hashlib.sha256(image).hexdigest()
        releases_url = "https://mirror.invalid/releases"
        base_url = f"{releases_url}/26.04/release-20260731"
        img = "ubuntu-26.04-server-cloudimg-amd64.img"
        os.environ["XPF_BASE_SHA256"] = digest
        os.environ["XPF_UBUNTU_RELEASES_URL"] = releases_url
        urls = []

        def fake_run(argv, **_kwargs):
            output = Path(argv[argv.index("-o") + 1])
            url = argv[-1]
            urls.append(url)
            if url.endswith("/SHA256SUMS"):
                output.write_text(f"{digest} *{img}\n", encoding="utf-8")
            else:
                output.write_bytes(image)

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            with mock.patch.object(
                    bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=fake_run):
                result = bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertEqual(result[1], base_url)
            self.assertEqual(urls, [f"{base_url}/{img}",
                                    f"{base_url}/SHA256SUMS"])
            self.assertEqual(Path(result[3]).read_bytes(), image)
            self.assertEqual(result[4], digest)
            self.assertTrue(result[5])

    def test_pin_matching_cache_survives_mirror_sums_mismatch(self):
        image = b"reviewed cached image"
        img = "ubuntu-26.04-server-cloudimg-amd64.img"
        sums_url = "https://mirror.invalid/26.04/release/SHA256SUMS"
        urls = []

        def fake_run(argv, **_kwargs):
            urls.append(argv[-1])
            output = Path(argv[argv.index("-o") + 1])
            output.write_text(f"{'0' * 64} *{img}\n", encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            cached = cache_dir / img
            cached.write_bytes(image)
            digest = bake.sha256(cached)
            os.environ["XPF_BASE_SHA256"] = digest
            os.environ["XPF_BASE_URL"] = sums_url.removesuffix("/SHA256SUMS")

            with mock.patch.object(
                    bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=fake_run), \
                    mock.patch.object(
                        bake, "authenticate_base_digest",
                        wraps=bake.authenticate_base_digest) as authenticate:
                with self.assertRaises(SystemExit):
                    bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertEqual(
                cached.read_bytes(), image,
                "a SUMS mismatch must not remove a cache matching the pinned digest")
            self.assertEqual(urls, [sums_url])
            authenticate.assert_called_once_with("26.04", digest)

    def test_stale_mismatched_cache_is_evicted_and_refetched_on_pin_bump(self):
        # #19527: a builder holding the previous serial's image at cache_dir/img
        # must evict the stale entry and refetch from the pinned serial URL after
        # a reviewed PINNED_BASE_SHA256/PINNED_BASE_SERIAL bump or XPF_BASE_SHA256
        # override instead of failing forever against the old cached bytes.
        stale_image = b"previous serial cached image"
        new_image = b"new pinned serial image"
        new_digest = hashlib.sha256(new_image).hexdigest()
        releases_url = "https://mirror.invalid/releases"
        base_url = f"{releases_url}/26.04/release-20260731"
        img = "ubuntu-26.04-server-cloudimg-amd64.img"
        os.environ["XPF_BASE_SHA256"] = new_digest
        os.environ["XPF_UBUNTU_RELEASES_URL"] = releases_url
        urls = []

        def fake_run(argv, **_kwargs):
            output = Path(argv[argv.index("-o") + 1])
            url = argv[-1]
            urls.append(url)
            if url.endswith("/SHA256SUMS"):
                output.write_text(f"{new_digest} *{img}\n", encoding="utf-8")
            else:
                output.write_bytes(new_image)

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            cached = cache_dir / img
            cached.write_bytes(stale_image)

            stdout = io.StringIO()
            with mock.patch.object(
                    bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=fake_run), \
                    contextlib.redirect_stdout(stdout):
                result = bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertEqual(urls, [f"{base_url}/{img}",
                                    f"{base_url}/SHA256SUMS"])
            self.assertEqual(result[3], str(work_dir / img))
            self.assertEqual(Path(result[3]).read_bytes(), new_image)
            self.assertEqual(result[4], new_digest)
            self.assertTrue(result[5])
            self.assertEqual(cached.read_bytes(), new_image)
            self.assertEqual(list(cache_dir.iterdir()), [cached])
            self.assertIn(str(cached), stdout.getvalue())
            self.assertIn("evicting stale cache", stdout.getvalue())

    def test_concurrent_cache_swap_cannot_alter_staged_base_input_20152(self):
        """Regression for #20152: cache eviction/swap after fetch_base cannot swap bytes."""
        img = "ubuntu-26.04-server-cloudimg-amd64.img"
        image_a = b"bake-A authenticated base image bytes"
        image_b = b"bake-B DIFFERENT pin base image bytes"
        sha_a = hashlib.sha256(image_a).hexdigest()
        sha_b = hashlib.sha256(image_b).hexdigest()
        base_url_a = "https://mirror-a.invalid/26.04/release-a"
        base_url_b = "https://mirror-b.invalid/26.04/release-b"

        def make_fake_run(payload, digest):
            def fake_run(argv, **_kwargs):
                output = Path(argv[argv.index("-o") + 1])
                url = argv[-1]
                if url.endswith("/SHA256SUMS"):
                    output.write_text(f"{digest} *{img}\n", encoding="utf-8")
                else:
                    output.write_bytes(payload)
            return fake_run

        with tempfile.TemporaryDirectory(prefix="xpf-20152.") as tmp:
            cache_dir = Path(tmp) / "cache"
            work_a = Path(tmp) / "work-a"
            work_b = Path(tmp) / "work-b"
            for d in (cache_dir, work_a, work_b):
                d.mkdir()

            # Pre-seed cache with A so Bake A takes the cache-hit path.
            cached = cache_dir / img
            cached.write_bytes(image_a)

            os.environ["XPF_BASE_SHA256"] = sha_a
            os.environ["XPF_BASE_URL"] = base_url_a
            with mock.patch.object(bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=make_fake_run(image_a, sha_a)):
                res_a = bake.fetch_base(str(cache_dir), str(work_a))
            path_a, got_sha_a = res_a[3], res_a[4]
            self.assertEqual(got_sha_a, sha_a)
            self.assertNotEqual(os.path.realpath(path_a), os.path.realpath(str(cached)))

            # Concurrent Bake B runs with a different valid pin on the SAME
            # shared cache_dir, evicting and replacing cache_dir/img before
            # Bake A invokes virt-filesystems / virt-resize.
            os.environ["XPF_BASE_SHA256"] = sha_b
            os.environ["XPF_BASE_URL"] = base_url_b
            with mock.patch.object(bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=make_fake_run(image_b, sha_b)):
                res_b = bake.fetch_base(str(cache_dir), str(work_b))
            path_b, got_sha_b = res_b[3], res_b[4]
            self.assertEqual(got_sha_b, sha_b)
            # Shared cache now holds B's bytes.
            self.assertEqual(cached.read_bytes(), image_b)
            # Bake A's staged input MUST still hold A's exact bytes matching got_sha_a.
            self.assertEqual(Path(path_a).read_bytes(), image_a)
            self.assertEqual(bake.sha256(path_a), got_sha_a)
            # Bake B's staged input holds B's exact bytes matching got_sha_b.
            self.assertEqual(Path(path_b).read_bytes(), image_b)
            self.assertEqual(bake.sha256(path_b), got_sha_b)

    def test_fresh_download_pin_mismatch_fails_closed_without_poisoning_cache(self):
        # #19527: a fresh download whose digest mismatches the pin must NEVER be
        # promoted into cache_dir/img, must remove its temp file, and must name
        # both the download source and the cache path honestly.
        bad_image = b"unexpected mirror bytes"
        base_url = "https://mirror.invalid/26.04/release-20260731"
        img = "ubuntu-26.04-server-cloudimg-amd64.img"
        img_url = f"{base_url}/{img}"
        os.environ["XPF_BASE_SHA256"] = FAKE
        os.environ["XPF_BASE_URL"] = base_url
        urls = []

        def fake_run(argv, **_kwargs):
            output = Path(argv[argv.index("-o") + 1])
            url = argv[-1]
            urls.append(url)
            output.write_bytes(bad_image)

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            cached = cache_dir / img

            with mock.patch.object(
                    bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=fake_run):
                with self.assertRaises(SystemExit) as ctx:
                    bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertEqual(urls, [img_url])
            self.assertFalse(cached.exists(),
                             "unverified download must never be promoted into cache")
            self.assertEqual(list(cache_dir.iterdir()), [],
                             "temp file must be removed on pin mismatch")
            err = str(ctx.exception)
            self.assertIn(img_url, err)
            self.assertIn(str(cached), err)
            self.assertIn("unverified download discarded", err)

    def test_stale_cache_and_bad_refetch_evicts_both_and_fails_closed(self):
        # #19527: when pre-existing cached bytes mismatch the pin AND the mirror
        # still serves unverified bytes on refetch, both the stale cache and the
        # temp download are removed and the diagnostic names the mirror source.
        stale_image = b"old serial bytes"
        bad_refetch = b"wrong mirror bytes"
        base_url = "https://mirror.invalid/26.04/release-20260731"
        img = "ubuntu-26.04-server-cloudimg-amd64.img"
        img_url = f"{base_url}/{img}"
        os.environ["XPF_BASE_SHA256"] = FAKE
        os.environ["XPF_BASE_URL"] = base_url
        urls = []

        def fake_run(argv, **_kwargs):
            output = Path(argv[argv.index("-o") + 1])
            urls.append(argv[-1])
            output.write_bytes(bad_refetch)

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            cached = cache_dir / img
            cached.write_bytes(stale_image)

            stdout = io.StringIO()
            with mock.patch.object(
                    bake, "discover_base_release", return_value="26.04"), \
                    mock.patch.object(bake, "run", side_effect=fake_run), \
                    contextlib.redirect_stdout(stdout):
                with self.assertRaises(SystemExit) as ctx:
                    bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertEqual(urls, [img_url])
            self.assertEqual(list(cache_dir.iterdir()), [],
                             "both stale cache and bad temp download must be removed")
            self.assertIn("evicting stale cache", stdout.getvalue())
            err = str(ctx.exception)
            self.assertIn(img_url, err)
            self.assertIn(str(cached), err)

    def test_unpinned_without_escape_hatch_fails_before_download(self):
        base_url = "https://mirror.invalid/99.99/release"
        os.environ["XPF_BASE_URL"] = base_url
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            with mock.patch.object(
                    bake, "discover_base_release", return_value="99.99"), \
                    mock.patch.object(bake, "run") as run:
                with self.assertRaises(SystemExit):
                    bake.fetch_base(str(cache_dir), str(work_dir))
            run.assert_not_called()
            self.assertEqual(list(cache_dir.iterdir()), [])

    def test_unpinned_flow_evicts_stale_cache_and_verifies_before_promote(self):
        # #19527: unpinned dev mode (XPF_ALLOW_UNPINNED_BASE=1) must also evict
        # stale cached bytes on SHA256SUMS mismatch and verify fresh downloads
        # against SHA256SUMS before promoting them into cache.
        base_url = "https://mirror.invalid/99.99/release"
        img = "ubuntu-99.99-server-cloudimg-amd64.img"
        img_url = f"{base_url}/{img}"
        sums_url = f"{base_url}/SHA256SUMS"
        good_image = b"fresh unpinned image"
        good_digest = hashlib.sha256(good_image).hexdigest()
        os.environ["XPF_ALLOW_UNPINNED_BASE"] = "1"
        os.environ["XPF_BASE_URL"] = base_url

        # (a) Stale cache evicted and replaced with verified download.
        urls = []

        def fake_run_good(argv, **_kwargs):
            output = Path(argv[argv.index("-o") + 1])
            url = argv[-1]
            urls.append(url)
            if url == sums_url:
                output.write_text(f"{good_digest} *{img}\n", encoding="utf-8")
            else:
                output.write_bytes(good_image)

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            cached = cache_dir / img
            cached.write_bytes(b"stale unpinned bytes")

            with mock.patch.object(
                    bake, "discover_base_release", return_value="99.99"), \
                    mock.patch.object(bake, "run", side_effect=fake_run_good):
                result = bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertEqual(urls, [sums_url, img_url])
            self.assertEqual(cached.read_bytes(), good_image)
            self.assertEqual(result[4], good_digest)
            self.assertFalse(result[5])
            self.assertEqual(list(cache_dir.iterdir()), [cached])

        # (b) Bad fresh download in unpinned mode is discarded and never cached.
        def fake_run_bad(argv, **_kwargs):
            output = Path(argv[argv.index("-o") + 1])
            url = argv[-1]
            if url == sums_url:
                output.write_text(f"{good_digest} *{img}\n", encoding="utf-8")
            else:
                output.write_bytes(b"corrupt unpinned download")

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            work_dir = Path(tmp) / "work"
            cache_dir.mkdir()
            work_dir.mkdir()
            cached = cache_dir / img

            with mock.patch.object(
                    bake, "discover_base_release", return_value="99.99"), \
                    mock.patch.object(bake, "run", side_effect=fake_run_bad):
                with self.assertRaises(SystemExit) as ctx:
                    bake.fetch_base(str(cache_dir), str(work_dir))

            self.assertFalse(cached.exists())
            self.assertEqual(list(cache_dir.iterdir()), [])
            err = str(ctx.exception)
            self.assertIn(img_url, err)
            self.assertIn(str(cached), err)


class ManifestProvenanceBindingTests(_EnvGuard):
    """#4904 A+B: the signed manifest binds `validated` and the base digest +
    `base_image_pinned` provenance. build_manifest_text is the pure assembler
    main() writes, so we assert the fields without a full bake."""

    def _text(self, *, base_pinned, validated, source_dirty=False,
              version="9.9.9-test"):
        return bake.build_manifest_text(
            ver=version, commit="deadbeef",
            base_url="https://mirror.invalid/rel", base_img="ubuntu.img",
            rel="26.04", base_sha=FAKE, base_pinned=base_pinned,
            validated=validated, source_dirty=source_dirty,
            bake_date="2026-01-01T00:00:00Z",
            kernel="6.18.0-test", guest_kernel="7.0.0-15-generic")

    def test_base_digest_and_pin_bound(self):
        t = self._text(base_pinned=True, validated=True)
        self.assertIn(f"base_image_sha256: {FAKE}\n", t)
        self.assertIn("base_image_pinned: true\n", t)
        self.assertIn("base_image: https://mirror.invalid/rel/ubuntu.img\n", t)

    def test_guest_kernel_is_bound_and_distinct_from_the_build_host(self):
        # #6500: `bake_host_kernel` is os.uname().release on the BUILD HOST and
        # answers a different question from "what does this image ship". Both
        # must be present and they must not be conflated.
        t = self._text(base_pinned=True, validated=True)
        self.assertIn("guest_kernel: 7.0.0-15-generic\n", t)
        self.assertIn("bake_host_kernel: 6.18.0-test\n", t)

    def test_guest_kernel_is_a_required_keyword(self):
        # Not defaulted: a caller that forgets it must fail at the call site,
        # not ship a manifest the publish gate then refuses three steps later.
        with self.assertRaises(TypeError):
            bake.build_manifest_text(
                ver="9.9.9-test", commit="deadbeef",
                base_url="https://mirror.invalid/rel", base_img="ubuntu.img",
                rel="26.04", base_sha=FAKE, base_pinned=True,
                validated=True, source_dirty=False,
                bake_date="2026-01-01T00:00:00Z",
                kernel="6.18.0-test")

    def test_validated_true_and_false(self):
        self.assertIn("validated: true\n",
                      self._text(base_pinned=True, validated=True))
        self.assertIn("validated: false\n",
                      self._text(base_pinned=True, validated=False))
        self.assertIn("base_image_pinned: false\n",
                      self._text(base_pinned=False, validated=True))

    def test_source_dirty_is_independent_of_package_version(self):
        clean_package_dirty_checkout = self._text(
            base_pinned=True, validated=True, source_dirty=True)
        dirty_package_clean_checkout = self._text(
            base_pinned=True, validated=True, version="9.9.9-test.dirty")
        self.assertIn("version: 9.9.9-test\n", clean_package_dirty_checkout)
        self.assertIn("source_dirty: true\n", clean_package_dirty_checkout)
        self.assertIn("version: 9.9.9-test.dirty\n",
                      dirty_package_clean_checkout)
        self.assertIn("source_dirty: false\n", dirty_package_clean_checkout)

    def test_dirty_field_is_in_the_checksum_payload(self):
        text = self._text(
            base_pinned=True, validated=True, source_dirty=True,
            version="9.9.9-test.dirty")
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp) / "xpf-9.9.9-test.dirty.manifest"
            sums = Path(tmp) / "xpf-9.9.9-test.dirty.SHA256SUMS"
            sidecar.write_text(text)
            bake.sign.write_manifest(str(sums), [str(sidecar)])
            signed_hashes = bake.sign.parse_manifest(str(sums))
            self.assertEqual(
                signed_hashes[sidecar.name],
                hashlib.sha256(sidecar.read_bytes()).hexdigest())


class InventoryWiringTests(unittest.TestCase):
    """#6500: the pure pieces are unit-tested, but a bake main() that never
    CALLS them records nothing. main() itself needs libguestfs and a real base
    image, so these pin the call sites in source — deleting one reds here
    instead of silently shipping an image with no traceability record."""

    SRC = Path(__file__).resolve().parent.joinpath("bake.py").read_text(
        encoding="utf-8")

    def test_virt_customize_runs_the_inventory_writer(self):
        self.assertIn("image_inventory.WRITE_CMD", self.SRC)

    def test_the_inventory_is_read_back_offline_with_virt_cat(self):
        # virt-cat, not a boot: the record must be extractable without running
        # the appliance, which is the point of recording it at all.
        self.assertIn('"virt-cat", "-a", work_qcow', self.SRC)
        self.assertIn('("virt-cat", "apt-get install libguestfs-tools")',
                      self.SRC)

    def test_the_pkgs_sidecar_joins_the_SIGNED_checksum_set(self):
        # Outside the signed set it is unauthenticated metadata — exactly the
        # gap #5042 closed for the .manifest sidecar. #9920: the set is the
        # SSOT shared with the strict sign-manifest gate (its four members are
        # pinned in scripts/dist/test_dist_resign_9920.py). #9921: the hashed
        # list is the staged mapping over that SSOT set (staging semantics
        # pinned behaviorally in test_bake_freeze_9921.py).
        self.assertIn("sign.write_manifest(", self.SRC)
        self.assertIn("sign.bake_set_basenames(ver)", self.SRC)
        self.assertIn("staged_map.get(", self.SRC)

    def test_a_bad_inventory_aborts_the_bake(self):
        self.assertIn("image_inventory.InventoryError", self.SRC)

    def test_main_passes_the_guest_kernel_into_the_manifest(self):
        self.assertIn("guest_kernel=guest_kernel", self.SRC)

    def test_placeholder_archive_keyring_refuses_the_bake(self):
        placeholder = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            "PLACEHOLDER-xpf-archive-keyring-not-yet-issued\n"
            "-----END PGP PUBLIC KEY BLOCK-----\n")
        with self.assertRaises(SystemExit) as ctx:
            bake.validate_image_keyring_text(placeholder, "test image")
        self.assertIn("PLACEHOLDER archive keyring", str(ctx.exception))

    def test_bake_reads_the_installed_keyring_from_the_image(self):
        self.assertIn("sign.ARCHIVE_KEYRING_GUEST_PATH", self.SRC)
        self.assertIn("validate_image_keyring_text(", self.SRC)
        self.assertIn('"virt-cat", "-a", work_qcow', self.SRC)



if __name__ == "__main__":
    unittest.main()
