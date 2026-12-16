#!/usr/bin/env python3
"""Hermetic functional self-test for scripts/image/xpf-uefi-slots (#6499).

`xpf-uefi-slots` MUTATES FIRMWARE NVRAM on every boot of every shipped
appliance: it deletes boot entries, dedups them, and rewrites BootOrder. Until
this file it was covered by `sh -n` and `shellcheck` alone — a parse check and
a style check, neither of which can see that a logic change wipes a customer
box's PXE/recovery entries or undoes a promoted kernel slot.

Three of the guards below exist because a reviewer caught the corresponding
destructive class DURING #1930, so they are regression fixtures, not
hypotheticals:

  * wrong-path deletion — an entry that merely shares the LABEL but points
    somewhere else must be deleted, or the slot chainloads the wrong loader
    and poisons BootNext (r1/r2 Codex High);
  * duplicate dedup — the original label guard was anchored at `$`, missed the
    TAB-then-loader-path shape, and created duplicate slots live. A duplicated
    slot makes BootNext ambiguous;
  * promoted-slot preservation — a self-heal that re-seeded "A first"
    UNDID a promotion to B (r1 Codex High);
  * empty-BootOrder no-write — a reseed built from an unreadable BootOrder
    would emit `--bootorder <A>,<B>`, WIPING every other entry: PXE, recovery,
    the firmware's own (r1 AGY destructive-wipe).
  * distributor takeover (#16449) — a grub-efi-amd64-signed / shim-signed
    postinst runs grub-install with NVRAM writes and prepends the Ubuntu
    entry; without a recorded front the registrar preserved it as an
    "operator choice" forever and the LANE-1 arm refused. The fix records
    the front xpf leaves and re-asserts a recorded SLOT front when the
    distributor entry appears in front; a genuine operator front (PXE, or
    Ubuntu with no recorded slot front) is still preserved.
  * full NVRAM loss (#19409) — when both xpf-A and xpf-B are absent from
    BootOrder (VM redefinition / fresh OVMF VARS / CMOS reset), blindly
    seeding xpf-A first silently demotes a promoted xpf-B box back to the
    superseded rollback kernel below the anti-rollback floor. The registrar
    must consult the recorded front first and restore xpf-B when recorded.

Method: the REAL script, run by a REAL /bin/sh, with PATH shadowed by mocks:
`efibootmgr` models NVRAM as two state files, and `findmnt`/`lsblk` provide the
mounted source and its PKNAME/PARTN. The `test-grow-root.sh` pattern, moved to
Python so `run-selftests.sh:139` picks it up by glob (the shell self-test list
at :146-160 is hand-enumerated; #7296).

Non-tautological by construction: every assertion reads the mock's NVRAM state
or its recorded argv AFTER the real script ran. Nothing here re-implements the
script's logic.

`[ -b "$ESP_DEV_ROOT/$ESP_DISK_NAME" ]` is NOT relaxed: the test symlinks the
resolved device name into a temporary device root, targeting a REAL host block
device, so the script's block-device sanity check is exercised.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "xpf-uefi-slots"

UBUNTU = "0000|ubuntu|\\EFI\\ubuntu\\shimx64.efi"
PXE2 = "0002|UEFI PXEv6|PciRoot(0x0)/Pci(0x2,0x0)/MAC(001122334466,1)"
PXE = "0001|UEFI PXEv4|PciRoot(0x0)/Pci(0x2,0x0)/MAC(001122334455,1)"

MOCK_EFIBOOTMGR = r"""#!/bin/sh
# Mock efibootmgr modelling NVRAM as $MOCK_NVRAM/{entries,order}.
#   entries: one "ID|LABEL|LOADER" per line
#   order:   a bare comma list
# Every invocation's argv is appended to $MOCK_NVRAM/calls.
NV="$MOCK_NVRAM"
printf '%s\n' "$*" >> "$NV/calls"
[ -n "${MOCK_EFIBOOTMGR_RC:-}" ] && exit "$MOCK_EFIBOOTMGR_RC"

mode=render; del_id=""; label=""; loader=""; neworder=""
while [ $# -gt 0 ]; do
    case "$1" in
    --quiet) ;;
    -b) del_id="$2"; shift ;;
    -B) mode=delete ;;
    --create) mode=create ;;
    --disk|--part) shift ;;
    --label) label="$2"; shift ;;
    --loader) loader="$2"; shift ;;
    --bootorder) mode=order; neworder="$2"; shift ;;
    esac
    shift
done

drop_from_order() {
    o=$(cat "$NV/order" 2>/dev/null)
    printf '%s' "$o" | tr ',' '\n' | grep -vxF "$1" | paste -sd, - > "$NV/order.new"
    mv "$NV/order.new" "$NV/order"
}

case "$mode" in
delete)
    grep -v "^${del_id}|" "$NV/entries" > "$NV/entries.new" 2>/dev/null || true
    mv "$NV/entries.new" "$NV/entries"
    drop_from_order "$del_id"
    ;;
create)
    [ -n "${MOCK_CREATE_RC:-}" ] && exit "$MOCK_CREATE_RC"
    [ -n "${MOCK_CREATE_FAIL_LABEL:-}" ] && [ "$label" = "$MOCK_CREATE_FAIL_LABEL" ] && exit 1
    n=$(cat "$NV/nextid" 2>/dev/null || echo 16)
    id=$(printf '%04X' "$n")
    echo "$((n + 1))" > "$NV/nextid"
    printf '%s|%s|%s\n' "$id" "$label" "$loader" >> "$NV/entries"
    # Real efibootmgr PREPENDS a new entry to BootOrder.
    o=$(cat "$NV/order" 2>/dev/null)
    if [ -n "$o" ]; then printf '%s,%s' "$id" "$o" > "$NV/order"
    else printf '%s' "$id" > "$NV/order"; fi
    ;;
order)
    [ -n "${MOCK_BOOTORDER_RC:-}" ] && exit "$MOCK_BOOTORDER_RC"
    # Validate BootOrder syntax strictly like real efibootmgr: non-empty,
    # no leading/trailing/empty comma tokens, every token 4 hex digits,
    # and no duplicate Boot#### IDs.
    [ -n "$neworder" ] || exit 1
    case ",$neworder," in
        *,,*) exit 1 ;;
    esac
    _seen=","
    _oldifs="$IFS"
    IFS=","
    for _tok in $neworder; do
        case "$_tok" in
            [0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]) ;;
            *) IFS="$_oldifs"; exit 1 ;;
        esac
        _utok=$(printf '%s' "$_tok" | tr 'a-f' 'A-F')
        case "$_seen" in
            *",$_utok,"*) IFS="$_oldifs"; exit 1 ;;
        esac
        _seen="${_seen}${_utok},"
    done
    IFS="$_oldifs"
    printf '%s' "$neworder" > "$NV/order"
    ;;
render)
    echo "BootCurrent: 0000"
    echo "Timeout: 0 seconds"
    if [ -z "${MOCK_HIDE_BOOTORDER:-}" ]; then
        o=$(cat "$NV/order" 2>/dev/null)
        [ -n "$o" ] && printf 'BootOrder: %s\n' "$o"
    fi
    while IFS='|' read -r id lbl ldr; do
        [ -n "$id" ] || continue
        printf 'Boot%s* %s\t HD(1,GPT,1234)/File(%s)\n' "$id" "$lbl" "$ldr"
    done < "$NV/entries"
    ;;
esac
exit 0

"""

MOCK_LSBLK = """#!/bin/sh
# Only `lsblk -no PKNAME|PARTN <source>` is used by the registrar.
case "$2" in
    PKNAME) printf '%s\\n' "${MOCK_PKNAME:-}" ;;
    PARTN) printf '%s\\n' "${MOCK_PARTN:-}" ;;
    *) exit 1 ;;
esac
"""

MOCK_FINDMNT = """#!/bin/sh
# Only `findmnt -no SOURCE <esp>` is used by the script.
printf '%s\\n' "${MOCK_ESP_SRC:-}"
"""


def _real_block_device():
    """Return a plausible partition source and a REAL host block device.

    findmnt and lsblk are mocked, so the source need not exist. The host disk
    is symlinked into the test's device root, preserving the registrar's real
    `-b` sanity check while allowing arbitrary PKNAME fixtures.
    """
    try:
        names = sorted(os.listdir("/dev"))
    except OSError:
        return None, None
    for name in names:
        p = os.path.join("/dev", name)
        try:
            if not stat.S_ISBLK(os.stat(p).st_mode):
                continue
        except OSError:
            continue
        return p + ("p1" if name[-1].isdigit() else "1"), p
    return None, None


class _SlotsBase(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), f"{SCRIPT} missing")
        esp_src, esp_disk = _real_block_device()
        if not esp_src:
            self.skipTest("no host block device to name as the ESP source")
        self.esp_src, self.esp_disk = esp_src, esp_disk

        tmp = Path(tempfile.mkdtemp(prefix="xpf-uefi-slots-test."))
        self.tmp = tmp
        self.addCleanup(subprocess.run, ["rm", "-rf", str(tmp)])

        self.devroot = self.tmp / "dev"
        self.devroot.mkdir()
        (self.devroot / Path(self.esp_disk).name).symlink_to(self.esp_disk)

        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, body in (("efibootmgr", MOCK_EFIBOOTMGR),
                           ("findmnt", MOCK_FINDMNT),
                           ("lsblk", MOCK_LSBLK)):
            f = self.bin / name
            f.write_text(body)
            f.chmod(0o755)

        self.nvram = self.tmp / "nvram"
        self.nvram.mkdir()
        (self.nvram / "entries").write_text("")
        (self.nvram / "order").write_text("")
        # Synthetic efivars dir + ESP. Both slots staged by default; a test
        # that models an unstaged slot removes one.
        self.efivars = self.tmp / "efivars"
        self.efivars.mkdir()
        self.esp = self.tmp / "esp"
        for slot in ("xpf-A", "xpf-B"):
            d = self.esp / "EFI" / slot
            d.mkdir(parents=True)
            (d / "shimx64.efi").write_text("shim")
            (d / "grubx64.efi").write_text("grub")

        # #16449 recorded-front state, hermetic per test.
        self.state_dir = self.tmp / "state"
        self.state_dir.mkdir()
        self.state_file = self.state_dir / "uefi-bootorder-front"

        self.env_extra = {}

    def seed_recorded(self, front, slot, order):
        self.state_file.write_text(
            f"front={front}\nslot={slot}\norder={order}\n")

    def recorded(self):
        if not self.state_file.exists():
            return {}
        out = {}
        for line in self.state_file.read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
        return out

    # ── NVRAM helpers ──
    def seed(self, entries, order):
        (self.nvram / "entries").write_text(
            "".join(e + "\n" for e in entries))
        (self.nvram / "order").write_text(order)

    def entries(self):
        """[(id, label, loader)] currently in the mock NVRAM."""
        out = []
        for line in (self.nvram / "entries").read_text().splitlines():
            if line.strip():
                out.append(tuple(line.split("|", 2)))
        return out

    def order(self):
        return [x for x in (self.nvram / "order").read_text().split(",") if x]

    def ids_for(self, label):
        return [i for i, l, _ in self.entries() if l == label]

    def calls(self):
        p = self.nvram / "calls"
        return p.read_text().splitlines() if p.exists() else []

    def run_slots(self):
        env = dict(os.environ)
        env.update({
            "PATH": f"{self.bin}:{env.get('PATH', '')}",
            "MOCK_NVRAM": str(self.nvram),
            "MOCK_ESP_SRC": self.esp_src,
            "MOCK_PKNAME": Path(self.esp_disk).name,
            "MOCK_PARTN": "1",
            "XPF_UEFI_SLOTS_DEV_ROOT": str(self.devroot),
            "XPF_UEFI_SLOTS_EFIVARS": str(self.efivars),
            "XPF_UEFI_SLOTS_ESP": str(self.esp),
            "XPF_UEFI_SLOTS_STATE_DIR": str(self.state_dir),
            "XPF_UEFI_SLOTS_STATE": str(self.state_file),
        })
        env.update(self.env_extra)
        res = subprocess.run(["/bin/sh", str(SCRIPT)], env=env,
                             capture_output=True, text=True)
        # The script's whole contract is "degraded, not bricked": it must never
        # fail the boot, on any path.
        self.assertEqual(res.returncode, 0,
                         f"the slot registrar must always exit 0: {res.stderr}")
        return res


class FreshBoxTests(_SlotsBase):
    def test_fresh_box_registers_both_slots_with_their_own_shim(self):
        self.seed([UBUNTU, PXE], "0000,0001")
        self.run_slots()
        got = {l: ldr for _, l, ldr in self.entries()}
        self.assertEqual(got.get("xpf-A"), "\\EFI\\xpf-A\\shimx64.efi")
        self.assertEqual(got.get("xpf-B"), "\\EFI\\xpf-B\\shimx64.efi")

    def test_disk_name_ending_in_p_is_not_truncated(self):
        # The old sed parse turned /dev/sdap1 into /dev/sda when /dev/sda
        # happened to exist. The mocked lsblk result is authoritative, and the
        # device-root symlink keeps the real `-b` validation in the path.
        alias = self.devroot / "sdap"
        if not alias.exists():
            alias.symlink_to(self.esp_disk)
        self.env_extra.update({
            "MOCK_ESP_SRC": "/dev/sdap1",
            "MOCK_PKNAME": "sdap",
            "MOCK_PARTN": "1",
        })
        self.seed([UBUNTU], "0000")
        self.run_slots()
        creates = [c for c in self.calls() if "--create" in c]
        self.assertEqual(len(creates), 2)
        for call in creates:
            self.assertIn("--disk /dev/sdap --part 1", call)

    def test_fresh_box_seeds_a_first_then_b_and_keeps_the_other_entries(self):
        # efibootmgr --create PREPENDS, so creating A then B would leave B in
        # front without the explicit seed (caught live during #1930).
        self.seed([UBUNTU, PXE], "0000,0001")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order()[:2], [a, b])
        # Non-destructive: every pre-existing entry survives, in order.
        self.assertEqual(self.order()[2:], ["0000", "0001"])

    def test_rerun_is_idempotent_and_creates_no_duplicates(self):
        self.seed([UBUNTU, PXE], "0000,0001")
        self.run_slots()
        first = sorted(self.entries())
        self.run_slots()
        self.assertEqual(sorted(self.entries()), first,
                         "a second boot changed NVRAM — the registrar is not "
                         "idempotent")

    def test_unstaged_slot_is_skipped_without_failing_the_boot(self):
        (self.esp / "EFI" / "xpf-B" / "shimx64.efi").unlink()
        self.seed([UBUNTU], "0000")
        res = self.run_slots()
        self.assertEqual(self.ids_for("xpf-B"), [])
        self.assertIn("ESP dir not staged", res.stderr)
        self.assertEqual(len(self.ids_for("xpf-A")), 1)


class WrongPathAndDuplicateTests(_SlotsBase):
    def test_entry_sharing_the_label_but_not_the_loader_is_deleted(self):
        # A stale/foreign label collision would chainload the wrong loader and
        # poison BootNext (r1/r2 Codex High).
        self.seed(["0007|xpf-A|\\EFI\\ubuntu\\shimx64.efi", UBUNTU],
                  "0007,0000")
        res = self.run_slots()
        self.assertIn("deleting WRONG-path entry Boot0007", res.stderr)
        self.assertNotIn("0007", [i for i, _, _ in self.entries()])
        ids = self.ids_for("xpf-A")
        self.assertEqual(len(ids), 1)
        self.assertEqual(
            [ldr for i, l, ldr in self.entries() if i == ids[0]][0],
            "\\EFI\\xpf-A\\shimx64.efi")

    def test_duplicate_correct_entries_are_deduped_to_exactly_one(self):
        # The original label guard was anchored at `$` and missed the
        # TAB-then-path shape, so every boot created another slot.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-A|\\EFI\\xpf-A\\shimx64.efi", UBUNTU],
                  "0007,0008,0000")
        res = self.run_slots()
        self.assertIn("deleting duplicate correct entry", res.stderr)
        self.assertEqual(len(self.ids_for("xpf-A")), 1,
                         "a duplicated slot makes BootNext ambiguous")
        # The FIRST correct one is kept, and no new entry was created for A.
        self.assertEqual(self.ids_for("xpf-A"), ["0007"])

    def test_a_wrong_path_duplicate_pair_leaves_one_correct_entry(self):
        # Both classes at once: one correct, one label-colliding.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-A|\\EFI\\foreign\\shimx64.efi", UBUNTU],
                  "0007,0008,0000")
        self.run_slots()
        self.assertEqual(self.ids_for("xpf-A"), ["0007"])

    def test_loader_path_match_is_case_insensitive(self):
        # efibootmgr renders firmware paths in whatever case the entry holds;
        # the shell guard matches case-insensitively, so an upper-case render
        # must NOT be treated as a wrong-path entry and deleted.
        self.seed(["0007|xpf-A|\\EFI\\XPF-A\\SHIMX64.EFI", UBUNTU], "0007,0000")
        res = self.run_slots()
        self.assertNotIn("deleting WRONG-path entry Boot0007", res.stderr)
        self.assertEqual(self.ids_for("xpf-A"), ["0007"])


class BootOrderTests(_SlotsBase):
    def test_promoted_slot_b_stays_in_front_and_is_not_reseeded_to_a(self):
        # The kernel channel promoted B. A self-heal that forced "A first"
        # would UNDO that promotion (r1 Codex High) — silently, on the next
        # ordinary boot.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0008,0007,0000")
        self.run_slots()
        self.assertEqual(self.order()[0], "0008",
                         "the promoted slot lost the BootOrder front")

    def test_non_xpf_front_preserves_promoted_order(self):
        # An operator may place ubuntu/PXE ahead of the promoted slot. A
        # subsequent boot must preserve that explicit BootOrder rather than
        # treating any non-xpf front as a fresh box and seeding A first.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU, PXE],
                  "0000,0008,0007,0001")
        self.run_slots()
        self.assertEqual(
            self.order(), ["0000", "0008", "0007", "0001"],
            "the registrar overrode the operator's non-xpf BootOrder front")
        self.assertEqual(
            [c for c in self.calls() if "--bootorder" in c], [],
            "the registrar rewrote an existing BootOrder")

        self.run_slots()
        self.assertEqual(
            self.order(), ["0000", "0008", "0007", "0001"],
            "the next boot changed the operator's explicit BootOrder")

    def test_non_xpf_front_survives_missing_slot_registration(self):
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU, PXE],
                  "0000,0008,0001")
        self.run_slots()
        a_ids = self.ids_for("xpf-A")
        self.assertEqual(len(a_ids), 1)
        self.assertEqual(
            self.order(), ["0000", a_ids[0], "0008", "0001"],
            "registering a missing slot displaced the operator's default or "
            "reordered existing entries")

    def test_promoted_b_is_preserved_even_when_slot_a_must_be_recreated(self):
        # B promoted, A's entry lost (a firmware reset that took one entry).
        # The self-heal recreates A — and --create PREPENDS — so the promoted
        # default must be re-asserted, not left wherever the create put it.
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU], "0008,0000")
        self.run_slots()
        self.assertEqual(self.order()[0], "0008")
        self.assertEqual(len(self.ids_for("xpf-A")), 1)

    def test_unreadable_bootorder_writes_no_bootorder_at_all(self):
        # A reseed built from an EMPTY $ORDER would emit `--bootorder <A>,<B>`
        # and WIPE every other entry — PXE, recovery, the firmware's own. The
        # guard must leave NVRAM's order untouched instead.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU, PXE],
                  "0007,0008,0000,0001")
        self.env_extra["MOCK_HIDE_BOOTORDER"] = "1"
        res = self.run_slots()
        self.assertIn("could not read BootOrder", res.stderr)
        self.assertEqual(
            [c for c in self.calls() if "--bootorder" in c], [],
            "the registrar wrote a BootOrder it could not read first — that "
            "reseed wipes PXE/recovery/firmware entries")
        self.assertEqual(self.order(), ["0007", "0008", "0000", "0001"],
                         "the pre-existing BootOrder was not left intact")

    def test_no_xpf_slot_id_leaves_bootorder_unchanged(self):
        # Nothing staged at all: no slot can be registered, so there is no
        # xpf-A id to seed with and BootOrder must be left alone.
        for slot in ("xpf-A", "xpf-B"):
            (self.esp / "EFI" / slot / "shimx64.efi").unlink()
        self.seed([UBUNTU, PXE], "0000,0001")
        res = self.run_slots()
        self.assertIn("no xpf-A slot id", res.stderr)
        self.assertEqual(self.order(), ["0000", "0001"])
        self.assertEqual([c for c in self.calls() if "--bootorder" in c], [])

class DistributorTakeover16449Tests(_SlotsBase):
    """#16449: a bootloader postinst prepends the distributor entry.

    RED on master: with no recorded-front state the registrar preserved
    ANY non-xpf front, so the Ubuntu entry a grub-efi-amd64-signed /
    shim-signed postinst prepended (grub-install with NVRAM writes)
    stayed in front forever and the LANE-1 arm refused.
    """

    def test_postinst_prepend_restores_recorded_slot_front(self):
        # Boot 1: fresh box seeds A first and records it.
        self.seed([UBUNTU, PXE], "0000,0001")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order()[0], a)
        self.assertEqual(self.recorded().get("front"), a)
        self.assertEqual(self.recorded().get("slot"), "xpf-A")
        # Simulate the postinst: Ubuntu entry (re)created/prepended.
        (self.nvram / "order").write_text(f"0000,{a},{b},0001")
        calls_before = len(self.calls())
        # Boot 2: the registrar must re-assert the recorded slot front.
        res = self.run_slots()
        self.assertIn("bootloader postinst rewrote NVRAM", res.stderr)
        self.assertEqual(self.order(), [a, "0000", b, "0001"],
                         "the distributor entry kept the front after a "
                         "bootloader update — BootCurrent would be the "
                         "ubuntu entry, not a slot, and the LANE-1 arm "
                         "would refuse")
        self.assertTrue(any("--bootorder" in c
                            for c in self.calls()[calls_before:]))
        self.assertEqual(self.recorded().get("front"), a)

    def test_postinst_prepend_restores_promoted_slot_b(self):
        # Promoted B is the recorded front; a postinst prepend of the
        # distributor entry must restore B, never reseed to A.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0008,0007,0000")
        self.run_slots()
        self.assertEqual(self.recorded().get("slot"), "xpf-B")
        (self.nvram / "order").write_text("0000,0008,0007")
        self.run_slots()
        self.assertEqual(self.order(), ["0008", "0000", "0007"])

    def test_operator_pxe_front_still_preserved(self):
        # Acceptance control: a genuine operator PXE front (the existing
        # operator-front test's shape) is NOT a distributor entry and
        # must survive, recorded and on the next boot.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU, PXE],
                  "0001,0007,0008,0000")
        self.run_slots()
        self.assertEqual(self.order(), ["0001", "0007", "0008", "0000"])
        self.assertEqual(self.recorded().get("front"), "0001")
        self.assertEqual(self.recorded().get("slot"), "")
        self.run_slots()
        self.assertEqual(self.order(), ["0001", "0007", "0008", "0000"])

    def test_operator_ubuntu_front_without_recorded_slot_preserved(self):
        # An operator who deliberately leads with the stock Ubuntu entry
        # on a box with NO recorded slot front keeps that front. The
        # first sight records it as the operator front; it is never
        # taken over on missing state.
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0000,0007,0008")
        res = self.run_slots()
        self.assertIn("no recorded slot front", res.stderr)
        self.assertEqual(self.order(), ["0000", "0007", "0008"])
        self.assertEqual(self.recorded().get("front"), "0000")
        self.assertEqual(self.recorded().get("slot"), "")
        self.run_slots()
        self.assertEqual(self.order(), ["0000", "0007", "0008"])

    def test_distributor_front_with_operator_recorded_front_preserved(self):
        # The operator front was recorded (PXE), then the operator
        # switched the front to Ubuntu by hand: no recorded SLOT front,
        # so the distributor front is preserved, not taken over.
        self.seed_recorded("0001", "", "0001,0007,0008,0000")
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU, PXE],
                  "0000,0007,0008,0001")
        self.run_slots()
        self.assertEqual(self.order()[0], "0000")

    def test_garbled_state_file_never_takes_over(self):
        self.state_file.write_text("garbage\x00not a state file\n")
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0000,0007,0008")
        self.run_slots()
        self.assertEqual(self.order(), ["0000", "0007", "0008"],
                         "garbled recorded state caused a takeover")

    def test_missing_state_file_never_takes_over(self):
        self.assertFalse(self.state_file.exists())
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0000,0008,0007")
        self.run_slots()
        self.assertEqual(self.order(), ["0000", "0008", "0007"])

    def test_recorded_slot_deleted_recovers_via_surviving_slot(self):
        # Recorded A was deleted from NVRAM (firmware reset took one
        # entry); registration recreates it and the takeover re-asserts
        # the recreated A rather than stranding on a stale id.
        self.seed_recorded("0007", "xpf-A", "0007,0008,0000")
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0000,0008")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        self.assertEqual(self.order()[0], a)
        self.assertEqual(self.recorded().get("front"), a)

    def test_fresh_seed_records_slot_front(self):
        self.seed([UBUNTU, PXE], "0000,0001")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        self.assertEqual(self.recorded(),
                         {"front": a, "slot": "xpf-A",
                          "order": ",".join(self.order())})


class FullNvramLoss19409Tests(_SlotsBase):
    """#19409: full UEFI NVRAM loss must respect the recorded BootOrder front.

    RED on master: when both xpf-A and xpf-B are absent from BootOrder
    (PRE_HAS_XPF empty), the registrar fell through to the fresh-seed arm
    without calling read_recorded_front, blindly writing A_ID,B_ID,... and
    overwriting /var/lib/xpf/uefi-bootorder-front with slot=xpf-A even when
    xpf-B was the promoted slot.
    """

    def test_full_nvram_loss_empty_bootorder_restores_recorded_slot_b(self):
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed([], "")
        res = self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, a],
                         "full NVRAM loss with recorded slot=xpf-B must "
                         "restore xpf-B ahead of xpf-A")
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B", "order": f"{b},{a}"})
        self.assertIn("full NVRAM recovery", res.stderr)
        self.assertIn("xpf-B", res.stderr)
        # Idempotent on subsequent boot.
        self.run_slots()
        self.assertEqual(self.order(), [b, a])
        self.assertEqual(self.recorded().get("slot"), "xpf-B")

    def test_full_nvram_loss_firmware_default_bootorder_restores_recorded_slot_b(self):
        # Firmware auto-recreated non-xpf entries (e.g. UEFI Shell / ubuntu /
        # PXE) after NVRAM wipe; neither xpf slot is in PRE_ORDER.
        shell = "0005|UEFI Shell|\\EFI\\shell.efi"
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000,0001")
        self.seed([shell, UBUNTU, PXE], "0005,0000,0001")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, a, "0005", "0000", "0001"])
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B",
                          "order": ",".join(self.order())})

    def test_full_bootorder_loss_actively_reorders_recorded_slot_b_first(self):
        # BootOrder lost both xpf slots (PRE_ORDER="0005"), while xpf-B's
        # entry (0008) survived and xpf-A must be recreated. Creating xpf-A
        # prepends A_ID ahead of 0005 without 0008 in ORDER — so restoring B
        # requires an explicit --bootorder rewrite, not passive reliance on
        # efibootmgr --create's prepend ordering.
        shell = "0005|UEFI Shell|\\EFI\\shell.efi"
        self.seed_recorded("0008", "xpf-B", "0008,0007,0005")
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", shell], "0005")
        res = self.run_slots()
        a = self.ids_for("xpf-A")[0]
        self.assertEqual(self.order(), ["0008", a, "0005"])
        self.assertTrue(any("--bootorder" in c for c in self.calls()),
                        "registrar did not actively rewrite BootOrder to put "
                        "recorded xpf-B first")
        self.assertIn("restoring recorded front xpf-B", res.stderr)
        self.assertEqual(self.recorded(),
                         {"front": "0008", "slot": "xpf-B",
                          "order": f"0008,{a},0005"})

    def test_full_nvram_loss_recorded_slot_b_only_b_staged(self):
        # Only xpf-B exists on the ESP: full NVRAM loss with recorded xpf-B
        # must restore B_ID first without requiring A_ID to be present.
        (self.esp / "EFI" / "xpf-A" / "shimx64.efi").unlink()
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed([UBUNTU], "0000")
        self.run_slots()
        self.assertEqual(self.ids_for("xpf-A"), [])
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, "0000"])
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B", "order": f"{b},0000"})

    def test_full_nvram_loss_recorded_slot_b_missing_esp_falls_back_to_slot_a(self):
        # Recorded front says xpf-B, but xpf-B is missing from the ESP while
        # xpf-A is intact: must warn loudly and fall back cleanly to A_ID.
        (self.esp / "EFI" / "xpf-B" / "shimx64.efi").unlink()
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed([UBUNTU], "0000")
        res = self.run_slots()
        self.assertEqual(self.ids_for("xpf-B"), [])
        a = self.ids_for("xpf-A")[0]
        self.assertEqual(self.order(), [a, "0000"])
        self.assertIn("WARNING", res.stderr)
        self.assertIn("xpf-B", res.stderr)
        self.assertIn("falling back to xpf-A", res.stderr)
        self.assertEqual(self.recorded(),
                         {"front": a, "slot": "xpf-A", "order": f"{a},0000"})

    def test_full_nvram_loss_recorded_slot_a_restores_slot_a_first(self):
        self.seed_recorded("0007", "xpf-A", "0007,0008,0000")
        self.seed([UBUNTU], "0000")
        res = self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [a, b, "0000"])
        self.assertIn("full NVRAM recovery: restoring recorded front xpf-A",
                      res.stderr)
        self.assertEqual(self.recorded(),
                         {"front": a, "slot": "xpf-A",
                          "order": f"{a},{b},0000"})

    def test_full_nvram_loss_recorded_slot_a_missing_esp_falls_back_to_slot_b(self):
        # Symmetric fallback: recorded front says xpf-A, but xpf-A is unstaged
        # on the ESP while xpf-B is intact -> warn loudly and fall back to B.
        (self.esp / "EFI" / "xpf-A" / "shimx64.efi").unlink()
        self.seed_recorded("0007", "xpf-A", "0007,0008,0000")
        self.seed([UBUNTU], "0000")
        res = self.run_slots()
        self.assertEqual(self.ids_for("xpf-A"), [])
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, "0000"])
        self.assertIn("WARNING", res.stderr)
        self.assertIn("xpf-A", res.stderr)
        self.assertIn("falling back to xpf-B", res.stderr)
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B", "order": f"{b},0000"})

    def test_full_nvram_loss_absent_state_file_seeds_slot_a(self):
        # Genuine factory first boot (no recorded state file) with empty
        # NVRAM must still deterministically seed xpf-A first.
        self.assertFalse(self.state_file.exists())
        self.seed([], "")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [a, b])
        self.assertEqual(self.recorded(),
                         {"front": a, "slot": "xpf-A", "order": f"{a},{b}"})

    def test_full_nvram_loss_corrupt_state_file_seeds_slot_a(self):
        pwn = self.tmp / "pwned-metachar"
        for name, content in (
            ("binary-garbage", "garbage\x00not a state file\n"),
            ("nul-in-empty-slot", "front=0000\nslot=\x00\norder=0000\n"),
            ("nul-in-slot-b", "front=0008\nslot=xpf-B\x00\norder=0008\n"),
            ("missing-front", "slot=xpf-B\norder=0008,0007\n"),
            ("missing-slot-line", "front=0000\norder=0000,0007\n"),
            ("unknown-slot", "front=0000\nslot=garbage\norder=0000,0007\n"),
            ("corrupt-first-front", "front=ZZZZ\nfront=0008\nslot=xpf-B\n"),
            ("shell-metacharacters",
             f"front=$(touch {pwn})\nslot=xpf-B;touch {pwn}\n"),
        ):
            with self.subTest(case=name):
                self.setUp()
                self.state_file.write_text(content)
                self.seed([UBUNTU], "0000")
                self.run_slots()
                a = self.ids_for("xpf-A")[0]
                b = self.ids_for("xpf-B")[0]
                self.assertEqual(self.order(), [a, b, "0000"])
                self.assertEqual(self.recorded(),
                                 {"front": a, "slot": "xpf-A",
                                  "order": f"{a},{b},0000"})
                self.assertFalse(pwn.exists(),
                                 "shell metacharacters in state file executed")

    def test_full_nvram_loss_bootorder_failure_preserves_existing_state_file(self):
        # If efibootmgr --bootorder fails when restoring xpf-B (or falling
        # back), do NOT overwrite /var/lib/xpf/uefi-bootorder-front with a
        # state that was never committed to NVRAM.
        shell = "0005|UEFI Shell|\\EFI\\shell.efi"
        self.seed_recorded("0008", "xpf-B", "0008,0007,0005")
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", shell], "0005")
        self.env_extra["MOCK_BOOTORDER_RC"] = "1"
        res = self.run_slots()
        self.assertIn("WARNING: failed to seed BootOrder", res.stderr)
        # Original recorded state must remain completely untouched.
        self.assertEqual(self.recorded(),
                         {"front": "0008", "slot": "xpf-B",
                          "order": "0008,0007,0005"})

    def test_full_nvram_loss_recorded_operator_front_surviving_preserved(self):
        # Operator explicitly placed PXE (0001) first (recorded with empty
        # slot=), then both xpf slots disappeared while 0001 still leads
        # PRE_ORDER: preserve the operator's front instead of stealing it.
        self.seed_recorded("0001", "", "0001,0007,0008,0000")
        self.seed([UBUNTU, PXE], "0001,0000")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), ["0001", a, b, "0000"])
        self.assertEqual(self.recorded().get("front"), "0001")
        self.assertEqual(self.recorded().get("slot"), "")

    def test_bootorder_only_wipe_surviving_operator_front_reinserts_existing_slots(self):
        # BootOrder dropped both xpf slots (PRE_ORDER="0001,0000") while
        # 0007 (xpf-A) and 0008 (xpf-B) still exist in NVRAM entries (so
        # register_slot does not call --create). Preserving operator front
        # 0001 must still re-insert 0007 and 0008 behind it cleanly.
        self.seed_recorded("0001", "", "0001,0007,0008,0000")
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU, PXE],
                  "0001,0000")
        self.run_slots()
        self.assertEqual(self.order(), ["0001", "0007", "0008", "0000"])
        self.assertEqual(self.recorded(),
                         {"front": "0001", "slot": "",
                          "order": "0001,0007,0008,0000"})

    def test_full_nvram_loss_lowercase_hex_operator_front_case_normalized(self):
        # Lowercase hex in recorded front=000a matches uppercase Boot000A.
        pxe_a = "000A|UEFI PXE-A|PciRoot(0x0)/Pci(0x3,0x0)"
        self.seed_recorded("000a", "", "000a,0007,0008,0000")
        self.seed([UBUNTU, pxe_a], "000A,0000")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), ["000A", a, b, "0000"])
        self.assertEqual(self.recorded().get("front"), "000A")
        self.assertEqual(self.recorded().get("slot"), "")

    def test_full_nvram_loss_trailing_comma_and_duplicates_sanitized(self):
        # Firmware BootOrder with trailing comma and duplicate entries must
        # be sanitized cleanly (no empty tokens or duplicates passed to
        # efibootmgr --bootorder, which strict MOCK_EFIBOOTMGR rejects).
        shell = "0005|UEFI Shell|\\EFI\\shell.efi"
        self.seed_recorded("0008", "xpf-B", "0008,0007,0005,0000")
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", shell, UBUNTU],
                  "0005,0005,0000,")
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        self.assertEqual(self.order(), ["0008", a, "0005", "0000"])
        self.assertEqual(self.recorded(),
                         {"front": "0008", "slot": "xpf-B",
                          "order": f"0008,{a},0005,0000"})

    def test_full_nvram_loss_recorded_operator_front_wiped_seeds_slot_a(self):
        # Operator had PXE (0001) recorded, then a total NVRAM wipe erased
        # 0001 too (PRE_ORDER empty): fall back cleanly to seeding xpf-A.
        self.seed_recorded("0001", "", "0001,0007,0008")
        self.seed([], "")
        res = self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [a, b])
        self.assertIn("WARNING", res.stderr)
        self.assertEqual(self.recorded(),
                         {"front": a, "slot": "xpf-A", "order": f"{a},{b}"})

    def test_full_nvram_loss_transient_slot_b_create_failure_recovers_next_boot(self):
        """Regression for #20484: transient xpf-B create failure must not clobber recorded xpf-B."""
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed([UBUNTU], "0000")
        # Boot 1: xpf-B is staged on ESP, but efibootmgr --create transiently fails for xpf-B.
        self.env_extra["MOCK_CREATE_FAIL_LABEL"] = "xpf-B"
        res1 = self.run_slots()
        a = self.ids_for("xpf-A")[0]
        self.assertEqual(self.ids_for("xpf-B"), [])
        self.assertEqual(self.order(), [a, "0000"])
        self.assertIn("without overwriting recorded xpf-B promotion", res1.stderr)
        # Durable promotion state must NOT be overwritten with xpf-A.
        self.assertEqual(self.recorded(),
                         {"front": "0008", "slot": "xpf-B",
                          "order": "0008,0007,0000"})

        # Boot 2: NVRAM create succeeds again -> xpf-B is created and promoted back to front.
        self.env_extra.pop("MOCK_CREATE_FAIL_LABEL", None)
        res2 = self.run_slots()
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, a, "0000"])
        self.assertIn("completing interrupted NVRAM recovery", res2.stderr)
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B",
                          "order": f"{b},{a},0000"})

    def test_interrupted_recovery_after_slot_a_create_recovers_slot_b_next_boot(self):
        """Regression for #20484: interruption after xpf-A create must not pin xpf-A."""
        # Simulate NVRAM left after a partial/killed first recovery run where
        # only xpf-A was created and prepended ahead of Ubuntu, while recorded
        # state still shows xpf-B and xpf-B is staged on ESP.
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi", UBUNTU], "0007,0000")
        res = self.run_slots()
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, "0007", "0000"])
        self.assertIn("completing interrupted NVRAM recovery", res.stderr)
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B",
                          "order": f"{b},0007,0000"})

    def test_full_nvram_loss_bootorder_failure_recovers_recorded_slot_b_next_boot(self):
        """Regression for #20484: transient --bootorder failure finishes recovery next boot."""
        shell = "0005|UEFI Shell|\\EFI\\shell.efi"
        self.seed_recorded("0008", "xpf-B", "0008,0007,0005")
        self.seed(["0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", shell], "0005")
        self.env_extra["MOCK_BOOTORDER_RC"] = "1"
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        # Boot 1 prepended xpf-A into BootOrder while --bootorder failed to put 0008 first.
        self.assertEqual(self.order(), [a, "0005"])
        self.assertEqual(self.recorded(),
                         {"front": "0008", "slot": "xpf-B",
                          "order": "0008,0007,0005"})
        # Boot 2: --bootorder succeeds; 0008 was not in PRE_ORDER so recovery completes.
        self.env_extra.pop("MOCK_BOOTORDER_RC", None)
        res2 = self.run_slots()
        self.assertEqual(self.order(), ["0008", a, "0005"])
        self.assertIn("completing interrupted NVRAM recovery", res2.stderr)
        self.assertEqual(self.recorded(),
                         {"front": "0008", "slot": "xpf-B",
                          "order": f"0008,{a},0005"})

    def test_true_full_nvram_loss_bootorder_failure_keeps_slot_b_leading_next_boot(self):
        """Regression for #20484: true full NVRAM loss + --bootorder failure keeps xpf-B first."""
        # Neither xpf-A nor xpf-B exists in NVRAM (true full wipe). Because
        # efibootmgr --create prepends, creating xpf-A first and xpf-B second
        # leaves BootOrder as B,A,0000 even when --bootorder fails (or on kill
        # after the second create), so Boot 2 preserves xpf-B instead of
        # overwriting uefi-bootorder-front with xpf-A.
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed([UBUNTU], "0000")
        self.env_extra["MOCK_BOOTORDER_RC"] = "1"
        self.run_slots()
        a = self.ids_for("xpf-A")[0]
        b = self.ids_for("xpf-B")[0]
        self.assertEqual(self.order(), [b, a, "0000"])
        self.assertEqual(self.recorded().get("slot"), "xpf-B")

        # Boot 2: --bootorder works; xpf-B stays first and recorded slot stays xpf-B.
        self.env_extra.pop("MOCK_BOOTORDER_RC", None)
        self.run_slots()
        self.assertEqual(self.order(), [b, a, "0000"])
        self.assertEqual(self.recorded(),
                         {"front": b, "slot": "xpf-B",
                          "order": f"{b},{a},0000"})

    def test_operator_reorder_to_slot_a_with_slot_b_in_bootorder_is_preserved(self):
        """Negative control (#20484): deliberate operator switch to xpf-A is preserved."""
        self.seed_recorded("0008", "xpf-B", "0008,0007,0000")
        self.seed(["0007|xpf-A|\\EFI\\xpf-A\\shimx64.efi",
                   "0008|xpf-B|\\EFI\\xpf-B\\shimx64.efi", UBUNTU],
                  "0007,0008,0000")
        self.run_slots()
        self.assertEqual(self.order(), ["0007", "0008", "0000"])
        self.assertEqual(self.recorded(),
                         {"front": "0007", "slot": "xpf-A",
                          "order": "0007,0008,0000"})


class NonFatalDegradeTests(_SlotsBase):
    def test_efibootmgr_that_cannot_read_nvram_skips_without_touching_state(self):
        self.seed([UBUNTU, PXE], "0000,0001")
        self.env_extra["MOCK_EFIBOOTMGR_RC"] = "1"
        res = self.run_slots()
        self.assertIn("cannot read NVRAM", res.stderr)
        self.assertEqual(self.entries(), [("0000", "ubuntu", UBUNTU.split("|", 2)[2]),
                                          ("0001", "UEFI PXEv4", PXE.split("|", 2)[2])])
        self.assertEqual(self.order(), ["0000", "0001"])

    def test_no_efivars_directory_skips(self):
        for f in self.efivars.iterdir():
            f.unlink()
        self.efivars.rmdir()
        res = self.run_slots()
        self.assertIn("not a UEFI boot", res.stderr)
        self.assertEqual(self.calls(), [])

    def test_no_esp_mounted_skips(self):
        self.env_extra["MOCK_ESP_SRC"] = ""
        res = self.run_slots()
        self.assertIn("no ESP mounted", res.stderr)

    def test_unresolved_esp_parent_skips(self):
        # If lsblk cannot resolve the source to a partition with a parent disk,
        # no efibootmgr --create may be attempted.
        self.env_extra.update({
            "MOCK_ESP_SRC": "/dev/does-not-exist9",
            "MOCK_PKNAME": "",
            "MOCK_PARTN": "",
        })
        res = self.run_slots()
        self.assertIn("could not parse ESP disk/part", res.stderr)
        self.assertEqual([c for c in self.calls() if "--create" in c], [])

    def test_a_failing_create_is_non_fatal_and_does_not_write_bootorder(self):
        self.seed([UBUNTU], "0000")
        self.env_extra["MOCK_CREATE_RC"] = "1"
        res = self.run_slots()
        self.assertIn("failed to register slot", res.stderr)
        self.assertEqual(self.order(), ["0000"])


if __name__ == "__main__":
    unittest.main()
