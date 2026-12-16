#!/usr/bin/env bash
# Shared raw-deploy reconciliation + verification helpers for the xpf test
# Incus deploy paths (setup.sh and cluster-setup.sh).
#
# Both scripts push xpfd/cli/xpf-userspace-dp to a VM with `incus file push`
# and then (re)start the systemd unit. Two classes of stale-state on the
# target VM silently defeat that swap and make a deploy report success while
# the node keeps running OLD code — the #1 false-result hazard:
#
#   #2176 (a): a leftover #1917 in-place-upgrade drop-in
#     /etc/systemd/system/xpfd.service.d/10-xpf-version.conf pins ExecStart to
#     a CONCRETE versioned binary (versions/<ver>/xpfd). A raw `incus file push`
#     replaces /usr/local/sbin/xpfd, but systemd still launches the pinned
#     versioned path, so the freshly-pushed binary never runs.
#
#   #2176 (b): after that drop-in's versions/ dir is removed,
#     /usr/local/sbin/{xpfd,cli,xpf-userspace-dp} are left as DANGLING symlinks
#     into versions/current/<bin>. `incus file push` onto a dangling symlink
#     fails (no target to write through), breaking the deploy.
#
# These helpers run BEFORE the binary push to reconcile both, and AFTER the
# restart to ASSERT the running binary sha == the pushed sha (#2176 (c)) and
# that the effective ExecStart is the base-unit path (no surviving pin).
#
# #2162: deploy_verify_pushed_sha generalizes the helper-only sha readback
# (#1962/#1980) so xpfd and cli get the same HARD post-push verification.
#
# #18544: deploy_reconcile_unit_shadows is the one DEB-path reconcile. It runs
# after the deb install and before the controlled cut. It removes the
# raw-deploy /etc copies of xpfd.service and the two boot-barrier units, which
# would otherwise shadow the packaged units.
#
# All functions take a FULLY-RESOLVED instance name (e.g. "loss:xpf-userspace-fw0"
# or "xpf-fw") because the two callers compute that differently (cluster-setup.sh
# r() remote prefix vs setup.sh INSTANCE_NAME). They depend on info()/warn()/die()
# being defined by the sourcing script (both define them identically).

# deploy_managed_bins is the push set: the binaries the raw deploy paths
# push into /usr/local/sbin. It is deliberately manifest.Names() minus
# xpf-day0-config, which raw deploy never pushes (it ships only inside
# the .deb) — this is an intentional subset, pinned by
# TestManagedBinaryDriftCanary (#17101), not a stale copy of the SSOT.
deploy_managed_bins=(xpfd cli xpf-userspace-dp)

# Resolve the LAN target for liveness priming using the same remote-qualified
# ref rules as cluster-env.sh. An explicit CLUSTER_LAN_HOST override wins;
# otherwise the cluster env's LAN_HOST supplies the name.
deploy_lan_host_ref() {
	local host="${CLUSTER_LAN_HOST:-${LAN_HOST:-}}"
	[[ -n "$host" ]] || return 1
	if [[ -n "${INCUS_REMOTE:-}" && "$host" != *:* ]]; then
		host="${INCUS_REMOTE}:${host}"
	fi
	printf '%s\n' "$host"
}

# The #1917 in-place-upgrade ExecStart pin drop-in (pkg/upgrade/flip.go
# unitDropinName). Removing it reverts the unit to the package/base-unit
# ExecStart=/usr/local/sbin/xpfd.
DEPLOY_VERSION_DROPIN="/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"

# deploy_reconcile_stale_pin <rinst>
#
# Detect a stale xpfd ExecStart override drop-in on the target and remove it,
# reverting to the base-unit ExecStart=/usr/local/sbin/xpfd, then daemon-reload
# so the change is in effect before the unit is (re)started. Without this a raw
# deploy pushes a new /usr/local/sbin/xpfd that systemd never launches (#2176a).
#
# Only the xpf-managed pin file (10-xpf-version.conf) is removed automatically;
# any OTHER, operator-authored ExecStart override under xpfd.service.d is a HARD
# FAILURE (we will not silently delete a drop-in we did not write).
deploy_reconcile_stale_pin() {
	local rinst="$1"

	# Is the managed #1917 pin present?
	if incus exec "$rinst" -- test -f "$DEPLOY_VERSION_DROPIN" 2>/dev/null; then
		warn "Removing stale #1917 ExecStart pin ($DEPLOY_VERSION_DROPIN) on $rinst — it would pin systemd to an OLD versioned xpfd and silently defeat this deploy (#2176)."
		incus exec "$rinst" -- rm -f "$DEPLOY_VERSION_DROPIN" 2>/dev/null \
			|| die "failed to remove stale ExecStart pin $DEPLOY_VERSION_DROPIN on $rinst"
		# Drop an empty xpfd.service.d if nothing else remains, so the unit
		# is purely the base file again.
		incus exec "$rinst" -- bash -c 'd=/etc/systemd/system/xpfd.service.d; [ -d "$d" ] && [ -z "$(ls -A "$d" 2>/dev/null)" ] && rmdir "$d"; true' 2>/dev/null || true
		incus exec "$rinst" -- systemctl daemon-reload 2>/dev/null || true
	fi

	# Refuse to proceed if SOME OTHER ExecStart override survives in the
	# drop-in dir — a raw deploy must never leave an unknown pin in force.
	local other
	other=$(incus exec "$rinst" -- bash -c '
		d=/etc/systemd/system/xpfd.service.d
		[ -d "$d" ] || exit 0
		grep -lE "^[[:space:]]*ExecStart[[:space:]]*=" "$d"/*.conf 2>/dev/null || true
	' 2>/dev/null || true)
	if [[ -n "$other" ]]; then
		die "unexpected ExecStart override(s) under xpfd.service.d on $rinst — a raw deploy will not run the pushed binary while these pin a different path. Remove them or fix the drop-in, then re-deploy:
$other"
	fi
}

# deploy_reconcile_dangling_sbin <rinst>
#
# Detect dangling /usr/local/sbin/{xpfd,cli,xpf-userspace-dp} symlinks (left
# pointing into a removed versions/current/ after a #1917 dogfood was torn
# down) and remove them, so the subsequent `incus file push` lands a fresh
# REGULAR file instead of failing to write through a broken symlink (#2176b).
deploy_reconcile_dangling_sbin() {
	local rinst="$1"
	local b
	for b in "${deploy_managed_bins[@]}"; do
		local p="/usr/local/sbin/$b"
		# -L: is a symlink; -e: resolves to an existing target. A symlink
		# that is NOT -e is dangling.
		if incus exec "$rinst" -- bash -c "[ -L '$p' ] && [ ! -e '$p' ]" 2>/dev/null; then
			warn "Replacing dangling symlink $p on $rinst (points into a removed versions/ dir) with the freshly-pushed binary (#2176)."
			incus exec "$rinst" -- rm -f "$p" 2>/dev/null \
				|| die "failed to remove dangling symlink $p on $rinst"
		fi
	done
}

# ── Raw-deploy unit shadows on the deb path (#18544) ─────────────────
# The raw deploy paths (cluster-setup.sh deploy_vm, setup.sh cmd_deploy) push
# test/incus/xpfd.service and the two boot barriers
# (scripts/image/xpf-{transit,input}-closed.service) into /etc/systemd/system.
# The .deb ships its OWN copy of all three under /usr/lib/systemd/system
# (debian/rules stages the same sources; xpfd.service also gains an
# ExecStartPre verify-dataplane line). systemd prefers /etc, so on a node that
# was raw-deployed even once, those copies SHADOW the packaged units through
# every later deb deploy, however old they are. Measured 2026-10-30:
# - the loss and tcp nodes ran xpfd with KillMode=control-group under debs
#   that ship KillMode=mixed (#18213), so systemd SIGTERMed the helper
#   alongside xpfd, and xpfd's orderly shutdown could not clear rg_active
#   (#18540);
# - loss fw0's barrier copies were older than the packaged barriers.
# The #1917 drop-in still pins xpfd's ExecStart/ExecStartPre; every other
# setting came from the /etc copy.
#
# A production install has no /etc copies. The deb path therefore removes
# them, so the units shipped in the deb being deployed govern. It does not
# re-sync them from the worktree: that would pair one tree's units with
# binaries from a deb that may come from another tree (XPF_DEPLOY_DEB_PATH).
# A later raw deploy pushes them again, which is that path's contract.
deploy_shadowed_units=(xpfd.service xpf-transit-closed.service xpf-input-closed.service)
DEPLOY_UNIT_ETC_DIR="/etc/systemd/system"
# Where dh_installsystemd installs a packaged unit. On merged-/usr both
# directories hold the same file. The loaded unit must be in one of them.
deploy_packaged_unit_dirs=(/usr/lib/systemd/system /lib/systemd/system)
# A removed /etc copy is parked here until the loaded unit has been verified,
# so a failed verification can put it back. It is on persistent storage, so a
# reboot between the move and the check cannot lose it (a /run stash could),
# and it is outside every systemd unit search path.
DEPLOY_UNIT_SHADOW_STASH="/var/lib/xpf-deploy-unit-shadow"
# The units the deploy cannot do without. Their reconcile HARD FAILS when the
# deb ships no packaged copy. Every other unit in deploy_shadowed_units is
# skipped with a warning in that case: a deb pinned through
# XPF_DEPLOY_DEB_PATH may predate the boot barriers (#9852, #10751), and its
# raw-pushed /etc copies are then the only ones there are.
deploy_required_units=(xpfd.service)

# deploy_unit_path_is_packaged <unit> <path>: rc 0 iff <path> is the unit's
# file in one of deploy_packaged_unit_dirs.
deploy_unit_path_is_packaged() {
	local d
	for d in "${deploy_packaged_unit_dirs[@]}"; do
		[[ "$2" == "$d/$1" ]] && return 0
	done
	return 1
}

# deploy_reconcile_unit_shadow <rinst> <unit>
#
# Make the packaged <unit> the one systemd has LOADED. The steps:
# 0. With no packaged copy on disk, skip a unit that is not in
#    deploy_required_units (warn, return 0). The deployed deb predates it.
#    A copy parked by an interrupted earlier run is put back first, into a
#    free /etc path only, since it is then the unit's only copy.
# 1. Park a regular-file /etc/systemd/system/<unit> in the stash. Refuse
#    (HARD FAIL, file kept) when a REQUIRED unit has no packaged copy.
# 2. Run daemon-reload, also when the file is already gone but systemd still
#    has it loaded.
# 3. ASSERT the result positively: LoadState=loaded, and FragmentPath is the
#    unit's file in a packaged dir. A unit that the /etc copy used to outrank
#    (/run/systemd/system, /usr/local/lib/systemd/system, a runtime mask) or
#    one systemd rejects fails the check. Any parked copy then goes back,
#    whether this run parked it or an earlier interrupted run did, as long
#    as the /etc path is free. systemd reloads, and the deploy dies. The
#    error names the parked copy, and says whether the reload worked.
# 4. Only then drop the stash, and re-point every install link
#    (/etc/systemd/system/*/<unit>, i.e. the WantedBy=/RequiredBy= .wants and
#    .requires links) that still targets the removed file. systemd adds those
#    dependencies by link NAME, so enablement and RequiredBy= hold either way;
#    re-pointing makes the links match a package install.
#
# A symlink at the /etc path is never removed, because this deploy did not
# write it:
# - a link to /dev/null is a mask (xpf-deploy.py's #7559 daemon hold). It
#   governs deliberately, so the deploy leaves it alone, warns, and returns 0;
# - any other link is an alias. It is not removed, and step 3 decides: an
#   alias that systemd does not resolve to the packaged file fails the
#   deploy.
#
# The function never starts, stops or restarts a unit. daemon-reload only
# replaces what is loaded, and the new settings first apply at the unit's next
# stop/start (for xpfd, the controlled cut; for the boot barriers, the next
# boot). A second run changes nothing.
deploy_reconcile_unit_shadow() {
	local rinst="$1" unit="$2"
	local shadow="$DEPLOY_UNIT_ETC_DIR/$unit" stash="$DEPLOY_UNIT_SHADOW_STASH/$unit"
	local removed=0 have_packaged=0 required=0 d target frag state reason links l

	for d in "${deploy_packaged_unit_dirs[@]}"; do
		if incus exec "$rinst" -- test -f "$d/$unit" 2>/dev/null; then
			have_packaged=1
			break
		fi
	done
	for d in "${deploy_required_units[@]}"; do
		[[ "$d" == "$unit" ]] && required=1
	done
	if (( ! have_packaged && ! required )); then
		# The raw-pushed copy is then the only copy of this unit. If an
		# interrupted earlier run parked it, put it back (into a free /etc
		# path only), or this node boots without the unit while its install
		# links still name it.
		if incus exec "$rinst" -- test -f "$stash" 2>/dev/null; then
			if incus exec "$rinst" -- test -e "$shadow" 2>/dev/null ||
				incus exec "$rinst" -- test -L "$shadow" 2>/dev/null; then
				warn "No packaged $unit under ${deploy_packaged_unit_dirs[*]} on $rinst: the deployed deb predates it. A parked copy is at $stash, but $shadow is occupied, so it was NOT restored; inspect both by hand (#18544)."
				return 0
			fi
			incus exec "$rinst" -- mv -f "$stash" "$shadow" 2>/dev/null \
				|| die "no packaged $unit on $rinst and failed to put the parked $stash back at $shadow; restore it by hand, or the node boots without $unit"
			if incus exec "$rinst" -- systemctl daemon-reload 2>/dev/null; then
				warn "No packaged $unit under ${deploy_packaged_unit_dirs[*]} on $rinst: the deployed deb predates it. Put the parked $stash back at $shadow and reloaded (#18544)."
			else
				warn "No packaged $unit under ${deploy_packaged_unit_dirs[*]} on $rinst: the deployed deb predates it. Put the parked $stash back at $shadow, but daemon-reload FAILED; it loads at the next boot or reload (#18544)."
			fi
			return 0
		fi
		warn "No packaged $unit under ${deploy_packaged_unit_dirs[*]} on $rinst: the deployed deb predates it. Leaving $shadow as it is (#18544)."
		return 0
	fi

	if incus exec "$rinst" -- test -L "$shadow" 2>/dev/null; then
		target=$(incus exec "$rinst" -- readlink "$shadow" 2>/dev/null || true)
		if [[ "$target" == /dev/null ]]; then
			warn "$shadow on $rinst is masked (-> /dev/null): a deliberate hold, not a raw-deploy copy. Leaving it; the mask, not the packaged unit, governs $unit."
			return 0
		fi
		warn "$shadow on $rinst is a symlink to '${target:-?}', not a raw-deploy copy. Not removing it; checking that systemd resolves $unit to the packaged file."
	elif incus exec "$rinst" -- test -f "$shadow" 2>/dev/null; then
		if (( ! have_packaged )); then
			die "refusing to remove $shadow on $rinst: no packaged $unit under ${deploy_packaged_unit_dirs[*]} to fall back to; is the xpf deb installed?"
		fi
		warn "Removing stale raw-deploy unit $shadow on $rinst: it shadows the packaged $unit, so unit changes shipped in the deb never took effect here (#18544)."
		incus exec "$rinst" -- mkdir -p "$DEPLOY_UNIT_SHADOW_STASH" 2>/dev/null \
			|| die "failed to create $DEPLOY_UNIT_SHADOW_STASH on $rinst"
		incus exec "$rinst" -- mv -f "$shadow" "$stash" 2>/dev/null \
			|| die "failed to move $shadow aside on $rinst"
		removed=1
	fi

	# Reload after changing the disk, AND whenever systemd still has the /etc
	# copy LOADED: an earlier removal whose daemon-reload never ran leaves no
	# file to find, but the stale unit still governs the next stop.
	frag=$(incus exec "$rinst" -- systemctl show -p FragmentPath --value "$unit" 2>/dev/null || true)
	if (( removed )) || [[ "$frag" == "$shadow" ]]; then
		incus exec "$rinst" -- systemctl daemon-reload \
			|| die "systemctl daemon-reload failed on $rinst after reconciling $shadow"
		frag=$(incus exec "$rinst" -- systemctl show -p FragmentPath --value "$unit" 2>/dev/null || true)
	fi
	state=$(incus exec "$rinst" -- systemctl show -p LoadState --value "$unit" 2>/dev/null || true)

	# Verify the LOADED unit, positively. What governs the next stop is what
	# systemd loaded, and neither "the rm succeeded" nor "it is not the /etc
	# path" says that is the packaged file.
	reason=""
	if [[ "$state" != loaded ]]; then
		reason="$unit on $rinst has LoadState='${state:-unknown}' (FragmentPath='${frag}'), not loaded"
	elif ! deploy_unit_path_is_packaged "$unit" "$frag"; then
		reason="$unit on $rinst loads '${frag:-nothing}', not the packaged file under ${deploy_packaged_unit_dirs[*]} (#18544)"
	fi
	if [[ -n "$reason" ]]; then
		# Restore ANY parked copy, not only one this run made: an earlier run
		# interrupted after its move leaves one behind, and it is the last
		# unit that governed before the deploy. Restore it only into a free
		# /etc path; an occupied one (an alias, or a copy that never moved)
		# is never overwritten.
		if incus exec "$rinst" -- test -f "$stash" 2>/dev/null; then
			if incus exec "$rinst" -- test -e "$shadow" 2>/dev/null ||
				incus exec "$rinst" -- test -L "$shadow" 2>/dev/null; then
				die "$reason; a parked copy is at $stash on $rinst, but $shadow is occupied, so it was NOT restored. Inspect both by hand"
			fi
			incus exec "$rinst" -- mv -f "$stash" "$shadow" 2>/dev/null \
				|| die "$reason; ALSO failed to put $shadow back from $stash on $rinst; restore it by hand"
			if incus exec "$rinst" -- systemctl daemon-reload 2>/dev/null; then
				die "$reason; put the parked $stash back at $shadow and reloaded, so $rinst is as it was before the deploy"
			fi
			die "$reason; put the parked $stash back at $shadow, but daemon-reload FAILED, so systemd on $rinst may still have '$frag' loaded. Run systemctl daemon-reload there"
		fi
		die "$reason"
	fi

	# Verified. The parked copy is no longer needed (this also clears a stash
	# left by an interrupted earlier run).
	incus exec "$rinst" -- rm -rf "$stash" 2>/dev/null || true

	links=$(incus exec "$rinst" -- find "$DEPLOY_UNIT_ETC_DIR" -mindepth 2 -maxdepth 2 -type l -name "$unit" 2>/dev/null || true)
	for l in $links; do
		if [[ "$(incus exec "$rinst" -- readlink "$l" 2>/dev/null || true)" == "$shadow" ]]; then
			incus exec "$rinst" -- ln -sfn "$frag" "$l" \
				|| die "failed to re-point $l at $frag on $rinst"
		fi
	done
	info "$unit on $rinst loads the packaged unit ($frag)."
}

# deploy_reconcile_unit_shadows <rinst>: deploy_reconcile_unit_shadow for
# every unit the raw deploy pushes into /etc and the deb also ships.
deploy_reconcile_unit_shadows() {
	local rinst="$1" u
	for u in "${deploy_shadowed_units[@]}"; do
		deploy_reconcile_unit_shadow "$rinst" "$u"
	done
}

# deploy_verify_pushed_sha <rinst> <local_path> <remote_path> <label>
#
# Assert the on-VM sha256 of a just-pushed binary matches the local build.
# An `incus file push` can silently no-op and the local build can be stale;
# either leaves the VM running an old/absent binary. HARD FAIL on mismatch or
# empty readback (#2162 generalizes the #1962/#1980 helper-only check).
deploy_verify_pushed_sha() {
	local rinst="$1" local_path="$2" remote_path="$3" label="$4"
	local local_sum vm_sum
	local_sum=$(sha256sum "$local_path" | awk '{print $1}')
	# Readback may fail (binary absent) — || true so the explicit empty-check
	# below produces the clear diagnostic instead of set -e aborting here.
	vm_sum=$(incus exec "$rinst" -- sha256sum "$remote_path" 2>/dev/null | awk '{print $1}' || true)
	if [[ -z "$vm_sum" ]]; then
		die "$label not present on $rinst after push (sha256 readback empty: $remote_path)"
	fi
	if [[ "$local_sum" != "$vm_sum" ]]; then
		die "$label sha256 mismatch after push to $rinst (local=$local_sum vm=$vm_sum) — push silently no-op'd or the build is stale"
	fi
	info "Verified $label sha256 on $rinst ($local_sum)."
}
# deploy_verify_pushed_uid <rinst> <remote_path> <label>
#
# Assert the on-VM binary is root-owned. xpfd's validated-binary trust
# check (#17881) refuses to execute a helper owned by a non-root uid,
# and a raw `incus file push` preserves the workstation owner's uid
# unless the push pins --uid 0 --gid 0 (#18029): the pushed file lands
# uid-1000-owned and the helper can never start. HARD FAIL on a
# non-root uid or an empty readback, same as deploy_verify_pushed_sha.
# `-L` matches sha256sum's target semantics: managed binaries may remain valid
# symlinks, and their link-owner metadata does not describe the executable.
deploy_verify_pushed_uid() {
	local rinst="$1" remote_path="$2" label="$3"
	local vm_uid
	vm_uid=$(incus exec "$rinst" -- stat -L -c %u "$remote_path" 2>/dev/null || true)
	if [[ -z "$vm_uid" ]]; then
		die "$label not present on $rinst after push (uid readback empty: $remote_path)"
	fi
	if [[ "$vm_uid" != "0" ]]; then
		die "$label owned by uid $vm_uid on $rinst after push, not root (0) — xpfd refuses a non-root-owned helper (#17881/#18029); push with --uid 0 --gid 0"
	fi
	info "Verified $label uid 0 (root) on $rinst."
}

# deploy_running_xpfd_sha256 <rinst> [tries]
#
# Read back the sha256 of the LIVE xpfd process image on <rinst> and echo it on
# stdout; echo nothing (rc 1) if the unit has no live MainPID after <tries>
# one-second attempts (default 15). Never dies -- the caller decides whether an
# unreadable running-binary sha is fatal (a deploy: yes, #2176) or a recorded
# VOID (a ledger row: see test/incus/harness-result.sh).
#
# Extracted from deploy_verify_running_xpfd so there is exactly ONE running-exe
# readback in the tree. A second implementation would be free to disagree with
# this one about which process it read, and the whole point of the readback is
# that it is the authority on what is actually executing.
#
# Falsifiability: if the node is running something other than the pushed build
# this returns that other binary's sha, and every caller compares. If the
# measurement did not happen (no MainPID, incus unreachable, the unit dead) it
# returns EMPTY with rc 1 -- it never falls back to the on-disk path's sha,
# which would be a value indistinguishable from a healthy readback. On an empty
# instance name it returns empty rc 1 rather than reading the local host.
deploy_running_xpfd_sha256() {
	local rinst="${1:-}" tries_max="${2:-15}"
	[[ -n "$rinst" ]] || return 1
	local tries=0 run_raw="" run_sum=""
	while [[ $tries -lt $tries_max ]]; do
		# The remote emits the raw `sha256sum /proc/PID/exe` line; the first
		# field is split off locally to avoid nested single-quote awk fragility.
		# sha256sum on /proc/PID/exe reads the LIVE process image even if the
		# on-disk file was replaced after exec ("(deleted)").
		run_raw=$(incus exec "$rinst" -- bash -c '
			p=$(systemctl show -p MainPID --value xpfd 2>/dev/null)
			[ -n "$p" ] && [ "$p" != "0" ] || exit 1
			sha256sum "/proc/$p/exe" 2>/dev/null || exit 1
		' 2>/dev/null || true)
		run_sum=${run_raw%% *}
		[[ -n "$run_sum" ]] && break
		tries=$((tries + 1))
		# The wait exists so a unit that is still coming up is not read as
		# absent; it is a backstop on a WAIT, not a pass criterion.
		[[ $tries -lt $tries_max ]] && sleep 1
	done
	[[ -n "$run_sum" ]] || return 1
	printf '%s\n' "$run_sum"
}

# deploy_running_xpf_userspace_dp_sha256 <rinst> [tries]
#
# Read back the sha256 of the LIVE xpf-userspace-dp process image on <rinst>.
# The helper is a child of xpfd rather than its own systemd unit, so pidof
# selects the helper process and /proc/<pid>/exe remains the authority on what
# is executing. Exactly one helper PID is required: multiple matching helpers
# make the image identity ambiguous and therefore fail closed. Empty output
# with rc 1 means the helper was not running or the readback failed; callers
# must not substitute the on-disk path's hash.
deploy_running_xpf_userspace_dp_sha256() {
	local rinst="${1:-}" tries_max="${2:-15}"
	[[ -n "$rinst" ]] || return 1
	local tries=0 run_raw="" run_sum=""
	while [[ $tries -lt $tries_max ]]; do
		run_raw=$(incus exec "$rinst" -- bash -c '
			pids=$(pidof xpf-userspace-dp 2>/dev/null)
			set -- $pids
			[ "$#" -eq 1 ] || exit 1
			sha256sum "/proc/$1/exe" 2>/dev/null || exit 1
		' 2>/dev/null || true)
		run_sum=${run_raw%% *}
		[[ -n "$run_sum" ]] && break
		tries=$((tries + 1))
		[[ $tries -lt $tries_max ]] && sleep 1
	done
	[[ -n "$run_sum" ]] || return 1
	printf '%s\n' "$run_sum"
}

# deploy_verify_running_xpfd <rinst> <local_xpfd_path>
#
# After (re)start, assert the LIVE xpfd process is the binary we just pushed
# (running-exe sha == local build) AND that the effective systemd ExecStart is
# the base-unit /usr/local/sbin/xpfd path — i.e. no version pin survived. This
# is the backstop that turns a silent stale-binary deploy into a HARD failure
# (#2176c). The whole point: a deploy MUST rc!=0 if the running binary != the
# pushed binary.
deploy_verify_running_xpfd() {
	local rinst="$1" local_xpfd="$2"
	local local_sum want_exec="/usr/local/sbin/xpfd"
	local_sum=$(sha256sum "$local_xpfd" | awk '{print $1}')

	# Effective ExecStart must resolve to the base-unit path. `systemctl show`
	# emits ExecStart={ path=/usr/local/sbin/xpfd ; ... }; extract the path=.
	local exec_path
	exec_path=$(incus exec "$rinst" -- bash -c "systemctl show -p ExecStart --value xpfd 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n1" 2>/dev/null || true)
	if [[ -z "$exec_path" ]]; then
		die "could not read effective xpfd ExecStart on $rinst — cannot confirm the deploy is in effect"
	fi
	if [[ "$exec_path" != "$want_exec" ]]; then
		die "xpfd ExecStart on $rinst is '$exec_path', not the base-unit '$want_exec' — a version pin survived this deploy (#2176); systemd is launching a different binary than was pushed"
	fi

	# Running-process exe sha must equal the local build.
	local run_sum=""
	run_sum=$(deploy_running_xpfd_sha256 "$rinst")
	if [[ -z "$run_sum" ]]; then
		die "xpfd is not running on $rinst after deploy (no live MainPID) — cannot verify the running binary"
	fi
	if [[ "$run_sum" != "$local_sum" ]]; then
		die "running xpfd on $rinst (sha256=$run_sum) does not match the pushed build (sha256=$local_sum) — the deploy did NOT take effect (#2176); the node is running STALE code"
	fi
	info "Verified running xpfd on $rinst matches the pushed build ($local_sum, ExecStart=$exec_path)."
}

# deploy_verify_running_xpf_userspace_dp <rinst> <local_helper_path>
#
# After xpfd restarts, assert that the helper process image is the helper
# binary just pushed. Unlike xpfd, the helper is not a systemd unit; the
# process-image readback is the only authoritative identity check.
deploy_verify_running_xpf_userspace_dp() {
	local rinst="$1" local_helper="$2"
	local local_sum
	local_sum=$(sha256sum "$local_helper" | awk '{print $1}')
	local run_sum=""
	run_sum=$(deploy_running_xpf_userspace_dp_sha256 "$rinst" || true)
	if [[ -z "$run_sum" ]]; then
		die "xpf-userspace-dp is not running on $rinst after deploy — cannot verify the helper binary"
	fi
	if [[ "$run_sum" != "$local_sum" ]]; then
		die "running xpf-userspace-dp on $rinst (sha256=$run_sum) does not match the pushed build (sha256=$local_sum) — the node is running STALE helper code"
	fi
	info "Verified running xpf-userspace-dp on $rinst matches the pushed build ($local_sum)."
}
# ── Deploy attestation manifest (#11765, refused-deploy record #16290) ──
# The gate used to hash the worktree's CURRENT ./xpfd and compare it with
# the LIVE process image. Any rebuild between deploy and gate — even of the
# same commit — differs, because two stamped LDFLAGS are never stable:
# main.buildTime (Makefile date-now, second granularity) and main.version
# (the -dirty flag a clean-tree rebuild does not reproduce). Every HA gate
# therefore recorded VOID via exe_check=MISMATCH for a binary nobody
# rebuilt wrong; the comparison attested build REPRODUCIBILITY, which the
# toolchain cannot provide, instead of deployment IDENTITY, which the
# deploy path knows exactly.
#
# So the deploy path records what it SHIPPED, and the gate compares the
# running image against that record instead of against a fresh rebuild.
# The manifest is local, git-ignored, and bound to the checkout identity.
# A single-node deploy invalidates only its target slot before binary changes;
# an all-node deploy invalidates the whole manifest. Successful writes replace
# the affected slot(s) atomically and preserve a successfully deployed peer.
# Missing, invalid, or stale provenance fails closed.
#
# #16290: invalidation runs BEFORE the deploy body, but the new manifest is
# written only AFTER it succeeds. A refused cut (e.g. `xpfd upgrade
# --rolling` refuse-before-PREFLIGHT on a re-staged version tag) aborts
# under `set -e` before the write, leaving NO manifest at all. The nodes
# still run the previous build, yet every later gate recorded a bare
# VOID/exe_check=UNAVAILABLE with no pointer to the refusal. So a failed
# deploy now drops a sidecar marker next to the (absent) manifest naming
# the target and reason; the gate surfaces it in the VOID reason. The
# marker never attests binaries and never revives stale provenance: the
# manifest itself stays absent/invalidated (fail-closed), and a later
# successful deploy_write_manifest clears the marker atomically with
# the new record. A partially-cut rolling deploy likewise leaves the
# marker — completed nodes re-attest only on overall deploy success.
#
# Schema: schema=2, nodes {"0": <deploy record>, "1": <deploy record>}.
# Each record carries build_git_sha (HEAD + -dirty, ledger-excluded, cf.
# harness_build_git_sha), version, build_time, mode, deb, and binaries. Slots
# are independently replaced so a rolling rebuild cannot erase its peer.
# deploy_manifest_path [project_root]
# Echo the manifest path. XPF_DEPLOY_MANIFEST overrides (selftests point it
# at a fixture); otherwise <root>/dist-deb/xpf-deploy-manifest.json.
deploy_manifest_path() {
	if [[ -n "${XPF_DEPLOY_MANIFEST:-}" ]]; then
		printf '%s\n' "$XPF_DEPLOY_MANIFEST"
		return 0
	fi
	local root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
	printf '%s/dist-deb/xpf-deploy-manifest.json\n' "$root"
}

# deploy_manifest_invalidate <project_root> [0|1|all]
# A failed or partial deploy must not leave the previous successful artifact
# available to a later gate. A single-node attempt clears only that node's slot
# so a successfully deployed peer remains attestable.

# deploy_manifest_failure_path [project_root]
# Echo the refused/failed-deploy marker path: the manifest path with a
# .failed suffix, so XPF_DEPLOY_MANIFEST fixtures isolate it automatically.
deploy_manifest_failure_path() {
	local manifest
	manifest=$(deploy_manifest_path "${1:-}") || return 1
	printf '%s.failed\n' "$manifest"
}

# deploy_manifest_record_failure <project_root> <0|1|all> <reason>
# Record WHY the last deploy left no (or partial) attestation, so a later
# gate's VOID names the refused deploy instead of a bare
# exe_check=UNAVAILABLE (#16290). The reason is flattened to one line and
# bounded; the marker is a plain key=value file (no JSON parser needed on
# the read side). It is NOT provenance: it carries no binary identity and
# deploy_manifest_sha never reads it.
deploy_manifest_record_failure() {
	local root="$1" scope="${2:-all}" reason="${3:-deploy failed}"
	local marker flat
	[[ "$scope" == 0 || "$scope" == 1 || "$scope" == all ]] || return 1
	marker=$(deploy_manifest_failure_path "$root") || return 1
	flat=$(printf '%s' "$reason" | tr '\r\n\t' '   ' | tr -s ' ')
	flat="${flat:0:300}"
	[[ -n "$flat" ]] || flat="deploy failed"
	mkdir -p "$(dirname "$marker")" || return 1
	local tmp="$marker.tmp.$$"
	{
		printf 'target=%s\n' "$scope"
		printf 'failed_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
		printf 'reason=%s\n' "$flat"
	} >"$tmp" || { rm -f "$tmp"; return 1; }
	mv -f "$tmp" "$marker" || { rm -f "$tmp"; return 1; }
}

# deploy_manifest_failure_reason <project_root>
# Echo "deploy <target> failed: <reason>" from the marker, or nothing
# (rc 1) when no failed deploy is recorded. Gates append this to the
# exe_check=UNAVAILABLE VOID reason.
deploy_manifest_failure_reason() {
	local marker target="" reason=""
	marker=$(deploy_manifest_failure_path "$1") || return 1
	[[ -f "$marker" ]] || return 1
	local key value
	while IFS='=' read -r key value; do
		case "$key" in
			target) target="$value" ;;
			reason) reason="$value" ;;
		esac
	done <"$marker"
	[[ -n "$reason" ]] || return 1
	case "$target" in 0|1|all) ;; *) target="all" ;; esac
	printf 'deploy %s failed: %s\n' "$target" "$reason"
}

# deploy_manifest_clear_failure [project_root]
# Drop the failed-deploy marker. Called by deploy_write_manifest after a
# successful attestation write and by deploy_manifest_invalidate before a
# new attempt, so a stale refusal never outlives the state it described.
deploy_manifest_clear_failure() {
	local marker
	marker=$(deploy_manifest_failure_path "${1:-}") || return 1
	rm -f -- "$marker"
}

# deploy_exit_guard_on_exit <status>: restore a lab-downgrade floor before
# recording the failed deploy. The same handler serves direct deploy_vm_deb
# calls (floor-only) and cmd_deploy (floor + attestation), with state held in
# globals because EXIT runs after function locals are gone.
deploy_exit_guard_on_exit() {
	local rc="$1"
	if (( ${_deploy_floor_guard_pending:-0} )); then
		if ! deploy_binary_floor_guard_restore_on_exit; then
			warn "deploy floor guard: could not restore the saved binary floor; it remains at ${DEPLOY_BINARY_FLOOR_SAVED} on ${_deploy_floor_guard_rinst:-unknown}"
			((rc != 0)) || rc=1
		fi
	fi
	if (( ${_deploy_guard_pending:-0} )); then
		deploy_manifest_record_failure "$_deploy_guard_root" "$_deploy_guard_target" "attestation manifest absent because deploy ${_deploy_guard_step} failed (rc=${rc}); no new build was attested" || true
		warn "deploy attestation: manifest absent because deploy ${_deploy_guard_step} failed (rc=${rc}); later gates will VOID naming this deploy (#16290)"
	fi
	trap - EXIT
	exit "$rc"
}

deploy_exit_guard_install() {
	trap 'deploy_exit_guard_on_exit "$?"' EXIT
}

# deploy_manifest_arm_failure_guard <project_root> <0|1|all>
# Arm the EXIT-trap guard cmd_deploy installs right after invalidation
# (#16290). ALL guard state lives in globals: the EXIT trap fires after
# the arming function has returned and its locals are gone, so a trap
# referencing a function-local target/step would die unbound under
# `set -u` and record nothing (the Opus fold on PR #16338). The target
# in particular is captured into the global _deploy_guard_target here —
# a caller's `local target` is exactly what must not be trapped over.
# The hermetic selftest drives the REAL trap (arm, abort a subshell,
# observe the marker) instead of hand-calling the recorder.
deploy_manifest_arm_failure_guard() {
	local root="$1" scope="${2:-all}"
	[[ "$scope" == 0 || "$scope" == 1 || "$scope" == all ]] || return 1
	# Globals on purpose — do NOT declare these local (see above).
	_deploy_guard_root="$root"
	_deploy_guard_target="$scope"
	_deploy_guard_step="deploy dispatch"
	_deploy_guard_rc=0
	_deploy_guard_pending=1
	deploy_exit_guard_install
}

# deploy_manifest_guard_step <step label>
# Label the deploy step the guard will name if the shell aborts now.
deploy_manifest_guard_step() {
	_deploy_guard_step="$1"
}

# deploy_manifest_guard_disarm
# Explicit die paths record their own specific reason and then disarm,
# so the EXIT backstop cannot overwrite it with the generic step text.
# The success path disarms too, then the caller removes the trap.
deploy_manifest_guard_disarm() {
	_deploy_guard_pending=0
}

# deploy_manifest_invalidate <project_root> [0|1|all]
#


deploy_manifest_invalidate() {
	local manifest scope="${2:-all}"
	manifest=$(deploy_manifest_path "$1") || return 1
	# A new attempt supersedes any recorded failure of the previous one;
	# the attempt's own outcome re-records or (on success) stays clear.
	deploy_manifest_clear_failure "$1" || return 1
	case "$scope" in
	all)
		rm -f -- "$manifest" || return 1
		[[ ! -e "$manifest" ]]
		return
		;;
	0|1) ;;
	*) warn "deploy manifest: invalid node scope '$scope'"; return 1 ;;
	esac
	[[ -e "$manifest" ]] || return 0
	MANIFEST_PATH="$manifest" MANIFEST_NODE="$scope" python3 - <<'PY'
import json, os
path = os.environ["MANIFEST_PATH"]
try:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
except (OSError, json.JSONDecodeError):
    os.unlink(path)
    raise SystemExit(0)
if not isinstance(doc, dict) or doc.get("schema") != 2 or not isinstance(doc.get("nodes"), dict):
    os.unlink(path)
    raise SystemExit(0)
doc["nodes"].pop(os.environ["MANIFEST_NODE"], None)
if not doc["nodes"]:
    os.unlink(path)
    raise SystemExit(0)
tmp = path + ".tmp." + str(os.getpid())
try:
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, separators=(",", ":"), ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
PY
}

# deploy_manifest_node_index <node> [fw0_instance] [fw1_instance]
# Map configured instances or conventional fw0/fw1 names (including remote
# prefixes) to stable slots. An unfamiliar identifier is not guessed.
deploy_manifest_node_index() {
	local node="${1:-}" fw0="${2:-}" fw1="${3:-}" short
	if [[ -n "$fw0" && "$node" == "$fw0" ]]; then
		printf '0\n'
	elif [[ -n "$fw1" && "$node" == "$fw1" ]]; then
		printf '1\n'
	else
		short="${node##*:}"
		if [[ "$short" =~ (fw|node)([01])$ ]]; then
			printf '%s\n' "${BASH_REMATCH[2]}"
		else
			return 2
		fi
	fi
}


# deploy_build_git_sha [root]
# Match harness_build_git_sha exactly: the ledger is excluded from the
# dirtiness test because previous rows are outputs, not build inputs.
deploy_build_git_sha() {
	local root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
	local sha dirt
	sha=$(git -C "$root" rev-parse HEAD 2>/dev/null) || return 1
	dirt=$(git -C "$root" status --porcelain -uall 2>/dev/null |
		grep -vE 'test/results/ledger\.(d/.*\.json|jsonl)$' || true)
	if [[ -n "$dirt" ]]; then
		printf '%s-dirty\n' "$sha"
	else
		printf '%s\n' "$sha"
	fi
}

# deploy_gate_wave <project_root> <gate> <make_command> <deploy_command...>
# Fence the deploy/gate interval against checkout changes. The cluster lock
# serializes cluster mutations, but does not lock Git operations.
deploy_gate_wave() {
	local root="$1" gate="$2" make_cmd="$3"
	local deployed_sha current_sha
	shift 3
	local -a deploy_command=("$@")
	[[ -n "$gate" && ${#deploy_command[@]} -gt 0 ]] || return 2
	deployed_sha=$(deploy_build_git_sha "$root") || return 1
	"${deploy_command[@]}" || return $?
	current_sha=$(deploy_build_git_sha "$root") || return 1
	if [[ "$current_sha" != "$deployed_sha" ]]; then
		printf 'deploy/gate wave: checkout changed during deploy; refusing gate\n' >&2
		return 1
	fi
	"$make_cmd" "$gate" || return $?
}

# deploy_manifest_sha_from_deb <deb> <binary>
# Echo the sha256 of usr/local/share/xpf/staged/<binary> as packed in the
# .deb (the exact bits deploy_install_deb pushes), or nothing (rc 1) when
# the member is absent or unreadable. Never substitutes a worktree hash.
deploy_manifest_sha_from_deb() {
	local deb="$1" bin="$2" sha="" dpkg_deb_bin
	[[ -f "$deb" ]] || return 1
	dpkg_deb_bin=$(deploy_host_dpkg_deb) || {
		printf 'deploy_manifest_sha_from_deb: cannot resolve the host dpkg-deb (it resolved to the #18038 testguard shim or is missing) for %s (#19014)\n' "$deb" >&2
		return 1
	}
	if ! sha=$(set -o pipefail
		"$dpkg_deb_bin" --fsys-tarfile "$deb" 2>/dev/null |
			tar -xO "./usr/local/share/xpf/staged/$bin" 2>/dev/null |
			sha256sum 2>/dev/null | awk '{print $1}'); then
		return 1
	fi
	[[ "$sha" =~ ^[0-9a-f]{64}$ ]] || return 1
	printf '%s\n' "$sha"
}

# deploy_write_manifest <project_root> [deb_path] [build_git_sha] <0|1|all>
# Record the shas this deploy SHIPPED. With a .deb path (the default dogfood
# path) the shas come from the staged members inside the .deb itself, so a
# worktree rebuild between `make deb` and cut-over cannot record the wrong
# bytes; without one (XPF_DEPLOY_FAST raw path) they come from the worktree
# binaries the raw path just pushed and verified. build_git_sha is captured
# before deployment so a checkout change during cut-over cannot relabel it.
# A write failure is fatal to the deploy.
deploy_write_manifest() {
	local root="$1" deb="${2:-}" expected_git_sha="${3:-}" scope="${4:-}"
	local manifest xpfd_sha="" cli_sha="" helper_sha="" helper_stamp=""
	local build_git_sha version build_time mode deb_name="" deb_version=""
	[[ "$scope" == 0 || "$scope" == 1 || "$scope" == all ]] || {
		warn "deploy manifest: node scope must be 0, 1, or all"
		return 1
	}
	manifest=$(deploy_manifest_path "$root")
	if [[ -n "$deb" ]]; then
		mode="deb"
		deb_name=$(basename "$deb")
		# #18772: the deployed package version, from the deb itself. `version`
		# below describes the deploying checkout; in an A/B cell that deploys
		# another checkout's deb, or a deliberate downgrade, only this names
		# the build the nodes run.
		if ! deb_version=$(deploy_deb_version "$deb"); then
			warn "deploy manifest: refusing $deb because it must be Package: xpf, Architecture: amd64, and its filename version must match package metadata Version"
			return 1
		fi
		xpfd_sha=$(deploy_manifest_sha_from_deb "$deb" xpfd || true)
		cli_sha=$(deploy_manifest_sha_from_deb "$deb" cli || true)
		helper_sha=$(deploy_manifest_sha_from_deb "$deb" xpf-userspace-dp || true)
		helper_stamp=$(deploy_deb_helper_source_stamp "$deb" 2>/dev/null || true)
		[[ -n "$xpfd_sha" ]] || {
			warn "deploy manifest: cannot read staged xpfd from $deb"
			return 1
		}
	else
		mode="raw"
		[[ -f "$root/xpfd" ]] && xpfd_sha=$(sha256sum "$root/xpfd" | awk '{print $1}')
		[[ -f "$root/cli" ]] && cli_sha=$(sha256sum "$root/cli" | awk '{print $1}')
		if [[ -f "$root/xpf-userspace-dp" ]]; then
			helper_sha=$(sha256sum "$root/xpf-userspace-dp" | awk '{print $1}')
			if [[ -x "$root/xpf-userspace-dp" ]]; then
				helper_stamp=$("$root/xpf-userspace-dp" --version 2>/dev/null | sed -nE 's/.*source-stamp=([0-9a-f]{32})([[:space:]]|$).*/\1/p' | head -n 1 || true)
			fi
		fi
	fi
	if [[ ! "$xpfd_sha" =~ ^[0-9a-f]{64}$ ]]; then
		warn "deploy manifest: no xpfd sha available (mode=$mode)"
		return 1
	fi
	build_git_sha="$expected_git_sha"
	if [[ -z "$build_git_sha" ]]; then
		build_git_sha=$(deploy_build_git_sha "$root" 2>/dev/null) || {
			warn "deploy manifest: cannot determine build git identity for $root"
			return 1
		}
	fi
	# #17305: refuse to attest a stock-shaped deb (`0.0.<n>+g<sha>[.dirty]`)
	# whose +g<sha> does not match HEAD unless an explicit pin
	# (XPF_DEPLOY_DEB_VERSION or XPF_DEPLOY_DEB_PATH) is set. Without this
	# guard, a stale stock deb reused from another commit gets attested under
	# build_git_sha=HEAD.
	if [[ -n "$deb" && -z "${XPF_DEPLOY_DEB_VERSION:-}" && -z "${XPF_DEPLOY_DEB_PATH:-}" ]] &&
		deploy_deb_is_stock_shaped "$deb_version"; then
		local deb_sha head_sha
		deb_sha=$(deploy_deb_stock_sha "$deb_version" || true)
		deb_sha="${deb_sha,,}"
		head_sha="${build_git_sha%-dirty}"
		head_sha="${head_sha,,}"
		if [[ ! "$deb_sha" =~ ^[0-9a-f]{7,}$ || "$head_sha" != "${deb_sha}"* ]]; then
			warn "deploy manifest: refusing stock-shaped deb $deb_name (version $deb_version): +g${deb_sha:-?} does not match HEAD ($head_sha) and neither XPF_DEPLOY_DEB_VERSION nor XPF_DEPLOY_DEB_PATH is set (#17305)"
			return 1
		fi
	fi
	# #19427: refuse to attest an unpinned checkout deb whose helper source
	# stamp is missing or disagrees with this checkout's userspace-dp sources.
	if [[ -n "$deb" && -z "${XPF_DEPLOY_DEB_VERSION:-}" && -z "${XPF_DEPLOY_DEB_PATH:-}" ]] &&
		[[ -f "$root/userspace-dp/build_support/dp-source-stamp.sh" ]]; then
		local expected_helper_stamp=""
		if ! expected_helper_stamp=$(deploy_checkout_helper_source_stamp "$root"); then
			warn "deploy manifest: failed to compute checkout userspace-dp source stamp for $root (#19427)"
			return 1
		fi
		if [[ "$helper_stamp" != "$expected_helper_stamp" ]]; then
			warn "deploy manifest: refusing deb $deb_name (version $deb_version): X-Xpf-Helper-Source-Stamp (${helper_stamp:-missing}) does not match checkout userspace-dp source stamp ($expected_helper_stamp) (#19427)"
			return 1
		fi
	fi
	version=$(git -C "$root" describe --tags --always --dirty 2>/dev/null || echo "dev")
	build_time=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
	command -v python3 >/dev/null 2>&1 || {
		warn "deploy manifest: python3 is not installed"
		return 1
	}
	mkdir -p "$(dirname "$manifest")" || return 1
	local tmp="$manifest.tmp.$$"
	if ! MANIFEST_PATH="$manifest" MANIFEST_TMP="$tmp" \
		MANIFEST_GITSHA="$build_git_sha" MANIFEST_VERSION="$version" \
		MANIFEST_TIME="$build_time" MANIFEST_MODE="$mode" \
		MANIFEST_DEB="$deb_name" MANIFEST_DEB_VERSION="$deb_version" MANIFEST_XPFD="$xpfd_sha" \
		MANIFEST_CLI="$cli_sha" MANIFEST_HELPER="$helper_sha" \
		MANIFEST_HELPER_STAMP="$helper_stamp" \
		MANIFEST_SCOPE="$scope" \
		python3 - <<'PY'
import json, os
def opt(name):
    v = os.environ.get(name, "")
    return v if v else None
entry = {
    "build_git_sha": os.environ["MANIFEST_GITSHA"],
    "version": os.environ["MANIFEST_VERSION"],
    "build_time": os.environ["MANIFEST_TIME"],
    "mode": os.environ["MANIFEST_MODE"],
    "deb": opt("MANIFEST_DEB"),
    "deb_version": opt("MANIFEST_DEB_VERSION"),
    "helper_source_stamp": opt("MANIFEST_HELPER_STAMP"),
    "binaries": {
        "xpfd": os.environ["MANIFEST_XPFD"],
        "cli": opt("MANIFEST_CLI"),
        "xpf-userspace-dp": opt("MANIFEST_HELPER"),
    },
}
path = os.environ["MANIFEST_PATH"]
scope = os.environ["MANIFEST_SCOPE"]
nodes = {}
try:
    with open(path, encoding="utf-8") as f:
        old = json.load(f)
    if isinstance(old, dict) and old.get("schema") == 2 and isinstance(old.get("nodes"), dict):
        nodes = old["nodes"]
except (OSError, json.JSONDecodeError):
    pass
for node in ("0", "1") if scope == "all" else (scope,):
    nodes[node] = entry
doc = {"schema": 2, "nodes": nodes}
with open(os.environ["MANIFEST_TMP"], "w", encoding="utf-8") as f:
    json.dump(doc, f, separators=(",", ":"), ensure_ascii=False)
    f.write("\n")
os.replace(os.environ["MANIFEST_TMP"], path)
PY
	then
		rm -f "$tmp"
		warn "deploy manifest: failed to write $manifest"
		return 1
	fi
	# A successful attestation supersedes any recorded refusal (#16290).
	deploy_manifest_clear_failure "$root" || {
		warn "deploy manifest: cannot clear failed-deploy marker for $manifest"
		return 1
	}
	info "Deploy manifest recorded $manifest (nodes=$scope mode=$mode xpfd=$xpfd_sha)."
}

# deploy_manifest_sha <binary> <project_root> [expected_build_git_sha] <0|1>
# Return the selected node's recorded SHA. rc=1 means no manifest or node slot;
# rc=2 means invalid; rc=3 means the record belongs to another checkout.
# Every nonzero status fails closed for a cluster measurement.
# deploy_manifest_deb_version <root> <node>: the deployed package version the
# manifest records for node 0/1, or "" (older manifests have none). #18772.
deploy_manifest_deb_version() {
	local root="$1" node="$2" manifest
	manifest=$(deploy_manifest_path "$root")
	[[ -f "$manifest" ]] || return 1
	python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1], encoding="utf-8"))
v=(d.get("nodes") or {}).get(sys.argv[2], {}).get("deb_version")
print(v if isinstance(v, str) else "")' "$manifest" "$node"
}

deploy_manifest_sha() {
	local bin="$1" root="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
	local expected_git_sha="${3:-}" node="${4:-}" manifest
	[[ "$node" == 0 || "$node" == 1 ]] || return 2
	manifest=$(deploy_manifest_path "$root")
	[[ -f "$manifest" ]] || return 1
	MANIFEST_PATH="$manifest" MANIFEST_BIN="$bin" \
		MANIFEST_NODE="$node" MANIFEST_EXPECTED_GITSHA="$expected_git_sha" python3 - <<'PY'
import json, os, re
try:
    with open(os.environ["MANIFEST_PATH"], encoding="utf-8") as f:
        doc = json.load(f)
except (OSError, json.JSONDecodeError):
    raise SystemExit(2)
if not isinstance(doc, dict) or doc.get("schema") != 2:
    raise SystemExit(2)
nodes = doc.get("nodes")
if not isinstance(nodes, dict):
    raise SystemExit(2)
entry = nodes.get(os.environ["MANIFEST_NODE"])
if entry is None:
    raise SystemExit(1)
if not isinstance(entry, dict):
    raise SystemExit(2)
git_sha = entry.get("build_git_sha")
if not isinstance(git_sha, str) or not git_sha:
    raise SystemExit(2)
expected = os.environ.get("MANIFEST_EXPECTED_GITSHA", "")
if expected and git_sha != expected:
    raise SystemExit(3)
binaries = entry.get("binaries")
if not isinstance(binaries, dict):
    raise SystemExit(2)
sha = binaries.get(os.environ["MANIFEST_BIN"])
if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
    raise SystemExit(2)
print(sha)
PY
}

# ── Rolling-deploy node ordering (#4009) ─────────────────────────────
# A rolling cluster deploy must restart the SECONDARY node first (traffic
# stays on the primary), then the primary. Getting the order wrong restarts
# the primary while the standby is not yet upgraded/ready → a spurious
# mid-deploy failover that masks real failover behavior in downstream smoke.
#
# These parsers are PURE (stdin → stdout, no incus, no info/warn/die) so the
# selftest can exercise them offline against captured `show chassis cluster
# status` samples.

# deploy_rolling_secondary_node reads `cli -c "show chassis cluster status"`
# output (run on node0) on stdin and echoes the node index (0 or 1) to upgrade
# FIRST — the RG0 SECONDARY. node0's own RG0 row reports node0's role directly:
#
#   Redundancy group: 0 , Failover count: 0
#   node0   200       primary        no       no       None
#   node1   100       secondary      no       no       None
#
# If node0's RG0 Status is "secondary" (or "secondary-hold"), node0 is the
# secondary and is upgraded first → echo 0. Otherwise node1 is the secondary
# → echo 1. Defaults to 1 (node0 primary / node1 secondary — the documented
# steady state) when RG0's node0 row is absent or unparseable.
#
# #4009: the legacy inline grep pattern "secondary:node0" never matched this
# space-separated, lowercase status output, so detection ALWAYS fell through to
# the default (node1 first). Whenever node0 was actually the RG0 secondary, the
# deploy then restarted node1 (the PRIMARY) first → a spurious mid-deploy
# failover. The RG number is read from the "Redundancy group: N" header so the
# decision is scoped to RG0 even in active-active (multi-RG) layouts.
deploy_rolling_secondary_node() {
	awk '
		/^Redundancy group:[[:space:]]/ { rg = $3; next }
		(rg == "0") && ($1 == "node0") {
			st = tolower($3)
			if (st ~ /^secondary/) { print 0 } else { print 1 }
			found = 1
			exit
		}
		END { if (found != 1) print 1 }
	'
}

# deploy_rolling_rg_ids reads `show chassis cluster status` on stdin and echoes
# the redundancy-group ids present (one per line, ascending, deduplicated).
# Used by the post-deploy node0-primary reassert to iterate every RG.
deploy_rolling_rg_ids() {
	awk '/^Redundancy group:[[:space:]]/ { print $3 }' | sort -n -u
}

# ── Post-deploy node0-primary reassert (#4009, fail-closed in #6591) ──
#
# deploy_reassert_node0_primary_ok reads `show chassis cluster status` on stdin
# and succeeds ONLY IF at least one redundancy group is present AND node0 reads
# exactly `primary` for EVERY one of them.
#
# The "at least one" clause is the #6591 fix, not a formality. The pre-fix
# reassert treated an unreadable status as "no redundancy groups to iterate",
# did nothing, warned, and returned SUCCESS — so a deploy that reasserted
# NOTHING was indistinguishable from one that succeeded, and the failure
# surfaced minutes later in an unrelated smoke target's preflight where the
# natural first hypothesis is that the change under test broke HA. An empty or
# unparseable status must therefore FAIL here.
#
# The comparison is `$3 == "primary"`, exact and scoped to the node0 row of the
# CURRENT group — not a `grep "node0.*primary"`. A grep cannot express "every
# RG", which is the property that matters: the reassert loops all groups, so a
# check satisfied by any single group would pass while the others stayed
# inverted.
deploy_reassert_node0_primary_ok() {
	deploy_node_role_every_rg_ok node0 primary
}

# #20590: every RG has node1 in a non-owning role (secondary or secondary-hold).
deploy_reassert_node1_nonowning_ok() {
	awk '{sub(/\r$/,"")}
		/^Redundancy group:[[:space:]]/{rg=$3; if(rg!~/^[0-9]+$/){bad=1;next}; seen[rg]++; next}
		$1=="node1"{if(rg==""){bad=1;next}; rows[rg]++; if($3=="secondary"||$3=="secondary-hold") ok[rg]=1}
		END{if(bad)exit 1; n=0; for(g in seen){n++; if(seen[g]!=1||rows[g]!=1||!(g in ok))exit 1}; exit(n>0?0:1)}'
}

# deploy_node_role_every_rg_ok is the generalisation of the predicate above:
# it reads `show chassis cluster status` on stdin and succeeds ONLY IF at least
# one redundancy group is present AND <node> reads exactly <role> for EVERY one
# of them. deploy_reassert_node0_primary_ok is (node0, primary) and keeps its
# own name because it is the vocabulary the deploy path and #6591 use.
#
# #7368 fixed the DEPLOY precondition this way. The same unscoped shape survived
# in test-failover.sh's post-reboot rejoin assertions, and there it was worse
# than "can pass on a partial state": the rejoin check tried `node0.*secondary`
# FIRST and `node0.*primary` second, so a cluster that auto-preempted for RG1
# while staying secondary for RG0 matched the FIRST grep and reported PASS. The
# elif that exists to name the auto-preempt regression was unreachable in exactly
# the mixed case it was written for. A grep cannot express "every RG" in either
# direction, so both roles need the scoped form, not just the primary one.
deploy_node_role_every_rg_ok() {
	local node="${1:?deploy_node_role_every_rg_ok: node required}"
	local role="${2:?deploy_node_role_every_rg_ok: role required}"
	awk -v node="$node" -v role="$role" '
		{ sub(/\r$/, "") }
		/^Redundancy group:[[:space:]]/ {
			rg = $3
			if (rg !~ /^[0-9]+$/) { bad = 1; next }
			seen[rg]++
			next
		}
		$1 == node {
			if (rg == "") { bad = 1; next }
			rows[rg]++
			if ($3 == role) { ok[rg] = 1 }
		}
		END {
			if (bad) { exit 1 }
			n = 0
			for (g in seen) {
				n++
				if (seen[g] != 1 || rows[g] != 1 || !(g in ok)) { exit 1 }
			}
			if (n == 0) { exit 1 }
			exit 0
		}
	'
}

# deploy_takeover_ready_every_rg reads `show chassis cluster status` on stdin
# and succeeds ONLY IF at least one redundancy group is present AND EVERY
# redundancy group reports exactly one `Takeover ready: yes` sub-line (no
# trailing reason/hold suffix).
#
# #19522 (H59-R2-F5): `show chassis cluster status` prints an independent
# `  Takeover ready: <yes|no (...)>` line for every RG. RG0 bypasses userspace
# dataplane and VIP readiness checks, so RG0 structurally reaches
# `Takeover ready: yes` before data RGs (RG1/RG2). An unscoped
# `grep -qi "Takeover ready.*yes"` is therefore satisfied by RG0 alone while
# RG1/RG2 still report `Takeover ready: no (...)`, causing return-crash smokes
# to pass the takeover-ready gate and crash the peer prematurely.
deploy_takeover_ready_every_rg() {
	awk '
		{ sub(/\r$/, "") }
		/^Redundancy group:[[:space:]]/ {
			rg = $3
			if (rg !~ /^[0-9]+$/) { bad = 1; next }
			seen[rg]++
			next
		}
		/^[[:space:]]*Takeover[[:space:]]+ready:[[:space:]]*/ {
			if (rg == "") { bad = 1; next }
			count[rg]++
			val = $0
			sub(/^[[:space:]]*Takeover[[:space:]]+ready:[[:space:]]*/, "", val)
			sub(/[[:space:]]+$/, "", val)
			if (tolower(val) == "yes") { ok[rg] = 1 }
		}
		END {
			if (bad) { exit 1 }
			n = 0
			for (g in seen) {
				n++
				if (seen[g] != 1 || count[g] != 1 || !(g in ok)) { exit 1 }
			}
			if (n == 0) { exit 1 }
			exit 0
		}
	'
}

# deploy_node_rgs_not_role reads `show chassis cluster status` on stdin and
# prints, one per line in ascending order, every redundancy group in which
# <node> does NOT read exactly <role>. A group with no <node> row counts as
# "not". It is the per-RG complement of deploy_node_role_every_rg_ok, scoped
# the same way (the `Redundancy group: N` header, never a substring grep), and
# the post-deploy reassert uses it to re-send only the transfers that have not
# landed (#12658).
deploy_node_rgs_not_role() {
	local node="${1:?deploy_node_rgs_not_role: node required}"
	local role="${2:?deploy_node_rgs_not_role: role required}"
	awk -v node="$node" -v role="$role" '
		/^Redundancy group:[[:space:]]/ { rg = $3; seen[rg] = 1; next }
		$1 == node { if (rg != "" && $3 == role) { ok[rg] = 1 } }
		END { for (g in seen) { if (!(g in ok)) { print g } } }
	' | sort -n
}

# deploy_node_rg_role reads `show chassis cluster status` on stdin and prints
# the exact role ($3) of <node> for redundancy group <rg>. It succeeds ONLY IF
# exactly one <node> row exists inside the `Redundancy group: <rg>` block.
#
# The header match is exact ($3 == rg), never a substring: `grep -A2
# "Redundancy group: 1"` also matches `Redundancy group: 10`, so clusters with
# 10+ RGs miscounted RG1 (#12203 row 21). A grep cannot express "the role of
# THIS node in THIS group", so the dual-active checks in test-chained-crash.sh
# and test-ha-crash.sh read every (node, RG) through this helper and treat a
# missing row as VOID -> FAIL. Empty, whitespace-only, unconfigured
# ("Cluster not configured"), zero-block, missing-block, and duplicate-row
# statuses all fail here instead of passing vacuously.
deploy_node_rg_role() {
	local node="${1:?deploy_node_rg_role: node required}"
	local want="${2:?deploy_node_rg_role: rg required}"
	awk -v node="$node" -v want="$want" '
		/^Redundancy group:[[:space:]]/ { rg = $3; next }
		rg != "" && ("x" rg) == ("x" want) && $1 == node { role = $3; n++ }
		END { if (n != 1 || role == "") exit 1; print role }
	'
}

# deploy_rg_local_forwarding reads `show chassis cluster status` on stdin and
# prints the LOCAL node's `rg-active=` value (active / inactive) for
# redundancy group <rg> (#18523). Each node prints one
# `Forwarding: rg-active=<v> vrrp-master=<v>` line under its own row for every
# RG that has a state machine, in private-RG AND legacy VRRP-backed mode
# (pkg/cluster/status.go FormatStatus, pkg/daemon/rg_forwarding_status_7367.go).
# That line is the dataplane's view, not the node's ownership claim.
#
# When ownership and forwarding disagree, the daemon appends
# ` -- DIVERGENCE: ...` (pkg/cluster/rg_forwarding.go FormatRGForwarding).
#
# Exit status:
#   0  exactly one line in the exact `Redundancy group: <rg>` block, value
#      active or inactive, no suffix; prints the value.
#   2  the same, but the line carries a suffix (any token other than
#      rg-active= / vrrp-master=); prints `<value> -- <suffix>`, so a caller
#      comparing against a bare `active`/`inactive` FAILs and names it.
#   1  missing, duplicated, or not active/inactive; prints nothing.
deploy_rg_local_forwarding() {
	local want="${1:?deploy_rg_local_forwarding: rg required}"
	awk -v want="$want" '
		/^Redundancy group:[[:space:]]/ { rg = $3; next }
		rg != "" && ("x" rg) == ("x" want) && $1 == "Forwarding:" {
			n++
			v = ""
			extra = ""
			for (i = 2; i <= NF; i++) {
				if ($i ~ /^rg-active=/) { v = substr($i, 11) }
				else if ($i !~ /^vrrp-master=/) { extra = extra (extra == "" ? "" : " ") $i }
			}
		}
		END {
			if (n != 1 || (v != "active" && v != "inactive")) exit 1
			if (extra != "") {
				sub(/^--[[:space:]]*/, "", extra)
				print v " -- " extra
				exit 2
			}
			print v
		}
	'
}

# deploy_active_active_split_verdict <fw0-status> <fw1-status> scores the
# test-active-active.sh split: RG1 (WAN) moved to node1 and RG2 (LAN) stayed
# on node0 (#18523). Arguments are each node's own
# `show chassis cluster status`. The caller defines pass() and fail(); this
# records exactly four verdicts and never aborts under `set -euo pipefail`.
#
# Ownership is read from BOTH nodes' own views, the ha_rg_owner_verdict rule
# (#18503). A local untargeted resign parks the old owner in
# `secondary-hold` (on a data RG's owner with a live peer the untargeted form
# runs the transfer instead, #18559, and the old owner ends `secondary`), so
# a non-owner is `secondary` or `secondary-hold`. fw0's view alone would
# score a dual-primary RG as healthy.
#
# Forwarding is each node's own `Forwarding: rg-active=` line, in both
# election modes: the owner `active`, the peer `inactive`, and no
# DIVERGENCE suffix. A missing line is a FAIL, never a skip.
deploy_active_active_split_verdict() {
	local s0="$1" s1="$2"
	local rg1_n0 rg1_n1 rg1_fw1 rg2_n0 rg2_fw1
	local f1_fw0 f1_fw1 f2_fw0 f2_fw1
	rg1_n0=$(deploy_node_rg_role node0 1 <<<"$s0" || true)
	rg1_n1=$(deploy_node_rg_role node1 1 <<<"$s0" || true)
	rg1_fw1=$(deploy_node_rg_role node1 1 <<<"$s1" || true)
	rg2_n0=$(deploy_node_rg_role node0 2 <<<"$s0" || true)
	rg2_fw1=$(deploy_node_rg_role node1 2 <<<"$s1" || true)
	if [[ "$rg1_n0" =~ ^secondary(-hold)?$ && "$rg1_n1" == primary && "$rg1_fw1" == primary ]]; then
		pass "RG1 (WAN) moved to fw1"
	else
		fail "RG1 did not move to fw1 (fw0 view: node0=${rg1_n0:-missing} node1=${rg1_n1:-missing}; fw1 view: node1=${rg1_fw1:-missing})"
	fi
	if [[ "$rg2_n0" == primary && "$rg2_fw1" =~ ^secondary(-hold)?$ ]]; then
		pass "RG2 (LAN) stayed on fw0"
	else
		fail "RG2 not owned by fw0 alone (fw0 view: node0=${rg2_n0:-missing}; fw1 view: node1=${rg2_fw1:-missing})"
	fi
	f1_fw0=$(deploy_rg_local_forwarding 1 <<<"$s0" || true)
	f1_fw1=$(deploy_rg_local_forwarding 1 <<<"$s1" || true)
	f2_fw0=$(deploy_rg_local_forwarding 2 <<<"$s0" || true)
	f2_fw1=$(deploy_rg_local_forwarding 2 <<<"$s1" || true)
	if [[ "$f1_fw0" == inactive && "$f1_fw1" == active ]]; then
		pass "RG1 (WAN) forwarding moved to fw1 (fw0 rg-active=inactive, fw1 rg-active=active)"
	else
		fail "RG1 (WAN) forwarding not on fw1 alone (fw0 rg-active=${f1_fw0:-missing}, fw1 rg-active=${f1_fw1:-missing})"
	fi
	if [[ "$f2_fw0" == active && "$f2_fw1" == inactive ]]; then
		pass "RG2 (LAN) forwarding stayed on fw0 (fw0 rg-active=active, fw1 rg-active=inactive)"
	else
		fail "RG2 (LAN) forwarding not on fw0 alone (fw0 rg-active=${f2_fw0:-missing}, fw1 rg-active=${f2_fw1:-missing})"
	fi
	return 0
}

# ── #18523: put every RG back on fw0 between HA smoke phases ──────────
# test-ha-crash.sh and test-restart-connectivity.sh both run this restore,
# so the selftest drives the code they run. The caller defines FW0, FW1 and
# pass()/fail()/info(). `incus` and `sleep` are the only commands with side
# effects, which lets deploy-lib-selftest.sh drive the loop with both mocked.

# deploy_restore_rg_on_fw0 <rg>: fw0 owns <rg> only when BOTH nodes' own
# views agree: fw0's view has node0 primary, and fw1's view has node1
# secondary or secondary-hold. fw0's view alone would score a dual-primary
# split as restored (the ha_rg_owner_verdict rule, #18503). An unreadable
# view is "not restored".
deploy_restore_rg_on_fw0() {
	local rg="${1:?deploy_restore_rg_on_fw0: rg required}" s0 s1
	s0=$(incus exec "$FW0" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	[[ "$(deploy_node_rg_role node0 "$rg" <<<"$s0" || true)" == primary ]] || return 1
	s1=$(incus exec "$FW1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	[[ "$(deploy_node_rg_role node1 "$rg" <<<"$s1" || true)" =~ ^secondary(-hold)?$ ]]
}

# deploy_restore_rg_on_fw1 <rg>: fw1 still claims <rg> in its own view. The
# restore re-requests a yield only then: re-requesting from a node that
# already yielded re-arms its hold and bumps its failover count.
deploy_restore_rg_on_fw1() {
	local rg="${1:?deploy_restore_rg_on_fw1: rg required}" s1
	s1=$(incus exec "$FW1" -- cli -c 'show chassis cluster status' 2>/dev/null || true)
	[[ "$(deploy_node_rg_role node1 "$rg" <<<"$s1" || true)" == primary ]]
}

# deploy_restore_fw0_owns_all: deploy_restore_rg_on_fw0 holds for RG0-2.
deploy_restore_fw0_owns_all() {
	local rg
	for rg in 0 1 2; do
		deploy_restore_rg_on_fw0 "$rg" || return 1
	done
	return 0
}

# deploy_restore_healthy <took-s> <budget-s> <refusals>: a COMPLETED restore
# is healthy only with no refused request and within the budget. Healthy
# restores took 9-16s with one request per RG and no refusal (integ5,
# 2026-10-29). A refusal or a slow restore is the #18521 class (a half-open
# sync, an undischarged fence), the deferral this restore waits out.
deploy_restore_healthy() {
	local took="$1" budget="$2" refusals="$3"
	((refusals == 0 && took <= budget))
}

# deploy_restore_reply_kind <reply>: how deploy_restore_fw0_primary counts
# one reply to `request chassis cluster failover redundancy-group N` on fw1.
#   wait     fw0 is still SETTLING after its rejoin. Since #18559 the
#            untargeted form on fw1 (the owner of a data RG) runs the
#            make-before-break transfer to fw0, so a rejoining fw0 refuses it
#            with its readiness reasons where the old local resign printed
#            "triggered". Only the rejoin-settling reasons count:
#              - the startup hold:        "session sync startup hold"
#              - its own bulk receive:    "local bulk receive still in progress"
#              - fw1's bulk to it:        "peer still receiving outbound bulk"
#              - the takeover hold time:  "not ready for explicit failover
#                                          ready=true" (ready, hold not elapsed)
#            The restore retries and RESTORE_FW0_BUDGET still bounds it.
#   refusal  everything else, the #18521 class this verdict exists to catch:
#            session sync disconnected, bulk retry owed, bulk receive aborted,
#            ha protocol mismatch, standby config stale, fabric forwarding path
#            not ready, any other readiness reason, barrier/fence errors.
#   ok       no error.
deploy_restore_reply_kind() {
	local out="$1" inner rest
	if ! grep -qiE "error|refus|not connected|failed|not ready|not transfer-ready" <<<"$out"; then
		echo ok
		return
	fi
	if grep -qE "not ready for explicit failover ready=true .*reasons=\[\]" <<<"$out"; then
		echo wait # ready, takeover hold time not yet elapsed
		return
	fi
	if grep -qE "not (ready|transfer-ready) for explicit failover.*reasons=\[[^]]+\]" <<<"$out"; then
		# Go prints the reasons with %v (space-separated, and the reasons
		# contain spaces), so strip every settling reason and require that
		# nothing else is left.
		# The userspace-arming pair is #12658's rejoin window: a freshly cut
		# node0 reads "XSK liveness not proven" until WAN RX proves it
		# (~2s), and "HA state replay pending" until its replay lands
		# (docs/testing.md, "A refused transfer is re-sent"). A stuck one
		# still FAILs on the restore budget/deadline, which names it.
		inner=$(sed -nE 's/.*reasons=\[([^]]*)\].*/\1/p' <<<"$out" | head -1)
		rest=$(sed -E 's/session sync startup hold: bulk sync not yet complete//g
			s/local bulk receive still in progress epoch=[0-9]+ sessions=[0-9]+//g
			s/peer still receiving outbound bulk epoch=[0-9]+ age=[0-9a-zµ.]+//g
			s/userspace XSK liveness not proven//g
			s/userspace HA state replay pending//g
			s/[[:space:]]//g' <<<"$inner")
		if [[ -n "$inner" && -z "$rest" ]]; then
			echo wait
			return
		fi
	fi
	echo refusal
}

# deploy_restore_fw0_primary <label> moves RG0-2 back to fw0 one RG at a
# time, polls, and re-requests the yield from fw1 until RESTORE_FW0_WAIT
# (default 60s) runs out. A single fixed sleep after three blind requests was
# shorter than one admission window plus a post-restart bulk (~50
# sessions/s), and swallowed the refusal that said why. A readiness refusal
# from fw0 whose every reason is a rejoin-settling one (#18559,
# deploy_restore_reply_kind: the sync startup hold, bulk in progress, and
# #12658's userspace XSK-liveness / HA-replay arming window) is counted as a
# wait, not a refusal; any other reason (session sync disconnected, config
# stale, ...) stays a refusal.
#
# Verdicts (exactly one per call):
#   PASS  fw0 already owned every RG, or the restore completed with no
#         refusal within RESTORE_FW0_BUDGET (default 30s). Returns 0.
#   FAIL  "restored only after": restored, but a request was refused or it
#         took longer than the budget. Returns 0, so the run continues on a
#         restored cluster, but the run is not healthy.
#   FAIL  "could not restore": RESTORE_FW0_WAIT ran out. Returns 1.
# Both FAILs name the last refusal and the last readiness wait.
deploy_restore_fw0_primary() {
	local label="$1" deadline rg out last_err="" last_wait="" started=$SECONDS requests=0 refusals=0 waits=0
	local wait_s="${RESTORE_FW0_WAIT:-60}" budget="${RESTORE_FW0_BUDGET:-30}" took
	if deploy_restore_fw0_owns_all; then
		pass "$label: fw0 already primary"
		return 0
	fi
	if [[ ! "$wait_s" =~ ^[0-9]+$ ]]; then
		info "RESTORE_FW0_WAIT=$wait_s is not a whole number of seconds; using 60"
		wait_s=60
	fi
	if [[ ! "$budget" =~ ^[0-9]+$ ]]; then
		info "RESTORE_FW0_BUDGET=$budget is not a whole number of seconds; using 30"
		budget=30
	fi
	for rg in 0 1 2; do
		incus exec "$FW0" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
		incus exec "$FW1" -- cli -c "request chassis cluster failover reset redundancy-group $rg" 2>/dev/null || true
	done
	sleep 1
	deadline=$((SECONDS + wait_s))
	for rg in 0 1 2; do
		while ! deploy_restore_rg_on_fw0 "$rg"; do
			if ((SECONDS >= deadline)); then
				break 2
			fi
			if deploy_restore_rg_on_fw1 "$rg"; then
				out=$(incus exec "$FW1" -- cli -c "request chassis cluster failover redundancy-group $rg" 2>&1 || true)
				requests=$((requests + 1))
				case "$(deploy_restore_reply_kind "$out")" in
				wait)
					waits=$((waits + 1))
					last_wait="RG$rg: $(head -1 <<<"$out")"
					;;
				refusal)
					refusals=$((refusals + 1))
					last_err="RG$rg: $(head -1 <<<"$out")"
					;;
				esac
			fi
			for _ in 1 2 3 4 5; do
				deploy_restore_rg_on_fw0 "$rg" && break
				sleep 1
			done
		done
	done
	if ! deploy_restore_fw0_owns_all; then
		fail "$label: could not restore fw0 as primary within ${wait_s}s${last_err:+ (last refusal: $last_err)}${last_wait:+ (last wait: $last_wait)}"
		return 1
	fi
	took=$((SECONDS - started))
	if ! deploy_restore_healthy "$took" "$budget" "$refusals"; then
		fail "$label: fw0 restored only after ${took}s (budget ${budget}s; ${requests} request(s), ${refusals} refused, ${waits} waited for fw0 readiness${last_err:+; last refusal: $last_err}${last_wait:+; last wait: $last_wait})"
		return 0
	fi
	pass "$label: fw0 restored as primary in ${took}s (${requests} request(s), ${refusals} refused, ${waits} waited for fw0 readiness)"
	return 0
}

# failover_ownership_verdict cross-references the two independent checks
# test-failover.sh already performs, and is the #7368 half of the #6591 fix.
#
# The smoke asserts primacy by reading `show chassis cluster status` — a field
# the node reports about ITSELF — and separately asserts that the same node
# carries session entries, a separate count-only observation. The two are never
# compared. #6656 showed what that costs: node0 reported primary for every RG
# with 1 session while node1 carried 33, and the smoke's session assertion
# caught it only INCIDENTALLY, reporting a session-count shortfall on a run
# whose actual failure was ownership/forwarding divergence.
#
# Arguments: sessions on the node REPORTED primary, sessions on its peer, and
# the minimum a healthy primary must carry. Echoes one of:
#
#   ok        the reported primary has enough session entries
#   diverged  the reported primary has almost none while the PEER does
#   nostream   neither node reports session entries — the flow table is empty,
#             which is a different failure with a different fix
#
# Split out here so deploy-lib-selftest.sh can drive every combination without
# a cluster; the caller only formats the message.
failover_ownership_verdict() {
	local primary_sessions="$1" peer_sessions="$2" min_sessions="$3"
	if [[ "$primary_sessions" -ge "$min_sessions" ]]; then
		printf 'ok\n'
		return 0
	fi
	if [[ "$peer_sessions" -ge "$min_sessions" ]]; then
		printf 'diverged\n'
		return 0
	fi
	printf 'nostream\n'
}

# Bounded retries for the two reads. Overridable so the self-test does not
# sleep. The status read needs them because the daemon is still coming up right
# after a deploy: the measured failure was a reassert issued ~20s post-deploy
# that did not take, while the identical command issued later did.
DEPLOY_REASSERT_READ_TRIES="${DEPLOY_REASSERT_READ_TRIES:-30}"
DEPLOY_REASSERT_READ_DELAY="${DEPLOY_REASSERT_READ_DELAY:-2}"
DEPLOY_REASSERT_VERIFY_TRIES="${DEPLOY_REASSERT_VERIFY_TRIES:-15}"
DEPLOY_REASSERT_VERIFY_DELAY="${DEPLOY_REASSERT_VERIFY_DELAY:-2}"
# #7771: budget for the transfer to COMMIT before the pin that drove it is
# cleared. Defaults track the verify tunables so the self-test's DELAY=0 (which
# makes the retry COUNT the thing under test) applies here too without a second
# knob to remember.
DEPLOY_REASSERT_TRANSFER_TRIES="${DEPLOY_REASSERT_TRANSFER_TRIES:-$DEPLOY_REASSERT_VERIFY_TRIES}"
DEPLOY_REASSERT_TRANSFER_DELAY="${DEPLOY_REASSERT_TRANSFER_DELAY:-$DEPLOY_REASSERT_VERIFY_DELAY}"

# #7962: the verify budget when the degraded-promotion FALLBACK is the only path
# to convergence.
#
# On an idle cluster, XSK liveness cannot self-prove on the node this reassert
# checks. `shouldAutoProveIdleStandbyXSKLocked` requires `!hasActiveDataRGLocked()`
# and node0 holds RG1, so the auto-prove arm is unreachable there; with no traffic
# `currentRX` stays 0 and the RG waits out
# `cluster.DefaultDegradedPromoteTimeout` (120s). The old budget was
# TRIES*DELAY = 30s, so the gate could not pass on a restarted idle cluster
# unless traffic happened to flow inside its window — it failed BY CONSTRUCTION,
# and both its passes and its failures were timing artifacts (#7688, #7939, #7962).
#
# This number MUST exceed that fallback. It is not independently chosen and must
# not be tuned on its own: TestDeployReassertBudgetExceedsDegradedFallback7962
# (pkg/cluster) reads this default out of this file and fails if either side
# moves such that the budget no longer covers the fallback. Change one, that test
# tells you about the other.
DEPLOY_REASSERT_FALLBACK_BUDGET_S="${DEPLOY_REASSERT_FALLBACK_BUDGET_S:-150}"

# Whether to PRIME dataplane liveness with a little traffic before verifying.
#
# This is what an operator does by hand, and it is the difference between asking
# the system for proof it cannot produce and supplying the precondition. A
# handful of packets LAN->WAN makes the node log `XSK liveness proven` in
# seconds, so the common idle case converges immediately instead of waiting out
# the 120s fallback. Set to 0 to skip (the self-test does).
DEPLOY_REASSERT_PRIME_LIVENESS="${DEPLOY_REASSERT_PRIME_LIVENESS:-1}"
DEPLOY_REASSERT_PRIME_COUNT="${DEPLOY_REASSERT_PRIME_COUNT:-20}"

# deploy_reassert_prime_liveness drives a few packets through the data path so
# the helper can prove XSK liveness. Returns 0 if traffic was actually sent, 1 if
# it could not be (no LAN host, no target, unreachable).
#
# The RETURN VALUE is load-bearing and is not about success of the ping: it
# records whether the precondition was SUPPLIED, which is what lets the failure
# message below tell "the helper did not prove liveness despite forwarded
# traffic" apart from "nothing ever asked it to forward a packet". Those are the
# two states this gate used to crush into one, and the reason its failures cost
# lanes an afternoon.
deploy_reassert_prime_liveness() {
	local lan="${CLUSTER_LAN_HOST:-}" target="${IPERF_TARGET4:-${IPERF_TARGET:-}}"
	[[ "$DEPLOY_REASSERT_PRIME_LIVENESS" == "1" ]] || return 1
	[[ -n "$lan" && -n "$target" ]] || return 1
	# #20589: preflight remote execution so a stopped/unreachable LAN host
	# returns 1 (fallback regime) instead of falsely reporting traffic supplied.
	incus exec "$lan" -- true >/dev/null 2>&1 || return 1
	local rc=0
	incus exec "$lan" -- ping -c "$DEPLOY_REASSERT_PRIME_COUNT" -i 0.05 -W 1 "$target" \
		>/dev/null 2>&1 || rc=$?
	# Ping rc=0 (replies) or rc=1 (sent, no replies) both drove RX on the
	# firewall; rc>=2 (exec/network/usage failure) did not supply traffic.
	(( rc <= 1 )) || return 1
	return 0
}

# deploy_reassert_primary_node0 leaves node0 the primary for EVERY redundancy
# group after a deploy, so downstream smoke (apply-cos-config, test-failover)
# starts from the documented node0-primary steady state regardless of preempt
# config.
#
# It is NO LONGER best-effort (#6591). It dies if it cannot establish that
# state, because the alternative — the pre-fix behaviour — is a preflight that
# fails OPEN, and a preflight that fails open is how a real HA regression gets
# laundered as an infrastructure hiccup. The deploy returning 0 while the
# cluster is left inverted relative to its configured priorities (node0 at
# priority 200 sitting secondary behind node1 at 100, because preempt=no means
# nothing corrects it) cost two misdiagnosed gate cycles.
#
# Sequence per RG, on node0: reset -> transfer -> reset.
#   - the leading reset clears a stale manual-failover flag that would
#     otherwise refuse the transfer;
#   - the transfer is what actually MOVES ownership (`failover reset` alone
#     never did — that was the original #6591 report). While the commit wait
#     runs it is re-sent for every RG node0 does not own yet, because node0
#     refuses a transfer for an RG that is transiently not takeover-ready
#     (#12658);
#   - the trailing reset clears the flag the transfer itself sets, which
#     otherwise blocks the peer from electing during a later reboot leg.
#
# The trailing reset is safe to add precisely BECAUSE the verify below is
# fail-closed: if clearing the flag ever moved ownership back, this dies loudly
# instead of handing the next smoke an inverted cluster.
deploy_reassert_primary_node0() {
	local rinst="$1"
	# #7688: the PEER instance. ManualFailover is LOCAL, UNSYNCED node state --
	# there is no `manual` field in the proto and none in the heartbeat sync --
	# so a pin left on the peer cannot be observed or cleared from node0.
	local pinst="${2:-}"
	local status rgs rg try pending

	status=""
	rgs=""
	for (( try = 0; try < DEPLOY_REASSERT_READ_TRIES; try++ )); do
		status=$(incus exec "$rinst" -- cli -c "show chassis cluster status" 2>/dev/null || true)
		rgs=$(printf '%s\n' "$status" | deploy_rolling_rg_ids)
		[[ -n "$rgs" ]] && break
		sleep "$DEPLOY_REASSERT_READ_DELAY"
	done
	if [[ -z "$rgs" ]]; then
		die "post-deploy primary reassert: could not read cluster status from $rinst after ${DEPLOY_REASSERT_READ_TRIES} attempts. NOT continuing: the pre-#6591 code warned and returned success here, leaving the next HA smoke to discover an un-reasserted cluster in its own preflight."
	fi

	# Every `incus exec` in a loop fed on stdin (`done <<<"$rgs"`) takes -n.
	# Without it the client forwards the loop's stdin to the remote command, so
	# the FIRST call drains the rest of $rgs and the body runs for RG0 only:
	# RG1 and RG2 were never transferred, and a deploy that needed them failed
	# this reassert as "node0 is not primary for every redundancy group" (#9683).
	while read -r rg; do
		[[ -n "$rg" ]] || continue
		# Clear the PEER's manual pin FIRST. A pinned peer cannot participate
		# in normal preemption or election-driven moves (peer loss clears
		# ManualFailover since f3184e8621, but a live peer remains pinned).
		# Because the flag is local and unsynced, resetting it on node0
		# (below) does nothing for a pin left on node1 by an earlier run;
		# clearing both sides before transferring prevents the next deploy
		# from failing as "node0 is not primary for every redundancy group"
		# -- indistinguishable from an HA regression (#7688, #18757).
		if [[ -n "$pinst" ]]; then
			incus exec -n "$pinst" -- cli -c "request chassis cluster failover reset redundancy-group $rg" >/dev/null 2>&1 || true
		fi
		incus exec -n "$rinst" -- cli -c "request chassis cluster failover reset redundancy-group $rg" >/dev/null 2>&1 || true
		incus exec -n "$rinst" -- cli -c "request chassis cluster failover redundancy-group $rg node 0" >/dev/null 2>&1 || true
	done <<<"$rgs"

	# #7771: WAIT for the transfers to commit before clearing the pins. The
	# `failover ... node 0` above IS a manual pin, and it is the only thing
	# driving the transfer; the pre-#7771 code cleared it on the very next line.
	# When the reset won that race the RG fell back to the natural election and
	# stayed on node1 -- correct behaviour for a non-preempting cluster
	# (`Preempt: no` on every row) and exactly the state the deploy must not
	# leave. Measured: the same commands by hand WITH a wait between them fixed
	# it on the first attempt.
	#
	# Once the transfer has actually committed, clearing the pin is safe for the
	# same reason the race was fatal: a non-preempting cluster leaves the new
	# primary in place. So the wait is not a settling heuristic -- it is the
	# precondition that makes the reset non-destructive.
	#
	# Bounded, and the pins are cleared BELOW whether or not this converges. A
	# left-behind pin is #7688's failure and is not traded away for this one:
	# the verify loop after it is still the verdict.
	for (( try = 0; try < DEPLOY_REASSERT_TRANSFER_TRIES; try++ )); do
		status=$(incus exec "$rinst" -- cli -c "show chassis cluster status" 2>/dev/null || true)
		if printf '%s\n' "$status" | deploy_reassert_node0_primary_ok; then
			break
		fi
		# #12658: re-send the transfer for every RG node0 does not own yet.
		# RequestPeerFailover REFUSES a transfer while the local RG is not
		# takeover-ready, and that window opens routinely in the middle of this
		# loop: the moment RG1 lands on a freshly cut node0 that has not yet
		# proven XSK liveness, node0 stops being an idle standby and RG2 reads
		# `userspace XSK liveness not proven` until WAN RX proves it ~2s later.
		# A transfer that was sent once and refused was never re-sent, so 3 of 4
		# rolling deploys on 2026-10-13 left RG2 on node1 -- split-RG, every
		# LAN->WAN flow across the generic-XDP fabric, capped at ~6 Gbps.
		#
		# Never on the LAST pass: every re-send must be followed by a status
		# read before the pins below are cleared, or this reintroduces #7771.
		if (( try + 1 < DEPLOY_REASSERT_TRANSFER_TRIES )); then
			pending=$(printf '%s\n' "$status" | deploy_node_rgs_not_role node0 primary)
			while read -r rg; do
				[[ -n "$rg" ]] || continue
				info "post-deploy reassert: node0 does not own redundancy group $rg yet; re-sending its transfer"
				incus exec -n "$rinst" -- cli -c "request chassis cluster failover redundancy-group $rg node 0" >/dev/null 2>&1 || true
			done <<<"$pending"
		fi
		(( DEPLOY_REASSERT_TRANSFER_DELAY > 0 )) && sleep "$DEPLOY_REASSERT_TRANSFER_DELAY"
	done

	# Clear the pins. UNCONDITIONAL: see above -- an un-cleared pin blocks the
	# next election and is what #7688 was filed about. -n for the same reason
	# as the transfer loop: without it only RG0's pin is cleared (#9683).
	while read -r rg; do
		[[ -n "$rg" ]] || continue
		incus exec -n "$rinst" -- cli -c "request chassis cluster failover reset redundancy-group $rg" >/dev/null 2>&1 || true
	done <<<"$rgs"

	# Individual requests are tolerated (|| true) because the VERDICT is the
	# observed role, not the exit code of any one CLI call. A transfer that
	# returns non-zero but lands is fine; one that returns zero and does not
	# land is not — and only this read can tell them apart.
	# #7962: supply the precondition before demanding the proof. On an idle
	# cluster liveness cannot self-prove on this node, so without traffic the
	# only path to convergence is the 120s degraded fallback.
	local primed=0 tries="$DEPLOY_REASSERT_VERIFY_TRIES" regime="primed"
	if deploy_reassert_prime_liveness; then
		primed=1
	else
		# Priming was not possible, so the fallback IS the mechanism and the
		# budget must cover it. Derived, not independently chosen — see
		# DEPLOY_REASSERT_FALLBACK_BUDGET_S.
		regime="fallback"
		# Guard the divisor. The self-test runs with DELAY=0 so it never sleeps;
		# dividing by it aborts the function under `set -e` and turns every
		# should-succeed case into a failure — which is exactly what it did on
		# the first run of this change.
		if (( DEPLOY_REASSERT_VERIFY_DELAY > 0 )); then
			tries=$(( DEPLOY_REASSERT_FALLBACK_BUDGET_S / DEPLOY_REASSERT_VERIFY_DELAY ))
			(( tries > DEPLOY_REASSERT_VERIFY_TRIES )) || tries="$DEPLOY_REASSERT_VERIFY_TRIES"
		fi
	fi

	local pstatus="" rgs0 rgs1
	for (( try = 0; try < tries; try++ )); do
		pstatus=""
		status=$(incus exec "$rinst" -- cli -c "show chassis cluster status" 2>/dev/null || true)
		if printf '%s\n' "$status" | deploy_reassert_node0_primary_ok &&
			printf '%s\n' "$status" | deploy_reassert_node1_nonowning_ok; then
			if [[ -z "$pinst" ]]; then
				info "Re-asserted node0 primary for all redundancy groups (post-deploy, verified; ${regime} regime)."
				return 0
			fi
			pstatus=$(incus exec "$pinst" -- cli -c "show chassis cluster status" 2>/dev/null || true)
			rgs0=$(printf '%s\n' "$status" | deploy_rolling_rg_ids | sort -n)
			rgs1=$(printf '%s\n' "$pstatus" | deploy_rolling_rg_ids | sort -n)
			if [[ -n "$rgs0" && "$rgs0" == "$rgs1" ]] &&
				printf '%s\n' "$pstatus" | deploy_reassert_node0_primary_ok &&
				printf '%s\n' "$pstatus" | deploy_reassert_node1_nonowning_ok; then
				info "Re-asserted node0 primary for all redundancy groups (post-deploy, verified on both nodes; ${regime} regime)."
				return 0
			fi
		fi
		sleep "$DEPLOY_REASSERT_VERIFY_DELAY"
	done

	# #7962: say WHICH failure this is. A gate that fails identically whether
	# the helper is broken or whether nothing asked it to forward a packet
	# carries no information, and its failures get read as HA regressions.
	local diagnosis
	if (( primed == 1 )); then
		diagnosis="Traffic WAS driven through the data path before this wait (${DEPLOY_REASSERT_PRIME_COUNT} packets to ${IPERF_TARGET4:-${IPERF_TARGET:-the smoke target}}), so the dataplane had the opportunity to prove XSK liveness and did not take it. Treat this as a REAL dataplane/HA signal."
	else
		diagnosis="Traffic could NOT be driven (no reachable LAN host/target), so liveness had no opportunity to be proven and this wait depended entirely on the ${DEPLOY_REASSERT_FALLBACK_BUDGET_S}s degraded-promotion fallback. If the status below says 'userspace XSK liveness not proven', the precondition was absent rather than the dataplane broken — that is NOT an HA regression (#7962)."
	fi
	die "post-deploy primary reassert FAILED: unique node0-primary/node1-secondary ownership not verified for every redundancy group after ${tries} verification attempts (${regime} regime). ${diagnosis} The cluster is left in whatever state the transfer produced. Last status from $rinst:
${status}${pinst:+
Last status from $pinst:
${pstatus}}"
}

# ── #1864 verify-dataplane pre-flight (#6493) ────────────────────────
# The embedded AF_XDP shim object in a freshly built xpfd can be REJECTED by
# the target box's BPF verifier (a drifted `make generate` toolchain, or simply
# an older kernel on the VM than on the build host). Nothing else in a deploy
# notices: `incus file push` succeeds, deploy_verify_pushed_sha compares BYTES,
# and deploy_verify_running_xpfd only proves systemd launched the pushed image.
# All three pass while the node comes up in config-only mode with NO dataplane,
# and the failure surfaces later as a forwarding mystery. That is the
# 2026-06-10 #1864 incident mode exactly.
#
# So every path that swaps xpfd on a live box proves the new binary's shim
# LOADS on THAT box's kernel first. The cluster deploy has done this since
# #1869; the standalone test/incus deploy did not, which is the venue where
# shim iteration actually happens (#6493). This is the shared implementation
# both callers now use.

# Where the candidate binary is staged on the target for the probe. Deliberately
# NOT /usr/local/sbin/xpfd: the whole point is to decide BEFORE replacing
# anything the running daemon depends on.
DEPLOY_PREFLIGHT_PATH="/tmp/xpfd.preflight"

# deploy_verify_dataplane_preflight <rinst> <local_xpfd>
#
# ORDERING INVARIANT — the reason this function exists and the thing to protect
# in review: NO dataplane stop, `xpfd cleanup`, pkill, binary replacement, or
# legacy-name (bpfrxd) migration may run before this returns. On REJECT it
# die()s, so the caller aborts with the OLD daemon still running and forwarding.
# A preflight placed after `systemctl stop xpfd` proves the same fact but has
# already taken the box down to learn it, which is the bug.
#
# The probe LOADS anonymous maps only — no pin writes, no attach — so the live
# dataplane is untouched. Its spec validation does READ the live pins
# (validateUserspaceShimLivePins): a pinned-map ABI mismatch refuses with exit 1,
# which is not the #1864 verifier reject (exit 3), and the two print different
# remediation below (#9558).
#
# CPU contract: the verifier walk costs ~17s of one core on a REJECT. Running
# that on an AF_XDP worker core would stall forwarding on a box that is still
# in service, so it runs on the COMPLEMENT of the worker cores, derived from the
# live xpf-userspace-dp tasks' Cpus_allowed_list, at nice -19. If the complement
# is empty or cannot be derived (no helper running — the standalone case on a
# box whose daemon is down), it falls back to nice -19 across all CPUs.
deploy_verify_dataplane_preflight() {
	local rinst="$1" local_xpfd="$2"

	[[ -f "$local_xpfd" ]] \
		|| die "verify-dataplane pre-flight: local xpfd not found at $local_xpfd — nothing to verify (build first)"

	info "Pre-flight: verifying new xpfd dataplane object on $rinst..."
	incus file push "$local_xpfd" "${rinst}${DEPLOY_PREFLIGHT_PATH}" --mode 0755 \
		|| die "verify-dataplane pre-flight: failed to stage $local_xpfd at ${DEPLOY_PREFLIGHT_PATH} on $rinst — deploy aborted, old daemon untouched"

	local verify_rc=0
	incus exec "$rinst" -- bash -c '
		set -u
		free_cpus() {
			# Worker threads pin themselves to exactly one CPU each
			# (userspace-dp pin_current_thread); collect the
			# single-CPU Cpus_allowed_list values (unpinned control
			# threads report full ranges and are not workers) and
			# return the complement vs online CPUs.
			# pidof, not pgrep -x: the process name is 16 chars,
			# past the 15-char comm truncation pgrep -x matches on.
			local pid used t v
			pid=$(pidof -s xpf-userspace-dp 2>/dev/null)
			[ -n "$pid" ] || return 1
			used=""
			for t in /proc/"$pid"/task/*/status; do
				[ -r "$t" ] || continue
				v=$(awk -F"\t" "/^Cpus_allowed_list/ {print \$2}" "$t")
				[[ "$v" =~ ^[0-9]+$ ]] && used="$used $v"
			done
			[ -n "${used// /}" ] || return 1
			seq 0 $(( $(nproc --all) - 1 )) | \
				awk -v used="$used" "BEGIN{n=split(used,a,\" \"); for(i=1;i<=n;i++) u[a[i]]=1} !(\$0 in u)" | \
				paste -sd, -
		}
		MASK=$(free_cpus 2>/dev/null || true)
		# Probe the mask before trusting it: the complement is taken
		# against `nproc --all` (configured CPUs), which can include
		# offline CPUs — taskset then EINVALs and, because this exec
		# chain treats any non-zero exit as a verifier REJECT, a bad
		# mask would false-reject a good binary (observed live on
		# fw1 during the #1864 deploy smoke). An unusable mask falls
		# back to the un-pinned nice-only run.
		if [ -n "$MASK" ] && taskset -c "$MASK" true 2>/dev/null; then
			exec nice -n 19 taskset -c "$MASK" '"$DEPLOY_PREFLIGHT_PATH"' verify-dataplane
		fi
		exec nice -n 19 '"$DEPLOY_PREFLIGHT_PATH"' verify-dataplane
	' || verify_rc=$?
	if (( verify_rc != 0 )); then
		deploy_preflight_cleanup "$rinst"
		# #9558: verify-dataplane exits 3 ONLY for the #1864 kernel-verifier
		# reject (dataplane.ErrUserspaceShimVerifierReject). The legacy other
		# refusal class exits 1, including a live pinned-map ABI mismatch.
		# Print the #1864 remediation for exit 3 only; for anything else,
		# point at verify-dataplane's own message.
		if (( verify_rc == 3 )); then
			die "verify-dataplane REJECTED the new binary's embedded shim on $rinst — deploy aborted, old daemon untouched.
  This is the #1864 failure mode. Rebuild with the pinned toolchain (make generate) or restore the tracked object:
    git checkout -- pkg/dataplane/userspace_xdp_bpfel.o && make build"
		fi
		# #17769: route both #16701 headroom refusal codes to remediation
		# matching their distinct meanings. Neither is a kernel REJECT or a
		# pinned-map ABI mismatch, and neither honors a guest-side override.
		if (( verify_rc == 4 )); then
			die "verify-dataplane refused the new binary on $rinst (exit 4) — deploy aborted, old daemon untouched.
  LOW-HEADROOM: the shim LOADS on this kernel but measured verifier headroom is below the 15% floor (see verify-dataplane's counts, kernel and floor above).
  Free verifier headroom by reducing the shim's verifier cost (for example, trim the hot parsing paths described in pkg/dataplane/README.md), then rebuild and rerun the pre-flight. Alternatively, use a kernel with sufficient measured headroom; retry deployment only after this check passes. No guest-side override is honored."
		fi
		if (( verify_rc == 5 )); then
			die "verify-dataplane refused the new binary on $rinst (exit 5) — deploy aborted, old daemon untouched.
  UNMEASURED-HEADROOM: the shim LOADS on this kernel, but its processed-instruction count was unavailable, so the 15% floor could not be applied (see verify-dataplane's message above).
  Do not treat this as measured headroom or clear live pins. Resolve the verifier-stat reporting incompatibility or use a kernel that reports processed-instruction counts, then rerun the pre-flight and deploy only after it passes. No guest-side override is honored."
		fi
		die "verify-dataplane refused the new binary on $rinst (exit $verify_rc) — deploy aborted, old daemon untouched.
  This is NOT the #1864 kernel-verifier reject (that exits 3), so rebuilding the shim will not help.
  The cause and its remediation are in verify-dataplane's own message above (for example, a live
  pinned-map ABI mismatch needs the stale pin cleared)."
	fi
	deploy_preflight_cleanup "$rinst"
	info "Pre-flight PASS: the new xpfd's embedded shim loads on $rinst's kernel."
}

# deploy_preflight_cleanup <rinst>
#
# Remove the staged candidate. Runs on BOTH the PASS and the REJECT path — a
# REJECT that leaves a stale /tmp/xpfd.preflight behind seeds the next probe's
# diagnosis with a binary nobody asked about. Best-effort by design: a failure
# to unlink must not turn a passing pre-flight into a failed deploy.
deploy_preflight_cleanup() {
	local rinst="$1"
	incus exec "$rinst" -- rm -f "$DEPLOY_PREFLIGHT_PATH" 2>/dev/null || true
}

# deploy_install_deb <rinst> <local_deb>
#
# Install a local .deb on a node through a freshly-created remote directory.
# The old fixed destination, /tmp/<basename>, made a same-name re-push hit the
# existing file before apt ran (and meant the versions-slot collision was never
# diagnosed). A mktemp-created directory gives every install a distinct slot;
# both the package and its temporary directory are removed after apt, including
# failed push/install paths.
deploy_install_deb() {
	local rinst="$1" deb="$2" allow_downgrade="${3:-}"
	local base tmpdir remote_deb rc
	local -a apt_flags=(-y --reinstall)
	base=$(basename "$deb")
	# #18772: a deliberate lab downgrade (deploy_deb_node_action said
	# install-downgrade, which needs XPF_DEPLOY_ALLOW_DOWNGRADE=<that version>) is the only
	# caller that passes --allow-downgrades. Without it apt refuses as before.
	[[ "$allow_downgrade" == allow-downgrade ]] && apt_flags+=(--allow-downgrades)

	# mktemp creates the directory atomically on the target, so even a same-name
	# re-push gets a distinct, absent destination. Validate the returned path
	# before interpolating it into subsequent remote commands.
	if ! tmpdir=$(incus exec "$rinst" -- mktemp -d /tmp/xpf-deb.XXXXXX); then
		die "could not allocate a unique remote .deb slot on $rinst"
	fi
	if [[ "$tmpdir" != /tmp/xpf-deb.* ]]; then
		die "remote mktemp returned an unsafe .deb slot on $rinst: $tmpdir"
	fi
	remote_deb="${tmpdir%/}/$base"

	info "Pushing $base to $rinst (slot $tmpdir)..."
	if incus file push "$deb" "${rinst}${remote_deb}"; then
		:
	else
		rc=$?
		incus exec "$rinst" -- rm -rf "$tmpdir" 2>/dev/null ||
			warn "could not clean failed .deb slot $tmpdir on $rinst"
		return "$rc"
	fi

	# apt install is STAGE-ONLY on a clustered node (node-id present): it
	# refreshes the staging path but does NOT cut the dataplane.
	if incus exec "$rinst" -- apt-get install "${apt_flags[@]}" "$remote_deb"; then
		:
	else
		rc=$?
		incus exec "$rinst" -- rm -rf "$tmpdir" 2>/dev/null ||
			warn "could not clean failed .deb slot $tmpdir on $rinst"
		return "$rc"
	fi

	if ! incus exec "$rinst" -- rm -rf "$tmpdir"; then
		die "installed $base on $rinst but could not remove temporary .deb slot $tmpdir"
	fi
}

# ── Deb deploy plan: upgrade, same version, deliberate downgrade (#18772, #18764) ──
#
# The deb path cuts a node with `apt-get install` (stage) plus `xpfd upgrade
# --rolling` (cut). Two shapes used to fail MID-CELL, after earlier steps had
# spent cluster time, and the failed deploy invalidated the attestation
# manifest so the next gate VOIDed:
#   - a DOWNGRADE (an A->B->A cell putting master back): apt refuses
#     without --allow-downgrades. Past apt, the product's anti-rollback floor
#     (/var/lib/xpf/binary-floor, #10848) refuses both the postinst publish
#     and the cut, by design: a validly-signed old build is a replay;
#   - the SAME version again: the re-stage mints a new source generation,
#     and the cut refuses to replace the live dir (#16219).
#
# Now the plan is decided up front, before anything is pushed or the
# manifest is touched:
#   upgrade / fresh     install and cut, as before;
#   same + identical    the node already runs this deb byte for byte: skip
#                       the install and the cut, and the manifest is written
#                       from the deb as usual, so the attestation is kept;
#   same + different    refuse (rebuild under a new version);
#   downgrade           refuse, naming both versions and the fix, UNLESS
#                       XPF_DEPLOY_ALLOW_DOWNGRADE equals that deb's exact
#                       version. That is a deliberate lab A/B step: apt gets
#                       --allow-downgrades and the node's binary anti-rollback
#                       floor is reset first (what `dpkg --purge` does to it,
#                       debian/xpf.postrm). The next COMMITTED cut re-enrolls
#                       the floor at the deployed version. The
#                       product code is unchanged. A downgrade across a
#                       config-envelope bump is still refused by the cut's
#                       envelope check (the older binary cannot read the DB).

# deploy_running_deb_state <rinst>: "<dpkg status abbrev> <version>" for xpf,
# or empty on a confirmed package-absent result. A transport/query failure is
# a nonzero status so it can never be mistaken for a fresh node.
deploy_running_deb_state() {
	local rinst="$1" output rc
	if output=$(incus exec -n "$rinst" -- env LC_ALL=C dpkg-query -W -f='${db:Status-Abbrev} ${Version}' xpf 2>&1); then
		[[ -n "$output" ]] || {
			warn "deb deploy preflight: could not query xpf dpkg state on $rinst (empty successful response)"
			return 1
		}
		printf '%s\n' "$output"
		return 0
	else
		rc=$?
	fi
	if [[ "$output" == *"dpkg-query: no packages found matching xpf"* ]]; then
		return 0
	fi
	warn "deb deploy preflight: could not query xpf dpkg state on $rinst (rc=$rc): ${output:-no response}"
	return 1
}

# deploy_running_deb_version <rinst>: the xpf version a node has fully
# INSTALLED ("ii"), or "" when it has none. A removed-but-not-purged ("rc")
# record counts as none. Any other state (half-installed, unpacked,
# failed-config) prints "!<abbrev>", which deploy_deb_node_action refuses:
# dpkg-query prints a Version for those too, and it is not a running build.
deploy_running_deb_version() {
	local rinst="$1" state abbrev ver
	state=$(deploy_running_deb_state "$rinst") || return 1
	# spaces before the version; read splits on any run of them.
	read -r abbrev ver <<<"$state"
	case "$abbrev" in
	ii) printf '%s\n' "$ver" ;;
	"" | rc | un | pn) printf '\n' ;;
	*) printf '!%s\n' "$abbrev" ;;
	esac
}

# deploy_dpkg_compare <a> <op> <b>: host-side dpkg comparison for the
# deploy preflight. with-cluster.sh:38 prepends test/support/host-bin-shims
# to PATH (the #18038 testguard shims, which exit 125 on the workstation);
# a shimmed `dpkg` would make every comparison below fail. Resolve the real
# binary, shim-dir-free: XPF_DEPLOY_HOST_DPKG (explicit override, used by
# tests) first, then a PATH search that skips directories holding a
# refuse-host-tool marker. Results: 0 = true, 1 = false, 2 = comparison
# could not be performed (tool missing/error) — never collapse 2 into
# false, which would read as "not newer" (#19014).
deploy_host_dpkg() {
	local override="${XPF_DEPLOY_HOST_DPKG:-}" cand dir
	if [[ -n "$override" ]]; then
		[[ -x "$override" ]] && { printf '%s\n' "$override"; return 0; }
		return 1
	fi
	local IFS=:
	for dir in $PATH; do
		[[ -n "$dir" ]] || dir=.
		[[ -e "$dir/refuse-host-tool" ]] && continue
		cand="$dir/dpkg"
		if [[ -x "$cand" && ! -L "$cand" ]]; then
			printf '%s\n' "$cand"; return 0
		fi
	done
	return 1
}

deploy_host_dpkg_deb() {
	# The sibling of the resolved host dpkg (never the shim dir: a directory
	# holding refuse-host-tool is a testguard shim dir, #19014).
	local bin dir
	bin=$(deploy_host_dpkg) || return 1
	dir=$(dirname "$bin")
	[[ -x "$dir/dpkg-deb" ]] && { printf '%s\n' "$dir/dpkg-deb"; return 0; }
	return 1
}

deploy_dpkg_compare() {
	local bin rc
	bin=$(deploy_host_dpkg) || return 2
	"$bin" --compare-versions "$1" "$2" "$3" 2>/dev/null
	rc=$?
	case "$rc" in 0|1) return "$rc" ;; *) return 2 ;; esac
}

# deploy_deb_plan <deb_version> <running_version>: upgrade | same | downgrade
# | fresh (nothing running) | error (a comparison could not be performed —
# the host dpkg tool failed, e.g. it resolved to the #18038 testguard shim;
# never report that as downgrade, #19014). Table cell in the self-test.
deploy_deb_plan() {
	local deb_ver="$1" run_ver="$2"
	if [[ -z "$run_ver" ]]; then
		printf 'fresh\n'
	elif deploy_dpkg_compare "$deb_ver" gt "$run_ver"; then
		printf 'upgrade\n'
	elif (( $? == 2 )); then
		printf 'error\n'
	elif deploy_dpkg_compare "$deb_ver" eq "$run_ver"; then
		printf 'same\n'
	elif (( $? == 2 )); then
		printf 'error\n'
	else
		printf 'downgrade\n'
	fi
}

# deploy_allow_downgrade <deb_version>: the explicit lab opt-in, bound to the
# version being deployed. XPF_DEPLOY_ALLOW_DOWNGRADE must equal that deb's exact
# version, so an export left in a shell cannot authorize an unrelated later
# downgrade. "1", "true" and any other version are no.
deploy_allow_downgrade() {
	[[ -n "${1:-}" && "${XPF_DEPLOY_ALLOW_DOWNGRADE:-}" == "$1" ]]
}

# DEPLOY_DEB_MANAGED_BINARIES are the binaries a deb stages and a cut copies
# into the live version dir (the four the postinst publishes), pinned against
# manifest.Names() by TestManagedBinaryDriftCanary (#17101, #18845).
DEPLOY_DEB_MANAGED_BINARIES=(xpfd cli xpf-userspace-dp xpf-day0-config)

# deploy_live_version_bin_sha256 <rinst> <name>: sha256 of <name> in the node's
# live version dir (/var/lib/xpf/versions/current), the copy the cut made.
deploy_live_version_bin_sha256() {
	local rinst="$1" name="$2" raw
	raw=$(incus exec -n "$rinst" -- sha256sum "/var/lib/xpf/versions/current/$name" 2>/dev/null || true)
	raw=${raw%% *}
	[[ "$raw" =~ ^[0-9a-f]{64}$ ]] || return 1
	printf '%s\n' "$raw"
}

# deploy_node_runs_deb <rinst> <deb>: true when the node is byte-identical to
# the deb: the RUNNING xpfd and userspace helper processes, and every managed
# binary in the live version dir (xpfd, cli, helper, xpf-day0-config).
deploy_node_runs_deb() {
	local rinst="$1" deb="$2" want got bin
	want=$(deploy_manifest_sha_from_deb "$deb" xpfd) || return 1
	got=$(deploy_running_xpfd_sha256 "$rinst" 3) || return 1
	[[ "$want" == "$got" ]] || return 1
	want=$(deploy_manifest_sha_from_deb "$deb" xpf-userspace-dp) || return 1
	got=$(deploy_running_xpf_userspace_dp_sha256 "$rinst" 3) || return 1
	[[ "$want" == "$got" ]] || return 1
	for bin in "${DEPLOY_DEB_MANAGED_BINARIES[@]}"; do
		want=$(deploy_manifest_sha_from_deb "$deb" "$bin") || return 1
		got=$(deploy_live_version_bin_sha256 "$rinst" "$bin") || return 1
		[[ "$want" == "$got" ]] || return 1
	done
}

# deploy_deb_node_action <rinst> <deb>: what to do on one node. Prints one of
#   install            upgrade or fresh install
#   install-downgrade  deliberate downgrade (opt-in present)
#   skip-same          already running this deb byte for byte
# and returns 0, or prints the refusal and returns 1. Never mutates the node.
deploy_deb_node_action() {
	local rinst="$1" deb="$2" deb_ver run_ver plan
	deb_ver=$(deploy_deb_version "$deb") || {
		printf 'refusing: cannot validate xpf Package/Architecture/Version metadata and filename identity: %s\n' "$deb" >&2
		return 1
	}
	run_ver=$(deploy_running_deb_version "$rinst") || {
		printf 'refusing: could not query xpf dpkg state on %s; not assuming a fresh install\n' "$rinst" >&2
		return 1
	}
	if [[ "$run_ver" == '!'* ]]; then
		printf 'refusing: xpf on %s is in dpkg state %s, not installed (ii); repair it (dpkg --configure -a, or reinstall) before deploying\n' \
			"$rinst" "${run_ver#!}" >&2
		return 1
	fi
	plan=$(deploy_deb_plan "$deb_ver" "$run_ver")
	case "$plan" in
	upgrade | fresh)
		printf 'install\n'
		;;
	same)
		if deploy_node_runs_deb "$rinst" "$deb"; then
			printf 'skip-same\n'
		else
			printf 'refusing: %s already runs xpf %s, but not these bytes (or they cannot be read); a re-staged same version cannot be cut (#16219) -- build a fresh DEB_VERSION with scripts/next-deb-version.sh\n' \
				"$rinst" "$run_ver" >&2
			return 1
		fi
		;;
	downgrade)
		if deploy_allow_downgrade "$deb_ver"; then
			printf 'install-downgrade\n'
		else
			printf 'refusing: xpf_%s is not newer than the running %s on %s; an A->B->A cell needs monotonically increasing versions -- build a fresh DEB_VERSION with scripts/next-deb-version.sh (e.g. rebuild A as a higher version), or set XPF_DEPLOY_ALLOW_DOWNGRADE=%s for this deliberate lab downgrade (it resets the node'"'"'s anti-rollback floor)\n' \
				"$deb_ver" "$run_ver" "$rinst" "$deb_ver" >&2
			return 1
		fi
		;;
	error)
		printf 'refusing: could not compare xpf %s with the running %s on %s: the host dpkg comparison could not be performed (it resolved to the #18038 testguard shim or is missing); refusing to guess upgrade/downgrade (#19014) -- run the deploy outside the shimmed PATH or set XPF_DEPLOY_HOST_DPKG to the real dpkg\n' \
			"$deb_ver" "$run_ver" "$rinst" >&2
		return 1
		;;
	esac
}

# deploy_deb_preflight <deb> <rinst>...: decide every target node's action
# BEFORE the first push or manifest invalidation, so a refused cell costs
# nothing and the previous attestation survives. Prints "<rinst> <action>"
# per node.
deploy_deb_preflight() {
	local deb="$1" rinst action rc=0
	shift
	for rinst in "$@"; do
		if action=$(deploy_deb_node_action "$rinst" "$deb"); then
			printf '%s %s\n' "$rinst" "$action"
		else
			rc=1
		fi
	done
	return "$rc"
}

# deploy_reset_binary_floor <rinst>: the opted-in downgrade's floor reset,
# loudly. Only deploy_vm_deb's install-downgrade branch calls it. The floor is
# MOVED aside, not deleted, and armed with an EXIT guard before the move. Any
# exit before a committed cut—including install, publish, reconcile, and remote
# mktemp failures—tries to restore it; a committed cut re-enrolls a new one and
# deploy_drop_saved_binary_floor discards the old.
DEPLOY_BINARY_FLOOR=/var/lib/xpf/binary-floor
DEPLOY_BINARY_FLOOR_SAVED=/var/lib/xpf/binary-floor.lab-downgrade-saved

# A downgrade's moved-aside floor is guarded for the entire remaining deploy,
# including `die`, set -e, reconcile, and mktemp failures. The EXIT handler is
# shared with the attestation guard when cmd_deploy has already armed it.
deploy_binary_floor_guard_arm() {
	_deploy_floor_guard_rinst="$1"
	_deploy_floor_guard_pending=1
	deploy_exit_guard_install
}

deploy_binary_floor_guard_disarm() {
	_deploy_floor_guard_pending=0
}

deploy_binary_floor_guard_restore_on_exit() {
	(( ${_deploy_floor_guard_pending:-0} )) || return 0
	local rinst="${_deploy_floor_guard_rinst:-}"
	[[ -n "$rinst" ]] || return 1
	if deploy_restore_binary_floor "$rinst"; then
		_deploy_floor_guard_pending=0
		return 0
	fi
	return 1
}

deploy_reset_binary_floor() {
	local rinst="$1"
	warn "LAB DOWNGRADE (XPF_DEPLOY_ALLOW_DOWNGRADE=${XPF_DEPLOY_ALLOW_DOWNGRADE:-}): moving the binary anti-rollback floor $DEPLOY_BINARY_FLOOR aside on $rinst so the older build can publish and cut; a committed cut re-enrolls it at the deployed version, and any failure before that restores it"
	deploy_binary_floor_guard_arm "$rinst"
	incus exec -n "$rinst" -- bash -c "if [ -e $DEPLOY_BINARY_FLOOR ]; then mv -f $DEPLOY_BINARY_FLOOR $DEPLOY_BINARY_FLOOR_SAVED; fi"
}

# deploy_restore_binary_floor <rinst>: undo deploy_reset_binary_floor after a
# failure. A floor the failed attempt already re-enrolled is kept; a failed
# move preserves the saved copy and propagates its status.
deploy_restore_binary_floor() {
	local rinst="$1"
	warn "LAB DOWNGRADE did not commit on $rinst; restoring its anti-rollback floor"
	incus exec -n "$rinst" -- bash -c "if [ -e $DEPLOY_BINARY_FLOOR ]; then rm -f $DEPLOY_BINARY_FLOOR_SAVED; elif [ -e $DEPLOY_BINARY_FLOOR_SAVED ]; then mv -f $DEPLOY_BINARY_FLOOR_SAVED $DEPLOY_BINARY_FLOOR || exit \$?; fi"
}

# deploy_drop_saved_binary_floor <rinst>: the cut committed and re-enrolled
# the floor; discard the saved one.
deploy_drop_saved_binary_floor() {
	local rinst="$1"
	incus exec -n "$rinst" -- rm -f "$DEPLOY_BINARY_FLOOR_SAVED"
}

# ── Prebuilt-deb selection (#16308) ─────────────────────────────────
# `make cluster-deploy` used to unconditionally rebuild a stock deb via
# its .PHONY `deb` prerequisite, silently discarding a prebuilt
# high-version deb (e.g. `make deb DEB_VERSION=99.0.x+…`, the #16219
# downgrade-avoidance workflow) and then dying inside apt on the
# downgrade. Selection here is by Debian VERSION (dpkg --compare-versions),
# never mtime: mtime is what the just-rebuilt stock deb always wins.
#
# deploy_deb_filename_version <deb_path> -> echo the version in the filename
# xpf_<version>_<arch>.deb, or return 1 when the name does not parse. Used
# only for candidate selection; deployed plans and attestations use package
# metadata and verify it agrees with this name.
deploy_deb_filename_version() {
	local base ver
	base=$(basename "$1")
	case "$base" in
		xpf_*_*.deb) ;;
		*) return 1 ;;
	esac
	ver="${base#xpf_}"
	ver="${ver%_*}"
	[[ -n "$ver" ]] || return 1
	printf '%s\n' "$ver"
}

# deploy_deb_version <deb_path> -> echo dpkg-deb's Version field only when it
# is the xpf:amd64 package and matches the xpf_<version>_amd64.deb filename.
# Plans and attestations refuse a renamed or wrong-identity package.
deploy_deb_version() {
	local filename_ver metadata_package metadata_arch metadata_ver
	filename_ver=$(deploy_deb_filename_version "$1") || return 1
	local dpkg_deb_bin
	dpkg_deb_bin=$(deploy_host_dpkg_deb) || {
		printf 'refusing: cannot resolve the host dpkg-deb (it resolved to the #18038 testguard shim or is missing) for %s (#19014)\n' "$1" >&2
		return 1
	}
	metadata_package=$("$dpkg_deb_bin" -f "$1" Package 2>/dev/null) || {
		printf 'refusing: cannot read Package metadata from %s\n' "$1" >&2
		return 1
	}
	metadata_arch=$("$dpkg_deb_bin" -f "$1" Architecture 2>/dev/null) || {
		printf 'refusing: cannot read Architecture metadata from %s\n' "$1" >&2
		return 1
	}
	metadata_ver=$("$dpkg_deb_bin" -f "$1" Version 2>/dev/null) || {
		printf 'refusing: cannot read Version metadata from %s\n' "$1" >&2
		return 1
	}
	if [[ "$metadata_package" != xpf || "$metadata_arch" != amd64 ]]; then
		printf "refusing: xpf package identity mismatch for %s: Package='%s' Architecture='%s' (expected Package='xpf' Architecture='amd64')\n" \
			"$1" "$metadata_package" "$metadata_arch" >&2
		return 1
	fi
	if [[ -z "$metadata_ver" || "$filename_ver" != "$metadata_ver" ]]; then
		printf "refusing: filename version '%s' for %s does not match package metadata Version '%s'\n" \
			"$filename_ver" "$1" "$metadata_ver" >&2
		return 1
	fi
	printf '%s\n' "$metadata_ver"
}

# deploy_deb_newest <dir> -> echo the path of the highest-version
# xpf_*.deb in <dir> by dpkg version ordering, or nothing (rc 1) when the
# dir holds no parseable deb. Ties (same version, different arch/build)
# break by newest mtime so the result is deterministic, matching the old
# `ls -t` behaviour within a single version.
deploy_deb_newest() {
	local dir="$1" deb ver best="" best_ver=""
	[[ -d "$dir" ]] || return 1
	for deb in "$dir"/xpf_*.deb; do
		[[ -f "$deb" ]] || continue
		ver=$(deploy_deb_filename_version "$deb") || continue
		if [[ -z "$best" ]]; then
			best="$deb"; best_ver="$ver"; continue
		fi
		if deploy_dpkg_compare "$ver" gt "$best_ver"; then
			best="$deb"; best_ver="$ver"
		elif (( $? == 2 )); then
			printf 'deploy_deb_newest: could not compare %s with %s: the host dpkg comparison could not be performed (#19014)\n' "$ver" "$best_ver" >&2
			return 1
		elif [[ "$ver" == "$best_ver" && "$deb" -nt "$best" ]]; then
			best="$deb"
		fi
	done
	[[ -n "$best" ]] || return 1
	printf '%s\n' "$best"
}

# deploy_deb_is_stock_shaped <version>: rc 0 iff <version> has the stock
# `make deb` shape `0.0.<n>+g<hex>[.dirty]` (or `0.0.<n>+gunknown[.dirty]`
# when built without .git metadata). Operator bumps (e.g. `99.0.x+...` or
# `1.2.3`) return 1 (#17305).
deploy_deb_is_stock_shaped() {
	local ver="${1:-}"
	[[ "$ver" =~ ^0\.0\.[0-9]+\+g([0-9a-fA-F]+|unknown)(\.dirty)?$ ]]
}

# deploy_deb_stock_sha <version>: echo the `<hex>` (or `unknown`) git sha
# token from a stock-shaped version `0.0.<n>+g<sha>[.dirty]`, or rc 1 if
# <version> is not stock-shaped (#17305).
deploy_deb_stock_sha() {
	local ver="${1:-}"
	if [[ "$ver" =~ ^0\.0\.[0-9]+\+g([0-9a-fA-F]+|unknown)(\.dirty)?$ ]]; then
		printf '%s\n' "${BASH_REMATCH[1]}"
		return 0
	fi
	return 1
}

# deploy_stock_deb_version [project_root]: compute the stock `make deb`
# version `0.0.<count>+g<sha12>[.dirty]` for [project_root] (default: repo
# root), matching Makefile's DEB_VERSION formula. XPF_STOCK_DEB_VERSION
# overrides for callers (such as Makefile cluster-deploy) that already
# resolved DEB_VERSION (#17305).
deploy_stock_deb_version() {
	if [[ -n "${XPF_STOCK_DEB_VERSION:-}" ]]; then
		printf '%s\n' "$XPF_STOCK_DEB_VERSION"
		return 0
	fi
	local root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
	local count sha dirty="" prov_rc=0
	count=$(git -C "$root" rev-list --count HEAD 2>/dev/null || echo 0)
	sha=$(git -C "$root" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
	if [[ -f "$root/scripts/image/build_provenance.py" ]]; then
		dirty=$(python3 "$root/scripts/image/build_provenance.py" --dirty-suffix --root "$root") || prov_rc=$?
		if (( prov_rc != 0 )); then
			printf 'deploy_stock_deb_version: build_provenance.py failed (rc=%d) for %s; refusing to guess clean vs dirty (#17305)\n' "$prov_rc" "$root" >&2
			return "$prov_rc"
		fi
	fi
	printf '0.0.%s+g%s%s\n' "$count" "$sha" "$dirty"
}

# deploy_checkout_helper_source_stamp [project_root]: compute the 32-hex
# userspace-dp source content stamp for [project_root] (default: repo root).
# XPF_STOCK_HELPER_SOURCE_STAMP overrides for callers that already resolved it.
# (#19427)
deploy_checkout_helper_source_stamp() {
	if [[ -n "${XPF_STOCK_HELPER_SOURCE_STAMP:-}" ]]; then
		printf '%s\n' "$XPF_STOCK_HELPER_SOURCE_STAMP"
		return 0
	fi
	local root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
	[[ -f "$root/userspace-dp/build_support/dp-source-stamp.sh" ]] || return 1
	sh "$root/userspace-dp/build_support/dp-source-stamp.sh" "$root/userspace-dp"
}

# deploy_deb_helper_source_stamp <deb>: echo the 32-hex
# X-Xpf-Helper-Source-Stamp control field from <deb>, or nothing (rc 1) when
# absent/unreadable/malformed. Returns 2 if host dpkg-deb cannot be resolved
# (#19014, #19427).
deploy_deb_helper_source_stamp() {
	local deb="$1" dpkg_deb_bin stamp=""
	[[ -f "$deb" ]] || return 1
	dpkg_deb_bin=$(deploy_host_dpkg_deb) || {
		printf 'deploy_deb_helper_source_stamp: cannot resolve the host dpkg-deb (it resolved to the #18038 testguard shim or is missing) for %s (#19014)\n' "$deb" >&2
		return 2
	}
	stamp=$("$dpkg_deb_bin" -f "$deb" X-Xpf-Helper-Source-Stamp 2>/dev/null || true)
	stamp="${stamp//[[:space:]]/}"
	[[ "$stamp" =~ ^[0-9a-f]{32}$ ]] || return 1
	printf '%s\n' "$stamp"
}

# deploy_select_deb_for_checkout <dir> <stock_version> [expected_helper_stamp]
# -> single canonical checkout-identity deb selector shared by Makefile
# `prepare-deb` and `deploy_select_deb` (#17305, #19427):
#   1. `reuse-exact`: an exact stock-version deb (`xpf_<stock_version>_*.deb`,
#      preferring `_amd64.deb`) wins. Echoes its path on stdout, logs rule to
#      stderr, returns 0.
#   2. `reuse-operator-bump`: a higher version (`dpkg --compare-versions <cand>
#      gt <stock>`) whose version is NOT stock-shaped (`0.0.<n>+g<hex>[.dirty]`,
#      i.e. an operator bump such as `99.0.x`) wins (highest by dpkg ordering,
#      ties broken by newest mtime). Echoes its path on stdout, logs rule to
#      stderr, returns 0.
#   3. `rebuild`: otherwise (dir missing/empty, only stale stock-shaped debs
#      from other commits — same count or higher/lower count — or only older
#      non-stock debs, or candidates whose X-Xpf-Helper-Source-Stamp is missing
#      or mismatches expected_helper_stamp when provided). Logs rule to stderr,
#      echoes nothing on stdout, returns 1.
# Returns 2 on invalid arguments or unresolved host dpkg/dpkg-deb (#19014).
deploy_select_deb_for_checkout() {
	local dir="${1:-}" stock="${2:-}" expected_helper_stamp="${3:-}"
	if [[ -z "$dir" || -z "$stock" ]]; then
		printf 'deploy_select_deb_for_checkout: dir and stock_version are required\n' >&2
		return 2
	fi
	if [[ ! -d "$dir" ]]; then
		printf 'deploy_select_deb_for_checkout: rule=rebuild stock=%s dir=%s (directory absent)\n' "$stock" "$dir" >&2
		return 1
	fi
	local deb ver exact="" best_bump="" best_bump_ver=""
	local stale_stock=0 older_non_stock=0 stale_helper_stamp=0 dirty_stock=0 cmp_rc=0
	local cand_stamp="" stamp_rc=0

	# Pass 1: exact stock-version match (#20254: refuse .dirty reuse unless
	# explicitly verified fresh by deploy_select_deb via XPF_DEPLOY_ALLOW_DIRTY_EXACT=1).
	for deb in "$dir"/xpf_*.deb; do
		[[ -f "$deb" ]] || continue
		ver=$(deploy_deb_filename_version "$deb") || continue
		if [[ "$ver" == "$stock" ]]; then
			if [[ "$stock" == *.dirty && "${XPF_DEPLOY_ALLOW_DIRTY_EXACT:-0}" != "1" ]]; then
				dirty_stock=$((dirty_stock + 1))
				continue
			fi
			if [[ -n "$expected_helper_stamp" ]]; then
				stamp_rc=0
				cand_stamp=$(deploy_deb_helper_source_stamp "$deb") || stamp_rc=$?
				if (( stamp_rc == 2 )); then
					return 2
				fi
				if (( stamp_rc != 0 )) || [[ "$cand_stamp" != "$expected_helper_stamp" ]]; then
					stale_helper_stamp=$((stale_helper_stamp + 1))
					continue
				fi
			fi
			if [[ -z "$exact" ]] ||
				[[ "$deb" == *_amd64.deb && "$exact" != *_amd64.deb ]] ||
				[[ "$exact" != *_amd64.deb && "$deb" -nt "$exact" ]]; then
				exact="$deb"
			fi
		fi
	done
	if [[ -n "$exact" ]]; then
		printf 'deploy_select_deb_for_checkout: rule=reuse-exact deb=%s stock=%s\n' "$exact" "$stock" >&2
		printf '%s\n' "$exact"
		return 0
	fi

	# Pass 2: higher non-stock-shaped operator bump (e.g. 99.0.x).
	for deb in "$dir"/xpf_*.deb; do
		[[ -f "$deb" ]] || continue
		ver=$(deploy_deb_filename_version "$deb") || continue
		if deploy_deb_is_stock_shaped "$ver"; then
			stale_stock=$((stale_stock + 1))
			continue
		fi
		cmp_rc=0
		deploy_dpkg_compare "$ver" gt "$stock" || cmp_rc=$?
		if (( cmp_rc == 2 )); then
			printf 'deploy_select_deb_for_checkout: could not compare %s with stock %s: the host dpkg comparison could not be performed (#19014)\n' "$ver" "$stock" >&2
			return 2
		fi
		if (( cmp_rc != 0 )); then
			older_non_stock=$((older_non_stock + 1))
			continue
		fi
		if [[ -n "$expected_helper_stamp" ]]; then
			stamp_rc=0
			cand_stamp=$(deploy_deb_helper_source_stamp "$deb") || stamp_rc=$?
			if (( stamp_rc == 2 )); then
				return 2
			fi
			if (( stamp_rc != 0 )) || [[ "$cand_stamp" != "$expected_helper_stamp" ]]; then
				stale_helper_stamp=$((stale_helper_stamp + 1))
				continue
			fi
		fi
		if [[ -z "$best_bump" ]]; then
			best_bump="$deb"
			best_bump_ver="$ver"
		else
			cmp_rc=0
			deploy_dpkg_compare "$ver" gt "$best_bump_ver" || cmp_rc=$?
			if (( cmp_rc == 2 )); then
				printf 'deploy_select_deb_for_checkout: could not compare %s with %s: the host dpkg comparison could not be performed (#19014)\n' "$ver" "$best_bump_ver" >&2
				return 2
			elif (( cmp_rc == 0 )); then
				best_bump="$deb"
				best_bump_ver="$ver"
			elif [[ "$ver" == "$best_bump_ver" && "$deb" -nt "$best_bump" ]]; then
				best_bump="$deb"
			fi
		fi
	done
	if [[ -n "$best_bump" ]]; then
		printf 'deploy_select_deb_for_checkout: rule=reuse-operator-bump deb=%s version=%s stock=%s\n' "$best_bump" "$best_bump_ver" "$stock" >&2
		printf '%s\n' "$best_bump"
		return 0
	fi
	printf 'deploy_select_deb_for_checkout: rule=rebuild stock=%s dir=%s (stale_stock=%d older_non_stock=%d stale_helper_stamp=%d dirty_stock=%d)\n' \
		"$stock" "$dir" "$stale_stock" "$older_non_stock" "$stale_helper_stamp" "$dirty_stock" >&2
	return 1
}

# _deploy_dirty_deb_is_stale <deb> <root>: return 0 (stale) unless <deb> is
# strictly newer than .git/index and every non-dist-deb dirty/untracked path (#20254).
_deploy_dirty_deb_is_stale() {
	local deb="$1" root="$2" idx line path parent saw=0 stale=0 st_fd st_pid
	[[ -f "$deb" ]] || return 0
	idx=$(git -C "$root" rev-parse --git-path index 2>/dev/null) || return 0
	[[ "$idx" == /* ]] || idx="$root/$idx"
	[[ -f "$idx" && "$deb" -nt "$idx" ]] || return 0
	exec {st_fd}< <(git -C "$root" status --porcelain -z -uall 2>/dev/null)
	st_pid=$!
	while IFS= read -r -u "$st_fd" -d '' line; do
		path="${line:3}"
		[[ "${line:0:2}" == R* || "${line:0:2}" == C* ]] && { IFS= read -r -u "$st_fd" -d '' _ || true; }
		[[ -n "$path" ]] || continue
		case "$path" in dist-deb/*|dist-deb) continue ;; esac
		saw=1
		if [[ -e "$root/$path" ]]; then
			[[ "$deb" -nt "$root/$path" ]] || { stale=1; break; }
		else
			parent="${root}/${path}"; parent="${parent%/*}"
			[[ -d "$parent" && "$deb" -nt "$parent" ]] || { stale=1; break; }
		fi
	done
	exec {st_fd}<&-
	wait "$st_pid" || return 0
	(( stale == 0 && saw == 1 )) && return 1 || return 0
}

# deploy_select_deb <dir> [stock_version] -> echo the deb to deploy in <dir>:
#   1. XPF_DEPLOY_DEB_PATH: that exact file (absolute, or relative to
#      <dir>), die if missing/unparseable. An explicit PATH is the most
#      specific pin and WINS over XPF_DEPLOY_DEB_VERSION when both are
#      set (per-invocation candidate pins, e.g. test-rolling-upgrade,
#      must not be overridden by a version pin from the environment).
#   2. XPF_DEPLOY_DEB_VERSION (exported by the Makefile deploy targets
#      when DEB_VERSION was explicit): the xpf_<version>_*.deb in <dir>,
#      die if absent — an explicitly built deb must deploy even if a
#      higher stale deb sits beside it.
#   3. Otherwise delegate to the single canonical checkout selector
#      deploy_select_deb_for_checkout <dir> <stock_version> (#17305), using
#      the same rule as Makefile `prepare-deb`: exact stock version wins,
#      else a higher non-stock operator bump, else fail closed (rebuild).
# Used by every deploy/attestation site so they can never disagree about
# which artifact shipped (#16308, #17305).
deploy_select_deb() {
	local dir="$1" stock="${2:-}" pin="${XPF_DEPLOY_DEB_PATH:-}" want="${XPF_DEPLOY_DEB_VERSION:-}" cand
	if [[ -n "$pin" ]]; then
		cand="$pin"
		[[ "$cand" = /* ]] || cand="$dir/$cand"
		[[ -f "$cand" ]] ||
			die "XPF_DEPLOY_DEB_PATH=$pin does not name an existing .deb (looked for $cand)"
		deploy_deb_filename_version "$cand" >/dev/null ||
			die "XPF_DEPLOY_DEB_PATH=$pin is not a parseable xpf_<version>_<arch>.deb"
		printf '%s\n' "$cand"
		return 0
	fi
	if [[ -n "$want" ]]; then
		for cand in "$dir"/xpf_"$want"_*.deb; do
			if [[ -f "$cand" ]]; then
				printf '%s\n' "$cand"
				return 0
			fi
		done
		die "XPF_DEPLOY_DEB_VERSION=$want: no xpf_${want}_*.deb in $dir (was 'make deb DEB_VERSION=$want' run?)"
	fi
	if [[ -z "$stock" ]]; then
		stock=$(deploy_stock_deb_version "${PROJECT_ROOT:-}") || return $?
	fi
	local helper_stamp="" root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
	if [[ -n "${XPF_STOCK_HELPER_SOURCE_STAMP:-}" || -f "$root/userspace-dp/build_support/dp-source-stamp.sh" ]]; then
		helper_stamp=$(deploy_checkout_helper_source_stamp "$root") || return $?
	fi
	if [[ "$stock" == *.dirty ]]; then
		local dirty_cand=""
		for cand in "$dir"/xpf_"$stock"_amd64.deb "$dir"/xpf_"$stock"_*.deb; do
			[[ -f "$cand" ]] && { dirty_cand="$cand"; break; }
		done
		if [[ -n "$dirty_cand" ]] && ! _deploy_dirty_deb_is_stale "$dirty_cand" "$root"; then
			XPF_DEPLOY_ALLOW_DIRTY_EXACT=1 deploy_select_deb_for_checkout "$dir" "$stock" "$helper_stamp"
			return $?
		fi
	fi
	XPF_DEPLOY_ALLOW_DIRTY_EXACT=0 deploy_select_deb_for_checkout "$dir" "$stock" "$helper_stamp"
}

# ── Lab cluster control-channel key (#18724) ─────────────────────────────
#
# The HA lab configs (docs/ha-cluster-{userspace,tcp,udp}.conf) used to carry
# their `chassis cluster authentication-key` in the repository: loss the
# published `…-CHANGE-ME` placeholder, tcp and udp random keys that were just
# as public once committed. The raw deploy pushes $CLUSTER_CONF verbatim, so a
# re-setup restored the published key even after a live rotation.
#
# The configs now carry DEPLOY_CLUSTER_KEY_TOKEN in place of the key, and the
# raw push renders the file with the key from a host-side secret
# ($CLUSTER_AUTH_KEY_FILE, set per cluster in the env file). The token keeps
# the #6611 placeholder marker on purpose: a conf that reaches a node WITHOUT
# rendering still compiles, but it warns as a published placeholder instead of
# looking like a real key.
#
# Nothing here prints the key: the substitution is a bash expansion (never an
# argv), failures name files and lengths only, and the rendered file is
# written under umask 077 and removed by the caller after the push.
DEPLOY_CLUSTER_KEY_TOKEN="xpf-lab-cluster-key-substituted-at-deploy-CHANGE-ME"

# deploy_cluster_key_problem <key>: why <key> cannot be a lab cluster key, or
# "" when it can. A conf string cannot hold a double quote, a backslash or a
# newline; 16 is pkg/config's MinAdvisedControlLinkKeyLen; and a key that
# matches a #6611 placeholder marker would just reintroduce the problem.
deploy_cluster_key_problem() {
	local key="$1" lower
	lower="${1,,}"
	if [[ -z "$key" ]]; then
		printf 'is empty'
	elif [[ "$key" == *[[:space:]\"\\]* ]]; then
		printf 'contains whitespace, a double quote or a backslash'
	elif ((${#key} < 16)); then
		printf 'is %d characters, under the 16-character floor' "${#key}"
	elif [[ "$lower" == *change-me* || "$lower" == *example-only* ]]; then
		printf 'matches a published placeholder marker'
	fi
}

# deploy_cluster_key_mode_problem <file>: refuse a key file, or the directory
# holding it, that grants ANY group or other permission bit. The generator
# creates them 0600 and 0700, but an existing file is never rewritten, so a
# key someone copied in at 0644, or a directory left 0755, would otherwise be
# rendered and pushed as if it were private. Prints the fix; never the key.
deploy_cluster_key_mode_problem() {
	local file="$1" dir mode
	dir="$(dirname "$file")"
	mode="$(stat -c %a "$file" 2>/dev/null)" || {
		warn "cluster key: cannot stat $file"
		return 1
	}
	if (((8#$mode & 8#077) != 0)); then
		warn "cluster key: $file is mode $mode, readable or writable beyond its owner; run \`chmod 0600 $file\` (and rotate the key if anyone else could have read it)"
		return 1
	fi
	mode="$(stat -c %a "$dir" 2>/dev/null)" || {
		warn "cluster key: cannot stat $dir"
		return 1
	}
	if (((8#$mode & 8#077) != 0)); then
		warn "cluster key: $dir is mode $mode, open beyond its owner; run \`chmod 0700 $dir\`"
		return 1
	fi
	return 0
}

# deploy_ensure_cluster_key <file> [generate]: make sure <file> holds a
# usable key. An existing file is never rewritten: it is the key the live
# cluster runs. A MISSING file is a refusal, because minting a fresh key on a
# deploy to a live cluster splits the pair. It is generated (`openssl rand
# -base64 32`, directory 0700, file 0600) ONLY when the caller passes the
# explicit second argument `generate` (which `cluster-setup.sh create` passes
# for a newly created cluster). An exported XPF_CLUSTER_KEY_GENERATE is NOT
# honoured here, so a stale shell export can never silently mint and push a
# key on deploy after a key-cache wipe (#18756). A symlink at the key path is
# refused outright, dangling or not.
deploy_ensure_cluster_key() {
	local file="$1" mode="${2:-}" dir key problem tmp
	[[ -n "$file" ]] || {
		warn "cluster key: no key file named (set CLUSTER_AUTH_KEY_FILE in the cluster env file)"
		return 1
	}
	if [[ -L "$file" ]]; then
		warn "cluster key: $file is a symlink; refusing it. Point CLUSTER_AUTH_KEY_FILE at the real file"
		return 1
	fi
	if [[ ! -e "$file" && "$mode" != generate ]]; then
		warn "cluster key: $file does not exist. It holds the key the running cluster signs with, so a deploy never mints one (XPF_CLUSTER_KEY_GENERATE is ignored on deploy): restore the file, or re-key the cluster with the rolling additional-authentication-key rotation (pkg/cluster/README.md, \"Rotation\"). For a NEW cluster, \`cluster-setup.sh create\` generates it"
		return 1
	fi
	if [[ ! -e "$file" ]]; then
		dir="$(dirname "$file")"
		(umask 077 && mkdir -p "$dir") || return 1
		if ! chmod 0700 "$dir"; then
			warn "cluster key: could not set $dir to mode 0700; refusing to generate a key there"
			return 1
		fi
		tmp="$(umask 077 && mktemp "${file}.XXXXXX")" || return 1
		if ! (umask 077 && openssl rand -base64 32 >"$tmp"); then
			rm -f "$tmp"
			warn "cluster key: could not generate $file (is openssl installed?)"
			return 1
		fi
		chmod 0600 "$tmp" && mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
		info "cluster key: generated a new key in $file (mode 0600)"
	fi
	[[ -f "$file" && -r "$file" ]] || {
		warn "cluster key: $file is not a readable regular file"
		return 1
	}
	deploy_cluster_key_mode_problem "$file" || return 1
	key="$(<"$file")"
	problem="$(deploy_cluster_key_problem "$key")"
	if [[ -n "$problem" ]]; then
		warn "cluster key: the key in $file $problem; regenerate it with \`openssl rand -base64 32\`"
		return 1
	fi
	return 0
}

# deploy_render_cluster_conf <src> <key_file> <out>: write <src> to <out>
# (mode 0600) with every DEPLOY_CLUSTER_KEY_TOKEN replaced by the key in
# <key_file>. Byte for byte otherwise: trailing newlines and NUL bytes are kept
# as they are. A conf without the token (an older or hand-keyed config) is
# copied unchanged and <key_file> is not consulted. Fails closed when the
# token is present but no usable key exists, or when the token survives.
#
# The substitution runs in python3, reading the key from <key_file> itself, so
# the key never reaches an argv or the environment; only paths do.
deploy_render_cluster_conf() {
	local src="$1" key_file="$2" out="$3" rc
	[[ -f "$src" ]] || {
		warn "cluster conf: $src not found"
		return 1
	}
	if ! grep -aqF -- "$DEPLOY_CLUSTER_KEY_TOKEN" "$src"; then
		install -m 0600 -- "$src" "$out"
		return
	fi
	deploy_ensure_cluster_key "$key_file" || {
		warn "cluster conf: $src carries the lab key token but no usable key is available; refusing to push it"
		return 1
	}
	rc=0
	CK_SRC="$src" CK_KEY_FILE="$key_file" CK_OUT="$out" CK_TOKEN="$DEPLOY_CLUSTER_KEY_TOKEN" \
		python3 -I - <<'PY' || rc=$?
import os, sys
src, key_file, out, token = (os.environ[k] for k in ("CK_SRC", "CK_KEY_FILE", "CK_OUT", "CK_TOKEN"))
token = token.encode()
# The bash check read the key with $(<), which drops trailing newlines; match it.
key = open(key_file, "rb").read().rstrip(b"\n")
# Defence in depth behind deploy_cluster_key_problem, which cannot see a NUL.
if not key or any(b < 0x21 or b > 0x7e or b in b'"\\' for b in key) or token in key:
    sys.exit(4)
data = open(src, "rb").read().replace(token, key)
if token in data:
    sys.exit(5)
old = os.umask(0o077)
try:
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
finally:
    os.umask(old)
with os.fdopen(fd, "wb") as f:
    f.write(data)
PY
	case "$rc" in
	0) return 0 ;;
	4) warn "cluster conf: the key in $key_file is not a printable, quote-free key; refusing to push $src" ;;
	5) warn "cluster conf: the lab key token survived rendering $src; refusing to push it" ;;
	*) warn "cluster conf: rendering $src failed (python3 exit $rc)" ;;
	esac
	rm -f "$out"
	return 1
}

# deploy_push_cluster_conf <src> <key_file> <instance> <dest>: render <src>
# into a private temp dir and push the result to <instance><dest> at mode
# 0600, root:root. The body is a subshell whose EXIT trap removes the temp
# dir. bash runs an EXIT trap when HUP, INT or TERM kills the shell too, so a
# render or push that is interrupted never leaves the rendered copy (it holds
# the key) in $TMPDIR; the signal cell pins that for all three.
# Exit status: 0 pushed, 2 refused to render (the message is already out),
# 1 or 3 the temp dir or the push failed.
deploy_push_cluster_conf() (
	src="$1" key_file="$2" instance="$3" dest="$4"
	conf_dir="$(umask 077 && mktemp -d)" || exit 1
	trap 'rm -rf "$conf_dir"' EXIT
	deploy_render_cluster_conf "$src" "$key_file" "$conf_dir/xpf.conf" || exit 2
	incus file push --mode 0600 --uid 0 --gid 0 "$conf_dir/xpf.conf" "${instance}${dest}" || exit 3
)

# deploy_validate_cluster_conf <src> <key_file>: exercise the full render path
# (including deploy_render_cluster_conf's Python byte-range check for NUL,
# non-ASCII, and control bytes, #18756) into a private temp dir removed on
# EXIT. Calling this BEFORE stopping xpfd ensures an unusable key refuses
# cleanly without leaving the cluster stopped.
deploy_validate_cluster_conf() (
	src="${1:-}" key_file="${2:-}"
	conf_dir="$(umask 077 && mktemp -d)" || exit 1
	trap 'rm -rf "$conf_dir"' EXIT
	deploy_render_cluster_conf "$src" "$key_file" "$conf_dir/xpf.conf" || exit 2
)

# ── Canonical cluster config reset (#19112) ──────────────────────────────
#
# Restarting one node at a time after clearing /etc/xpf/.configdb lets the
# restarted node rejoin a peer that still holds the pre-reset config in memory,
# and config sync carries the old config back (observed 15/20 stale across
# loss, tcp and udp in gate runner G5). deploy_rolling stays hitless for
# rolling upgrades; a canonical reset MUST stop xpfd on BOTH nodes before
# mutating config or DB state, push the rendered canonical conf and clear DB /
# rescue / numbered rollback slots on both while both daemons are stopped,
# start node1 alone then node0 after a stagger, restore node0 as primary with
# Manual=no, and verify post-reset display-set config parity on both nodes.
DEPLOY_CANONICAL_RESET_STAGGER_S="${DEPLOY_CANONICAL_RESET_STAGGER_S:-5}"
DEPLOY_CONFIG_PARITY_TRIES="${DEPLOY_CONFIG_PARITY_TRIES:-15}"
DEPLOY_CONFIG_PARITY_DELAY="${DEPLOY_CONFIG_PARITY_DELAY:-2}"

# deploy_clear_config_state <rinst>: clear .configdb, rescue.conf, and exact
# numeric rollback slots (xpf.conf.<digits>) on <rinst> (#10297). Fails closed
# if any removal or find command fails or any numbered rollback slot survives.
deploy_clear_config_state() {
	local rinst="$1"
	incus exec -n "$rinst" -- rm -rf /etc/xpf/.configdb \
		|| { echo "FATAL: canonical reset: failed to clear /etc/xpf/.configdb on $rinst" >&2; return 1; }
	incus exec -n "$rinst" -- rm -f /etc/xpf/rescue.conf \
		|| { echo "FATAL: canonical reset: failed to clear /etc/xpf/rescue.conf on $rinst" >&2; return 1; }
	incus exec -n "$rinst" -- bash -c 'set -e; find /etc/xpf -maxdepth 1 -type f -regextype posix-extended -regex ".*/xpf[.]conf[.][0-9]+" -delete; remaining=$(find /etc/xpf -maxdepth 1 -type f -regextype posix-extended -regex ".*/xpf[.]conf[.][0-9]+" -print -quit); if [ -n "$remaining" ]; then echo "refusing: rollback slot survived canonical reset: $remaining" >&2; exit 1; fi' \
		|| { echo "FATAL: canonical reset: failed to clear numbered rollback slots on $rinst" >&2; return 1; }
}

# deploy_canonical_conf_has_cos <conf_path>: rc 0 iff the canonical config file
# declares an active class-of-service stanza or set statement after stripping
# /* ... */ block comments and # line comments (respecting quoted strings).
deploy_canonical_conf_has_cos() {
	local conf="${1:-}"
	[[ -f "$conf" ]] || return 1
	python3 -I - "$conf" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
out = []
i = 0
n = len(text)
in_quote = False
while i < n:
    ch = text[i]
    if in_quote:
        out.append(ch)
        if ch == "\\" and i + 1 < n:
            out.append(text[i + 1])
            i += 2
            continue
        if ch == '"':
            in_quote = False
        i += 1
        continue
    if ch == '"':
        in_quote = True
        out.append(ch)
        i += 1
    elif ch == "/" and i + 1 < n and text[i + 1] == "*":
        end = text.find("*/", i + 2)
        if end == -1:
            break
        out.append("\n" * text[i:end + 2].count("\n"))
        i = end + 2
    elif ch == "#":
        nl = text.find("\n", i)
        if nl == -1:
            break
        out.append("\n")
        i = nl + 1
    else:
        out.append(ch)
        i += 1

cleaned = "".join(out)
for line in cleaned.splitlines():
    if re.match(r"^\s*(?:set\s+)?class-of-service(?:\s|\{|$)", line):
        sys.exit(0)
sys.exit(1)
PY
}

# deploy_node_manual_clear_every_rg_ok <node>: pure stdin predicate over
# `show chassis cluster status` (#18757 hardened grammar). Succeeds ONLY IF:
#   - any `Node name:` header(s) present agree and match <node> (prevents
#     swapped-node or peer-row false passes);
#   - at least one numeric `Redundancy group: <N>` block is present (non-numeric
#     RG headers are rejected);
#   - every RG block contains EXACTLY ONE row for <node>, with numeric priority,
#     valid Preempt (yes|no), and Manual == "no".
deploy_node_manual_clear_every_rg_ok() {
	local node="${1:?deploy_node_manual_clear_every_rg_ok: node required}"
	awk -v node="$node" '
		BEGIN {
			target = tolower(node)
			hdr_node = ""
			bad = 0
			rg = ""
		}
		/^[Nn][Oo][Dd][Ee][[:space:]]+[Nn][Aa][Mm][Ee]:[[:space:]]*/ {
			line = $0
			sub(/^[Nn][Oo][Dd][Ee][[:space:]]+[Nn][Aa][Mm][Ee]:[[:space:]]*/, "", line)
			split(line, f, /[[:space:]]+/)
			parsed = tolower(f[1])
			if (parsed == "" || (hdr_node != "" && hdr_node != parsed) || parsed != target) {
				bad = 1
				exit 1
			}
			hdr_node = parsed
			next
		}
		/^Redundancy group:[[:space:]]/ {
			rg_tok = $3
			sub(/,$/, "", rg_tok)
			if (rg_tok !~ /^[0-9]+$/) {
				bad = 1
				exit 1
			}
			rg = rg_tok
			seen[rg] = 1
			next
		}
		tolower($1) == target {
			if (rg == "") {
				bad = 1
				exit 1
			}
			count[rg]++
			if (count[rg] > 1) {
				bad = 1
				exit 1
			}
			if ($2 !~ /^[0-9]+$/ || ($4 != "yes" && $4 != "no") || $5 != "no") {
				bad = 1
				exit 1
			}
			ok[rg] = 1
		}
		END {
			if (bad) { exit 1 }
			n = 0
			for (g in seen) {
				n++
				if (count[g] != 1 || !(g in ok)) { exit 1 }
			}
			if (n == 0) { exit 1 }
			exit 0
		}
	'
}

# deploy_verify_manual_clear <r0> <r1>: assert Manual=no on every redundancy
# group on BOTH nodes (ManualFailover is local, unsynced per-node state, #7688)
# AND assert both nodes report the exact same non-empty set of RG IDs.
deploy_verify_manual_clear() {
	local r0="$1" r1="$2"
	local try s0="" s1="" ok0=0 ok1=0 rgs0="" rgs1=""
	for (( try = 0; try < DEPLOY_CONFIG_PARITY_TRIES; try++ )); do
		ok0=0; ok1=0
		s0=$(incus exec -n "$r0" -- cli -c "show chassis cluster status" 2>/dev/null || true)
		if printf '%s\n' "$s0" | deploy_node_manual_clear_every_rg_ok node0; then
			ok0=1
		fi
		s1=$(incus exec -n "$r1" -- cli -c "show chassis cluster status" 2>/dev/null || true)
		if printf '%s\n' "$s1" | deploy_node_manual_clear_every_rg_ok node1; then
			ok1=1
		fi
		rgs0=$(printf '%s\n' "$s0" | deploy_rolling_rg_ids)
		rgs1=$(printf '%s\n' "$s1" | deploy_rolling_rg_ids)
		if (( ok0 && ok1 )) && [[ -n "$rgs0" && "$rgs0" == "$rgs1" ]]; then
			return 0
		fi
		if (( try + 1 < DEPLOY_CONFIG_PARITY_TRIES && DEPLOY_CONFIG_PARITY_DELAY > 0 )); then
			sleep "$DEPLOY_CONFIG_PARITY_DELAY"
		fi
	done
	die "canonical reset: Manual=no / RG-set parity not verified on both nodes after ${DEPLOY_CONFIG_PARITY_TRIES} attempts (node0_ok=${ok0} node1_ok=${ok1} rgs0=[${rgs0//$'\n'/,}] rgs1=[${rgs1//$'\n'/,}]).
Last status from $r0:
${s0}
Last status from $r1:
${s1}"
}

# deploy_read_active_display_set <rinst>: read `show configuration | display set`
# from <rinst> with bounded retries until a non-empty set-format output arrives.
deploy_read_active_display_set() {
	local rinst="$1"
	local try out="" rc
	for (( try = 0; try < DEPLOY_CONFIG_PARITY_TRIES; try++ )); do
		rc=0
		out=$(incus exec -n "$rinst" -- cli -c "show configuration | display set" 2>/dev/null) || rc=$?
		if (( rc == 0 )) && grep -q '^set ' <<<"$out"; then
			printf '%s\n' "$out"
			return 0
		fi
		if (( try + 1 < DEPLOY_CONFIG_PARITY_TRIES && DEPLOY_CONFIG_PARITY_DELAY > 0 )); then
			sleep "$DEPLOY_CONFIG_PARITY_DELAY"
		fi
	done
	return 1
}

# deploy_verify_canonical_config_parity <r0> <r1> [canonical_conf]: fail-closed
# post-reset guard (#19112). Asserts both nodes answer `show configuration |
# display set`, carry identical display-set sha256, carry 0 class-of-service
# lines whenever [canonical_conf] has no class-of-service stanza (and fails
# closed if a non-empty [canonical_conf] path does not exist), and (when
# XPF_CANONICAL_EXPECTED_SHA256 is set) match that expected sha256 or prefix.
deploy_verify_canonical_config_parity() {
	local r0="${1:-}" r1="${2:-}" canonical_conf="${3:-}"
	local cfg0 cfg1 sha0 sha1 cos0 cos1
	if [[ -n "$canonical_conf" && ! -f "$canonical_conf" ]]; then
		die "canonical reset parity check FAILED: canonical config file not found: $canonical_conf"
	fi
	cfg0=$(deploy_read_active_display_set "$r0") \
		|| die "canonical reset parity check FAILED: could not read active 'show configuration | display set' from $r0"
	cfg1=$(deploy_read_active_display_set "$r1") \
		|| die "canonical reset parity check FAILED: could not read active 'show configuration | display set' from $r1"
	sha0=$(printf '%s\n' "$cfg0" | sha256sum | awk '{print $1}')
	sha1=$(printf '%s\n' "$cfg1" | sha256sum | awk '{print $1}')
	cos0=$(grep -Ec '^set class-of-service([[:space:]]|$)' <<<"$cfg0" || true)
	cos1=$(grep -Ec '^set class-of-service([[:space:]]|$)' <<<"$cfg1" || true)
	if [[ "$sha0" != "$sha1" ]]; then
		die "canonical reset parity check FAILED (nodes diverged): $r0 sha256=${sha0} cos-lines=${cos0}; $r1 sha256=${sha1} cos-lines=${cos1}"
	fi
	if [[ -n "$canonical_conf" ]] && ! deploy_canonical_conf_has_cos "$canonical_conf"; then
		if (( cos0 != 0 || cos1 != 0 )); then
			die "canonical reset parity check FAILED (stale CoS config survived reset to CoS-free $canonical_conf): $r0 sha256=${sha0} cos-lines=${cos0}; $r1 sha256=${sha1} cos-lines=${cos1}"
		fi
	fi
	if [[ -n "${XPF_CANONICAL_EXPECTED_SHA256:-}" ]]; then
		if [[ "$sha0" != "${XPF_CANONICAL_EXPECTED_SHA256}"* ]]; then
			die "canonical reset parity check FAILED (sha256 mismatch vs XPF_CANONICAL_EXPECTED_SHA256=${XPF_CANONICAL_EXPECTED_SHA256}): $r0 sha256=${sha0} cos-lines=${cos0}; $r1 sha256=${sha1} cos-lines=${cos1}"
		fi
	fi
	info "Canonical reset config parity verified: $r0 sha256=${sha0} cos-lines=${cos0}; $r1 sha256=${sha1} cos-lines=${cos1}."
}

# deploy_canonical_reset <r0> <r1> <cluster_conf> [key_file]:
# Reset both HA cluster nodes cleanly to <cluster_conf> without peer config
# sync restoring the pre-reset config (#19112):
#   0. Validate conf and cluster key (full render + byte check) BEFORE stopping
#      either daemon.
#   1. Stop xpfd on node1, then on node0.
#   2. Push rendered canonical conf and clear .configdb, rescue.conf, and
#      numbered rollback slots on BOTH nodes while both daemons are stopped.
#   3. Start node1 alone, wait DEPLOY_CANONICAL_RESET_STAGGER_S (default 5s),
#      then start node0.
#   4. Restore node0 as primary across all RGs and verify Manual=no + RG parity.
#   5. Verify post-reset display-set config parity (and 0 CoS lines if
#      <cluster_conf> has no class-of-service stanza) on BOTH nodes.
deploy_canonical_reset() {
	local r0="${1:-}" r1="${2:-}" cluster_conf="${3:-}" key_file="${4:-}"
	local rinst push_rc hp_pages
	[[ -n "$r0" && -n "$r1" ]] || die "canonical reset: both node instances are required"
	[[ -f "$cluster_conf" ]] || die "canonical reset: config file not found: $cluster_conf"
	if [[ ! "$DEPLOY_CANONICAL_RESET_STAGGER_S" =~ ^[0-9]+$ ]]; then
		die "canonical reset: DEPLOY_CANONICAL_RESET_STAGGER_S must be a non-negative integer, got '$DEPLOY_CANONICAL_RESET_STAGGER_S'"
	fi
	# Validate full config render + key byte-range AND hugepage sizing BEFORE
	# stopping either daemon so a missing, open-mode, or bad-byte (NUL/control/
	# non-ASCII) key or invalid hugepage target never leaves the cluster stopped
	# (#18756, #18789).
	deploy_validate_cluster_conf "$cluster_conf" "$key_file" \
		|| die "canonical reset: refusing to stop cluster — $cluster_conf failed pre-stop config/key render validation"
	hp_pages=$(deploy_hugepages_target "$cluster_conf") \
		|| die "canonical reset: refusing to stop cluster — invalid hugepage target for $cluster_conf"
	# #20255: preflight MemTotal and unknown conflicting sysctl files before stopping xpfd.
	local hp_conflicts stale_path="${DEPLOY_HUGEPAGES_SYSCTL_ROOT:-}${DEPLOY_HUGEPAGES_STALE_CONF}"
	for rinst in "$r1" "$r0"; do
		deploy_check_hugepage_memtotal "$rinst" "$hp_pages" \
			|| die "canonical reset: refusing to stop cluster — $rinst failed pre-stop hugepage MemTotal check (${hp_pages} pages)"
		hp_conflicts=$(_deploy_hugepages_conflicting_files "$rinst") \
			|| die "canonical reset: refusing to stop cluster — failed to scan hugepage sysctl conflicts on $rinst"
		hp_conflicts=$(printf '%s\n' "$hp_conflicts" | grep -Fvxe "$stale_path" || true)
		[[ -z "$hp_conflicts" ]] \
			|| die "canonical reset: refusing to stop cluster — conflicting hugepage sysctl file(s) on $rinst: ${hp_conflicts//$'\n'/, }"
	done

	# Step 1: stop xpfd on BOTH nodes (node1, then node0) BEFORE any config/DB
	# mutation so neither peer can sync stale in-memory config back.
	info "Canonical reset: stopping xpfd on $r1, then $r0 (#19112)..."
	incus exec -n "$r1" -- systemctl stop xpfd \
		|| die "canonical reset: failed to stop xpfd on $r1 — aborting before config/DB mutation"
	incus exec -n "$r0" -- systemctl stop xpfd \
		|| die "canonical reset: failed to stop xpfd on $r0 — aborting before config/DB mutation"

	# #20255: on late Step 2 failure while stopped, best-effort restart both units.
	_cr_late_fail() {
		local msg="$1" n
		warn "canonical reset: late failure while xpfd stopped ($msg); attempting best-effort restart of $r1 and $r0"
		for n in "$r1" "$r0"; do
			incus exec -n "$n" -- systemctl start xpfd >/dev/null 2>&1 \
				|| warn "canonical reset recovery: failed to restart xpfd on $n"
		done
		unset -f _cr_late_fail
		die "$msg"
	}

	# Step 2: push rendered canonical config, clear DB/rescue/rollback state,
	# and provision persistent+live 2 MiB hugepages (#18789) on BOTH nodes while
	# both daemons are stopped (UMEM is released, so pool reservation succeeds
	# cleanly before xpfd restarts).
	for rinst in "$r1" "$r0"; do
		info "Canonical reset: pushing canonical config and clearing DB/rollback state on $rinst..."
		incus exec -n "$rinst" -- mkdir -p /etc/xpf \
			|| _cr_late_fail "canonical reset: failed to ensure /etc/xpf on $rinst"
		push_rc=0
		deploy_push_cluster_conf "$cluster_conf" "$key_file" "$rinst" /etc/xpf/xpf.conf || push_rc=$?
		case "$push_rc" in
		0) ;;
		2) _cr_late_fail "canonical reset: refusing to push $cluster_conf to $rinst (see the cluster key message above)" ;;
		*) _cr_late_fail "canonical reset: pushing $cluster_conf to $rinst failed (exit $push_rc)" ;;
		esac
		deploy_clear_config_state "$rinst" \
			|| _cr_late_fail "canonical reset: failed to clear config state on $rinst"
		deploy_provision_hugepages "$rinst" "$hp_pages" \
			|| _cr_late_fail "canonical reset: failed to provision 2 MiB hugepages (${hp_pages}) on $rinst (#18789)"
	done
	unset -f _cr_late_fail

	# Step 3: start node1 alone, stagger, then start node0.
	info "Canonical reset: starting xpfd on $r1 alone..."
	incus exec -n "$r1" -- systemctl start xpfd \
		|| die "canonical reset: failed to start xpfd on $r1"
	if (( DEPLOY_CANONICAL_RESET_STAGGER_S > 0 )); then
		sleep "$DEPLOY_CANONICAL_RESET_STAGGER_S"
	fi
	info "Canonical reset: starting xpfd on $r0..."
	incus exec -n "$r0" -- systemctl start xpfd \
		|| die "canonical reset: failed to start xpfd on $r0"

	# Step 4: settle roles, restore node0 as primary, and assert Manual=no + RG parity.
	deploy_reassert_primary_node0 "$r0" "$r1"
	deploy_verify_manual_clear "$r0" "$r1"

	# Step 5: verify post-reset config parity (fail-closed on divergence or
	# surviving stale CoS config).
	deploy_verify_canonical_config_parity "$r0" "$r1" "$cluster_conf"
	info "Canonical reset complete."
}

# ── Lab 2 MiB hugepage provisioning & preflight (#18789) ─────────────────
#
# The .deb deliberately ships NO hugepage sysctl (#16455), and the repo's
# etc/sysctl.d/99-xpf-hugepages.conf stays at the default-ring 90 pages
# (5 x 18 bindings at ring-entries 1024) for baked appliances. Lab clusters
# commit ring-entries 16384 (80 x 2 MiB pages per binding: 1440 for 18-binding
# 6-worker clusters like loss/udp, 2400 for 30-binding 10-worker clusters like
# tcp), and a runtime-only sysctl is lost on crash reboots (test-failover).
#
# These helpers provide:
#   1. Sizing formula matching userspace-dp/src/afxdp/bind.rs
#      (binding_frame_count_for_driver) and etc/sysctl.d/99-xpf-hugepages.conf.
#   2. Idempotent persistent provisioning (deploy_provision_hugepages): removes
#      stale /etc/sysctl.d/90-xpf-hugepages.conf, refuses unknown conflicting
#      sysctl files, writes /etc/sysctl.d/99-xpf-hugepages.conf, applies live
#      via sysctl -w with drop_caches + compact_memory retry, and fails closed
#      if HugePages_Total remains short.
#   3. Read-only gate/deploy preflight assertion (deploy_check_hugepage_backing):
#      asserts Hugepage-backed bindings: N/N (M > 0), HugePages_Total >= target,
#      persisted /etc/sysctl.d/99-xpf-hugepages.conf >= target, and no
#      conflicting 90-xpf-hugepages.conf or sibling override on every node.
DEPLOY_HUGEPAGES_CONF="/etc/sysctl.d/99-xpf-hugepages.conf"
DEPLOY_HUGEPAGES_STALE_CONF="/etc/sysctl.d/90-xpf-hugepages.conf"
DEPLOY_HUGEPAGES_DEFAULT_BINDINGS=18
DEPLOY_HUGEPAGES_DEFAULT_IFACES=3
DEPLOY_HUGEPAGES_DEFAULT_RING=16384
# Require at least 2 GiB (2097152 KiB) of non-hugepage RAM left on the VM so
# live provisioning cannot OOM a 4 GiB fresh VM or accept an oversized pool
# (#18789). Passes all live lab clusters (8 GiB loss/udp -> 5.19 GiB left;
# 16 GiB tcp -> 11.31 GiB left).
DEPLOY_HUGEPAGES_MIN_REMAINING_KB=2097152
DEPLOY_HUGEPAGES_READY_TRIES="${DEPLOY_HUGEPAGES_READY_TRIES:-30}"
DEPLOY_HUGEPAGES_READY_DELAY="${DEPLOY_HUGEPAGES_READY_DELAY:-2}"

_deploy_hp_info() {
	if declare -F info >/dev/null 2>&1; then
		info "$*"
	else
		printf '==> %s\n' "$*"
	fi
}

_deploy_hp_warn() {
	if declare -F warn >/dev/null 2>&1; then
		warn "$*"
	else
		printf 'WARNING: %s\n' "$*" >&2
	fi
}

_deploy_hp_err() {
	printf 'ERROR: %s\n' "$*" >&2
}

# deploy_hugepages_for_ring <ring_entries> [bindings] [driver]
# Pure sizing helper matching reserved_tx_frames_for_driver /
# binding_frame_count_for_driver in userspace-dp/src/afxdp/bind.rs and
# etc/sysctl.d/99-xpf-hugepages.conf:
#   preferred   = ring_entries (virtio_net) or ring_entries / 2 (generic/mlx5_core)
#   reserved_tx = max(1, min(clamp(preferred, 256, 8192), 2 * ring_entries - 1))
#   frames      = reserved_tx + 2 * ring_entries
#   pages_each  = ceil(frames / 512)   (512 x 4 KiB frames per 2 MiB hugepage)
#   total       = pages_each * bindings
# At ring-entries 16384: 80 pages/binding for EVERY driver (1440 for 18
# bindings, 2400 for 30). At ring-entries 1024: 5 pages/binding generic (90
# for 18 bindings), 6 pages/binding virtio_net (108 for 18 bindings).
# Rejects non-integer, zero, negative, out-of-range, non-power-of-two, or
# unknown driver inputs.
deploy_hugepages_for_ring() {
	local ring="${1:-}" bindings="${2:-$DEPLOY_HUGEPAGES_DEFAULT_BINDINGS}" driver="${3:-generic}"
	local reserved max_reserved frames per_binding
	if [[ ! "$ring" =~ ^[1-9][0-9]*$ ]]; then
		_deploy_hp_err "hugepages sizing: invalid ring-entries '${ring}' (must be a power of two in 1..16384)"
		return 1
	fi
	if (( ring < 1 || ring > 16384 || (ring & (ring - 1)) != 0 )); then
		_deploy_hp_err "hugepages sizing: ring-entries '${ring}' must be a power of two in 1..16384"
		return 1
	fi
	if [[ ! "$bindings" =~ ^[1-9][0-9]*$ ]]; then
		_deploy_hp_err "hugepages sizing: invalid binding count '${bindings}' (must be a positive base-10 integer)"
		return 1
	fi
	case "$driver" in
	generic|mlx5_core)
		reserved=$(( ring / 2 ))
		;;
	virtio_net)
		reserved=$ring
		;;
	*)
		_deploy_hp_err "hugepages sizing: unsupported driver '${driver}' (expected generic, mlx5_core, or virtio_net)"
		return 1
		;;
	esac
	(( reserved < 256 )) && reserved=256
	(( reserved > 8192 )) && reserved=8192
	max_reserved=$(( 2 * ring - 1 ))
	(( reserved > max_reserved )) && reserved=$max_reserved
	(( reserved < 1 )) && reserved=1
	frames=$(( reserved + 2 * ring ))
	per_binding=$(( (frames + 511) / 512 ))
	printf '%d\n' $(( per_binding * bindings ))
}

# deploy_hugepages_from_conf <conf_path> [iface_count] [driver]
# Derive the required 2 MiB hugepage count from a cluster config's dataplane
# stanza (ring-entries, default 1024; workers, default 6; queues capped at 16
# per binding candidate per etc/sysctl.d/99-xpf-hugepages.conf). Strips # and
# /* ... */ comments before parsing. Fails closed on missing files or invalid
# numeric values.
deploy_hugepages_from_conf() {
	local conf="${1:-}" ifaces="${2:-$DEPLOY_HUGEPAGES_DEFAULT_IFACES}" driver="${3:-generic}"
	local parsed ring workers queues bindings
	if [[ -z "$conf" || ! -f "$conf" || ! -r "$conf" ]]; then
		_deploy_hp_err "hugepages sizing: config file not found or unreadable: '${conf}'"
		return 1
	fi
	if [[ ! "$ifaces" =~ ^[1-9][0-9]*$ ]]; then
		_deploy_hp_err "hugepages sizing: invalid interface count '${ifaces}' (must be a positive base-10 integer)"
		return 1
	fi
	if ! parsed=$(python3 -I - "$conf" <<'PY'
import re, sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
out = []
i = 0
n = len(text)
in_quote = False
while i < n:
    ch = text[i]
    if in_quote:
        out.append(ch)
        if ch == "\\" and i + 1 < n:
            out.append(text[i + 1])
            i += 2
            continue
        if ch == '"':
            in_quote = False
        i += 1
        continue
    if ch == '"':
        in_quote = True
        out.append(ch)
        i += 1
    elif ch == "/" and i + 1 < n and text[i + 1] == "*":
        end = text.find("*/", i + 2)
        if end == -1:
            break
        out.append("\n" * text[i:end + 2].count("\n"))
        i = end + 2
    elif ch == "#":
        nl = text.find("\n", i)
        if nl == -1:
            break
        out.append("\n")
        i = nl + 1
    else:
        out.append(ch)
        i += 1

cleaned = "".join(out)
ring = None
workers = None
for m in re.finditer(r"(?:^|[;{\n])\s*(?:set\s+system\s+dataplane\s+)?(ring-entries|workers)\s+([^;}\s]+)", cleaned):
    key, val = m.group(1), m.group(2)
    if key == "ring-entries":
        ring = val
    elif key == "workers":
        workers = val

if ring is None:
    ring = "1024"
if workers is None:
    workers = "6"
if not re.fullmatch(r"[1-9][0-9]*", ring):
    print(f"invalid ring-entries value in {sys.argv[1]}: {ring!r}", file=sys.stderr)
    sys.exit(1)
if not re.fullmatch(r"[1-9][0-9]*", workers):
    print(f"invalid workers value in {sys.argv[1]}: {workers!r}", file=sys.stderr)
    sys.exit(1)
print(f"{ring} {workers}")
PY
	); then
		return 1
	fi
	read -r ring workers <<<"$parsed"
	queues=$workers
	(( queues > 16 )) && queues=16
	bindings=$(( ifaces * queues ))
	deploy_hugepages_for_ring "$ring" "$bindings" "$driver"
}

# deploy_hugepages_target [conf_path]
# Resolve the target 2 MiB hugepage count for a lab cluster:
#   1. Explicit XPF_CLUSTER_HUGEPAGES env override (validated strictly positive
#      base-10 integer; zero/invalid fails closed).
#   2. Derived from [conf_path] (or $CLUSTER_CONF if readable).
#   3. Explicit legacy local cluster (BPFRX_CLUSTER_ENV set and empty): derive
#      from docs/ha-cluster.conf (default ring-entries 1024 -> 90 pages).
#   4. Fallback reference ring-entries 16384 x 18 bindings = 1440 pages.
deploy_hugepages_target() {
	local conf="${1:-}"
	if [[ -n "${XPF_CLUSTER_HUGEPAGES:-}" ]]; then
		if [[ ! "$XPF_CLUSTER_HUGEPAGES" =~ ^[1-9][0-9]*$ ]]; then
			_deploy_hp_err "XPF_CLUSTER_HUGEPAGES must be a strictly positive base-10 integer, got '${XPF_CLUSTER_HUGEPAGES}'"
			return 1
		fi
		printf '%s\n' "$XPF_CLUSTER_HUGEPAGES"
		return 0
	fi
	if [[ -n "$conf" ]]; then
		deploy_hugepages_from_conf "$conf"
		return $?
	fi
	if [[ -n "${CLUSTER_CONF:-}" && -f "$CLUSTER_CONF" ]]; then
		deploy_hugepages_from_conf "$CLUSTER_CONF"
		return $?
	fi
	if [[ -v BPFRX_CLUSTER_ENV && -z "$BPFRX_CLUSTER_ENV" ]]; then
		local root legacy_conf
		root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
		legacy_conf="${root}/docs/ha-cluster.conf"
		if [[ -f "$legacy_conf" ]]; then
			deploy_hugepages_from_conf "$legacy_conf"
			return $?
		fi
	fi
	deploy_hugepages_for_ring "$DEPLOY_HUGEPAGES_DEFAULT_RING" "$DEPLOY_HUGEPAGES_DEFAULT_BINDINGS"
}

# deploy_parse_hugepage_bindings (stdin -> "<sum_backed> <sum_total> <all_ok> <detail_csv>")
# Parse every `Hugepage-backed bindings: N/M` line from `show chassis cluster
# data-plane statistics` (single-node or multi-node output). Fails closed (rc 1)
# if no line matches, if any line is malformed, or if N > M. Sets all_ok=1 ONLY
# when EVERY matched line has M > 0 and N == M (so a multi-node 18/18 + 0/0 or
# 18/18 + 12/18 output never masks a failing section).
deploy_parse_hugepage_bindings() {
	python3 -I -c '
import re, sys

text = sys.stdin.read()
found = []
for raw in text.splitlines():
    if "Hugepage-backed bindings:" not in raw:
        continue
    m = re.match(r"^\s*Hugepage-backed bindings:\s*(\d+)/(\d+)\s*$", raw)
    if not m:
        sys.exit(1)
    backed = int(m.group(1))
    total = int(m.group(2))
    if backed > total:
        sys.exit(1)
    found.append((backed, total))

if not found:
    sys.exit(1)

sum_backed = sum(b for b, _ in found)
sum_total = sum(t for _, t in found)
all_ok = 1 if all(t > 0 and b == t for b, t in found) else 0
detail = ",".join(f"{b}/{t}" for b, t in found)
print(f"{sum_backed} {sum_total} {all_ok} {detail}")
'
}

# deploy_parse_meminfo_hugepages_total (stdin -> "<N>")
# Parse `HugePages_Total:` from /proc/meminfo. Fails closed (rc 1) if missing
# or non-numeric.
deploy_parse_meminfo_hugepages_total() {
	python3 -I -c '
import re, sys

val = None
for raw in sys.stdin.read().splitlines():
    if raw.startswith("HugePages_Total:"):
        m = re.match(r"^HugePages_Total:\s*(\d+)\s*$", raw)
        if not m:
            sys.exit(1)
        val = int(m.group(1))
if val is None:
    sys.exit(1)
print(val)
'
}

# deploy_parse_meminfo_mem_total_kb (stdin -> "<KiB>")
# Parse `MemTotal: <N> kB` from /proc/meminfo. Fails closed (rc 1) if missing
# or non-numeric.
deploy_parse_meminfo_mem_total_kb() {
	python3 -I -c '
import re, sys

val = None
for raw in sys.stdin.read().splitlines():
    if raw.startswith("MemTotal:"):
        m = re.match(r"^MemTotal:\s*(\d+)\s*kB\s*$", raw)
        if not m:
            sys.exit(1)
        val = int(m.group(1))
if val is None:
    sys.exit(1)
print(val)
'
}

# deploy_parse_sysctl_hugepages_conf (stdin -> "<N>")
# Parse /etc/sysctl.d/99-xpf-hugepages.conf using systemd-sysctl key/order
# semantics: last assignment wins, bare `-vm.nr_hugepages` suppresses earlier
# lines, `vm.nr_hugepages_mempolicy` is refused, and the effective value must be
# a strictly positive base-10 integer. UTF-8 inside `#`/`;` comment lines is
# permitted; active non-comment lines must remain ASCII. Fails closed (rc 1).
deploy_parse_sysctl_hugepages_conf() {
	python3 -I -c '
import re, sys

raw = sys.stdin.read()

def normalize_key(key):
    if key.startswith("-"):
        key = key[1:]
    sep_ch = ""
    for ch in key:
        if ch in "./":
            sep_ch = ch
            break
    if sep_ch == ".":
        key = key.translate(str.maketrans("./", "/."))
    parts = []
    for comp in key.split("/"):
        if comp in ("", "."):
            continue
        parts.append(comp)
    return "/".join(parts)

effective = None
for line in re.split(r"\r\n|\r|\n", raw):
    s = line.strip(" \t")
    if not s or s[0] in "#;":
        continue
    if any((ord(c) < 0x20 and c != "\t") or ord(c) >= 0x7F for c in s):
        sys.exit(1)
    if "=" in s:
        k_raw, v_raw = s.split("=", 1)
        k = normalize_key(k_raw.strip(" \t"))
        v = v_raw.strip(" \t")
        if k == "vm/nr_hugepages_mempolicy":
            sys.exit(1)
        if k == "vm/nr_hugepages":
            effective = v
    else:
        if s.startswith("-"):
            tok = re.split(r"[ \t#;]", s, 1)[0]
            k = normalize_key(tok)
            if k == "vm/nr_hugepages":
                effective = None
            elif k == "vm/nr_hugepages_mempolicy":
                sys.exit(1)

if effective is None or not re.fullmatch(r"[1-9][0-9]*", effective):
    sys.exit(1)
print(effective)
'
}

# _deploy_hugepages_conflicting_files <rinst>
# Echo any systemd-sysctl file OTHER than /etc/sysctl.d/99-xpf-hugepages.conf
# across /etc/sysctl.conf, /etc/sysctl.d/*.conf, /run/sysctl.d/*.conf,
# /usr/local/lib/sysctl.d/*.conf, and /usr/lib/sysctl.d/*.conf that exists as
# 90-xpf-hugepages.conf or touches vm.nr_hugepages / vm.nr_hugepages_mempolicy
# (under systemd-sysctl normalization, incl. repeated slashes and bare
# `-vm.nr_hugepages [# comment]` suppressors). Returns 0 on successful scan
# (empty stdout = no conflicts), 1 if the remote scan failed.
_deploy_hugepages_conflicting_files() {
	local rinst="$1" root="${DEPLOY_HUGEPAGES_SYSCTL_ROOT:-}"
	incus exec -n "$rinst" -- bash -c '
		set -u
		root="${1:-}"
		shopt -s nullglob
		check_file() {
			local f="$1"
			[ -r "$f" ] || return 0
			awk '"'"'
			function norm(k,    i, ch, sep, out, n, parts, j) {
				if (substr(k, 1, 1) == "-") k = substr(k, 2)
				sep = ""
				for (i = 1; i <= length(k); i++) {
					ch = substr(k, i, 1)
					if (ch == "." || ch == "/") { sep = ch; break }
				}
				if (sep == ".") {
					out = ""
					for (i = 1; i <= length(k); i++) {
						ch = substr(k, i, 1)
						if (ch == ".") out = out "/"
						else if (ch == "/") out = out "."
						else out = out ch
					}
					k = out
				}
				n = split(k, parts, "/")
				out = ""
				for (j = 1; j <= n; j++) {
					if (parts[j] == "" || parts[j] == ".") continue
					out = (out == "" ? parts[j] : out "/" parts[j])
				}
				return out
			}
			{
				gsub(/\r/, "")
				line = $0
				sub(/^[ \t]+/, "", line)
				if (line == "" || line ~ /^[#;]/) next
				if (index(line, "=") > 0) {
					key = substr(line, 1, index(line, "=") - 1)
					sub(/[ \t]+$/, "", key)
				} else if (substr(line, 1, 1) == "-") {
					key = line
					sub(/[ \t#;].*$/, "", key)
				} else {
					next
				}
				nk = norm(key)
				if (nk == "vm/nr_hugepages" || nk == "vm/nr_hugepages_mempolicy") {
					found = 1
					exit 0
				}
			}
			END { exit(found ? 0 : 1) }
			'"'"' "$f"
		}
		if [ -f "${root}/etc/sysctl.conf" ] && check_file "${root}/etc/sysctl.conf"; then
			printf "%s\n" "${root}/etc/sysctl.conf"
		fi
		for d in "${root}/etc/sysctl.d" "${root}/run/sysctl.d" "${root}/usr/local/lib/sysctl.d" "${root}/usr/lib/sysctl.d"; do
			[ -d "$d" ] || continue
			for f in "$d"/*.conf; do
				base=$(basename "$f")
				if [ "$d" = "${root}/etc/sysctl.d" ] && [ "$base" = "99-xpf-hugepages.conf" ]; then
					continue
				fi
				if [ "$d" = "${root}/etc/sysctl.d" ] && [ "$base" = "90-xpf-hugepages.conf" ]; then
					printf "%s\n" "$f"
					continue
				fi
				if check_file "$f"; then
					printf "%s\n" "$f"
				fi
			done
		done
	' _ "$root"
}

# deploy_check_hugepage_memtotal <rinst> <pages>
# Guard against reserving hugepages that would leave < 2 GiB (2097152 KiB) of
# non-hugepage RAM on <rinst> (#18789). Fails closed (rc 1) before mutating
# /etc/sysctl.d or stopping xpfd if /proc/meminfo MemTotal is unreadable or
# insufficient.
deploy_check_hugepage_memtotal() {
	local rinst="${1:-}" pages="${2:-}" meminfo mem_total_kb pool_kb remaining_kb
	if [[ -z "$rinst" || ! "$pages" =~ ^[1-9][0-9]*$ ]]; then
		_deploy_hp_err "deploy_check_hugepage_memtotal: valid instance and positive page count required"
		return 1
	fi
	meminfo=$(incus exec -n "$rinst" -- cat /proc/meminfo 2>/dev/null) \
		|| { _deploy_hp_err "failed to read /proc/meminfo on $rinst before hugepage provisioning"; return 1; }
	mem_total_kb=$(printf '%s\n' "$meminfo" | deploy_parse_meminfo_mem_total_kb) \
		|| { _deploy_hp_err "could not parse MemTotal from /proc/meminfo on $rinst before hugepage provisioning"; return 1; }
	pool_kb=$(( pages * 2048 ))
	remaining_kb=$(( mem_total_kb - pool_kb ))
	if (( remaining_kb < DEPLOY_HUGEPAGES_MIN_REMAINING_KB )); then
		_deploy_hp_err "refusing to reserve ${pages} x 2 MiB hugepages ($(( pool_kb / 1024 )) MiB) on $rinst: MemTotal=$(( mem_total_kb / 1024 )) MiB would leave $(( remaining_kb / 1024 )) MiB (< $(( DEPLOY_HUGEPAGES_MIN_REMAINING_KB / 1024 )) MiB minimum non-hugepage RAM floor, #18789); raise VM memory first or pass --persist-only for pre-boot staging"
		return 1
	fi
	return 0
}

# deploy_provision_hugepages [--persist-only] <rinst> [pages]
# Idempotently provision the persistent + live 2 MiB hugepage pool on <rinst>
# (#18789):
#   0. Unless --persist-only: verify MemTotal leaves >= 2 GiB non-hugepage RAM
#      BEFORE mutating /etc/sysctl.d/99-xpf-hugepages.conf.
#   1. Remove stale conflicting /etc/sysctl.d/90-xpf-hugepages.conf if present.
#   2. Fail closed if any OTHER systemd-sysctl file touches vm.nr_hugepages.
#   3. Atomically write /etc/sysctl.d/99-xpf-hugepages.conf (vm.nr_hugepages = N)
#      with EXIT tmp-file cleanup.
#   4. If --persist-only, stop here (used during fresh-VM creation before VM RAM
#      is sized up and before xpfd is installed).
#   5. Apply live via `sysctl -w vm.nr_hugepages=N` and check /proc/meminfo
#      HugePages_Total.
#   6. If HugePages_Total < N, run sync + drop_caches + compact_memory and retry
#      `sysctl -w vm.nr_hugepages=N`.
#   7. Fail closed with an actionable diagnostic if HugePages_Total is still < N
#      (e.g. xpfd/xpf-userspace-dp already holds UMEM in fragmented 4 KiB pages).
deploy_provision_hugepages() {
	local persist_only=0
	if [[ "${1:-}" == "--persist-only" ]]; then
		persist_only=1
		shift
	fi
	local rinst="${1:-}" pages="${2:-}"
	local conflicts meminfo total
	if [[ -z "$rinst" ]]; then
		_deploy_hp_err "deploy_provision_hugepages: instance name required"
		return 1
	fi
	if [[ -z "$pages" ]]; then
		pages=$(deploy_hugepages_target "${CLUSTER_CONF:-}") || return 1
	elif [[ ! "$pages" =~ ^[1-9][0-9]*$ ]]; then
		_deploy_hp_err "deploy_provision_hugepages: pages must be a strictly positive base-10 integer, got '${pages}'"
		return 1
	fi

	# 0. Guard MemTotal BEFORE mutating /etc/sysctl.d on live provisioning.
	if (( ! persist_only )); then
		deploy_check_hugepage_memtotal "$rinst" "$pages" || return 1
	fi

	# 1. Remove known stale conflicting file (e.g. loss fw0's 90-xpf-hugepages.conf, #18789).
	if incus exec -n "$rinst" -- bash -c "[ -e '$DEPLOY_HUGEPAGES_STALE_CONF' ] || [ -L '$DEPLOY_HUGEPAGES_STALE_CONF' ]" 2>/dev/null; then
		_deploy_hp_warn "Removing stale conflicting $DEPLOY_HUGEPAGES_STALE_CONF on $rinst (#18789)."
		incus exec -n "$rinst" -- rm -f "$DEPLOY_HUGEPAGES_STALE_CONF" \
			|| { _deploy_hp_err "failed to remove stale $DEPLOY_HUGEPAGES_STALE_CONF on $rinst"; return 1; }
	fi

	# 2. Refuse unknown conflicting sysctl files across all systemd-sysctl search paths.
	if ! conflicts=$(_deploy_hugepages_conflicting_files "$rinst"); then
		_deploy_hp_err "failed to scan sysctl.d search paths for conflicting hugepage files on $rinst"
		return 1
	fi
	if [[ -n "$conflicts" ]]; then
		_deploy_hp_err "conflicting hugepage sysctl file(s) on $rinst (remove or reconcile before provisioning $DEPLOY_HUGEPAGES_CONF): ${conflicts//$'\n'/, }"
		return 1
	fi

	# 3. Persist /etc/sysctl.d/99-xpf-hugepages.conf atomically with EXIT tmp cleanup.
	_deploy_hp_info "Persisting $DEPLOY_HUGEPAGES_CONF (vm.nr_hugepages = ${pages}) on $rinst..."
	incus exec -n "$rinst" -- bash -c "set -euo pipefail
		mkdir -p /etc/sysctl.d
		tmp=\"${DEPLOY_HUGEPAGES_CONF}.tmp.\$\$\"
		trap 'rm -f \"\$tmp\"' EXIT
		cat >\"\$tmp\" <<'EOF'
# Managed by test/incus/deploy-lib.sh (#18789): lab 2 MiB hugepage pool.
vm.nr_hugepages = ${pages}
EOF
		chmod 0644 \"\$tmp\"
		mv -f \"\$tmp\" '${DEPLOY_HUGEPAGES_CONF}'" \
		|| { _deploy_hp_err "failed to write $DEPLOY_HUGEPAGES_CONF on $rinst"; return 1; }

	# 4. Pre-boot / fresh-VM persist-only mode skips live kernel reservation.
	if (( persist_only )); then
		_deploy_hp_info "Persisted $DEPLOY_HUGEPAGES_CONF (vm.nr_hugepages = ${pages}) on $rinst (--persist-only; live sysctl -w deferred)."
		return 0
	fi

	# 5. Apply live and verify /proc/meminfo HugePages_Total.
	incus exec -n "$rinst" -- sysctl -w "vm.nr_hugepages=${pages}" >/dev/null \
		|| { _deploy_hp_err "sysctl -w vm.nr_hugepages=${pages} failed on $rinst"; return 1; }
	meminfo=$(incus exec -n "$rinst" -- cat /proc/meminfo 2>/dev/null) \
		|| { _deploy_hp_err "failed to read /proc/meminfo on $rinst after sysctl -w"; return 1; }
	total=$(printf '%s\n' "$meminfo" | deploy_parse_meminfo_hugepages_total) \
		|| { _deploy_hp_err "could not parse HugePages_Total from /proc/meminfo on $rinst"; return 1; }

	# 6. If short, drop caches + compact memory and retry once.
	if (( total < pages )); then
		_deploy_hp_warn "HugePages_Total on $rinst is ${total}/${pages} after initial sysctl -w; running sync + drop_caches + compact_memory and retrying (#18789)..."
		incus exec -n "$rinst" -- bash -c "set -euo pipefail
			sync
			echo 3 > /proc/sys/vm/drop_caches
			echo 1 > /proc/sys/vm/compact_memory
			sysctl -w 'vm.nr_hugepages=${pages}' >/dev/null" \
			|| { _deploy_hp_err "compaction + sysctl retry failed on $rinst"; return 1; }
		meminfo=$(incus exec -n "$rinst" -- cat /proc/meminfo 2>/dev/null) \
			|| { _deploy_hp_err "failed to re-read /proc/meminfo on $rinst after compaction retry"; return 1; }
		total=$(printf '%s\n' "$meminfo" | deploy_parse_meminfo_hugepages_total) \
			|| { _deploy_hp_err "could not parse HugePages_Total from /proc/meminfo on $rinst after compaction retry"; return 1; }
	fi

	# 7. Fail closed if still short.
	if (( total < pages )); then
		_deploy_hp_err "hugepage pool short on $rinst after drop_caches + compact_memory retry: HugePages_Total=${total}, required=${pages} ($DEPLOY_HUGEPAGES_CONF persisted). If xpfd/xpf-userspace-dp already holds UMEM in 4 KiB pages, stop xpfd (systemctl stop xpfd), compact + retry sysctl -w vm.nr_hugepages=${pages}, then start xpfd (or run 'make cluster-hugepages' / reboot so systemd-sysctl reserves at boot)."
		return 1
	fi

	_deploy_hp_info "Provisioned 2 MiB hugepages on $rinst: HugePages_Total=${total} (required ${pages}, persisted in $DEPLOY_HUGEPAGES_CONF)."
	return 0
}

# deploy_check_hugepage_backing [--expected <N>] <node> [<node>...]
# Read-only gate/deploy preflight assertion (#18789). Fails closed (rc 1, VOID
# diagnostics + a structured `ABORT_CAUSE=hugepages: ... (#18789)` line to
# stderr for harness-result.sh ledger attribution) unless EVERY node satisfies:
#   - `cli -c "show chassis cluster data-plane statistics"` reports
#     `Hugepage-backed bindings: N/M` with M > 0 and N == M (on every section);
#   - `/proc/meminfo` reports `HugePages_Total >= expected`;
#   - `/etc/sysctl.d/99-xpf-hugepages.conf` exists and parses to >= expected;
#   - no stale `/etc/sysctl.d/90-xpf-hugepages.conf` or other conflicting
#     systemd-sysctl hugepage file exists.
deploy_check_hugepage_backing() {
	local expected=""
	if [[ "${1:-}" == "--expected" ]]; then
		expected="${2:-}"
		shift 2 || { _deploy_hp_err "deploy_check_hugepage_backing: --expected requires a value"; return 1; }
		if [[ ! "$expected" =~ ^[1-9][0-9]*$ ]]; then
			_deploy_hp_err "deploy_check_hugepage_backing: --expected must be a strictly positive base-10 integer, got '${expected}'"
			return 1
		fi
	fi
	if (( $# == 0 )); then
		_deploy_hp_err "deploy_check_hugepage_backing: at least one node instance is required"
		return 1
	fi
	if [[ -z "$expected" ]]; then
		expected=$(deploy_hugepages_target "${CLUSTER_CONF:-}") || return 1
	fi

	local node stats_out parsed backed total all_ok detail
	local meminfo mem_total conf_text conf_val conflicts
	local node_reasons abort_nodes=() failed=0
	for node in "$@"; do
		node_reasons=()
		detail="unreadable"
		mem_total="unreadable"
		conf_val="missing"

		if stats_out=$(incus exec -n "$node" -- cli -c "show chassis cluster data-plane statistics" 2>/dev/null); then
			if parsed=$(printf '%s\n' "$stats_out" | deploy_parse_hugepage_bindings); then
				read -r backed total all_ok detail <<<"$parsed"
				if (( all_ok != 1 || total == 0 || backed < total )); then
					node_reasons+=("Hugepage-backed bindings=${detail} (require N/N with N>0)")
				fi
			else
				detail="unparseable"
				node_reasons+=("Hugepage-backed bindings line missing or unparseable")
			fi
		else
			node_reasons+=("could not read 'show chassis cluster data-plane statistics'")
		fi

		if meminfo=$(incus exec -n "$node" -- cat /proc/meminfo 2>/dev/null); then
			if mem_total=$(printf '%s\n' "$meminfo" | deploy_parse_meminfo_hugepages_total); then
				if (( mem_total < expected )); then
					node_reasons+=("HugePages_Total=${mem_total} < required ${expected}")
				fi
			else
				mem_total="unparseable"
				node_reasons+=("HugePages_Total unparseable in /proc/meminfo")
			fi
		else
			node_reasons+=("could not read /proc/meminfo")
		fi

		if conf_text=$(incus exec -n "$node" -- cat "$DEPLOY_HUGEPAGES_CONF" 2>/dev/null); then
			if conf_val=$(printf '%s\n' "$conf_text" | deploy_parse_sysctl_hugepages_conf); then
				if (( conf_val < expected )); then
					node_reasons+=("${DEPLOY_HUGEPAGES_CONF}=${conf_val} < required ${expected}")
				fi
			else
				conf_val="invalid"
				node_reasons+=("${DEPLOY_HUGEPAGES_CONF} has no valid effective vm.nr_hugepages")
			fi
		else
			node_reasons+=("${DEPLOY_HUGEPAGES_CONF} missing or unreadable")
		fi

		if conflicts=$(_deploy_hugepages_conflicting_files "$node" 2>/dev/null); then
			if [[ -n "$conflicts" ]]; then
				node_reasons+=("conflicting sysctl file(s): ${conflicts//$'\n'/, }")
			fi
		else
			node_reasons+=("could not scan sysctl.d search paths for conflicting hugepage files")
		fi

		if (( ${#node_reasons[@]} > 0 )); then
			failed=1
			local joined="" r conflict_tag=""
			for r in "${node_reasons[@]}"; do
				joined+="${joined:+; }${r}"
			done
			[[ -n "$conflicts" ]] && conflict_tag=",conflicts=${conflicts//$'\n'/,}"
			abort_nodes+=("${node}(bindings=${detail},total=${mem_total}/${expected},conf=${conf_val}${conflict_tag})")
			printf 'VOID: hugepage backing preflight failed on %s (Hugepage-backed bindings: %s, HugePages_Total=%s, %s=%s, required>=%s): %s — provision with `make cluster-hugepages` (or `./test/incus/cluster-setup.sh hugepages all`) inside a cluster lock cell (#18789)\n' \
				"$node" "$detail" "$mem_total" "$DEPLOY_HUGEPAGES_CONF" "$conf_val" "$expected" "$joined" >&2
		else
			_deploy_hp_info "Hugepage backing verified on ${node}: Hugepage-backed bindings=${detail}, HugePages_Total=${mem_total}, ${DEPLOY_HUGEPAGES_CONF}=${conf_val} (required>=${expected})."
		fi
	done

	if (( failed != 0 )); then
		printf 'ABORT_CAUSE=hugepages: %s (#18789)\n' "${abort_nodes[*]}" >&2
		return 1
	fi
	return 0
}

# deploy_provision_cluster_hugepages <0|1|all> <pages> <r0> [r1]
# Idempotent rolling hugepage provisioning for live/stopped cluster VMs (#18789).
# Because xpf-userspace-dp allocates MAP_HUGETLB UMEM only at bind/startup time
# and holds 4 KiB anon UMEM while active, an active node whose backing/pool/conf
# does not already satisfy deploy_check_hugepage_backing is pre-checked for
# MemTotal, stopped (secondary first on `all`), provisioned while UMEM is freed,
# restarted, and polled until Hugepage-backed bindings reports N/N. Already-
# healthy active nodes are untouched (0 restarts); stopped VMs are provisioned
# without starting xpfd. Restores node0 primary if `all` restarted any node.
deploy_provision_cluster_hugepages() {
	local target="${1:-}" pages="${2:-}" r0="${3:-}" r1="${4:-}"
	local secondary nodes=() active_nodes=() rinst restarted=0 try ready
	case "$target" in
	0)   [[ -n "$r0" ]] || { _deploy_hp_err "deploy_provision_cluster_hugepages: node0 instance required"; return 1; }; nodes=("$r0") ;;
	1)   [[ -n "$r1" ]] || { _deploy_hp_err "deploy_provision_cluster_hugepages: node1 instance required"; return 1; }; nodes=("$r1") ;;
	all)
		[[ -n "$r0" && -n "$r1" ]] || { _deploy_hp_err "deploy_provision_cluster_hugepages: both node instances required"; return 1; }
		secondary=$(incus exec -n "$r0" -- cli -c "show chassis cluster status" 2>/dev/null \
			| deploy_rolling_secondary_node || true)
		if [[ "$secondary" == "0" ]]; then
			nodes=("$r0" "$r1")
		else
			nodes=("$r1" "$r0")
		fi
		;;
	*)
		_deploy_hp_err "deploy_provision_cluster_hugepages: invalid target '${target}' (expected 0|1|all)"
		return 1
		;;
	esac
	if [[ ! "$pages" =~ ^[1-9][0-9]*$ ]]; then
		_deploy_hp_err "deploy_provision_cluster_hugepages: pages must be a strictly positive base-10 integer, got '${pages}'"
		return 1
	fi

	for rinst in "${nodes[@]}"; do
		if incus exec -n "$rinst" -- systemctl is-active --quiet xpfd 2>/dev/null; then
			active_nodes+=("$rinst")
			if deploy_check_hugepage_backing --expected "$pages" "$rinst" >/dev/null 2>&1; then
				_deploy_hp_info "Hugepage backing already satisfied on active node $rinst (target>=${pages}); skipping xpfd restart."
				continue
			fi
			# Verify MemTotal BEFORE stopping xpfd so an undersized VM never ends up stopped.
			deploy_check_hugepage_memtotal "$rinst" "$pages" || return 1
			_deploy_hp_info "Rolling hugepage reconcile on $rinst: stopping xpfd to release 4 KiB UMEM before provisioning ${pages} x 2 MiB hugepages (#18789)..."
			incus exec -n "$rinst" -- systemctl stop xpfd \
				|| { _deploy_hp_err "failed to stop xpfd on $rinst during hugepage provisioning"; return 1; }
			if ! deploy_provision_hugepages "$rinst" "$pages"; then
				_deploy_hp_warn "hugepage provisioning failed on $rinst while xpfd was stopped; attempting to restart xpfd..."
				incus exec -n "$rinst" -- systemctl start xpfd >/dev/null 2>&1 || true
				return 1
			fi
			_deploy_hp_info "Starting xpfd on $rinst to re-bind UMEM onto the 2 MiB hugepage pool..."
			incus exec -n "$rinst" -- systemctl start xpfd \
				|| { _deploy_hp_err "failed to start xpfd on $rinst after hugepage provisioning"; return 1; }
			ready=0
			for (( try = 0; try < DEPLOY_HUGEPAGES_READY_TRIES; try++ )); do
				if deploy_check_hugepage_backing --expected "$pages" "$rinst" >/dev/null 2>&1; then
					ready=1
					break
				fi
				if (( try + 1 < DEPLOY_HUGEPAGES_READY_TRIES && DEPLOY_HUGEPAGES_READY_DELAY > 0 )); then
					sleep "$DEPLOY_HUGEPAGES_READY_DELAY"
				fi
			done
			if (( ! ready )); then
				deploy_check_hugepage_backing --expected "$pages" "$rinst" || true
				_deploy_hp_err "hugepage backing did not converge on $rinst after xpfd restart (${DEPLOY_HUGEPAGES_READY_TRIES} attempts)"
				return 1
			fi
			restarted=1
		else
			deploy_provision_hugepages "$rinst" "$pages" || return 1
		fi
	done

	if [[ "$target" == "all" && "$restarted" -eq 1 && "${#active_nodes[@]}" -eq 2 ]]; then
		deploy_reassert_primary_node0 "$r0" "$r1"
	fi
	if (( ${#active_nodes[@]} > 0 )); then
		deploy_check_hugepage_backing --expected "$pages" "${active_nodes[@]}" || return 1
	fi
	return 0
}

# ── SR-IOV WAN trunk VF host port VLAN preflight (#18582) ────────────
# On Incus 7.0.1 (the tcp and udp hosts; fixed upstream in 7.6.0 commit
# 473c98eb2cc9), an SR-IOV `wan-vf` device without `vlan=` leaves whatever
# host-side port VLAN a reassigned VF previously carried and restores
# `volatile.wan-vf.last_state.vf.vlan` on stop. Observed 2026-10-31 UTC: udp
# fw0's WAN VF came back on `mlx0 vf 0` with port VLAN 80, dropping tagged
# `reth0.50`/`.80` frames across every restart.
#
# cluster-setup.sh now attaches `wan-vf` with explicit `vlan=0` (accepted by
# Incus 7.0.1 via IsNetworkVLAN), and these helpers verify on the host PF
# (`ip link show dev <parent>`) that every SR-IOV WAN VF actually carries
# host port VLAN 0 (clean trunk). Non-SR-IOV / bridge-only setups no-op
# cleanly; any SR-IOV WAN VF with a non-zero host port VLAN or unreadable
# host PF state fails closed with `ABORT_CAUSE=sriov-vf-vlan: ... (#18582)`.

_deploy_sriov_info() {
	if declare -F info >/dev/null 2>&1; then
		info "$*"
	else
		printf '==> %s\n' "$*"
	fi
}

_deploy_sriov_warn() {
	if declare -F warn >/dev/null 2>&1; then
		warn "$*"
	else
		printf 'WARNING: %s\n' "$*" >&2
	fi
}

_deploy_sriov_err() {
	printf 'ERROR: %s\n' "$*" >&2
}

# _deploy_sriov_resolve_host <node> -> "<local|ssh> <remote_or_dash> <fallback_host_or_dash>"
# Resolve where the Incus host for <node> runs:
#   - `local:<name>` -> local
#   - bare `<name>` -> consult `incus remote get-default`; if non-empty and not
#     `local`, resolve that remote, otherwise local
#   - non-local `<remote>` -> consult `incus remote list -f csv` when available:
#     `unix://` remotes run locally; `https://<host>[:port]` provides a hostname
#     fallback if `~/.ssh/config` has no alias for `<remote>`.
_deploy_sriov_resolve_host() {
	local node="$1" remote="" fallback_host="" def_remote="" rlist="" rname="" rurl=""
	if [[ "$node" == *:* ]]; then
		remote="${node%%:*}"
	else
		def_remote=$(incus remote get-default 2>/dev/null | tr -d '[:space:]' || true)
		if [[ -n "$def_remote" && "$def_remote" != "local" ]]; then
			remote="$def_remote"
		fi
	fi
	if [[ -z "$remote" || "$remote" == "local" ]]; then
		printf 'local - -\n'
		return 0
	fi
	rlist=$(incus remote list -f csv 2>/dev/null || true)
	if [[ -n "$rlist" ]]; then
		while IFS=',' read -r rname rurl _; do
			rname="${rname% (current)}"
			[[ "$rname" == "$remote" ]] || continue
			if [[ "$rurl" == unix://* ]]; then
				printf 'local - -\n'
				return 0
			fi
			if [[ "$rurl" =~ ^https?://\[([^]]+)\](:[0-9]+)?(/.*)?$ ]]; then
				fallback_host="${BASH_REMATCH[1]}"
			elif [[ "$rurl" =~ ^https?://([^/:]+)(:[0-9]+)?(/.*)?$ ]]; then
				fallback_host="${BASH_REMATCH[1]}"
			fi
			break
		done <<<"$rlist"
	fi
	printf 'ssh %s %s\n' "$remote" "${fallback_host:--}"
}

# _deploy_sriov_read_host_link <local|ssh> <remote_or_dash> <parent> [fallback_host_or_dash]
# Read `ip link show dev <parent>` on the instance's Incus host (locally for
# local / unix:// remotes; over SSH with BatchMode, ConnectTimeout, and `--`
# otherwise, falling back to the remote URL hostname when alias lookup fails).
_deploy_sriov_read_host_link() {
	local host_mode="$1" remote="$2" parent="$3" fallback_host="${4:--}" out=""
	if [[ "$host_mode" == "local" || -z "$remote" || "$remote" == "-" ]]; then
		ip link show dev "$parent" 2>/dev/null
		return $?
	fi
	if out=$(ssh -n -o BatchMode=yes -o ConnectTimeout=10 -- "$remote" ip link show dev "$parent" 2>/dev/null) && [[ -n "$out" ]]; then
		printf '%s\n' "$out"
		return 0
	fi
	if [[ -n "$fallback_host" && "$fallback_host" != "-" && "$fallback_host" != "$remote" ]]; then
		if out=$(ssh -n -o BatchMode=yes -o ConnectTimeout=10 -- "$fallback_host" ip link show dev "$parent" 2>/dev/null) && [[ -n "$out" ]]; then
			printf '%s\n' "$out"
			return 0
		fi
	fi
	return 1
}

# deploy_parse_incus_wan_vf_config [device_name] (stdin -> "<present> <is_sriov> <parent> <vf_id> <mac> <cfg_vlan>")
# Parse `incus config show --expanded <rinst>` YAML without third-party deps.
# Empty fields are printed as `-`. Fails closed (rc 1) on empty or non-Incus
# YAML so a broken `incus config show` cannot masquerade as a non-SR-IOV VM.
deploy_parse_incus_wan_vf_config() {
	local dev_name="${1:-wan-vf}"
	python3 -I -c '
import re, sys

dev_name = sys.argv[1]
raw = sys.stdin.read()
if not raw.strip():
    sys.stderr.write("empty incus config output\n")
    sys.exit(1)

def is_block_scalar(v):
    return bool(re.match(r"^[|>](?:[+-]?[1-9]|[1-9]?[+-]?)(?:\s+#.*)?$", v.strip()))

def unquote(v):
    v = v.strip()
    if not v:
        return ""
    if v[0] in ("\x27", "\""):
        q = v[0]
        end = v.find(q, 1)
        if end != -1:
            return v[1:end]
        return v[1:]
    v = re.sub(r"\s+#.*$", "", v).strip()
    if v in ("null", "~", "{}"):
        return ""
    return v

seen_top = set()
config = {}
devices = {}
section = None
block_indent = None
config_indent = None
dev_name_indent = None
cur_dev = None
dev_prop_indent = None

for line in raw.splitlines():
    stripped = line.strip()
    if block_indent is not None:
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent > block_indent:
            continue
        block_indent = None

    if not stripped or stripped.startswith("#"):
        continue
    if line.startswith("\t"):
        sys.stderr.write("unexpected tab indentation in incus config YAML\n")
        sys.exit(1)

    indent = len(line) - len(line.lstrip(" "))
    if ":" not in stripped:
        continue
    k_raw, v_raw = stripped.split(":", 1)
    key = unquote(k_raw)

    if indent == 0:
        seen_top.add(key)
        section = key
        config_indent = None
        dev_name_indent = None
        cur_dev = None
        dev_prop_indent = None
        if is_block_scalar(v_raw):
            block_indent = 0
        continue

    if section == "config":
        if config_indent is None:
            config_indent = indent
        if indent != config_indent:
            continue
        if is_block_scalar(v_raw):
            block_indent = indent
            continue
        config[key] = unquote(v_raw)
    elif section == "devices":
        if dev_name_indent is None:
            dev_name_indent = indent
        if indent == dev_name_indent:
            cur_dev = key
            devices.setdefault(cur_dev, {})
            dev_prop_indent = None
            if is_block_scalar(v_raw):
                block_indent = indent
        elif cur_dev is not None and indent > dev_name_indent:
            if dev_prop_indent is None:
                dev_prop_indent = indent
            if indent != dev_prop_indent:
                continue
            if is_block_scalar(v_raw):
                block_indent = indent
                continue
            devices[cur_dev][key] = unquote(v_raw)

if "devices" not in seen_top:
    sys.stderr.write("incus config YAML missing top-level devices section\n")
    sys.exit(1)

dev = devices.get(dev_name)
present = 1 if dev is not None else 0
nictype = (dev or {}).get("nictype", "").lower()
dev_type = (dev or {}).get("type", "").lower()
is_sriov = 1 if (dev is not None and nictype == "sriov" and dev_type in ("nic", "")) else 0

parent = (dev or {}).get("parent", "")
vf_id_raw = config.get(f"volatile.{dev_name}.last_state.vf.id", "")
vf_id = str(int(vf_id_raw)) if re.fullmatch(r"[0-9]+", vf_id_raw) else ""

mac = ""
for mac_cand in ((dev or {}).get("hwaddr", ""), config.get(f"volatile.{dev_name}.hwaddr", "")):
    if re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", mac_cand) and mac_cand.lower() != "00:00:00:00:00:00":
        mac = mac_cand.lower()
        break

cfg_vlan = (dev or {}).get("vlan", "")

def tok(val):
    if not val or any(c.isspace() for c in val):
        return "-"
    return val

print(f"{present} {is_sriov} {tok(parent)} {tok(vf_id)} {tok(mac)} {tok(cfg_vlan)}")
' "$dev_name"
}

# deploy_parse_sriov_vf_vlan <vf_id_or_dash> <mac_or_dash> (stdin -> "<vf_id> <mac> <vlan>")
# Parse `ip link show dev <parent>` output, locate the VF matching <vf_id>
# and/or <mac>, and report its host-side port VLAN (`0` when absent or
# explicitly `vlan 0`; comma-separated non-zero IDs when tagged). Fails closed
# (rc 1) on empty output, missing/ambiguous VF, vf-id/MAC disagreement, or
# unparseable `vlan` token.
deploy_parse_sriov_vf_vlan() {
	local vf_id="${1:--}" mac="${2:--}"
	python3 -I -c '
import re, sys

want_id_raw = sys.argv[1]
want_mac_raw = sys.argv[2]

want_id = None
if want_id_raw != "-":
    if not re.fullmatch(r"[0-9]+", want_id_raw):
        sys.stderr.write(f"invalid VF id selector: {want_id_raw}\n")
        sys.exit(1)
    want_id = int(want_id_raw)

want_mac = None
if want_mac_raw != "-":
    if not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", want_mac_raw) or want_mac_raw.lower() == "00:00:00:00:00:00":
        sys.stderr.write(f"invalid MAC selector: {want_mac_raw}\n")
        sys.exit(1)
    want_mac = want_mac_raw.lower()

if want_id is None and want_mac is None:
    sys.stderr.write("at least one of VF id or MAC must be specified\n")
    sys.exit(1)

raw = sys.stdin.read()
if not raw.strip():
    sys.stderr.write("empty ip link show output\n")
    sys.exit(1)

vfs = []
for line in raw.splitlines():
    m = re.match(r"^\s*vf\s+(\d+)\b(.*)$", line)
    if not m:
        continue
    vid = int(m.group(1))
    rest = m.group(2)
    mac_m = re.search(
        r"\b(?:MAC|link/ether)\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b",
        rest,
        re.IGNORECASE,
    )
    vmac = mac_m.group(1).lower() if mac_m else ""
    vfs.append({"id": vid, "mac": vmac, "rest": rest})

if not vfs:
    sys.stderr.write("no SR-IOV VF entries found in ip link show output\n")
    sys.exit(1)

if want_id is not None:
    by_id = [v for v in vfs if v["id"] == want_id]
    if len(by_id) != 1:
        sys.stderr.write(f"vf {want_id} not uniquely found (matches={len(by_id)})\n")
        sys.exit(1)
    if want_mac is not None and by_id[0]["mac"] != want_mac:
        id_mac = by_id[0]["mac"] or "-"
        by_mac = [v for v in vfs if v["mac"] == want_mac]
        if by_mac:
            other_ids = ",".join(str(v["id"]) for v in by_mac)
            sys.stderr.write(
                f"selector conflict: vf {want_id} (mac={id_mac}) "
                f"disagrees with mac {want_mac} on vf {other_ids}\n"
            )
        else:
            sys.stderr.write(
                f"selector conflict: vf {want_id} (mac={id_mac}) "
                f"does not match expected mac {want_mac}\n"
            )
        sys.exit(1)
    matched = by_id[0]
else:
    by_mac = [v for v in vfs if v["mac"] == want_mac]
    if len(by_mac) != 1:
        sys.stderr.write(f"mac {want_mac} not uniquely found (matches={len(by_mac)})\n")
        sys.exit(1)
    matched = by_mac[0]

# Match standalone vlan <N> attributes on the matched VF only (e.g. vlan 80,
# vlan 80 qos 0, vlan 0), skipping vlan protocol 802.1Q/802.1ad while failing
# closed on any malformed, missing-value, or non-integer vlan token on this VF.
vlans = []
m_id = matched["id"]
for vm in re.finditer(r"(?:^|[,\s])vlan(?=$|[,\s])(?:[ \t]+([^\s,]+))?", matched["rest"], re.IGNORECASE):
    tok = vm.group(1)
    if tok is None:
        sys.stderr.write(f"unparseable trailing or empty vlan token on vf {m_id}\n")
        sys.exit(1)
    if tok.lower() == "protocol":
        continue
    if not re.fullmatch(r"[0-9]+", tok):
        sys.stderr.write(f"unparseable vlan value ({tok}) on vf {m_id}\n")
        sys.exit(1)
    vlans.append(int(tok))

nonzero = [v for v in vlans if v != 0]
vlan_out = ",".join(str(v) for v in nonzero) if nonzero else "0"
m_mac = matched["mac"] or "-"
print(f"{m_id} {m_mac} {vlan_out}")
' "$vf_id" "$mac"
}

# deploy_check_wan_vf_vlan_zero [--device <name>] [--parent <pf>] <node> [<node>...]
# Read-only host-side SR-IOV WAN VF vlan 0 preflight assertion (#18582).
# For each <node>:
#   - Inspects `incus config show --expanded <node>` for <device> (default `wan-vf`).
#   - Clean no-op (rc 0) when <device> is absent or not `nictype=sriov`
#     (non-SR-IOV / bridge-only setups).
#   - When <device> IS `nictype=sriov`, reads `ip link show dev <parent>` on
#     the node's Incus host and fails closed (rc 1 + VOID diagnostic +
#     `ABORT_CAUSE=sriov-vf-vlan: ... (#18582)` on stderr) if:
#       * `incus config show --expanded` or `ip link show` fails / is unreadable;
#       * the VF cannot be uniquely identified by VF index or MAC; or
#       * the VF carries a non-zero host port VLAN (`vlan <N>`, N != 0).
deploy_check_wan_vf_vlan_zero() {
	local dev="wan-vf" override_parent=""
	while (( $# > 0 )); do
		case "$1" in
		--device)
			dev="${2:-}"
			shift 2 || { _deploy_sriov_err "deploy_check_wan_vf_vlan_zero: --device requires a value"; return 1; }
			;;
		--parent)
			override_parent="${2:-}"
			shift 2 || { _deploy_sriov_err "deploy_check_wan_vf_vlan_zero: --parent requires a value"; return 1; }
			;;
		--)
			shift
			break
			;;
		-*)
			_deploy_sriov_err "deploy_check_wan_vf_vlan_zero: unknown option '$1'"
			return 1
			;;
		*)
			break
			;;
		esac
	done
	if [[ -z "$dev" || ! "$dev" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ ]]; then
		_deploy_sriov_err "deploy_check_wan_vf_vlan_zero: invalid device name '${dev}'"
		return 1
	fi
	if (( $# == 0 )); then
		_deploy_sriov_err "deploy_check_wan_vf_vlan_zero: at least one node instance is required"
		return 1
	fi

	local node cfg parsed present is_sriov dev_parent vf_id mac cfg_vlan
	local parent host_mode remote fallback_host host_label link_out vf_parsed vf_err matched_vf matched_mac observed_vlan
	local abort_nodes=() failed=0
	for node in "$@"; do
		if ! cfg=$(incus config show --expanded "$node" 2>/dev/null); then
			failed=1
			abort_nodes+=("${node}(config=unreadable)")
			printf 'VOID: SR-IOV WAN VF preflight failed on %s: could not read `incus config show --expanded %s` (#18582)\n' \
				"$node" "$node" >&2
			continue
		fi
		if ! parsed=$(printf '%s\n' "$cfg" | deploy_parse_incus_wan_vf_config "$dev" 2>/dev/null); then
			failed=1
			abort_nodes+=("${node}(config=unparseable)")
			printf 'VOID: SR-IOV WAN VF preflight failed on %s: could not parse `incus config show --expanded %s` YAML (#18582)\n' \
				"$node" "$node" >&2
			continue
		fi
		read -r present is_sriov dev_parent vf_id mac cfg_vlan <<<"$parsed"
		if [[ "$is_sriov" != "1" ]]; then
			_deploy_sriov_info "Skipping SR-IOV WAN VF vlan check on ${node}: device '${dev}' is not nictype=sriov (present=${present})."
			continue
		fi

		parent="$override_parent"
		if [[ -z "$parent" && "$dev_parent" != "-" ]]; then
			parent="$dev_parent"
		fi
		if [[ -z "$parent" ]]; then
			parent="${SRIOV_WAN_PARENT:-${SRIOV_PARENT:-}}"
		fi
		if [[ -z "$parent" || ! "$parent" =~ ^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$ ]]; then
			failed=1
			abort_nodes+=("${node}(parent=${parent:-missing})")
			printf 'VOID: SR-IOV WAN VF preflight failed on %s: device %s is nictype=sriov but host parent PF is missing or invalid (%s) (#18582)\n' \
				"$node" "$dev" "${parent:-unset}" >&2
			continue
		fi

		if [[ "$vf_id" == "-" && "$mac" == "-" ]]; then
			failed=1
			abort_nodes+=("${node}(parent=${parent},vf=unidentified)")
			printf 'VOID: SR-IOV WAN VF preflight failed on %s: device %s (parent=%s) has neither volatile.%s.last_state.vf.id nor hwaddr in expanded config — cannot identify host VF (#18582)\n' \
				"$node" "$dev" "$parent" "$dev" >&2
			continue
		fi

		read -r host_mode remote fallback_host <<<"$(_deploy_sriov_resolve_host "$node")"
		if [[ "$host_mode" == "local" ]]; then
			host_label="local"
		else
			if [[ ! "$remote" =~ ^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$ ]]; then
				failed=1
				abort_nodes+=("${node}(remote=invalid)")
				printf 'VOID: SR-IOV WAN VF preflight failed on %s: invalid Incus remote host (%s) (#18582)\n' \
					"$node" "$remote" >&2
				continue
			fi
			if [[ "$fallback_host" != "-" && ! "$fallback_host" =~ ^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$ ]]; then
				fallback_host="-"
			fi
			host_label="$remote"
		fi

		if ! link_out=$(_deploy_sriov_read_host_link "$host_mode" "$remote" "$parent" "$fallback_host") || [[ -z "$link_out" ]]; then
			failed=1
			abort_nodes+=("${node}(parent=${parent},ip_link=unreadable)")
			printf 'VOID: SR-IOV WAN VF preflight failed on %s: could not read `ip link show dev %s` on host %s (#18582)\n' \
				"$node" "$parent" "$host_label" >&2
			continue
		fi

		if ! vf_parsed=$(printf '%s\n' "$link_out" | deploy_parse_sriov_vf_vlan "$vf_id" "$mac" 2>&1); then
			vf_err="${vf_parsed//$'\n'/; }"
			failed=1
			abort_nodes+=("${node}(parent=${parent},vf=${vf_id},mac=${mac},parse=failed)")
			printf 'VOID: SR-IOV WAN VF preflight failed on %s (%s on host %s, vf_id=%s, mac=%s): %s (#18582)\n' \
				"$node" "$parent" "$host_label" "$vf_id" "$mac" "$vf_err" >&2
			continue
		fi
		read -r matched_vf matched_mac observed_vlan <<<"$vf_parsed"

		if [[ "$observed_vlan" != "0" ]]; then
			failed=1
			abort_nodes+=("${node}(parent=${parent},vf=${matched_vf},vlan=${observed_vlan})")
			printf 'VOID: SR-IOV WAN VF on %s (%s vf %s, mac=%s, host=%s) carries stale non-zero host port VLAN %s (config vlan=%s; want 0/clean trunk) — fix durably with `incus config device set %s %s vlan=0` + VM restart (emergency clear: `sudo ip link set %s vf %s vlan 0` + `incus config set %s volatile.%s.last_state.vf.vlan=0`) (#18582)\n' \
				"$node" "$parent" "$matched_vf" "$matched_mac" "$host_label" "$observed_vlan" "$cfg_vlan" \
				"$node" "$dev" "$parent" "$matched_vf" "$node" "$dev" >&2
			continue
		fi

		if [[ "$cfg_vlan" != "0" ]]; then
			_deploy_sriov_warn "SR-IOV WAN VF on ${node} (${parent} vf ${matched_vf}) is currently vlan 0, but device '${dev}' omits vlan=0 (config vlan=${cfg_vlan}); on Incus 7.0.1 a future restart can reintroduce a stale port VLAN — run \`incus config device set ${node} ${dev} vlan=0\` (#18582)."
		fi
		_deploy_sriov_info "SR-IOV WAN VF verified on ${node}: ${parent} vf ${matched_vf} (mac=${matched_mac}, host=${host_label}) has host port vlan 0 (clean trunk; config vlan=${cfg_vlan})."
	done

	if (( failed != 0 )); then
		printf 'ABORT_CAUSE=sriov-vf-vlan: %s (#18582)\n' "${abort_nodes[*]}" >&2
		return 1
	fi
	return 0
}

# ── Control-link 5-way key-ID parity preflight (#18991, plan §6.1 step 1) ──
#
# Plan §6.1 step 1 requires all five control-link PSK key IDs to match before a
# canonical reset or measured gate:
#   1. Host key file ($CLUSTER_AUTH_KEY_FILE)
#   2. node0 disk config (/etc/xpf/xpf.conf)
#   3. node1 disk config (/etc/xpf/xpf.conf)
#   4. node0 active config DB (/etc/xpf/.configdb/active.json)
#   5. node1 active config DB (/etc/xpf/.configdb/active.json)
#
# Key-ID derivation matches pkg/cluster/control_key_rotation.go byte-for-byte:
#   hex(HMAC-SHA256(key, "xpf cluster control-link key-id v1"))[:8]
#
# Security & fail-closed invariants:
#   - Node-side disk and active-config files are parsed and hashed STRICTLY
#     in-memory on the target node (`incus exec -n ... -- python3 -I -c ...`).
#     No temp files, no `incus file pull`, and NO raw key bytes ever leave the
#     node or reach argv, stdout, stderr, VOID, or ABORT_CAUSE diagnostics.
#   - Every parser error is mapped through an allowlisted reason token before
#     rendering (`missing`, `unreadable`, `malformed`, `redacted`,
#     `placeholder`, `encrypted`, `uncommitted`, `ambiguous`, `invalid`,
#     `open-perms`, `symlink`). Output is accepted ONLY when it matches
#     `^[0-9a-f]{8}$`.
#   - Redacted CLI markers (`##SECRET-DATA##`, `<redacted>`, `$9$...`) and
#     published placeholder tokens (`DEPLOY_CLUSTER_KEY_TOKEN`, `*CHANGE-ME*`,
#     `*EXAMPLE-ONLY*`) are explicitly refused so they can never hash into a
#     bogus key ID.
DEPLOY_CLUSTER_KEY_ID_TAG="xpf cluster control-link key-id v1"
DEPLOY_CLUSTER_DISK_CONF_PATH="/etc/xpf/xpf.conf"
DEPLOY_CLUSTER_ACTIVE_JSON_PATH="/etc/xpf/.configdb/active.json"

_deploy_key_info() {
	if declare -F info >/dev/null 2>&1; then
		info "$*"
	else
		printf '==> %s\n' "$*"
	fi
}

_deploy_key_err() {
	printf 'ERROR: %s\n' "$*" >&2
}

# _deploy_sanitize_key_id_err <raw_stderr>: map raw stderr from a key-ID helper
# to an allowlisted non-secret reason code so unexpected output can NEVER leak
# key material into VOID or ABORT_CAUSE lines. Pure bash (no pipe/SIGPIPE).
_deploy_sanitize_key_id_err() {
	local raw="${1:-}" first
	first="${raw%%$'\n'*}"
	first="${first%$'\r'}"
	case "$first" in
	missing|unreadable|malformed|redacted|placeholder|encrypted|uncommitted|ambiguous|invalid|open-perms|symlink)
		printf '%s\n' "$first"
		;;
	*)
		printf 'unreadable\n'
		;;
	esac
}

# Shared Python key-ID validator, packed cluster-statement splitter (#6672/
# #8939), and HMAC-SHA256[:8] derivation (SSOT matching
# pkg/cluster/control_key_rotation.go and
# pkg/config/compiler_chassis_cluster_packed.go). Embedded into the host, disk,
# and active-config readers so all five sources use the exact same formula.
_DEPLOY_KEY_ID_CORE_PY="import hashlib, hmac, sys
KEY_ID_TAG = b\"${DEPLOY_CLUSTER_KEY_ID_TAG}\"
KEY_TOKEN = b\"${DEPLOY_CLUSTER_KEY_TOKEN}\"
"'REDACTED_EXACT = (b"##SECRET-DATA##", b"<redacted>")

CLUSTER_STATEMENTS = {
    "cluster-id": 1,
    "node": 1,
    "reth-count": 1,
    "heartbeat-interval": 1,
    "heartbeat-threshold": 1,
    "authentication-key": 1,
    "additional-authentication-key": 1,
    "control-interface": 1,
    "peer-address": 1,
    "fabric-interface": 1,
    "fabric-peer-address": 1,
    "fabric1-interface": 1,
    "fabric1-peer-address": 1,
    "reth-advertise-interval": 1,
    "peer-fencing": 1,
    "takeover-hold-time": 1,
    "redundancy-group": 1,
    "control-link-recovery": 0,
    "strict-session-auth": 0,
    "configuration-synchronize": 0,
    "nat-state-synchronization": 0,
    "ipsec-session-synchronization": 0,
    "dhcp-lease-synchronization": 0,
    "fabric-interface-authenticated": 0,
    "fabric1-interface-authenticated": 0,
    "fabric-interface-private": 0,
    "fabric1-interface-private": 0,
    "hitless-restart": 0,
    "no-reth-vrrp": 0,
    "private-rg-election": 0,
    "no-private-rg-election": 0,
    "control-ports": 0,
}
RG_STATEMENTS = {
    "node": 1,
    "gratuitous-arp-count": 1,
    "preempt": 0,
    "strict-vip-ownership": 0,
    "allow-degraded-routing-takeover": 0,
    "interface-monitor": 1,
    "ip-monitoring": 0,
}

def split_cluster_tokens(toks):
    stmts = []
    cur = None
    pending = 0
    in_rg = False
    rg_pending = 0
    for tok in toks:
        if pending > 0:
            pending -= 1
            cur.append(tok)
            continue
        if in_rg and tok != "redundancy-group":
            if rg_pending > 0:
                rg_pending -= 1
                cur.append(tok)
                continue
            if tok in RG_STATEMENTS:
                rg_pending = RG_STATEMENTS[tok]
                cur.append(tok)
                continue
        if cur is None or tok in CLUSTER_STATEMENTS:
            cur = [tok]
            stmts.append(cur)
            pending = CLUSTER_STATEMENTS.get(tok, 0)
            in_rg = (tok == "redundancy-group")
            rg_pending = 0
            continue
        cur.append(tok)
    return stmts

def fail(code):
    sys.stderr.write(code + "\n")
    sys.exit(1)

def compute_key_id(secret_bytes, strict_host=False):
    if not isinstance(secret_bytes, (bytes, bytearray)) or not secret_bytes:
        fail("missing")
    if secret_bytes in REDACTED_EXACT or secret_bytes.startswith(b"$9$"):
        fail("redacted")
    lower = secret_bytes.lower()
    if secret_bytes == KEY_TOKEN or b"change-me" in lower or b"example-only" in lower:
        fail("placeholder")
    if strict_host:
        if len(secret_bytes) < 16 or any(b < 0x21 or b > 0x7e or b in b"\"\\" for b in secret_bytes):
            fail("invalid")
    else:
        if any(b < 0x20 or b == 0x7f for b in secret_bytes):
            fail("invalid")
    return hmac.new(bytes(secret_bytes), KEY_ID_TAG, hashlib.sha256).hexdigest()[:8]

def read_source_bytes(path):
    try:
        if path == "-":
            return sys.stdin.buffer.read()
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        fail("missing")
    except OSError:
        fail("unreadable")
'

_DEPLOY_HOST_KEY_ID_PY="${_DEPLOY_KEY_ID_CORE_PY}"'
path = sys.argv[1] if len(sys.argv) > 1 else "-"
raw = read_source_bytes(path).rstrip(b"\n")
print(compute_key_id(raw, strict_host=True))
'

# Disk-config parser (Junos hierarchical + packed #6672 + flat `set` format).
# Tokenizes comments (`# ...`, `// ...`, `/* ... */`) and double-quoted strings
# per pkg/config/lexer.go, tracks `{`/`}` nesting and `inactive:` markers,
# matches compileChassis last-wins replacement across multiple top-level
# `chassis` blocks, handles `set`/`delete`/`deactivate`/`activate` flat-set
# semantics cleanly, ignores non-`chassis cluster` stanzas (groups, protocols,
# system, etc.) and `additional-authentication-key`, and computes the 8-char
# key ID strictly in-memory.
_DEPLOY_DISK_KEY_ID_PY="${_DEPLOY_KEY_ID_CORE_PY}"'
path = sys.argv[1] if len(sys.argv) > 1 else "-"
raw = read_source_bytes(path)
try:
    text = raw.decode("utf-8")
except UnicodeDecodeError:
    fail("malformed")

_IDENT_EXTRA = set("-_./:*+%=,<>")
def is_ident_char(c):
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c in _IDENT_EXTRA

tokens = []
bracket_depth = 0
i = 0
n = len(text)
while i < n:
    ch = text[i]
    if ch == "\n":
        tokens.append(("NL", "\n"))
        i += 1
        continue
    if ch in " \t\r":
        i += 1
        continue
    if ch == "#":
        nl = text.find("\n", i)
        if nl == -1:
            break
        i = nl
        continue
    if ch == "/" and i + 1 < n and text[i + 1] == "/":
        nl = text.find("\n", i)
        if nl == -1:
            break
        i = nl
        continue
    if ch == "/" and i + 1 < n and text[i + 1] == "*":
        end = text.find("*/", i + 2)
        if end == -1:
            fail("malformed")
        if "\n" in text[i + 2:end]:
            tokens.append(("NL", "\n"))
        i = end + 2
        continue
    if ch == "{":
        tokens.append(("LBRACE", "{"))
        i += 1
        continue
    if ch == "}":
        tokens.append(("RBRACE", "}"))
        i += 1
        continue
    if ch == ";":
        tokens.append(("SEMI", ";"))
        i += 1
        continue
    if ch == "[":
        # #5182: preserve bracketed IPv6 socket literals `[<addr>]:port` whole;
        # otherwise strip token-boundary `[` as bracket-list sugar (#2419, lexer.go:204-242).
        j = i + 1
        if j < n and is_ident_char(text[j]):
            while j < n and is_ident_char(text[j]):
                j += 1
            if j < n and text[j] == "]" and j + 1 < n and text[j + 1] == ":":
                j += 1
                while j < n and is_ident_char(text[j]):
                    j += 1
                tokens.append(("IDENT", text[i:j]))
                i = j
                continue
        bracket_depth += 1
        i += 1
        continue
    if ch == "]":
        if bracket_depth > 0:
            bracket_depth -= 1
        i += 1
        continue
    if ch == "\"":
        i += 1
        buf = []
        closed = False
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt == "\"":
                    buf.append("\"")
                elif nxt == "\\":
                    buf.append("\\")
                elif nxt == "n":
                    buf.append("\n")
                else:
                    buf.append("\\")
                    buf.append(nxt)
                i += 2
                continue
            if c == "\"":
                i += 1
                closed = True
                break
            buf.append(c)
            i += 1
        if not closed:
            fail("malformed")
        tokens.append(("STRING", "".join(buf)))
        continue
    start = i
    while i < n and text[i] not in " \t\r\n{};\"#" and not (bracket_depth > 0 and text[i] in "[]"):
        i += 1
    tokens.append(("IDENT", text[start:i]))

stack = []
cur = []
saw_hier_stmt = False
saw_flat_stmt = False
hier_key = None
cur_chassis_has_cluster = False
cur_chassis_keys = []

set_key = None
set_inact_chassis = False
set_inact_cluster = False
set_inact_authkey = False

def collect_cluster_body(body_toks, out_list):
    for s in split_cluster_tokens(body_toks):
        if s and s[0] == "authentication-key":
            if len(s) < 2:
                fail("missing")
            out_list.append(s[1])

def finalize_chassis_cluster(has_cl, cl_keys):
    global hier_key
    if not has_cl:
        return
    if len(set(cl_keys)) > 1:
        fail("ambiguous")
    hier_key = cl_keys[0] if cl_keys else None

def handle_set_stmt(stmt):
    global set_key, set_inact_chassis, set_inact_cluster, set_inact_authkey
    verb = stmt[0][1]
    rest = [v for _, v in stmt[1:]]
    if not rest or rest[0] != "chassis":
        return
    if verb == "set":
        if len(rest) >= 2 and rest[1] == "cluster":
            line_keys = []
            for s in split_cluster_tokens(rest[2:]):
                if s and s[0] == "authentication-key":
                    if len(s) < 2:
                        fail("missing")
                    line_keys.append(s[1])
            if len(set(line_keys)) > 1:
                fail("ambiguous")
            if line_keys:
                set_key = line_keys[0]
    elif verb == "delete":
        if len(rest) == 1:
            set_key = None
            set_inact_chassis = False
            set_inact_cluster = False
            set_inact_authkey = False
        elif len(rest) == 2 and rest[1] == "cluster":
            set_key = None
            set_inact_cluster = False
            set_inact_authkey = False
        elif len(rest) >= 3 and rest[1] == "cluster" and rest[2] == "authentication-key":
            if len(rest) > 4:
                fail("malformed")
            if len(rest) == 3 or (len(rest) == 4 and rest[3] == set_key):
                set_key = None
                set_inact_authkey = False
    elif verb == "deactivate":
        if len(rest) == 1:
            set_inact_chassis = True
        elif len(rest) == 2 and rest[1] == "cluster":
            set_inact_cluster = True
        elif len(rest) >= 3 and rest[1] == "cluster" and rest[2] == "authentication-key":
            if len(rest) > 4:
                fail("malformed")
            if len(rest) == 3 or (len(rest) == 4 and rest[3] == set_key):
                set_inact_authkey = True
    elif verb == "activate":
        if len(rest) == 1:
            set_inact_chassis = False
        elif len(rest) == 2 and rest[1] == "cluster":
            set_inact_cluster = False
        elif len(rest) >= 3 and rest[1] == "cluster" and rest[2] == "authentication-key":
            if len(rest) > 4:
                fail("malformed")
            if len(rest) == 3 or (len(rest) == 4 and rest[3] == set_key):
                set_inact_authkey = False

def handle_hier_stmt(stmt):
    global cur_chassis_has_cluster
    if not stmt:
        return
    if any(body_inact for _, _, body_inact in stack):
        return
    # Leading or inline bare `inactive:` (#4335 / pkg/config/parser.go:615-631):
    # drop the marker and its governed tail; quoted "inactive:" is a literal value (#4348).
    for idx, (k, v) in enumerate(stmt):
        if k == "IDENT" and v == "inactive:":
            stmt = stmt[:idx]
            break
    vals = [v for _, v in stmt]
    if not vals:
        return
    if not stack:
        if len(vals) >= 2 and vals[0] == "chassis" and vals[1] == "cluster":
            cl_keys = []
            collect_cluster_body(vals[2:], cl_keys)
            finalize_chassis_cluster(True, cl_keys)
        return
    prefix = [tok for blk, _, _ in stack for tok in blk]
    if len(prefix) == 1 and prefix[0] == "chassis":
        if vals[0] == "cluster":
            cur_chassis_has_cluster = True
            collect_cluster_body(vals[1:], cur_chassis_keys)
    elif len(prefix) == 2 and prefix[0] == "chassis" and prefix[1] == "cluster":
        collect_cluster_body(vals, cur_chassis_keys)

SET_VERBS = ("set", "delete", "deactivate", "activate")

for kind, val in tokens:
    if kind == "NL":
        if not stack and cur and cur[0][0] == "IDENT" and cur[0][1] in SET_VERBS:
            saw_flat_stmt = True
            handle_set_stmt(cur)
            cur = []
        continue
    if kind == "LBRACE":
        if not stack:
            if cur and cur[0][0] == "IDENT" and cur[0][1] in SET_VERBS:
                fail("malformed")
            saw_hier_stmt = True
        outer_inact = False
        body_inact = False
        inact_pos = None
        for idx, (k, v) in enumerate(cur):
            if k == "IDENT" and v == "inactive:":
                inact_pos = idx
                break
        if inact_pos is None:
            blk_toks = [v for _, v in cur]
        elif inact_pos == 0:
            outer_inact = True
            body_inact = True
            blk_toks = [v for _, v in cur[1:]]
        elif inact_pos == len(cur) - 1:
            # Inline `inactive:` immediately before `{` deactivates the whole block (parser.go:626-628).
            outer_inact = True
            body_inact = True
            blk_toks = [v for _, v in cur[:inact_pos]]
        else:
            # #15713: `outer inactive: sub { ... }` keeps `outer` active while
            # deactivating the governed sub-block and its body (parser.go:617-625).
            outer_inact = False
            body_inact = True
            blk_toks = [v for _, v in cur[:inact_pos]]
        if not stack and not outer_inact and blk_toks and blk_toks[0] == "chassis":
            cur_chassis_has_cluster = False
            cur_chassis_keys = []
            if len(blk_toks) >= 2 and blk_toks[1] == "cluster":
                cur_chassis_has_cluster = True
                collect_cluster_body(blk_toks[2:], cur_chassis_keys)
                blk_toks = ["chassis", "cluster"]
        elif stack and not outer_inact and not any(bi for _, _, bi in stack):
            prefix = [tok for blk, _, _ in stack for tok in blk]
            if prefix == ["chassis"] and blk_toks and blk_toks[0] == "cluster":
                cur_chassis_has_cluster = True
                collect_cluster_body(blk_toks[1:], cur_chassis_keys)
                blk_toks = ["cluster"]
        stack.append((blk_toks, outer_inact, body_inact))
        cur = []
        continue
    if kind == "RBRACE":
        if cur or not stack:
            fail("malformed")
        popped_toks, popped_outer_inact, _ = stack.pop()
        if not stack and not popped_outer_inact and popped_toks and popped_toks[0] == "chassis":
            finalize_chassis_cluster(cur_chassis_has_cluster, cur_chassis_keys)
            cur_chassis_has_cluster = False
            cur_chassis_keys = []
        continue
    if kind == "SEMI":
        if cur:
            if not stack and cur[0][0] == "IDENT" and cur[0][1] in SET_VERBS:
                saw_flat_stmt = True
                handle_set_stmt(cur)
            else:
                if not stack:
                    saw_hier_stmt = True
                handle_hier_stmt(cur)
            cur = []
        continue
    cur.append((kind, val))

if stack:
    fail("malformed")
if cur:
    if cur[0][0] == "IDENT" and cur[0][1] in SET_VERBS:
        saw_flat_stmt = True
        handle_set_stmt(cur)
    else:
        fail("malformed")

# Match pkg/config/authz_config_load_9892.go ClassifyLoadContent: mixing top-level
# flat verbs with hierarchical blocks/statements is invalid and fails closed.
if saw_flat_stmt and saw_hier_stmt:
    fail("malformed")

if saw_flat_stmt:
    final_key = set_key if (set_key is not None and not (set_inact_chassis or set_inact_cluster or set_inact_authkey)) else None
else:
    final_key = hier_key

if final_key is None:
    fail("missing")
print(compute_key_id(final_key.encode("utf-8"), strict_host=False))
'

# Active-config DB (/etc/xpf/.configdb/active.json) parser. Strictly validates
# the #1917/#7176/#9898 `#xpf-config-envelope` header (k=v tokens, v in 1..2,
# min-reader<=2, ast=1, rollback-fmt=1, strictly binary committed=0|1, and
# zero-slotted header+body SHA-256 verification whenever `body-sha256=` is
# present, matching pkg/configstore/envelope.go byte-for-byte), rejects
# encrypted xpf-master-password-v1 bodies and non-object / unknown-root-key
# JSON (#5474/#9898), normalizes packed #6672 and chained flat-set #8939
# cluster nodes, matches compileChassis last-wins across multiple active
# `chassis` blocks, and computes the 8-char key ID strictly in-memory.
_DEPLOY_ACTIVE_KEY_ID_PY="${_DEPLOY_KEY_ID_CORE_PY}"'
import json

path = sys.argv[1] if len(sys.argv) > 1 else "-"
raw = read_source_bytes(path)

def parse_strict_int(val):
    if not val or val != val.strip():
        fail("malformed")
    sign_off = 1 if val[0] in "+-" else 0
    if sign_off >= len(val) or len(val) > 20 or not all("0" <= c <= "9" for c in val[sign_off:]):
        fail("malformed")
    return int(val)

def verify_envelope(data):
    nl = data.find(b"\n")
    if nl < 0:
        fail("malformed")
    stored_line = data[:nl + 1]
    body_bytes = data[nl + 1:]
    try:
        hdr_text = data[:nl].rstrip(b"\r").decode("utf-8")
    except UnicodeDecodeError:
        fail("malformed")
    fields = hdr_text.split()
    if len(fields) < 2 or fields[0] != "#xpf-config-envelope":
        fail("malformed")
    committed = True
    seen_v = False
    seen_ast = False
    seen_rb = False
    fmt_ver = 0
    ast_ver = 0
    rb_ver = 0
    min_reader = None
    for f in fields[1:]:
        k, sep, v = f.partition("=")
        if not sep or not k:
            fail("malformed")
        if k == "v":
            fmt_ver = parse_strict_int(v)
            seen_v = True
        elif k == "ast":
            ast_ver = parse_strict_int(v)
            seen_ast = True
        elif k == "min-reader":
            min_reader = parse_strict_int(v)
        elif k == "rollback-fmt":
            rb_ver = parse_strict_int(v)
            seen_rb = True
        elif k == "committed":
            if v == "0":
                committed = False
            elif v == "1":
                committed = True
            else:
                fail("malformed")
    if not seen_v or not seen_ast or not seen_rb:
        fail("malformed")
    if fmt_ver < 1 or fmt_ver > 2:
        fail("malformed")
    if min_reader is not None and (min_reader < 1 or min_reader > 2):
        fail("malformed")
    if ast_ver != 1 or rb_ver != 1:
        fail("malformed")

    # #9898 F-035: verify body-sha256 over (slotted header line + body), matching
    # pkg/configstore/envelope.go verifyBodySHA256 byte-for-byte.
    tok = b"body-sha256="
    val_start = -1
    val_end = -1
    pos = 0
    while pos + len(tok) <= len(stored_line):
        j = stored_line.find(tok, pos)
        if j < 0:
            break
        if j > 0 and stored_line[j - 1] not in b" \t\r\n":
            pos = j + len(tok)
            continue
        vs = j + len(tok)
        ve = vs
        while ve < len(stored_line) and stored_line[ve] not in b" \t\r\n":
            ve += 1
        if val_start >= 0:
            fail("malformed")
        val_start, val_end = vs, ve
        pos = ve
    if val_start >= 0:
        val_bytes = stored_line[val_start:val_end]
        if len(val_bytes) != 64 or any(c not in b"0123456789abcdef" for c in val_bytes):
            fail("malformed")
        slotted = stored_line[:val_start] + (b"0" * 64) + stored_line[val_end:]
        got = hashlib.sha256(slotted + body_bytes).hexdigest().encode("ascii")
        if got != val_bytes:
            fail("malformed")
    if not committed:
        fail("uncommitted")
    return body_bytes

if raw.startswith(b"#xpf-config-envelope"):
    body = verify_envelope(raw)
elif raw.lstrip(b" \t\r\n").startswith(b"#"):
    fail("malformed")
else:
    body = raw

try:
    doc = json.loads(body.decode("utf-8"))
except Exception:
    fail("malformed")

if not isinstance(doc, dict):
    fail("malformed")

lower_map = {k.lower(): v for k, v in doc.items()}
if lower_map.get("format") == "xpf-master-password-v1" or ("format" in lower_map and "data" in lower_map and "children" not in lower_map):
    fail("encrypted")

for k in doc:
    if k.lower() != "children":
        fail("malformed")

def field_ci(node, name, default=None):
    if name in node:
        return node[name]
    lname = name.lower()
    for k, v in node.items():
        if k.lower() == lname:
            return v
    return default

def norm_children(obj):
    ch = field_ci(obj, "Children", None)
    if ch is None:
        return []
    if not isinstance(ch, list):
        fail("malformed")
    for item in ch:
        if not isinstance(item, dict):
            fail("malformed")
    return ch

def norm_keys(node):
    ks = field_ci(node, "Keys", None)
    if ks is None:
        return []
    if not isinstance(ks, list) or not all(isinstance(x, str) for x in ks):
        fail("malformed")
    return ks

def is_inactive(node):
    val = field_ci(node, "Inactive", False)
    if not isinstance(val, bool):
        fail("malformed")
    return val

def first_child_val(node):
    for c in norm_children(node):
        if is_inactive(c):
            continue
        ck = norm_keys(c)
        if ck:
            return ck[0]
    return None

PROMOTABLE_CLUSTER_LEAVES = frozenset(CLUSTER_STATEMENTS) - {"redundancy-group", "control-ports"}

def walk_cluster_child(node, out_keys):
    if is_inactive(node):
        return
    nk = norm_keys(node)
    stmts = split_cluster_tokens(nk)
    last_kw = None
    for idx, s in enumerate(stmts):
        if not s:
            continue
        last_kw = s[0]
        if s[0] == "authentication-key":
            if len(s) >= 2:
                out_keys.append(s[1])
            elif idx == len(stmts) - 1:
                v = first_child_val(node)
                if v is not None:
                    out_keys.append(v)
                    return
    # #8939 chained flat-set leaves (e.g. [cluster-id, 22] -> [authentication-key, K]):
    # promote children strictly when Keys carry a single statement whose keyword
    # is a schema leaf with no declared children (matching promoteChainedClusterLeaf8939).
    if len(stmts) == 1 and last_kw in PROMOTABLE_CLUSTER_LEAVES:
        for ch in norm_children(node):
            walk_cluster_child(ch, out_keys)

def extract_from_cluster(cluster_node, start_idx, out_keys):
    ck = norm_keys(cluster_node)
    for s in split_cluster_tokens(ck[start_idx:]):
        if s and s[0] == "authentication-key":
            if len(s) < 2:
                fail("missing")
            out_keys.append(s[1])
    for child in norm_children(cluster_node):
        walk_cluster_child(child, out_keys)

effective_key = None
for root_child in norm_children(doc):
    if is_inactive(root_child):
        continue
    rk = norm_keys(root_child)
    if not rk or rk[0] != "chassis":
        continue
    block_has_cluster = False
    block_keys = []
    # Match normalizedClusterNode: direct `cluster` children first, else packed `chassis cluster ...`.
    direct_clusters = [sub for sub in norm_children(root_child) if not is_inactive(sub) and norm_keys(sub) and norm_keys(sub)[0] == "cluster"]
    if direct_clusters:
        block_has_cluster = True
        for sub in direct_clusters:
            extract_from_cluster(sub, 1, block_keys)
    elif len(rk) >= 2 and rk[1] == "cluster":
        block_has_cluster = True
        extract_from_cluster(root_child, 2, block_keys)
    if block_has_cluster:
        if len(set(block_keys)) > 1:
            fail("ambiguous")
        # Match compileChassis: a later active chassis block with a cluster
        # stanza replaces cfg.Chassis.Cluster last-wins (a device-map-only
        # chassis block with no cluster leaves the prior cluster intact).
        effective_key = block_keys[0] if block_keys else None

if effective_key is None:
    fail("missing")
print(compute_key_id(effective_key.encode("utf-8"), strict_host=False))
'

# _deploy_run_key_id_cmd <cmd...>: execute a key-ID derivation command inside a
# subshell with an EXIT cleanup trap for its stderr temp file, validate stdout
# strictly matches `^[0-9a-f]{8}$`, and emit only an allowlisted error token on
# failure so raw secret bytes or unexpected remote stderr can never escape.
_deploy_run_key_id_cmd() (
	err_file=$(mktemp) || { printf 'unreadable\n' >&2; exit 1; }
	trap 'rm -f "$err_file"' EXIT HUP INT TERM
	rc=0
	id=$("$@" 2>"$err_file") || rc=$?
	err=$(_deploy_sanitize_key_id_err "$(cat "$err_file" 2>/dev/null || true)")
	if (( rc != 0 )) || [[ ! "$id" =~ ^[0-9a-f]{8}$ ]]; then
		printf '%s\n' "$err" >&2
		exit 1
	fi
	printf '%s\n' "$id"
)

# deploy_cluster_auth_key_id <key_file>
# Compute the 8-hex-char control-link key ID for the host key file without
# ever placing secret bytes in argv/env or printing them. Fails closed on
# missing path, symlink, open permissions, unreadable file, redacted marker,
# placeholder token, or invalid key bytes.
deploy_cluster_auth_key_id() {
	local key_file="${1:-}"
	if [[ -z "$key_file" ]]; then
		printf 'missing\n' >&2
		return 1
	fi
	if [[ -L "$key_file" ]]; then
		printf 'symlink\n' >&2
		return 1
	fi
	if [[ ! -e "$key_file" ]]; then
		printf 'missing\n' >&2
		return 1
	fi
	if [[ ! -f "$key_file" || ! -r "$key_file" ]]; then
		printf 'unreadable\n' >&2
		return 1
	fi
	if ! deploy_cluster_key_mode_problem "$key_file" >/dev/null 2>&1; then
		printf 'open-perms\n' >&2
		return 1
	fi
	_deploy_run_key_id_cmd python3 -I -c "$_DEPLOY_HOST_KEY_ID_PY" "$key_file"
}

# deploy_parse_disk_config_key_id [conf_path]
# Pure local parser + key-ID computer for a Junos config file (or stdin when
# omitted or `-`). Outputs ONLY the 8 lowercase hex chars; fails closed with a
# sanitized reason token on stderr.
deploy_parse_disk_config_key_id() {
	local conf_path="${1:--}"
	_deploy_run_key_id_cmd python3 -I -c "$_DEPLOY_DISK_KEY_ID_PY" "$conf_path"
}

# deploy_parse_active_config_key_id [active_json_path]
# Pure local parser + key-ID computer for an /etc/xpf/.configdb/active.json
# file (or stdin when omitted or `-`). Outputs ONLY the 8 lowercase hex chars;
# fails closed with a sanitized reason token on stderr.
deploy_parse_active_config_key_id() {
	local active_path="${1:--}"
	_deploy_run_key_id_cmd python3 -I -c "$_DEPLOY_ACTIVE_KEY_ID_PY" "$active_path"
}

# deploy_disk_config_key_id <rinst> [conf_path]
# Compute the 8-hex-char control-link key ID from <rinst>'s on-disk config
# (default /etc/xpf/xpf.conf) strictly in-memory on <rinst>. No secret bytes
# leave <rinst> or reach stdout/stderr.
deploy_disk_config_key_id() {
	local rinst="${1:-}" conf_path="${2:-$DEPLOY_CLUSTER_DISK_CONF_PATH}"
	if [[ -z "$rinst" || -z "$conf_path" ]]; then
		printf 'unreadable\n' >&2
		return 1
	fi
	_deploy_run_key_id_cmd incus exec -n "$rinst" -- python3 -I -c "$_DEPLOY_DISK_KEY_ID_PY" "$conf_path"
}

# deploy_active_config_key_id <rinst> [active_json_path]
# Compute the 8-hex-char control-link key ID from <rinst>'s active config DB
# (default /etc/xpf/.configdb/active.json) strictly in-memory on <rinst>
# (#18991). No secret bytes leave <rinst> or reach stdout/stderr.
deploy_active_config_key_id() {
	local rinst="${1:-}" active_path="${2:-$DEPLOY_CLUSTER_ACTIVE_JSON_PATH}"
	if [[ -z "$rinst" || -z "$active_path" ]]; then
		printf 'unreadable\n' >&2
		return 1
	fi
	_deploy_run_key_id_cmd incus exec -n "$rinst" -- python3 -I -c "$_DEPLOY_ACTIVE_KEY_ID_PY" "$active_path"
}

# _deploy_capture_key_id <fn> <args...>
# Capture either a validated 8-hex-char key ID (stdout) or an allowlisted error
# code (stdout) without ever allowing raw secret material to escape.
_deploy_capture_key_id() (
	fn="$1"
	shift
	err_file=$(mktemp) || { printf 'unreadable\n'; exit 1; }
	trap 'rm -f "$err_file"' EXIT HUP INT TERM
	rc=0
	out=$("$fn" "$@" 2>"$err_file") || rc=$?
	err=$(_deploy_sanitize_key_id_err "$(cat "$err_file" 2>/dev/null || true)")
	if (( rc == 0 )) && [[ "$out" =~ ^[0-9a-f]{8}$ ]]; then
		printf '%s\n' "$out"
		exit 0
	fi
	printf '%s\n' "$err"
	exit 1
)

# deploy_verify_key_id_parity <host_key_file> <node0> <node1> [disk_conf_path] [active_json_path]
# Plan §6.1 step 1 / #18991 fail-closed 5-way control-link key-ID parity check.
# Verifies that:
#   1. Host key file (<host_key_file>)
#   2. <node0> disk config (<disk_conf_path>, default /etc/xpf/xpf.conf)
#   3. <node1> disk config (<disk_conf_path>)
#   4. <node0> active config DB (<active_json_path>, default /etc/xpf/.configdb/active.json)
#   5. <node1> active config DB (<active_json_path>)
# all yield valid, identical 8-hex-char HMAC-SHA256 key IDs (matching
# pkg/cluster/control_key_rotation.go; key material is NEVER printed).
#
# On failure, emits VOID + `ABORT_CAUSE=key-id-parity: ... (#18991)` on stderr
# naming ONLY the five key IDs or sanitized reason codes and returns 1.
deploy_verify_key_id_parity() {
	local host_key_file="${1:-}" node0="${2:-}" node1="${3:-}"
	local disk_conf="${4:-$DEPLOY_CLUSTER_DISK_CONF_PATH}"
	local active_json="${5:-$DEPLOY_CLUSTER_ACTIVE_JSON_PATH}"
	local host_id disk0_id disk1_id active0_id active1_id
	local ok=1

	if [[ -z "$node0" || -z "$node1" ]]; then
		local host_label="missing"
		[[ -n "$host_key_file" ]] && host_label="unchecked"
		_deploy_key_err "deploy_verify_key_id_parity: both node instances are required (#18991)"
		printf 'VOID: control-link 5-way key-ID parity failed: node0=%s node1=%s (#18991)\n' \
			"${node0:-missing}" "${node1:-missing}" >&2
		printf 'ABORT_CAUSE=key-id-parity: host=%s disk0=unreadable disk1=unreadable active0=unreadable active1=unreadable (#18991)\n' \
			"$host_label" >&2
		return 1
	fi

	host_id=$(_deploy_capture_key_id deploy_cluster_auth_key_id "$host_key_file") || ok=0
	disk0_id=$(_deploy_capture_key_id deploy_disk_config_key_id "$node0" "$disk_conf") || ok=0
	disk1_id=$(_deploy_capture_key_id deploy_disk_config_key_id "$node1" "$disk_conf") || ok=0
	active0_id=$(_deploy_capture_key_id deploy_active_config_key_id "$node0" "$active_json") || ok=0
	active1_id=$(_deploy_capture_key_id deploy_active_config_key_id "$node1" "$active_json") || ok=0

	if (( ok )) &&
		[[ "$host_id" =~ ^[0-9a-f]{8}$ ]] &&
		[[ "$host_id" == "$disk0_id" ]] &&
		[[ "$host_id" == "$disk1_id" ]] &&
		[[ "$host_id" == "$active0_id" ]] &&
		[[ "$host_id" == "$active1_id" ]]; then
		_deploy_key_info "Key-ID 5-way parity verified: host=${host_id} disk0(${node0})=${disk0_id} disk1(${node1})=${disk1_id} active0(${node0})=${active0_id} active1(${node1})=${active1_id} (#18991)."
		return 0
	fi

	local remediation=""
	if [[ "$disk0_id" == "missing" && "$disk1_id" == "missing" && "$active0_id" == "missing" && "$active1_id" == "missing" ]]; then
		remediation="nodes have no disk or active config yet (initial bootstrap); pass XPF_CHECK_KEY_PARITY=0 for initial config push/reset after verifying host key file"
	elif [[ "$host_id" =~ ^[0-9a-f]{8}$ && "$active0_id" == "$host_id" && "$active1_id" == "$host_id" ]]; then
		remediation="host and both active configs agree (${host_id}) while on-disk ${disk_conf} drifted (post-rotation); re-sync disk config (or pass XPF_CHECK_KEY_PARITY=0 to reset-config after verifying host == active0 == active1) — do NOT overwrite host key from stale disk"
	elif [[ "$active0_id" =~ ^[0-9a-f]{8}$ && "$active0_id" == "$active1_id" && "$host_id" != "$active0_id" ]]; then
		remediation="recover host key from a node's active config DB (${active_json}) in-memory (never print key material; never rotate as a first move)"
	else
		remediation="inspect host key file, node disk configs, and node active config DBs in-memory (never print key material; never rotate as a first move; pass XPF_CHECK_KEY_PARITY=0 only for deliberate recovery)"
	fi

	printf 'VOID: control-link 5-way key-ID parity failed: host=%s disk0(%s)=%s disk1(%s)=%s active0(%s)=%s active1(%s)=%s — %s (#18991)\n' \
		"$host_id" "$node0" "$disk0_id" "$node1" "$disk1_id" "$node0" "$active0_id" "$node1" "$active1_id" "$remediation" >&2
	printf 'ABORT_CAUSE=key-id-parity: host=%s disk0=%s disk1=%s active0=%s active1=%s (#18991)\n' \
		"$host_id" "$disk0_id" "$disk1_id" "$active0_id" "$active1_id" >&2
	return 1
}
