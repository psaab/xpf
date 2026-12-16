#!/bin/sh
# #1964 — debian/xpf.postrm lifecycle test (remove/purge sbin cleanup,
# purge versions/ removal, downgrade cleanup). The postrm is shell, so it is
# tested in shell. Run:
#
#   sh   test/debian/postrm-test.sh
#   dash test/debian/postrm-test.sh
#
# It extracts the helper functions from debian/xpf.postrm, overrides the
# layout path vars to a temp root, and drives the case-branch bodies via a
# small re-implementation of the dispatch (the real case branches use the
# overridden vars through the sourced functions).
set -e

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
POSTRM="${1:-$HERE/../../debian/xpf.postrm}"
PRERM="${PRERM:-$HERE/../../debian/xpf.prerm}"
POSTINST="${POSTINST:-$HERE/../../debian/xpf.postinst}"
UNIT_DIR="${UNIT_DIR:-$HERE/../../scripts/image}"
[ -f "$POSTRM" ] || { echo "postrm not found: $POSTRM" >&2; exit 1; }
[ -f "$PRERM" ] || { echo "prerm not found: $PRERM" >&2; exit 1; }
[ -f "$POSTINST" ] || { echo "postinst not found: $POSTINST" >&2; exit 1; }
[ -f "$UNIT_DIR/xpf-transit-closed.service" ] || { echo "unit not found: $UNIT_DIR/xpf-transit-closed.service" >&2; exit 1; }
[ -f "$UNIT_DIR/xpf-input-closed.service" ] || { echo "unit not found: $UNIT_DIR/xpf-input-closed.service" >&2; exit 1; }

# Run the REAL postrm with overridden absolute path vars by editing the
# script's var assignments to point under a temp ROOT. We do this by
# generating a patched copy per scenario.
patched_postrm() {
    sed \
      -e "s#^STAGED=.*#STAGED=$ROOT/usr/local/share/xpf/staged#" \
      -e "s#^SBIN=.*#SBIN=$ROOT/usr/local/sbin#" \
      -e "s#^VERSIONS=.*#VERSIONS=$ROOT/var/lib/xpf/versions#" \
      -e "s#^CURRENT=.*#CURRENT=\"\$VERSIONS/current\"#" \
      -e "s#^STAGED_GEN=.*#STAGED_GEN=$ROOT/var/lib/xpf/staged-gen#" \
      -e "s#^BINARY_FLOOR=.*#BINARY_FLOOR=$ROOT/var/lib/xpf/binary-floor#" \
      -e "s#^KERNEL_FLOOR=.*#KERNEL_FLOOR=$ROOT/var/lib/xpf/kernel-floor#" \
      -e "s#^XPF_UPGRADE_STATUS=.*#XPF_UPGRADE_STATUS=$ROOT/var/lib/xpf/upgrade-deferred#" \
      -e "s#^XPF_UPGRADE_STATUS_UNREADABLE=.*#XPF_UPGRADE_STATUS_UNREADABLE=$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable#" \
      -e "s#^XPF_RC_REINSTALL_MARKER=.*#XPF_RC_REINSTALL_MARKER=$ROOT/var/lib/xpf/.rc-reinstall#" \
      -e "s#^APT_FLOOR_CHECK_PERSIST=.*#APT_FLOOR_CHECK_PERSIST=$ROOT/var/lib/xpf/apt-binary-floor-check#" \
      -e "s#^DROPIN=.*#DROPIN=$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf#" \
      -e "s#^SYSTEMD_ETC_DIR=.*#SYSTEMD_ETC_DIR=\${DPKG_ROOT:-$ROOT}/etc/systemd/system#" \
      -e "s#^DSH_ENABLED_DIR=.*#DSH_ENABLED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-enabled#" \
      -e "s#^DSH_MASKED_DIR=.*#DSH_MASKED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-masked#" \
      -e "s#^TRANSIT_CLOSED_REQUIRES_LINK=.*#TRANSIT_CLOSED_REQUIRES_LINK=\"\$SYSTEMD_ETC_DIR/systemd-networkd.service.requires/xpf-transit-closed.service\"#" \
      -e "s#^INPUT_CLOSED_REQUIRES_LINK=.*#INPUT_CLOSED_REQUIRES_LINK=\"\$SYSTEMD_ETC_DIR/systemd-networkd.service.requires/xpf-input-closed.service\"#" \
      -e "s#^INPUT_CLOSED_XPFD_REQUIRES_LINK=.*#INPUT_CLOSED_XPFD_REQUIRES_LINK=\"\$SYSTEMD_ETC_DIR/xpfd.service.requires/xpf-input-closed.service\"#" \
      -e "s#^TRANSIT_IPV4_SYSCTL=.*#TRANSIT_IPV4_SYSCTL=$ROOT/proc/sys/net/ipv4/ip_forward#" \
      -e "s#^EARLY_INPUT_HANDOFF_MARKER=.*#EARLY_INPUT_HANDOFF_MARKER=$ROOT/run/xpf/early-input-handoff.done#" \
      -e "s#^TRANSIT_IPV6_SYSCTL=.*#TRANSIT_IPV6_SYSCTL=$ROOT/proc/sys/net/ipv6/conf/all/forwarding#" \
      -e "s#^TRANSIT_OWNED_FILE=.*#TRANSIT_OWNED_FILE=$ROOT/var/lib/xpf/transit-gate-owned#" \
      -e "s#^XPF_APT_SRC=.*#XPF_APT_SRC=$ROOT/etc/apt/sources.list.d/xpf.sources#" \
      -e "s#^XPF_APT_PREF=.*#XPF_APT_PREF=$ROOT/etc/apt/preferences.d/xpf-channel.pref#" \
      -e "s#/run/systemd/system#$ROOT/run/systemd/system#g" \
      "$POSTRM" > "$ROOT/postrm"
    chmod +x "$ROOT/postrm"
}

# Patch the real pre-removal hook into the same isolated tree and replace
# #DEBHELPER# with a stop-hook sentinel: it fails if either Requires link
# still exists when the generated stop hook would run.
patched_prerm() {
    sed \
      -e "s#^SYSTEMD_ETC_DIR=.*#SYSTEMD_ETC_DIR=\${DPKG_ROOT:-$ROOT}/etc/systemd/system#" \
      -e "s#^DSH_ENABLED_DIR=.*#DSH_ENABLED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-enabled#" \
      -e "s#^DSH_MASKED_DIR=.*#DSH_MASKED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-masked#" \
      -e "s#^BINARY_FLOOR=.*#BINARY_FLOOR=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/binary-floor#" \
      -e "s#^TRANSIT_CLOSED_REQUIRES_LINK=.*#TRANSIT_CLOSED_REQUIRES_LINK=\"\$SYSTEMD_ETC_DIR/systemd-networkd.service.requires/xpf-transit-closed.service\"#" \
      -e "s#^INPUT_CLOSED_REQUIRES_LINK=.*#INPUT_CLOSED_REQUIRES_LINK=\"\$SYSTEMD_ETC_DIR/systemd-networkd.service.requires/xpf-input-closed.service\"#" \
      -e "s#^INPUT_CLOSED_XPFD_REQUIRES_LINK=.*#INPUT_CLOSED_XPFD_REQUIRES_LINK=\"\$SYSTEMD_ETC_DIR/xpfd.service.requires/xpf-input-closed.service\"#" \
      -e "s#\[ -d /run/systemd/system \]#false#" \
      -e "s@^#DEBHELPER#\$@test ! -L \"\$TRANSIT_CLOSED_REQUIRES_LINK\" \&\& test ! -L \"\$INPUT_CLOSED_REQUIRES_LINK\" \&\& test ! -L \"\$INPUT_CLOSED_XPFD_REQUIRES_LINK\" || { echo \"FAIL: boot-barrier .requires link remained before generated stop hook\"; exit 1; }@" \
      "$PRERM" > "$ROOT/prerm"
    chmod +x "$ROOT/prerm"
}

run_scenario() {
    name="$1"
    unset DPKG_ROOT DPKG_ADMINDIR DPKG_MAINTSCRIPT_PACKAGE || true
    ROOT=$(mktemp -d)
    mkdir -p "$ROOT/var/lib/dpkg"
    : > "$ROOT/var/lib/dpkg/diversions"
    export DPKG_ADMINDIR="$ROOT/var/lib/dpkg"
    STAGED="$ROOT/usr/local/share/xpf/staged"
    SBIN="$ROOT/usr/local/sbin"
    VERSIONS="$ROOT/var/lib/xpf/versions"
    CURRENT="$VERSIONS/current"
    STAGED_GEN="$ROOT/var/lib/xpf/staged-gen"
    BINARY_FLOOR="$ROOT/var/lib/xpf/binary-floor"
    KERNEL_FLOOR="$ROOT/var/lib/xpf/kernel-floor"
    DROPIN="$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"
    XPF_UPGRADE_STATUS="$ROOT/var/lib/xpf/upgrade-deferred"
    XPF_UPGRADE_STATUS_UNREADABLE="$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable"
    REQUIRES_DIR="$ROOT/etc/systemd/system/systemd-networkd.service.requires"
    REQUIRES_LINK="$REQUIRES_DIR/xpf-transit-closed.service"
    INPUT_REQUIRES_LINK="$ROOT/etc/systemd/system/systemd-networkd.service.requires/xpf-input-closed.service"
    XPFD_REQUIRES_DIR="$ROOT/etc/systemd/system/xpfd.service.requires"
    INPUT_XPFD_REQUIRES_LINK="$XPFD_REQUIRES_DIR/xpf-input-closed.service"
    TRANSIT_IPV4_SYSCTL="$ROOT/proc/sys/net/ipv4/ip_forward"
    TRANSIT_IPV6_SYSCTL="$ROOT/proc/sys/net/ipv6/conf/all/forwarding"
    TRANSIT_OWNED_FILE="$ROOT/var/lib/xpf/transit-gate-owned"
    XPF_APT_PREF="$ROOT/etc/apt/preferences.d/xpf-channel.pref"
    mkdir -p "$(dirname "$TRANSIT_IPV4_SYSCTL")" "$(dirname "$TRANSIT_IPV6_SYSCTL")"
    printf '0\n' > "$TRANSIT_IPV4_SYSCTL"
    printf '0\n' > "$TRANSIT_IPV6_SYSCTL"
    INPUT_BARRIER_LOG="$ROOT/input-barrier.log"
    TRANSIT_BARRIER_LOG="$ROOT/transit-barrier.log"
    TRANSIT_BARRIER_FAIL=no
    INPUT_BARRIER_FAIL=no
    export INPUT_BARRIER_LOG TRANSIT_BARRIER_LOG TRANSIT_BARRIER_FAIL INPUT_BARRIER_FAIL
    BINS="xpfd cli xpf-userspace-dp xpf-day0-config"
    patched_postrm
    "scenario_$name"
    unset DPKG_ROOT DPKG_ADMINDIR DPKG_MAINTSCRIPT_PACKAGE || true
    rm -rf "$ROOT"
    echo "PASS $name"
}

# Build a hardened layout: versions/<ver>/<bin>, current -> <ver>, sbin ->
# versions/current/<bin>, drop-in present. xpfd in the version dir + staged
# both respond to seed-runtime --capability-check.
build_hardened() {
    ver="$1"
    mkdir -p "$STAGED" "$SBIN" "$VERSIONS/$ver" "$(dirname "$DROPIN")"
    make_xpfd() {
        cat > "$1" <<'EOF'
#!/bin/sh
if [ "$1" = seed-runtime ] && [ "$2" = --capability-check ]; then
    echo "seed-runtime supported"; exit 0
fi
if [ "$1" = transit-barrier ] && [ "$2" = remove ]; then
    echo remove >> "$TRANSIT_BARRIER_LOG"
    if [ "$TRANSIT_BARRIER_FAIL" = yes ]; then
        echo "transit barrier removal failed"; exit 1
    fi
    echo "transit barrier removed"; exit 0
fi
if [ "$1" = input-barrier ] && [ "$2" = remove ]; then
    echo remove >> "$INPUT_BARRIER_LOG"
    if [ "$INPUT_BARRIER_FAIL" = yes ]; then
        echo "input barrier removal failed"; exit 1
    fi
    echo "input barrier removed"; exit 0
fi
[ "$1" = version ] && { echo "xpfd VER (commit x, built y)"; exit 0; }
echo "unknown command" >&2; exit 1
EOF
        sed -i "s/VER/$ver/" "$1"
        chmod +x "$1"
    }
    make_xpfd "$VERSIONS/$ver/xpfd"
    make_xpfd "$STAGED/xpfd"
    for b in cli xpf-userspace-dp xpf-day0-config; do
        echo "bin-$b" > "$VERSIONS/$ver/$b"; chmod +x "$VERSIONS/$ver/$b"
        echo "bin-$b" > "$STAGED/$b"; chmod +x "$STAGED/$b"
    done
    ln -sf "$ver" "$CURRENT"
    for b in $BINS; do
        ln -sf "$CURRENT/$b" "$SBIN/$b"
    done
    echo "[Service]" > "$DROPIN"
    # #1981 staged-generation tree (a published generation + current-gen).
    mkdir -p "$STAGED_GEN/00000000000000000001-aabbccddeeff0011"
    echo "bin" > "$STAGED_GEN/00000000000000000001-aabbccddeeff0011/xpfd"
    ln -sf "00000000000000000001-aabbccddeeff0011" "$STAGED_GEN/current-gen"
}

# Replace staged/xpfd with a PRE-#1964 binary (no seed-runtime support).
make_staged_prehardened() {
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
[ "$1" = version ] && { echo "xpfd 0.9.0 (commit x)"; exit 0; }
echo "xpfd: unknown command \"$1\"" >&2; exit 1
EOF
    chmod +x "$STAGED/xpfd"
}

# #14620: mark the fixture host xpf-owned, as xpfd's
# recordTransitGateOwnership does when the transit gate first latches:
# the record carries the host's PRE-xpf sysctl values. Owned fixtures seed
# the record with priors 1,1 (an owned host whose forwarding was open
# before xpf), matching the removal-time expectations below.
mark_transit_owned() {
    mkdir -p "$(dirname "$TRANSIT_OWNED_FILE")"
    printf 'ipv4=1\nipv6=1\n' > "$TRANSIT_OWNED_FILE"
}

# remove leaves versions/ but removes the through-current sbin links AND the
# runtime unit drop-in (#1967).
scenario_remove_keeps_versions() {
    build_hardened "1.0.0"
    mark_transit_owned
    "$ROOT/postrm" remove
    for b in $BINS; do
        [ -L "$SBIN/$b" ] && { echo "FAIL: sbin $b not removed"; exit 1; } || true
    done
    [ -d "$VERSIONS/1.0.0" ] || { echo "FAIL: versions/ removed on remove"; exit 1; }
    [ -L "$CURRENT" ] || { echo "FAIL: current removed on remove"; exit 1; }
    # #1967: the versioned-runtime unit drop-in must be removed on remove.
    [ -e "$DROPIN" ] && { echo "FAIL: drop-in not removed on remove"; exit 1; } || true
    # The empty .service.d dir should be rmdir'd too.
    [ -d "$(dirname "$DROPIN")" ] && { echo "FAIL: empty .service.d not rmdir'd on remove"; exit 1; } || true
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 1 ] || { echo "FAIL: IPv4 forwarding sysctl not restored on remove"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 1 ] || { echo "FAIL: IPv6 forwarding sysctl not restored on remove"; exit 1; }
}

scenario_remove_barrier_failure_keeps_sysctls_closed() {
    build_hardened "1.0.0"
    cat > "$VERSIONS/1.0.0/xpfd" <<'EOF'
#!/bin/sh
exit 1
EOF
    chmod +x "$VERSIONS/1.0.0/xpfd"
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 0 ] || { echo "FAIL: IPv4 forwarding opened after failed barrier removal"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 0 ] || { echo "FAIL: IPv6 forwarding opened after failed barrier removal"; exit 1; }
}

# A transit-removal failure must not skip the independent input-table cleanup,
# but forwarding sysctls remain unchanged because the transit fence may remain.
scenario_transit_failure_still_removes_input_barrier() {
    build_hardened "1.0.0"
    TRANSIT_BARRIER_FAIL=yes
    export TRANSIT_BARRIER_FAIL
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_BARRIER_LOG")" = remove ] || { echo "FAIL: transit removal was not attempted"; exit 1; }
    [ "$(cat "$INPUT_BARRIER_LOG")" = remove ] || { echo "FAIL: input removal skipped after transit failure"; exit 1; }
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 0 ] || { echo "FAIL: IPv4 forwarding opened after transit removal failure"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 0 ] || { echo "FAIL: IPv6 forwarding opened after transit removal failure"; exit 1; }
}

# Symmetric case: an input-removal failure is reported and keeps host input
# closed, but must not suppress forwarding restoration after the transit
# table was removed.
scenario_input_failure_still_restores_forwarding() {
    build_hardened "1.0.0"
    mark_transit_owned
    INPUT_BARRIER_FAIL=yes
    export INPUT_BARRIER_FAIL
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_BARRIER_LOG")" = remove ] || { echo "FAIL: transit removal was not attempted"; exit 1; }
    [ "$(cat "$INPUT_BARRIER_LOG")" = remove ] || { echo "FAIL: input removal was not attempted"; exit 1; }
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 1 ] || { echo "FAIL: IPv4 forwarding not restored after successful transit removal"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 1 ] || { echo "FAIL: IPv6 forwarding not restored after successful transit removal"; exit 1; }
}

# === #14620 regression: postrm must not write forwarding sysctls on a
# host xpf never owned ===

# DECISIVE CELL (z6 acceptance): no ownership record, pre-values 0/0 (the
# run_scenario seed), and a stub barrier-remove that SUCCEEDS (vacuously,
# as RemoveTransitBarrier does when no barrier ever existed). Before the
# fix postrm unconditionally wrote 1/1, turning a never-owned host into an
# unfiltered router; it must now leave both at 0. The barrier/input
# removals themselves still run (they are idempotent no-ops there).
scenario_remove_never_owned_keeps_sysctls_closed() {
    build_hardened "1.0.0"
    [ ! -e "$TRANSIT_OWNED_FILE" ] || { echo "FAIL: fixture unexpectedly owned"; exit 1; }
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_BARRIER_LOG")" = remove ] || { echo "FAIL: transit removal was not attempted"; exit 1; }
    [ "$(cat "$INPUT_BARRIER_LOG")" = remove ] || { echo "FAIL: input removal was not attempted"; exit 1; }
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 0 ] || { echo "FAIL: IPv4 forwarding opened on never-owned host (#14620)"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 0 ] || { echo "FAIL: IPv6 forwarding opened on never-owned host (#14620)"; exit 1; }
}

# PURGE twin of the decisive cell: purge must also leave a never-owned
# host's sysctls untouched.
scenario_purge_never_owned_keeps_sysctls_closed() {
    build_hardened "1.0.0"
    "$ROOT/postrm" purge
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 0 ] || { echo "FAIL: IPv4 forwarding opened on never-owned purge (#14620)"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 0 ] || { echo "FAIL: IPv6 forwarding opened on never-owned purge (#14620)"; exit 1; }
}

# OWNED CONTROL: an ownership record with recorded priors 1/1 ends at 1/1
# (the owned-host policy the pre-fix cells asserted for every host).
scenario_remove_owned_restores_recorded_priors() {
    build_hardened "1.0.0"
    mark_transit_owned
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 1 ] || { echo "FAIL: IPv4 recorded prior not restored on owned host"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 1 ] || { echo "FAIL: IPv6 recorded prior not restored on owned host"; exit 1; }
    # remove does NOT consume the record (a reinstall's daemon keeps
    # owning the posture without re-capturing priors).
    [ -f "$TRANSIT_OWNED_FILE" ] || { echo "FAIL: ownership record consumed by remove"; exit 1; }
}

# OWNED PRIORS HONOURED: a record whose priors are 0/0 (host had forwarding
# off before xpf) restores 0/0 — not a hard-coded 1 — and a mixed record
# restores per-knob.
scenario_remove_owned_restores_zero_and_mixed_priors() {
    build_hardened "1.0.0"
    mkdir -p "$(dirname "$TRANSIT_OWNED_FILE")"
    printf 'ipv4=0\nipv6=1\n' > "$TRANSIT_OWNED_FILE"
    printf '1\n' > "$TRANSIT_IPV4_SYSCTL"
    printf '0\n' > "$TRANSIT_IPV6_SYSCTL"
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 0 ] || { echo "FAIL: IPv4 prior 0 not restored"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 1 ] || { echo "FAIL: IPv6 prior 1 not restored"; exit 1; }
}

# OWNED-BUT-CORRUPT RECORD: a present record with unparseable values still
# counts as owned and falls back to 1/1 per knob (never strand an owned
# host transit-closed after removal).
scenario_remove_owned_corrupt_record_defaults_open() {
    build_hardened "1.0.0"
    mkdir -p "$(dirname "$TRANSIT_OWNED_FILE")"
    printf 'garbage\n' > "$TRANSIT_OWNED_FILE"
    "$ROOT/postrm" remove
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 1 ] || { echo "FAIL: IPv4 corrupt prior did not default to 1"; exit 1; }
    [ "$(cat "$TRANSIT_IPV6_SYSCTL")" = 1 ] || { echo "FAIL: IPv6 corrupt prior did not default to 1"; exit 1; }
}

# purge CONSUMES the ownership record (package-derived runtime state).
scenario_purge_consumes_transit_ownership_record() {
    build_hardened "1.0.0"
    mark_transit_owned
    "$ROOT/postrm" purge
    [ "$(cat "$TRANSIT_IPV4_SYSCTL")" = 1 ] || { echo "FAIL: IPv4 prior not restored on owned purge"; exit 1; }
    [ -e "$TRANSIT_OWNED_FILE" ] && { echo "FAIL: ownership record survived purge"; exit 1; } || true
}

# purge removes the through-current sbin links, the runtime drop-in (#1967),
# the versions/ tree, AND the #1981 staged-gen/ tree.
scenario_purge_removes_versions() {
    build_hardened "1.0.0"
    mkdir -p "$(dirname "$XPF_UPGRADE_STATUS")" "$(dirname "$XPF_UPGRADE_STATUS_UNREADABLE")"
    printf 'durable\n' > "$XPF_UPGRADE_STATUS"
    printf 'orphan\n' > "$XPF_UPGRADE_STATUS".1234
    printf 'unreadable\n' > "$XPF_UPGRADE_STATUS_UNREADABLE"
    printf '0.0.500\n' > "$BINARY_FLOOR"
    printf '6.8.0-1\n' > "$KERNEL_FLOOR"
    "$ROOT/postrm" purge
    for b in $BINS; do
        [ -L "$SBIN/$b" ] && { echo "FAIL: sbin $b not removed"; exit 1; } || true
    done
    [ -e "$VERSIONS" ] && { echo "FAIL: versions/ not removed on purge"; exit 1; } || true
    [ -e "$STAGED_GEN" ] && { echo "FAIL: staged-gen/ not removed on purge"; exit 1; } || true
    [ -e "$DROPIN" ] && { echo "FAIL: drop-in not removed on purge"; exit 1; } || true
    [ -e "$XPF_UPGRADE_STATUS" ] && { echo "FAIL: durable upgrade-deferred record survived purge"; exit 1; } || true
    [ -e "$XPF_UPGRADE_STATUS".1234 ] && { echo "FAIL: pid orphan survived purge"; exit 1; } || true
    [ -e "$XPF_UPGRADE_STATUS_UNREADABLE" ] && { echo "FAIL: durable unreadable marker survived purge"; exit 1; } || true
    [ -e "$BINARY_FLOOR" ] && { echo "FAIL: binary anti-rollback floor survived purge"; exit 1; } || true
    [ -e "$KERNEL_FLOOR" ] && { echo "FAIL: kernel anti-rollback floor survived purge"; exit 1; } || true
}

# #1981 B-P6: a downgrade to a package BELOW the staged-gen floor (0.0.4200) —
# including a post-#1964 (>= 0.0.4104) but pre-#1981 package, which keeps the
# #1964 versioned-runtime layout intact — must remove staged-gen/.
scenario_downgrade_removes_staged_gen_below_floor() {
    build_hardened "1.0.0"
    # Post-#1964 but pre-#1981 ($2 in [4104, 4200)): the #1964 layout survives,
    # but staged-gen/ must be removed.
    "$ROOT/postrm" upgrade "0.0.4150"
    [ -e "$STAGED_GEN" ] && { echo "FAIL: staged-gen/ not removed on a pre-#1981 downgrade"; exit 1; } || true
    # The #1964 layout is untouched (above the 0.0.4104 floor).
    [ -L "$CURRENT" ] || { echo "FAIL: #1964 current wrongly deleted on a post-#1964 downgrade"; exit 1; }
    [ -e "$DROPIN" ] || { echo "FAIL: #1964 drop-in wrongly removed on a post-#1964 downgrade"; exit 1; }
}

# A hardened->hardened downgrade at or above the staged-gen floor keeps
# staged-gen/ (the incoming package manages it).
scenario_downgrade_keeps_staged_gen_at_floor() {
    build_hardened "1.0.0"
    "$ROOT/postrm" upgrade "0.0.4200"
    [ -d "$STAGED_GEN" ] || { echo "FAIL: staged-gen/ removed on an at-floor (>=#1981) downgrade"; exit 1; }
}

# An empty/unparsable $2 leaves staged-gen/ intact (safe-on-ambiguity).
scenario_downgrade_empty_version_keeps_staged_gen() {
    build_hardened "1.0.0"
    "$ROOT/postrm" upgrade ""
    [ -d "$STAGED_GEN" ] || { echo "FAIL: staged-gen/ removed on empty incoming version"; exit 1; }
}

# remove with a NON-empty .service.d (a foreign drop-in) removes only OUR
# drop-in and leaves the dir + foreign file intact (#1967 rmdir is best-effort).
scenario_remove_keeps_foreign_dropin() {
    build_hardened "1.0.0"
    foreign="$(dirname "$DROPIN")/99-operator.conf"
    echo "[Service]" > "$foreign"
    "$ROOT/postrm" remove
    [ -e "$DROPIN" ] && { echo "FAIL: our drop-in not removed"; exit 1; } || true
    [ -e "$foreign" ] || { echo "FAIL: foreign drop-in removed"; exit 1; }
    [ -d "$(dirname "$DROPIN")" ] || { echo "FAIL: non-empty .service.d rmdir'd"; exit 1; }
}

# remove on a legacy/never-seeded host (no drop-in present) is a clean no-op
# for the drop-in step (#1967 — must be safe if absent).
scenario_remove_no_dropin_ok() {
    mkdir -p "$STAGED" "$SBIN"
    for b in $BINS; do echo x > "$STAGED/$b"; ln -sf "$STAGED/$b" "$SBIN/$b"; done
    # No DROPIN, no versions/.
    "$ROOT/postrm" remove
    for b in $BINS; do
        [ -L "$SBIN/$b" ] && { echo "FAIL: legacy sbin $b not removed"; exit 1; } || true
    done
}

# #10758/#10751: prerm removes all legacy Requires edges before the generated
# debhelper stop hook, so stopping either boot fence cannot stop networkd or xpfd.
scenario_prerm_scrubs_legacy_requires_before_stop() {
    mkdir -p "$REQUIRES_DIR" "$XPFD_REQUIRES_DIR"
    ln -sf "/lib/systemd/system/xpf-transit-closed.service" "$REQUIRES_LINK"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$INPUT_REQUIRES_LINK"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$INPUT_XPFD_REQUIRES_LINK"
    patched_prerm
    "$ROOT/prerm" remove
    [ ! -e "$REQUIRES_LINK" ] && [ ! -L "$REQUIRES_LINK" ] || { echo "FAIL: transit .requires link not removed before generated stop hook"; exit 1; }
    [ ! -e "$INPUT_REQUIRES_LINK" ] && [ ! -L "$INPUT_REQUIRES_LINK" ] || { echo "FAIL: input .requires link not removed before generated stop hook"; exit 1; }
    [ ! -e "$INPUT_XPFD_REQUIRES_LINK" ] && [ ! -L "$INPUT_XPFD_REQUIRES_LINK" ] || { echo "FAIL: input xpfd .requires link not removed before generated stop hook"; exit 1; }
    [ ! -d "$REQUIRES_DIR" ] || { echo "FAIL: empty networkd .requires directory not removed by prerm"; exit 1; }
    [ ! -d "$XPFD_REQUIRES_DIR" ] || { echo "FAIL: empty xpfd .requires directory not removed by prerm"; exit 1; }
}

# #10758/#10751: postrm is a fallback for older maintainer-script flows, and
# must remove all three legacy symlinks and tear down the input barrier on apt remove.
scenario_postrm_scrubs_legacy_requires_link() {
    build_hardened "1.0.0"
    mkdir -p "$REQUIRES_DIR" "$XPFD_REQUIRES_DIR"
    ln -sf "/lib/systemd/system/xpf-transit-closed.service" "$REQUIRES_LINK"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$INPUT_REQUIRES_LINK"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$INPUT_XPFD_REQUIRES_LINK"
    "$ROOT/postrm" remove
    [ ! -e "$REQUIRES_LINK" ] && [ ! -L "$REQUIRES_LINK" ] || { echo "FAIL: transit .requires link not removed by postrm remove"; exit 1; }
    [ ! -e "$INPUT_REQUIRES_LINK" ] && [ ! -L "$INPUT_REQUIRES_LINK" ] || { echo "FAIL: input .requires link not removed by postrm remove"; exit 1; }
    [ ! -e "$INPUT_XPFD_REQUIRES_LINK" ] && [ ! -L "$INPUT_XPFD_REQUIRES_LINK" ] || { echo "FAIL: input xpfd .requires link not removed by postrm remove"; exit 1; }
    [ ! -d "$REQUIRES_DIR" ] || { echo "FAIL: empty networkd .requires directory not removed by postrm"; exit 1; }
    [ ! -d "$XPFD_REQUIRES_DIR" ] || { echo "FAIL: empty xpfd .requires directory not removed by postrm"; exit 1; }
    [ "$(cat "$INPUT_BARRIER_LOG")" = remove ] || { echo "FAIL: input barrier remove was not invoked by postrm"; exit 1; }
}

# downgrade to a pre-hardened package: drop-in removed, sbin repointed to
# staged, current deleted.
scenario_downgrade_to_prehardened() {
    build_hardened "0.0.5000+gaaaa"
    make_staged_prehardened
    # $2 is a pre-#1964 version (< the 0.0.4104 floor) -> genuine downgrade.
    "$ROOT/postrm" upgrade "0.0.4000+gbbbb"
    [ -e "$DROPIN" ] && { echo "FAIL: drop-in not removed"; exit 1; } || true
    # The .d dir must be rmdir'd when empty (exercises dirname "$DROPIN").
    [ -e "$(dirname "$DROPIN")" ] && { echo "FAIL: empty drop-in .d dir not removed"; exit 1; } || true
    for b in $BINS; do
        tgt=$(readlink "$SBIN/$b")
        [ "$tgt" = "$STAGED/$b" ] || { echo "FAIL: sbin $b -> $tgt, want staged"; exit 1; }
    done
    [ -e "$CURRENT" ] && { echo "FAIL: current not deleted"; exit 1; } || true
}

# upgrade to a newer hardened package ($2 >= floor): layout untouched.
scenario_upgrade_to_hardened_noop() {
    build_hardened "0.0.5000+gaaaa"
    # $2 is a post-#1964 version (>= the 0.0.4104 floor) -> NOT a downgrade.
    "$ROOT/postrm" upgrade "0.0.5500+gbbbb"
    [ -e "$DROPIN" ] || { echo "FAIL: drop-in removed on hardened->hardened"; exit 1; }
    for b in $BINS; do
        tgt=$(readlink "$SBIN/$b")
        [ "$tgt" = "$CURRENT/$b" ] || { echo "FAIL: sbin $b repointed on hardened->hardened ($tgt)"; exit 1; }
    done
    [ -L "$CURRENT" ] || { echo "FAIL: current deleted on hardened->hardened"; exit 1; }
}

# operator-repointed sbin link is NOT removed (not owned).
scenario_remove_skips_foreign_link() {
    build_hardened "1.0.0"
    cat > "$ROOT/foreign-xpfd" <<EOF
#!/bin/sh
echo called > "$ROOT/foreign-called"
EOF
    chmod +x "$ROOT/foreign-xpfd"
    ln -sf "$ROOT/foreign-xpfd" "$SBIN/xpfd"
    "$ROOT/postrm" remove
    [ "$(readlink "$SBIN/xpfd")" = "$ROOT/foreign-xpfd" ] || { echo "FAIL: removed a foreign sbin link"; exit 1; }
    [ ! -e "$ROOT/foreign-called" ] || { echo "FAIL: invoked an operator-repointed xpfd"; exit 1; }
}

# legacy direct-to-staged sbin links are still removed (back-compat).
scenario_remove_legacy_links() {
    mkdir -p "$STAGED" "$SBIN"
    for b in $BINS; do echo x > "$STAGED/$b"; ln -sf "$STAGED/$b" "$SBIN/$b"; done
    "$ROOT/postrm" remove
    for b in $BINS; do
        [ -L "$SBIN/$b" ] && { echo "FAIL: legacy sbin $b not removed"; exit 1; } || true
    done
}

# downgrade must NOT clobber a foreign/operator-repointed sbin link (Codex).
scenario_downgrade_skips_foreign_link() {
    build_hardened "0.0.5000+gaaaa"
    make_staged_prehardened
    # Operator repointed xpfd elsewhere; the others stay package-owned.
    ln -sf "/opt/custom/xpfd" "$SBIN/xpfd"
    # $2 < floor -> genuine pre-#1964 downgrade.
    "$ROOT/postrm" upgrade "0.0.4000+gbbbb"
    [ "$(readlink "$SBIN/xpfd")" = "/opt/custom/xpfd" ] || { echo "FAIL: downgrade clobbered a foreign sbin link"; exit 1; }
    # The owned ones are repointed to staged.
    for b in cli xpf-userspace-dp xpf-day0-config; do
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || { echo "FAIL: owned sbin $b not repointed to staged"; exit 1; }
    done
}

# === #1985 regression scenarios: downgrade decision is EXEC-FREE + version-keyed ===

# CORE #1985 BUG CASE: a real UPGRADE ($2 >= the 0.0.4104 floor) whose staged
# xpfd cannot EXEC (dynamic-link error / corruption / arch mismatch) must NOT
# be misclassified as a pre-#1964 downgrade. The version arg says "upgrade",
# so the layout MUST survive regardless of the staged binary's health. The old
# exec-probe gate tore the runtime down here.
scenario_upgrade_nonexecable_staged_survives() {
    build_hardened "0.0.5000+gaaaa"
    # Staged xpfd present and STILL marked executable, but unrunnable: a file
    # with a bogus ELF magic + the exec bit set exec()s to ENOEXEC ("Exec
    # format error") (Copilot). This is the true #1985 failure mode -- a
    # binary the OLD code probed with `[ -x ] && "$STAGED/xpfd" ...` that
    # PASSES the -x test but fails to actually run (dynamic-link error /
    # corruption / arch mismatch). The version-floor gate never execs it;
    # only $2 matters.
    printf '\177ELF\001bogus-unrunnable' > "$STAGED/xpfd"
    chmod +x "$STAGED/xpfd"
    [ -x "$STAGED/xpfd" ] || { echo "FAIL: precondition: staged xpfd should be -x (executable bit set)"; exit 1; }
    "$ROOT/postrm" upgrade "0.0.5500+gbbbb"
    [ -e "$DROPIN" ] || { echo "FAIL: drop-in removed on upgrade w/ non-execable staged xpfd"; exit 1; }
    [ -e "$(dirname "$DROPIN")" ] || { echo "FAIL: .service.d removed on upgrade w/ non-execable staged xpfd"; exit 1; }
    [ -L "$CURRENT" ] || { echo "FAIL: current deleted on upgrade w/ non-execable staged xpfd"; exit 1; }
    for b in $BINS; do
        tgt=$(readlink "$SBIN/$b")
        [ "$tgt" = "$CURRENT/$b" ] || { echo "FAIL: sbin $b repointed on upgrade ($tgt) w/ non-execable staged xpfd"; exit 1; }
    done
}

# A hardened->hardened DOWNGRADE ($2 lower but still >= floor) where the staged
# xpfd cannot exec also keeps the layout: $2 is above the floor, so it is not a
# pre-#1964 downgrade.
scenario_downgrade_hardened_nonexecable_survives() {
    build_hardened "0.0.5500+gaaaa"
    # Executable bit set but unrunnable (bogus ELF magic -> ENOEXEC), same as
    # the upgrade scenario (Copilot): exercises the real "executable but
    # cannot exec" case, not the [ -x ] short-circuit.
    printf '\177ELF\001bogus-unrunnable' > "$STAGED/xpfd"
    chmod +x "$STAGED/xpfd"
    "$ROOT/postrm" upgrade "0.0.5000+gbbbb"
    [ -e "$DROPIN" ] || { echo "FAIL: drop-in removed on hardened->hardened downgrade w/ non-execable staged xpfd"; exit 1; }
    [ -L "$CURRENT" ] || { echo "FAIL: current deleted on hardened->hardened downgrade w/ non-execable staged xpfd"; exit 1; }
}

# A genuine pre-#1964 downgrade is detected by $2 < floor even when the staged
# binary EXECs fine -- the gate no longer trusts (or runs) exec at all. The
# staged xpfd here is a perfectly runnable pre-hardened binary; the layout must
# still be torn down because $2 is below the floor.
scenario_downgrade_below_floor_execable_tears_down() {
    build_hardened "0.0.5000+gaaaa"
    make_staged_prehardened   # runnable pre-hardened binary
    [ -x "$STAGED/xpfd" ] || { echo "FAIL: precondition: staged xpfd should be execable"; exit 1; }
    "$ROOT/postrm" upgrade "0.0.4000+gbbbb"
    [ -e "$DROPIN" ] && { echo "FAIL: drop-in not removed on below-floor downgrade"; exit 1; } || true
    [ -e "$(dirname "$DROPIN")" ] && { echo "FAIL: empty .service.d not removed on below-floor downgrade"; exit 1; } || true
    for b in $BINS; do
        tgt=$(readlink "$SBIN/$b")
        [ "$tgt" = "$STAGED/$b" ] || { echo "FAIL: sbin $b -> $tgt, want staged on below-floor downgrade"; exit 1; }
    done
    [ -e "$CURRENT" ] && { echo "FAIL: current not deleted on below-floor downgrade"; exit 1; } || true
}

# Boundary: $2 exactly AT the floor is the first hardened version -> NOT a
# pre-#1964 downgrade -> layout survives (the comparison is strictly less-than).
scenario_upgrade_at_floor_survives() {
    build_hardened "0.0.5000+gaaaa"
    "$ROOT/postrm" upgrade "0.0.4104"
    [ -e "$DROPIN" ] || { echo "FAIL: drop-in removed at exactly the floor version"; exit 1; }
    [ -L "$CURRENT" ] || { echo "FAIL: current deleted at exactly the floor version"; exit 1; }
}

# Empty $2 (should not happen on a normal upgrade, but be defensive): SAFE
# default is to leave the layout intact, never tear down.
scenario_upgrade_empty_version_survives() {
    build_hardened "0.0.5000+gaaaa"
    "$ROOT/postrm" upgrade ""
    [ -e "$DROPIN" ] || { echo "FAIL: drop-in removed on empty \$2"; exit 1; }
    [ -L "$CURRENT" ] || { echo "FAIL: current deleted on empty \$2"; exit 1; }
}

# Unparsable $2: dpkg --compare-versions errors (status 2); SAFE default is to
# leave the layout intact (only a confirmed lt comparison tears down).
scenario_upgrade_unparsable_version_survives() {
    build_hardened "0.0.5000+gaaaa"
    "$ROOT/postrm" upgrade "not a version!!"
    [ -e "$DROPIN" ] || { echo "FAIL: drop-in removed on unparsable \$2"; exit 1; }
    [ -L "$CURRENT" ] || { echo "FAIL: current deleted on unparsable \$2"; exit 1; }
}

# Below-floor $2 but NO hardened layout present (legacy/never-seeded host, no
# versions/current): the AND guard short-circuits -> clean no-op under set -e.
scenario_downgrade_below_floor_no_layout_noop() {
    mkdir -p "$STAGED" "$SBIN"
    for b in $BINS; do echo x > "$STAGED/$b"; ln -sf "$STAGED/$b" "$SBIN/$b"; done
    "$ROOT/postrm" upgrade "0.0.4000+gbbbb"
    for b in $BINS; do
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || { echo "FAIL: legacy sbin $b disturbed on below-floor no-layout upgrade"; exit 1; }
    done
}

# === #1997 regression: crash mid-teardown -> postrm RERUN completes drop-in cleanup ===

# Reconstruct the EXACT on-disk state left by a kill mid-downgrade-teardown,
# AFTER `rm versions/current` but BEFORE the drop-in was removed: current is
# gone, the drop-in still exists, and sbin is already repointed to staged (the
# repoint ran first). This is the orphan window the bug left behind. A postrm
# RERUN of the same pre-#1964 downgrade MUST finish the job: remove the
# orphaned 10-xpf-version.conf (and rmdir the empty .service.d), without
# tripping over the now-absent current. Before #1997 the rerun saw current
# gone, took the false branch on the versions/current-only guard, and left the
# orphan drop-in pinning a stale ExecStart.
build_crashed_midteardown() {
    # Start from a full pre-#1964 downgrade source state, then simulate the
    # crash: sbin already repointed to staged, current already removed, drop-in
    # still present.
    build_hardened "0.0.5000+gaaaa"
    make_staged_prehardened
    # Step 1 of the teardown already ran: sbin points at staged.
    for b in $BINS; do ln -sf "$STAGED/$b" "$SBIN/$b"; done
    # Step "rm current" already ran: current is gone.
    rm -f "$CURRENT"
    # The drop-in removal had NOT run yet: orphan still on disk.
    [ -e "$DROPIN" ] || { echo "FAIL: precondition: drop-in should still exist before rerun"; exit 1; }
    [ -e "$CURRENT" ] && { echo "FAIL: precondition: current should already be gone"; exit 1; } || true
}

scenario_rerun_after_crash_removes_orphan_dropin() {
    build_crashed_midteardown
    # Rerun the SAME pre-#1964 downgrade postrm.
    "$ROOT/postrm" upgrade "0.0.4000+gbbbb"
    [ -e "$DROPIN" ] && { echo "FAIL: rerun did not remove the orphan drop-in"; exit 1; } || true
    [ -e "$(dirname "$DROPIN")" ] && { echo "FAIL: rerun did not rmdir the empty .service.d"; exit 1; } || true
    # sbin stays repointed to staged (idempotent).
    for b in $BINS; do
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || { echo "FAIL: sbin $b not at staged after rerun"; exit 1; }
    done
    # current stays gone.
    [ -e "$CURRENT" ] && { echo "FAIL: current resurrected on rerun"; exit 1; } || true
}

# NON-TAUTOLOGY PROOF: synthesize the PRE-#1997 (buggy) postrm by patching the
# fixed script back to the old behavior — guard on versions/current ALONE and
# delete current BEFORE the drop-in removal — then run the SAME rerun scenario
# and assert it LEAVES the orphan. This proves scenario_rerun_after_crash_*
# discriminates the fix: it FAILS on the old order/guard and PASSES on the new
# one. If a future edit makes the new guard accidentally equivalent to the old
# one, this scenario starts failing (the old script would no longer leave an
# orphan), flagging the regression.
patched_postrm_oldbug() {
    # Reproduce the pre-#1997 two defects on top of the patched temp postrm:
    #   1. drop the `|| [ -e "$DROPIN" ]` arm from the presence guard, AND
    #   2. restore the old step order (rm current, THEN remove_runtime_dropin),
    # by replacing the whole teardown if-body with the historical sequence.
    # We do it with awk so the rewrite is robust to comment churn: between the
    # guard `if incoming_predates_hardened_layout` line and its closing `fi`,
    # emit the legacy body. SYNTH count is exported via a sentinel line so the
    # caller can FAIL LOUD if the pattern matched nothing (else the meta-test
    # would be tautological — synthesizing the SAME fixed script and "proving"
    # nothing). The guard-line match tolerates trailing whitespace after the
    # line-continuation backslash (Copilot): `&&[[:space:]]*\\[[:space:]]*$`
    # rather than anchoring `\\$` hard at EOL, so a stray trailing space does
    # not silently skip the rewrite.
    awk '
      BEGIN { in_block = 0; synth = 0 }
      /^[[:space:]]*if incoming_predates_hardened_layout "\$2" &&[[:space:]]*\\[[:space:]]*$/ {
        print "        if incoming_predates_hardened_layout \"$2\" && \\"
        print "           { [ -L \"$CURRENT\" ] || [ -e \"$CURRENT\" ]; }; then"
        print "            repoint_owned_sbin_to_staged"
        print "            rm -f \"$CURRENT\""
        print "            remove_runtime_dropin"
        print "        fi"
        in_block = 1
        synth = 1
        next
      }
      in_block == 1 {
        # Skip original body lines until the closing `fi` of the if-block.
        if ($0 ~ /^[[:space:]]*fi[[:space:]]*$/) { in_block = 0 }
        next
      }
      { print }
      END { print "# __OLDBUG_SYNTH__=" synth > "/dev/stderr" }
    ' "$ROOT/postrm" > "$ROOT/postrm.oldbug" 2> "$ROOT/postrm.oldbug.synth"
    chmod +x "$ROOT/postrm.oldbug"
}

scenario_oldbug_leaves_orphan_proves_nontautology() {
    build_crashed_midteardown
    patched_postrm_oldbug
    # The awk MUST have matched the guard line and rewritten the block. If it
    # synthesized nothing (pattern drift / trailing-ws regression), the
    # "old-bug" script would be identical to the fixed one and the proof would
    # be vacuous — fail loud.
    grep -q '__OLDBUG_SYNTH__=1' "$ROOT/postrm.oldbug.synth" || {
        echo "FAIL(non-tautology): awk did not match the guard line — no old-bug script was synthesized (the proof would be vacuous)"; exit 1; }
    # And the synthesized script must actually DIFFER from the fixed one.
    cmp -s "$ROOT/postrm" "$ROOT/postrm.oldbug" && {
        echo "FAIL(non-tautology): synthesized old-bug postrm is identical to the fixed postrm"; exit 1; } || true
    # Sanity: the synthesized old script must be valid shell.
    sh -n "$ROOT/postrm.oldbug" || { echo "FAIL: synthesized old-bug postrm has a syntax error"; exit 1; }
    "$ROOT/postrm.oldbug" upgrade "0.0.4000+gbbbb"
    # The OLD behavior: rerun sees current gone, guard is false, drop-in stays.
    [ -e "$DROPIN" ] || { echo "FAIL(non-tautology): old-bug postrm UNEXPECTEDLY removed the orphan drop-in — the rerun test would not discriminate the fix"; exit 1; }
}

# #10751: remove and purge must clear a stale handoff marker — per-boot
# runtime state that would otherwise make a same-boot reinstall skip the
# fresh-install barrier injection.
scenario_remove_and_purge_clear_handoff_marker() {
    build_hardened "1.0.0"
    MARKER="$ROOT/run/xpf/early-input-handoff.done"
    mkdir -p "$(dirname "$MARKER")"
    : > "$MARKER"
    "$ROOT/postrm" remove
    [ ! -e "$MARKER" ] || { echo "FAIL: remove left a stale handoff marker"; exit 1; }
    : > "$MARKER"
    "$ROOT/postrm" purge
    [ ! -e "$MARKER" ] || { echo "FAIL: purge left a stale handoff marker"; exit 1; }
}

# #11133: remove/purge delete only the marked installer-owned pin. Unmarked
# preferences remain administrator-owned and must survive both actions.
scenario_apt_pin_cleanup_marker_gated() {
    pin_marker='# xpf appliance channel pin; Managed by install.sh (#11133)'
    mkdir -p "$(dirname "$XPF_APT_PREF")"
    printf '%s\n' "$pin_marker" 'Package: xpf*' > "$XPF_APT_PREF"
    "$ROOT/postrm" remove
    [ ! -e "$XPF_APT_PREF" ] || { echo "FAIL: remove left marked apt pin"; exit 1; }
    printf '%s\n' "$pin_marker" 'Package: xpf*' > "$XPF_APT_PREF"
    "$ROOT/postrm" purge
    [ ! -e "$XPF_APT_PREF" ] || { echo "FAIL: purge left marked apt pin"; exit 1; }
    printf '%s\n' '# administrator preference' 'Package: xpf*' > "$XPF_APT_PREF"
    "$ROOT/postrm" remove
    [ "$(cat "$XPF_APT_PREF")" = "$(printf '%s\n' '# administrator preference' 'Package: xpf*')" ] \
        || { echo "FAIL: remove changed unmarked apt preferences"; exit 1; }
    "$ROOT/postrm" purge
    [ "$(cat "$XPF_APT_PREF")" = "$(printf '%s\n' '# administrator preference' 'Package: xpf*')" ] \
        || { echo "FAIL: purge changed unmarked apt preferences"; exit 1; }
}


# === #19525: real deb-systemd-helper + DPKG_ROOT boot-fence lifecycle ===
#
# Exercises the REAL debian/xpf.prerm, debian/xpf.postrm, and debian/xpf.postinst
# spliced with Debian debhelper's real postinst-systemd-enable, prerm-systemd,
# and postrm-systemd snippets against the real /usr/bin/deb-systemd-helper
# operating inside an isolated DPKG_ROOT tree containing the real unit files
# (scripts/image/xpf-transit-closed.service, scripts/image/xpf-input-closed.service).

build_dsh_lifecycle_env() {
    command -v deb-systemd-helper >/dev/null 2>&1 || {
        echo "FAIL: real deb-systemd-helper binary not found in PATH (#19525 test requires it)" >&2
        exit 1
    }
    DPKG_ROOT="$ROOT/dpkgroot"
    export DPKG_ROOT
    DPKG_MAINTSCRIPT_PACKAGE=xpf
    export DPKG_MAINTSCRIPT_PACKAGE

    DSH_UNITS_DIR="$DPKG_ROOT/usr/lib/systemd/system"
    DSH_ETC="$DPKG_ROOT/etc/systemd/system"
    DSH_STATE="$DPKG_ROOT/var/lib/systemd/deb-systemd-helper-enabled"
    DSH_TRANSIT_WANTS="$DSH_ETC/sysinit.target.wants/xpf-transit-closed.service"
    DSH_TRANSIT_REQ="$DSH_ETC/systemd-networkd.service.requires/xpf-transit-closed.service"
    DSH_INPUT_WANTS="$DSH_ETC/sysinit.target.wants/xpf-input-closed.service"
    DSH_INPUT_NET_REQ="$DSH_ETC/systemd-networkd.service.requires/xpf-input-closed.service"
    DSH_INPUT_XPFD_REQ="$DSH_ETC/xpfd.service.requires/xpf-input-closed.service"
    DSH_CALL_LOG="$ROOT/dsh-service-calls.log"
    : > "$DSH_CALL_LOG"

    mkdir -p "$DSH_UNITS_DIR" "$DSH_ETC" "$ROOT/bin" "$ROOT/etc/xpf"
    # Cluster marker keeps postinst stage-only so we exercise the exact
    # postinst configure -> debhelper systemd enablement path cleanly.
    : > "$ROOT/etc/xpf/node-id"
    build_hardened "0.0.5000+gaaaa"
    # Extend the staged xpfd stub so postinst configure "" (seed-runtime) and
    # configure <old-ver> (publish-generation) both succeed cleanly in $ROOT.
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    seed-runtime)       exit 0 ;;
    publish-generation) exit 0 ;;
    upgrade)            exit 0 ;;
    transit-barrier)    exit 0 ;;
    input-barrier)      exit 0 ;;
    version)            echo "xpfd 0.0.5000+gaaaa (commit x, built y)"; exit 0 ;;
    *)                  exit 0 ;;
esac
EOF
    chmod +x "$STAGED/xpfd"

    # Recording shims for systemctl / deb-systemd-invoke in $ROOT/bin so any
    # accidental live start of either boot-fence unit is caught immediately.
    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$DSH_CALL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"

    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$DSH_CALL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"

    dsh_unpack_units

    # Build the real maintainer scripts with debhelper's systemd snippets spliced
    # at #DEBHELPER#. Notice SYSTEMD_ETC_DIR and DSH_ENABLED_DIR are left using
    # the real ${DPKG_ROOT:-} production code path!
    awk -v call_log="$DSH_CALL_LOG" '
      /^[[:space:]]*#DEBHELPER#[[:space:]]*$/ {
        print "if [ \"$1\" = \"remove\" ]; then"
        print "    test ! -L \"$TRANSIT_CLOSED_REQUIRES_LINK\" && test ! -L \"$INPUT_CLOSED_REQUIRES_LINK\" && test ! -L \"$INPUT_CLOSED_XPFD_REQUIRES_LINK\" || { echo \"FAIL: .requires link remained before stop hook\"; exit 1; }"
        print "    echo \"prerm-stop-hook\" >> \"" call_log "\""
        print "    if [ -z \"${DPKG_ROOT:-}\" ] && [ -d /run/systemd/system ]; then"
        print "        deb-systemd-invoke stop '\''xpf-transit-closed.service'\'' '\''xpf-input-closed.service'\'' >/dev/null || true"
        print "    fi"
        print "fi"
        next
      }
      { print }
    ' "$PRERM" > "$ROOT/dsh-prerm"
    chmod +x "$ROOT/dsh-prerm"

    # Patch non-DPKG_ROOT paths in postrm (STAGED/SBIN/VERSIONS/etc.) while
    # preserving SYSTEMD_ETC_DIR and DSH_ENABLED_DIR using ${DPKG_ROOT:-}.
    awk '
      /^[[:space:]]*#DEBHELPER#[[:space:]]*$/ {
        print "if [ \"$1\" = \"purge\" ]; then"
        print "    deb-systemd-helper purge '\''xpf-transit-closed.service'\'' '\''xpf-input-closed.service'\'' >/dev/null || true"
        print "fi"
        next
      }
      { print }
    ' "$ROOT/postrm" > "$ROOT/dsh-postrm"
    chmod +x "$ROOT/dsh-postrm"

    # Patch non-DPKG_ROOT paths in postinst and splice the exact debhelper
    # postinst-systemd-enable autoscript for both --no-start boot-fence units.
    sed \
      -e "s#^STAGED=.*#STAGED=$ROOT/usr/local/share/xpf/staged#" \
      -e "s#^SBIN=.*#SBIN=$ROOT/usr/local/sbin#" \
      -e "s#^XPF_RUN_DIR=.*#XPF_RUN_DIR=$ROOT/run/xpf#" \
      -e "s#^XPF_VERSIONS_DIR=.*#XPF_VERSIONS_DIR=$ROOT/var/lib/xpf/versions#" \
      -e "s#^XPF_UPGRADE_STATUS=.*#XPF_UPGRADE_STATUS=$ROOT/var/lib/xpf/upgrade-deferred#" \
      -e "s#^XPF_UPGRADE_STATUS_UNREADABLE=.*#XPF_UPGRADE_STATUS_UNREADABLE=$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable#" \
      -e "s#^XPF_RC_REINSTALL_MARKER=.*#XPF_RC_REINSTALL_MARKER=$ROOT/var/lib/xpf/.rc-reinstall#" \
      -e "s#^APT_FLOOR_CHECK_SRC=.*#APT_FLOOR_CHECK_SRC=$ROOT/usr/local/lib/xpf/apt-binary-floor-check#" \
      -e "s#^APT_FLOOR_CHECK_PERSIST=.*#APT_FLOOR_CHECK_PERSIST=$ROOT/var/lib/xpf/apt-binary-floor-check#" \
      -e "s#^XPF_PROC_DIR=.*#XPF_PROC_DIR=$ROOT/proc#" \
      -e "s#^XPF_SYSTEMD_SYSCTL=.*#XPF_SYSTEMD_SYSCTL=$ROOT/usr/lib/systemd/systemd-sysctl#" \
      -e "s#^XPF_SYSTEMD_SYSCTL_FALLBACK=.*#XPF_SYSTEMD_SYSCTL_FALLBACK=$ROOT/lib/systemd/systemd-sysctl#" \
      -e "s#^XPF_POLICY_RC_D=.*#XPF_POLICY_RC_D=$ROOT/usr/sbin/policy-rc.d#" \
      -e "s#^\([[:space:]]*\)CURRENT_DIR=.*#\1CURRENT_DIR=$ROOT/var/lib/xpf/versions/current#" \
      -e "s#/run/xpf/upgrade.lock#$ROOT/run/xpf/upgrade.lock#g" \
      -e "s#/etc/xpf/node-id#$ROOT/etc/xpf/node-id#g" \
      -e "s#/etc/xpf/appliance#$ROOT/etc/xpf/appliance#g" \
      -e "s#/etc/xpf/\.configdb#$ROOT/etc/xpf/.configdb#g" \
      -e "s#^XPF_NODE_ID_FILE=.*#XPF_NODE_ID_FILE=$ROOT/etc/xpf/node-id#" \
      -e "s#^XPF_CONFIGDB_DIR=.*#XPF_CONFIGDB_DIR=$ROOT/etc/xpf/.configdb#" \
      -e "s#/run/systemd/system#$ROOT/run/systemd/system#g" \
      "$POSTINST" > "$ROOT/dsh-postinst.raw"

    awk '
      /^[[:space:]]*#DEBHELPER#[[:space:]]*$/ {
        print "if [ \"$1\" = \"configure\" ] || [ \"$1\" = \"abort-upgrade\" ] || [ \"$1\" = \"abort-deconfigure\" ] || [ \"$1\" = \"abort-remove\" ]; then"
        print "    for _u in xpf-transit-closed.service xpf-input-closed.service; do"
        print "        deb-systemd-helper unmask \"$_u\" >/dev/null || true"
        print "        if deb-systemd-helper --quiet was-enabled \"$_u\"; then"
        print "            deb-systemd-helper enable \"$_u\" >/dev/null || true"
        print "        else"
        print "            deb-systemd-helper update-state \"$_u\" >/dev/null || true"
        print "        fi"
        print "    done"
        print "fi"
        next
      }
      { print }
    ' "$ROOT/dsh-postinst.raw" > "$ROOT/dsh-postinst"
    rm -f "$ROOT/dsh-postinst.raw"
    chmod +x "$ROOT/dsh-postinst"
}

dsh_unpack_units() {
    mkdir -p "$DSH_UNITS_DIR"
    cp "$UNIT_DIR/xpf-transit-closed.service" "$DSH_UNITS_DIR/xpf-transit-closed.service"
    cp "$UNIT_DIR/xpf-input-closed.service" "$DSH_UNITS_DIR/xpf-input-closed.service"
}

dsh_delete_units() {
    rm -f "$DSH_UNITS_DIR/xpf-transit-closed.service" "$DSH_UNITS_DIR/xpf-input-closed.service"
}

dsh_assert_all_enabled() {
    _ctx="$1"
    for _l in "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ -L "$_l" ] || { echo "FAIL($_ctx): missing symlink $_l"; exit 1; }
    done
    deb-systemd-helper --quiet was-enabled xpf-transit-closed.service || {
        echo "FAIL($_ctx): deb-systemd-helper was-enabled false for xpf-transit-closed.service"; exit 1; }
    deb-systemd-helper --quiet is-enabled xpf-transit-closed.service || {
        echo "FAIL($_ctx): deb-systemd-helper is-enabled false for xpf-transit-closed.service"; exit 1; }
    deb-systemd-helper --quiet was-enabled xpf-input-closed.service || {
        echo "FAIL($_ctx): deb-systemd-helper was-enabled false for xpf-input-closed.service"; exit 1; }
    deb-systemd-helper --quiet is-enabled xpf-input-closed.service || {
        echo "FAIL($_ctx): deb-systemd-helper is-enabled false for xpf-input-closed.service"; exit 1; }
}

dsh_assert_no_live_fence_start() {
    _ctx="$1"
    if grep -E '(start|restart|enable --now).*xpf-(transit|input)-closed' "$DSH_CALL_LOG" >/dev/null 2>&1; then
        echo "FAIL($_ctx): boot-fence unit was started live during upgrade/reinstall:"
        cat "$DSH_CALL_LOG"
        exit 1
    fi
}

# (a) Core #19525: enabled -> apt remove -> apt install (reinstall) -> upgrade
# restores all three .requires symlinks and deb-systemd-helper enabled state
# without starting either fence live.
scenario_dsh_remove_reinstall_restores_boot_fence_requires() {
    build_dsh_lifecycle_env
    # 1. Fresh install
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh-install"

    # 2. apt remove xpf (leaving config-files / rc state)
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    # #10758: .requires links gone, sysinit.target.wants preserved
    [ ! -L "$DSH_TRANSIT_REQ" ] && [ ! -L "$DSH_INPUT_NET_REQ" ] && [ ! -L "$DSH_INPUT_XPFD_REQ" ] || {
        echo "FAIL(remove): .requires link survived remove"; exit 1; }
    [ -L "$DSH_TRANSIT_WANTS" ] && [ -L "$DSH_INPUT_WANTS" ] || {
        echo "FAIL(remove): sysinit.target.wants link unexpectedly deleted on remove"; exit 1; }
    # deb-systemd-helper still considers both units was-enabled
    deb-systemd-helper --quiet was-enabled xpf-transit-closed.service || {
        echo "FAIL(remove): was-enabled flipped false on remove for transit fence"; exit 1; }
    deb-systemd-helper --quiet was-enabled xpf-input-closed.service || {
        echo "FAIL(remove): was-enabled flipped false on remove for input fence"; exit 1; }

    # 3. apt install xpf (reinstall from rc state: postinst configure <old-ver>)
    : > "$DSH_CALL_LOG"
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    dsh_assert_all_enabled "reinstall"
    dsh_assert_no_live_fence_start "reinstall"

    # 4. Subsequent apt upgrade keeps all three .requires links + state intact
    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    dsh_assert_all_enabled "post-reinstall-upgrade"
    dsh_assert_no_live_fence_start "post-reinstall-upgrade"
}

# (a2) Same remove+reinstall lifecycle with $has_systemctl=1 inside DPKG_ROOT
# (matching a real Ubuntu host where /usr/bin/systemctl exists in target root).
scenario_dsh_remove_reinstall_with_systemctl_present() {
    build_dsh_lifecycle_env
    REAL_SYSTEMCTL=$(command -v systemctl || true)
    [ -n "$REAL_SYSTEMCTL" ] || { echo "FAIL: real systemctl not found"; exit 1; }
    # Provide an executable /usr/bin/systemctl inside DPKG_ROOT so
    # deb-systemd-helper takes its $has_systemctl branch.
    mkdir -p "$DPKG_ROOT/usr/bin"
    cat > "$DPKG_ROOT/usr/bin/systemctl" <<EOF
#!/bin/sh
exec "$REAL_SYSTEMCTL" "\$@"
EOF
    chmod +x "$DPKG_ROOT/usr/bin/systemctl"
    # Replace $ROOT/bin/systemctl shim with a logging wrapper around real
    # systemctl so deb-systemd-helper's `systemctl --root=... preset` works.
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$DSH_CALL_LOG"
exec "$REAL_SYSTEMCTL" "\$@"
EOF
    chmod +x "$ROOT/bin/systemctl"

    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "has-systemctl-fresh"

    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove

    : > "$DSH_CALL_LOG"
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    dsh_assert_all_enabled "has-systemctl-reinstall"
    dsh_assert_no_live_fence_start "has-systemctl-reinstall"
}

# (a3) Reinstall/upgrade after a pre-#19525 prerm deleted the .requires symlinks
# without updating .dsh-also or per-link statefiles: new postinst repairs state
# before #DEBHELPER# and restores all three .requires symlinks.
scenario_dsh_legacy_prerm_remove_then_new_postinst_repairs_requires() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    # Simulate pre-#19525 prerm remove: delete only the 3 .requires symlinks,
    # leaving .dsh-also and per-link statefiles stale.
    rm -f "$DSH_TRANSIT_REQ" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"
    rmdir "$(dirname "$DSH_TRANSIT_REQ")" "$(dirname "$DSH_INPUT_XPFD_REQ")" 2>/dev/null || true
    # Prove the pre-fix state actually trips deb-systemd-helper was-enabled!
    if deb-systemd-helper --quiet was-enabled xpf-transit-closed.service; then
        echo "FAIL(precondition): expected was-enabled false after pre-#19525 remove"; exit 1
    fi
    if deb-systemd-helper --quiet was-enabled xpf-input-closed.service; then
        echo "FAIL(precondition): expected was-enabled false after pre-#19525 remove"; exit 1
    fi

    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    dsh_assert_all_enabled "legacy-prerm-repair"
    dsh_assert_no_live_fence_start "legacy-prerm-repair"
}

# (a4) Direct debian/xpf.postrm fallback path: when a pre-#10758 prerm is
# skipped and postrm remove scrubs the .requires links + syncs .dsh-also,
# subsequent reinstall restores all three .requires links without live starts.
scenario_dsh_postrm_fallback_syncs_state_and_reinstall_restores() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "postrm-fallback-fresh"

    # Skip dsh-prerm; let dsh-postrm remove perform the fallback scrub + sync.
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    [ ! -L "$DSH_TRANSIT_REQ" ] && [ ! -L "$DSH_INPUT_NET_REQ" ] && [ ! -L "$DSH_INPUT_XPFD_REQ" ] || {
        echo "FAIL(postrm-fallback): .requires link survived postrm remove"; exit 1; }
    [ -L "$DSH_TRANSIT_WANTS" ] && [ -L "$DSH_INPUT_WANTS" ] || {
        echo "FAIL(postrm-fallback): sysinit.target.wants deleted by postrm remove"; exit 1; }
    deb-systemd-helper --quiet was-enabled xpf-transit-closed.service || {
        echo "FAIL(postrm-fallback): postrm remove flipped transit was-enabled false"; exit 1; }
    deb-systemd-helper --quiet was-enabled xpf-input-closed.service || {
        echo "FAIL(postrm-fallback): postrm remove flipped input was-enabled false"; exit 1; }

    : > "$DSH_CALL_LOG"
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    dsh_assert_all_enabled "postrm-fallback-reinstall"
    dsh_assert_no_live_fence_start "postrm-fallback-reinstall"
}

# (b1) Admin intentionally disabled both boot-fence units (`systemctl disable`,
# removing sysinit.target.wants + .requires while .dsh-also remains): neither
# upgrade nor remove+reinstall may restore the links.
scenario_dsh_admin_disabled_not_restored_on_upgrade_or_reinstall() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    # Simulate `systemctl disable xpf-transit-closed.service xpf-input-closed.service`
    rm -f "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" \
          "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"

    # Normal upgrade must keep both disabled.
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    for _l in "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] || { echo "FAIL(disabled-upgrade): restored $_l for admin-disabled unit"; exit 1; }
    done
    if deb-systemd-helper --quiet was-enabled xpf-transit-closed.service; then
        echo "FAIL(disabled-upgrade): transit fence flipped enabled"; exit 1
    fi
    if deb-systemd-helper --quiet was-enabled xpf-input-closed.service; then
        echo "FAIL(disabled-upgrade): input fence flipped enabled"; exit 1
    fi

    # remove + reinstall must also keep both disabled.
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    for _l in "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] || { echo "FAIL(disabled-reinstall): restored $_l for admin-disabled unit"; exit 1; }
    done
    if deb-systemd-helper --quiet was-enabled xpf-transit-closed.service; then
        echo "FAIL(disabled-reinstall): transit fence flipped enabled"; exit 1
    fi
    if deb-systemd-helper --quiet was-enabled xpf-input-closed.service; then
        echo "FAIL(disabled-reinstall): input fence flipped enabled"; exit 1
    fi
}

# (b2) Admin disabled ONLY xpf-transit-closed.service while leaving
# xpf-input-closed.service enabled: remove+reinstall keeps transit disabled
# and restores both input .requires links.
scenario_dsh_admin_disabled_one_unit_restores_only_enabled_unit() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    # Admin disables only xpf-transit-closed.service.
    rm -f "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ"

    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"

    [ ! -L "$DSH_TRANSIT_WANTS" ] && [ ! -L "$DSH_TRANSIT_REQ" ] || {
        echo "FAIL(partial-disable): restored disabled xpf-transit-closed links"; exit 1; }
    if deb-systemd-helper --quiet was-enabled xpf-transit-closed.service; then
        echo "FAIL(partial-disable): disabled transit fence flipped enabled"; exit 1
    fi
    [ -L "$DSH_INPUT_WANTS" ] && [ -L "$DSH_INPUT_NET_REQ" ] && [ -L "$DSH_INPUT_XPFD_REQ" ] || {
        echo "FAIL(partial-disable): failed to restore enabled xpf-input-closed links"; exit 1; }
    deb-systemd-helper --quiet was-enabled xpf-input-closed.service || {
        echo "FAIL(partial-disable): enabled input fence lost was-enabled state"; exit 1; }
    deb-systemd-helper --quiet is-enabled xpf-input-closed.service || {
        echo "FAIL(partial-disable): enabled input fence lost is-enabled state"; exit 1; }
}

# (b3) Admin masked a boot-fence unit (/etc/systemd/system/<unit> -> /dev/null):
# covers all three paths so RequiredBy= is never re-coupled to a masked unit:
#   - Legacy rm -f + mask + postinst configure
#   - Path A: masked BEFORE apt remove -> prerm/postrm remove -> postinst configure
#   - Path B: masked AFTER apt remove (while in rc state) -> postinst configure
scenario_dsh_admin_masked_unit_not_restored() {
    # Legacy path: stale .dsh-also after pre-#19525 rm + admin mask.
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "masked-legacy-fresh"
    rm -f "$DSH_TRANSIT_REQ"
    ln -sf /dev/null "$DSH_ETC/xpf-transit-closed.service"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    [ ! -L "$DSH_TRANSIT_REQ" ] || {
        echo "FAIL(masked-legacy): restored .requires link for admin-masked unit"; exit 1; }
    [ "$(readlink "$DSH_ETC/xpf-transit-closed.service")" = "/dev/null" ] || {
        echo "FAIL(masked-legacy): disturbed admin /dev/null mask"; exit 1; }

    # Path A: unit masked BEFORE apt remove -> reinstall.
    rm -rf "$DPKG_ROOT"
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "masked-pathA-fresh"
    ln -sf /dev/null "$DSH_ETC/xpf-transit-closed.service"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    [ ! -L "$DSH_TRANSIT_REQ" ] || {
        echo "FAIL(masked-pathA): prerm/postrm failed to remove .requires link (#10758)"; exit 1; }
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    [ ! -L "$DSH_TRANSIT_REQ" ] || {
        echo "FAIL(masked-pathA): reinstall restored .requires link for pre-remove masked unit"; exit 1; }
    [ "$(readlink "$DSH_ETC/xpf-transit-closed.service")" = "/dev/null" ] || {
        echo "FAIL(masked-pathA): disturbed admin /dev/null mask"; exit 1; }
    # Unmasked sibling unit still restores cleanly.
    [ -L "$DSH_INPUT_WANTS" ] && [ -L "$DSH_INPUT_NET_REQ" ] && [ -L "$DSH_INPUT_XPFD_REQ" ] || {
        echo "FAIL(masked-pathA): unmasked input fence did not restore on reinstall"; exit 1; }

    # Path B: unit masked AFTER apt remove (during rc state) -> reinstall.
    rm -rf "$DPKG_ROOT"
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "masked-pathB-fresh"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    ln -sf /dev/null "$DSH_ETC/xpf-transit-closed.service"
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.5000+gaaaa"
    [ ! -L "$DSH_TRANSIT_REQ" ] || {
        echo "FAIL(masked-pathB): reinstall restored .requires link for rc-masked unit"; exit 1; }
    [ "$(readlink "$DSH_ETC/xpf-transit-closed.service")" = "/dev/null" ] || {
        echo "FAIL(masked-pathB): disturbed admin /dev/null mask"; exit 1; }
    [ -L "$DSH_INPUT_WANTS" ] && [ -L "$DSH_INPUT_NET_REQ" ] && [ -L "$DSH_INPUT_XPFD_REQ" ] || {
        echo "FAIL(masked-pathB): unmasked input fence did not restore on reinstall"; exit 1; }
}

# (c) Full normal apt upgrade (prerm upgrade -> postrm upgrade -> postinst
# configure) at >= INPUT_FENCE_FLOOR preserves all three .requires links and
# enabled state without starting either fence live.
scenario_dsh_normal_upgrade_preserves_requires_without_start() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" upgrade "0.0.20001+gbbbb"
    dsh_assert_all_enabled "normal-upgrade-after-prerm"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" upgrade "0.0.20001+gbbbb"
    dsh_assert_all_enabled "normal-upgrade-after-postrm"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.20000+gaaaa"
    dsh_assert_all_enabled "normal-upgrade"
    dsh_assert_no_live_fence_start "normal-upgrade"
}

# (d1) abort-remove after prerm remove restores all three .requires links and
# enabled state without starting either fence live.
scenario_dsh_abort_remove_restores_requires_without_start() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    [ ! -L "$DSH_TRANSIT_REQ" ] && [ ! -L "$DSH_INPUT_NET_REQ" ] && [ ! -L "$DSH_INPUT_XPFD_REQ" ] || {
        echo "FAIL(abort-remove): prerm did not remove .requires links"; exit 1; }

    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" abort-remove
    dsh_assert_all_enabled "abort-remove"
    dsh_assert_no_live_fence_start "abort-remove"
}

# (d2) apt purge cleans up all .requires links, sysinit.target.wants links,
# .dsh-also files, and per-link statefiles with no leftover orphans.
scenario_dsh_purge_cleans_up_requires_and_state() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    # apt remove followed by apt purge (including orphan temp file sweep)
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-prerm" remove
    dsh_delete_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" remove
    : > "$DSH_STATE/xpf-transit-closed.service.dsh-also.xpf-tmp.99999"
    : > "$DSH_STATE/xpf-input-closed.service.dsh-also.xpf-tmp.99999"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" purge

    for _l in "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] && [ ! -e "$_l" ] || { echo "FAIL(purge): symlink survived purge: $_l"; exit 1; }
    done
    [ ! -e "$DSH_STATE/xpf-transit-closed.service.dsh-also" ] || {
        echo "FAIL(purge): transit .dsh-also survived purge"; exit 1; }
    [ ! -e "$DSH_STATE/xpf-input-closed.service.dsh-also" ] || {
        echo "FAIL(purge): input .dsh-also survived purge"; exit 1; }
    [ ! -d "$DSH_STATE" ] || {
        echo "FAIL(purge): deb-systemd-helper-enabled dir not cleaned up on purge"; exit 1; }
}

# (e) Non-tautology proof: without the #19525 state sync/repair, real
# deb-systemd-helper permanently drops all three .requires links on reinstall.
scenario_dsh_oldbug_drops_requires_proves_nontautology() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "fresh"

    # Synthesize pre-#19525 remove + postinst: delete the 3 .requires symlinks
    # without syncing .dsh-also, then run ONLY the debhelper snippet without
    # prepare_boot_fence_requires_restore.
    rm -f "$DSH_TRANSIT_REQ" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"
    for _u in xpf-transit-closed.service xpf-input-closed.service; do
        deb-systemd-helper unmask "$_u" >/dev/null || true
        if deb-systemd-helper --quiet was-enabled "$_u"; then
            deb-systemd-helper enable "$_u" >/dev/null || true
        else
            deb-systemd-helper update-state "$_u" >/dev/null || true
        fi
    done

    for _l in "$DSH_TRANSIT_REQ" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] || {
            echo "FAIL(non-tautology): pre-#19525 deb-systemd-helper unexpectedly recreated $_l"; exit 1; }
    done
    if deb-systemd-helper --quiet was-enabled xpf-transit-closed.service; then
        echo "FAIL(non-tautology): pre-#19525 transit was-enabled unexpectedly true"; exit 1
    fi
    if deb-systemd-helper --quiet was-enabled xpf-input-closed.service; then
        echo "FAIL(non-tautology): pre-#19525 input was-enabled unexpectedly true"; exit 1
    fi
}


# === #19407: downgrade boot-fence floors (INPUT_FENCE_FLOOR / TRANSIT_FENCE_FLOOR) ===

seed_fence_links_and_dsh_state() {
    FENCE_ETC="$ROOT/etc/systemd/system"
    FENCE_DSH="$ROOT/var/lib/systemd/deb-systemd-helper-enabled"
    FENCE_TRANSIT_WANTS="$FENCE_ETC/sysinit.target.wants/xpf-transit-closed.service"
    FENCE_TRANSIT_REQ="$FENCE_ETC/systemd-networkd.service.requires/xpf-transit-closed.service"
    FENCE_INPUT_WANTS="$FENCE_ETC/sysinit.target.wants/xpf-input-closed.service"
    FENCE_INPUT_NET_REQ="$FENCE_ETC/systemd-networkd.service.requires/xpf-input-closed.service"
    FENCE_INPUT_XPFD_REQ="$FENCE_ETC/xpfd.service.requires/xpf-input-closed.service"
    FENCE_SYSCTL_LOG="$ROOT/fence-systemctl.log"

    mkdir -p \
        "$FENCE_ETC/sysinit.target.wants" \
        "$FENCE_ETC/systemd-networkd.service.requires" \
        "$FENCE_ETC/xpfd.service.requires" \
        "$FENCE_DSH/sysinit.target.wants" \
        "$FENCE_DSH/systemd-networkd.service.requires" \
        "$FENCE_DSH/xpfd.service.requires" \
        "$ROOT/bin"

    ln -sf "/lib/systemd/system/xpf-transit-closed.service" "$FENCE_TRANSIT_WANTS"
    ln -sf "/lib/systemd/system/xpf-transit-closed.service" "$FENCE_TRANSIT_REQ"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$FENCE_INPUT_WANTS"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$FENCE_INPUT_NET_REQ"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" "$FENCE_INPUT_XPFD_REQ"

    printf '%s\n' \
        "/etc/systemd/system/sysinit.target.wants/xpf-transit-closed.service" \
        "/etc/systemd/system/systemd-networkd.service.requires/xpf-transit-closed.service" \
        > "$FENCE_DSH/xpf-transit-closed.service.dsh-also"
    printf '%s\n' \
        "/etc/systemd/system/sysinit.target.wants/xpf-input-closed.service" \
        "/etc/systemd/system/systemd-networkd.service.requires/xpf-input-closed.service" \
        "/etc/systemd/system/xpfd.service.requires/xpf-input-closed.service" \
        > "$FENCE_DSH/xpf-input-closed.service.dsh-also"

    : > "$FENCE_DSH/xpf-transit-closed.service.dsh-also.xpf-tmp.4242"
    : > "$FENCE_DSH/xpf-input-closed.service.dsh-also.xpf-tmp.4242"
    : > "$FENCE_DSH/sysinit.target.wants/xpf-transit-closed.service"
    : > "$FENCE_DSH/systemd-networkd.service.requires/xpf-transit-closed.service"
    : > "$FENCE_DSH/sysinit.target.wants/xpf-input-closed.service"
    : > "$FENCE_DSH/systemd-networkd.service.requires/xpf-input-closed.service"
    : > "$FENCE_DSH/xpfd.service.requires/xpf-input-closed.service"

    : > "$FENCE_SYSCTL_LOG"
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$FENCE_SYSCTL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
}

assert_input_fence_present() {
    _ctx="$1"
    for _p in \
        "$FENCE_INPUT_WANTS" \
        "$FENCE_INPUT_NET_REQ" \
        "$FENCE_INPUT_XPFD_REQ"; do
        [ -L "$_p" ] || { echo "FAIL($_ctx): missing input fence symlink $_p"; exit 1; }
    done
    for _p in \
        "$FENCE_DSH/xpf-input-closed.service.dsh-also" \
        "$FENCE_DSH/sysinit.target.wants/xpf-input-closed.service" \
        "$FENCE_DSH/systemd-networkd.service.requires/xpf-input-closed.service" \
        "$FENCE_DSH/xpfd.service.requires/xpf-input-closed.service"; do
        [ -f "$_p" ] || { echo "FAIL($_ctx): missing input fence DSH state $_p"; exit 1; }
    done
}

assert_input_fence_absent() {
    _ctx="$1"
    for _p in \
        "$FENCE_INPUT_WANTS" \
        "$FENCE_INPUT_NET_REQ" \
        "$FENCE_INPUT_XPFD_REQ" \
        "$FENCE_DSH/xpf-input-closed.service.dsh-also" \
        "$FENCE_DSH/xpf-input-closed.service.dsh-also.xpf-tmp.4242" \
        "$FENCE_DSH/sysinit.target.wants/xpf-input-closed.service" \
        "$FENCE_DSH/systemd-networkd.service.requires/xpf-input-closed.service" \
        "$FENCE_DSH/xpfd.service.requires/xpf-input-closed.service"; do
        [ ! -L "$_p" ] && [ ! -e "$_p" ] || { echo "FAIL($_ctx): input fence artifact survived downgrade: $_p"; exit 1; }
    done
    [ ! -d "$FENCE_ETC/xpfd.service.requires" ] || {
        echo "FAIL($_ctx): empty xpfd.service.requires dir not rmdir'd"; exit 1; }
}

assert_transit_fence_present() {
    _ctx="$1"
    for _p in \
        "$FENCE_TRANSIT_WANTS" \
        "$FENCE_TRANSIT_REQ"; do
        [ -L "$_p" ] || { echo "FAIL($_ctx): missing transit fence symlink $_p"; exit 1; }
    done
    for _p in \
        "$FENCE_DSH/xpf-transit-closed.service.dsh-also" \
        "$FENCE_DSH/sysinit.target.wants/xpf-transit-closed.service" \
        "$FENCE_DSH/systemd-networkd.service.requires/xpf-transit-closed.service"; do
        [ -f "$_p" ] || { echo "FAIL($_ctx): missing transit fence DSH state $_p"; exit 1; }
    done
}

assert_transit_fence_absent() {
    _ctx="$1"
    for _p in \
        "$FENCE_TRANSIT_WANTS" \
        "$FENCE_TRANSIT_REQ" \
        "$FENCE_DSH/xpf-transit-closed.service.dsh-also" \
        "$FENCE_DSH/xpf-transit-closed.service.dsh-also.xpf-tmp.4242" \
        "$FENCE_DSH/sysinit.target.wants/xpf-transit-closed.service" \
        "$FENCE_DSH/systemd-networkd.service.requires/xpf-transit-closed.service"; do
        [ ! -L "$_p" ] && [ ! -e "$_p" ] || { echo "FAIL($_ctx): transit fence artifact survived downgrade: $_p"; exit 1; }
    done
}

# Normal upgrade ($2 >= 0.0.18999, exact boundary 0.0.18999, plus empty and
# unparsable $2) preserves BOTH boot-fence units' symlinks and DSH state and
# does not run daemon-reload.
scenario_downgrade_fence_normal_upgrade_preserves_both() {
    seed_fence_links_and_dsh_state
    mkdir -p "$ROOT/run/systemd/system"
    for _ver in "0.0.18999" "0.0.18999+g0ab1c7d877" "0.0.20000+gbbbb" "" "not a version!!"; do
        : > "$FENCE_SYSCTL_LOG"
        PATH="$ROOT/bin:$PATH" "$ROOT/postrm" upgrade "$_ver"
        assert_input_fence_present "upgrade-$_ver"
        assert_transit_fence_present "upgrade-$_ver"
        [ ! -s "$FENCE_SYSCTL_LOG" ] || {
            echo "FAIL(upgrade-$_ver): unexpected systemctl call: $(cat "$FENCE_SYSCTL_LOG")"; exit 1; }
    done
}

# Downgrade across INPUT_FENCE_FLOOR (0.0.17651 <= $2 < 0.0.18999, including
# exact lower boundary 0.0.17651 and 0.0.17651+g4616fbd05e) removes ONLY
# xpf-input-closed.service links/state, preserves xpf-transit-closed.service,
# and invokes boot-guarded `systemctl daemon-reload`.
scenario_downgrade_below_input_fence_floor_cleans_only_input_and_reloads() {
    for _ver in "0.0.18998" "0.0.18998+gdeadbeef" "0.0.17651" "0.0.17651+g4616fbd05e"; do
        rm -rf "$ROOT/etc/systemd" "$ROOT/var/lib/systemd" "$ROOT/run/systemd"
        seed_fence_links_and_dsh_state
        mkdir -p "$ROOT/run/systemd/system"
        PATH="$ROOT/bin:$PATH" "$ROOT/postrm" upgrade "$_ver"
        assert_input_fence_absent "input-downgrade-$_ver"
        assert_transit_fence_present "input-downgrade-$_ver"
        grep -qxF "systemctl daemon-reload" "$FENCE_SYSCTL_LOG" || {
            echo "FAIL(input-downgrade-$_ver): expected systemctl daemon-reload, got: $(cat "$FENCE_SYSCTL_LOG")"; exit 1; }
    done
}

# Downgrade across TRANSIT_FENCE_FLOOR ($2 < 0.0.17651) removes BOTH
# xpf-input-closed.service and xpf-transit-closed.service links/state, cleans
# empty systemd/DSH dirs, and invokes boot-guarded `systemctl daemon-reload`.
scenario_downgrade_below_transit_fence_floor_cleans_both_and_reloads() {
    for _ver in "0.0.17650" "0.0.17650+gdeadbeef"; do
        rm -rf "$ROOT/etc/systemd" "$ROOT/var/lib/systemd" "$ROOT/run/systemd"
        seed_fence_links_and_dsh_state
        mkdir -p "$ROOT/run/systemd/system"
        PATH="$ROOT/bin:$PATH" "$ROOT/postrm" upgrade "$_ver"
        assert_input_fence_absent "transit-downgrade-$_ver"
        assert_transit_fence_absent "transit-downgrade-$_ver"
        [ ! -d "$FENCE_ETC/systemd-networkd.service.requires" ] || {
            echo "FAIL(transit-downgrade-$_ver): empty networkd.service.requires dir not rmdir'd"; exit 1; }
        [ ! -d "$FENCE_ETC/sysinit.target.wants" ] || {
            echo "FAIL(transit-downgrade-$_ver): empty sysinit.target.wants dir not rmdir'd"; exit 1; }
        [ ! -d "$FENCE_DSH" ] || {
            echo "FAIL(transit-downgrade-$_ver): empty deb-systemd-helper-enabled dir not rmdir'd"; exit 1; }
        grep -qxF "systemctl daemon-reload" "$FENCE_SYSCTL_LOG" || {
            echo "FAIL(transit-downgrade-$_ver): expected systemctl daemon-reload, got: $(cat "$FENCE_SYSCTL_LOG")"; exit 1; }
    done
}

# Non-systemd / container root (! -d /run/systemd/system): downgrade still
# cleans both fences' links and DSH state, but does NOT invoke systemctl.
scenario_downgrade_fences_non_systemd_skips_daemon_reload() {
    seed_fence_links_and_dsh_state
    [ ! -d "$ROOT/run/systemd/system" ] || { echo "FAIL: precondition: /run/systemd/system should be absent"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postrm" upgrade "0.0.17650"
    assert_input_fence_absent "non-systemd"
    assert_transit_fence_absent "non-systemd"
    [ ! -s "$FENCE_SYSCTL_LOG" ] || {
        echo "FAIL(non-systemd): systemctl unexpectedly invoked without /run/systemd/system: $(cat "$FENCE_SYSCTL_LOG")"; exit 1; }
}

# Operator regular files and admin /dev/null masks must never be deleted when
# downgrading across boot-fence floors.
scenario_downgrade_fences_preserves_operator_files_and_admin_masks() {
    seed_fence_links_and_dsh_state
    rm -f "$FENCE_INPUT_XPFD_REQ"
    printf '# operator regular file\n' > "$FENCE_INPUT_XPFD_REQ"
    ln -sf /dev/null "$FENCE_ETC/xpf-transit-closed.service"

    PATH="$ROOT/bin:$PATH" "$ROOT/postrm" upgrade "0.0.17650"
    [ -f "$FENCE_INPUT_XPFD_REQ" ] && [ ! -L "$FENCE_INPUT_XPFD_REQ" ] || {
        echo "FAIL(operator-guard): operator regular file was removed"; exit 1; }
    [ "$(readlink "$FENCE_ETC/xpf-transit-closed.service")" = "/dev/null" ] || {
        echo "FAIL(operator-guard): admin /dev/null mask was disturbed"; exit 1; }
    [ ! -L "$FENCE_INPUT_NET_REQ" ] && [ ! -L "$FENCE_INPUT_WANTS" ] || {
        echo "FAIL(operator-guard): input fence symlinks were not removed"; exit 1; }
    [ ! -L "$FENCE_TRANSIT_REQ" ] && [ ! -L "$FENCE_TRANSIT_WANTS" ] || {
        echo "FAIL(operator-guard): transit fence symlinks were not removed"; exit 1; }
}

# Real deb-systemd-helper + DPKG_ROOT end-to-end downgrade across both floors
# and clean re-upgrade / abort-upgrade restoration without live fence starts.
scenario_dsh_downgrade_below_input_and_transit_floors_real_dsh() {
    build_dsh_lifecycle_env
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure ""
    dsh_assert_all_enabled "dsh-downgrade-fresh"

    # 1. Downgrade across INPUT_FENCE_FLOOR only (0.0.18998): input fence
    # purged, transit fence preserved, host systemctl daemon-reload skipped
    # under DPKG_ROOT EVEN when /run/systemd/system exists (non-vacuous guard).
    mkdir -p "$ROOT/run/systemd/system"
    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" upgrade "0.0.18998+gdeadbeef"
    rm -rf "$ROOT/run/systemd"
    rm -f "$DSH_UNITS_DIR/xpf-input-closed.service"
    for _l in "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] && [ ! -e "$_l" ] || { echo "FAIL(dsh-input-downgrade): symlink survived: $_l"; exit 1; }
    done
    [ ! -e "$DSH_STATE/xpf-input-closed.service.dsh-also" ] || {
        echo "FAIL(dsh-input-downgrade): input .dsh-also survived"; exit 1; }
    [ -L "$DSH_TRANSIT_WANTS" ] && [ -L "$DSH_TRANSIT_REQ" ] || {
        echo "FAIL(dsh-input-downgrade): transit symlinks wrongly removed"; exit 1; }
    deb-systemd-helper --quiet was-enabled xpf-transit-closed.service || {
        echo "FAIL(dsh-input-downgrade): transit lost was-enabled state"; exit 1; }
    deb-systemd-helper --quiet is-enabled xpf-transit-closed.service || {
        echo "FAIL(dsh-input-downgrade): transit lost is-enabled state"; exit 1; }
    [ ! -s "$DSH_CALL_LOG" ] || {
        echo "FAIL(dsh-input-downgrade): unexpected host systemctl call under DPKG_ROOT: $(cat "$DSH_CALL_LOG")"; exit 1; }

    # 2. Re-upgrading back to >= 0.0.18999 cleanly re-enables xpf-input-closed
    # (because .dsh-also and per-link state files were purged, not left stale).
    : > "$DSH_CALL_LOG"
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" configure "0.0.18998+gdeadbeef"
    dsh_assert_all_enabled "dsh-reupgrade-after-input-downgrade"
    dsh_assert_no_live_fence_start "dsh-reupgrade-after-input-downgrade"

    # 3. Downgrade across TRANSIT_FENCE_FLOOR (0.0.17650): BOTH fences purged
    # and host systemctl daemon-reload suppressed under DPKG_ROOT even with
    # /run/systemd/system present.
    mkdir -p "$ROOT/run/systemd/system"
    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" upgrade "0.0.17650+gdeadbeef"
    rm -rf "$ROOT/run/systemd"
    dsh_delete_units
    for _l in "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] && [ ! -e "$_l" ] || { echo "FAIL(dsh-transit-downgrade): symlink survived: $_l"; exit 1; }
    done
    [ ! -e "$DSH_STATE/xpf-transit-closed.service.dsh-also" ] || {
        echo "FAIL(dsh-transit-downgrade): transit .dsh-also survived"; exit 1; }
    [ ! -e "$DSH_STATE/xpf-input-closed.service.dsh-also" ] || {
        echo "FAIL(dsh-transit-downgrade): input .dsh-also survived"; exit 1; }
    [ ! -d "$DSH_STATE" ] || {
        echo "FAIL(dsh-transit-downgrade): empty DSH state dir survived"; exit 1; }
    [ ! -s "$DSH_CALL_LOG" ] || {
        echo "FAIL(dsh-transit-downgrade): unexpected host systemctl call under DPKG_ROOT: $(cat "$DSH_CALL_LOG")"; exit 1; }

    # 4. abort-upgrade unwind restores BOTH fences cleanly without live starts.
    : > "$DSH_CALL_LOG"
    dsh_unpack_units
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postinst" abort-upgrade "0.0.17650+gdeadbeef"
    dsh_assert_all_enabled "dsh-abort-upgrade-after-transit-downgrade"
    dsh_assert_no_live_fence_start "dsh-abort-upgrade-after-transit-downgrade"

    # 5. Baked-image untracked symlinks (no .dsh-also, targets under
    # /usr/lib/systemd/system) with real deb-systemd-helper + DPKG_MAINTSCRIPT_PACKAGE=xpf:
    # deb-systemd-helper purge sees no .dsh-also, and the explicit shell sweep
    # still removes all 5 links and empty dirs while keeping daemon-reload
    # suppressed under DPKG_ROOT.
    rm -rf "$DSH_STATE"
    mkdir -p \
        "$DSH_ETC/sysinit.target.wants" \
        "$DSH_ETC/systemd-networkd.service.requires" \
        "$DSH_ETC/xpfd.service.requires" \
        "$ROOT/run/systemd/system"
    ln -sf "/usr/lib/systemd/system/xpf-transit-closed.service" "$DSH_TRANSIT_WANTS"
    ln -sf "/usr/lib/systemd/system/xpf-transit-closed.service" "$DSH_TRANSIT_REQ"
    ln -sf "/usr/lib/systemd/system/xpf-input-closed.service" "$DSH_INPUT_WANTS"
    ln -sf "/usr/lib/systemd/system/xpf-input-closed.service" "$DSH_INPUT_NET_REQ"
    ln -sf "/usr/lib/systemd/system/xpf-input-closed.service" "$DSH_INPUT_XPFD_REQ"
    : > "$DSH_CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/dsh-postrm" upgrade "0.0.17650+gdeadbeef"
    rm -rf "$ROOT/run/systemd"
    for _l in "$DSH_TRANSIT_WANTS" "$DSH_TRANSIT_REQ" "$DSH_INPUT_WANTS" "$DSH_INPUT_NET_REQ" "$DSH_INPUT_XPFD_REQ"; do
        [ ! -L "$_l" ] && [ ! -e "$_l" ] || { echo "FAIL(dsh-baked-untracked): symlink survived: $_l"; exit 1; }
    done
    [ ! -d "$DSH_ETC/systemd-networkd.service.requires" ] || {
        echo "FAIL(dsh-baked-untracked): empty networkd.service.requires dir survived"; exit 1; }
    [ ! -d "$DSH_ETC/xpfd.service.requires" ] || {
        echo "FAIL(dsh-baked-untracked): empty xpfd.service.requires dir survived"; exit 1; }
    [ ! -d "$DSH_ETC/sysinit.target.wants" ] || {
        echo "FAIL(dsh-baked-untracked): empty sysinit.target.wants dir survived"; exit 1; }
    [ ! -s "$DSH_CALL_LOG" ] || {
        echo "FAIL(dsh-baked-untracked): unexpected host systemctl call under DPKG_ROOT: $(cat "$DSH_CALL_LOG")"; exit 1; }
}


run_scenario remove_keeps_versions
run_scenario remove_barrier_failure_keeps_sysctls_closed
run_scenario transit_failure_still_removes_input_barrier
run_scenario input_failure_still_restores_forwarding
run_scenario remove_never_owned_keeps_sysctls_closed
run_scenario purge_never_owned_keeps_sysctls_closed
run_scenario remove_owned_restores_recorded_priors
run_scenario remove_owned_restores_zero_and_mixed_priors
run_scenario remove_owned_corrupt_record_defaults_open
run_scenario purge_consumes_transit_ownership_record
run_scenario purge_removes_versions
run_scenario remove_keeps_foreign_dropin
run_scenario remove_no_dropin_ok
run_scenario prerm_scrubs_legacy_requires_before_stop
run_scenario postrm_scrubs_legacy_requires_link
run_scenario remove_and_purge_clear_handoff_marker
run_scenario apt_pin_cleanup_marker_gated
run_scenario downgrade_to_prehardened
run_scenario downgrade_skips_foreign_link
run_scenario upgrade_to_hardened_noop
run_scenario upgrade_nonexecable_staged_survives
run_scenario downgrade_hardened_nonexecable_survives
run_scenario downgrade_below_floor_execable_tears_down
run_scenario upgrade_at_floor_survives
run_scenario upgrade_empty_version_survives
run_scenario upgrade_unparsable_version_survives
run_scenario downgrade_below_floor_no_layout_noop
run_scenario remove_skips_foreign_link
run_scenario remove_legacy_links
run_scenario downgrade_removes_staged_gen_below_floor
run_scenario downgrade_keeps_staged_gen_at_floor
run_scenario downgrade_empty_version_keeps_staged_gen
run_scenario rerun_after_crash_removes_orphan_dropin
run_scenario oldbug_leaves_orphan_proves_nontautology
run_scenario dsh_remove_reinstall_restores_boot_fence_requires
run_scenario dsh_remove_reinstall_with_systemctl_present
run_scenario dsh_legacy_prerm_remove_then_new_postinst_repairs_requires
run_scenario dsh_postrm_fallback_syncs_state_and_reinstall_restores
run_scenario dsh_admin_disabled_not_restored_on_upgrade_or_reinstall
run_scenario dsh_admin_disabled_one_unit_restores_only_enabled_unit
run_scenario dsh_admin_masked_unit_not_restored
run_scenario dsh_normal_upgrade_preserves_requires_without_start
run_scenario dsh_abort_remove_restores_requires_without_start
run_scenario dsh_purge_cleans_up_requires_and_state
run_scenario dsh_oldbug_drops_requires_proves_nontautology
run_scenario downgrade_fence_normal_upgrade_preserves_both
run_scenario downgrade_below_input_fence_floor_cleans_only_input_and_reloads
run_scenario downgrade_below_transit_fence_floor_cleans_both_and_reloads
run_scenario downgrade_fences_non_systemd_skips_daemon_reload
run_scenario downgrade_fences_preserves_operator_files_and_admin_masks
# === #20567: chrootless DPKG_ROOT isolation ===
# Exercises the REAL, UNPATCHED debian/xpf.postrm and debian/xpf.postinst
# (only #DEBHELPER# stripped) with DPKG_ROOT set to a staging tree. Every
# filesystem mutation must stay strictly inside DPKG_ROOT, and no host
# systemctl / barrier / seed-runtime / publish-generation call may execute.
scenario_chrootless_dpkg_root_never_mutates_host_state_20567() {
    TARGET_ROOT="$ROOT/target-root"
    mkdir -p \
        "$TARGET_ROOT/usr/local/share/xpf/staged" \
        "$TARGET_ROOT/usr/local/sbin" \
        "$TARGET_ROOT/var/lib/xpf/versions/1.0.0" \
        "$TARGET_ROOT/var/lib/xpf/staged-gen/gen-1" \
        "$TARGET_ROOT/var/lib/xpf-state" \
        "$TARGET_ROOT/etc/systemd/system/xpfd.service.d" \
        "$TARGET_ROOT/etc/apt/sources.list.d" \
        "$TARGET_ROOT/etc/apt/preferences.d" \
        "$TARGET_ROOT/run/xpf" \
        "$ROOT/host-bin"

    HOST_CALL_LOG="$ROOT/host-calls.log"
    : > "$HOST_CALL_LOG"
    cat > "$ROOT/host-bin/systemctl" <<EOF
#!/bin/sh
echo "host-systemctl \$*" >> "$HOST_CALL_LOG"
exit 0
EOF
    chmod +x "$ROOT/host-bin/systemctl"

    # Strip only #DEBHELPER#; leave EVERY path variable completely UNPATCHED!
    sed 's@^#DEBHELPER#$@:@' "$POSTRM" > "$ROOT/real-postrm"
    sed 's@^#DEBHELPER#$@:@' "$POSTINST" > "$ROOT/real-postinst"
    chmod +x "$ROOT/real-postrm" "$ROOT/real-postinst"

    for b in $BINS; do
        printf '#!/bin/sh\necho "target-bin-executed %s \$*" >> "%s"\nexit 0\n' "$b" "$HOST_CALL_LOG" \
            > "$TARGET_ROOT/usr/local/share/xpf/staged/$b"
        chmod +x "$TARGET_ROOT/usr/local/share/xpf/staged/$b"
        cp "$TARGET_ROOT/usr/local/share/xpf/staged/$b" "$TARGET_ROOT/var/lib/xpf/versions/1.0.0/$b"
    done
    ln -sfn "1.0.0" "$TARGET_ROOT/var/lib/xpf/versions/current"

    # 1. Chrootless postinst configure "" must create in-target sbin links ONLY
    # inside $TARGET_ROOT without executing staged/xpfd or host systemctl.
    DPKG_ROOT="$TARGET_ROOT" PATH="$ROOT/host-bin:$PATH" "$ROOT/real-postinst" configure "" 2>"$ROOT/postinst-chrootless.log"
    for b in $BINS; do
        [ "$(readlink "$TARGET_ROOT/usr/local/sbin/$b")" = "/usr/local/share/xpf/staged/$b" ] || {
            echo "FAIL(#20567): chrootless postinst did not create in-target sbin link for $b"; exit 1; }
    done
    [ ! -s "$HOST_CALL_LOG" ] || {
        echo "FAIL(#20567): chrootless postinst executed host/target runtime commands:"; cat "$HOST_CALL_LOG"; exit 1; }

    # Seed remaining target-root artifacts before chrootless postrm remove/purge.
    printf '[Service]\nExecStart=/var/lib/xpf/versions/1.0.0/xpfd\n' \
        > "$TARGET_ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"
    printf '0.0.25000+g111\n' > "$TARGET_ROOT/var/lib/xpf/binary-floor"
    printf '6.14.0-10\n' > "$TARGET_ROOT/var/lib/xpf/kernel-floor"
    printf 'deferred\n' > "$TARGET_ROOT/var/lib/xpf/upgrade-deferred"
    printf 'status=unreadable\n' > "$TARGET_ROOT/var/lib/xpf-state/upgrade-deferred-unreadable"
    printf 'ipv4=1\nipv6=1\n' > "$TARGET_ROOT/var/lib/xpf/transit-gate-owned"
    printf '# Managed by install.sh\n' > "$TARGET_ROOT/etc/apt/sources.list.d/xpf.sources"
    printf '# xpf appliance channel pin; Managed by install.sh (#11133)\n' > "$TARGET_ROOT/etc/apt/preferences.d/xpf-channel.pref"
    : > "$TARGET_ROOT/run/xpf/early-input-handoff.done"

    # 2. Chrootless postrm remove must remove target-root sbin links, drop-in,
    # handoff marker, and apt files without calling host systemctl or xpfd.
    DPKG_ROOT="$TARGET_ROOT" PATH="$ROOT/host-bin:$PATH" "$ROOT/real-postrm" remove
    for b in $BINS; do
        [ ! -L "$TARGET_ROOT/usr/local/sbin/$b" ] || {
            echo "FAIL(#20567): chrootless postrm remove left target sbin link $b"; exit 1; }
    done
    [ ! -e "$TARGET_ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf" ] || {
        echo "FAIL(#20567): chrootless postrm remove left target drop-in"; exit 1; }
    [ ! -e "$TARGET_ROOT/run/xpf/early-input-handoff.done" ] || {
        echo "FAIL(#20567): chrootless postrm remove left target handoff marker"; exit 1; }
    [ ! -e "$TARGET_ROOT/etc/apt/sources.list.d/xpf.sources" ] || {
        echo "FAIL(#20567): chrootless postrm remove left target apt source"; exit 1; }
    [ ! -e "$TARGET_ROOT/etc/apt/preferences.d/xpf-channel.pref" ] || {
        echo "FAIL(#20567): chrootless postrm remove left target apt pref"; exit 1; }
    [ -d "$TARGET_ROOT/var/lib/xpf/versions" ] || {
        echo "FAIL(#20567): chrootless postrm remove unexpectedly deleted target versions/"; exit 1; }
    [ ! -s "$HOST_CALL_LOG" ] || {
        echo "FAIL(#20567): chrootless postrm remove ran host systemctl or target binary:"; cat "$HOST_CALL_LOG"; exit 1; }

    # 3. Chrootless postrm purge must remove target-root versions, staged-gen,
    # floors, and status files without touching host or calling host systemctl.
    DPKG_ROOT="$TARGET_ROOT" PATH="$ROOT/host-bin:$PATH" "$ROOT/real-postrm" purge
    for p in \
        "$TARGET_ROOT/var/lib/xpf/versions" \
        "$TARGET_ROOT/var/lib/xpf/staged-gen" \
        "$TARGET_ROOT/var/lib/xpf/binary-floor" \
        "$TARGET_ROOT/var/lib/xpf/kernel-floor" \
        "$TARGET_ROOT/var/lib/xpf/upgrade-deferred" \
        "$TARGET_ROOT/var/lib/xpf-state/upgrade-deferred-unreadable" \
        "$TARGET_ROOT/var/lib/xpf/transit-gate-owned" \
        "$TARGET_ROOT/var/lib/xpf/.rc-reinstall"
    do
        [ ! -e "$p" ] || { echo "FAIL(#20567): chrootless postrm purge left $p"; exit 1; }
    done
    [ ! -s "$HOST_CALL_LOG" ] || {
        echo "FAIL(#20567): chrootless postrm purge ran host systemctl or target binary:"; cat "$HOST_CALL_LOG"; exit 1; }
}

run_scenario dsh_downgrade_below_input_and_transit_floors_real_dsh
run_scenario chrootless_dpkg_root_never_mutates_host_state_20567
echo "ALL POSTRM SCENARIOS PASSED"
