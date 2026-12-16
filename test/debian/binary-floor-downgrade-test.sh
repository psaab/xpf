#!/bin/sh
# #19395 — installed-side enforcement of /var/lib/xpf/binary-floor on package
# downgrades across debian/xpf.prerm, debian/xpf.postrm, debian/xpf.preinst,
# and the APT DPkg::Pre-Install-Pkgs hook.
#
# Drives real `dpkg` (--force-not-root --force-script-chrootless --root=...)
# and real `apt-get` against hermetic temporary roots, exercising both:
#   - replayed pre-#10848 .deb packages whose `prerm`/`postrm` exit 0 on
#     Debian Policy §6.6 `failed-upgrade` and whose `postinst` runs the
#     incoming `$STAGED/xpfd publish-generation` / `$STAGED/xpfd upgrade`
#     on standalone nodes; and
#   - post-#19395 .deb packages whose `failed-upgrade` aborts before unpack.
#
# Run:
#   sh   test/debian/binary-floor-downgrade-test.sh
#   dash test/debian/binary-floor-downgrade-test.sh
set -e

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
PRERM="${PRERM:-$REPO_ROOT/debian/xpf.prerm}"
POSTRM="${POSTRM:-$REPO_ROOT/debian/xpf.postrm}"
PREINST="${PREINST:-$REPO_ROOT/debian/xpf.preinst}"
POSTINST="${POSTINST:-$REPO_ROOT/debian/xpf.postinst}"
APT_CONF="${APT_CONF:-$REPO_ROOT/debian/xpf.apt-binary-floor}"
APT_HOOK="${APT_HOOK:-$REPO_ROOT/debian/xpf.apt-binary-floor-check}"

[ -f "$PRERM" ] || { echo "prerm not found: $PRERM" >&2; exit 1; }
[ -f "$POSTRM" ] || { echo "postrm not found: $POSTRM" >&2; exit 1; }
[ -f "$PREINST" ] || { echo "preinst not found: $PREINST" >&2; exit 1; }
[ -f "$POSTINST" ] || { echo "postinst not found: $POSTINST" >&2; exit 1; }

BINS=$(sed -n 's/^BINS="\([^"]*\)"/\1/p' "$POSTRM" | head -n 1)
[ -n "$BINS" ] || { echo "could not extract BINS from $POSTRM" >&2; exit 1; }

PATH="$PATH:/usr/sbin:/sbin"
export PATH

WORKDIR=""
cleanup() {
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT INT TERM

init_dpkg_root() {
    mkdir -p \
        "$ROOT/var/lib/dpkg/updates" \
        "$ROOT/var/lib/dpkg/info" \
        "$ROOT/var/lib/dpkg/triggers" \
        "$ROOT/var/lib/xpf" \
        "$ROOT/usr/local/share/xpf/staged" \
        "$ROOT/usr/local/sbin" \
        "$ROOT/etc/systemd/system" \
        "$ROOT/var/lib/systemd/deb-systemd-helper-enabled"
    : > "$ROOT/var/lib/dpkg/status"
    : > "$ROOT/var/lib/dpkg/available"
}

run_dpkg() {
    dpkg \
        --force-not-root \
        --force-script-chrootless \
        --root="$ROOT" \
        --admindir="$ROOT/var/lib/dpkg" \
        --log=/dev/null \
        "$@"
}

installed_status() {
    dpkg-query --admindir="$ROOT/var/lib/dpkg" -W -f='${Version} ${Status}\n' "$1" 2>/dev/null || true
}

# Prepare patched copies of the repo's real maintainer scripts for inclusion
# in a test .deb. Replaces #DEBHELPER# with a no-op and redirects hardcoded
# host paths into $ROOT so scripts run hermetically under --root=$ROOT.
install_real_maintscripts() {
    _debdir="$1"
    sed \
        -e "s#^SYSTEMD_ETC_DIR=.*#SYSTEMD_ETC_DIR=\${DPKG_ROOT:-$ROOT}/etc/systemd/system#" \
        -e "s#^DSH_ENABLED_DIR=.*#DSH_ENABLED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-enabled#" \
        -e "s#^DSH_MASKED_DIR=.*#DSH_MASKED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-masked#" \
        -e "s#^BINARY_FLOOR=.*#BINARY_FLOOR=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/binary-floor#" \
        -e "s#\[ -d /run/systemd/system \]#false#" \
        -e 's@^#DEBHELPER#$@:@' \
        "$PRERM" > "$_debdir/prerm"

    sed \
        -e "s#^STAGED=.*#STAGED=\${DPKG_ROOT:-$ROOT}/usr/local/share/xpf/staged#" \
        -e "s#^SBIN=.*#SBIN=\${DPKG_ROOT:-$ROOT}/usr/local/sbin#" \
        -e "s#^VERSIONS=.*#VERSIONS=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/versions#" \
        -e "s#^CURRENT=.*#CURRENT=\"\$VERSIONS/current\"#" \
        -e "s#^STAGED_GEN=.*#STAGED_GEN=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/staged-gen#" \
        -e "s#^BINARY_FLOOR=.*#BINARY_FLOOR=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/binary-floor#" \
        -e "s#^KERNEL_FLOOR=.*#KERNEL_FLOOR=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/kernel-floor#" \
        -e "s#^XPF_UPGRADE_STATUS=.*#XPF_UPGRADE_STATUS=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/upgrade-deferred#" \
        -e "s#^XPF_UPGRADE_STATUS_UNREADABLE=.*#XPF_UPGRADE_STATUS_UNREADABLE=\${DPKG_ROOT:-$ROOT}/var/lib/xpf-state/upgrade-deferred-unreadable#" \
        -e "s#^XPF_RC_REINSTALL_MARKER=.*#XPF_RC_REINSTALL_MARKER=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/.rc-reinstall#" \
        -e "s#^APT_FLOOR_CHECK_PERSIST=.*#APT_FLOOR_CHECK_PERSIST=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/apt-binary-floor-check#" \
        -e "s#^DROPIN=.*#DROPIN=\${DPKG_ROOT:-$ROOT}/etc/systemd/system/xpfd.service.d/10-xpf-version.conf#" \
        -e "s#^SYSTEMD_ETC_DIR=.*#SYSTEMD_ETC_DIR=\${DPKG_ROOT:-$ROOT}/etc/systemd/system#" \
        -e "s#^DSH_ENABLED_DIR=.*#DSH_ENABLED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-enabled#" \
        -e "s#^DSH_MASKED_DIR=.*#DSH_MASKED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-masked#" \
        -e "s#^TRANSIT_IPV4_SYSCTL=.*#TRANSIT_IPV4_SYSCTL=\${DPKG_ROOT:-$ROOT}/proc/sys/net/ipv4/ip_forward#" \
        -e "s#^TRANSIT_IPV6_SYSCTL=.*#TRANSIT_IPV6_SYSCTL=\${DPKG_ROOT:-$ROOT}/proc/sys/net/ipv6/conf/all/forwarding#" \
        -e "s#^TRANSIT_OWNED_FILE=.*#TRANSIT_OWNED_FILE=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/transit-gate-owned#" \
        -e "s#^EARLY_INPUT_HANDOFF_MARKER=.*#EARLY_INPUT_HANDOFF_MARKER=\${DPKG_ROOT:-$ROOT}/run/xpf/early-input-handoff.done#" \
        -e "s#^XPF_APT_SRC=.*#XPF_APT_SRC=\${DPKG_ROOT:-$ROOT}/etc/apt/sources.list.d/xpf.sources#" \
        -e "s#^XPF_APT_PREF=.*#XPF_APT_PREF=\${DPKG_ROOT:-$ROOT}/etc/apt/preferences.d/xpf-channel.pref#" \
        -e "s#/run/systemd/system#$ROOT/run/systemd/system#g" \
        -e 's@^#DEBHELPER#$@:@' \
        "$POSTRM" > "$_debdir/postrm"

    sed \
        -e "s#^LOCK=.*#LOCK=\${DPKG_ROOT:-$ROOT}/run/xpf/upgrade.lock#" \
        -e "s#^STAGED=.*#STAGED=\${DPKG_ROOT:-$ROOT}/usr/local/share/xpf/staged#" \
        -e "s#^SBIN=.*#SBIN=\${DPKG_ROOT:-$ROOT}/usr/local/sbin#" \
        -e "s#^VERSIONS=.*#VERSIONS=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/versions#" \
        -e "s#^BINARY_FLOOR=.*#BINARY_FLOOR=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/binary-floor#" \
        -e "s#^XPF_RC_REINSTALL_MARKER=.*#XPF_RC_REINSTALL_MARKER=\${DPKG_ROOT:-$ROOT}/var/lib/xpf/.rc-reinstall#" \
        -e 's@^#DEBHELPER#$@:@' \
        "$PREINST" > "$_debdir/preinst"

    chmod 755 "$_debdir/prerm" "$_debdir/postrm" "$_debdir/preinst"
}

# Build a post-#19395 xpf .deb carrying the real repo maintainer scripts.
build_postfix_deb() {
    _ver="$1"
    _out="$2"
    _stage="$WORKDIR/pkg-postfix-$_ver"
    rm -rf "$_stage"
    mkdir -p "$_stage/DEBIAN" "$_stage/usr/local/share/xpf/staged"
    cat > "$_stage/DEBIAN/control" <<EOF
Package: xpf
Version: $_ver
Architecture: amd64
Maintainer: test <test@example.invalid>
Description: xpf post-fix test package
EOF
    for _b in $BINS; do
        printf '#!/bin/sh\necho "%s %s"\n' "$_b" "$_ver" > "$_stage/usr/local/share/xpf/staged/$_b"
        chmod 755 "$_stage/usr/local/share/xpf/staged/$_b"
    done
    install_real_maintscripts "$_stage/DEBIAN"
    dpkg-deb --build "$_stage" "$_out" >/dev/null 2>&1
}

# Build a pre-#10848 replayed xpf .deb modelling 59baf10b30^:
#   - prerm exits 0 on failed-upgrade
#   - postrm exits 0 on failed-upgrade
#   - postinst runs "$STAGED/xpfd" publish-generation and (on standalone)
#     "$STAGED/xpfd" upgrade without consulting /var/lib/xpf/binary-floor.
build_prefloor_deb() {
    _ver="$1"
    _out="$2"
    _marker_dir="$3"
    _stage="$WORKDIR/pkg-prefloor-$_ver"
    rm -rf "$_stage"
    mkdir -p "$_stage/DEBIAN" "$_stage/usr/local/share/xpf/staged"
    cat > "$_stage/DEBIAN/control" <<EOF
Package: xpf
Version: $_ver
Architecture: amd64
Maintainer: test <test@example.invalid>
Description: xpf pre-floor replayed test package
EOF
    cat > "$_stage/usr/local/share/xpf/staged/xpfd" <<EOF
#!/bin/sh
case "\$1" in
    publish-generation)
        printf '%s\n' "$_ver" > "$_marker_dir/prefloor-published"
        exit 0
        ;;
    upgrade)
        printf '%s\n' "$_ver" > "$_marker_dir/prefloor-cutover"
        exit 0
        ;;
    version)
        echo "xpfd $_ver (pre-floor)"
        exit 0
        ;;
esac
exit 0
EOF
    chmod 755 "$_stage/usr/local/share/xpf/staged/xpfd"
    for _b in $BINS; do
        [ "$_b" = "xpfd" ] && continue
        printf '#!/bin/sh\necho "prefloor-%s %s"\n' "$_b" "$_ver" > "$_stage/usr/local/share/xpf/staged/$_b"
        chmod 755 "$_stage/usr/local/share/xpf/staged/$_b"
    done
    # Pre-#10848 prerm (59baf10b30^): exits 0 on upgrade & failed-upgrade.
    cat > "$_stage/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
    :
fi
exit 0
EOF
    # Pre-#10848 postrm (59baf10b30^): exits 0 on failed-upgrade.
    cat > "$_stage/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
    failed-upgrade|abort-install|abort-upgrade|disappear|upgrade|remove|purge) ;;
esac
exit 0
EOF
    # Pre-#10848 standalone postinst (59baf10b30^): runs $STAGED/xpfd publish-generation
    # and, if published on a standalone node (no node-id), runs $STAGED/xpfd upgrade.
    cat > "$_stage/DEBIAN/postinst" <<EOF
#!/bin/sh
set -e
STAGED="\${DPKG_ROOT:-$ROOT}/usr/local/share/xpf/staged"
NODE_ID="\${DPKG_ROOT:-$ROOT}/etc/xpf/node-id"
STATUS="\${DPKG_ROOT:-$ROOT}/var/lib/xpf/upgrade-deferred"
if [ "\$1" = "configure" ] && [ -n "\$2" ]; then
    PUBLISH_OK=0
    if "\$STAGED/xpfd" publish-generation; then
        PUBLISH_OK=1
    else
        mkdir -p "\$(dirname "\$STATUS")"
        printf 'reason=publish-failed\n' > "\$STATUS"
    fi
    if [ "\$PUBLISH_OK" = "1" ] && [ ! -f "\$NODE_ID" ]; then
        "\$STAGED/xpfd" upgrade || true
    fi
fi
exit 0
EOF
    chmod 755 "$_stage/DEBIAN/prerm" "$_stage/DEBIAN/postrm" "$_stage/DEBIAN/postinst"
    dpkg-deb --build "$_stage" "$_out" >/dev/null 2>&1
}

# Populate a realistic standalone hardened runtime layout at version $1.
seed_standalone_hardened_layout() {
    _ver="$1"
    mkdir -p \
        "$ROOT/var/lib/xpf/versions/$_ver" \
        "$ROOT/var/lib/xpf/staged-gen/gen-$_ver" \
        "$ROOT/etc/systemd/system/xpfd.service.d" \
        "$ROOT/etc/systemd/system/systemd-networkd.service.requires" \
        "$ROOT/etc/systemd/system/xpfd.service.requires" \
        "$ROOT/etc/systemd/system/sysinit.target.wants" \
        "$ROOT/usr/local/sbin"
    for _b in $BINS; do
        printf '#!/bin/sh\necho "live-%s %s"\n' "$_b" "$_ver" > "$ROOT/var/lib/xpf/versions/$_ver/$_b"
        chmod 755 "$ROOT/var/lib/xpf/versions/$_ver/$_b"
        ln -sfn "$ROOT/var/lib/xpf/versions/current/$_b" "$ROOT/usr/local/sbin/$_b"
    done
    ln -sfn "$_ver" "$ROOT/var/lib/xpf/versions/current"
    ln -sfn "gen-$_ver" "$ROOT/var/lib/xpf/staged-gen/current-gen"
    printf '%s\n' "$_ver" > "$ROOT/var/lib/xpf/staged-gen/gen-$_ver/.xpf-package-version"
    printf '[Service]\nExecStart=\nExecStart=%s/var/lib/xpf/versions/%s/xpfd\n' "$ROOT" "$_ver" \
        > "$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"
    ln -sf "/lib/systemd/system/xpf-transit-closed.service" \
        "$ROOT/etc/systemd/system/systemd-networkd.service.requires/xpf-transit-closed.service"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" \
        "$ROOT/etc/systemd/system/systemd-networkd.service.requires/xpf-input-closed.service"
    ln -sf "/lib/systemd/system/xpf-input-closed.service" \
        "$ROOT/etc/systemd/system/xpfd.service.requires/xpf-input-closed.service"
    printf '%s\n' "$_ver" > "$ROOT/var/lib/xpf/binary-floor"
}

run_scenario() {
    _name="$1"
    unset XPF_ALLOW_BINARY_FLOOR_DOWNGRADE DPKG_ROOT DPKG_MAINTSCRIPT_PACKAGE APT_CONFIG || true
    WORKDIR=$(mktemp -d)
    ROOT="$WORKDIR/root"
    init_dpkg_root
    "scenario_$_name"
    unset XPF_ALLOW_BINARY_FLOOR_DOWNGRADE DPKG_ROOT DPKG_MAINTSCRIPT_PACKAGE APT_CONFIG || true
    rm -rf "$WORKDIR"
    WORKDIR=""
    echo "PASS $_name"
}

# 1. Core #19395 reproducer: dpkg -i of a replayed pre-#10848 .deb on a
# standalone node with an enrolled floor MUST NOT publish or cut over.
scenario_dpkg_prefloor_replay_standalone_blocked() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    mkdir -p "$WORKDIR/markers"
    build_prefloor_deb "0.0.20000+g1111111" "$WORKDIR/v1-prefloor.deb" "$WORKDIR/markers"

    # dpkg continues past pre-floor new-prerm/new-postrm failed-upgrade (exit 0),
    # so old-postrm MUST disarm $STAGED before exiting 1 so v1's postinst
    # cannot publish or cut the standalone node below the enrolled floor.
    run_dpkg -i "$WORKDIR/v1-prefloor.deb" >"$WORKDIR/out" 2>&1 || true

    if [ -e "$WORKDIR/markers/prefloor-published" ]; then
        echo "FAIL: pre-floor staged/xpfd publish-generation executed!" >&2
        cat "$WORKDIR/out" >&2
        exit 1
    fi
    if [ -e "$WORKDIR/markers/prefloor-cutover" ]; then
        echo "FAIL: pre-floor staged/xpfd upgrade cut standalone node below floor!" >&2
        cat "$WORKDIR/out" >&2
        exit 1
    fi
    for _b in $BINS; do
        [ ! -e "$ROOT/usr/local/share/xpf/staged/$_b" ] || {
            echo "FAIL: below-floor staged binary $_b survived disarm" >&2
            exit 1
        }
    done
    [ "$(readlink "$ROOT/var/lib/xpf/versions/current")" = "0.0.25000+g2222222" ] || {
        echo "FAIL: versions/current mutated on refused pre-floor replay" >&2
        exit 1
    }
    [ "$(readlink "$ROOT/usr/local/sbin/xpfd")" = "$ROOT/var/lib/xpf/versions/current/xpfd" ] || {
        echo "FAIL: /usr/local/sbin/xpfd repointed on refused pre-floor replay" >&2
        exit 1
    }
    [ -f "$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf" ] || {
        echo "FAIL: 10-xpf-version.conf removed on refused pre-floor replay" >&2
        exit 1
    }
    [ "$(readlink "$ROOT/var/lib/xpf/staged-gen/current-gen")" = "gen-0.0.25000+g2222222" ] || {
        echo "FAIL: staged-gen/current-gen mutated on refused pre-floor replay" >&2
        exit 1
    }
    [ "$(cat "$ROOT/var/lib/xpf/binary-floor")" = "0.0.25000+g2222222" ] || {
        echo "FAIL: binary-floor mutated" >&2
        exit 1
    }
    if ! grep -q '0.0.20000+g1111111' "$WORKDIR/out" || ! grep -q '0.0.25000+g2222222' "$WORKDIR/out"; then
        echo "FAIL: refusal output did not name both incoming and floor versions" >&2
        cat "$WORKDIR/out" >&2
        exit 1
    fi
    grep -q 'reason=publish-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: pre-floor postinst did not record publish-failed when staged was disarmed" >&2
        exit 1
    }
}

# 2. Pre-#1964 (< 0.0.4104) replay MUST NOT tear down hardened layout, staged-gen,
# or boot-fence links when refused by binary-floor.
scenario_dpkg_prefloor_pre1964_replay_preserves_hardened_layout() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    mkdir -p "$WORKDIR/markers"
    build_prefloor_deb "0.0.4000+g0000001" "$WORKDIR/v0-pre1964.deb" "$WORKDIR/markers"
    run_dpkg -i "$WORKDIR/v0-pre1964.deb" >"$WORKDIR/out" 2>&1 || true

    [ ! -e "$WORKDIR/markers/prefloor-cutover" ] || {
        echo "FAIL: pre-#1964 replay cut over!" >&2; exit 1; }
    [ "$(readlink "$ROOT/var/lib/xpf/versions/current")" = "0.0.25000+g2222222" ] || {
        echo "FAIL: pre-#1964 replay tore down versions/current!" >&2; exit 1; }
    [ "$(readlink "$ROOT/usr/local/sbin/xpfd")" = "$ROOT/var/lib/xpf/versions/current/xpfd" ] || {
        echo "FAIL: pre-#1964 replay repointed sbin/xpfd to staged!" >&2; exit 1; }
    [ -f "$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf" ] || {
        echo "FAIL: pre-#1964 replay removed 10-xpf-version.conf!" >&2; exit 1; }
    [ -d "$ROOT/var/lib/xpf/staged-gen/gen-0.0.25000+g2222222" ] || {
        echo "FAIL: pre-#1964 replay removed staged-gen!" >&2; exit 1; }
    [ -L "$ROOT/etc/systemd/system/systemd-networkd.service.requires/xpf-transit-closed.service" ] || {
        echo "FAIL: pre-#1964 replay removed transit fence link!" >&2; exit 1; }
    [ -L "$ROOT/etc/systemd/system/xpfd.service.requires/xpf-input-closed.service" ] || {
        echo "FAIL: pre-#1964 replay removed input fence link!" >&2; exit 1; }
}

# 3. Post-#19395 -> post-#19395 downgrade aborts cleanly BEFORE unpack with
# non-zero exit status, preserving dpkg DB and staged/ binaries across retries.
scenario_dpkg_postfix_downgrade_aborts_before_unpack() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.24500+g1111111" "$WORKDIR/v1.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    for _attempt in 1 2; do
        if run_dpkg -i "$WORKDIR/v1.deb" >"$WORKDIR/out-$_attempt" 2>&1; then
            echo "FAIL: post-fix downgrade attempt $_attempt unexpectedly succeeded" >&2
            cat "$WORKDIR/out-$_attempt" >&2
            exit 1
        fi
        _st=$(installed_status xpf)
        [ "$_st" = "0.0.25000+g2222222 install ok installed" ] || {
            echo "FAIL(attempt $_attempt): expected v2 installed, got: $_st" >&2
            exit 1
        }
        _out=$("$ROOT/usr/local/share/xpf/staged/xpfd")
        [ "$_out" = "xpfd 0.0.25000+g2222222" ] || {
            echo "FAIL(attempt $_attempt): staged/xpfd mutated during aborted downgrade: $_out" >&2
            exit 1
        }
    done
}

# 4. Normal forward upgrades and same-version reinstalls remain unaffected.
scenario_dpkg_forward_upgrade_and_same_version_reinstall_allowed() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.26000+g3333333" "$WORKDIR/v3.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    [ "$(installed_status xpf)" = "0.0.25000+g2222222 install ok installed" ] || {
        echo "FAIL: same-version reinstall failed" >&2; exit 1; }

    run_dpkg -i "$WORKDIR/v3.deb" >/dev/null 2>&1
    [ "$(installed_status xpf)" = "0.0.26000+g3333333 install ok installed" ] || {
        echo "FAIL: forward upgrade failed" >&2; exit 1; }
}

# 5. Explicit override XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=1 allows downgrade;
# non-1 values stay refused.
scenario_dpkg_override_env_allows_downgrade() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.24500+g1111111" "$WORKDIR/v1.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    if XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=yes run_dpkg -i "$WORKDIR/v1.deb" >/dev/null 2>&1; then
        echo "FAIL: non-1 override value should remain refused" >&2; exit 1
    fi

    XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=1 run_dpkg -i "$WORKDIR/v1.deb" >"$WORKDIR/out" 2>&1
    [ "$(installed_status xpf)" = "0.0.24500+g1111111 install ok installed" ] || {
        echo "FAIL: override=1 did not permit downgrade" >&2; exit 1; }
    grep -q 'XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=1' "$WORKDIR/out" || {
        echo "FAIL: override warning missing" >&2; exit 1; }
}

# 6. Unenrolled host (no /var/lib/xpf/binary-floor) permits downgrade.
scenario_dpkg_unenrolled_floor_allows_downgrade() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.24500+g1111111" "$WORKDIR/v1.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    rm -f "$ROOT/var/lib/xpf/binary-floor"

    run_dpkg -i "$WORKDIR/v1.deb" >/dev/null 2>&1
    [ "$(installed_status xpf)" = "0.0.24500+g1111111 install ok installed" ] || {
        echo "FAIL: unenrolled downgrade should succeed" >&2; exit 1; }
}

# 7. After `dpkg -r xpf` (rc state, binary-floor still enrolled), preinst blocks
# reinstalling a below-floor post-fix package before unpack, while >= floor works.
scenario_dpkg_rc_reinstall_below_floor_blocked_by_preinst() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.24500+g1111111" "$WORKDIR/v1.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    printf '0.0.25000+g2222222\n' > "$ROOT/var/lib/xpf/binary-floor"
    run_dpkg -r xpf >/dev/null 2>&1
    [ "$(installed_status xpf)" = "0.0.25000+g2222222 deinstall ok config-files" ] || {
        echo "FAIL: expected rc state (deinstall ok config-files), got: $(installed_status xpf)" >&2; exit 1; }

    if run_dpkg -i "$WORKDIR/v1.deb" >"$WORKDIR/out" 2>&1; then
        echo "FAIL: rc reinstall below floor succeeded" >&2
        cat "$WORKDIR/out" >&2
        exit 1
    fi
    grep -q 'refusing downgrade (#19395)' "$WORKDIR/out" || {
        echo "FAIL: rc reinstall refusal did not cite #19395" >&2
        cat "$WORKDIR/out" >&2
        exit 1
    }
    # 2-arg rc-state reinstall (older dpkg without $3) MUST fail closed when
    # enrolled, while 1-arg fresh install stays allowed.
    mkdir -p "$WORKDIR/preinst-check"
    install_real_maintscripts "$WORKDIR/preinst-check"
    if DPKG_ROOT="$ROOT" "$WORKDIR/preinst-check/preinst" install "0.0.25000+g2222222" >/dev/null 2>&1; then
        echo "FAIL: 2-arg rc-state preinst install should fail closed when enrolled" >&2; exit 1
    fi
    DPKG_ROOT="$ROOT" "$WORKDIR/preinst-check/preinst" install >/dev/null 2>&1 || {
        echo "FAIL: 1-arg fresh preinst install should stay allowed" >&2; exit 1
    }

    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    [ "$(installed_status xpf)" = "0.0.25000+g2222222 install ok installed" ] || {
        echo "FAIL: rc reinstall at floor failed" >&2; exit 1; }
}

# 8. Fail-closed checks on corrupt/symlink/dir/empty/multiline/NUL floor and
# empty/unparseable incoming version across prerm and postrm.
scenario_fail_closed_corrupt_symlink_empty_multiline_floor() {
    mkdir -p "$WORKDIR/scripts"
    install_real_maintscripts "$WORKDIR/scripts"
    _prerm="$WORKDIR/scripts/prerm"
    _postrm="$WORKDIR/scripts/postrm"
    _floor="$ROOT/var/lib/xpf/binary-floor"

    assert_both_refuse() {
        _label="$1"
        _ver="$2"
        if DPKG_ROOT="$ROOT" "$_prerm" upgrade "$_ver" >/dev/null 2>&1; then
            echo "FAIL($_label): prerm upgrade '$_ver' unexpectedly allowed" >&2; exit 1
        fi
        if DPKG_ROOT="$ROOT" "$_postrm" upgrade "$_ver" >/dev/null 2>&1; then
            echo "FAIL($_label): postrm upgrade '$_ver' unexpectedly allowed" >&2; exit 1
        fi
    }

    # Valid symlink to real version file -> MUST fail closed
    printf '0.0.10000+g1\n' > "$WORKDIR/real-floor"
    ln -sf "$WORKDIR/real-floor" "$_floor"
    assert_both_refuse "symlink-valid" "0.0.99999+g9"

    # Dangling symlink -> MUST fail closed
    ln -sf "$WORKDIR/does-not-exist" "$_floor"
    assert_both_refuse "symlink-dangling" "0.0.99999+g9"

    # Directory -> MUST fail closed
    rm -f "$_floor"
    mkdir -p "$_floor"
    assert_both_refuse "directory" "0.0.99999+g9"
    rmdir "$_floor"

    # Empty file -> MUST fail closed
    : > "$_floor"
    assert_both_refuse "empty" "0.0.99999+g9"

    # Whitespace-only -> MUST fail closed
    printf '   \t\n  \n' > "$_floor"
    assert_both_refuse "whitespace-only" "0.0.99999+g9"

    # Multi-line -> MUST fail closed
    printf '0.0.25000+g2\n0.0.20000+g1\n' > "$_floor"
    assert_both_refuse "multiline" "0.0.99999+g9"

    # Flag-like / non-Debian version -> MUST fail closed
    printf -- '--help\n' > "$_floor"
    assert_both_refuse "flag-injection" "0.0.99999+g9"

    printf 'not-a-version\n' > "$_floor"
    assert_both_refuse "non-digit-start" "0.0.99999+g9"

    # Embedded NUL byte -> MUST fail closed
    printf '0.0.25000\000garbage\n' > "$_floor"
    assert_both_refuse "nul-byte" "0.0.99999+g9"

    # Valid floor + empty or invalid incoming version -> MUST fail closed
    printf '0.0.25000+g2\n' > "$_floor"
    assert_both_refuse "empty-incoming" ""
    assert_both_refuse "invalid-incoming" "not-a-version"
    assert_both_refuse "flag-incoming" "--help"

    # failed-upgrade: empty $3 while enrolled -> MUST fail closed;
    # $3 >= floor -> allowed for normal forward-upgrade Policy §6.6 recovery;
    # $3 < floor -> MUST refuse.
    if DPKG_ROOT="$ROOT" "$_prerm" failed-upgrade "0.0.25000+g2" >/dev/null 2>&1; then
        echo "FAIL: prerm failed-upgrade without \$3 should fail closed" >&2; exit 1
    fi
    if DPKG_ROOT="$ROOT" "$_prerm" failed-upgrade "0.0.25000+g2" "0.0.20000+g1" >/dev/null 2>&1; then
        echo "FAIL: prerm failed-upgrade below floor should refuse" >&2; exit 1
    fi
    DPKG_ROOT="$ROOT" "$_prerm" failed-upgrade "0.0.25000+g2" "0.0.26000+g3" >/dev/null 2>&1 || {
        echo "FAIL: prerm failed-upgrade >= floor should allow forward recovery" >&2; exit 1
    }
    if DPKG_ROOT="$ROOT" "$_postrm" failed-upgrade "0.0.25000+g2" "0.0.20000+g1" >/dev/null 2>&1; then
        echo "FAIL: postrm failed-upgrade below floor should refuse" >&2; exit 1
    fi
    DPKG_ROOT="$ROOT" "$_postrm" failed-upgrade "0.0.25000+g2" "0.0.26000+g3" >/dev/null 2>&1 || {
        echo "FAIL: postrm failed-upgrade >= floor should allow forward recovery" >&2; exit 1
    }
}

# 9. APT DPkg::Pre-Install-Pkgs hook blocks pre-#10848 downgrades BEFORE dpkg
# even runs (including repeated attempts), while leaving unrelated packages,
# forward upgrades, rc-state (missing helper), and explicit override working.
scenario_apt_hook_blocks_prefloor_downgrade_before_dpkg() {
    [ -f "$APT_CONF" ] || { echo "FAIL: missing $APT_CONF" >&2; exit 1; }
    [ -f "$APT_HOOK" ] || { echo "FAIL: missing $APT_HOOK" >&2; exit 1; }

    mkdir -p \
        "$ROOT/etc/apt/apt.conf.d" \
        "$ROOT/etc/apt/sources.list.d" \
        "$ROOT/etc/apt/preferences.d" \
        "$ROOT/var/lib/apt/lists/partial" \
        "$ROOT/var/cache/apt/archives/partial" \
        "$ROOT/var/log/apt" \
        "$ROOT/usr/local/lib/xpf"

    # Install patched APT hook and apt.conf.d fragment into hermetic ROOT,
    # isolating APT_CONFIG from host /etc/apt/apt.conf.d/* so real apt.conf.d
    # directory loading is exercised cleanly.
    sed \
        -e "s#^BINARY_FLOOR=.*#BINARY_FLOOR=$ROOT/var/lib/xpf/binary-floor#" \
        "$APT_HOOK" > "$ROOT/usr/local/lib/xpf/apt-binary-floor-check"
    chmod 755 "$ROOT/usr/local/lib/xpf/apt-binary-floor-check"
    sed \
        -e "s#/usr/local/lib/xpf/apt-binary-floor-check#$ROOT/usr/local/lib/xpf/apt-binary-floor-check#g" \
        "$APT_CONF" > "$ROOT/etc/apt/apt.conf.d/90xpf-binary-floor"

    cat > "$WORKDIR/apt.conf" <<EOF
Dir "$ROOT";
Dir::Etc::main "/dev/null";
Dir::Etc::parts "$ROOT/etc/apt/apt.conf.d";
Dir::State::status "$ROOT/var/lib/dpkg/status";
DPkg::Options {
    "--force-not-root";
    "--force-script-chrootless";
    "--root=$ROOT";
    "--admindir=$ROOT/var/lib/dpkg";
    "--log=/dev/null";
};
Debug::NoLocking "true";
EOF

    run_apt() {
        APT_CONFIG="$WORKDIR/apt.conf" apt-get -y "$@"
    }

    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.26000+g3333333" "$WORKDIR/v3.deb"
    mkdir -p "$WORKDIR/markers"
    build_prefloor_deb "0.0.20000+g1111111" "$WORKDIR/v1-prefloor.deb" "$WORKDIR/markers"

    # Unrelated dummy package
    mkdir -p "$WORKDIR/other/DEBIAN"
    cat > "$WORKDIR/other/DEBIAN/control" <<'EOF'
Package: xpf-unrelated-testpkg
Version: 1.0
Architecture: amd64
Maintainer: test <test@example.invalid>
Description: unrelated package
EOF
    dpkg-deb --build "$WORKDIR/other" "$WORKDIR/other.deb" >/dev/null 2>&1

    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    # Pre-#10848 downgrade via apt-get MUST fail BEFORE dpkg runs, on BOTH attempts.
    for _attempt in 1 2; do
        if run_apt --allow-downgrades install "$WORKDIR/v1-prefloor.deb" >"$WORKDIR/apt-out-$_attempt" 2>&1; then
            echo "FAIL(apt attempt $_attempt): pre-floor downgrade via apt unexpectedly succeeded" >&2
            cat "$WORKDIR/apt-out-$_attempt" >&2
            exit 1
        fi
        grep -q 'refusing downgrade (#19395)' "$WORKDIR/apt-out-$_attempt" || {
            echo "FAIL(apt attempt $_attempt): apt refusal did not cite #19395" >&2
            cat "$WORKDIR/apt-out-$_attempt" >&2
            exit 1
        }
        [ "$(installed_status xpf)" = "0.0.25000+g2222222 install ok installed" ] || {
            echo "FAIL(apt attempt $_attempt): dpkg state mutated despite apt hook refusal" >&2; exit 1; }
        [ "$("$ROOT/usr/local/share/xpf/staged/xpfd")" = "xpfd 0.0.25000+g2222222" ] || {
            echo "FAIL(apt attempt $_attempt): staged/xpfd mutated despite apt hook refusal" >&2; exit 1; }
        [ ! -e "$WORKDIR/markers/prefloor-published" ] && [ ! -e "$WORKDIR/markers/prefloor-cutover" ] || {
            echo "FAIL(apt attempt $_attempt): pre-floor binary ran despite apt hook" >&2; exit 1; }
    done

    # Unrelated package install MUST succeed even when binary-floor is corrupt,
    # while installing xpf itself MUST fail closed on the corrupt floor!
    printf 'CORRUPT-FLOOR\n' > "$ROOT/var/lib/xpf/binary-floor"
    run_apt install "$WORKDIR/other.deb" >/dev/null 2>&1 || {
        echo "FAIL: corrupt binary-floor blocked unrelated package install via apt" >&2; exit 1; }
    [ "$(installed_status xpf-unrelated-testpkg)" = "1.0 install ok installed" ] || {
        echo "FAIL: unrelated package did not install" >&2; exit 1; }
    if run_apt install "$WORKDIR/v3.deb" >"$WORKDIR/apt-corrupt-xpf" 2>&1; then
        echo "FAIL: corrupt binary-floor did not fail closed on xpf install via apt" >&2
        cat "$WORKDIR/apt-corrupt-xpf" >&2
        exit 1
    fi
    grep -q 'refusing upgrade (#19395)' "$WORKDIR/apt-corrupt-xpf" || {
        echo "FAIL: corrupt-floor xpf refusal did not cite #19395" >&2
        cat "$WORKDIR/apt-corrupt-xpf" >&2
        exit 1
    }

    # Restore valid floor: forward upgrade via apt succeeds.
    printf '0.0.25000+g2222222\n' > "$ROOT/var/lib/xpf/binary-floor"
    run_apt install "$WORKDIR/v3.deb" >/dev/null 2>&1 || {
        echo "FAIL: forward xpf upgrade via apt failed" >&2; exit 1; }
    [ "$(installed_status xpf)" = "0.0.26000+g3333333 install ok installed" ] || {
        echo "FAIL: forward upgrade via apt did not update dpkg status" >&2; exit 1; }

    # Explicit override permits apt downgrade.
    XPF_ALLOW_BINARY_FLOOR_DOWNGRADE=1 run_apt --allow-downgrades install "$WORKDIR/v1-prefloor.deb" >/dev/null 2>&1 || {
        echo "FAIL: override=1 did not permit apt downgrade" >&2; exit 1; }

    # Simulate rc state (helper removed, conffile still present): apt still works.
    rm -f "$ROOT/usr/local/lib/xpf/apt-binary-floor-check"
    run_apt install --reinstall "$WORKDIR/other.deb" >/dev/null 2>&1 || {
        echo "FAIL: apt broke when helper script absent (rc state)" >&2; exit 1; }
}

# 10. Validator parity across all scripts carrying is_valid_debian_version.
scenario_debian_version_validator_parity() {
    [ -f "$APT_HOOK" ] || { echo "FAIL: missing $APT_HOOK" >&2; exit 1; }
    for _script in "$PRERM" "$POSTRM" "$PREINST" "$APT_HOOK"; do
        _fn=$(awk '/^is_valid_debian_version\(\) \{/{f=1} f{print} f&&/^\}/{exit}' "$_script")
        [ -n "$_fn" ] || { echo "FAIL: is_valid_debian_version missing in $_script" >&2; exit 1; }
        (
            eval "$_fn"
            for _ok in "0.0.25000+gabcdef123456" "0.0.1" "1:2.3.4-1" "1.0~rc1+deb1-2" "0.0.25000-rc1-1"; do
                is_valid_debian_version "$_ok" || { echo "FAIL($_script): rejected valid '$_ok'" >&2; exit 1; }
            done
            for _bad in "" "notvalid" "-1.0" ":1.0" "a:1.0" "1:2:3" "1.0-" "1.0-a_b" "1.0_bad" "1.0%n" "1.0 2.0" "--help"; do
                if is_valid_debian_version "$_bad"; then
                    echo "FAIL($_script): accepted invalid '$_bad'" >&2; exit 1
                fi
            done
            # Trailing newline in upstream or revision must be rejected (command
            # substitution would silently strip trailing \n without a sentinel).
            _nl_up="1.0
"
            _nl_rev="1.0-1
"
            if is_valid_debian_version "$_nl_up"; then
                echo "FAIL($_script): accepted upstream with trailing newline" >&2; exit 1
            fi
            if is_valid_debian_version "$_nl_rev"; then
                echo "FAIL($_script): accepted revision with trailing newline" >&2; exit 1
            fi
        )
    done
}

# 11. #20151: two consecutive raw `dpkg -i` replays of a pre-floor .deb must
# BOTH be blocked from publishing or cutting below the floor, the persistent
# apt-hook copy under /var/lib/xpf must survive payload removal, and installing
# an authorized >= floor package must lift the diversion and recover cleanly.
scenario_dpkg_second_prefloor_replay_still_blocked_and_recovers_20151() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1
    seed_standalone_hardened_layout "0.0.25000+g2222222"

    # Mirror postinst's persistent apt-hook copy alongside the conffile check.
    sed "s#^BINARY_FLOOR=.*#BINARY_FLOOR=$ROOT/var/lib/xpf/binary-floor#" "$APT_HOOK" \
        > "$ROOT/var/lib/xpf/apt-binary-floor-check"
    chmod 755 "$ROOT/var/lib/xpf/apt-binary-floor-check"

    mkdir -p "$WORKDIR/markers"
    build_prefloor_deb "0.0.20000+g1111111" "$WORKDIR/v1-prefloor.deb" "$WORKDIR/markers"

    # Replay #1: pre-floor failed-upgrade swallows exit 1, but v2-postrm
    # disarms $STAGED and installs the xpf-binary-floor-guard dpkg-divert.
    run_dpkg -i "$WORKDIR/v1-prefloor.deb" >"$WORKDIR/out1" 2>&1 || true
    [ ! -e "$WORKDIR/markers/prefloor-published" ] || {
        echo "FAIL: replay #1 published below floor!" >&2; exit 1; }
    [ ! -e "$WORKDIR/markers/prefloor-cutover" ] || {
        echo "FAIL: replay #1 cut below floor!" >&2; exit 1; }
    grep -Fq 'dpkg-divert --package xpf-binary-floor-guard --no-rename --remove /usr/local/share/xpf/staged/xpfd' "$WORKDIR/out1" || {
        echo "FAIL: disarm_below_floor_staged omitted exact manual dpkg-divert recovery command" >&2
        cat "$WORKDIR/out1" >&2
        exit 1
    }

    # Aborted recovery attempt before Replay #2: if v3's preinst fails a
    # pre-unpack gate (e.g., contended upgrade.lock), it MUST NOT strip the
    # quarantine diversion before exiting!
    build_postfix_deb "0.0.26000+g3333333" "$WORKDIR/v3.deb"
    mkdir -p "$ROOT/run/xpf"
    : > "$ROOT/run/xpf/upgrade.lock"
    if flock "$ROOT/run/xpf/upgrade.lock" sh -c '
        dpkg --force-not-root --force-script-chrootless \
            --root="$1" --admindir="$1/var/lib/dpkg" --log=/dev/null \
            -i "$2" >/dev/null 2>&1
    ' _ "$ROOT" "$WORKDIR/v3.deb"; then
        echo "FAIL: v3 install unexpectedly succeeded while upgrade.lock was held" >&2; exit 1
    fi
    if ! dpkg-divert --admindir="$ROOT/var/lib/dpkg" --listpackage /usr/local/share/xpf/staged/xpfd 2>/dev/null | grep -qx 'xpf-binary-floor-guard'; then
        echo "FAIL: aborted preinst recovery stripped binary-floor diversion early!" >&2; exit 1
    fi

    # Replay #2: v1's scripts are now installed (no floor check in v1), yet
    # the dpkg-divert MUST divert v1's staged/xpfd to the quarantined path so
    # replay #2 STILL cannot publish or cut below the enrolled floor.
    run_dpkg -i "$WORKDIR/v1-prefloor.deb" >"$WORKDIR/out2" 2>&1 || true
    if [ -e "$WORKDIR/markers/prefloor-published" ]; then
        echo "FAIL: replay #2 published below floor!" >&2
        cat "$WORKDIR/out2" >&2
        exit 1
    fi
    if [ -e "$WORKDIR/markers/prefloor-cutover" ]; then
        echo "FAIL: replay #2 cut standalone node below floor!" >&2
        cat "$WORKDIR/out2" >&2
        exit 1
    fi
    [ ! -e "$ROOT/usr/local/share/xpf/staged/xpfd" ] || {
        echo "FAIL: replay #2 left active staged/xpfd unquarantined" >&2; exit 1; }
    [ "$(readlink "$ROOT/var/lib/xpf/versions/current")" = "0.0.25000+g2222222" ] || {
        echo "FAIL: versions/current mutated on replay #2" >&2; exit 1; }
    # Persistent apt hook copy survives v1's downgrade payload deletion and
    # debian/xpf.apt-binary-floor references it as fallback.
    [ -x "$ROOT/var/lib/xpf/apt-binary-floor-check" ] || {
        echo "FAIL: persistent apt-binary-floor-check missing after v1 replay" >&2; exit 1; }
    grep -Fq '/var/lib/xpf/apt-binary-floor-check' "$APT_CONF" || {
        echo "FAIL: apt-binary-floor conffile missing persistent fallback path" >&2; exit 1; }
    if printf '%s\n' "$WORKDIR/v1-prefloor.deb" | "$ROOT/var/lib/xpf/apt-binary-floor-check" >/dev/null 2>&1; then
        echo "FAIL: persistent apt hook copy failed to refuse v1-prefloor.deb" >&2; exit 1
    fi

    # Recovery: installing v3 >= floor lifts the diversion in preinst and
    # restores /usr/local/share/xpf/staged/xpfd cleanly.
    run_dpkg -i "$WORKDIR/v3.deb" >"$WORKDIR/out3" 2>&1 || {
        echo "FAIL: recovery install of v3 >= floor failed:" >&2
        cat "$WORKDIR/out3" >&2
        exit 1
    }
    [ -x "$ROOT/usr/local/share/xpf/staged/xpfd" ] || {
        echo "FAIL: recovery install of v3 did not unpack staged/xpfd" >&2; exit 1; }
    [ ! -e "$ROOT/usr/local/share/xpf/staged/xpfd.below-floor-quarantined" ] || {
        echo "FAIL: quarantined file survived recovery install" >&2; exit 1; }
    if dpkg-divert --admindir="$ROOT/var/lib/dpkg" --listpackage /usr/local/share/xpf/staged/xpfd 2>/dev/null | grep -qx 'xpf-binary-floor-guard'; then
        echo "FAIL: binary-floor diversion remained active after v3 recovery" >&2; exit 1
    fi

    # postinst abort-upgrade also lifts any quarantine diversion installed
    # during an aborted downgrade unwinding back to a healthy >= floor package.
    dpkg-divert --admindir="$ROOT/var/lib/dpkg" --package xpf-binary-floor-guard \
        --divert /usr/local/share/xpf/staged/xpfd.below-floor-quarantined \
        --no-rename --add /usr/local/share/xpf/staged/xpfd >/dev/null 2>&1
    : > "$ROOT/usr/local/share/xpf/staged/xpfd.below-floor-quarantined"
    sed 's@^#DEBHELPER#$@:@' "$POSTINST" > "$WORKDIR/real-postinst"
    chmod +x "$WORKDIR/real-postinst"
    DPKG_ROOT="$ROOT" DPKG_ADMINDIR="$ROOT/var/lib/dpkg" "$WORKDIR/real-postinst" abort-upgrade "0.0.20000+g1111111" >/dev/null 2>&1
    if dpkg-divert --admindir="$ROOT/var/lib/dpkg" --listpackage /usr/local/share/xpf/staged/xpfd 2>/dev/null | grep -qx 'xpf-binary-floor-guard'; then
        echo "FAIL: postinst abort-upgrade left binary-floor diversion active" >&2; exit 1
    fi
    [ ! -e "$ROOT/usr/local/share/xpf/staged/xpfd.below-floor-quarantined" ] || {
        echo "FAIL: postinst abort-upgrade left quarantined staged binary behind" >&2; exit 1; }
}

# 12. #20393: the fail-closed unreadable-status marker lives outside dpkg's
# infodb (/var/lib/xpf-state/upgrade-deferred-unreadable), so real dpkg unpack
# and remove NEVER reap it; only purge (or postinst clear) removes it.
scenario_unreadable_status_marker_survives_dpkg_unpack_and_remove_20393() {
    build_postfix_deb "0.0.25000+g2222222" "$WORKDIR/v2.deb"
    build_postfix_deb "0.0.26000+g3333333" "$WORKDIR/v3.deb"
    run_dpkg -i "$WORKDIR/v2.deb" >/dev/null 2>&1

    mkdir -p "$ROOT/var/lib/xpf-state"
    marker="$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable"
    printf 'status=unreadable\n' > "$marker"

    # Unpack/upgrade to v3 must NOT reap the marker.
    run_dpkg -i "$WORKDIR/v3.deb" >/dev/null 2>&1
    [ -f "$marker" ] || {
        echo "FAIL: dpkg unpack/upgrade reaped fail-closed unreadable-status marker" >&2; exit 1; }

    # Remove (without purge) must NOT reap the marker.
    run_dpkg --remove xpf >/dev/null 2>&1
    [ -f "$marker" ] || {
        echo "FAIL: dpkg remove reaped fail-closed unreadable-status marker" >&2; exit 1; }

    # Purge removes the marker cleanly.
    run_dpkg --purge xpf >/dev/null 2>&1
    [ ! -e "$marker" ] || {
        echo "FAIL: dpkg purge left unreadable-status marker behind" >&2; exit 1; }
}

run_scenario dpkg_prefloor_replay_standalone_blocked
run_scenario dpkg_prefloor_pre1964_replay_preserves_hardened_layout
run_scenario dpkg_postfix_downgrade_aborts_before_unpack
run_scenario dpkg_forward_upgrade_and_same_version_reinstall_allowed
run_scenario dpkg_override_env_allows_downgrade
run_scenario dpkg_unenrolled_floor_allows_downgrade
run_scenario dpkg_rc_reinstall_below_floor_blocked_by_preinst
run_scenario fail_closed_corrupt_symlink_empty_multiline_floor
run_scenario apt_hook_blocks_prefloor_downgrade_before_dpkg
run_scenario debian_version_validator_parity
run_scenario dpkg_second_prefloor_replay_still_blocked_and_recovers_20151
run_scenario unreadable_status_marker_survives_dpkg_unpack_and_remove_20393

echo "ALL BINARY-FLOOR DOWNGRADE SCENARIOS PASSED"
