#!/bin/sh
# First-install seed safety (#10771) and upgrade absent-link recovery (#2000).
# The postinst is shell, so it is tested in shell. Run:
#
#   sh   test/debian/postinst-test.sh
#   dash test/debian/postinst-test.sh
#
# It runs the REAL postinst with layout paths rewritten to a temp ROOT. The
# first-install cells exercise `configure ""` on success and seed failure,
# then kill the postinst shell while seed-runtime is blocked and assert all
# staged launch links already exist. The upgrade cells prove absent links
# recover through versions/current rather than staged, cover a newly managed
# binary, and retain the #2000 old-bug non-tautology control.
set -e

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
POSTINST="${1:-$HERE/../../debian/xpf.postinst}"
RULES="${2:-$HERE/../../debian/rules}"
[ -f "$POSTINST" ] || { echo "postinst not found: $POSTINST" >&2; exit 1; }
[ -f "$RULES" ] || { echo "rules not found: $RULES" >&2; exit 1; }

BINS="xpfd cli xpf-userspace-dp xpf-day0-config"

# Run the REAL postinst with rewritten filesystem paths under a temp ROOT.
# Keep the production systemd-directory condition intact and exercise its true
# branch with fake systemctl and a hermetic /proc/<pid>/exe symlink.
patched_postinst() {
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
      -e "s#^SYSTEMD_ETC_DIR=.*#SYSTEMD_ETC_DIR=\${DPKG_ROOT:-$ROOT}/etc/systemd/system#" \
      -e "s#^DSH_ENABLED_DIR=.*#DSH_ENABLED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-enabled#" \
      -e "s#^DSH_MASKED_DIR=.*#DSH_MASKED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-masked#" \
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
      -e "s#/usr/local/sbin/xpf-uefi-slots#$ROOT/usr/local/sbin/xpf-uefi-slots#g" \
      -e "s#/run/systemd/system#$ROOT/run/systemd/system#g" \
      "$POSTINST" > "$ROOT/postinst.raw"
    # #19531/#16458: simulate debhelper's substitution of the standalone
    # #DEBHELPER# token based on debian/rules:
    #   - If debian/rules lacks `--no-start` on `dh_installsystemd ... --name=xpfd`,
    #     splice debhelper's `postinst-systemd-start` (`deb-systemd-invoke start
    #     xpfd.service`) so `scenario_standalone_enabled_stopped_skips_cut_and_start`
    #     REDs immediately on reverting `--no-start`.
    #   - When XPF_TEST_SIMULATE_INPUT_CLOSED_ENABLE=1, record where debhelper
    #     enables `xpf-input-closed.service` so the #16458 fresh-install ordering
    #     scenario proves `xpfd.service` starts strictly before `xpf-input-closed`
    #     is enabled.
    xpfd_dh_line=$(grep -E 'dh_installsystemd.*--name=xpfd([[:space:]]|$)' "$RULES" || true)
    xpfd_has_no_start=0
    case "$xpfd_dh_line" in
        *--no-start*) xpfd_has_no_start=1 ;;
    esac
    awk -v no_start="$xpfd_has_no_start" -v root="$ROOT" '
      /^[[:space:]]*#DEBHELPER#[[:space:]]*$/ {
        if (no_start == 0) {
          print "if [ \"$1\" = \"configure\" ] || [ \"$1\" = \"abort-upgrade\" ] || [ \"$1\" = \"abort-deconfigure\" ] || [ \"$1\" = \"abort-remove\" ]; then"
          print "    if [ -z \"${DPKG_ROOT:-}\" ] && [ -d \"" root "/run/systemd/system\" ]; then"
          print "        systemctl --system daemon-reload >/dev/null 2>&1 || true"
          print "        if command -v deb-systemd-invoke >/dev/null 2>&1; then"
          print "            deb-systemd-invoke start '\''xpfd.service'\'' >/dev/null || true"
          print "        fi"
          print "    fi"
          print "fi"
        }
        print "if [ \"${XPF_TEST_SIMULATE_INPUT_CLOSED_ENABLE:-}\" = \"1\" ] && [ \"$1\" = \"configure\" ]; then"
        print "    deb-systemd-helper enable '\''xpf-input-closed.service'\'' >/dev/null || true"
        print "fi"
        next
      }
      { print }
    ' "$ROOT/postinst.raw" > "$ROOT/postinst"
    rm -f "$ROOT/postinst.raw"
    chmod +x "$ROOT/postinst"
    [ "$(grep -E '^STAGED=' "$ROOT/postinst" || true)" = "STAGED=$ROOT/usr/local/share/xpf/staged" ] || {
        echo "FAIL: patched postinst missing rewritten STAGED assignment"; exit 1; }
    [ "$(grep -E '^SBIN=' "$ROOT/postinst" || true)" = "SBIN=$ROOT/usr/local/sbin" ] || {
        echo "FAIL: patched postinst missing rewritten SBIN assignment"; exit 1; }
    [ "$(grep -E '^XPF_RUN_DIR=' "$ROOT/postinst" || true)" = "XPF_RUN_DIR=$ROOT/run/xpf" ] || {
        echo "FAIL: patched postinst missing rewritten XPF_RUN_DIR assignment"; exit 1; }
    [ "$(grep -E '^XPF_UPGRADE_STATUS=' "$ROOT/postinst" || true)" = "XPF_UPGRADE_STATUS=$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: patched postinst missing rewritten durable upgrade-status path"; exit 1; }
    [ "$(grep -E '^XPF_UPGRADE_STATUS_UNREADABLE=' "$ROOT/postinst" || true)" = "XPF_UPGRADE_STATUS_UNREADABLE=$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable" ] || {
        echo "FAIL: patched postinst missing rewritten durable unreadable-status path"; exit 1; }
    [ "$(grep -E '^XPF_VERSIONS_DIR=' "$ROOT/postinst" || true)" = "XPF_VERSIONS_DIR=$ROOT/var/lib/xpf/versions" ] || {
        echo "FAIL: patched postinst missing rewritten versions path"; exit 1; }
    [ "$(grep -E '^XPF_PROC_DIR=' "$ROOT/postinst" || true)" = "XPF_PROC_DIR=$ROOT/proc" ] || {
        echo "FAIL: patched postinst missing rewritten proc path"; exit 1; }
    [ "$(grep -E '^XPF_SYSTEMD_RUN_DIR=' "$ROOT/postinst" || true)" = "XPF_SYSTEMD_RUN_DIR=$ROOT/run/systemd/system" ] || {
        echo "FAIL: patched postinst missing rewritten systemd run dir path"; exit 1; }
    [ "$(grep -E '^SYSTEMD_ETC_DIR=' "$ROOT/postinst" || true)" = "SYSTEMD_ETC_DIR=\${DPKG_ROOT:-$ROOT}/etc/systemd/system" ] || {
        echo "FAIL: patched postinst missing rewritten SYSTEMD_ETC_DIR path"; exit 1; }
    [ "$(grep -E '^DSH_ENABLED_DIR=' "$ROOT/postinst" || true)" = "DSH_ENABLED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-enabled" ] || {
        echo "FAIL: patched postinst missing rewritten DSH_ENABLED_DIR path"; exit 1; }
    [ "$(grep -E '^DSH_MASKED_DIR=' "$ROOT/postinst" || true)" = "DSH_MASKED_DIR=\${DPKG_ROOT:-$ROOT}/var/lib/systemd/deb-systemd-helper-masked" ] || {
        echo "FAIL: patched postinst missing rewritten DSH_MASKED_DIR path"; exit 1; }
    [ "$(grep -E '^XPF_SYSTEMD_SYSCTL=' "$ROOT/postinst" || true)" = "XPF_SYSTEMD_SYSCTL=$ROOT/usr/lib/systemd/systemd-sysctl" ] || {
        echo "FAIL: patched postinst missing rewritten systemd-sysctl path"; exit 1; }
    [ "$(grep -E '^XPF_SYSTEMD_SYSCTL_FALLBACK=' "$ROOT/postinst" || true)" = "XPF_SYSTEMD_SYSCTL_FALLBACK=$ROOT/lib/systemd/systemd-sysctl" ] || {
        echo "FAIL: patched postinst missing rewritten systemd-sysctl fallback path"; exit 1; }
    [ "$(grep -E '^XPF_POLICY_RC_D=' "$ROOT/postinst" || true)" = "XPF_POLICY_RC_D=$ROOT/usr/sbin/policy-rc.d" ] || {
        echo "FAIL: patched postinst missing rewritten policy-rc.d path"; exit 1; }
    current_line=$(grep -E '^[[:space:]]*CURRENT_DIR=' "$ROOT/postinst" || true)
    case "$current_line" in
        *"CURRENT_DIR=$ROOT/var/lib/xpf/versions/current") ;;
        *) echo "FAIL: patched postinst missing rewritten CURRENT_DIR assignment"; exit 1 ;;
    esac
    [ "$(grep -E '^XPF_NODE_ID_FILE=' "$ROOT/postinst" || true)" = "XPF_NODE_ID_FILE=$ROOT/etc/xpf/node-id" ] || {
        echo "FAIL: patched postinst missing rewritten XPF_NODE_ID_FILE assignment"; exit 1; }
    [ "$(grep -E '^XPF_CONFIGDB_DIR=' "$ROOT/postinst" || true)" = "XPF_CONFIGDB_DIR=$ROOT/etc/xpf/.configdb" ] || {
        echo "FAIL: patched postinst missing rewritten XPF_CONFIGDB_DIR assignment"; exit 1; }
    grep -Fqx '            elif [ "$CLUSTER_MODE" = "clustered" ]; then' "$ROOT/postinst" || {
        echo "FAIL: patched postinst missing clustered-mode stage-only gate"; exit 1; }
    grep -Fq '[ -z "${DPKG_ROOT:-}" ] && [ "$XPFD_PRIOR_ACTIVE" = "1" ] && [ -d "$XPF_SYSTEMD_RUN_DIR" ] && ! systemctl is-active --quiet xpfd' "$ROOT/postinst" || {
        echo "FAIL: patched postinst missing prior-active-gated systemd-directory safety net"; exit 1; }
    grep -Fq "if [ -e $ROOT/etc/xpf/appliance ] || [ -d $ROOT/etc/xpf/.configdb ]; then" "$ROOT/postinst" || {
        echo "FAIL: patched postinst missing rewritten #16458 foreign-host guard"; exit 1; }
    awk -v app="$ROOT/etc/xpf/appliance" -v db="$ROOT/etc/xpf/.configdb" '
      {
        line = $0
        while ((i = index(line, app)) > 0) line = substr(line, 1, i - 1) substr(line, i + length(app))
        while ((i = index(line, db)) > 0) line = substr(line, 1, i - 1) substr(line, i + length(db))
        if (index(line, "/etc/xpf/appliance") > 0 || index(line, "/etc/xpf/.configdb") > 0) {
          exit 1
        }
      }
    ' "$ROOT/postinst" || {
        echo "FAIL: patched postinst still contains un-rewritten /etc/xpf/appliance or /etc/xpf/.configdb reference"; exit 1; }
    grep -Fq "UEFI_SLOTS_BIN=\"\${XPF_UEFI_SLOTS_BIN:-$ROOT/usr/local/sbin/xpf-uefi-slots}\"" "$ROOT/postinst" || {
        echo "FAIL: patched postinst missing rewritten UEFI_SLOTS_BIN default"; exit 1; }
}

run_scenario() {
    name="$1"
    ROOT=$(mktemp -d)
    STAGED="$ROOT/usr/local/share/xpf/staged"
    SBIN="$ROOT/usr/local/sbin"
    VERSIONS="$ROOT/var/lib/xpf/versions"
    CURRENT="$VERSIONS/current"
    patched_postinst
    "scenario_$name"
    rm -rf "$ROOT"
    echo "PASS $name"
}

# Build a hardened layout: versions/<ver>/<bin>, current -> <ver>, sbin ->
# versions/current/<bin>. The staged xpfd is a stub that answers the two
# subcommands the upgrade branch invokes (`publish-generation`, `upgrade`).
# publish-generation exits 0 here; the postinst still SKIPS the cut because the
# test drops a node-id file so the node is treated as CLUSTERED (stage-only).
# That keeps the scenarios focused on the absent-link recovery loop, not the
# cut machine.
build_hardened() {
    ver="$1"
    mkdir -p "$STAGED" "$SBIN" "$VERSIONS/$ver" "$ROOT/etc/xpf"
    : > "$ROOT/etc/xpf/node-id"
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    publish-generation) exit 0 ;;  # published; node-id makes it stage-only
    check-cluster)      echo "standalone"; exit 0 ;;
    upgrade)            exit 0 ;;
    version)            echo "xpfd VER (commit x, built y)"; exit 0 ;;
    *)                  echo "unknown command \"$1\"" >&2; exit 1 ;;
esac
EOF
    sed -i "s/VER/$ver/" "$STAGED/xpfd"
    chmod +x "$STAGED/xpfd"
    echo "bin-xpfd" > "$VERSIONS/$ver/xpfd"; chmod +x "$VERSIONS/$ver/xpfd"
    for b in cli xpf-userspace-dp xpf-day0-config; do
        echo "bin-$b" > "$STAGED/$b"; chmod +x "$STAGED/$b"
        echo "bin-$b" > "$VERSIONS/$ver/$b"; chmod +x "$VERSIONS/$ver/$b"
    done
    ln -sf "$ver" "$CURRENT"
    for b in $BINS; do
        ln -sf "$CURRENT/$b" "$SBIN/$b"
    done
}

# First-install success: the fake seed-runtime adopts the pre-created staged
# launch links into the versioned chain, exercising the configure "" branch.
build_first_install_success() {
    mkdir -p "$STAGED"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    cat > "$STAGED/xpfd" <<EOF
#!/bin/sh
case "\$1" in
    seed-runtime)
        mkdir -p "$VERSIONS/1.0.0"
        for b in $BINS; do cp "$STAGED/\$b" "$VERSIONS/1.0.0/\$b"; done
        ln -sfn 1.0.0 "$CURRENT"
        for b in $BINS; do ln -sfn "$CURRENT/\$b" "$SBIN/\$b"; done
        exit 0 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"
}

scenario_first_install_configure_empty_seeds_layout() {
    build_first_install_success
    "$ROOT/postinst" configure ""
    for b in $BINS; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: first install omitted sbin/$b"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$CURRENT/$b" ] || {
            echo "FAIL: first install $b link is not through versions/current"; exit 1; }
        cmp -s "$STAGED/$b" "$SBIN/$b" || {
            echo "FAIL: first install $b link does not resolve to the versioned staged bytes"; exit 1; }
    done
}

scenario_first_install_seed_failure_falls_back_to_staged() {
    mkdir -p "$STAGED"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    seed-runtime) exit 1 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"
    "$ROOT/postinst" configure ""
    for b in $BINS; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: seed failure left sbin/$b absent"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: seed failure $b fallback is not direct-staged"; exit 1; }
        [ -x "$SBIN/$b" ] || { echo "FAIL: seed failure sbin/$b is not launchable"; exit 1; }
    done
}


# Kill the postinst shell while seed-runtime is still running. All sbin names
# must already resolve to staged binaries even though neither the seed's step 4
# nor #DEBHELPER# can run.
scenario_first_install_killed_during_seed_keeps_launch_links() {
    mkdir -p "$STAGED"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    cat > "$STAGED/xpfd" <<EOF
#!/bin/sh
case "\$1" in
    seed-runtime)
        echo \$\$ > "$ROOT/seed-child.pid"
        : > "$ROOT/seed-started"
        while [ ! -e "$ROOT/release-seed" ]; do sleep 0.05; done
        : > "$ROOT/seed-finished"
        exit 0 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"
    "$ROOT/postinst" configure "" &
    postinst_pid=$!
    tries=0
    while [ ! -f "$ROOT/seed-started" ]; do
        tries=$((tries + 1))
        if [ "$tries" -ge 100 ]; then
            kill -KILL "$postinst_pid" 2>/dev/null || true
            echo "FAIL: first-install postinst never entered seed-runtime"; exit 1
        fi
        sleep 0.05
    done
    kill -KILL "$postinst_pid" 2>/dev/null || true
    if wait "$postinst_pid" 2>/dev/null; then
        echo "FAIL: first-install postinst unexpectedly survived SIGKILL"; exit 1
    fi
    : > "$ROOT/release-seed"
    tries=0
    while [ ! -f "$ROOT/seed-finished" ]; do
        tries=$((tries + 1))
        if [ "$tries" -ge 100 ]; then
            echo "FAIL: seed-runtime child did not exit after release"; exit 1
        fi
        sleep 0.05
    done
    for b in $BINS; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: killed postinst left sbin/$b absent"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: killed postinst sbin/$b does not fall back to staged"; exit 1; }
        [ -x "$SBIN/$b" ] || { echo "FAIL: killed postinst sbin/$b is not launchable"; exit 1; }
    done
}

# === #15240: first install must not destroy foreign content at sbin names ===
# /usr/local/sbin is admin-owned. A pre-existing regular file there must be
# moved aside to <path>.xpf-saved (never overwritten) with a warning, and
# the postinst must still link the managed name to staged. On the pre-fix
# postinst the file is replaced by the staged symlink and lost.
scenario_first_install_preserves_foreign_regular_file() {
    build_first_install_success
    mkdir -p "$SBIN"
    printf 'operator-original\n' > "$SBIN/cli"
    chmod 0600 "$SBIN/cli"
    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"
    [ ! -L "$SBIN/cli.xpf-saved" ] && [ -f "$SBIN/cli.xpf-saved" ] || {
        echo "FAIL: foreign cli was not preserved as a regular file at cli.xpf-saved"; exit 1; }
    [ "$(cat "$SBIN/cli.xpf-saved")" = "operator-original" ] || {
        echo "FAIL: preserved cli.xpf-saved content changed"; exit 1; }
    grep -q 'preserving existing' "$ROOT/stderr.txt" || {
        echo "FAIL: postinst printed no preservation warning"; exit 1; }
    [ -L "$SBIN/cli" ] || { echo "FAIL: first install omitted sbin/cli link"; exit 1; }
    for b in $BINS; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: first install omitted sbin/$b"; exit 1; }
    done
}

# A foreign SYMLINK at the xpfd name (operator's own tool wiring) must
# survive the postinst's own linking step untouched — not repointed at
# staged, not moved aside. The staged seed stub is invoked THROUGH this
# symlink, so it cannot run; the postinst's link step is the behaviour
# under test and it must leave the operator's wiring exactly as found.
# (The Go seed's repoint of a preserved non-xpfd name is documented scope
# in docs/log/15240.md; A57-04 anchors the shell clobber.)
scenario_first_install_preserves_foreign_symlink() {
    build_first_install_success
    mkdir -p "$SBIN" "$ROOT/opt/tools"
    printf 'foreign-tool\n' > "$ROOT/opt/tools/xpfd"
    chmod 0755 "$ROOT/opt/tools/xpfd"
    ln -s "$ROOT/opt/tools/xpfd" "$SBIN/xpfd"
    # Rewrite the seed stub wholesale so it mirrors the real seed's
    # #15240 behaviour: skip a sbin entry that is not its own
    # staged/current link instead of repointing it through current.
    cat > "$STAGED/xpfd" <<EOF
#!/bin/sh
case "\$1" in
    seed-runtime)
        mkdir -p "$VERSIONS/1.0.0"
        for b in $BINS; do cp "$STAGED/\$b" "$VERSIONS/1.0.0/\$b"; done
        ln -sfn 1.0.0 "$CURRENT"
        for b in $BINS; do
            if [ -L "$SBIN/\$b" ] && [ "\$(readlink "$SBIN/\$b")" != "$STAGED/\$b" ] && [ "\$(readlink "$SBIN/\$b")" != "$CURRENT/\$b" ]; then :; else ln -sfn "$CURRENT/\$b" "$SBIN/\$b"; fi
        done
        exit 0 ;;
    *) exit 1 ;;
esac
EOF
        chmod 0755 "$STAGED/xpfd"
    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt" || true
    [ -L "$SBIN/xpfd" ] || { echo "FAIL: foreign xpfd symlink was removed"; exit 1; }
    [ "$(readlink "$SBIN/xpfd")" = "$ROOT/opt/tools/xpfd" ] || {
        echo "FAIL: foreign xpfd symlink was repointed to $(readlink "$SBIN/xpfd")"; exit 1; }
    grep -q 'preserving existing symlink' "$ROOT/stderr.txt" || {
        echo "FAIL: postinst printed no foreign-symlink preservation warning"; exit 1; }
    [ ! -e "$SBIN/xpfd.xpf-saved" ] && [ ! -L "$SBIN/xpfd.xpf-saved" ] || {
        echo "FAIL: foreign symlink was needlessly moved aside"; exit 1; }
}

# A REAL DIRECTORY at a managed name is foreign content too: it must be
# moved aside whole (contents intact), not nested into or destroyed.
scenario_first_install_preserves_foreign_directory() {
    build_first_install_success
    mkdir -p "$SBIN/xpfd/inner"
    printf 'dir-content\n' > "$SBIN/xpfd/inner/data"
    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"
    [ -d "$SBIN/xpfd.xpf-saved" ] || {
        echo "FAIL: foreign xpfd directory was not preserved at xpfd.xpf-saved"; exit 1; }
    [ "$(cat "$SBIN/xpfd.xpf-saved/inner/data")" = "dir-content" ] || {
        echo "FAIL: preserved directory content changed"; exit 1; }
    [ -L "$SBIN/xpfd" ] || { echo "FAIL: first install omitted sbin/xpfd link"; exit 1; }
}

# If <path>.xpf-saved is already taken the postinst must refuse (non-zero)
# rather than overwrite either file: the original at the managed name and
# the earlier saved copy both survive byte-identical.
scenario_first_install_refuses_when_saved_name_taken() {
    build_first_install_success
    mkdir -p "$SBIN"
    printf 'second-original\n' > "$SBIN/cli"
    printf 'first-saved\n' > "$SBIN/cli.xpf-saved"
    if "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"; then
        echo "FAIL: postinst succeeded although cli.xpf-saved was already taken"; exit 1
    fi
    [ "$(cat "$SBIN/cli")" = "second-original" ] || {
        echo "FAIL: original cli was modified on the refused install"; exit 1; }
    [ "$(cat "$SBIN/cli.xpf-saved")" = "first-saved" ] || {
        echo "FAIL: pre-existing cli.xpf-saved was overwritten on the refused install"; exit 1; }
    grep -q 'refusing to overwrite' "$ROOT/stderr.txt" || {
        echo "FAIL: postinst printed no refusal warning"; exit 1; }
}

# Control: a symlink already pointing at OUR staged path is our own prior
# attempt (postinst retry after an interrupted first install) and must be
# re-created idempotently — install succeeds and no .xpf-saved appears.
scenario_first_install_recreates_own_staged_symlink() {
    build_first_install_success
    mkdir -p "$SBIN"
    ln -s "$STAGED/cli" "$SBIN/cli"
    "$ROOT/postinst" configure ""
    [ -L "$SBIN/cli" ] || { echo "FAIL: own staged cli symlink was removed"; exit 1; }
    [ "$(readlink "$SBIN/cli")" = "$CURRENT/cli" ] || {
        echo "FAIL: seed did not adopt own cli link through versions/current"; exit 1; }
    [ ! -e "$SBIN/cli.xpf-saved" ] && [ ! -L "$SBIN/cli.xpf-saved" ] || {
        echo "FAIL: own staged symlink was needlessly moved aside"; exit 1; }
}

# Control: the seed-failure fallback still links every managed name
# direct-to-staged when no foreign content is present.
scenario_first_install_seed_failure_no_foreign_still_falls_back() {
    mkdir -p "$STAGED"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    seed-runtime) exit 1 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"
    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"
    for b in $BINS; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: fallback left sbin/$b absent"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: fallback $b is not direct-staged"; exit 1; }
    done
    if grep -q 'preserving' "$ROOT/stderr.txt"; then
        echo "FAIL: preservation warning printed with no foreign content present"; exit 1
    fi
}

# === #19535: seed-failure fallback must preserve foreign sbin symlinks ===
# Combining a foreign symlink at $SBIN/xpfd and $SBIN/cli with a failing
# seed-runtime stub must leave both foreign symlinks untouched while falling
# back uncontested names direct-to-staged.
scenario_first_install_seed_failure_preserves_foreign_symlinks() {
    mkdir -p "$STAGED" "$SBIN" "$ROOT/opt/tools"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    seed-runtime) exit 1 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"
    printf 'foreign-xpfd\n' > "$ROOT/opt/tools/xpfd"
    printf 'foreign-cli\n' > "$ROOT/opt/tools/cli"
    chmod 0755 "$ROOT/opt/tools/xpfd" "$ROOT/opt/tools/cli"
    ln -s "$ROOT/opt/tools/xpfd" "$SBIN/xpfd"
    ln -s "$ROOT/opt/tools/cli" "$SBIN/cli"

    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"

    for b in xpfd cli; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: foreign $b symlink was removed on seed failure"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$ROOT/opt/tools/$b" ] || {
            echo "FAIL: foreign $b symlink was overwritten on seed failure to $(readlink "$SBIN/$b")"; exit 1; }
        [ ! -e "$SBIN/$b.xpf-saved" ] && [ ! -L "$SBIN/$b.xpf-saved" ] || {
            echo "FAIL: foreign $b symlink was needlessly moved aside on seed failure"; exit 1; }
    done
    for b in $BINS; do
        case "$b" in xpfd|cli) continue ;; esac
        [ -L "$SBIN/$b" ] || { echo "FAIL: uncontested $b link absent after seed failure"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: uncontested $b fallback is not direct-staged (got $(readlink "$SBIN/$b"))"; exit 1; }
    done
    grep -q 'WARNING seed-runtime failed' "$ROOT/stderr.txt" || {
        echo "FAIL: seed-failure fallback warning not printed"; exit 1; }
    grep -q 'preserving existing' "$ROOT/stderr.txt" || {
        echo "FAIL: foreign-symlink preservation warning not printed"; exit 1; }
}

# #19535 step-5 failure: seed-runtime succeeds through step 4 (repointing
# xpf-owned links to versions/current/<bin> while skipping foreign symlinks)
# and then fails at step 5 (e.g. staged-gen Publish error). The fallback loop
# must treat versions/current/<bin> as xpf-owned (repointing them back to
# $STAGED/<bin>) while preserving both resolvable and dangling foreign symlinks.
scenario_first_install_seed_step5_failure_repoints_current_and_preserves_foreign() {
    mkdir -p "$STAGED" "$SBIN" "$ROOT/opt/tools"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    printf 'foreign-xpfd\n' > "$ROOT/opt/tools/xpfd"
    chmod 0755 "$ROOT/opt/tools/xpfd"
    ln -s "$ROOT/opt/tools/xpfd" "$SBIN/xpfd"
    # Dangling foreign symlink at cli (target intentionally absent).
    ln -s "$ROOT/opt/tools/dangling-cli" "$SBIN/cli"

    cat > "$STAGED/xpfd" <<EOF
#!/bin/sh
case "\$1" in
    seed-runtime)
        mkdir -p "$VERSIONS/1.0.0"
        for b in $BINS; do cp "$STAGED/\$b" "$VERSIONS/1.0.0/\$b"; done
        ln -sfn 1.0.0 "$CURRENT"
        for b in $BINS; do
            if [ -L "$SBIN/\$b" ] && [ "\$(readlink "$SBIN/\$b")" != "$STAGED/\$b" ] && [ "\$(readlink "$SBIN/\$b")" != "$CURRENT/\$b" ]; then
                :
            else
                ln -sfnT "$CURRENT/\$b" "$SBIN/\$b"
            fi
        done
        exit 1 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"

    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"

    [ -L "$SBIN/xpfd" ] && [ "$(readlink "$SBIN/xpfd")" = "$ROOT/opt/tools/xpfd" ] || {
        echo "FAIL: foreign xpfd symlink was overwritten on step-5 seed failure (got $(readlink "$SBIN/xpfd" 2>/dev/null || echo missing))"; exit 1; }
    [ -L "$SBIN/cli" ] && [ "$(readlink "$SBIN/cli")" = "$ROOT/opt/tools/dangling-cli" ] || {
        echo "FAIL: dangling foreign cli symlink was overwritten on step-5 seed failure (got $(readlink "$SBIN/cli" 2>/dev/null || echo missing))"; exit 1; }
    for b in $BINS; do
        case "$b" in xpfd|cli) continue ;; esac
        [ -L "$SBIN/$b" ] || { echo "FAIL: xpf-owned $b link absent after step-5 seed failure"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: xpf-owned $b link stayed at $(readlink "$SBIN/$b") instead of falling back to $STAGED/$b"; exit 1; }
    done
    for b in xpfd cli; do
        [ ! -e "$SBIN/$b.xpf-saved" ] && [ ! -L "$SBIN/$b.xpf-saved" ] || {
            echo "FAIL: foreign $b symlink was needlessly moved aside on step-5 seed failure"; exit 1; }
    done
}

# #19535 control: on seed failure, a pre-existing regular file is still saved
# to .xpf-saved and linked to staged, while pre-existing xpf-owned links
# (both $STAGED/<bin> and versions/current/<bin>) and absent names all fall
# back direct-to-staged without spurious foreign-symlink warnings.
scenario_first_install_seed_failure_regular_file_and_own_links_control() {
    mkdir -p "$STAGED" "$SBIN"
    for b in $BINS; do
        printf 'staged-%s\n' "$b" > "$STAGED/$b"
        chmod 0755 "$STAGED/$b"
    done
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    seed-runtime) exit 1 ;;
    *) exit 1 ;;
esac
EOF
    chmod 0755 "$STAGED/xpfd"
    printf 'operator-regular\n' > "$SBIN/cli"
    chmod 0600 "$SBIN/cli"
    ln -s "$STAGED/xpfd" "$SBIN/xpfd"
    ln -s "$CURRENT/xpf-userspace-dp" "$SBIN/xpf-userspace-dp"

    "$ROOT/postinst" configure "" 2> "$ROOT/stderr.txt"

    [ ! -L "$SBIN/cli.xpf-saved" ] && [ -f "$SBIN/cli.xpf-saved" ] || {
        echo "FAIL: foreign regular cli was not preserved at cli.xpf-saved on seed failure"; exit 1; }
    [ "$(cat "$SBIN/cli.xpf-saved")" = "operator-regular" ] || {
        echo "FAIL: preserved cli.xpf-saved content changed on seed failure"; exit 1; }
    for b in $BINS; do
        [ -L "$SBIN/$b" ] || { echo "FAIL: control $b link absent after seed failure"; exit 1; }
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: control $b did not fall back to $STAGED/$b (got $(readlink "$SBIN/$b"))"; exit 1; }
    done
    for b in $BINS; do
        [ "$b" = cli ] && continue
        [ ! -e "$SBIN/$b.xpf-saved" ] && [ ! -L "$SBIN/$b.xpf-saved" ] || {
            echo "FAIL: control $b unexpectedly created $b.xpf-saved"; exit 1; }
    done
    if grep -q 'preserving existing symlink' "$ROOT/stderr.txt"; then
        echo "FAIL: own staged/current symlinks triggered a false foreign-symlink warning"; exit 1
    fi
}


# === #2000 CORE: an absent sbin link is recovered THROUGH versions/current ===
# Delete ONE sbin link, run the upgrade-configure branch, assert the repaired
# link resolves to versions/current/<bin>, NOT staged/<bin>. Done for `cli`
# (operator tool — direct-to-staged would run the new CLI against the old
# daemon) and `xpf-userspace-dp` (the helper — direct-to-staged would expose
# the unverified staged helper before the cut verified it).
assert_recovers_through_current() {
    missing="$1"
    build_hardened "1.0.0"
    rm -f "$SBIN/$missing"
    if [ -L "$SBIN/$missing" ]; then
        echo "FAIL: precondition: $missing link should be gone"
        exit 1
    fi
    "$ROOT/postinst" configure "0.9.0"
    [ -L "$SBIN/$missing" ] || { echo "FAIL: $missing link not recreated"; exit 1; }
    tgt=$(readlink "$SBIN/$missing")
    [ "$tgt" = "$CURRENT/$missing" ] || {
        echo "FAIL: $missing recovered to '$tgt', want '$CURRENT/$missing' (through versions/current, not staged)"; exit 1; }
    # The other links are UNTOUCHED (still through current).
    for b in $BINS; do
        [ "$b" = "$missing" ] && continue
        [ "$(readlink "$SBIN/$b")" = "$CURRENT/$b" ] || {
            echo "FAIL: $b disturbed (now '$(readlink "$SBIN/$b")')"; exit 1; }
    done
}

scenario_recovers_cli_through_current() {
    assert_recovers_through_current "cli"
}

scenario_recovers_helper_through_current() {
    assert_recovers_through_current "xpf-userspace-dp"
}

# === Existing-link protection is preserved (only ABSENT links are touched) ===
# An operator-repointed sbin link is NOT repointed; a dangling link (e.g. one
# increment-B repointed to a transiently-missing versions/<v>/ target) is NOT
# stolen. -e alone follows a symlink, so the postinst guards with -L too.
scenario_leaves_existing_and_dangling_links() {
    build_hardened "1.0.0"
    # Operator repointed cli elsewhere (existing, resolvable).
    ln -sf "/opt/custom/cli" "$SBIN/cli"
    # A dangling link (broken: target does not exist).
    ln -sf "$CURRENT/nonexistent-target" "$SBIN/xpf-userspace-dp"
    "$ROOT/postinst" configure "0.9.0"
    [ "$(readlink "$SBIN/cli")" = "/opt/custom/cli" ] || {
        echo "FAIL: operator-repointed cli was disturbed"; exit 1; }
    [ "$(readlink "$SBIN/xpf-userspace-dp")" = "$CURRENT/nonexistent-target" ] || {
        echo "FAIL: dangling link was stolen/repointed"; exit 1; }
}

# === NEW-MANAGED-BINARY EDGE: absent from versions/current -> stays absent ===
# A newly-introduced managed binary on its FIRST upgrade has no entry under
# versions/current yet. Its absent sbin link must be LEFT ABSENT (never pointed
# direct to the unverified staged binary); the verified cut populates
# versions/<v>/ and flips it.
scenario_new_managed_binary_stays_absent() {
    build_hardened "1.0.0"
    # Simulate `cli` being newly introduced: present in staged, ABSENT from
    # versions/current, and its sbin link absent.
    rm -f "$SBIN/cli" "$CURRENT/cli"
    if [ -e "$CURRENT/cli" ]; then
        echo "FAIL: precondition: current/cli should be absent"
        exit 1
    fi
    "$ROOT/postinst" configure "0.9.0"
    if [ -e "$SBIN/cli" ]; then
        echo "FAIL: new-managed-binary cli link created (exposes unverified staged)"
        exit 1
    fi
    if [ -L "$SBIN/cli" ]; then
        echo "FAIL: new-managed-binary cli link created as symlink"
        exit 1
    fi
    # The others are unchanged.
    for b in xpfd xpf-userspace-dp xpf-day0-config; do
        [ "$(readlink "$SBIN/$b")" = "$CURRENT/$b" ] || {
            echo "FAIL: $b disturbed by the new-managed-binary path"; exit 1; }
    done
}

# === Legacy/never-seeded host (no versions/current): absent link left for the
# preinst migration + cut, NEVER pointed direct to staged here. ===
scenario_legacy_no_current_leaves_absent() {
    mkdir -p "$STAGED" "$SBIN" "$ROOT/etc/xpf"
    : > "$ROOT/etc/xpf/node-id"
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    publish-generation) exit 0 ;;
    check-cluster) echo "standalone"; exit 0 ;;
    upgrade) exit 0 ;;
    *) echo "unknown \"$1\"" >&2; exit 1 ;;
esac
EOF
    chmod +x "$STAGED/xpfd"
    for b in cli xpf-userspace-dp xpf-day0-config; do
        echo "bin-$b" > "$STAGED/$b"; chmod +x "$STAGED/$b"
    done
    # Legacy direct-to-staged links for the present ones; xpfd link ABSENT.
    for b in cli xpf-userspace-dp xpf-day0-config; do
        ln -sf "$STAGED/$b" "$SBIN/$b"
    done
    if [ -e "$CURRENT" ]; then
        echo "FAIL: precondition: no versions/current expected"
        exit 1
    fi
    "$ROOT/postinst" configure "0.9.0"
    # The absent xpfd link must NOT be recreated direct to staged.
    if [ -e "$SBIN/xpfd" ]; then
        echo "FAIL: legacy host absent xpfd link recreated direct to staged"
        exit 1
    fi
    if [ -L "$SBIN/xpfd" ]; then
        echo "FAIL: legacy host absent xpfd link recreated"
        exit 1
    fi
    # The existing legacy links are NOT disturbed (only absent links acted on).
    for b in cli xpf-userspace-dp xpf-day0-config; do
        [ "$(readlink "$SBIN/$b")" = "$STAGED/$b" ] || {
            echo "FAIL: legacy link $b disturbed"; exit 1; }
    done
}

# === NON-TAUTOLOGY PROOF ===
# Synthesize the PRE-#2000 (buggy) postinst by patching the fixed temp copy
# back to the old behavior: recreate an absent link DIRECT to $STAGED with no
# versions/current indirection. Run the SAME core scenario and assert it
# repairs to STAGED. This proves scenario_recovers_*_through_current actually
# discriminates the fix: the old script repairs to staged (would FAIL the
# core assertion), the fixed script repairs through current (PASSES). A
# sentinel records that the rewrite matched something so a pattern-drift
# regression fails loud instead of vacuously synthesizing the fixed script.
patched_postinst_oldbug() {
    # Replace the whole absent-link recovery for-loop body (from the
    # `CURRENT_DIR=` line through the loop's closing `done`) with the historical
    # direct-to-staged recreation. awk so the rewrite is robust to comment
    # churn. The block to replace begins at the (temp-rewritten) CURRENT_DIR
    # assignment and ends at the FIRST `done` after it.
    awk -v sbin="$SBIN" -v staged="$STAGED" '
      BEGIN { in_block = 0; synth = 0 }
      $0 ~ /^[[:space:]]*CURRENT_DIR=.*\/versions\/current[[:space:]]*$/ {
        print "            for b in $BINS; do"
        print "                if [ ! -e \"$SBIN/$b\" ] && [ ! -L \"$SBIN/$b\" ]; then"
        print "                    mkdir -p \"$SBIN\""
        print "                    ln -sfnT \"$STAGED/$b\" \"$SBIN/$b\""
        print "                fi"
        print "            done"
        in_block = 1
        synth = 1
        next
      }
      in_block == 1 {
        if ($0 ~ /^[[:space:]]*done[[:space:]]*$/) { in_block = 0 }
        next
      }
      { print }
      END { print "# __OLDBUG_SYNTH__=" synth > "/dev/stderr" }
    ' "$ROOT/postinst" > "$ROOT/postinst.oldbug" 2> "$ROOT/postinst.oldbug.synth"
    chmod +x "$ROOT/postinst.oldbug"
}

scenario_oldbug_repairs_to_staged_proves_nontautology() {
    build_hardened "1.0.0"
    patched_postinst_oldbug
    grep -q '__OLDBUG_SYNTH__=1' "$ROOT/postinst.oldbug.synth" || {
        echo "FAIL(non-tautology): awk did not match the recovery loop — no old-bug script synthesized (proof vacuous)"; exit 1; }
    if cmp -s "$ROOT/postinst" "$ROOT/postinst.oldbug"; then
        echo "FAIL(non-tautology): synthesized old-bug postinst is identical to the fixed one"
        exit 1
    fi
    sh -n "$ROOT/postinst.oldbug" || { echo "FAIL: synthesized old-bug postinst has a syntax error"; exit 1; }
    rm -f "$SBIN/cli"
    "$ROOT/postinst.oldbug" configure "0.9.0"
    # OLD behavior: the absent cli link is recreated DIRECT to staged.
    tgt=$(readlink "$SBIN/cli")
    [ "$tgt" = "$STAGED/cli" ] || {
        echo "FAIL(non-tautology): old-bug postinst recovered cli to '$tgt', expected '$STAGED/cli' — the core test would not discriminate the fix"; exit 1; }
}

# #10751 fresh-install barrier: with no live daemon and booted systemd, the
# first-install branch must start the barrier live (dh_installsystemd
# --no-start only stages it for next boot).
# Re-arms ONLY the barrier gate and stubs nft with no table present; leaves
# $ROOT/etc/xpf unmarked so each scenario explicitly chooses its #16458
# ownership state (unowned, appliance marker, or .configdb directory).
patched_postinst_barrier_gate() {
    # Re-arm ONLY the barrier gate; the path rewrite leaves the production
    # systemd-directory predicate intact but no fixture directory exists here.
    # shellcheck disable=SC2016  # literal \$SBIN matched inside postinst source
    sed -i 's|^            if \[ -d .*/run/systemd/system \] && \[ -x "\$SBIN/xpfd" \]; then # 10751-BARRIER-GATE|            if true; then # 10751-BARRIER-GATE|' "$ROOT/postinst"
    grep -Fq 'if true; then # 10751-BARRIER-GATE' "$ROOT/postinst" || {
        echo "FAIL: barrier gate re-arm did not match (postinst drift?)"; exit 1; }
    NFT_TABLE_PRESENT=no
    NFT_TABLE_SHELL=no
    export NFT_TABLE_PRESENT NFT_TABLE_SHELL
    unset FLOCK_HELD FLOCK_ERROR
    stub_nft
}

mark_xpf_appliance() {
    mkdir -p "$ROOT/etc/xpf"
    : > "$ROOT/etc/xpf/appliance"
}

mark_xpf_configdb() {
    mkdir -p "$ROOT/etc/xpf/.configdb"
}

stub_systemctl() {
    # $1: is-active exit status (0 = live daemon, 1 = none).
    mkdir -p "$ROOT/bin"
    SYSTEMCTL_LOG="$ROOT/systemctl.log"
    export SYSTEMCTL_LOG
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$SYSTEMCTL_LOG"
if [ "\$1" = is-active ]; then exit $1; fi
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
}

scenario_first_install_starts_barrier_without_daemon() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 1
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst did not probe kernel barrier state"; exit 1; }
    grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG" || {
        echo "FAIL: postinst did not probe for a live daemon"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: fresh install without a daemon did not start the input barrier live"; exit 1; }
}

scenario_first_install_injects_barrier_with_active_unhanded_daemon() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 0
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst did not consult kernel truth before the daemon probe"; exit 1; }
    grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG" || {
        echo "FAIL: postinst did not probe for a live daemon"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: active-but-unhanded daemon did not get a barrier injection"; exit 1; }
}

stub_nft() {
    # NFT_TABLE_PRESENT=yes simulates a live barrier table (exit 0 plus a
    # DROP-bearing dump); NFT_TABLE_SHELL=yes simulates a present-but-open
    # shell (exit 0, table header with no DROP verdict).
    mkdir -p "$ROOT/bin"
    NFT_LOG="$ROOT/nft.log"
    export NFT_LOG NFT_TABLE_PRESENT NFT_TABLE_SHELL
    cat > "$ROOT/bin/nft" <<EOF
#!/bin/sh
echo "nft \$*" >> "$NFT_LOG"
if [ "\$1 \$2 \$3 \$4" = "list table inet xpf_input_barrier" ]; then
    if [ "\$NFT_TABLE_SHELL" = yes ]; then
        echo 'table inet xpf_input_barrier {'
        echo '  chain input {'
        echo '    type filter hook input priority 12; policy accept;'
        echo '  }'
        echo '}'
        exit 0
    elif [ "\$NFT_TABLE_PRESENT" = yes ]; then
        echo 'table inet xpf_input_barrier {'
        echo '  chain input {'
        echo '    type filter hook input priority 12; policy accept;'
        echo '    ct state established,related accept'
        echo '    iifname != { "fxp0" } drop'
        echo '  }'
        echo '}'
        exit 0
    else
        exit 1
    fi
fi
exit 1
EOF
    chmod +x "$ROOT/bin/nft"
}
stub_flock() {
    # FLOCK_HELD=yes simulates a live owner holding the marker (flock
    # fails, exit 1); FLOCK_ERROR=yes simulates an operational/internal
    # flock error (exit 2 — a distinct code the shell gate maps to live
    # like any nonzero); unset simulates stale/orphaned (flock succeeds).
    # Every invocation is logged so scenarios prove which mode fired.
    mkdir -p "$ROOT/bin"
    FLOCK_LOG="$ROOT/flock.log"
    export FLOCK_HELD FLOCK_ERROR FLOCK_LOG
    cat > "$ROOT/bin/flock" <<EOF
#!/bin/sh
if [ "\$FLOCK_ERROR" = yes ]; then echo "flock exit=2" >> "$FLOCK_LOG"; exit 2; fi
if [ "\$FLOCK_HELD" = yes ]; then echo "flock exit=1" >> "$FLOCK_LOG"; exit 1; fi
echo "flock exit=0" >> "$FLOCK_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/flock"
}

stub_flock_toctou() {
    # Deterministic -e/flock TOCTOU: the marker exists at the postinst's
    # -e check, then this stub unlinks it and execs the REAL flock(1),
    # which recreates the file (missing-path exit 0). Proves the probe's
    # umask 077 lands the recreated file at 0600 (not umask-derived).
    command -v flock >/dev/null 2>&1 || { echo "FAIL: test host lacks a real flock(1) for the TOCTOU fixture"; exit 1; }
    mkdir -p "$ROOT/bin"
    REAL_FLOCK=$(command -v flock)
    export REAL_FLOCK
    cat > "$ROOT/bin/flock" <<EOF
#!/bin/sh
rm -f "\$2"
exec "$REAL_FLOCK" "\$@"
EOF
    chmod +x "$ROOT/bin/flock"
}

scenario_first_install_skips_barrier_when_table_live() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 0
    NFT_TABLE_PRESENT=yes
    export NFT_TABLE_PRESENT
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst did not probe kernel barrier state"; exit 1; }
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst injected the barrier despite a live table"; exit 1
    fi
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst probed the daemon despite a live table (table must win first)"; exit 1
    fi
}

scenario_first_install_injects_barrier_when_table_shell() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 0
    NFT_TABLE_PRESENT=yes
    NFT_TABLE_SHELL=yes
    export NFT_TABLE_PRESENT NFT_TABLE_SHELL
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst did not probe kernel barrier state"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: present-but-open shell table did not trigger a barrier injection"; exit 1; }
}

scenario_first_install_skips_barrier_with_live_handoff_marker() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 0
    stub_flock
    FLOCK_HELD=yes
    export FLOCK_HELD
    mkdir -p "$ROOT/run/xpf"
    : > "$ROOT/run/xpf/early-input-handoff.done"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst injected the barrier despite a handoff marker (raw-binary daemon?)"; exit 1
    fi
    if [ -e "$NFT_LOG" ] && grep -Fq 'nft list table' "$NFT_LOG"; then
        echo "FAIL: postinst probed kernel despite a handoff marker (marker must win first)"; exit 1
    fi
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst probed the daemon despite a handoff marker"; exit 1
    fi
}

scenario_first_install_injects_barrier_with_stale_handoff_marker() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 1
    stub_flock
    unset FLOCK_HELD
    export FLOCK_HELD
    mkdir -p "$ROOT/run/xpf"
    : > "$ROOT/run/xpf/early-input-handoff.done"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst skipped kernel truth on a stale unlocked marker"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: stale unlocked marker plus absent table did not trigger a barrier injection"; exit 1; }
}

scenario_first_install_proceeds_without_flock_binary() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 1
    # NOTE: no stub_flock — and the system PATH is withheld so flock(1)
    # is genuinely unresolvable; every OTHER external the fresh-install
    # path needs is symlinked in (only flock stays absent).
    for u in grep mkdir cp ln id cat chmod rm sed; do
        command -v "$u" >/dev/null 2>&1 || { echo "FAIL: test host lacks $u for the no-flock sandbox"; exit 1; }
        ln -s "$(command -v "$u")" "$ROOT/bin/$u"
    done
    mkdir -p "$ROOT/run/xpf"
    : > "$ROOT/run/xpf/early-input-handoff.done"
    # Preconditions (non-vacuity): flock unresolvable, grep usable — a
    # missing grep would inject via pipeline-false for the wrong reason.
    if PATH="$ROOT/bin" command -v flock >/dev/null 2>&1; then
        echo "FAIL: flock resolvable in the no-flock sandbox"; exit 1
    fi
    PATH="$ROOT/bin" command -v grep >/dev/null 2>&1 || {
        echo "FAIL: grep unresolvable in the no-flock sandbox (inject would be vacuous)"; exit 1; }
    PATH="$ROOT/bin" "$ROOT/postinst" configure ""
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst skipped kernel truth with flock missing (must fail closed via kernel truth)"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: missing flock plus absent table did not trigger a barrier injection"; exit 1; }
}

scenario_first_install_skips_barrier_on_flock_error() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 0
    stub_flock
    FLOCK_ERROR=yes
    export FLOCK_ERROR
    mkdir -p "$ROOT/run/xpf"
    : > "$ROOT/run/xpf/early-input-handoff.done"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    # Exit 2 is an ARBITRARY distinct nonzero — it proves the stub took
    # the error path (not held/stale), NOT that real flock(1) uses 2 for
    # operational errors. The gate maps ANY nonzero to live, so this pins
    # the generic-nonzero branch (residual contract), not a util-linux code.
    grep -Fq 'flock exit=2' "$FLOCK_LOG" || {
        echo "FAIL: flock stub did not take the error path (fixture vacuous)"; exit 1; }
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst injected despite a flock error (residual contract: errors read live)"; exit 1
    fi
    if [ -e "$NFT_LOG" ] && grep -Fq 'nft list table' "$NFT_LOG"; then
        echo "FAIL: postinst probed kernel despite a flock error (marker must win first)"; exit 1
    fi
}

scenario_first_install_toctou_recreated_marker_is_0600() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 1
    stub_flock_toctou
    command -v stat >/dev/null 2>&1 || { echo "FAIL: test host lacks stat for the mode assert"; exit 1; }
    mkdir -p "$ROOT/run/xpf"
    : > "$ROOT/run/xpf/early-input-handoff.done"
    # Precondition (non-vacuity): the staged file must NOT already be 600
    # (ambient umask 077 would make the mode assert vacuous).
    if [ "$(stat -c %a "$ROOT/run/xpf/early-input-handoff.done")" = 600 ]; then
        echo "FAIL: staged marker already 600 (ambient umask 077 makes the TOCTOU mode assert vacuous)"; exit 1
    fi
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure ""
    # Branch expectations UNweakened: lockable (recreated) → kernel truth → inject.
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst skipped kernel truth on a TOCTOU-recreated marker"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: TOCTOU-recreated marker plus absent table did not trigger a barrier injection"; exit 1; }
    # The probe recreated the file (missing-path exit 0) — under umask 077.
    [ -e "$ROOT/run/xpf/early-input-handoff.done" ] || {
        echo "FAIL: TOCTOU did not recreate the marker (stub did not unlink?)"; exit 1; }
    mode=$(stat -c %a "$ROOT/run/xpf/early-input-handoff.done")
    [ "$mode" = 600 ] || {
        echo "FAIL: TOCTOU-recreated marker mode = $mode, want 600 (probe must run under umask 077)"; exit 1; }
}

# === #16458/#19417: foreign-host barrier GUARD matrix ===
# Unowned host (neither $ROOT/etc/xpf/appliance nor $ROOT/etc/xpf/.configdb):
# GUARD=0 must skip both `systemctl is-active --quiet xpfd` and
# `systemctl enable --now xpf-input-closed.service` (RED on a GUARD=1 mutant).
scenario_first_install_unowned_host_skips_barrier_16458() {
    build_first_install_success
    patched_postinst_barrier_gate
    stub_systemctl 1
    [ ! -e "$ROOT/etc/xpf/appliance" ] && [ ! -e "$ROOT/etc/xpf/.configdb" ] || {
        echo "FAIL: precondition: sandbox host must be unowned"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "" 2>"$ROOT/stderr.txt"
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: postinst did not enter barrier gate before evaluating #16458 GUARD"; exit 1; }
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG"; then
        echo "FAIL: unowned host enabled live input barrier despite GUARD=0"; exit 1
    fi
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG"; then
        echo "FAIL: unowned host ran systemctl is-active --quiet xpfd despite GUARD=0"; exit 1
    fi
    [ ! -e "$SYSTEMCTL_LOG" ] || {
        echo "FAIL: unowned host invoked systemctl unexpectedly: $(cat "$SYSTEMCTL_LOG")"; exit 1; }
    grep -Fq 'host is not xpf-owned' "$ROOT/stderr.txt" || {
        echo "FAIL: unowned host did not log #16458 GUARD=0 skip message"; exit 1; }
}

# Owned via appliance marker only ($ROOT/etc/xpf/appliance exists, .configdb absent):
# GUARD=1 probes xpfd and enables+starts xpf-input-closed.service.
scenario_first_install_appliance_only_marker_injects_barrier_16458() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 1
    [ -e "$ROOT/etc/xpf/appliance" ] && [ ! -e "$ROOT/etc/xpf/.configdb" ] || {
        echo "FAIL: precondition: expected appliance-only ownership marker"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "" 2>"$ROOT/stderr.txt"
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: appliance-only install did not probe kernel barrier state"; exit 1; }
    grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG" || {
        echo "FAIL: appliance-only install did not probe xpfd under GUARD=1"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: appliance-only install did not enable live input barrier under GUARD=1"; exit 1; }
    if grep -Fq 'host is not xpf-owned' "$ROOT/stderr.txt"; then
        echo "FAIL: appliance-only install logged unowned-host skip message"; exit 1
    fi
}

# Owned via committed configdb directory only ($ROOT/etc/xpf/.configdb dir exists,
# appliance marker absent): GUARD=1 probes xpfd and enables+starts the barrier.
scenario_first_install_configdb_only_marker_injects_barrier_16458() {
    build_first_install_success
    patched_postinst_barrier_gate
    mark_xpf_configdb
    stub_systemctl 1
    [ ! -e "$ROOT/etc/xpf/appliance" ] && [ -d "$ROOT/etc/xpf/.configdb" ] || {
        echo "FAIL: precondition: expected configdb-dir-only ownership marker"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "" 2>"$ROOT/stderr.txt"
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: configdb-only install did not probe kernel barrier state"; exit 1; }
    grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG" || {
        echo "FAIL: configdb-only install did not probe xpfd under GUARD=1"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG" || {
        echo "FAIL: configdb-only install did not enable live input barrier under GUARD=1"; exit 1; }
    if grep -Fq 'host is not xpf-owned' "$ROOT/stderr.txt"; then
        echo "FAIL: configdb-only install logged unowned-host skip message"; exit 1
    fi
}

# Regular file at $ROOT/etc/xpf/.configdb (not a directory, appliance absent):
# `[ -d .../etc/xpf/.configdb ]` is false so GUARD=0 skips systemctl.
scenario_first_install_configdb_regular_file_skips_barrier_16458() {
    build_first_install_success
    patched_postinst_barrier_gate
    mkdir -p "$ROOT/etc/xpf"
    : > "$ROOT/etc/xpf/.configdb"
    stub_systemctl 1
    [ ! -e "$ROOT/etc/xpf/appliance" ] && [ -f "$ROOT/etc/xpf/.configdb" ] && [ ! -d "$ROOT/etc/xpf/.configdb" ] || {
        echo "FAIL: precondition: expected regular file (non-dir) at .configdb"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "" 2>"$ROOT/stderr.txt"
    grep -Fq 'nft list table inet xpf_input_barrier' "$NFT_LOG" || {
        echo "FAIL: regular-file .configdb install did not enter barrier gate"; exit 1; }
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG"; then
        echo "FAIL: regular-file .configdb enabled live input barrier despite [ -d ] false"; exit 1
    fi
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl is-active --quiet xpfd' "$SYSTEMCTL_LOG"; then
        echo "FAIL: regular-file .configdb ran systemctl is-active --quiet xpfd despite [ -d ] false"; exit 1
    fi
    [ ! -e "$SYSTEMCTL_LOG" ] || {
        echo "FAIL: regular-file .configdb invoked systemctl unexpectedly: $(cat "$SYSTEMCTL_LOG")"; exit 1; }
    grep -Fq 'host is not xpf-owned' "$ROOT/stderr.txt" || {
        echo "FAIL: regular-file .configdb did not take GUARD=0 unowned branch"; exit 1; }
}

scenario_upgrade_never_starts_barrier() {
    build_hardened "1.0.0"
    patched_postinst_barrier_gate
    mark_xpf_appliance
    stub_systemctl 1
    grep -Fq '10751-BARRIER-GATE' "$ROOT/postinst" || {
        echo "FAIL: barrier block missing from patched postinst; absence pin would be vacuous"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "0.9.0"
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Fq 'systemctl enable --now xpf-input-closed.service' "$SYSTEMCTL_LOG"; then
        echo "FAIL: upgrade injected the barrier into a possibly armed daemon"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: intentional clustered stage-only recorded a failed cut"; exit 1; }
}

run_failure_case() {
    expected_reason=$1
    publish_rc=$2
    cut_rc=$3
    lock_mode=$4
    stage_only=$5
    cut_mode=$6
    systemd_mode=$7
    date_mode=$8
    sync_mode=$9
    staged_version=${10}
    [ -n "$staged_version" ] || staged_version=v2
    mkdir -p "$STAGED" "$SBIN" "$VERSIONS/v1" "$ROOT/etc/xpf" \
        "$ROOT/run/xpf" "$ROOT/bin" "$ROOT/var/lib/xpf" "$ROOT/var/lib/dpkg/info"
    : > "$ROOT/run/xpf/upgrade.lock"
    cat > "$VERSIONS/v1/xpfd" <<'EOF'
#!/bin/sh
[ "$1" = version ] && { echo "xpfd v1 (running)"; exit 0; }
exit 0
EOF
    chmod +x "$VERSIONS/v1/xpfd"
    for b in $BINS; do
        [ "$b" = xpfd ] && continue
        : > "$VERSIONS/v1/$b"
        ln -sf "$CURRENT/$b" "$SBIN/$b"
    done
    ln -sf v1 "$CURRENT"
    ln -sf "$CURRENT/xpfd" "$SBIN/xpfd"
    cat > "$STAGED/xpfd" <<'EOF'
#!/bin/sh
case "$1" in
    version) echo "xpfd ${POSTINST_STAGE_VERSION:-v2} (staged)" ;;
    publish-generation) exit "${POSTINST_PUBLISH_RC:-0}" ;;
    check-cluster) echo "standalone"; exit 0 ;;
    upgrade)
        if [ "${POSTINST_CUT_RC:-0}" = 0 ] &&
           [ "${POSTINST_KEEP_CURRENT:-0}" != 1 ]; then
            ln -sfn "${POSTINST_STAGE_VERSION:-v2}" "$POSTINST_CURRENT"
        fi
        exit "${POSTINST_CUT_RC:-0}"
        ;;
    *) exit 9 ;;
esac
EOF
    chmod +x "$STAGED/xpfd"
    cat > "$ROOT/bin/flock" <<'EOF'
#!/bin/sh
case "${POSTINST_LOCK_MODE:-free}" in
    early) exit 1 ;;
    late)
        count=0
        [ ! -f "$POSTINST_LOCK_COUNT" ] || count=$(cat "$POSTINST_LOCK_COUNT")
        count=$((count + 1))
        printf '%s\n' "$count" > "$POSTINST_LOCK_COUNT"
        [ "$count" -lt 2 ] && exit 0
        exit 1
        ;;
esac
exit 0
EOF
    chmod +x "$ROOT/bin/flock"
    cat > "$ROOT/bin/date" <<'EOF'
#!/bin/sh
[ "${POSTINST_DATE_FAIL:-0}" = 1 ] && exit 1
exec /usr/bin/date "$@"
EOF
    chmod +x "$ROOT/bin/date"
    cat > "$ROOT/bin/sync" <<'EOF'
#!/bin/sh
case "${POSTINST_SYNC_FAIL:-}" in
    file) case "$2" in *upgrade-deferred.*) exit 1 ;; esac ;;
    dir) [ "$2" = "$POSTINST_STATUS_DIR" ] && exit 1 ;;
esac
exec /usr/bin/sync "$@"
EOF
    chmod +x "$ROOT/bin/sync"

    if [ "$systemd_mode" = present ]; then
        mkdir -p "$ROOT/run/systemd/system" "$ROOT/proc/1234"
        ln -s "$VERSIONS/v1/xpfd" "$ROOT/proc/1234/exe"
        cat > "$ROOT/bin/systemctl" <<'EOF'
#!/bin/sh
case "$1" in
    show) echo 1234 ;;
    is-active|start) exit 0 ;;
    *) exit 1 ;;
esac
EOF
        chmod +x "$ROOT/bin/systemctl"
    fi

    if [ "$stage_only" = orphan ]; then
        printf 'partial\n' > "$ROOT/var/lib/xpf/upgrade-deferred.999"
        touch -t 202001010000 "$ROOT/var/lib/xpf/upgrade-deferred.999"
        printf 'active\n' > "$ROOT/var/lib/xpf/upgrade-deferred.998"
    fi
    saved_path=$PATH
    PATH="$ROOT/bin:$PATH"
    POSTINST_PUBLISH_RC=$publish_rc
    POSTINST_CUT_RC=$cut_rc
    POSTINST_LOCK_MODE=$lock_mode
    POSTINST_LOCK_COUNT="$ROOT/flock-count"
    POSTINST_CURRENT=$CURRENT
    POSTINST_STAGE_VERSION=$staged_version
    POSTINST_DATE_FAIL=
    POSTINST_SYNC_FAIL=$sync_mode
    POSTINST_STATUS_DIR="$ROOT/var/lib/xpf"
    POSTINST_KEEP_CURRENT=
    [ "$date_mode" != fail ] || POSTINST_DATE_FAIL=1
    [ "$cut_mode" != keep ] || POSTINST_KEEP_CURRENT=1
    export PATH POSTINST_PUBLISH_RC POSTINST_CUT_RC POSTINST_LOCK_MODE POSTINST_LOCK_COUNT
    export POSTINST_CURRENT POSTINST_STAGE_VERSION POSTINST_DATE_FAIL POSTINST_SYNC_FAIL
    export POSTINST_STATUS_DIR POSTINST_KEEP_CURRENT
    if [ "$stage_only" = manual ]; then
        XPF_NO_POSTINST_CUT=1
        export XPF_NO_POSTINST_CUT
    fi
    status_file="$ROOT/var/lib/xpf/upgrade-deferred"
    fallback_file="$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable"
    if [ "$stage_only" = clear ]; then
        printf 'previous failure\n' > "$status_file"
    fi
    "$ROOT/postinst" configure v1 2>"$ROOT/postinst.log"
    if [ "$expected_reason" = unreadable ]; then
        [ ! -e "$status_file" ] || {
            echo "FAIL: pre-rename status-write failure unexpectedly installed a durable record"; exit 1; }
        [ -f "$fallback_file" ] || {
            echo "FAIL: unwritable durable status did not leave an unreadable fallback marker"; exit 1; }
        grep -Fq 'could not write and sync staged-vs-running upgrade status' "$ROOT/postinst.log" || {
            echo "FAIL: missing warning for a failed status write"; exit 1; }
        PATH=$saved_path
        unset POSTINST_PUBLISH_RC POSTINST_CUT_RC POSTINST_LOCK_MODE POSTINST_LOCK_COUNT \
            POSTINST_CURRENT POSTINST_STAGE_VERSION POSTINST_DATE_FAIL POSTINST_SYNC_FAIL \
            POSTINST_STATUS_DIR POSTINST_KEEP_CURRENT XPF_NO_POSTINST_CUT
        return
    fi
    if [ -z "$expected_reason" ]; then
        [ ! -e "$status_file" ] || {
            if [ "$stage_only" = manual ]; then
                echo "FAIL: intentional manual stage-only recorded a failure"
            else
                echo "FAIL: successful/resolved cut did not clear the previous status"
            fi
            exit 1
        }
        PATH=$saved_path
        unset POSTINST_PUBLISH_RC POSTINST_CUT_RC POSTINST_LOCK_MODE POSTINST_LOCK_COUNT \
            POSTINST_CURRENT POSTINST_STAGE_VERSION POSTINST_DATE_FAIL POSTINST_SYNC_FAIL \
            POSTINST_STATUS_DIR POSTINST_KEEP_CURRENT XPF_NO_POSTINST_CUT
        return
    fi
    [ -f "$status_file" ] || {
        echo "FAIL: $expected_reason failure did not leave a durable status file"; exit 1; }
    mode=$(stat -c %a "$status_file")
    [ "$mode" = 600 ] || {
        echo "FAIL: durable status mode is $mode, want 600"; exit 1; }
    grep -Fqx 'format=1' "$status_file" || {
        echo "FAIL: durable status has no supported format"; exit 1; }
    grep -Fqx "staged_version=$staged_version" "$status_file" || {
        echo "FAIL: durable status did not record staged version $staged_version"; exit 1; }
    expected_running=unknown
    [ "$systemd_mode" != present ] || expected_running=v1
    grep -Fqx "running_version=$expected_running" "$status_file" || {
        echo "FAIL: durable status running version differs from $expected_running"; exit 1; }
    grep -Fqx "reason=$expected_reason" "$status_file" || {
        echo "FAIL: durable status reason is not $expected_reason"; exit 1; }
    grep -Eq '^recorded_at=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' "$status_file" || {
        echo "FAIL: durable status has no reader-accepted UTC recording time"; exit 1; }
    [ ! -e "$fallback_file" ] || {
        echo "FAIL: unreadable fallback remains after the durable record was synced"; exit 1; }
    if [ "$date_mode" = fail ]; then
        grep -Fqx 'recorded_at=1970-01-01T00:00:00Z' "$status_file" || {
            echo "FAIL: date failure did not use the reader-accepted fallback timestamp"; exit 1; }
    fi
    if [ "$sync_mode" = dir ]; then
        grep -Fq 'upgrade status is present but directory sync failed; durability across a crash is uncertain' "$ROOT/postinst.log" || {
            echo "FAIL: directory-sync warning did not describe the surviving record's durability risk"; exit 1; }
    fi
    if [ "$stage_only" = orphan ]; then
        [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred.999" ] || {
            echo "FAIL: expired pid temp survived the 24h orphan sweep"; exit 1; }
        [ -e "$ROOT/var/lib/xpf/upgrade-deferred.998" ] || {
            echo "FAIL: recent temp was swept while potentially active"; exit 1; }
    fi
    PATH=$saved_path
    unset POSTINST_PUBLISH_RC POSTINST_CUT_RC POSTINST_LOCK_MODE POSTINST_LOCK_COUNT \
        POSTINST_CURRENT POSTINST_STAGE_VERSION POSTINST_DATE_FAIL POSTINST_SYNC_FAIL \
        POSTINST_STATUS_DIR POSTINST_KEEP_CURRENT XPF_NO_POSTINST_CUT
}

scenario_publish_failure_records_durable_status() {
    run_failure_case publish-failed 1 0 free
}

scenario_publish_lock_busy_records_durable_status() {
    run_failure_case publish-deferred 2 0 free
}

scenario_cut_failure_records_durable_status() {
    run_failure_case cut-failed 0 1 free
}

scenario_cut_precheck_busy_records_durable_status() {
    run_failure_case cut-deferred 0 0 early
}

scenario_cut_inner_busy_records_durable_status() {
    run_failure_case cut-deferred 0 1 late
}

scenario_manual_stage_only_does_not_record_failure() {
    run_failure_case "" 0 0 free manual
}

scenario_successful_cut_clears_durable_status() {
    run_failure_case "" 0 0 free clear
}

scenario_exit_zero_without_current_match_records_failure() {
    run_failure_case cut-failed 0 0 free "" keep "" "" "" v3
}

scenario_same_version_reinstall_does_not_record_false_pending() {
    run_failure_case "" 0 1 free "" "" present "" "" v1
}

scenario_live_systemd_version_capture_is_enabled() {
    run_failure_case cut-failed 0 1 free "" "" present
}

scenario_unwritable_record_leaves_unreadable_fallback() {
    run_failure_case unreadable 0 1 free "" "" "" "" file
}

scenario_recorded_at_fallback_is_reader_accepted() {
    run_failure_case cut-failed 0 1 free "" "" fail
}

scenario_directory_sync_warning_describes_durability_risk() {
    run_failure_case cut-failed 0 1 free "" "" "" "" dir
}

scenario_old_pid_temps_are_swept_after_ttl() {
    run_failure_case cut-failed 0 1 free orphan
}

# #19210: postinst configure applies per-TUN rp_filter sysctl immediately on
# booted systemd boxes where xpf-usp0 or xpf-usp1 already exist, skips cleanly
# when absent (foreign never-committed hosts) or when /run/systemd/system is
# absent (chroots/bakes even if host /proc is bind-mounted), and never fails
# configure.
scenario_upgrade_applies_slowpath_tun_sysctl_when_present() {
    build_hardened "1.0.0"
    stub_systemctl 0
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/proc/sys/net/ipv4/conf/xpf-usp0" "$ROOT/usr/lib/systemd"
    printf '2\n' > "$ROOT/proc/sys/net/ipv4/conf/xpf-usp0/rp_filter"
    cat > "$ROOT/usr/lib/systemd/systemd-sysctl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > "$ROOT/systemd-sysctl.args"
exit 0
EOF
    chmod 0755 "$ROOT/usr/lib/systemd/systemd-sysctl"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "0.9.0"
    [ -f "$ROOT/systemd-sysctl.args" ] || {
        echo "FAIL: postinst did not invoke systemd-sysctl when xpf-usp0 exists"; exit 1; }
    printf '%s\n' \
        "--prefix=/net/ipv4/conf/xpf-usp0" \
        "--prefix=/net/ipv4/conf/xpf-usp1" \
        "--prefix=/net/ipv4/conf/xpf-usp2" > "$ROOT/systemd-sysctl.want"
    cmp -s "$ROOT/systemd-sysctl.args" "$ROOT/systemd-sysctl.want" || {
        echo "FAIL: systemd-sysctl args mismatch:"
        cat "$ROOT/systemd-sysctl.args"
        exit 1; }
}

scenario_upgrade_skips_slowpath_tun_sysctl_when_absent() {
    build_hardened "1.0.0"
    stub_systemctl 0
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/usr/lib/systemd"
    cat > "$ROOT/usr/lib/systemd/systemd-sysctl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > "$ROOT/systemd-sysctl.args"
exit 0
EOF
    chmod 0755 "$ROOT/usr/lib/systemd/systemd-sysctl"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "0.9.0"
    [ ! -e "$ROOT/systemd-sysctl.args" ] || {
        echo "FAIL: postinst invoked systemd-sysctl despite absent slow-path TUNs"; exit 1; }
}

scenario_upgrade_skips_slowpath_tun_sysctl_in_chroot_without_systemd() {
    build_hardened "1.0.0"
    mkdir -p "$ROOT/proc/sys/net/ipv4/conf/xpf-usp0" "$ROOT/usr/lib/systemd"
    printf '2\n' > "$ROOT/proc/sys/net/ipv4/conf/xpf-usp0/rp_filter"
    cat > "$ROOT/usr/lib/systemd/systemd-sysctl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > "$ROOT/systemd-sysctl.args"
exit 0
EOF
    chmod 0755 "$ROOT/usr/lib/systemd/systemd-sysctl"
    "$ROOT/postinst" configure "0.9.0"
    [ ! -e "$ROOT/systemd-sysctl.args" ] || {
        echo "FAIL: postinst invoked systemd-sysctl in chroot without /run/systemd/system"; exit 1; }
}

scenario_upgrade_tolerates_slowpath_tun_sysctl_failure() {
    build_hardened "1.0.0"
    stub_systemctl 0
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/proc/sys/net/ipv4/conf/xpf-usp1" "$ROOT/usr/lib/systemd"
    printf '2\n' > "$ROOT/proc/sys/net/ipv4/conf/xpf-usp1/rp_filter"
    cat > "$ROOT/usr/lib/systemd/systemd-sysctl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > "$ROOT/systemd-sysctl.args"
exit 1
EOF
    chmod 0755 "$ROOT/usr/lib/systemd/systemd-sysctl"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "0.9.0"
    [ -f "$ROOT/systemd-sysctl.args" ] || {
        echo "FAIL: postinst did not invoke systemd-sysctl when xpf-usp1 exists"; exit 1; }
    printf '%s\n' \
        "--prefix=/net/ipv4/conf/xpf-usp0" \
        "--prefix=/net/ipv4/conf/xpf-usp1" \
        "--prefix=/net/ipv4/conf/xpf-usp2" > "$ROOT/systemd-sysctl.want"
    cmp -s "$ROOT/systemd-sysctl.args" "$ROOT/systemd-sysctl.want" || {
        echo "FAIL: systemd-sysctl failure-path args mismatch:"
        cat "$ROOT/systemd-sysctl.args"
        exit 1; }
}

# === #19531: standalone upgrade must respect stopped/disabled units & policy-rc.d ===
build_standalone_systemd_fixture() {
    active_rc="$1"
    active_state="$2"
    enabled_rc="$3"
    enabled_state="$4"
    cut_rc="${5:-0}"
    post_cut_inactive="${6:-0}"

    mkdir -p "$STAGED" "$SBIN" "$VERSIONS/v1" "$ROOT/etc/xpf" \
        "$ROOT/run/xpf" "$ROOT/run/systemd/system" "$ROOT/bin" \
        "$ROOT/var/lib/xpf" "$ROOT/var/lib/dpkg/info" "$ROOT/usr/sbin"
    : > "$ROOT/run/xpf/upgrade.lock"
    cat > "$VERSIONS/v1/xpfd" <<'EOF'
#!/bin/sh
[ "$1" = version ] && { echo "xpfd v1 (running)"; exit 0; }
exit 0
EOF
    chmod +x "$VERSIONS/v1/xpfd"
    for b in $BINS; do
        [ "$b" = xpfd ] && continue
        : > "$VERSIONS/v1/$b"
        ln -sf "$CURRENT/$b" "$SBIN/$b"
    done
    ln -sf v1 "$CURRENT"
    ln -sf "$CURRENT/xpfd" "$SBIN/xpfd"

    XPFD_CALL_LOG="$ROOT/xpfd.log"
    SYSTEMCTL_LOG="$ROOT/systemctl.log"
    DSI_LOG="$ROOT/deb-systemd-invoke.log"
    CUT_MARKER="$ROOT/cut-ran"
    export XPFD_CALL_LOG SYSTEMCTL_LOG DSI_LOG CUT_MARKER

    cat > "$STAGED/xpfd" <<EOF
#!/bin/sh
echo "xpfd \$*" >> "$XPFD_CALL_LOG"
case "\$1" in
    version) echo "xpfd v2 (staged)" ;;
    publish-generation) exit 0 ;;
    check-cluster) echo "standalone"; exit 0 ;;
    upgrade)
        : > "$CUT_MARKER"
        if [ "$cut_rc" = "0" ]; then
            ln -sfn v2 "$CURRENT"
        fi
        exit "$cut_rc"
        ;;
    *) exit 9 ;;
esac
EOF
    chmod +x "$STAGED/xpfd"

    cat > "$ROOT/bin/flock" <<'EOF'
#!/bin/sh
exit 0
EOF
    chmod +x "$ROOT/bin/flock"

    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$SYSTEMCTL_LOG"
case "\$1" in
    is-active)
        if [ "$post_cut_inactive" = "1" ] && [ -e "$CUT_MARKER" ]; then
            case "\$*" in
                *--quiet*) ;;
                *) echo "inactive" ;;
            esac
            exit 3
        fi
        case "\$*" in
            *--quiet*) ;;
            *) echo "$active_state" ;;
        esac
        exit "$active_rc"
        ;;
    is-enabled)
        echo "$enabled_state"
        exit "$enabled_rc"
        ;;
    show)
        echo 0
        exit 0
        ;;
    start)
        exit 0
        ;;
    --system)
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
EOF
    chmod +x "$ROOT/bin/systemctl"

    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$DSI_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"
}

scenario_standalone_disabled_inactive_skips_cut_and_start() {
    # cut_rc=1 exercises BOTH the auto-cut path and the failed-cut safety net on base.
    build_standalone_systemd_fixture 3 inactive 1 disabled 1 0
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'xpfd publish-generation' "$XPFD_CALL_LOG" || {
        echo "FAIL: postinst did not publish staged generation"; exit 1; }
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade on an administratively disabled+inactive unit"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start on an administratively disabled+inactive unit"; exit 1
    fi
    if [ -e "$DSI_LOG" ] && grep -Fq 'deb-systemd-invoke start' "$DSI_LOG"; then
        echo "FAIL: postinst invoked deb-systemd-invoke start on upgrade of disabled+inactive unit"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: intentional disabled+inactive stage-only recorded a failure"; exit 1; }
}

scenario_standalone_masked_inactive_skips_cut_and_start() {
    build_standalone_systemd_fixture 3 inactive 1 masked 1 0
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade on a masked+inactive unit"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start on a masked+inactive unit"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: intentional masked+inactive stage-only recorded a failure"; exit 1; }
}

scenario_standalone_enabled_stopped_skips_cut_and_start() {
    build_standalone_systemd_fixture 3 inactive 0 enabled 1 0
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade on an administratively stopped (enabled) unit"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start on an administratively stopped (enabled) unit"; exit 1
    fi
    if [ -e "$DSI_LOG" ] && grep -Fq 'deb-systemd-invoke start' "$DSI_LOG"; then
        echo "FAIL: postinst invoked deb-systemd-invoke start on upgrade of stopped unit"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: intentional stopped stage-only recorded a failure"; exit 1; }
}

scenario_standalone_policy_rc_d_denies_cut_and_start() {
    build_standalone_systemd_fixture 0 active 0 enabled 1 1
    POLICY_LOG="$ROOT/policy-rc.d.log"
    cat > "$ROOT/usr/sbin/policy-rc.d" <<EOF
#!/bin/sh
echo "policy-rc.d \$*" >> "$POLICY_LOG"
exit 101
EOF
    chmod +x "$ROOT/usr/sbin/policy-rc.d"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'policy-rc.d xpfd.service restart' "$POLICY_LOG" || {
        echo "FAIL: postinst did not consult policy-rc.d for xpfd.service restart"; exit 1; }
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade despite policy-rc.d exit 101"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start despite policy-rc.d exit 101"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: policy-rc.d denial recorded a cut failure"; exit 1; }
}

scenario_standalone_active_disabled_still_cuts_over() {
    build_standalone_systemd_fixture 0 active 1 disabled 0 0
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: active (manually started) disabled unit did not cut over with --if-active"; exit 1; }
    [ "$(readlink "$CURRENT")" = "v2" ] || {
        echo "FAIL: active disabled unit did not flip versions/current to v2"; exit 1; }
}

scenario_standalone_active_cut_failure_safety_net_restarts() {
    build_standalone_systemd_fixture 0 active 0 enabled 1 1
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: active unit did not invoke xpfd upgrade --if-active"; exit 1; }
    grep -Eq '^systemctl start xpfd' "$SYSTEMCTL_LOG" || {
        echo "FAIL: safety net did not restart previously-active unit after failed cut"; exit 1; }
    grep -Fqx 'reason=cut-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: failed cut of active unit did not record cut-failed"; exit 1; }
}

scenario_standalone_toctou_inactive_before_stop_no_safety_net_start() {
    build_standalone_systemd_fixture 0 active 0 enabled 4 1
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: active unit did not invoke xpfd upgrade --if-active"; exit 1; }
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: safety net restarted unit after rc=4 (became inactive before STOP)"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: rc=4 inactive-before-STOP deferral recorded a cut failure"; exit 1; }
}

scenario_standalone_probe_failed_records_failure_without_start() {
    build_standalone_systemd_fixture 0 active 0 enabled 5 1
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: active unit did not invoke xpfd upgrade --if-active"; exit 1; }
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: safety net restarted unit after rc=5 (pre-STOP active probe failed)"; exit 1
    fi
    grep -Fqx 'reason=cut-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: rc=5 pre-STOP active probe failure did not record durable cut-failed"; exit 1; }
}

scenario_standalone_policy_rc_d_allows_0() {
    build_standalone_systemd_fixture 0 active 0 enabled 0 0
    POLICY_LOG="$ROOT/policy-rc.d.log"
    cat > "$ROOT/usr/sbin/policy-rc.d" <<EOF
#!/bin/sh
echo "policy-rc.d \$*" >> "$POLICY_LOG"
exit 0
EOF
    chmod +x "$ROOT/usr/sbin/policy-rc.d"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'policy-rc.d xpfd.service restart' "$POLICY_LOG" || {
        echo "FAIL: postinst did not consult policy-rc.d (rc=0)"; exit 1; }
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: postinst skipped cut despite policy-rc.d exit 0"; exit 1; }
    [ "$(readlink "$CURRENT")" = "v2" ] || {
        echo "FAIL: policy-rc.d exit 0 did not flip versions/current to v2"; exit 1; }
}

scenario_standalone_policy_rc_d_allows_104() {
    build_standalone_systemd_fixture 0 active 0 enabled 0 0
    POLICY_LOG="$ROOT/policy-rc.d.log"
    cat > "$ROOT/usr/sbin/policy-rc.d" <<EOF
#!/bin/sh
echo "policy-rc.d \$*" >> "$POLICY_LOG"
exit 104
EOF
    chmod +x "$ROOT/usr/sbin/policy-rc.d"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    grep -Fq 'policy-rc.d xpfd.service restart' "$POLICY_LOG" || {
        echo "FAIL: postinst did not consult policy-rc.d (rc=104)"; exit 1; }
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: postinst skipped cut despite policy-rc.d exit 104"; exit 1; }
    [ "$(readlink "$CURRENT")" = "v2" ] || {
        echo "FAIL: policy-rc.d exit 104 did not flip versions/current to v2"; exit 1; }
}

scenario_standalone_dpkg_root_skips_cut_and_start() {
    build_standalone_systemd_fixture 0 active 0 enabled 1 1
    DPKG_ROOT="$ROOT/target" PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade with DPKG_ROOT set"; exit 1
    fi
    if [ -e "$SYSTEMCTL_LOG" ] && grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start with DPKG_ROOT set"; exit 1
    fi
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: DPKG_ROOT stage-only recorded a cut failure"; exit 1; }
    [ ! -e "$DSI_LOG" ] || {
        echo "FAIL: DPKG_ROOT upgrade invoked deb-systemd-invoke"; exit 1; }
}

scenario_first_install_starts_xpfd_via_deb_systemd_invoke() {
    build_first_install_success
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/bin"
    NFT_TABLE_PRESENT=no
    NFT_TABLE_SHELL=no
    export NFT_TABLE_PRESENT NFT_TABLE_SHELL
    stub_nft
    DSI_LOG="$ROOT/deb-systemd-invoke.log"
    DSH_LOG="$ROOT/deb-systemd-helper.log"
    SYSTEMCTL_LOG="$ROOT/systemctl.log"
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$SYSTEMCTL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
    cat > "$ROOT/bin/deb-systemd-helper" <<EOF
#!/bin/sh
echo "deb-systemd-helper \$*" >> "$DSH_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-helper"
    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$DSI_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "" 2>"$ROOT/postinst.log"
    grep -Fq 'deb-systemd-helper enable xpfd.service' "$DSH_LOG" || {
        echo "FAIL: first install did not enable xpfd.service via deb-systemd-helper"; exit 1; }
    grep -Fq 'deb-systemd-invoke start xpfd.service' "$DSI_LOG" || {
        echo "FAIL: first install did not start xpfd.service via deb-systemd-invoke"; exit 1; }
}

scenario_first_install_unowned_starts_xpfd_before_input_closed_enable() {
    # #16458/#19531: on an unowned foreign host (no /etc/xpf/appliance or
    # /etc/xpf/.configdb), first-install `deb-systemd-invoke start xpfd.service`
    # MUST run strictly BEFORE the debhelper section enables
    # `xpf-input-closed.service` (RequiredBy=xpfd.service), so starting xpfd
    # never pulls in the global input DROP barrier.
    build_first_install_success
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/bin"
    NFT_TABLE_PRESENT=no
    NFT_TABLE_SHELL=no
    export NFT_TABLE_PRESENT NFT_TABLE_SHELL
    stub_nft
    ORDER_LOG="$ROOT/order.log"
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$ORDER_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
    cat > "$ROOT/bin/deb-systemd-helper" <<EOF
#!/bin/sh
echo "deb-systemd-helper \$*" >> "$ORDER_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-helper"
    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$ORDER_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"
    XPF_TEST_SIMULATE_INPUT_CLOSED_ENABLE=1 PATH="$ROOT/bin:$PATH" \
        "$ROOT/postinst" configure "" 2>"$ROOT/postinst.log"
    if grep -Fq 'systemctl enable --now xpf-input-closed.service' "$ORDER_LOG"; then
        echo "FAIL: unowned host enabled live input barrier during first-install ordering check"; exit 1
    fi
    start_line=$(grep -n -F 'deb-systemd-invoke start xpfd.service' "$ORDER_LOG" | head -n1 | cut -d: -f1)
    enable_line=$(grep -n -F 'deb-systemd-helper enable xpf-input-closed.service' "$ORDER_LOG" | head -n1 | cut -d: -f1)
    [ -n "$start_line" ] || { echo "FAIL: xpfd.service start not logged"; exit 1; }
    [ -n "$enable_line" ] || { echo "FAIL: xpf-input-closed enable not logged"; exit 1; }
    [ "$start_line" -lt "$enable_line" ] || {
        echo "FAIL: xpfd.service started (line $start_line) AFTER xpf-input-closed.service was enabled (line $enable_line)"
        cat "$ORDER_LOG"
        exit 1; }
}

scenario_first_install_dpkg_root_skips_start() {
    build_first_install_success
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/bin"
    NFT_TABLE_PRESENT=no
    NFT_TABLE_SHELL=no
    export NFT_TABLE_PRESENT NFT_TABLE_SHELL
    stub_nft
    DSI_LOG="$ROOT/deb-systemd-invoke.log"
    cat > "$ROOT/bin/systemctl" <<'EOF'
#!/bin/sh
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
    cat > "$ROOT/bin/deb-systemd-helper" <<'EOF'
#!/bin/sh
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-helper"
    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$DSI_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"
    DPKG_ROOT="$ROOT/target" PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "" 2>"$ROOT/postinst.log"
    [ ! -e "$DSI_LOG" ] || {
        echo "FAIL: first install with DPKG_ROOT invoked deb-systemd-invoke"; exit 1; }
}

scenario_abort_remove_starts_xpfd_via_deb_systemd_invoke() {
    mkdir -p "$ROOT/run/systemd/system" "$ROOT/bin"
    DSI_LOG="$ROOT/deb-systemd-invoke.log"
    SYSTEMCTL_LOG="$ROOT/systemctl.log"
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$SYSTEMCTL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$DSI_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" abort-remove 2>"$ROOT/postinst.log"
    grep -Fq 'deb-systemd-invoke start xpfd.service' "$DSI_LOG" || {
        echo "FAIL: abort-remove did not start xpfd.service via deb-systemd-invoke"; exit 1; }
}

scenario_stage_only_pre19418_writes_compat_dropin() {
    mkdir -p "$ROOT/usr/local/share/xpf/staged" "$ROOT/usr/local/sbin" \
             "$ROOT/var/lib/xpf/versions/1.0.0" "$ROOT/etc/xpf" \
             "$ROOT/run/systemd/system" "$ROOT/bin"
    touch "$ROOT/etc/xpf/node-id"
    for b in $BINS; do
        printf '#!/bin/sh\necho "%s 2.0.0"\n' "$b" > "$ROOT/usr/local/share/xpf/staged/$b"
        chmod +x "$ROOT/usr/local/share/xpf/staged/$b"
        printf '#!/bin/sh\necho "%s 1.0.0"\n' "$b" > "$ROOT/var/lib/xpf/versions/1.0.0/$b"
        chmod +x "$ROOT/var/lib/xpf/versions/1.0.0/$b"
    done
    # Pre-#19418 live xpfd: responds to --capability-check WITHOUT verify-dataplane-boot=1.
    cat > "$ROOT/var/lib/xpf/versions/1.0.0/xpfd" <<'EOF'
#!/bin/sh
if [ "$1" = "--capability-check" ]; then
    printf 'configdb-envelope-version=1\nconfigdb-min-reader-version=1\n'
    exit 0
fi
printf 'xpfd 1.0.0 (commit old, built old)\n'
EOF
    chmod +x "$ROOT/var/lib/xpf/versions/1.0.0/xpfd"
    ln -s 1.0.0 "$ROOT/var/lib/xpf/versions/current"
    for b in $BINS; do
        ln -s "$ROOT/var/lib/xpf/versions/current/$b" "$ROOT/usr/local/sbin/$b"
    done
    SYSTEMCTL_LOG="$ROOT/systemctl.log"
    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$SYSTEMCTL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "1.0.0" 2>"$ROOT/postinst.log"
    DROPIN="$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"
    [ -f "$DROPIN" ] || { echo "FAIL: stage-only over pre-#19418 xpfd did not write compat drop-in"; exit 1; }
    LIVE_BIN="$ROOT/var/lib/xpf/versions/1.0.0/xpfd"
    grep -Fqx "ExecStartPre=$LIVE_BIN verify-dataplane" "$DROPIN" || {
        echo "FAIL: compat drop-in missing bare verify-dataplane line:"; cat "$DROPIN"; exit 1; }
    if grep -E '^ExecStartPre=' "$DROPIN" | grep -Fq -- "--boot"; then
        echo "FAIL: compat drop-in ExecStartPre for pre-#19418 binary must not pass --boot:"; cat "$DROPIN"; exit 1
    fi
    grep -Fqx "ExecStart=$LIVE_BIN" "$DROPIN" || {
        echo "FAIL: compat drop-in missing concrete ExecStart:"; cat "$DROPIN"; exit 1; }
}

scenario_stage_only_post19418_skips_compat_dropin() {
    mkdir -p "$ROOT/usr/local/share/xpf/staged" "$ROOT/usr/local/sbin" \
             "$ROOT/var/lib/xpf/versions/2.0.0" "$ROOT/etc/xpf" \
             "$ROOT/run/systemd/system" "$ROOT/bin"
    touch "$ROOT/etc/xpf/node-id"
    for b in $BINS; do
        printf '#!/bin/sh\necho "%s 2.1.0"\n' "$b" > "$ROOT/usr/local/share/xpf/staged/$b"
        chmod +x "$ROOT/usr/local/share/xpf/staged/$b"
        printf '#!/bin/sh\necho "%s 2.0.0"\n' "$b" > "$ROOT/var/lib/xpf/versions/2.0.0/$b"
        chmod +x "$ROOT/var/lib/xpf/versions/2.0.0/$b"
    done
    # Post-#19418 live xpfd: advertises verify-dataplane-boot=1.
    cat > "$ROOT/var/lib/xpf/versions/2.0.0/xpfd" <<'EOF'
#!/bin/sh
if [ "$1" = "--capability-check" ]; then
    printf 'configdb-envelope-version=1\nconfigdb-min-reader-version=1\nverify-dataplane-boot=1\n'
    exit 0
fi
printf 'xpfd 2.0.0 (commit new, built new)\n'
EOF
    chmod +x "$ROOT/var/lib/xpf/versions/2.0.0/xpfd"
    ln -s 2.0.0 "$ROOT/var/lib/xpf/versions/current"
    for b in $BINS; do
        ln -s "$ROOT/var/lib/xpf/versions/current/$b" "$ROOT/usr/local/sbin/$b"
    done
    cat > "$ROOT/bin/systemctl" <<'EOF'
#!/bin/sh
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "2.0.0" 2>"$ROOT/postinst.log"
    DROPIN="$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"
    if [ -e "$DROPIN" ]; then
        echo "FAIL: post-#19418 live binary should not get a compat drop-in:"; cat "$DROPIN"; exit 1
    fi
}

scenario_failed_cut_pre19418_reloads_compat_dropin_before_start() {
    build_standalone_systemd_fixture 0 active 0 enabled 1 1
    # Ensure live xpfd resolves to a pre-#19418 versioned binary.
    mkdir -p "$ROOT/var/lib/xpf/versions/1.0.0"
    cat > "$ROOT/var/lib/xpf/versions/1.0.0/xpfd" <<'EOF'
#!/bin/sh
if [ "$1" = "--capability-check" ]; then
    printf 'configdb-envelope-version=1\nconfigdb-min-reader-version=1\n'
    exit 0
fi
printf 'xpfd 1.0.0 (commit old, built old)\n'
EOF
    chmod +x "$ROOT/var/lib/xpf/versions/1.0.0/xpfd"
    rm -f "$ROOT/var/lib/xpf/versions/current" "$ROOT/usr/local/sbin/xpfd"
    ln -s 1.0.0 "$ROOT/var/lib/xpf/versions/current"
    ln -s "$ROOT/var/lib/xpf/versions/current/xpfd" "$ROOT/usr/local/sbin/xpfd"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "1.0.0" 2>"$ROOT/postinst.log"
    DROPIN="$ROOT/etc/systemd/system/xpfd.service.d/10-xpf-version.conf"
    [ -f "$DROPIN" ] || { echo "FAIL: failed cut over pre-#19418 xpfd did not write compat drop-in"; exit 1; }
    reload_line=$(grep -n '^systemctl --system daemon-reload' "$SYSTEMCTL_LOG" | head -n1 | cut -d: -f1)
    start_line=$(grep -n '^systemctl start xpfd' "$SYSTEMCTL_LOG" | head -n1 | cut -d: -f1)
    [ -n "$reload_line" ] && [ -n "$start_line" ] && [ "$reload_line" -lt "$start_line" ] || {
        echo "FAIL: daemon-reload must precede recovery systemctl start xpfd:"; cat "$SYSTEMCTL_LOG"; exit 1; }
}

# === #19402: file-less cluster members & unreadable config DB fail-closed ===
# Build a fixture with NO /etc/xpf/node-id, a present /etc/xpf/.configdb,
# an active xpfd.service, and a configurable check-cluster stub.
build_fileless_configdb_fixture_19402() {
    cc_rc="$1"
    cc_stdout="$2"
    cc_stderr="${3:-}"
    pub_rc="${4:-0}"
    build_standalone_systemd_fixture 0 active 0 enabled 0 0
    mkdir -p "$ROOT/etc/xpf/.configdb"
    printf '{}\n' > "$ROOT/etc/xpf/.configdb/active.json"
    [ ! -e "$ROOT/etc/xpf/node-id" ] && [ ! -L "$ROOT/etc/xpf/node-id" ] || {
        echo "FAIL: precondition: node-id must be absent"; exit 1; }
    CC_ARGS_LOG="$ROOT/check-cluster.args"
    export CC_ARGS_LOG
    cat > "$STAGED/xpfd" <<EOF
#!/bin/sh
echo "xpfd \$*" >> "$XPFD_CALL_LOG"
case "\$1" in
    version) echo "xpfd v2 (staged)" ;;
    publish-generation) exit "$pub_rc" ;;
    check-cluster)
        shift
        printf '%s\n' "\$@" > "$CC_ARGS_LOG"
        if [ -n "$cc_stderr" ]; then
            printf '%s\n' "$cc_stderr" >&2
        fi
        if [ -n "$cc_stdout" ]; then
            printf '%s\n' "$cc_stdout"
        fi
        exit "$cc_rc"
        ;;
    upgrade)
        : > "$CUT_MARKER"
        ln -sfn v2 "$CURRENT"
        exit 0
        ;;
    *) exit 9 ;;
esac
EOF
    chmod +x "$STAGED/xpfd"
}

scenario_upgrade_fileless_cluster_configdb_stages_only_19402() {
    build_fileless_configdb_fixture_19402 3 \
        "clustered: committed config DB $ROOT/etc/xpf/.configdb configures chassis cluster"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    [ -f "$CC_ARGS_LOG" ] || {
        echo "FAIL: postinst did not invoke xpfd check-cluster when configdb exists without node-id"; exit 1; }
    grep -Fqx "$ROOT/etc/xpf/node-id" "$CC_ARGS_LOG" || {
        echo "FAIL: check-cluster did not receive rewritten node-id path"; cat "$CC_ARGS_LOG"; exit 1; }
    grep -Fqx "$ROOT/etc/xpf/.configdb" "$CC_ARGS_LOG" || {
        echo "FAIL: check-cluster did not receive rewritten configdb path"; cat "$CC_ARGS_LOG"; exit 1; }
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran uncoordinated xpfd upgrade on file-less cluster member"; exit 1
    fi
    if [ -e "$CUT_MARKER" ]; then
        echo "FAIL: cut executed on file-less cluster member"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start on file-less cluster member"; exit 1
    fi
    grep -Fq 'clustered node' "$ROOT/postinst.log" || {
        echo "FAIL: postinst log missing clustered-node stage-only notice"; cat "$ROOT/postinst.log"; exit 1; }
    grep -Fq 'xpfd upgrade --rolling' "$ROOT/postinst.log" || {
        echo "FAIL: postinst log missing --rolling guidance"; cat "$ROOT/postinst.log"; exit 1; }
    [ ! -e "$ROOT/var/lib/xpf/upgrade-deferred" ] || {
        echo "FAIL: intentional file-less clustered stage-only recorded a cut failure"; exit 1; }
}

scenario_upgrade_fileless_cluster_publish_deferred_hints_rolling_19402() {
    build_fileless_configdb_fixture_19402 3 \
        "clustered: committed config DB $ROOT/etc/xpf/.configdb configures chassis cluster" "" 2
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade despite deferred publish on file-less cluster member"; exit 1
    fi
    grep -Fqx 'reason=publish-deferred' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: deferred publish did not record publish-deferred"; exit 1; }
    grep -Fqx 'recovery=xpfd publish-generation && xpfd upgrade --rolling' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: file-less clustered publish-deferred recovery hint omitted --rolling:"
        cat "$ROOT/var/lib/xpf/upgrade-deferred"
        exit 1; }
}

scenario_upgrade_unreadable_configdb_fails_closed_19402() {
    build_fileless_configdb_fixture_19402 1 "" "check-cluster: corrupt active.json"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran uncoordinated xpfd upgrade despite unreadable config DB"; exit 1
    fi
    if [ -e "$CUT_MARKER" ]; then
        echo "FAIL: cut executed despite unreadable config DB"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start despite indeterminate cluster membership"; exit 1
    fi
    grep -Fq 'cannot determine cluster membership' "$ROOT/postinst.log" || {
        echo "FAIL: missing fail-closed indeterminate warning"; cat "$ROOT/postinst.log"; exit 1; }
    grep -Fq 'xpfd upgrade --rolling' "$ROOT/postinst.log" || {
        echo "FAIL: fail-closed indeterminate warning omitted --rolling"; cat "$ROOT/postinst.log"; exit 1; }
    grep -Fqx 'reason=cut-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: unreadable config DB fail-closed path did not record cut-failed"; exit 1; }
    grep -Fqx 'recovery=xpfd upgrade --rolling' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: unreadable config DB recovery hint omitted --rolling:"
        cat "$ROOT/var/lib/xpf/upgrade-deferred"
        exit 1; }
}

scenario_upgrade_standalone_configdb_still_cuts_over_19402() {
    # Emit a benign warning on stderr to verify stderr warnings never poison
    # stdout "standalone" classification.
    build_fileless_configdb_fixture_19402 0 "standalone" "WARN benign config warning"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    [ -f "$CC_ARGS_LOG" ] || {
        echo "FAIL: postinst did not invoke xpfd check-cluster for standalone configdb"; exit 1; }
    grep -Fq 'xpfd upgrade --if-active' "$XPFD_CALL_LOG" || {
        echo "FAIL: standalone configdb node did not auto-cut with --if-active"; exit 1; }
    [ "$(readlink "$CURRENT")" = "v2" ] || {
        echo "FAIL: standalone configdb node did not flip versions/current to v2"; exit 1; }
}

scenario_upgrade_check_cluster_empty_stdout_fails_closed_19402() {
    build_fileless_configdb_fixture_19402 0 ""
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade when check-cluster exited 0 without standalone token"; exit 1
    fi
    grep -Fqx 'reason=cut-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: missing cut-failed record for malformed check-cluster stdout"; exit 1; }
    grep -Fqx 'recovery=xpfd upgrade --rolling' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: malformed check-cluster stdout recovery hint omitted --rolling"; exit 1; }
}

scenario_upgrade_absent_configdb_invokes_check_cluster_and_fails_closed_19402() {
    # Prove postinst does NOT short-circuit on shell `[ ! -e "$XPF_CONFIGDB_DIR" ]`
    # (which returns false on EACCES/EIO/ESTALE too): even when .configdb does
    # not appear to exist in shell `test`, check-cluster MUST still run and a
    # non-zero exit (simulating EACCES on node-id or .configdb) must fail closed.
    build_fileless_configdb_fixture_19402 1 "" "check-cluster: stat /etc/xpf/node-id: permission denied"
    rm -rf "$ROOT/etc/xpf/.configdb"
    [ ! -e "$ROOT/etc/xpf/.configdb" ] && [ ! -L "$ROOT/etc/xpf/.configdb" ] || {
        echo "FAIL: precondition: .configdb must be absent for shell test"; exit 1; }
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    [ -f "$CC_ARGS_LOG" ] || {
        echo "FAIL: postinst skipped xpfd check-cluster when .configdb failed shell test -e"; exit 1; }
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran uncoordinated xpfd upgrade despite check-cluster EACCES failure"; exit 1
    fi
    if [ -e "$CUT_MARKER" ]; then
        echo "FAIL: cut executed despite check-cluster EACCES failure"; exit 1
    fi
    if grep -Eq '^systemctl start ' "$SYSTEMCTL_LOG"; then
        echo "FAIL: postinst ran systemctl start despite check-cluster EACCES failure"; exit 1
    fi
    grep -Fqx 'reason=cut-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: absent-configdb check-cluster failure did not record cut-failed"; exit 1; }
    grep -Fqx 'recovery=xpfd upgrade --rolling' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: absent-configdb check-cluster failure omitted --rolling hint"; exit 1; }
}

scenario_upgrade_check_cluster_rc3_without_prefix_fails_closed_19402() {
    build_fileless_configdb_fixture_19402 3 "unprefixed-garbage"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure "v1" 2>"$ROOT/postinst.log"
    if grep -Fq 'xpfd upgrade' "$XPFD_CALL_LOG"; then
        echo "FAIL: postinst ran xpfd upgrade when check-cluster exited 3 without clustered: prefix"; exit 1
    fi
    grep -Fqx 'reason=cut-failed' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: rc=3 without clustered: prefix must record indeterminate cut-failed"; exit 1; }
    grep -Fqx 'recovery=xpfd upgrade --rolling' "$ROOT/var/lib/xpf/upgrade-deferred" || {
        echo "FAIL: rc=3 without clustered: prefix omitted --rolling hint"; exit 1; }
}

run_scenario first_install_configure_empty_seeds_layout
run_scenario first_install_seed_failure_falls_back_to_staged
run_scenario first_install_killed_during_seed_keeps_launch_links
run_scenario first_install_preserves_foreign_regular_file
run_scenario first_install_preserves_foreign_symlink
run_scenario first_install_preserves_foreign_directory
run_scenario first_install_refuses_when_saved_name_taken
run_scenario first_install_recreates_own_staged_symlink
run_scenario first_install_seed_failure_no_foreign_still_falls_back
run_scenario first_install_seed_failure_preserves_foreign_symlinks
run_scenario first_install_seed_step5_failure_repoints_current_and_preserves_foreign
run_scenario first_install_seed_failure_regular_file_and_own_links_control
run_scenario first_install_starts_barrier_without_daemon
run_scenario first_install_injects_barrier_with_active_unhanded_daemon
run_scenario first_install_skips_barrier_when_table_live
run_scenario first_install_injects_barrier_when_table_shell
run_scenario first_install_skips_barrier_with_live_handoff_marker
run_scenario first_install_injects_barrier_with_stale_handoff_marker
run_scenario first_install_proceeds_without_flock_binary
run_scenario first_install_skips_barrier_on_flock_error
run_scenario first_install_toctou_recreated_marker_is_0600
run_scenario first_install_unowned_host_skips_barrier_16458
run_scenario first_install_appliance_only_marker_injects_barrier_16458
run_scenario first_install_configdb_only_marker_injects_barrier_16458
run_scenario first_install_configdb_regular_file_skips_barrier_16458
run_scenario upgrade_never_starts_barrier
run_scenario recovers_cli_through_current
run_scenario recovers_helper_through_current
run_scenario leaves_existing_and_dangling_links
run_scenario new_managed_binary_stays_absent
run_scenario legacy_no_current_leaves_absent
run_scenario oldbug_repairs_to_staged_proves_nontautology
run_scenario exit_zero_without_current_match_records_failure
run_scenario same_version_reinstall_does_not_record_false_pending
run_scenario live_systemd_version_capture_is_enabled
run_scenario unwritable_record_leaves_unreadable_fallback
run_scenario recorded_at_fallback_is_reader_accepted
run_scenario directory_sync_warning_describes_durability_risk
run_scenario old_pid_temps_are_swept_after_ttl
run_scenario publish_failure_records_durable_status
run_scenario publish_lock_busy_records_durable_status
run_scenario cut_failure_records_durable_status
run_scenario cut_precheck_busy_records_durable_status
run_scenario cut_inner_busy_records_durable_status
run_scenario manual_stage_only_does_not_record_failure
run_scenario successful_cut_clears_durable_status
run_scenario upgrade_applies_slowpath_tun_sysctl_when_present
run_scenario upgrade_skips_slowpath_tun_sysctl_when_absent
run_scenario upgrade_skips_slowpath_tun_sysctl_in_chroot_without_systemd
run_scenario upgrade_tolerates_slowpath_tun_sysctl_failure
run_scenario standalone_disabled_inactive_skips_cut_and_start
run_scenario standalone_masked_inactive_skips_cut_and_start
run_scenario standalone_enabled_stopped_skips_cut_and_start
run_scenario standalone_policy_rc_d_denies_cut_and_start
run_scenario standalone_active_disabled_still_cuts_over
run_scenario standalone_active_cut_failure_safety_net_restarts
run_scenario standalone_toctou_inactive_before_stop_no_safety_net_start
run_scenario standalone_probe_failed_records_failure_without_start
run_scenario standalone_policy_rc_d_allows_0
run_scenario standalone_policy_rc_d_allows_104
run_scenario standalone_dpkg_root_skips_cut_and_start
run_scenario first_install_starts_xpfd_via_deb_systemd_invoke
run_scenario first_install_unowned_starts_xpfd_before_input_closed_enable
run_scenario first_install_dpkg_root_skips_start
run_scenario abort_remove_starts_xpfd_via_deb_systemd_invoke
run_scenario stage_only_pre19418_writes_compat_dropin
run_scenario stage_only_post19418_skips_compat_dropin
run_scenario failed_cut_pre19418_reloads_compat_dropin_before_start
run_scenario upgrade_fileless_cluster_configdb_stages_only_19402
run_scenario upgrade_fileless_cluster_publish_deferred_hints_rolling_19402
run_scenario upgrade_unreadable_configdb_fails_closed_19402
run_scenario upgrade_standalone_configdb_still_cuts_over_19402
run_scenario upgrade_check_cluster_empty_stdout_fails_closed_19402
run_scenario upgrade_absent_configdb_invokes_check_cluster_and_fails_closed_19402
# === #20150: apt remove + apt install (rc-state reinstall) ===
# Remove stops xpfd and deletes sbin links + live input barrier while keeping
# versions/current at v1. Reinstalling v2 passes non-empty $2=v1 to postinst
# configure, with .rc-reinstall set by preinst install <v1> / postrm remove.
# Postinst must re-seed v2, restore the #10751 live input barrier, start
# xpfd.service on v2, and clear .rc-reinstall so a later ordinary upgrade of an
# administratively stopped daemon still stays stopped (#19531).
scenario_remove_then_reinstall_from_rc_seeds_barriers_and_starts_new_version_20150() {
    patched_postinst
    mkdir -p "$ROOT/usr/local/share/xpf/staged" "$ROOT/usr/local/sbin" \
        "$ROOT/var/lib/xpf/versions/v1" "$ROOT/var/lib/xpf/versions/v2" \
        "$ROOT/etc/xpf" "$ROOT/run/xpf" "$ROOT/run/systemd/system" "$ROOT/bin"
    : > "$ROOT/etc/xpf/appliance"
    ln -sfn "v1" "$ROOT/var/lib/xpf/versions/current"
    printf 'rc-reinstall=v1\n' > "$ROOT/var/lib/xpf/.rc-reinstall"

    CALL_LOG="$ROOT/rc-reinstall-calls.log"
    : > "$CALL_LOG"
    for b in $BINS; do
        printf '#!/bin/sh\necho "%s v1"\n' "$b" > "$ROOT/var/lib/xpf/versions/v1/$b"
        chmod +x "$ROOT/var/lib/xpf/versions/v1/$b"
        printf '#!/bin/sh\necho "%s v2"\n' "$b" > "$ROOT/usr/local/share/xpf/staged/$b"
        chmod +x "$ROOT/usr/local/share/xpf/staged/$b"
    done
    cat > "$ROOT/usr/local/share/xpf/staged/xpfd" <<EOF
#!/bin/sh
echo "xpfd \$*" >> "$CALL_LOG"
case "\$1" in
    seed-runtime)
        ln -sfn "v2" "$ROOT/var/lib/xpf/versions/current"
        for _b in $BINS; do
            cp "$ROOT/usr/local/share/xpf/staged/\$_b" "$ROOT/var/lib/xpf/versions/v2/\$_b"
            ln -sfnT "$ROOT/var/lib/xpf/versions/current/\$_b" "$ROOT/usr/local/sbin/\$_b"
        done
        exit 0
        ;;
    publish-generation) exit 0 ;;
    check-cluster) echo "standalone"; exit 0 ;;
    version) echo "xpfd v2"; exit 0 ;;
    *) exit 0 ;;
esac
EOF
    chmod +x "$ROOT/usr/local/share/xpf/staged/xpfd"

    cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
echo "systemctl \$*" >> "$CALL_LOG"
if [ "\$1" = "is-active" ]; then
    echo "inactive"
    exit 3
fi
if [ "\$1" = "is-enabled" ]; then
    echo "enabled"
    exit 0
fi
exit 0
EOF
    chmod +x "$ROOT/bin/systemctl"

    cat > "$ROOT/bin/deb-systemd-helper" <<EOF
#!/bin/sh
echo "deb-systemd-helper \$*" >> "$CALL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-helper"

    cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
echo "deb-systemd-invoke \$*" >> "$CALL_LOG"
exit 0
EOF
    chmod +x "$ROOT/bin/deb-systemd-invoke"

    cat > "$ROOT/bin/nft" <<EOF
#!/bin/sh
exit 1
EOF
    chmod +x "$ROOT/bin/nft"

    # Step 1: rc-state reinstall (`postinst configure v1` with .rc-reinstall).
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure v1 2>"$ROOT/postinst.log"
    grep -Fq 'xpfd seed-runtime' "$CALL_LOG" || {
        echo "FAIL(#20150): rc-state reinstall did not run seed-runtime:"; cat "$CALL_LOG"; exit 1; }
    [ "$(readlink "$ROOT/var/lib/xpf/versions/current")" = "v2" ] || {
        echo "FAIL(#20150): versions/current remained on pre-removal v1"; exit 1; }
    grep -Fq 'systemctl enable --now xpf-input-closed.service' "$CALL_LOG" || {
        echo "FAIL(#20150): rc-state reinstall did not inject #10751 live input barrier:"; cat "$CALL_LOG"; exit 1; }
    grep -Fq 'deb-systemd-invoke start xpfd.service' "$CALL_LOG" || {
        echo "FAIL(#20150): rc-state reinstall did not start xpfd.service:"; cat "$CALL_LOG"; exit 1; }
    [ ! -e "$ROOT/var/lib/xpf/.rc-reinstall" ] || {
        echo "FAIL(#20150): .rc-reinstall marker was not cleared after reinstall"; exit 1; }

    # Step 2: subsequent ordinary upgrade of an administratively stopped daemon
    # (no .rc-reinstall marker) must STILL stay stopped (#19531).
    : > "$CALL_LOG"
    PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure v2 2>"$ROOT/postinst-upgrade.log"
    if grep -Fq 'deb-systemd-invoke start xpfd.service' "$CALL_LOG"; then
        echo "FAIL(#20150): subsequent ordinary upgrade resurrected stopped daemon:"; cat "$CALL_LOG"; exit 1
    fi
    if grep -Fq 'xpfd seed-runtime' "$CALL_LOG"; then
        echo "FAIL(#20150): subsequent ordinary upgrade ran seed-runtime:"; cat "$CALL_LOG"; exit 1
    fi
}

# #20746: a successful same-version rc-state reinstall clears a retained
# deferred-upgrade record matching the verified current version once both
# seed-runtime and xpfd.service startup are verified; seed failure, newer
# staged version, unverified startup, and unreadable-marker states retain it.
scenario_reinstall_same_version_reconciles_deferred_upgrade_alarm_20746() {
    _run_reinstall_case_20746() {
        _case_name="$1"
        _record_staged="$2"
        _seed_rc="$3"
        _start_becomes_active="$4"
        _add_unreadable="$5"
        _expect_cleared="$6"

        ROOT=$(mktemp -d)
        trap 'rm -rf "$ROOT"' RETURN 2>/dev/null || true
        mkdir -p "$ROOT/usr/local/share/xpf/staged" \
                 "$ROOT/usr/local/sbin" \
                 "$ROOT/var/lib/xpf/versions/v1" \
                 "$ROOT/var/lib/xpf/versions/v2" \
                 "$ROOT/var/lib/xpf-state" \
                 "$ROOT/run/systemd/system" \
                 "$ROOT/run/xpf" \
                 "$ROOT/etc/xpf" \
                 "$ROOT/bin"
        for _b in $BINS; do
            printf '#!/bin/sh\nexit 0\n' > "$ROOT/usr/local/share/xpf/staged/$_b"
            chmod +x "$ROOT/usr/local/share/xpf/staged/$_b"
        done
        ln -sfn "v1" "$ROOT/var/lib/xpf/versions/current"
        printf 'removed\n' > "$ROOT/var/lib/xpf/.rc-reinstall"
        cat > "$ROOT/var/lib/xpf/upgrade-deferred" <<EOF
format=1
staged_version=$_record_staged
running_version=v1
reason=cut-deferred
recovery=xpfd upgrade
recorded_at=2026-12-16T00:00:00Z
EOF
        if [ "$_add_unreadable" = "1" ]; then
            printf 'status=unreadable\n' > "$ROOT/var/lib/xpf-state/upgrade-deferred-unreadable"
        fi
        patched_postinst

        cat > "$ROOT/usr/local/share/xpf/staged/xpfd" <<EOF
#!/bin/sh
case "\$1" in
    seed-runtime)
        if [ "$_seed_rc" -ne 0 ]; then
            exit "$_seed_rc"
        fi
        ln -sfn "v2" "$ROOT/var/lib/xpf/versions/current"
        for _b in $BINS; do
            cp "$ROOT/usr/local/share/xpf/staged/\$_b" "$ROOT/var/lib/xpf/versions/v2/\$_b"
            ln -sfnT "$ROOT/var/lib/xpf/versions/current/\$_b" "$ROOT/usr/local/sbin/\$_b"
        done
        exit 0
        ;;
    version) echo "xpfd v2"; exit 0 ;;
    *) exit 0 ;;
esac
EOF
        chmod +x "$ROOT/usr/local/share/xpf/staged/xpfd"

        cat > "$ROOT/bin/systemctl" <<EOF
#!/bin/sh
if [ "\$1" = "is-active" ]; then
    if [ -f "$ROOT/run/xpf/started" ] && [ "$_start_becomes_active" = "1" ]; then
        exit 0
    fi
    exit 3
fi
exit 0
EOF
        chmod +x "$ROOT/bin/systemctl"

        cat > "$ROOT/bin/deb-systemd-helper" <<EOF
#!/bin/sh
exit 0
EOF
        chmod +x "$ROOT/bin/deb-systemd-helper"

        cat > "$ROOT/bin/deb-systemd-invoke" <<EOF
#!/bin/sh
if [ "\$1" = "start" ] && [ "\$2" = "xpfd.service" ]; then
    : > "$ROOT/run/xpf/started"
fi
exit 0
EOF
        chmod +x "$ROOT/bin/deb-systemd-invoke"

        cat > "$ROOT/bin/nft" <<EOF
#!/bin/sh
exit 1
EOF
        chmod +x "$ROOT/bin/nft"

        PATH="$ROOT/bin:$PATH" "$ROOT/postinst" configure v2 2>"$ROOT/postinst.log"
        if [ "$_expect_cleared" = "1" ]; then
            if [ -e "$ROOT/var/lib/xpf/upgrade-deferred" ]; then
                echo "FAIL(#20746/$_case_name): deferred upgrade record survived verified same-version reinstall"
                rm -rf "$ROOT"
                exit 1
            fi
        else
            if [ ! -f "$ROOT/var/lib/xpf/upgrade-deferred" ]; then
                echo "FAIL(#20746/$_case_name): deferred upgrade record was cleared when it should be retained"
                rm -rf "$ROOT"
                exit 1
            fi
        fi
        rm -rf "$ROOT"
    }

    _run_reinstall_case_20746 "same-version-verified" "v2" 0 1 0 1
    _run_reinstall_case_20746 "seed-failure" "v2" 1 1 0 0
    _run_reinstall_case_20746 "newer-staged-record" "v3" 0 1 0 0
    _run_reinstall_case_20746 "startup-not-active" "v2" 0 0 0 0
    _run_reinstall_case_20746 "unreadable-marker-present" "v2" 0 1 1 0
}

run_scenario upgrade_check_cluster_rc3_without_prefix_fails_closed_19402
run_scenario remove_then_reinstall_from_rc_seeds_barriers_and_starts_new_version_20150
run_scenario reinstall_same_version_reconciles_deferred_upgrade_alarm_20746
echo "ALL POSTINST SCENARIOS PASSED"
