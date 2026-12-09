#!/bin/sh
# #19403 — boot-fence staged-upgrade, rollback, and fail-closed selftest.
#
# Exercises the ACTUAL ExecStart=/ExecReload= directives parsed from
# scripts/image/xpf-transit-closed.service and
# scripts/image/xpf-input-closed.service against scripts/image/xpf-boot-fence
# across:
#   1. Pre-#9852 / pre-#10751 versions/current/xpfd during a staged-only HA
#      window (while staged/xpfd is barrier-capable): MUST succeed without
#      failing systemd-networkd / xpfd and MUST NOT arm an unremovable orphan
#      barrier table via staged/xpfd.
#   2. Mixed post-#9852 / pre-#10751 versions/current/xpfd: transit-barrier
#      MUST arm (and fail closed on error), while input-barrier warns and
#      exits 0.
#   3. Cut-over flip (versions/current -> post-barrier xpfd): BOTH units
#      immediately arm their barriers via the live binary.
#   4. Rollback flip (versions/current -> pre-barrier xpfd): BOTH units
#      cleanly avoid dependency failure without stale drop-ins.
#   5. Real barrier failures (netlink error, usage error, non-1 exit,
#      segfault/signal, missing/dangling/directory/non-exec xpfd, invalid
#      args/flag verb): MUST fail closed (non-zero exit).
#   6. Stdout and degraded-success stderr preservation (e.g. bridge-family
#      unsupported warning on transit-barrier close exit 0).
#   7. Non-deb / Incus / `make install` layout (regular /usr/local/sbin/xpfd,
#      no /usr/local/share/xpf/staged, no /var/lib/xpf/versions).
#   8. Future verb-dependent boot-fence unit (`future-barrier arm`).
#
# Run:
#   sh   test/debian/boot-fence-staged-upgrade-test.sh
#   dash test/debian/boot-fence-staged-upgrade-test.sh
set -e

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
HELPER_SRC="${HELPER_SRC:-$REPO_ROOT/scripts/image/xpf-boot-fence}"
TRANSIT_UNIT="${TRANSIT_UNIT:-$REPO_ROOT/scripts/image/xpf-transit-closed.service}"
INPUT_UNIT="${INPUT_UNIT:-$REPO_ROOT/scripts/image/xpf-input-closed.service}"

[ -f "$TRANSIT_UNIT" ] || { echo "FAIL: missing $TRANSIT_UNIT" >&2; exit 1; }
[ -f "$INPUT_UNIT" ] || { echo "FAIL: missing $INPUT_UNIT" >&2; exit 1; }

WORKDIR=""
cleanup() {
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}
trap cleanup EXIT INT TERM

# Extract the effective directive value (ignoring comments) from a unit file.
unit_directive() {
    _file="$1"
    _key="$2"
    awk -v k="$_key" '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
        {
            idx = index($0, "=")
            if (idx > 0 && substr($0, 1, idx - 1) == k) {
                print substr($0, idx + 1)
                exit
            }
        }
    ' "$_file"
}

# Build a hermetic filesystem sandbox with a patched copy of xpf-boot-fence
# pointing XPFD_BIN at $ROOT/usr/local/sbin/xpfd.
setup_sandbox() {
    WORKDIR=$(mktemp -d)
    ROOT="$WORKDIR/root"
    mkdir -p \
        "$ROOT/usr/local/sbin" \
        "$ROOT/usr/local/share/xpf/staged" \
        "$ROOT/var/lib/xpf/versions"
    if [ -f "$HELPER_SRC" ]; then
        sed "s#^XPFD_BIN=.*#XPFD_BIN=\"$ROOT/usr/local/sbin/xpfd\"#" "$HELPER_SRC" \
            > "$ROOT/usr/local/sbin/xpf-boot-fence"
        grep -qF "XPFD_BIN=\"$ROOT/usr/local/sbin/xpfd\"" "$ROOT/usr/local/sbin/xpf-boot-fence" || {
            echo "FAIL: sed did not rewrite XPFD_BIN in sandboxed xpf-boot-fence" >&2
            exit 1
        }
        chmod 755 "$ROOT/usr/local/sbin/xpf-boot-fence"
    fi
}

# Execute the parsed ExecStart=/ExecReload= directive from a real unit file
# after redirecting /usr/local/sbin/... into $ROOT/usr/local/sbin/...
run_unit_exec() {
    _unit="$1"
    _key="$2"
    _stdout_file="$3"
    _stderr_file="$4"
    _cmd=$(unit_directive "$_unit" "$_key")
    [ -n "$_cmd" ] || { echo "FAIL: $_unit missing $_key" >&2; exit 1; }
    case "$_cmd" in
        -*)
            echo "FAIL: $_unit $_key must NOT carry leading '-' prefix: $_cmd" >&2
            exit 1
            ;;
    esac
    # Split executable and arguments safely (no eval).
    # shellcheck disable=SC2086
    set -- $_cmd
    _exe="$1"
    shift
    case "$_exe" in
        /usr/local/sbin/*)
            _sandbox_exe="$ROOT$_exe"
            ;;
        *)
            echo "FAIL: $_unit $_key unexpected executable: $_exe" >&2
            exit 1
            ;;
    esac
    _rc=0
    "$_sandbox_exe" "$@" >"$_stdout_file" 2>"$_stderr_file" || _rc=$?
    return "$_rc"
}

# Create a fake xpfd binary script with configurable capabilities and behavior.
#   $1: output path
#   $2: mode: pre9852 | pre10751 | modern | fail-install | fail-usage |
#             degraded-bridge | exit2-spoof | crash-sigsegv
#   $3: log file path
make_fake_xpfd() {
    _path="$1"
    _mode="$2"
    _log="$3"
    mkdir -p "$(dirname "$_path")"
    cat > "$_path" <<EOF
#!/bin/sh
printf '%s:%s\n' "$_mode" "\$*" >> "$_log"
case "$_mode" in
    pre9852)
        case "\$1" in
            transit-barrier|input-barrier|future-barrier)
                printf 'xpfd: unknown command "%s"\n' "\$1" >&2
                printf '  use the '\''cli'\'' binary for remote commands, or run xpfd on a TTY\n' >&2
                exit 1
                ;;
        esac
        exit 0
        ;;
    pre10751)
        case "\$1" in
            transit-barrier)
                if [ "\$2" = "close" ]; then
                    printf 'transit barrier installed (inet + bridge forward DROP)\n'
                    exit 0
                fi
                printf 'transit-barrier: usage: xpfd transit-barrier {close|remove}\n' >&2
                exit 1
                ;;
            input-barrier|future-barrier)
                printf 'xpfd: unknown command "%s"\n' "\$1" >&2
                printf '  use the '\''cli'\'' binary for remote commands, or run xpfd on a TTY\n' >&2
                exit 1
                ;;
        esac
        exit 0
        ;;
    modern)
        case "\$1" in
            transit-barrier)
                if [ "\$2" = "close" ]; then
                    printf 'transit barrier installed (inet + bridge forward DROP)\n'
                    exit 0
                fi
                printf 'transit-barrier: usage: xpfd transit-barrier {close|remove}\n' >&2
                exit 1
                ;;
            input-barrier)
                if [ "\$2" = "ensure" ]; then
                    printf 'early input barrier installed (inet input DROP with loopback, L3, DHCP-client admits)\n'
                    exit 0
                fi
                printf 'input-barrier: usage: xpfd input-barrier {close [--force]|remove|ensure}\n' >&2
                exit 1
                ;;
            future-barrier)
                if [ "\$2" = "arm" ]; then
                    printf 'future barrier armed\n'
                    exit 0
                fi
                printf 'future-barrier: usage: xpfd future-barrier {arm}\n' >&2
                exit 1
                ;;
        esac
        printf 'xpfd: unknown command "%s"\n' "\$1" >&2
        exit 1
        ;;
    fail-install)
        printf '%s: install failed: netlink EPERM\n' "\$1" >&2
        exit 1
        ;;
    fail-usage)
        printf '%s: usage: xpfd %s {close|remove}\n' "\$1" "\$1" >&2
        exit 1
        ;;
    degraded-bridge)
        printf 'transit-barrier: bridge family unavailable; inet barrier installed (degraded bridge coverage): EAFNOSUPPORT\n' >&2
        printf 'transit barrier installed (inet forward DROP; bridge family unavailable)\n'
        exit 0
        ;;
    exit2-spoof)
        printf 'xpfd: unknown command "%s"\n' "\$1" >&2
        exit 2
        ;;
    crash-sigsegv)
        kill -SEGV "\$\$"
        ;;
esac
exit 99
EOF
    chmod 755 "$_path"
}

run_scenario() {
    _name="$1"
    setup_sandbox
    "scenario_$_name"
    rm -rf "$WORKDIR"
    WORKDIR=""
    echo "PASS $_name"
}

# 0. Unit contract checks (fail-closed directives, no '-' prefix, mounts, helper path).
scenario_unit_files_use_boot_fence_fail_closed() {
    [ -x "$HELPER_SRC" ] || { echo "FAIL: $HELPER_SRC missing or not executable" >&2; exit 1; }
    _t_exec=$(unit_directive "$TRANSIT_UNIT" ExecStart)
    _i_exec=$(unit_directive "$INPUT_UNIT" ExecStart)
    _i_reload=$(unit_directive "$INPUT_UNIT" ExecReload)
    [ "$_t_exec" = "/usr/local/sbin/xpf-boot-fence transit-barrier close" ] || {
        echo "FAIL: unexpected transit ExecStart: $_t_exec" >&2; exit 1; }
    [ "$_i_exec" = "/usr/local/sbin/xpf-boot-fence input-barrier ensure" ] || {
        echo "FAIL: unexpected input ExecStart: $_i_exec" >&2; exit 1; }
    [ "$_i_reload" = "/usr/local/sbin/xpf-boot-fence input-barrier ensure" ] || {
        echo "FAIL: unexpected input ExecReload: $_i_reload" >&2; exit 1; }
    for _u in "$TRANSIT_UNIT" "$INPUT_UNIT"; do
        _mounts=$(unit_directive "$_u" RequiresMountsFor)
        [ "$_mounts" = "/var/lib/xpf /usr/local/sbin" ] || {
            echo "FAIL: $_u lost RequiresMountsFor: $_mounts" >&2; exit 1; }
    done
}

# 1. Staged-only HA window: versions/current is pre-#9852 (lacks BOTH verbs),
#    while /usr/local/share/xpf/staged/xpfd is modern. Both units MUST succeed
#    (preventing systemd-networkd / xpfd dependency bricking), warn clearly, and
#    NEVER invoke staged/xpfd to arm an unremovable DROP table.
scenario_staged_only_pre9852_succeeds_without_arming_orphan_tables() {
    _live_log="$WORKDIR/live.log"
    _staged_log="$WORKDIR/staged.log"
    make_fake_xpfd "$ROOT/var/lib/xpf/versions/0.0.14000/xpfd" pre9852 "$_live_log"
    make_fake_xpfd "$ROOT/usr/local/share/xpf/staged/xpfd" modern "$_staged_log"
    ln -sfn "0.0.14000" "$ROOT/var/lib/xpf/versions/current"
    ln -sfn "$ROOT/var/lib/xpf/versions/current/xpfd" "$ROOT/usr/local/sbin/xpfd"

    run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/t.out" "$WORKDIR/t.err" || {
        echo "FAIL: xpf-transit-closed failed on pre-#9852 staged-only node" >&2
        cat "$WORKDIR/t.err" >&2
        exit 1
    }
    grep -q 'WARNING.*transit-barrier.*#19403' "$WORKDIR/t.err" || {
        echo "FAIL: transit skip missing #19403 warning" >&2; cat "$WORKDIR/t.err" >&2; exit 1; }

    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/i.out" "$WORKDIR/i.err" || {
        echo "FAIL: xpf-input-closed ExecStart failed on pre-#9852 staged-only node" >&2
        cat "$WORKDIR/i.err" >&2
        exit 1
    }
    grep -q 'WARNING.*input-barrier.*#19403' "$WORKDIR/i.err" || {
        echo "FAIL: input skip missing #19403 warning" >&2; cat "$WORKDIR/i.err" >&2; exit 1; }

    run_unit_exec "$INPUT_UNIT" ExecReload "$WORKDIR/r.out" "$WORKDIR/r.err" || {
        echo "FAIL: xpf-input-closed ExecReload failed on pre-#9852 staged-only node" >&2
        cat "$WORKDIR/r.err" >&2
        exit 1
    }

    if [ -e "$_staged_log" ]; then
        echo "FAIL: staged/xpfd was executed while live daemon predates barriers (would leave unremovable DROP table)" >&2
        cat "$_staged_log" >&2
        exit 1
    fi
}

# 2. Mixed post-#9852 / pre-#10751 live binary: transit-barrier MUST arm via
#    live xpfd while input-barrier warns and succeeds without arming orphan DROP.
scenario_staged_only_pre10751_arms_transit_skips_input() {
    _live_log="$WORKDIR/live.log"
    _staged_log="$WORKDIR/staged.log"
    make_fake_xpfd "$ROOT/var/lib/xpf/versions/0.0.18000/xpfd" pre10751 "$_live_log"
    make_fake_xpfd "$ROOT/usr/local/share/xpf/staged/xpfd" modern "$_staged_log"
    ln -sfn "0.0.18000" "$ROOT/var/lib/xpf/versions/current"
    ln -sfn "$ROOT/var/lib/xpf/versions/current/xpfd" "$ROOT/usr/local/sbin/xpfd"

    run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/t.out" "$WORKDIR/t.err" || {
        echo "FAIL: transit-barrier failed on post-#9852 binary" >&2; exit 1; }
    grep -q 'transit barrier installed' "$WORKDIR/t.out" || {
        echo "FAIL: transit-barrier did not actually arm on post-#9852 binary" >&2; exit 1; }
    grep -qx 'pre10751:transit-barrier close' "$_live_log" || {
        echo "FAIL: live xpfd did not execute transit-barrier close" >&2; exit 1; }

    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/i.out" "$WORKDIR/i.err" || {
        echo "FAIL: input-barrier failed on pre-#10751 binary" >&2; exit 1; }
    grep -q 'WARNING.*input-barrier.*#19403' "$WORKDIR/i.err" || {
        echo "FAIL: input-barrier missing #19403 warning" >&2; exit 1; }
    [ ! -e "$_staged_log" ] || {
        echo "FAIL: staged/xpfd must not arm xpf_input_barrier under pre-#10751 live daemon" >&2; exit 1; }
}

# 3. Cut-over and rollback transitions: flipping versions/current immediately
#    arms both barriers on cut-over and safely degrades on rollback, with zero
#    drop-in state.
scenario_cutover_and_rollback_transitions() {
    _old_log="$WORKDIR/old.log"
    _new_log="$WORKDIR/new.log"
    make_fake_xpfd "$ROOT/var/lib/xpf/versions/0.0.18000/xpfd" pre10751 "$_old_log"
    make_fake_xpfd "$ROOT/var/lib/xpf/versions/0.0.25000/xpfd" modern "$_new_log"
    ln -sfn "0.0.18000" "$ROOT/var/lib/xpf/versions/current"
    ln -sfn "$ROOT/var/lib/xpf/versions/current/xpfd" "$ROOT/usr/local/sbin/xpfd"

    # Before cut: input-barrier skips.
    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/pre.out" "$WORKDIR/pre.err"
    grep -q 'WARNING.*input-barrier' "$WORKDIR/pre.err"

    # Cut over (even if driven by an old v1 binary that knows nothing about #19403):
    ln -sfn "0.0.25000" "$ROOT/var/lib/xpf/versions/current"
    run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/post-t.out" "$WORKDIR/post-t.err"
    grep -q 'transit barrier installed' "$WORKDIR/post-t.out"
    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/post-i.out" "$WORKDIR/post-i.err"
    grep -q 'early input barrier installed' "$WORKDIR/post-i.out"
    grep -qx 'modern:transit-barrier close' "$_new_log"
    grep -qx 'modern:input-barrier ensure' "$_new_log"

    # Rollback to pre-#10751:
    ln -sfn "0.0.18000" "$ROOT/var/lib/xpf/versions/current"
    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/rb.out" "$WORKDIR/rb.err"
    grep -q 'WARNING.*input-barrier.*#19403' "$WORKDIR/rb.err"
}

# 4. Real barrier failures MUST fail closed (never silently swallowed).
scenario_real_failures_fail_closed() {
    _log="$WORKDIR/fail.log"

    # 4a. Real netlink/nft install failure (exit 1, non-unknown stderr).
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" fail-install "$_log"
    if run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: real transit-barrier install error was swallowed!" >&2; exit 1
    fi
    grep -q 'netlink EPERM' "$WORKDIR/e" || { echo "FAIL: stderr lost on transit failure" >&2; exit 1; }
    if run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: real input-barrier install error was swallowed!" >&2; exit 1
    fi
    grep -q 'netlink EPERM' "$WORKDIR/e" || { echo "FAIL: stderr lost on input failure" >&2; exit 1; }

    # 4b. Usage error (exit 1, non-unknown stderr).
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" fail-usage "$_log"
    if run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: transit-barrier usage error was swallowed!" >&2; exit 1
    fi

    # 4c. Non-1 exit code MUST fail closed even if stderr matches unknown command.
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" exit2-spoof "$_log"
    _rc=0
    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e" || _rc=$?
    [ "$_rc" -eq 2 ] || { echo "FAIL: exit 2 should fail closed with rc=2, got $_rc" >&2; exit 1; }

    # 4d. Signal crash (SIGSEGV) MUST fail closed.
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" crash-sigsegv "$_log"
    if run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: crashed xpfd was swallowed!" >&2; exit 1
    fi

    # 4e. Missing binary, dangling symlink, non-executable file, and directory MUST fail closed.
    rm -f "$ROOT/usr/local/sbin/xpfd"
    if run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: missing xpfd was swallowed!" >&2; exit 1
    fi
    ln -sfn "$ROOT/var/lib/xpf/versions/does-not-exist/xpfd" "$ROOT/usr/local/sbin/xpfd"
    if run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: dangling xpfd symlink was swallowed!" >&2; exit 1
    fi
    rm -f "$ROOT/usr/local/sbin/xpfd"
    printf '#!/bin/sh\nexit 0\n' > "$ROOT/usr/local/sbin/xpfd"
    chmod 644 "$ROOT/usr/local/sbin/xpfd"
    if run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: non-executable xpfd was swallowed!" >&2; exit 1
    fi
    rm -f "$ROOT/usr/local/sbin/xpfd"
    mkdir -p "$ROOT/usr/local/sbin/xpfd"
    if run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e"; then
        echo "FAIL: directory at xpfd path was swallowed!" >&2; exit 1
    fi
    rmdir "$ROOT/usr/local/sbin/xpfd"

    # 4f. Invalid helper invocation (too few args vs invalid/flag verb) MUST fail closed
    #     and emit the expected diagnostic class (usage vs invalid barrier verb).
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" modern "$_log"
    if "$ROOT/usr/local/sbin/xpf-boot-fence" >"$WORKDIR/o" 2>"$WORKDIR/e"; then
        echo "FAIL: 0-arg helper invocation succeeded!" >&2; exit 1
    fi
    grep -q 'usage:' "$WORKDIR/e" || {
        echo "FAIL: 0-arg invocation missing usage diagnostic" >&2; cat "$WORKDIR/e" >&2; exit 1; }
    if "$ROOT/usr/local/sbin/xpf-boot-fence" transit-barrier >"$WORKDIR/o" 2>"$WORKDIR/e"; then
        echo "FAIL: 1-arg helper invocation succeeded!" >&2; exit 1
    fi
    grep -q 'usage:' "$WORKDIR/e" || {
        echo "FAIL: 1-arg invocation missing usage diagnostic" >&2; cat "$WORKDIR/e" >&2; exit 1; }
    for _bad in "" "--version" "-config" "../evil" "bad;verb" "--flag"; do
        if "$ROOT/usr/local/sbin/xpf-boot-fence" "$_bad" arg >"$WORKDIR/o" 2>"$WORKDIR/e"; then
            echo "FAIL: invalid verb '$_bad' succeeded!" >&2; exit 1
        fi
        grep -q 'invalid barrier verb' "$WORKDIR/e" || {
            echo "FAIL: invalid verb '$_bad' missing 'invalid barrier verb' diagnostic" >&2
            cat "$WORKDIR/e" >&2
            exit 1
        }
    done
}

# 5. Degraded-success stderr warning (e.g. bridge family unsupported on exit 0)
#    MUST be preserved on stderr alongside stdout.
scenario_degraded_bridge_warning_preserved() {
    _log="$WORKDIR/deg.log"
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" degraded-bridge "$_log"
    run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/o" "$WORKDIR/e" || {
        echo "FAIL: degraded bridge success failed" >&2; exit 1; }
    grep -q 'bridge family unavailable' "$WORKDIR/e" || {
        echo "FAIL: degraded bridge stderr warning was dropped" >&2; exit 1; }
    grep -q 'transit barrier installed' "$WORKDIR/o" || {
        echo "FAIL: degraded bridge stdout was dropped" >&2; exit 1; }
}

# 6. Non-deb / Incus / make-install layout: plain /usr/local/sbin/xpfd with NO
#    /usr/local/share/xpf/staged and NO /var/lib/xpf/versions.
scenario_non_deb_dev_layout_works() {
    rm -rf "$ROOT/usr/local/share/xpf" "$ROOT/var/lib/xpf"
    _log="$WORKDIR/dev.log"
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" modern "$_log"

    run_unit_exec "$TRANSIT_UNIT" ExecStart "$WORKDIR/t.out" "$WORKDIR/t.err" || {
        echo "FAIL: non-deb transit-barrier failed" >&2; exit 1; }
    grep -q 'transit barrier installed' "$WORKDIR/t.out"
    run_unit_exec "$INPUT_UNIT" ExecStart "$WORKDIR/i.out" "$WORKDIR/i.err" || {
        echo "FAIL: non-deb input-barrier failed" >&2; exit 1; }
    grep -q 'early input barrier installed' "$WORKDIR/i.out"
}

# 7. Future verb-dependent boot-fence unit works generically.
scenario_future_barrier_verb_supported() {
    _old_log="$WORKDIR/old.log"
    _new_log="$WORKDIR/new.log"
    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" pre10751 "$_old_log"
    "$ROOT/usr/local/sbin/xpf-boot-fence" future-barrier arm >"$WORKDIR/o" 2>"$WORKDIR/e" || {
        echo "FAIL: future-barrier failed on pre-future binary" >&2; exit 1; }
    grep -q 'WARNING.*future-barrier.*#19403' "$WORKDIR/e" || {
        echo "FAIL: future-barrier missing #19403 warning" >&2; exit 1; }

    make_fake_xpfd "$ROOT/usr/local/sbin/xpfd" modern "$_new_log"
    "$ROOT/usr/local/sbin/xpf-boot-fence" future-barrier arm >"$WORKDIR/o2" 2>"$WORKDIR/e2" || {
        echo "FAIL: future-barrier failed on future-capable binary" >&2; exit 1; }
    grep -q 'future barrier armed' "$WORKDIR/o2"
}

run_scenario unit_files_use_boot_fence_fail_closed
run_scenario staged_only_pre9852_succeeds_without_arming_orphan_tables
run_scenario staged_only_pre10751_arms_transit_skips_input
run_scenario cutover_and_rollback_transitions
run_scenario real_failures_fail_closed
run_scenario degraded_bridge_warning_preserved
run_scenario non_deb_dev_layout_works
run_scenario future_barrier_verb_supported

echo "ALL BOOT-FENCE STAGED-UPGRADE SCENARIOS PASSED"
