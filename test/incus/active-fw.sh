#!/usr/bin/env bash
# Shared active-primary detection for the loss userspace cluster (#13069,
# deep-review D10-14).
#
# Fairness/CoS harnesses used to hardcode loss:xpf-userspace-fw0. Only the
# node holding the active RG forwards traffic (and apply-cos-config.sh must
# run against that primary — config sync replicates the commit to the
# secondary), so a hardcoded target silently applied CoS fixtures and
# sampled dataplane telemetry on the STANDBY whenever fw1 was primary (for
# example after any failover).
#
# Source this file, then call:
#
#     active_fw_detect [--rg N] vm-a vm-b ...
#
# It probes EVERY candidate's `show chassis cluster data-plane statistics`
# output (matching the #19560 split-aware contract) and prints the
# remote-qualified name of the sole candidate that owns ALL data RGs
# (rgN, N >= 1; or the requested --rg N) with Enabled: true and
# Forwarding supported: true, while every other candidate is STANDBY or
# UNREACHABLE. Split ownership (PARTIAL-PRIMARY), dual-primary, partial
# split-brain, malformed/invalid output, or all-standby/unreachable
# clusters fail closed (return 1, nothing on stdout, diagnostic on stderr);
# callers MUST fail closed rather than fall back to a hardcoded node.

_active_fw_classify_stats() {
    local stats="$1"
    local target_rg="${2:-}"
    local enabled_ok=0 fwd_ok=0 ha_line

    if [[ -z "${stats//[[:space:]]/}" ]]; then
        printf 'UNREACHABLE empty-output\n'
        return 0
    fi
    if ! grep -Eq 'Enabled:[[:space:]]+(true|false)' <<<"$stats" ||
        ! grep -Eq 'Forwarding supported:[[:space:]]+(true|false)' <<<"$stats"; then
        printf 'INVALID missing-enabled-or-forwarding\n'
        return 0
    fi
    ha_line="$(grep -Em1 'HA groups:[[:space:]]' <<<"$stats" || true)"
    if [[ -z "$ha_line" ]]; then
        printf 'INVALID missing-ha-groups\n'
        return 0
    fi
    grep -Eq 'Enabled:[[:space:]]+true' <<<"$stats" && enabled_ok=1
    grep -Eq 'Forwarding supported:[[:space:]]+true' <<<"$stats" && fwd_ok=1

    awk -v target_rg="$target_rg" -v enabled_ok="$enabled_ok" -v fwd_ok="$fwd_ok" '
    {
        total = 0; active = 0; inactive = 0; invalid = 0; found_target = 0; target_active = 0
        line = $0
        sub(/^.*HA groups:[[:space:]]*/, "", line)
        n = split(line, toks, /[[:space:];,]+/)
        for (i = 1; i <= n; i++) {
            if (toks[i] ~ /^rg[0-9]+$/) {
                rg = substr(toks[i], 3) + 0
                val = ""
                if (i + 1 <= n && toks[i + 1] ~ /^active=/) {
                    val = substr(toks[i + 1], 8)
                }
                if (rg < 1) {
                    continue
                }
                if (val != "true" && val != "false") {
                    invalid = 1
                    continue
                }
                total++
                if (val == "true") {
                    active++
                } else {
                    inactive++
                }
                if (target_rg != "" && rg == (target_rg + 0)) {
                    found_target = 1
                    if (val == "true") {
                        target_active = 1
                    }
                }
            }
        }
        if (invalid || total == 0) {
            printf "INVALID unparseable-or-empty-data-rgs\n"
            exit
        }
        if (target_rg != "") {
            if (!found_target) {
                printf "INVALID missing-rg%s\n", target_rg
                exit
            }
            if (target_active) {
                if (enabled_ok && fwd_ok) {
                    printf "PRIMARY rg%s=active\n", target_rg
                } else {
                    printf "PARTIAL-PRIMARY rg%s=active-without-forwarding\n", target_rg
                }
            } else {
                printf "STANDBY rg%s=inactive\n", target_rg
            }
            exit
        }
        if (active == total) {
            if (enabled_ok && fwd_ok) {
                printf "PRIMARY active=%d/%d\n", active, total
            } else {
                printf "PARTIAL-PRIMARY active=%d/%d-without-forwarding\n", active, total
            }
        } else if (active > 0) {
            printf "PARTIAL-PRIMARY active=%d/%d\n", active, total
        } else {
            printf "STANDBY active=0/%d\n", total
        }
    }' <<<"$ha_line"
}

active_fw_detect() {
    local target_rg=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --rg)
                shift
                [[ $# -gt 0 && "$1" =~ ^[1-9][0-9]*$ ]] || {
                    echo "active_fw_detect: --rg requires a positive integer data RG ID" >&2
                    return 1
                }
                target_rg="$1"
                shift
                ;;
            --)
                shift
                break
                ;;
            -*)
                echo "active_fw_detect: unknown option: $1" >&2
                return 1
                ;;
            *)
                break
                ;;
        esac
    done

    [[ $# -gt 0 ]] || return 1
    command -v incus >/dev/null 2>&1 || return 1

    local vm stats verdict word
    local primary_vm="" primary_count=0
    local has_invalid=0 has_partial=0
    local summary=""

    for vm in "$@"; do
        stats="$(incus exec "$vm" -- cli -c 'show chassis cluster data-plane statistics' </dev/null 2>/dev/null || true)"
        verdict="$(_active_fw_classify_stats "$stats" "$target_rg")"
        word="${verdict%% *}"
        summary+="${summary:+ | }${vm}: ${verdict}"
        case "$word" in
            PRIMARY)
                primary_count=$((primary_count + 1))
                primary_vm="$vm"
                ;;
            PARTIAL-PRIMARY)
                has_partial=1
                ;;
            INVALID)
                has_invalid=1
                ;;
            STANDBY|UNREACHABLE)
                ;;
            *)
                has_invalid=1
                ;;
        esac
    done

    if [[ "$has_invalid" -ne 0 ]]; then
        echo "active_fw_detect: ambiguous active firewall (invalid dataplane status): ${summary}" >&2
        return 1
    fi
    if [[ "$primary_count" -gt 1 ]]; then
        echo "active_fw_detect: ambiguous active firewall (dual-primary split-brain): ${summary}" >&2
        return 1
    fi
    if [[ "$has_partial" -ne 0 ]]; then
        echo "active_fw_detect: ambiguous active firewall (split/partial data-RG ownership): ${summary}" >&2
        return 1
    fi
    if [[ "$primary_count" -eq 1 ]]; then
        printf '%s\n' "$primary_vm"
        return 0
    fi
    echo "active_fw_detect: no active data-RG primary firewall found: ${summary}" >&2
    return 1
}
