# shellcheck shell=bash
# Shared helpers for persistent-NAT failover and diagnostics scripts.

_PNAT_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/incus/newflow-ceiling-lib.sh
source "${_PNAT_LIB_DIR}/newflow-ceiling-lib.sh"

# Select the single measurement/commit node for pnat diagnostics using the
# fail-closed every-RG selector (#6962, #20507). Requires the selected node
# to own EVERY redundancy group (RG0 + all data RGs) so both config commits
# and whole-path dataplane counters land on the same verified owner. Split
# ownership (e.g. RG0 on node0, RG1/RG2 on node1), split-brain, and unreadable
# status all produce `REFUSE <reason>` instead of silently defaulting to FW0.
pnat_select_measurement_node() {
	local fw0="$1" status0="$2" fw1="$3" status1="$4"
	local v0 v1
	v0="$(newflow_cluster_primary_verdict "$status0")"
	v1="$(newflow_cluster_primary_verdict "$status1")"
	newflow_select_active_node "$fw0" "$v0" "$fw1" "$v1"
}

# Query both nodes via `fw_cli` and print the single every-RG primary node,
# or emit a VOID diagnostic on stderr and return 2 on split/unknown status.
pnat_require_measurement_node() {
	local fw0="$1" fw1="$2"
	local s0 s1 sel
	s0="$(fw_cli "$fw0" "show chassis cluster status" || true)"
	s1="$(fw_cli "$fw1" "show chassis cluster status" || true)"
	sel="$(pnat_select_measurement_node "$fw0" "$s0" "$fw1" "$s1")"
	case "$sel" in
		SELECT\ *)
			printf '%s\n' "${sel#SELECT }"
			return 0
			;;
		*)
			echo "VOID: ${sel#REFUSE }" >&2
			return 2
			;;
	esac
}

# Map a firewall instance ref (e.g. loss:xpf-userspace-fw0, xpf-tcp-fw1) to its
# CLI `node<N>:` session-section header prefix. Prints empty when unrecognized.
pnat_node_header_for_instance() {
	local node="$1"
	case "$node" in
		*fw0) printf 'node0:\n' ;;
		*fw1) printf 'node1:\n' ;;
		*)    printf '' ;;
	esac
}

# Build the server-side tuple-filtered `show security flow session` CLI command
# (#20250). Filtering on protocol + source/destination prefix and port avoids
# the default unfiltered 100-row hash-order slice (`cmd/cli/show_flow.go`).
pnat_session_query_cmd() {
	local src_ip="$1" sport="$2" dst_ip="$3" dport="$4"
	printf 'show security flow session protocol tcp source-prefix %s/32 source-port %s destination-prefix %s/32 destination-port %s\n' \
		"$src_ip" "$sport" "$dst_ip" "$dport"
}

# Parse LOCAL `<session-id> <out-src-port>` rows for a TCP 5-tuple from
# `show security flow session` output on stdin (#20250).
#
# When the cluster peer answers, `cmd/cli/show_flow.go` emits the LOCAL
# `node<N>:` header BEFORE local sessions and the peer `node<M>:` header AFTER
# them. We therefore keep only the local node's block (matched by expected
# `node<N>:` header when known, or the first headerless/first-header section
# otherwise) and exclude peer rows.
pnat_parse_session_rows_for_tuple() {
	local node="$1" src_ip="$2" sport="$3" dst_ip="$4" dport="$5"
	local expected_hdr
	expected_hdr="$(pnat_node_header_for_instance "$node")"
	awk \
		-v want=" ${src_ip}/${sport} --> ${dst_ip}/${dport};tcp" \
		-v expected="$expected_hdr" '
		BEGIN {
			in_local = 1
			saw_header = 0
			saw_session = 0
			matched = 0
		}
		/^node[0-9]+:/ {
			hdr = $1
			matched = 0
			if (expected != "") {
				in_local = (hdr == expected) ? 1 : 0
			} else {
				saw_header++
				if (saw_header == 1 && saw_session == 0) {
					in_local = 1
				} else {
					in_local = 0
				}
			}
			next
		}
		!in_local { next }
		/^Session ID: / {
			saw_session = 1
			sid = $3
			sub(/,$/, "", sid)
			matched = 0
		}
		/  In: / {
			matched = (index($0, want) > 0)
		}
		matched && /  Out: / {
			for (i = 1; i <= NF; i++) {
				if ($i == "-->") {
					split($(i + 1), a, "/")
					gsub(/[^0-9]/, "", a[2])
					print sid, a[2]
					matched = 0
					break
				}
			}
		}'
}

# Select the first `<sid> <port>` row from `post_rows` whose session ID is not
# in the whitespace-delimited `pre_ids` set.
pnat_select_fresh_session_row() {
	local pre_ids="$1" post_rows="$2"
	printf '%s\n' "$post_rows" | awk -v pre="$pre_ids" '
		BEGIN {
			n = split(pre, arr, /[[:space:]]+/)
			for (i = 1; i <= n; i++) {
				if (arr[i] != "") seen[arr[i]] = 1
			}
		}
		NF >= 2 && !($1 in seen) {
			print $1, $2
			exit
		}'
}

_pnat_is_nonneg_int() {
	[[ "${1-}" =~ ^[0-9]+$ ]]
}

# Render the #8447 counter-read verdict (#20505).
# Args: c_n c_pn c_adm c_dec c_dc c_dm c_du c_dn p_n p_pn p_adm p_dec p_dc p_dm p_du p_dn
# (Only c_n, c_pn, c_dc from the control arm are consumed by the verdict.)
pnat_counter_read_8447_verdict() {
	local c_n="${1-}" c_pn="${2-}" c_dc="${5-}"
	local p_n="${9-}" p_pn="${10-}" p_adm="${11-}" p_dec="${12-}" p_dc="${13-}" p_dm="${14-}" p_du="${15-}" p_dn="${16-}"

	if [ "$c_n" = "COMMIT-FAILED" ] || [ "$p_n" = "COMMIT-FAILED" ]; then
		echo "VOID: config commit failed on an arm (control=${c_n:-<empty>}, persistent=${p_n:-<empty>}) — refusing to classify an unrun arm."
		return 0
	fi
	if [ "$p_n" = "FIXTURE-NOT-APPLIED" ] || [ "$c_n" = "FIXTURE-NOT-APPLIED" ] \
		|| [ "$p_n" = "FIXTURE-CONTAMINATED" ] || [ "$c_n" = "FIXTURE-CONTAMINATED" ]; then
		echo "VOID: the arm's config was not what it claimed (${p_n}/${c_n}). An arm whose"
		echo "  persistent-nat did not take is indistinguishable from persistent-nat working."
		return 0
	fi
	if ! _pnat_is_nonneg_int "$c_n" || ! _pnat_is_nonneg_int "$c_pn" \
		|| ! _pnat_is_nonneg_int "$p_n" || ! _pnat_is_nonneg_int "$p_pn"; then
		echo "VOID: unreadable session counts (control=${c_n:-<empty>}/${c_pn:-<empty>}, persistent=${p_n:-<empty>}/${p_pn:-<empty>})."
		return 0
	fi
	if [ "$c_pn" -eq 0 ]; then
		echo "VOID: the PLAIN-pool control installed no pool-translated session, so traffic"
		echo "  did not reach the NAT path at all and 'both zero' below would say nothing."
		return 0
	fi
	if ! _pnat_is_nonneg_int "$p_adm" || ! _pnat_is_nonneg_int "$p_dec"; then
		echo "VOID: could not read the counters (admitted=${p_adm:-<empty>}, declined=${p_dec:-<empty>}). The deployed helper may predate"
		echo "  them, or the pool row is absent from the metrics surface."
		return 0
	fi
	if [ "$p_dec" -gt 0 ]; then
		echo "ANSWER: DECLINED AT ADMISSION (declined=${p_dec}, admitted=${p_adm})."
		echo "  allocate_translation saw the flow and refused it. The defect is in the"
		echo "  persistent-NAT admission path."
	elif [ "$p_adm" -gt 0 ]; then
		echo "ANSWER: ADMITTED, THEN TORN DOWN (admitted=${p_adm}, declined=${p_dec})."
		echo "  The allocator installed the translation and something downstream removed"
		echo "  it. The defect is NOT in the admission path."
	else
		echo "ANSWER: NEITHER — both admission counters are zero while the control"
		echo "  installed ${c_pn} pool-translated session(s). allocate_translation is never"
		echo "  reached with persistent_nat set."
		echo
		if [ "$p_dc" = "ABSENT" ] || [ "$p_dc" = "ERR" ] || ! _pnat_is_nonneg_int "$p_dc"; then
			echo "  Rule-match quartet: ${p_dc:-UNREADABLE} (helper predates it or scrape failed) — cannot say WHERE."
		elif [ "$p_dc" -eq 0 ]; then
			if ! _pnat_is_nonneg_int "$c_dc" || [ "$c_dc" -le 0 ]; then
				echo "  VOID (upstream sub-verdict): consulted=0 on the persistent arm, but"
				echo "  control arm consulted=${c_dc:-<empty>} is not positive — cannot prove"
				echo "  that traffic stopped upstream of source-NAT."
			else
				echo "  AND consulted=0: no packet REACHED source-NAT during the persistent arm"
				echo "  (control arm saw ${c_dc}). The defect is upstream of source-NAT entirely,"
				echo "  and this issue is not a NAT bug."
			fi
		else
			echo "  BUT consulted=${p_dc}: packets DID reach source-NAT and it answered"
			echo "  matched=${p_dm} unavailable=${p_du} no_match=${p_dn}. The decision is IN"
			echo "  the match path, between rule match and the allocator call."
		fi
	fi
}

# Render the #8341 mint-observability verdict (#20505).
# Args: first_seen last_seen any_session any_pool_xlat valid_sess_reads valid_tbl_reads src_ip pool_addr last_xlat
pnat_mint_observability_8341_verdict() {
	local first_seen="${1-}" last_seen="${2-}" any_session="${3-0}" any_pool_xlat="${4-0}"
	local valid_sess_reads="${5-0}" valid_tbl_reads="${6-0}"
	local src_ip="${7-}" pool_addr="${8-}" last_xlat="${9-}"

	if ! _pnat_is_nonneg_int "$valid_sess_reads" || ! _pnat_is_nonneg_int "$valid_tbl_reads" \
		|| [ "$valid_sess_reads" -eq 0 ] || [ "$valid_tbl_reads" -eq 0 ]; then
		echo "VOID: CLI session or persistent-nat-table reads never succeeded (sess_reads=${valid_sess_reads}, tbl_reads=${valid_tbl_reads}) — refusing to emit a root-cause verdict from blank or failed reads."
		return 0
	fi
	if [ -n "$first_seen" ]; then
		echo "VERDICT C: the binding WAS minted — first observed at t=${first_seen}s, last at t=${last_seen}s."
		echo "  '#8341: the active minted no binding' is therefore an artifact of WHEN the"
		echo "  query was taken, not of minting. The defect is downstream of the allocator."
	elif [ "$any_session" = "1" ]; then
		if [ "$any_pool_xlat" != "1" ]; then
			echo "VOID: sessions for ${src_ip} existed, but NONE translated to pool address ${pool_addr} (observed xlat=${last_xlat:-<none>}) — the pool rule was not exercised, so persistent-NAT minting cannot be blamed."
			return 0
		fi
		echo "VERDICT B: pool-translated sessions for ${src_ip} (${pool_addr}) existed but NO binding appeared at any tick."
		echo "  The flow reaches the NAT path and persistent-NAT declines to mint. The"
		echo "  current story holds, and the mint path is where to look."
	else
		echo "VERDICT A: no session for ${src_ip} at any tick (across ${valid_sess_reads} valid CLI read(s)), so no binding could be minted."
		echo "  The packet never reached the NAT path — the defect is upstream of the"
		echo "  allocator entirely, and neither the mint path nor #8405's GARP is implicated."
	fi
}
