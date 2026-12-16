# shellcheck shell=bash
# Shared helpers for persistent-NAT failover and diagnostics scripts.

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
