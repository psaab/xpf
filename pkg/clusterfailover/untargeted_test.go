package clusterfailover_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/clusterfailover"
)

// #18559: only the untargeted form of a DATA RG, run on its owner with a live
// peer, becomes the targeted transfer to the other chassis node. The peer's
// cached role is not an input (a stale view would resign the sole owner).
func TestUntargetedPeerTransfer18559(t *testing.T) {
	for _, tc := range []struct {
		name         string
		op           clusterfailover.Op
		local        int
		primary      bool
		peerAlive    bool
		want         clusterfailover.Op
		wantTransfer bool
	}{
		{"owner node0 RG1", clusterfailover.RGFailover(1), 0, true, true, clusterfailover.TargetedRGFailover(1, 1), true},
		{"owner node1 RG2", clusterfailover.RGFailover(2), 1, true, true, clusterfailover.TargetedRGFailover(2, 0), true},
		{"RG0 keeps the resign", clusterfailover.RGFailover(0), 0, true, true, clusterfailover.Op{}, false},
		{"non-owner keeps the resign", clusterfailover.RGFailover(1), 0, false, true, clusterfailover.Op{}, false},
		{"dead peer keeps the resign", clusterfailover.RGFailover(1), 0, true, false, clusterfailover.Op{}, false},
		{"unsupported local node", clusterfailover.RGFailover(1), 2, true, true, clusterfailover.Op{}, false},
		{"targeted form untouched", clusterfailover.TargetedRGFailover(1, 1), 0, true, true, clusterfailover.Op{}, false},
		{"data form untouched", clusterfailover.DataFailover(1), 0, true, true, clusterfailover.Op{}, false},
		{"reset untouched", clusterfailover.ResetFailover(1), 0, true, true, clusterfailover.Op{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := clusterfailover.UntargetedPeerTransfer(tc.op, tc.local, tc.primary, tc.peerAlive)
			if ok != tc.wantTransfer || got != tc.want {
				t.Fatalf("UntargetedPeerTransfer = (%+v, %v), want (%+v, %v)", got, ok, tc.want, tc.wantTransfer)
			}
		})
	}
}

// The local-resign reply is the pre-#18559 text without a note and carries the
// note otherwise, so the fallback and the dual-active resign are visible.
func TestLocalResignMessage18559(t *testing.T) {
	if got := clusterfailover.LocalResignMessage(2, ""); got != "Manual failover triggered for redundancy group 2" {
		t.Fatalf("plain text changed: %q", got)
	}
	if got := clusterfailover.LocalResignMessage(1, clusterfailover.ResignNoteUnreachable); got !=
		"Manual failover triggered for redundancy group 1 (peer unreachable; resigned locally, break-before-make)" {
		t.Fatalf("fallback text = %q", got)
	}
}

// The refusal names the peer's group as the peer's, keeps the peer's reasons,
// and ends with the next step for its class: readiness (retry when ready;
// the in-service-upgrade drain, qualified), auth (clocks / keys, NTP), or the
// fabric path.
func TestUntargetedTransferRefusal18559(t *testing.T) {
	notReady := "local redundancy group 1 not ready for explicit failover ready=false reasons=[sync]"
	got := clusterfailover.UntargetedTransferRefusal(1, 1,
		clusterfailover.ClassifyRefusal("FailedPrecondition", notReady), notReady)
	for _, want := range []string{"the peer's redundancy group 1 not ready", "reasons=[sync]", "node 1",
		"no local resign", "Next: on node 1", "in-service-upgrade", "RG0", "safe only once node 1 shows Takeover ready"} {
		if !strings.Contains(got, want) {
			t.Errorf("readiness refusal %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "local redundancy group") || strings.Contains(got, "regardless") {
		t.Errorf("readiness refusal %q still says \"local redundancy group\" or advertises an unconditional drain", got)
	}
	auth := clusterfailover.UntargetedTransferRefusal(1, 1,
		clusterfailover.ClassifyRefusal("Unauthenticated", "fabric RPC authentication failed: invalid auth token"),
		"fabric RPC authentication failed: invalid auth token")
	for _, want := range []string{"chronyc tracking", "routing-instance mgmt", "#18585"} {
		if !strings.Contains(auth, want) {
			t.Errorf("auth refusal %q lacks %q", auth, want)
		}
	}
	if strings.Contains(auth, "in-service-upgrade") || strings.Contains(auth, "Takeover ready") {
		t.Errorf("auth refusal %q points at readiness or the drain", auth)
	}
	tr := clusterfailover.UntargetedTransferRefusal(1, 1,
		clusterfailover.ClassifyRefusal("Unavailable", "transport is closing"), "transport is closing")
	if !strings.Contains(tr, "fabric path to node 1") || strings.Contains(tr, "in-service-upgrade") {
		t.Errorf("transport refusal %q", tr)
	}
	busy := "failover already in progress for redundancy group 1, please wait"
	ip := clusterfailover.UntargetedTransferRefusal(1, 1, clusterfailover.ClassifyRefusal("Unavailable", busy), busy)
	if !strings.Contains(ip, "already running on node 1.") || !strings.Contains(ip, "Wait for it to finish") ||
		strings.Contains(ip, "this node") || strings.Contains(ip, "fabric path") || strings.Contains(ip, "in-service-upgrade") {
		t.Errorf("in-progress refusal %q must name node 1 and say wait, not check the fabric or drain", ip)
	}
	// #19033: when the peer relayed back THIS node's own reservation refusal
	// (SessionSync failoverAckError), name this node (1 - targetNode), not the peer.
	for _, relayed := range []string{
		"peer failed failover request for redundancy group 1: failover already in progress for redundancy group 1, please wait",
		"peer rejected failover request for redundancy group 1: failover already in progress for redundancy group 1, please wait",
		"peer failed failover commit for redundancy group 1: failover already in progress for redundancy group 1, please wait",
		"failover request for redundancy group 1 aborted: failover already in progress for redundancy group 1, please wait",
		"failover commit for redundancy group 1 aborted: failover already in progress for redundancy group 1, please wait",
	} {
		ipLocal := clusterfailover.UntargetedTransferRefusal(1, 1, clusterfailover.ClassifyRefusal("FailedPrecondition", relayed), relayed)
		if !strings.Contains(ipLocal, "already running on node 0 (this node).") || strings.Contains(ipLocal, "already running on node 1") {
			t.Errorf("relayed in-progress refusal %q must name node 0 (this node), not node 1", ipLocal)
		}
		// Reverse node IDs: local=node 1, target=node 0.
		ipLocalNode1 := clusterfailover.UntargetedTransferRefusal(1, 0, clusterfailover.ClassifyRefusal("FailedPrecondition", relayed), relayed)
		if !strings.Contains(ipLocalNode1, "already running on node 1 (this node).") || strings.Contains(ipLocalNode1, "already running on node 0") {
			t.Errorf("relayed in-progress refusal %q must name node 1 (this node), not node 0", ipLocalNode1)
		}
	}
	lost := "redundancy group 1 lost takeover readiness before transfer commit ready=false ready_since=<zero> reasons=[x]"
	lr := clusterfailover.UntargetedTransferRefusal(1, 1, clusterfailover.ClassifyRefusal("FailedPrecondition", lost), lost)
	if !strings.Contains(lr, "Takeover ready") || strings.Contains(lr, "fabric path") {
		t.Errorf("lost-readiness refusal %q must give the readiness step", lr)
	}
}

// ClassifyRefusal keys on the gRPC code first, then the readiness texts.
func TestClassifyRefusal18559(t *testing.T) {
	for _, tc := range []struct {
		code, msg string
		want      clusterfailover.RefusalClass
	}{
		{"Unauthenticated", "anything", clusterfailover.RefusalAuth},
		{"PermissionDenied", "anything", clusterfailover.RefusalAuth},
		{"Unavailable", "peer fabric address x rejected the liveness probe: fabric RPC authentication failed", clusterfailover.RefusalAuth},
		{"FailedPrecondition", "local redundancy group 2 not ready for explicit failover ready=false", clusterfailover.RefusalReadiness},
		{"FailedPrecondition", "local redundancy group 2 not transfer-ready for explicit failover reasons=[x]", clusterfailover.RefusalReadiness},
		{"FailedPrecondition", "redundancy group 1 lost takeover readiness before transfer commit ready=false ready_since=<zero> reasons=[x]", clusterfailover.RefusalReadiness},
		{"Unavailable", "failover already in progress for redundancy group 1, please wait", clusterfailover.RefusalInProgress},
		{"FailedPrecondition", "failover commit for redundancy group 1 failed", clusterfailover.RefusalTransport},
		{"Unavailable", "transport is closing", clusterfailover.RefusalTransport},
	} {
		if got := clusterfailover.ClassifyRefusal(tc.code, tc.msg); got != tc.want {
			t.Errorf("ClassifyRefusal(%q, %q) = %v, want %v", tc.code, tc.msg, got, tc.want)
		}
	}
}

// A superseded transfer is reported with the peer's reply and no resign.
func TestUntargetedSupersededMessage18559(t *testing.T) {
	got := clusterfailover.UntargetedSupersededMessage(1, 1, "Manual failover completed for redundancy group 1 (transfer committed)")
	for _, want := range []string{"ownership of redundancy group 1 changed during the request",
		"a newer move or an automatic election", "primary again at a newer ownership epoch",
		"did not move", "no local resign", "node 1 had replied"} {
		if !strings.Contains(got, want) {
			t.Errorf("superseded text %q lacks %q", got, want)
		}
	}
	// The cause is unknowable here: it must not be pinned on an operator.
	if strings.Contains(got, "operator") || strings.Contains(got, "newer move completed") {
		t.Errorf("superseded text %q asserts a cause the code cannot know", got)
	}
	// The ownership change leads; the quoted peer reply comes after it.
	if strings.Index(got, "changed during the request") > strings.Index(got, "(transfer committed)") {
		t.Errorf("superseded text %q quotes the peer's reply before saying ownership changed", got)
	}
}

func TestUntargetedNoLongerPrimaryMessage18559(t *testing.T) {
	got := clusterfailover.UntargetedNoLongerPrimaryMessage(1, "secondary", 1)
	for _, want := range []string{"Redundancy group 1 is no longer primary on this node (now secondary)",
		"node 1 reports it primary", "Nothing to resign"} {
		if !strings.Contains(got, want) {
			t.Errorf("no-longer-primary text %q lacks %q", got, want)
		}
	}
	if got := clusterfailover.UntargetedNoLongerPrimaryMessage(2, "secondary", -1); !strings.Contains(got, "no node reports it primary yet") ||
		!strings.Contains(got, "Check `show chassis cluster status` before retrying") {
		t.Errorf("no-owner text %q must say no owner yet and advise checking status", got)
	}
}

// The soak (test/incus/rg_move_soak.py) recognises the local-resign notes by
// their exact text; a wording change on either side must fail here, not drift
// into a dual-active or fallback reply scored as "other".
func TestSoakReplyNotesMatchGo18559(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "test", "incus", "rg_move_soak.py"))
	if err != nil {
		t.Fatalf("read the soak: %v", err)
	}
	for _, note := range []string{clusterfailover.ResignNoteUnreachable, clusterfailover.ResignNoteDualActive} {
		if !strings.Contains(string(src), note) {
			t.Errorf("rg_move_soak.py's fallback pattern does not carry the Go note %q", note)
		}
	}
	if got := clusterfailover.LocalResignMessage(7, clusterfailover.ResignNoteDualActive); !strings.HasPrefix(got, "Manual failover triggered for redundancy group 7 (") {
		t.Errorf("LocalResignMessage %q no longer has the prefix the soak and H1 key on", got)
	}
	// The OK "no longer primary" reply is a fallback too (the transfer did
	// not run): the soak classes it CLI_FALLBACK and H1 counts it in
	// planned_reply_fallback. Both key on these fixed fragments of the Go
	// text, so a reword on either side fails here.
	got := clusterfailover.UntargetedNoLongerPrimaryMessage(7, "secondary", 1)
	if !strings.HasPrefix(got, "Redundancy group 7 is no longer primary on this node (now secondary); ") ||
		!strings.Contains(got, "Nothing to resign") {
		t.Errorf("UntargetedNoLongerPrimaryMessage %q no longer has the fragments the soak and H1 key on", got)
	}
	for _, frag := range []string{"is no longer primary on this node", "Nothing to resign"} {
		if !strings.Contains(string(src), frag) {
			t.Errorf("rg_move_soak.py's fallback pattern does not carry %q", frag)
		}
	}
	h1, err := os.ReadFile(filepath.Join("..", "..", "test", "incus", "test-failover.sh"))
	if err != nil {
		t.Fatalf("read H1: %v", err)
	}
	if !strings.Contains(string(h1), `*"Redundancy group $rg is no longer primary on this node"*`) {
		t.Error("test-failover.sh's ha_planned_reply_note does not count the no-longer-primary reply as a fallback")
	}
}

func TestDualActiveCoordTargetAndReply19029(t *testing.T) {
	if kind, tok, err := clusterfailover.ParseDualActiveTarget(""); err != nil || kind != clusterfailover.DualActiveCoordNone || tok != 0 {
		t.Fatalf("empty target = (%v, %d, %v), want (None, 0, nil)", kind, tok, err)
	}
	if kind, tok, err := clusterfailover.ParseDualActiveTarget(clusterfailover.DualActivePinTarget); err != nil || kind != clusterfailover.DualActiveCoordPin || tok != 0 {
		t.Fatalf("pin target = (%v, %d, %v), want (Pin, 0, nil)", kind, tok, err)
	}
	if kind, tok, err := clusterfailover.ParseDualActiveTarget(clusterfailover.DualActiveConfirmTarget(42)); err != nil || kind != clusterfailover.DualActiveCoordConfirm || tok != 42 {
		t.Fatalf("confirm target = (%v, %d, %v), want (Confirm, 42, nil)", kind, tok, err)
	}
	if kind, tok, err := clusterfailover.ParseDualActiveTarget(clusterfailover.DualActiveReleaseTarget(99)); err != nil || kind != clusterfailover.DualActiveCoordRelease || tok != 99 {
		t.Fatalf("release target = (%v, %d, %v), want (Release, 99, nil)", kind, tok, err)
	}
	for _, bad := range []string{
		"bogus",
		"dual-active-pin:1",
		"dual-active-confirm:",
		"dual-active-confirm:0",
		"dual-active-confirm:-1",
		"dual-active-confirm:+1",
		"dual-active-confirm:abc",
		"dual-active-release:0",
		"dual-active-release: 5",
	} {
		if _, _, err := clusterfailover.ParseDualActiveTarget(bad); err == nil {
			t.Errorf("ParseDualActiveTarget(%q) unexpectedly succeeded", bad)
		}
	}

	pinned := clusterfailover.DualActivePinnedReply(1, 1, 77)
	if tok, ok := clusterfailover.ParseDualActivePinnedReply(pinned, 1, 1); !ok || tok != 77 {
		t.Fatalf("ParseDualActivePinnedReply(%q) = (%d, %v), want (77, true)", pinned, tok, ok)
	}
	// Bare legacy reply, wrong RG, wrong node, or zero token must NEVER parse as pinned.
	for _, msg := range []string{
		"Redundancy group 1 is already primary on node 1",
		"Redundancy group 1 is already primary on node 1 (dual-active hold pinned: 0)",
		clusterfailover.DualActivePinnedReply(2, 1, 77),
		clusterfailover.DualActivePinnedReply(1, 0, 77),
		"",
	} {
		if tok, ok := clusterfailover.ParseDualActivePinnedReply(msg, 1, 1); ok || tok != 0 {
			t.Errorf("ParseDualActivePinnedReply(%q, 1, 1) = (%d, %v), want (0, false)", msg, tok, ok)
		}
	}

	confirmed := clusterfailover.DualActiveConfirmedReply(1, 1, 77)
	if !clusterfailover.ParseDualActiveConfirmedReply(confirmed, 1, 1, 77) {
		t.Fatalf("ParseDualActiveConfirmedReply(%q) = false, want true", confirmed)
	}
	if clusterfailover.ParseDualActiveConfirmedReply(confirmed, 1, 1, 78) ||
		clusterfailover.ParseDualActiveConfirmedReply(confirmed, 2, 1, 77) ||
		clusterfailover.ParseDualActiveConfirmedReply(confirmed, 1, 0, 77) ||
		clusterfailover.ParseDualActiveConfirmedReply("Redundancy group 1 is already primary on node 1", 1, 1, 77) ||
		clusterfailover.ParseDualActiveConfirmedReply(confirmed, 1, 1, 0) {
		t.Fatal("ParseDualActiveConfirmedReply accepted a mismatched or bare reply")
	}

	unconf := clusterfailover.UntargetedDualActiveUnconfirmedMessage(1, 1, "Redundancy group 1 is already primary on node 1")
	for _, want := range []string{"redundancy group 1", "node 1", "no local resign", "already primary on node 1", "#19029"} {
		if !strings.Contains(unconf, want) {
			t.Errorf("unconfirmed message %q lacks %q", unconf, want)
		}
	}
	confFail := clusterfailover.UntargetedDualActiveConfirmFailedMessage(1, 1, "peer lost primaryship")
	for _, want := range []string{"redundancy group 1", "node 1", "peer lost primaryship", "no local resign", "#19029"} {
		if !strings.Contains(confFail, want) {
			t.Errorf("confirm-failed message %q lacks %q", confFail, want)
		}
	}
}

// #19490: node-wide election hold refusals (kernel-upgrade hold and #16016
// unkeyed-authority / recovery holds) must classify as RefusalElectionHold —
// never falling through to RefusalTransport ("check the fabric path") or
// RefusalReadiness ("in-service-upgrade is safe once Takeover ready: yes").
// Relayed-from-local #16016 refusals (#19033) must attribute the hold to this
// node rather than blaming the healthy peer, and ordinary manual/secondary/
// dual-active holds or transport/auth/in-progress errors must not collide.
func TestClassifyAndRenderElectionHoldRefusal19490(t *testing.T) {
	peerCases := []struct {
		name string
		code string
		msg  string
	}{
		{
			name: "kernel-upgrade candidate hold",
			code: "FailedPrecondition",
			msg:  "node 1 has kernel-upgrade election hold active (kernel-candidate promotion gate (held until the promotion marker confirms the running kernel)) — cannot take over redundancy group",
		},
		{
			name: "kernel-upgrade unreadable journal hold",
			code: "FailedPrecondition",
			msg:  "node 1 has kernel-upgrade election hold active (kernel-upgrade journal unreadable — held fail-closed (#5682) until the state can be re-read; whether a candidate is armed is UNKNOWN, so this hold may not clear on its own) — cannot take over redundancy group",
		},
		{
			name: "kernel-upgrade hold without detail",
			code: "FailedPrecondition",
			msg:  "node 1 has kernel-upgrade election hold active — cannot take over redundancy group",
		},
		{
			name: "16016 unkeyed authority expired hold",
			code: "FailedPrecondition",
			msg:  "node 1 has election hold active: unkeyed authority grace expired (#16016); key the cluster — cannot take over redundancy group",
		},
		{
			name: "16016 recovery hold",
			code: "FailedPrecondition",
			msg:  "node 1 has election hold active: unkeyed-authority recovery hold (#16016; takeover suppressed until a fresh authenticated peer heartbeat) — cannot take over redundancy group",
		},
		// Standalone per-arm cases (without "election hold active" shadowing them).
		{
			name: "standalone kernel-upgrade promotion hold arm",
			code: "FailedPrecondition",
			msg:  "local node is held by kernel-upgrade promotion hold",
		},
		{
			name: "standalone unkeyed authority grace expired arm",
			code: "FailedPrecondition",
			msg:  "unkeyed authority grace expired (#16016); key the cluster",
		},
		{
			name: "standalone unkeyed-authority recovery hold arm",
			code: "FailedPrecondition",
			msg:  "unkeyed-authority recovery hold (#16016; takeover suppressed until a fresh authenticated peer heartbeat)",
		},
	}

	for _, tc := range peerCases {
		t.Run("peer/"+tc.name, func(t *testing.T) {
			gotClass := clusterfailover.ClassifyRefusal(tc.code, tc.msg)
			if gotClass != clusterfailover.RefusalElectionHold {
				t.Fatalf("ClassifyRefusal(%q, %q) = %v, want RefusalElectionHold (%v)",
					tc.code, tc.msg, gotClass, clusterfailover.RefusalElectionHold)
			}
			rendered := clusterfailover.UntargetedTransferRefusal(1, 1, gotClass, tc.msg)
			for _, want := range []string{
				tc.msg,
				"no local resign",
				"node 1 has a node-wide election hold active",
				"show chassis cluster status",
				"show system kernel-upgrade",
				"do not drain this node while node 1 is held",
			} {
				if !strings.Contains(rendered, want) {
					t.Errorf("rendered refusal %q lacks %q", rendered, want)
				}
			}
			for _, forbid := range []string{"fabric path", "fab0 reachability", "in-service-upgrade", "Takeover ready"} {
				if strings.Contains(rendered, forbid) {
					t.Errorf("rendered election-hold refusal %q must not contain %q", rendered, forbid)
				}
			}
		})
	}

	// #19033/#19490: when the peer relayed back THIS node's own #16016
	// unkeyed-authority refusal from ManualFailoverForRemoteTransfer, attribute
	// the hold to this node rather than blaming healthy peer targetNode.
	relayedCases := []struct {
		name       string
		targetNode int
		wantHolder string
		forbidNext string
		msg        string
	}{
		{
			name:       "local node 0 relayed by node 1 (rejected)",
			targetNode: 1,
			wantHolder: "node 0 (this node)",
			forbidNext: "node 1 has a node-wide election hold",
			msg:        "peer rejected failover request for redundancy group 1: unkeyed authority grace expired (#16016); key the cluster",
		},
		{
			name:       "local node 1 relayed by node 0 (failed)",
			targetNode: 0,
			wantHolder: "node 1 (this node)",
			forbidNext: "node 0 has a node-wide election hold",
			msg:        "peer failed failover request for redundancy group 1: unkeyed authority grace expired (#16016); key the cluster",
		},
		{
			name:       "unsupported target node falls back to this node",
			targetNode: 99,
			wantHolder: "this node",
			forbidNext: "node 99 has a node-wide election hold",
			msg:        "failover request for redundancy group 1 aborted: unkeyed authority grace expired (#16016); key the cluster",
		},
	}
	for _, tc := range relayedCases {
		t.Run("relayed-local/"+tc.name, func(t *testing.T) {
			gotClass := clusterfailover.ClassifyRefusal("FailedPrecondition", tc.msg)
			if gotClass != clusterfailover.RefusalElectionHold {
				t.Fatalf("ClassifyRefusal = %v, want RefusalElectionHold", gotClass)
			}
			rendered := clusterfailover.UntargetedTransferRefusal(1, tc.targetNode, gotClass, tc.msg)
			nextIdx := strings.Index(rendered, "Next: ")
			if nextIdx < 0 {
				t.Fatalf("rendered refusal %q missing Next: clause", rendered)
			}
			next := rendered[nextIdx:]
			for _, want := range []string{tc.wantHolder, "refused to hand off redundancy group 1", "show chassis cluster status", "control-link key"} {
				if !strings.Contains(next, want) {
					t.Errorf("Next clause %q lacks %q", next, want)
				}
			}
			if strings.Contains(next, tc.forbidNext) || strings.Contains(next, "fabric path") || strings.Contains(next, "in-service-upgrade") {
				t.Errorf("relayed-local Next clause %q misattributed hold or gave wrong advice", next)
			}
		})
	}

	// Negative collision and precedence cases.
	for _, tc := range []struct {
		name string
		code string
		msg  string
		want clusterfailover.RefusalClass
	}{
		{
			name: "ordinary manual failover hold stays transport",
			code: "FailedPrecondition",
			msg:  "redundancy group 1 is held by manual failover",
			want: clusterfailover.RefusalTransport,
		},
		{
			name: "secondary-hold state mention stays transport",
			code: "FailedPrecondition",
			msg:  "peer is in secondary-hold for redundancy group 1",
			want: clusterfailover.RefusalTransport,
		},
		{
			name: "dual-active primaryship hold stays transport",
			code: "FailedPrecondition",
			msg:  "redundancy group is holding primaryship for a peer-coordinated dual-active handoff (redundancy group 1)",
			want: clusterfailover.RefusalTransport,
		},
		{
			name: "plain transport failure stays transport",
			code: "Unavailable",
			msg:  "transport is closing",
			want: clusterfailover.RefusalTransport,
		},
		{
			name: "auth code takes precedence over hold text",
			code: "Unauthenticated",
			msg:  "node 1 has kernel-upgrade election hold active",
			want: clusterfailover.RefusalAuth,
		},
		{
			name: "in-progress takes precedence over hold text",
			code: "FailedPrecondition",
			msg:  "failover already in progress for redundancy group 1, please wait (kernel-upgrade election hold active)",
			want: clusterfailover.RefusalInProgress,
		},
	} {
		t.Run("negative-or-precedence/"+tc.name, func(t *testing.T) {
			if got := clusterfailover.ClassifyRefusal(tc.code, tc.msg); got != tc.want {
				t.Fatalf("ClassifyRefusal(%q, %q) = %v, want %v", tc.code, tc.msg, got, tc.want)
			}
		})
	}
}
