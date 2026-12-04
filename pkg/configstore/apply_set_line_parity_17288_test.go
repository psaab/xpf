package configstore

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// Permanent parity guard for #17288 (R4-Q56-05): config.ApplySetLine is the
// single canonical operator flat-set channel shared by pkg/configstore
// (applyEditLine / LoadSet / LoadMerge) and the pkg/config test kit
// (parseSetCommands). Every row below — all 15 probe lines from #17288 plus
// the #6668, #6673, and #12516 fixtures — must produce identical accept/refuse
// verdicts, identical FormatSet(), and identical AST provenance across
// config.ApplySetLine, applyEditLine, Store.LoadSet, and Store.SetFromInputAs.

type nodeSnapshot17288 struct {
	Keys            []string
	IsLeaf          bool
	Inactive        bool
	Annotation      string
	KeysQuoted      []bool
	KeysBracketed   []bool
	BracketedClosed bool
	Children        []nodeSnapshot17288
}

func snapshotTree17288(tree *config.ConfigTree) []nodeSnapshot17288 {
	if tree == nil {
		return nil
	}
	return snapshotNodes17288(tree.Children)
}

func snapshotNodes17288(nodes []*config.Node) []nodeSnapshot17288 {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]nodeSnapshot17288, len(nodes))
	for i, n := range nodes {
		out[i] = nodeSnapshot17288{
			Keys:            append([]string(nil), n.Keys...),
			IsLeaf:          n.IsLeaf,
			Inactive:        n.Inactive,
			Annotation:      n.Annotation,
			KeysQuoted:      append([]bool(nil), n.KeysQuoted...),
			KeysBracketed:   append([]bool(nil), n.KeysBracketed...),
			BracketedClosed: n.BracketedClosed,
			Children:        snapshotNodes17288(n.Children),
		}
	}
	return out
}

type parityRow17288 struct {
	name       string
	line       string
	wantErr    string // non-empty when the operator channel must refuse
	nilDiverge string // "", "tree", or "verdict" for falsifiable control
}

var parityRows17288 = []parityRow17288{
	// --- 15 probe lines from #17288 (R4-Q56-05) ---
	// 5 TREE-DIFFERS (bracket container widening / quote provenance):
	{
		name:       "probe01-bracket-container-description",
		line:       `set interfaces [ ge-0/0/0 ge-0/0/1 ] description x`,
		nilDiverge: "tree",
	},
	{
		name:       "probe02-bracket-container-unit-address",
		line:       `set interfaces [ ge-0/0/0 ge-0/0/1 ] unit 0 family inet address 10.0.0.1/24`,
		nilDiverge: "tree",
	},
	{
		name:       "probe03-quoted-from-community-add",
		line:       `set policy-options policy-statement P term T then community add "from" protocol bgp`,
		nilDiverge: "tree",
	},
	{
		name:       "probe04-quoted-hostname-from",
		line:       `set system host-name "from"`,
		nilDiverge: "tree",
	},
	{
		name:       "probe05-quoted-snmp-community",
		line:       `set snmp community "public" authorization read-only`,
		nilDiverge: "tree",
	},
	// 1 VERDICT-DIFFERS (#12516 refusal):
	{
		name:       "probe06-bracketed-from-refused-12516",
		line:       `set policy-options policy-statement P term T then accept [ from ] protocol bgp`,
		wantErr:    "#12516",
		nilDiverge: "verdict",
	},
	// 9 SAME (multi-value leaves, unbracketed then/from, quoted brackets, commands):
	{
		name: "probe07-zone-interfaces-bracket",
		line: `set security zones security-zone trust interfaces [ ge-0/0/0.0 ge-0/0/1.0 ]`,
	},
	{
		name: "probe08-event-policy-events-bracket",
		line: `set event-options policy p1 events [ ping_test_failed ping_test_completed ]`,
	},
	{
		name: "probe09-policy-source-address-bracket",
		line: `set security policies from-zone trust to-zone untrust policy p1 match source-address [ a1 a2 ]`,
	},
	{
		name: "probe10-policy-application-bracket-http",
		line: `set security policies from-zone trust to-zone untrust policy p1 match application [ junos-http junos-https ]`,
	},
	{
		name: "probe11-policy-application-bracket-ssh",
		line: `set security policies from-zone trust to-zone untrust policy p2 match application [ junos-ssh junos-dns-udp ]`,
	},
	{
		name: "probe12-unbracketed-then-from",
		line: `set policy-options policy-statement P term T then accept from protocol bgp`,
	},
	{
		name: "probe13-quoted-message-with-brackets",
		line: `set system login message "hello [ world ]"`,
	},
	{
		name: "probe14-system-commit-commands-bracket",
		line: `set system commit commands [ "set a b" "delete c" ]`,
	},
	{
		name: "probe15-execute-commands-bracket",
		line: `set event-options policy p1 then execute-commands commands [ "show version" "show chassis hardware" ]`,
	},

	// --- #6668, #6673, and #12516 fixtures ---
	{
		name:       "fixture-6668-zone-bracketed-container",
		line:       `set security zones security-zone trust interfaces [ ge-0/0/0 ge-0/0/1 ] host-inbound-traffic system-services ssh`,
		nilDiverge: "tree",
	},
	{
		name:       "fixture-6673-change-config-quoted-first-word",
		line:       `set event-options policy p then change-configuration commands [ "set" "system host-name pwned" ]`,
		nilDiverge: "tree",
	},
	{
		name:       "fixture-6673-attributes-match-bracket-quoted",
		line:       `set event-options policy p attributes-match [ "e.a matches X" "e.b matches Y" ]`,
		nilDiverge: "tree",
	},
	{
		name:       "fixture-12516-bracketed-from-clause-refused",
		line:       `set policy-options policy-statement P term T then accept [ from protocol static ]`,
		wantErr:    "#12516",
		nilDiverge: "verdict",
	},
	{
		name:       "fixture-12516-quoted-from-operand-refused",
		line:       `set policy-options policy-statement P term T then metric "from" accept`,
		wantErr:    "#12516",
		nilDiverge: "verdict",
	},
	{
		name:       "fixture-12516-bracketed-community-from-refused",
		line:       `set policy-options policy-statement P term T then community delete [ C1 from ] accept`,
		wantErr:    "#12516",
		nilDiverge: "verdict",
	},
	{
		name:       "fixture-12516-then-first-closed-bracket-provenance",
		line:       `set policy-options policy-statement P term T then metric 10 accept "from" protocol [ static bgp ]`,
		nilDiverge: "tree",
	},
	{
		name:       "fixture-12516-then-first-unclosed-bracket-provenance",
		line:       `set policy-options policy-statement P term T then metric 10 accept "from" protocol [ static bgp`,
		nilDiverge: "tree",
	},
	{
		name:       "fixture-12516-bracket-widened-policy-name",
		line:       `set policy-options policy-statement [ P1 P2 ] term T then accept from protocol static`,
		nilDiverge: "tree",
	},
}

func TestApplySetLineMatchesStoreReplayParity17288(t *testing.T) {
	for _, tc := range parityRows17288 {
		t.Run(tc.name, func(t *testing.T) {
			// Channel 1: exported config.ApplySetLine (used by pkg/config test kit).
			applyTree := &config.ConfigTree{}
			applyErr := config.ApplySetLine(applyTree, tc.line)

			// Channel 2: configstore internal applyEditLine.
			editTree := &config.ConfigTree{}
			editErr := applyEditLine(editTree, tc.line)

			// Channel 3: Store.LoadSet (flat load replay).
			loadStore := newTestStore(t)
			if err := loadStore.EnterConfigure(); err != nil {
				t.Fatalf("LoadSet EnterConfigure: %v", err)
			}
			_, loadErr := loadStore.LoadSet(tc.line + "\n")

			// Channel 4: Store.SetFromInputAs (interactive CLI/gRPC/REST set).
			setStore := newTestStore(t)
			if err := setStore.EnterConfigure(); err != nil {
				t.Fatalf("SetFromInputAs EnterConfigure: %v", err)
			}
			setErr := setStore.SetFromInputAs("", strings.TrimPrefix(tc.line, "set "))

			// Every channel must agree on accept vs refuse.
			wantRefuse := tc.wantErr != ""
			for _, got := range []struct {
				ch  string
				err error
			}{
				{"ApplySetLine", applyErr},
				{"applyEditLine", editErr},
				{"Store.LoadSet", loadErr},
				{"Store.SetFromInputAs", setErr},
			} {
				if (got.err != nil) != wantRefuse {
					t.Fatalf("%s verdict mismatch for %q: err=%v, wantRefuse=%v",
						got.ch, tc.line, got.err, wantRefuse)
				}
			}

			if wantRefuse {
				if !strings.Contains(applyErr.Error(), tc.wantErr) {
					t.Fatalf("ApplySetLine err = %q, want substring %q", applyErr.Error(), tc.wantErr)
				}
				if applyErr.Error() != editErr.Error() {
					t.Fatalf("ApplySetLine err != applyEditLine err:\n  ApplySetLine:  %q\n  applyEditLine: %q",
						applyErr.Error(), editErr.Error())
				}
				if applyErr.Error() != setErr.Error() {
					t.Fatalf("ApplySetLine err != SetFromInputAs err:\n  ApplySetLine:   %q\n  SetFromInputAs: %q",
						applyErr.Error(), setErr.Error())
				}
				return
			}

			// Channel 1 vs Channel 2: ApplySetLine and applyEditLine must agree
			// identically on the raw AST (no store-layer auth stamps).
			wantSet := applyTree.FormatSet()
			wantHier := applyTree.Format()
			wantSnap := snapshotTree17288(applyTree)
			if got := editTree.FormatSet(); got != wantSet {
				t.Fatalf("FormatSet mismatch between ApplySetLine and applyEditLine for %q:\nApplySetLine:\n%s\napplyEditLine:\n%s",
					tc.line, wantSet, got)
			}
			if got := editTree.Format(); got != wantHier {
				t.Fatalf("Format mismatch between ApplySetLine and applyEditLine for %q:\nApplySetLine:\n%s\napplyEditLine:\n%s",
					tc.line, wantHier, got)
			}
			if got := snapshotTree17288(editTree); !reflect.DeepEqual(got, wantSnap) {
				t.Fatalf("AST/provenance mismatch between ApplySetLine and applyEditLine for %q:\nApplySetLine: %#v\napplyEditLine: %#v",
					tc.line, wantSnap, got)
			}

			// Channel 1 (with the #9984 store-layer plant-class stamp that
			// Store.LoadSet and Store.SetFromInputAs apply on event-options
			// change-configuration edits; a no-op for all other rows) vs
			// Channels 3 & 4 (Store.LoadSet and Store.SetFromInputAs).
			storeExpected := applyTree.Clone()
			config.StampChangedEventPlantClasses(&config.ConfigTree{}, storeExpected, "")
			wantStoreSet := storeExpected.FormatSet()
			wantStoreHier := storeExpected.Format()
			wantStoreSnap := snapshotTree17288(storeExpected)

			for _, ch := range []struct {
				name string
				tree *config.ConfigTree
			}{
				{"Store.LoadSet", loadStore.candidate},
				{"Store.SetFromInputAs", setStore.candidate},
			} {
				if got := ch.tree.FormatSet(); got != wantStoreSet {
					t.Fatalf("FormatSet mismatch between ApplySetLine and %s for %q:\nApplySetLine:\n%s\n%s:\n%s",
						ch.name, tc.line, wantStoreSet, ch.name, got)
				}
				if got := ch.tree.Format(); got != wantStoreHier {
					t.Fatalf("Format mismatch between ApplySetLine and %s for %q:\nApplySetLine:\n%s\n%s:\n%s",
						ch.name, tc.line, wantStoreHier, ch.name, got)
				}
				if got := snapshotTree17288(ch.tree); !reflect.DeepEqual(got, wantStoreSnap) {
					t.Fatalf("AST/provenance mismatch between ApplySetLine and %s for %q:\nApplySetLine: %#v\n%s: %#v",
						ch.name, tc.line, wantStoreSnap, ch.name, got)
				}
			}
		})
	}
}

// TestApplySetLineDivergesFromLegacyNilMask17288 is the falsifiable control for
// TestApplySetLineMatchesStoreReplayParity17288: it runs the pre-#17288 legacy
// nil-mask channel (ParseSetCommand + SetPath) on every row marked nilDiverge
// and asserts that nil-mask actually diverges on verdict or AST/provenance.
// If ApplySetLine were ever downgraded back to nil-mask, this control goes red.
func TestApplySetLineDivergesFromLegacyNilMask17288(t *testing.T) {
	checked := 0
	for _, tc := range parityRows17288 {
		if tc.nilDiverge == "" {
			continue
		}
		checked++
		t.Run(tc.name, func(t *testing.T) {
			opTree := &config.ConfigTree{}
			opErr := config.ApplySetLine(opTree, tc.line)

			nilTree := &config.ConfigTree{}
			path, perr := config.ParseSetCommand(tc.line)
			var nilErr error
			if perr != nil {
				nilErr = perr
			} else {
				nilErr = nilTree.SetPath(path)
			}

			switch tc.nilDiverge {
			case "verdict":
				if opErr == nil {
					t.Fatalf("ApplySetLine unexpectedly accepted %q", tc.line)
				}
				if nilErr != nil {
					t.Fatalf("expected legacy nil-mask to accept %q (verdict divergence control), got err: %v", tc.line, nilErr)
				}
			case "tree":
				if opErr != nil || nilErr != nil {
					t.Fatalf("unexpected error for %q: opErr=%v nilErr=%v", tc.line, opErr, nilErr)
				}
				if reflect.DeepEqual(snapshotTree17288(opTree), snapshotTree17288(nilTree)) {
					t.Fatalf("expected legacy nil-mask tree/provenance to diverge from ApplySetLine on %q, but snapshots matched", tc.line)
				}
			default:
				t.Fatalf("unknown nilDiverge mode %q", tc.nilDiverge)
			}
		})
	}
	if checked < 10 {
		t.Fatalf("expected at least 10 nil-mask divergence control rows, got %d", checked)
	}
}

// TestApplySetLineVerbsAndEdgeCases17288 pins non-`set` verbs (delete,
// deactivate, activate, annotate) and edge cases (nil tree, bare path, empty
// line, comment) so ApplySetLine stays byte-for-byte faithful to configstore
// replay across every verb.
func TestApplySetLineVerbsAndEdgeCases17288(t *testing.T) {
	t.Run("nil-tree", func(t *testing.T) {
		if err := config.ApplySetLine(nil, "set system host-name fw"); err == nil {
			t.Fatal("ApplySetLine(nil, ...) = nil, want error")
		}
	})

	t.Run("all-verbs-parity-with-LoadSet", func(t *testing.T) {
		lines := []string{
			`set system host-name fw1`,
			`set interfaces [ ge-0/0/0 ge-0/0/1 ] description uplink`,
			`annotate system host-name "primary; edge"`,
			`deactivate interfaces [ ge-0/0/0 ge-0/0/1 ] description uplink`,
			`activate interfaces [ ge-0/0/0 ge-0/0/1 ] description uplink`,
			`delete interfaces [ ge-0/0/0 ge-0/0/1 ] description uplink`,
		}
		applyTree := &config.ConfigTree{}
		for _, line := range lines {
			if err := config.ApplySetLine(applyTree, line); err != nil {
				t.Fatalf("ApplySetLine(%q): %v", line, err)
			}
		}

		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if _, err := s.LoadSet(strings.Join(lines, "\n") + "\n"); err != nil {
			t.Fatalf("LoadSet: %v", err)
		}

		if got, want := applyTree.FormatSet(), s.candidate.FormatSet(); got != want {
			t.Fatalf("FormatSet mismatch:\nApplySetLine:\n%s\nLoadSet:\n%s", got, want)
		}
		if got, want := snapshotTree17288(applyTree), snapshotTree17288(s.candidate); !reflect.DeepEqual(got, want) {
			t.Fatalf("AST snapshot mismatch:\nApplySetLine: %#v\nLoadSet: %#v", got, want)
		}
	})

	t.Run("annotate-errors-and-trailing-semicolon", func(t *testing.T) {
		tree := &config.ConfigTree{}
		if err := config.ApplySetLine(tree, `set system host-name fw1`); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if err := config.ApplySetLine(tree, `annotate system host-name "ok; note";`); err != nil {
			t.Fatalf("annotate with trailing semicolon: %v", err)
		}
		for _, bad := range []string{
			`annotate`,
			`annotate system host-name "a"; delete system host-name`,
			`annotate system host-name "bad */ comment"`,
		} {
			errApply := config.ApplySetLine(tree, bad)
			errEdit := applyEditLine(tree, bad)
			if errApply == nil || errEdit == nil {
				t.Fatalf("expected refusal for %q: ApplySetLine=%v applyEditLine=%v", bad, errApply, errEdit)
			}
			if errApply.Error() != errEdit.Error() {
				t.Fatalf("error mismatch for %q: ApplySetLine=%q applyEditLine=%q", bad, errApply.Error(), errEdit.Error())
			}
		}
	})

	t.Run("bare-path-empty-and-comment", func(t *testing.T) {
		tree := &config.ConfigTree{}
		if err := config.ApplySetLine(tree, `system host-name bare-fw`); err != nil {
			t.Fatalf("bare path failed: %v", err)
		}
		if got := tree.FormatSet(); got != "set system host-name bare-fw\n" {
			t.Fatalf("bare path FormatSet = %q", got)
		}
		for _, line := range []string{"", "   ", "# comment"} {
			errApply := config.ApplySetLine(tree, line)
			errEdit := applyEditLine(tree, line)
			if errApply == nil || errEdit == nil {
				t.Fatalf("expected error for %q: ApplySetLine=%v applyEditLine=%v", line, errApply, errEdit)
			}
			if errApply.Error() != errEdit.Error() {
				t.Fatalf("error mismatch for %q: ApplySetLine=%q applyEditLine=%q", line, errApply.Error(), errEdit.Error())
			}
		}
	})
}
