package cli

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19421: console command-regex evaluation for keyword children of optional
// dynamic nodes (`show interfaces queue|extensive|detail|terse|statistics|tunnel`,
// `show security zones detail|terse`, `show security nat source|destination rule
// detail|all`, `show class-of-service classifier|rewrite-rule name|type`,
// `monitor interface traffic`).
func TestOptionalDynamicKeywordPeekRegex19421(t *testing.T) {
	eval := func(t *testing.T, allow, deny, line, pipe string) error {
		t.Helper()
		rules, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily,
			allow, allow != "", deny, deny != "")
		if err != nil {
			t.Fatalf("compile allow=%q deny=%q: %v", allow, deny, err)
		}
		return evaluateCommandRegex(rules, "restricted", line, pipe)
	}

	for _, tc := range []struct {
		name       string
		allow      string
		deny       string
		line       string
		pipe       string
		wantDenied bool
	}{
		// (a) Anchored deny on keyword child taking a dynamic value.
		{"deny queue blocks queue <if>", "", `^show interfaces queue$`, "show interfaces queue ge-0/0/0", "", true},
		{"deny queue blocks abbreviated queue <if>", "", `^show interfaces queue$`, "sh int q ge-0/0/0", "", true},
		{"deny queue blocks piped queue <if>", "", `^show interfaces queue$`, "show interfaces queue ge-0/0/0", "match tx", true},
		{"deny queue blocks bare queue", "", `^show interfaces queue$`, "show interfaces queue", "", true},
		{"deny queue allows bare interfaces", "", `^show interfaces queue$`, "show interfaces", "", false},
		{"deny queue allows dynamic <if>", "", `^show interfaces queue$`, "show interfaces ge-0/0/0", "", false},
		{"deny queue allows extensive", "", `^show interfaces queue$`, "show interfaces extensive", "", false},
		{"deny classifier name blocks name <n>", "", `^show class-of-service classifier name$`, "show class-of-service classifier name my-cls", "", true},
		{"deny classifier name allows bare classifier", "", `^show class-of-service classifier name$`, "show class-of-service classifier", "", false},
		{"deny rewrite-rule name blocks name <n>", "", `^show class-of-service rewrite-rule name$`, "show class-of-service rewrite-rule name my-rw", "", true},

		// (b) Anchored allow on bare optional dynamic node must NOT widen
		// to its keyword children.
		{"allow bare interfaces rejects extensive", `^show interfaces$`, "", "show interfaces extensive", "", true},
		{"allow bare interfaces rejects piped extensive", `^show interfaces$`, "", "show interfaces extensive", "match ge-0", true},
		{"allow bare interfaces rejects detail", `^show interfaces$`, "", "show interfaces detail", "", true},
		{"allow bare interfaces rejects terse", `^show interfaces$`, "", "show interfaces terse", "", true},
		{"allow bare interfaces rejects statistics", `^show interfaces$`, "", "show interfaces statistics", "", true},
		{"allow bare interfaces rejects tunnel", `^show interfaces$`, "", "show interfaces tunnel", "", true},
		{"allow bare interfaces rejects queue", `^show interfaces$`, "", "show interfaces queue", "", true},
		{"allow bare interfaces rejects queue <if>", `^show interfaces$`, "", "show interfaces queue ge-0/0/0", "", true},
		{"allow bare interfaces admits bare", `^show interfaces$`, "", "show interfaces", "", false},
		{"allow bare interfaces admits dynamic <if>", `^show interfaces$`, "", "show interfaces ge-0/0/0", "", false},
		{"allow bare interfaces rejects <if> extensive", `^show interfaces$`, "", "show interfaces ge-0/0/0 extensive", "", true},
		{"allow bare zones rejects detail", `^show security zones$`, "", "show security zones detail", "", true},
		{"allow bare zones rejects terse", `^show security zones$`, "", "show security zones terse", "", true},
		{"allow bare zones admits bare", `^show security zones$`, "", "show security zones", "", false},
		{"allow bare zones admits dynamic <zone>", `^show security zones$`, "", "show security zones trust", "", false},
		{"allow bare nat source rule rejects detail", `^show security nat source rule$`, "", "show security nat source rule detail", "", true},
		{"allow bare nat source rule rejects all", `^show security nat source rule$`, "", "show security nat source rule all", "", true},
		{"allow bare nat source rule admits dynamic <rule>", `^show security nat source rule$`, "", "show security nat source rule r1", "", false},
		{"allow bare monitor interface rejects traffic", `^monitor interface$`, "", "monitor interface traffic", "", true},
		{"allow bare monitor interface admits dynamic <if>", `^monitor interface$`, "", "monitor interface ge-0/0/0", "", false},

		// (c) Compound allow + deny: unrelated allow must NOT rescue either
		// keyword subcommands or genuine dynamic slot values.
		{"compound allow+deny rejects extensive", `^show version$`, `^show interfaces$`, "show interfaces extensive", "", true},
		{"compound allow+deny rejects terse", `^show version$`, `^show interfaces$`, "show interfaces terse", "", true},
		{"compound allow+deny rejects queue <if>", `^show version$`, `^show interfaces$`, "show interfaces queue ge-0/0/0", "", true},
		{"compound allow+deny rejects dynamic <if>", `^show version$`, `^show interfaces$`, "show interfaces ge-0/0/0", "", true},
		{"compound allow+deny admits version", `^show version$`, `^show interfaces$`, "show version", "", false},

		// Genuine dynamic slot values + ModifierOnly rejection controls.
		{"modifier-only queue after <if> fails closed", "", `^show version$`, "show interfaces ge-0/0/0 queue", "", true},
		{"allow interfaces extensive admits <if> extensive", `^show interfaces extensive$`, "", "show interfaces ge-0/0/0 extensive", "", false},
		{"allow interfaces extensive admits bare extensive", `^show interfaces extensive$`, "", "show interfaces extensive", "", false},
		{"allow interfaces extensive rejects bare interfaces", `^show interfaces extensive$`, "", "show interfaces", "", true},
		{"deny interfaces extensive blocks bare extensive", "", `^show interfaces extensive$`, "show interfaces extensive", "", true},
		{"deny interfaces <if> extensive blocks <if> extensive", "", `^show interfaces ge-0/0/0 extensive$`, "show interfaces ge-0/0/0 extensive", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := eval(t, tc.allow, tc.deny, tc.line, tc.pipe)
			if denied := err != nil; denied != tc.wantDenied {
				t.Errorf("allow=%q deny=%q line=%q pipe=%q: denied=%v (err=%v), want %v",
					tc.allow, tc.deny, tc.line, tc.pipe, denied, err, tc.wantDenied)
			}
		})
	}
}
