package cli

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func raceDetectorEnabled19220() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

// #19220: CLI completionAuthz.operationalLiveAllowed mirrored the gRPC O(N^2)
// prefix-string join loop without a word/byte ceiling. Verify fail-closed
// bounds with 0 allocations on oversized inputs, exact boundary ceilings,
// empty/multibyte tokens, O(N) memory on in-bounds inputs under both -race and
// non-race, and exact equivalence against an independent strings.Join oracle
// covering both opRestricted and confRestricted paths.
func TestCompletionOperationalLiveAllowedBounded19220(t *testing.T) {
	denyPol, err := config.CompileLoginRegexes(
		config.LoginRegexPlainFamily, "", false, "^show security policies$", true)
	if err != nil {
		t.Fatalf("CompileLoginRegexes(op): %v", err)
	}
	denySecConf, err := config.CompileLoginRegexes(
		config.LoginRegexPlainFamily, "", false, "^security", true)
	if err != nil {
		t.Fatalf("CompileLoginRegexes(conf): %v", err)
	}

	a := completionAuthz{
		identified:     true,
		cfg:            &config.Config{},
		opRules:        denyPol,
		opRestricted:   true,
		confRules:      denySecConf,
		confRestricted: true,
	}

	// 1. Oversized 20,000-word input fails closed with 0 allocations.
	hugeWords := strings.Fields(strings.Repeat("0 ", 20000))
	allocs := testing.AllocsPerRun(20, func() {
		if a.operationalLiveAllowed(hugeWords) {
			t.Fatal("operationalLiveAllowed(20000 words) = true, want false (fail closed)")
		}
	})
	if allocs != 0 {
		t.Fatalf("operationalLiveAllowed(20000 words) allocs/run = %.1f, want 0", allocs)
	}

	// 2. Exact word/byte ceilings and empty/blank/multibyte inputs.
	atWordCap := strings.Fields("show interfaces " + strings.Repeat("a ", maxCompleteWords-2))
	if !a.operationalLiveAllowed(atWordCap) {
		t.Fatalf("operationalLiveAllowed(exact %d words) = false, want true", maxCompleteWords)
	}
	if a.operationalLiveAllowed(append(append([]string(nil), atWordCap...), "a")) {
		t.Fatalf("operationalLiveAllowed(%d words) = true, want false", maxCompleteWords+1)
	}
	atByteCap := []string{"show", "interfaces", strings.Repeat("a", maxCompleteLineBytes-len("show")-len("interfaces"))}
	if !a.operationalLiveAllowed(atByteCap) {
		t.Fatalf("operationalLiveAllowed(exact %d bytes) = false, want true", maxCompleteLineBytes)
	}
	overByteCap := []string{"show", "interfaces", strings.Repeat("a", maxCompleteLineBytes-len("show")-len("interfaces")+1)}
	if a.operationalLiveAllowed(overByteCap) {
		t.Fatalf("operationalLiveAllowed(%d bytes) = true, want false", maxCompleteLineBytes+1)
	}
	if a.operationalLiveAllowed(nil) || a.operationalLiveAllowed([]string{}) {
		t.Fatal("operationalLiveAllowed(empty) = true, want false")
	}
	if !a.operationalLiveAllowed([]string{"show", ""}) || !a.operationalLiveAllowed([]string{"show", "", "interfaces"}) {
		t.Fatal("operationalLiveAllowed with empty token under allowed show prefix should evaluate cleanly")
	}
	if !a.operationalLiveAllowed([]string{"show", "interfaces", "日本語", "zöne"}) {
		t.Fatal("operationalLiveAllowed(multibyte UTF-8 tokens) = false, want true")
	}

	// 3. Anchored-ancestor deny & config-subtree deny semantics preserved.
	if a.operationalLiveAllowed([]string{"sh", "sec", "pol", "from-zone", "trust"}) {
		t.Fatal("operationalLiveAllowed(sh sec pol from-zone trust) = true, want false")
	}
	if a.operationalLiveAllowed([]string{"show", "security", "zones"}) {
		t.Fatal("operationalLiveAllowed(show security zones) = true, want false")
	}
	if !a.operationalLiveAllowed([]string{"show", "interfaces", "ge-0/0/0"}) {
		t.Fatal("operationalLiveAllowed(show interfaces ge-0/0/0) = false, want true")
	}

	// 4. In-bounds 202 wide-word checks (~7.2 KiB <= 8 KiB, 202 words <= 256):
	//    (a) Full-first deny (needle at word 202) short-circuits in 1 Evaluate
	//        call with <= 64 KiB/op under BOTH -race and non-race (unpatched
	//        looped 202 times allocating ~724 KiB-2.6 MiB).
	//    (b) All-prefixes-walked admitted path stays <= 64 KiB/op on non-race
	//        (vs ~724 KiB unpatched).
	tok := strings.Repeat("x", 35) + " "
	const maxBytes = 64 << 10
	denyTail, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily, "", false, "needle", true)
	if err != nil {
		t.Fatalf("CompileLoginRegexes(needle): %v", err)
	}
	aDenyTail := completionAuthz{
		identified:   true,
		cfg:          &config.Config{},
		opRules:      denyTail,
		opRestricted: true,
	}
	tailWords := strings.Fields("show interfaces " + strings.Repeat(tok, 199) + "needle")
	if aDenyTail.operationalLiveAllowed(tailWords) {
		t.Fatal("operationalLiveAllowed(tail needle) = true, want false")
	}
	tailRes := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if aDenyTail.operationalLiveAllowed(tailWords) {
				b.Fatal("unexpected true")
			}
		}
	})
	if tailRes.AllocedBytesPerOp() > maxBytes {
		t.Fatalf("operationalLiveAllowed(full-first deny, 202 wide words) AllocedBytesPerOp = %d (> %d)",
			tailRes.AllocedBytesPerOp(), maxBytes)
	}

	litDeny, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily, "", false, "zzzzzzzz", true)
	if err != nil {
		t.Fatalf("CompileLoginRegexes(literal): %v", err)
	}
	aBench := completionAuthz{
		identified:   true,
		cfg:          &config.Config{},
		opRules:      litDeny,
		opRestricted: true,
	}
	inBounds := strings.Fields("show interfaces " + strings.Repeat(tok, 200))
	if !aBench.operationalLiveAllowed(inBounds) {
		t.Fatal("operationalLiveAllowed(202 wide words under show interfaces) = false, want true")
	}
	if !raceDetectorEnabled19220() {
		res := testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if !aBench.operationalLiveAllowed(inBounds) {
					b.Fatal("unexpected false")
				}
			}
		})
		if res.AllocedBytesPerOp() > maxBytes {
			t.Fatalf("operationalLiveAllowed(202 wide words) AllocedBytesPerOp = %d (> %d)",
				res.AllocedBytesPerOp(), maxBytes)
		}
	}
}

// TestCompletionOperationalLiveAllowedEquivalence19220 cross-checks
// operationalLiveAllowed (both opRestricted and confRestricted: true paths,
// including full[len(canon[0])+1:] slicing) against an independent
// strings.Join oracle.
func TestCompletionOperationalLiveAllowedEquivalence19220(t *testing.T) {
	compile := func(allow string, allowSet bool, deny string, denySet bool) config.CompiledLoginRegexes {
		t.Helper()
		r, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily, allow, allowSet, deny, denySet)
		if err != nil {
			t.Fatalf("CompileLoginRegexes: %v", err)
		}
		return r
	}
	opRuleSets := []config.CompiledLoginRegexes{
		compile("", false, "^show security policies$", true),
		compile("^show version", true, "", false),
		compile("^show", true, "^show security", true),
	}
	confRuleSets := []config.CompiledLoginRegexes{
		compile("", false, "^security", true),
		compile("^interfaces", true, "", false),
		compile("", false, "^security policies", true),
	}
	wordCases := [][]string{
		{"show"},
		{"sh", "ver"},
		{"sh", "sec", "pol", "from-zone", "trust"},
		{"sh", "sec", "zones"},
		{"show", "interfaces", "ge-0/0/0"},
		{"test", "policy", "from-zone", "trust"},
	}

	oracle := func(opRules config.CompiledLoginRegexes, opRestricted bool, confRules config.CompiledLoginRegexes, confRestricted bool, words []string) bool {
		canon := canonicalOperationalWords(words)
		if len(canon) == 0 {
			return false
		}
		if opRestricted {
			for i := 1; i <= len(canon); i++ {
				if !opRules.Evaluate(strings.Join(canon[:i], " ")).Allowed {
					return false
				}
			}
		}
		if confRestricted && len(canon) > 1 {
			if canon[0] == "show" {
				if !confRules.Evaluate(strings.Join(canon[1:], " ")).Allowed {
					return false
				}
			}
			for _, root := range operationalConfigPaths14988(canon) {
				if !confRules.Evaluate(root).Allowed {
					return false
				}
			}
		}
		return true
	}

	cfg := &config.Config{}
	for oi, opRules := range opRuleSets {
		for ci, confRules := range confRuleSets {
			for _, opRestricted := range []bool{false, true} {
				for _, confRestricted := range []bool{false, true} {
					a := completionAuthz{
						identified:     true,
						cfg:            cfg,
						opRules:        opRules,
						opRestricted:   opRestricted,
						confRules:      confRules,
						confRestricted: confRestricted,
					}
					for _, words := range wordCases {
						got := a.operationalLiveAllowed(words)
						want := oracle(opRules, opRestricted, confRules, confRestricted, words)
						if got != want {
							t.Errorf("operationalLiveAllowed(op#%d/%v conf#%d/%v %v) = %v, want %v",
								oi, opRestricted, ci, confRestricted, words, got, want)
						}
					}
				}
			}
		}
	}
}
