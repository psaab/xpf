package grpcapi

import (
	"context"
	"runtime/debug"
	"strings"
	"testing"
	"time"
	"unsafe"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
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

// #19220: Complete admission gate and data-source prefix walks materialized
// O(N^2) prefix strings before evaluating the full line or bounding request
// size. A ~64-100 KiB Line from a PermView restricted principal allocated
// gigabytes inside xpfd.

func compileOpRules19220(t *testing.T, allow string, allowSet bool, deny string, denySet bool) config.CompiledLoginRegexes {
	t.Helper()
	rules, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily, allow, allowSet, deny, denySet)
	if err != nil {
		t.Fatalf("CompileLoginRegexes(%q/%v, %q/%v): %v", allow, allowSet, deny, denySet, err)
	}
	return rules
}

// TestCompleteLineFormsZeroCopy19220 proves completeLineForms builds full once
// and slices prefixes directly from full without O(N^2) string copies.
//
// RED-on-revert: without zero-copy prefix slicing, 4096 words ("0 "*4096 = 8 KiB)
// performs >4096 heap allocations (~16.8 MB) and prefixes do not share backing
// storage with full.
func TestCompleteLineFormsZeroCopy19220(t *testing.T) {
	const numWords = 4096
	line := strings.Repeat("0 ", numWords)
	req := &pb.CompleteRequest{Line: line, Pos: int32(len(line))}

	full, prefixes, isShowCfg := completeLineForms(req)
	if isShowCfg {
		t.Fatalf("completeLineForms(zeros): isShowConfig = true, want false")
	}
	if len(prefixes) != numWords-1 {
		t.Fatalf("len(prefixes) = %d, want %d", len(prefixes), numWords-1)
	}
	fullPtr := unsafe.StringData(full)
	for i, p := range prefixes {
		wantLen := 2*(i+1) - 1
		if len(p) != wantLen {
			t.Fatalf("len(prefixes[%d]) = %d, want %d", i, len(p), wantLen)
		}
		if unsafe.StringData(p) != fullPtr {
			t.Fatalf("prefixes[%d] does not share backing array with full (copied instead of sliced)", i)
		}
	}

	// Unpatched O(N^2) allocates >4096 prefix strings per call; zero-copy
	// allocates O(1) objects (words, canonical slice, single full string,
	// prefixes header slice).
	allocs := testing.AllocsPerRun(5, func() {
		f, p, _ := completeLineForms(req)
		if len(f) == 0 || len(p) != numWords-1 {
			t.Fatalf("unexpected result: len(f)=%d len(p)=%d", len(f), len(p))
		}
	})
	if allocs > 25 {
		t.Fatalf("completeLineForms(%d words) allocs/run = %.1f (> 25; O(N^2) regression)", numWords, allocs)
	}
}

// TestCompleteBoundsRejectsOverWordLimit19220 verifies that lines exceeding the
// word-count ceiling (even when short in bytes) are rejected fail-closed with
// codes.InvalidArgument before splitting/canonicalising/evaluating regexes.
func TestCompleteBoundsRejectsOverWordLimit19220(t *testing.T) {
	rules := compileOpRules19220(t, "^show version", true, "", false)
	// 300 words = 600 bytes (well under byte cap, above word cap).
	line := strings.Repeat("0 ", 300)
	req := &pb.CompleteRequest{Line: line, Pos: int32(len(line))}

	err := authorizeCompleteRPCCommand("view-allowlist", rules, req)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("authorizeCompleteRPCCommand(300 words) code = %s, want InvalidArgument (err=%v)",
			status.Code(err), err)
	}

	s := complete16073Server(t)
	full := complete14952Method()
	err = s.authorizeRPC(ctxWithPeerUID(uidAllowlist16073), full, req)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("authorizeRPC(300 words) code = %s, want InvalidArgument (err=%v)",
			status.Code(err), err)
	}

	resp, err := s.Complete(context.Background(), req)
	if status.Code(err) != codes.InvalidArgument || resp != nil {
		t.Fatalf("Complete(300 words) = (%v, %v), want (nil, InvalidArgument)", resp, err)
	}
}

// TestCompleteExactBoundaryCeilings19220 pins the exact byte and word limits
// (8192/8193 bytes and 256/257 tokens) for Line, EditPath, ConfigMode=true,
// nil requests, and consistent validation ordering when Pos < 0 coincides with
// an oversized Line.
func TestCompleteExactBoundaryCeilings19220(t *testing.T) {
	rules := compileOpRules19220(t, "", false, "zzzzzzzz", true)
	s := complete16073Server(t)
	fullMethod := complete14952Method()

	// Exact Line byte boundary: 8192 accepted, 8193 rejected.
	lineAtByteCap := "show " + strings.Repeat("a", maxCompleteLineBytes-5)
	if len(lineAtByteCap) != maxCompleteLineBytes {
		t.Fatalf("precondition: len = %d, want %d", len(lineAtByteCap), maxCompleteLineBytes)
	}
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: lineAtByteCap, Pos: int32(len(lineAtByteCap))}); err != nil {
		t.Fatalf("Line at exact byte cap (%d) rejected: %v", maxCompleteLineBytes, err)
	}
	if _, err := s.Complete(context.Background(), &pb.CompleteRequest{Line: lineAtByteCap, Pos: int32(len(lineAtByteCap))}); err != nil {
		t.Fatalf("Server.Complete at exact byte cap rejected: %v", err)
	}
	lineOverByteCap := lineAtByteCap + "a"
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: lineOverByteCap, Pos: int32(len(lineOverByteCap))}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Line at byte cap+1 (%d) code = %s, want InvalidArgument", len(lineOverByteCap), status.Code(err))
	}
	if _, err := s.Complete(context.Background(), &pb.CompleteRequest{Line: lineOverByteCap, Pos: int32(len(lineOverByteCap))}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Server.Complete at byte cap+1 code = %s, want InvalidArgument", status.Code(err))
	}

	// Exact Line word boundary: 256 words accepted, 257 words rejected.
	lineAtWordCap := "show " + strings.Repeat("a ", maxCompleteWords-1)
	if got := len(strings.Fields(lineAtWordCap)); got != maxCompleteWords {
		t.Fatalf("precondition: words = %d, want %d", got, maxCompleteWords)
	}
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: lineAtWordCap, Pos: int32(len(lineAtWordCap))}); err != nil {
		t.Fatalf("Line at exact word cap (%d) rejected: %v", maxCompleteWords, err)
	}
	if _, err := s.Complete(context.Background(), &pb.CompleteRequest{Line: lineAtWordCap, Pos: int32(len(lineAtWordCap))}); err != nil {
		t.Fatalf("Server.Complete at exact word cap rejected: %v", err)
	}
	lineOverWordCap := lineAtWordCap + "a "
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: lineOverWordCap, Pos: int32(len(lineOverWordCap))}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Line at word cap+1 code = %s, want InvalidArgument", status.Code(err))
	}
	if _, err := s.Complete(context.Background(), &pb.CompleteRequest{Line: lineOverWordCap, Pos: int32(len(lineOverWordCap))}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Server.Complete at word cap+1 code = %s, want InvalidArgument", status.Code(err))
	}

	// Exact EditPath token boundary: 256 accepted, 257 rejected.
	epAtTokCap := make([]string, maxCompleteWords)
	for i := range epAtTokCap {
		epAtTokCap[i] = "a"
	}
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: "set ", Pos: 4, ConfigMode: true, EditPath: epAtTokCap}); err != nil {
		t.Fatalf("EditPath at exact token cap (%d) rejected: %v", maxCompleteWords, err)
	}
	epOverTokCap := append(append([]string(nil), epAtTokCap...), "a")
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: "set ", Pos: 4, ConfigMode: true, EditPath: epOverTokCap}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("EditPath at token cap+1 code = %s, want InvalidArgument", status.Code(err))
	}

	// Exact EditPath byte boundary (len <= 256 tokens, total bytes 8192 vs 8193).
	epAtByteCap := []string{strings.Repeat("a", 4096), strings.Repeat("b", 4096)}
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: "set ", Pos: 4, ConfigMode: true, EditPath: epAtByteCap}); err != nil {
		t.Fatalf("EditPath at exact byte cap (%d) rejected: %v", maxCompleteLineBytes, err)
	}
	epOverByteCap := []string{strings.Repeat("a", 4096), strings.Repeat("b", 4097)}
	if err := authorizeCompleteRPCCommand("restricted", rules, &pb.CompleteRequest{Line: "set ", Pos: 4, ConfigMode: true, EditPath: epOverByteCap}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("EditPath at byte cap+1 code = %s, want InvalidArgument", status.Code(err))
	}
	if _, err := s.Complete(context.Background(), &pb.CompleteRequest{Line: "set ", Pos: 4, ConfigMode: true, EditPath: epOverByteCap}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Server.Complete EditPath at byte cap+1 code = %s, want InvalidArgument", status.Code(err))
	}

	// ConfigMode=true oversized Line (both bytes and words) rejected cleanly.
	for _, cfgReq := range []*pb.CompleteRequest{
		{Line: "set " + strings.Repeat("a", maxCompleteLineBytes), Pos: int32(maxCompleteLineBytes + 4), ConfigMode: true},
		{Line: "set " + strings.Repeat("a ", maxCompleteWords), Pos: int32(4 + 2*maxCompleteWords), ConfigMode: true},
	} {
		if err := s.authorizeRPC(ctxWithPeerUID(uidLimitedOp16073), fullMethod, cfgReq); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("authorizeRPC(ConfigMode oversized) code = %s, want InvalidArgument (err=%v)", status.Code(err), err)
		}
		if _, err := s.Complete(context.Background(), cfgReq); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("Server.Complete(ConfigMode oversized) code = %s, want InvalidArgument (err=%v)", status.Code(err), err)
		}
	}

	// Nil CompleteRequest to Server.Complete returns InvalidArgument rather than panicking.
	if resp, err := s.Complete(context.Background(), nil); status.Code(err) != codes.InvalidArgument || resp != nil {
		t.Fatalf("Server.Complete(nil) = (%v, %v), want (nil, InvalidArgument)", resp, err)
	}

	// Validation ordering consistency: Pos=-1 + oversized Line produces the
	// exact same InvalidArgument error across restricted admission and direct
	// handler paths.
	negAndOversized := &pb.CompleteRequest{Line: strings.Repeat("a", maxCompleteLineBytes+100), Pos: -1}
	authzErr := s.authorizeRPC(ctxWithPeerUID(uidAllowlist16073), fullMethod, negAndOversized)
	_, handlerErr := s.Complete(context.Background(), negAndOversized)
	if status.Code(authzErr) != codes.InvalidArgument || status.Code(handlerErr) != codes.InvalidArgument {
		t.Fatalf("Pos=-1 + oversized Line codes = (%s, %s), want (InvalidArgument, InvalidArgument)",
			status.Code(authzErr), status.Code(handlerErr))
	}
	if authzErr.Error() != handlerErr.Error() {
		t.Fatalf("Pos=-1 + oversized Line error mismatch: authorizeRPC=%q vs Complete=%q",
			authzErr.Error(), handlerErr.Error())
	}
}

// TestCompleteAdmissionBoundedOnLargePayloads19220 exercises the exact #19220
// DoS payloads (64 KiB / 32,768 words and 100 KB / 50,000 words) against the
// direct admission helper, the full PermView interceptor, and the Complete
// handler, asserting InvalidArgument rejection and O(1) deterministic allocs.
func TestCompleteAdmissionBoundedOnLargePayloads19220(t *testing.T) {
	rules := compileOpRules19220(t, "^show version", true, "^show security policies$", true)
	s := complete16073Server(t)
	full := complete14952Method()

	cases := []struct {
		name string
		req  *pb.CompleteRequest
	}{
		{
			name: "64KiB_32768_words",
			req: &pb.CompleteRequest{
				Line: strings.Repeat("0 ", 32768),
				Pos:  65536,
			},
		},
		{
			name: "100KB_50000_words",
			req: &pb.CompleteRequest{
				Line: strings.Repeat("0 ", 50000),
				Pos:  100000,
			},
		},
		{
			name: "single_word_over_byte_cap",
			req: &pb.CompleteRequest{
				Line: "show " + strings.Repeat("a", 16384),
				Pos:  16389,
			},
		},
		{
			name: "oversized_edit_path_tokens",
			req: &pb.CompleteRequest{
				Line:       "set ",
				Pos:        4,
				ConfigMode: true,
				EditPath:   strings.Fields(strings.Repeat("a ", 300)),
			},
		},
		{
			name: "oversized_edit_path_bytes",
			req: &pb.CompleteRequest{
				Line:       "set ",
				Pos:        4,
				ConfigMode: true,
				EditPath:   []string{strings.Repeat("a", 5000), strings.Repeat("b", 5000)},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(20, func() {
				err := authorizeCompleteRPCCommand("restricted", rules, tc.req)
				if status.Code(err) != codes.InvalidArgument {
					t.Fatalf("authorizeCompleteRPCCommand(%s) code = %s, want InvalidArgument (err=%v)",
						tc.name, status.Code(err), err)
				}
			})
			if allocs > 10 {
				t.Fatalf("authorizeCompleteRPCCommand(%s) allocs/run = %.1f (> 10)", tc.name, allocs)
			}

			uid := uidAllowlist16073
			if tc.req.GetConfigMode() {
				uid = uidLimitedOp16073
			}
			err := s.authorizeRPC(ctxWithPeerUID(uint32(uid)), full, tc.req)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("authorizeRPC(%s) code = %s, want InvalidArgument (err=%v)",
					tc.name, status.Code(err), err)
			}

			resp, err := s.Complete(context.Background(), tc.req)
			if status.Code(err) != codes.InvalidArgument || resp != nil {
				t.Fatalf("Complete(%s) = (%v, %v), want (nil, InvalidArgument)", tc.name, resp, err)
			}
		})
	}
}

// TestCompleteInBoundsPrefixWalkBoundedMemory19220 verifies both:
//  1. Full-first short-circuit: a deny matching the final word of a 202-word
//     line returns after a single Evaluate(full) call with < 64 KiB/op under
//     BOTH -race and non-race (unpatched code materialized ~724 KiB of prefix
//     strings before Evaluate(full) could deny).
//  2. Admitted prefix walk: an in-bounds 202 wide-word line admitted by
//     Evaluate(full) walks every prefix without O(N^2) string copies
//     (AllocedBytesPerOp <= 64 KiB on non-race; under -race Go's sync.Pool
//     drops regexp.bitState across 202 regex calls, so the zero-copy backing
//     guarantee under -race is pinned by TestCompleteLineFormsZeroCopy19220).
func TestCompleteInBoundsPrefixWalkBoundedMemory19220(t *testing.T) {
	tok := strings.Repeat("x", 35) + " "
	const maxBytes = 64 << 10

	// 1. Full-first deny (runs strictly under BOTH -race and non-race).
	denyTail := compileOpRules19220(t, "", false, "needle", true)
	tailLine := "show interfaces " + strings.Repeat(tok, 199) + "needle"
	tailReq := &pb.CompleteRequest{Line: tailLine, Pos: int32(len(tailLine))}
	if err := authorizeCompleteRPCCommand("deny-tail", denyTail, tailReq); err == nil {
		t.Fatal("authorizeCompleteRPCCommand(tail needle) = nil, want deny")
	}
	tailRes := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if err := authorizeCompleteRPCCommand("deny-tail", denyTail, tailReq); err == nil {
				b.Fatal("unexpected nil error")
			}
		}
	})
	if tailRes.AllocedBytesPerOp() > maxBytes {
		t.Fatalf("authorizeCompleteRPCCommand(full-first deny, 202 wide words) AllocedBytesPerOp = %d (> %d)",
			tailRes.AllocedBytesPerOp(), maxBytes)
	}

	// 2. All-prefixes-walked admitted path.
	rules := compileOpRules19220(t, "", false, "zzzzzzzz", true)
	line := "show interfaces " + strings.Repeat(tok, 200)
	req := &pb.CompleteRequest{Line: line, Pos: int32(len(line))}
	if err := authorizeCompleteRPCCommand("anchored-pol", rules, req); err != nil {
		t.Fatalf("authorizeCompleteRPCCommand(admitted 202 wide words): %v", err)
	}
	if !raceDetectorEnabled19220() {
		res := testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if err := authorizeCompleteRPCCommand("anchored-pol", rules, req); err != nil {
					b.Fatalf("unexpected error: %v", err)
				}
			}
		})
		if res.AllocedBytesPerOp() > maxBytes {
			t.Fatalf("authorizeCompleteRPCCommand(202 wide words) AllocedBytesPerOp = %d (> %d)",
				res.AllocedBytesPerOp(), maxBytes)
		}
	}
}

// TestCompleteOperationalAllowedBounded19220 verifies that the handler-side
// completionAuth.operationalAllowed bounds oversized word slices fail-closed
// with zero allocations, enforces exact word/byte boundaries, handles empty
// word slices, respects context cancellation, avoids O(N^2) prefix copies on
// in-bounds inputs under both -race and non-race, and preserves
// anchored-ancestor-deny semantics.
func TestCompleteOperationalAllowedBounded19220(t *testing.T) {
	denyPol := compileOpRules19220(t, "", false, "^show security policies$", true)
	denySecConf := compileOpRules19220(t, "", false, "^security", true)
	cfg := &config.Config{}

	a := completionAuth{
		identified:     true,
		hasClass:       true,
		cfg:            cfg,
		opRules:        denyPol,
		opRestricted:   true,
		confRules:      denySecConf,
		confRestricted: true,
	}

	// 1. Oversized 20,000-word slice fails closed with 0 allocations.
	hugeWords := strings.Fields(strings.Repeat("0 ", 20000))
	allocs := testing.AllocsPerRun(20, func() {
		if a.operationalAllowed(hugeWords) {
			t.Fatal("operationalAllowed(20000 words) = true, want false (fail closed)")
		}
	})
	if allocs != 0 {
		t.Fatalf("operationalAllowed(20000 words) allocs/run = %.1f, want 0", allocs)
	}

	// 2. Exact word/byte ceilings and empty/blank word slices.
	atWordCap := strings.Fields("show interfaces " + strings.Repeat("a ", maxCompleteWords-2))
	if !a.operationalAllowed(atWordCap) {
		t.Fatalf("operationalAllowed(exact %d words) = false, want true", maxCompleteWords)
	}
	if a.operationalAllowed(append(append([]string(nil), atWordCap...), "a")) {
		t.Fatalf("operationalAllowed(%d words) = true, want false", maxCompleteWords+1)
	}
	atByteCap := []string{"show", "interfaces", strings.Repeat("a", maxCompleteLineBytes-len("show")-len("interfaces"))}
	if !a.operationalAllowed(atByteCap) {
		t.Fatalf("operationalAllowed(exact %d bytes) = false, want true", maxCompleteLineBytes)
	}
	overByteCap := []string{"show", "interfaces", strings.Repeat("a", maxCompleteLineBytes-len("show")-len("interfaces")+1)}
	if a.operationalAllowed(overByteCap) {
		t.Fatalf("operationalAllowed(%d bytes) = true, want false", maxCompleteLineBytes+1)
	}
	if a.operationalAllowed(nil) || a.operationalAllowed([]string{}) {
		t.Fatal("operationalAllowed(empty) = true, want false")
	}
	if !a.operationalAllowed([]string{"show", ""}) || !a.operationalAllowed([]string{"show", "", "interfaces"}) {
		t.Fatal("operationalAllowed with empty token under allowed show prefix should evaluate cleanly")
	}

	// 3. Cancelled and deadline-exceeded contexts fail closed via completionAuthFor.
	s := complete16073Server(t)
	cancelledCtx, cancel := context.WithCancel(ctxWithPeerUID(uidAnchoredPol16073))
	cancel()
	if s.completionAuthFor(cancelledCtx).operationalAllowed([]string{"show", "interfaces", "ge-0/0/0"}) {
		t.Fatal("operationalAllowed(cancelled ctx) = true, want false")
	}
	expiredCtx, expireCancel := context.WithDeadline(ctxWithPeerUID(uidAnchoredPol16073), time.Now().Add(-time.Second))
	defer expireCancel()
	if s.completionAuthFor(expiredCtx).operationalAllowed([]string{"show", "interfaces", "ge-0/0/0"}) {
		t.Fatal("operationalAllowed(deadline exceeded ctx) = true, want false")
	}

	// 4. Preserves anchored-ancestor-deny and config-subtree deny semantics.
	if a.operationalAllowed([]string{"sh", "sec", "pol", "from-zone", "trust"}) {
		t.Fatal("operationalAllowed(sh sec pol from-zone trust) = true, want false")
	}
	if a.operationalAllowed([]string{"show", "security", "zones"}) {
		t.Fatal("operationalAllowed(show security zones) = true, want false (denied by confRules ^security)")
	}
	if !a.operationalAllowed([]string{"show", "interfaces", "ge-0/0/0"}) {
		t.Fatal("operationalAllowed(show interfaces ge-0/0/0) = false, want true")
	}

	// 5. In-bounds 202 wide-word checks:
	//    (a) Full-first deny (needle at word 202) short-circuits in 1 Evaluate
	//        call with <= 64 KiB/op under BOTH -race and non-race (unpatched
	//        ran 202 strings.Join + Evaluate calls, allocating ~724 KiB-2.6 MiB).
	//    (b) All-prefixes-walked admitted path allocates <= 64 KiB/op on
	//        non-race (vs ~724 KiB unpatched).
	tok := strings.Repeat("x", 35) + " "
	const maxBytes = 64 << 10
	aDenyTail := completionAuth{
		identified:   true,
		hasClass:     true,
		cfg:          cfg,
		opRules:      compileOpRules19220(t, "", false, "needle", true),
		opRestricted: true,
	}
	tailWords := strings.Fields("show interfaces " + strings.Repeat(tok, 199) + "needle")
	if aDenyTail.operationalAllowed(tailWords) {
		t.Fatal("operationalAllowed(tail needle) = true, want false")
	}
	tailRes := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if aDenyTail.operationalAllowed(tailWords) {
				b.Fatal("unexpected true")
			}
		}
	})
	if tailRes.AllocedBytesPerOp() > maxBytes {
		t.Fatalf("operationalAllowed(full-first deny, 202 wide words) AllocedBytesPerOp = %d (> %d)",
			tailRes.AllocedBytesPerOp(), maxBytes)
	}

	aBench := completionAuth{
		identified:   true,
		hasClass:     true,
		cfg:          cfg,
		opRules:      compileOpRules19220(t, "", false, "zzzzzzzz", true),
		opRestricted: true,
	}
	inBoundsWords := strings.Fields("show interfaces " + strings.Repeat(tok, 200))
	if !aBench.operationalAllowed(inBoundsWords) {
		t.Fatal("operationalAllowed(202 wide words under show interfaces) = false, want true")
	}
	if !raceDetectorEnabled19220() {
		res := testing.Benchmark(func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if !aBench.operationalAllowed(inBoundsWords) {
					b.Fatal("unexpected false")
				}
			}
		})
		if res.AllocedBytesPerOp() > maxBytes {
			t.Fatalf("operationalAllowed(202 wide words) AllocedBytesPerOp = %d (> %d)",
				res.AllocedBytesPerOp(), maxBytes)
		}
	}
}

// TestCompleteContextCancellationAndStreamReauth19220 verifies context
// cancellation handling on Complete (both direct handler and admission gate)
// while pinning that authorizeRPCContext does NOT return ctx.Err() for
// non-Complete methods so #9051 stream re-auth ticks never misclassify normal
// client cancellation as a security revocation.
func TestCompleteContextCancellationAndStreamReauth19220(t *testing.T) {
	s := complete16073Server(t)
	rules := compileOpRules19220(t, "", false, "zzzzzzzz", true)
	completeReq := &pb.CompleteRequest{Line: "show interfaces ", Pos: 16}

	canceledCtx, cancel := context.WithCancel(ctxWithPeerUID(uidAnchoredPol16073))
	cancel()
	deadlineCtx, dCancel := context.WithDeadline(ctxWithPeerUID(uidAnchoredPol16073), time.Now().Add(-time.Second))
	defer dCancel()

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		wantErr  error
		wantCode codes.Code
	}{
		{"canceled", canceledCtx, context.Canceled, codes.Canceled},
		{"deadline_exceeded", deadlineCtx, context.DeadlineExceeded, codes.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := authorizeCompleteRPCCommandContext(tc.ctx, "anchored-pol", rules, completeReq); err != tc.wantErr {
				t.Fatalf("authorizeCompleteRPCCommandContext(%s) = %v, want %v", tc.name, err, tc.wantErr)
			}
			if err := s.authorizeRPC(tc.ctx, complete14952Method(), completeReq); status.Code(err) != tc.wantCode {
				t.Fatalf("authorizeRPC(Complete, %s) code = %s, want %s (err=%v)",
					tc.name, status.Code(err), tc.wantCode, err)
			}
			if resp, err := s.Complete(tc.ctx, completeReq); status.Code(err) != tc.wantCode || resp != nil {
				t.Fatalf("Server.Complete(%s) = (%v, %v), want (nil, %s)", tc.name, resp, err, tc.wantCode)
			}
		})
	}

	// Non-Complete RPCs (such as streaming re-auth ticks under #9051) must not
	// fail authorizeRPCContext merely because ctx was cancelled.
	if _, err := s.authorizeRPCContext(canceledCtx, "/"+serviceName+"/GetStatus", &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("authorizeRPCContext(non-Complete GetStatus, canceled ctx) = %v, want nil (#9051 re-auth safety)", err)
	}
}

// TestCompleteUnicodeWhitespaceAndMultibyte19220 verifies Unicode whitespace
// token counting in exceedsCompleteWordLimit (matching strings.Fields) and
// byte-accurate full[:end] slicing over multi-byte UTF-8 tokens.
func TestCompleteUnicodeWhitespaceAndMultibyte19220(t *testing.T) {
	seps := []struct {
		name string
		sep  string
	}{
		{"tab", "\t"},
		{"newline", "\n"},
		{"nbsp", "\u00a0"},
		{"ideographic_space", "\u3000"},
	}
	for _, tc := range seps {
		t.Run(tc.name, func(t *testing.T) {
			atCap := strings.Repeat("a"+tc.sep, maxCompleteWords)
			if exceedsCompleteWordLimit(atCap, maxCompleteWords) {
				t.Fatalf("exceedsCompleteWordLimit(%s, %d words) = true, want false", tc.name, maxCompleteWords)
			}
			overCap := atCap + "a"
			if !exceedsCompleteWordLimit(overCap, maxCompleteWords) {
				t.Fatalf("exceedsCompleteWordLimit(%s, %d words) = false, want true", tc.name, maxCompleteWords+1)
			}
		})
	}

	// Multi-byte UTF-8 tokens separated by mixed Unicode whitespace.
	line := "show\tinterfaces\u00a0日本語\u3000zöne\néàü"
	req := &pb.CompleteRequest{Line: line, Pos: int32(len(line))}
	full, prefixes, _ := completeLineForms(req)
	words := strings.Fields(line)
	if full != strings.Join(words, " ") {
		t.Fatalf("full = %q, want %q", full, strings.Join(words, " "))
	}
	if len(prefixes) != len(words)-1 {
		t.Fatalf("len(prefixes) = %d, want %d", len(prefixes), len(words)-1)
	}
	fullPtr := unsafe.StringData(full)
	for i, p := range prefixes {
		want := strings.Join(words[:i+1], " ")
		if p != want {
			t.Fatalf("prefixes[%d] = %q, want %q", i, p, want)
		}
		if unsafe.StringData(p) != fullPtr {
			t.Fatalf("prefixes[%d] did not share backing array with full", i)
		}
	}
}

// TestCompletePrefixSlicingEquivalence19220 cross-checks the zero-copy
// authorizeCompleteRPCCommand and completionAuth.operationalAllowed (including
// confRestricted: true / full[len(canon[0])+1:] slicing) against independent
// strings.Join-per-prefix oracles across allowlist, deny-only,
// anchored-ancestor-deny, deny-with-exception, show configuration, abbreviated
// run, pipe-stripped, and config-mode set lines.
func TestCompletePrefixSlicingEquivalence19220(t *testing.T) {
	ruleSets := []struct {
		name     string
		allow    string
		allowSet bool
		deny     string
		denySet  bool
	}{
		{"deny-show-config", "", false, "^show configuration", true},
		{"anchored-show-config", "", false, "^show configuration$", true},
		{"anchored-sec-pol", "", false, "^show security policies$", true},
		{"allow-version", "^show version", true, "", false},
		{"allow-show-deny-sec", "^show", true, "^show security", true},
		{"deny-show-allow-interfaces", "^show interfaces", true, "^show$", true},
	}

	confRuleSets := []struct {
		name     string
		allow    string
		allowSet bool
		deny     string
		denySet  bool
	}{
		{"none", "", false, "", false},
		{"deny-security", "", false, "^security", true},
		{"allow-interfaces", "^interfaces", true, "", false},
		{"deny-security-policies", "", false, "^security policies", true},
	}

	requests := []*pb.CompleteRequest{
		{Line: "", Pos: 0},
		{Line: "   ", Pos: 3},
		{Line: "show ", Pos: 5},
		{Line: "sh ver", Pos: 6},
		{Line: "sh conf sec ", Pos: 12},
		{Line: "show configuration security zones ", Pos: 34},
		{Line: "sh sec pol from-zone trust ", Pos: 27},
		{Line: "sh sec zones ", Pos: 13},
		{Line: "show interfaces ge-0/0/0 ", Pos: 25},
		{Line: "test policy from-zone trust ", Pos: 28},
		{Line: "show interfaces | match ge-0/0/0", Pos: 32},
		{Line: "run sh conf sec ", Pos: 16, ConfigMode: true},
		{Line: "ru sh ver", Pos: 9, ConfigMode: true},
		{Line: "set security zones security-zone ", Pos: 33, ConfigMode: true},
	}

	// Independent oracle using completeLineWords + per-prefix strings.Join
	// (never calling completeLineForms).
	oracleAdmit := func(rules config.CompiledLoginRegexes, req *pb.CompleteRequest) bool {
		words, isShowConfig := completeLineWords(req)
		if len(words) == 0 {
			return true
		}
		full := strings.Join(words, " ")
		if isShowConfig {
			if !rules.EvaluateForms(full, "show configuration").Allowed {
				return false
			}
		} else if !rules.Evaluate(full).Allowed {
			return false
		}
		for i := 1; i < len(words); i++ {
			p := strings.Join(words[:i], " ")
			if d := rules.Evaluate(p); !d.Allowed && isTierDeny(d) {
				return false
			}
		}
		return true
	}

	oracleOperational := func(opRules config.CompiledLoginRegexes, opRestricted bool, confRules config.CompiledLoginRegexes, confRestricted bool, words []string) bool {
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
			for _, root := range operationalConfigPaths(canon) {
				if !confRules.Evaluate(root).Allowed {
					return false
				}
			}
		}
		return true
	}

	cfg := &config.Config{}
	for _, rs := range ruleSets {
		opRules := compileOpRules19220(t, rs.allow, rs.allowSet, rs.deny, rs.denySet)
		for _, req := range requests {
			gotAdmit := authorizeCompleteRPCCommand(rs.name, opRules, req) == nil
			wantAdmit := oracleAdmit(opRules, req)
			if gotAdmit != wantAdmit {
				t.Errorf("authorizeCompleteRPCCommand(%s, %q cfg=%v) allowed=%v, want %v",
					rs.name, req.Line, req.ConfigMode, gotAdmit, wantAdmit)
			}
		}
		for _, crs := range confRuleSets {
			var confRules config.CompiledLoginRegexes
			confRestricted := crs.allowSet || crs.denySet
			if confRestricted {
				confRules = compileOpRules19220(t, crs.allow, crs.allowSet, crs.deny, crs.denySet)
			}
			for _, opRestricted := range []bool{false, true} {
				a := completionAuth{
					identified:     true,
					hasClass:       true,
					cfg:            cfg,
					opRules:        opRules,
					opRestricted:   opRestricted,
					confRules:      confRules,
					confRestricted: confRestricted,
				}
				for _, req := range requests {
					words := strings.Fields(req.Line)
					if len(words) == 0 || req.ConfigMode || strings.Contains(req.Line, "|") {
						continue
					}
					gotOp := a.operationalAllowed(words)
					wantOp := oracleOperational(opRules, opRestricted, confRules, confRestricted, words)
					if gotOp != wantOp {
						t.Errorf("operationalAllowed(op=%s/%v conf=%s/%v, %q) = %v, want %v",
							rs.name, opRestricted, crs.name, confRestricted, req.Line, gotOp, wantOp)
					}
				}
			}
		}
	}
}
