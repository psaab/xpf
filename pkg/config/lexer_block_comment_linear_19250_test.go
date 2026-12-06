package config

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// #19250: Lexer block-comment capture (#15718) must scale linearly in the
// number of block comments per gap, bound retained annotation memory, and
// memoize Peek() so repeated lookahead does not rescan the gap.

func TestLexerBlockCommentLinearScaling19250(t *testing.T) {
	sizes := []int{25_000, 50_000, 100_000}

	for _, suffix := range []struct {
		name string
		tail string
	}{
		{name: "statement", tail: "system { host-name fw1; }\n"},
		{name: "eof", tail: ""},
	} {
		t.Run(suffix.name, func(t *testing.T) {
			payloads := make(map[int]string, len(sizes))
			lexDur := make(map[int]time.Duration, len(sizes))
			parseDur := make(map[int]time.Duration, len(sizes))
			lexComments := make(map[int]string, len(sizes))

			for _, n := range sizes {
				payloads[n] = strings.Repeat("/*a*/", n) + suffix.tail
			}

			runLex := func(n int) {
				l := NewLexer(payloads[n])
				tok := l.Next()
				gotComment, gotHas := l.LastGapComment()
				if suffix.tail == "" {
					if tok.Type != TokenEOF {
						t.Fatalf("n=%d: got %s, want EOF", n, tok)
					}
				} else if tok.Type != TokenIdentifier || tok.Value != "system" {
					t.Fatalf("n=%d: got %s, want identifier(system)", n, tok)
				}
				if !gotHas {
					t.Fatalf("n=%d: LastGapComment has=false, want true", n)
				}
				lexComments[n] = gotComment
			}

			runParse := func(n int) {
				tree, errs := NewParser(payloads[n]).Parse()
				if len(errs) > 0 {
					t.Fatalf("n=%d: unexpected parse errors: %v", n, errs)
				}
				if suffix.tail != "" {
					if len(tree.Children) != 1 || tree.Children[0].Keys[0] != "system" {
						t.Fatalf("n=%d: unexpected parsed tree: %+v", n, tree.Children)
					}
					ann := tree.Children[0].Annotation
					if ann != lexComments[n] {
						t.Fatalf("n=%d: parsed annotation len=%d != lex annotation len=%d", n, len(ann), len(lexComments[n]))
					}
					if len(ann) > maxPendingCommentBytes {
						t.Fatalf("n=%d: parsed annotation len=%d exceeds cap %d", n, len(ann), maxPendingCommentBytes)
					}
				}
			}

			// Warm up once across all sizes, then interleave (25k, 50k, 100k)
			// rounds and take the per-size minimum so a transient VM CPU-steal
			// window cannot skew a single size bucket.
			for _, n := range sizes {
				runLex(n)
				runParse(n)
			}
			for round := 0; round < 5; round++ {
				for _, n := range sizes {
					start := time.Now()
					runLex(n)
					d := time.Since(start)
					if round == 0 || d < lexDur[n] {
						lexDur[n] = d
					}

					start = time.Now()
					runParse(n)
					d = time.Since(start)
					if round == 0 || d < parseDur[n] {
						parseDur[n] = d
					}
				}
			}

			for _, n := range sizes {
				gotLexComment := lexComments[n]
				if len(gotLexComment) > maxPendingCommentBytes {
					t.Fatalf("n=%d: lex annotation len=%d exceeds cap %d", n, len(gotLexComment), maxPendingCommentBytes)
				}
				if !utf8.ValidString(gotLexComment) {
					t.Fatalf("n=%d: lex annotation is not valid UTF-8", n)
				}
				if strings.HasSuffix(gotLexComment, " ") {
					t.Fatalf("n=%d: lex annotation ends with trailing space", n)
				}
				if n == 25_000 {
					wantLen := 2*n - 1
					if len(gotLexComment) != wantLen {
						t.Fatalf("n=%d: lex annotation len=%d, want exact untruncated %d", n, len(gotLexComment), wantLen)
					}
				} else if len(gotLexComment) < maxPendingCommentBytes-1 {
					t.Fatalf("n=%d: lex annotation len=%d unexpectedly short (want near cap %d)", n, len(gotLexComment), maxPendingCommentBytes)
				}
			}

			// Linear scaling check: doubling 50k -> 100k must stay well below
			// quadratic (4x); accept < 3x and fast absolute time (< 1s).
			checkRatio := func(label string, d25, d50, d100 time.Duration) {
				if d100 >= time.Second {
					t.Fatalf("%s(%s): t(100k)=%v >= 1s (t(25k)=%v, t(50k)=%v)", suffix.name, label, d100, d25, d50)
				}
				// Guard against near-zero sub-millisecond timer noise when
				// computing ratio; 100k of /*a*/ is 500 KB and always takes
				// measurable time, especially under -race.
				if d50 > 0 {
					ratio := float64(d100) / float64(d50)
					if ratio >= 3.0 {
						t.Errorf("%s(%s): non-linear scaling t(100k)/t(50k)=%.2f >= 3.0 (t(25k)=%v, t(50k)=%v, t(100k)=%v)",
							suffix.name, label, ratio, d25, d50, d100)
					}
				}
			}
			checkRatio("lex", lexDur[25_000], lexDur[50_000], lexDur[100_000])
			checkRatio("parse", parseDur[25_000], parseDur[50_000], parseDur[100_000])
		})
	}
}

func TestLexerBlockCommentAllocationBounds19250(t *testing.T) {
	// Pin deterministic allocation-count and byte bounds so reverting
	// strings.Builder (~1.25 GB for 50k /*a*/) or streaming
	// appendNormalizedComment (strings.Fields 50k slice) fails regardless of
	// host CPU speed.
	const (
		maxAllocs = 100
		maxBytes  = 512 << 10 // 512 KiB
	)
	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "50k_adjacent_block_comments",
			payload: strings.Repeat("/*a*/", 50_000) + "system { host-name fw1; }\n",
		},
		{
			name:    "50k_word_giant_block_comment",
			payload: "/* " + strings.Repeat("word ", 50_000) + "*/\nsystem { host-name fw1; }\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/lex", func(t *testing.T) {
			res := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					l := NewLexer(tc.payload)
					if tok := l.Next(); tok.Type != TokenIdentifier || tok.Value != "system" {
						b.Fatalf("got %s, want identifier(system)", tok)
					}
				}
			})
			allocs := res.AllocsPerOp()
			bytes := res.AllocedBytesPerOp()
			t.Logf("%s lex: %d allocs/op, %d B/op", tc.name, allocs, bytes)
			if allocs > maxAllocs {
				t.Fatalf("%s lex allocated %d times/op, want <= %d", tc.name, allocs, maxAllocs)
			}
			if bytes > maxBytes {
				t.Fatalf("%s lex allocated %d B/op, want <= %d", tc.name, bytes, maxBytes)
			}
		})

		t.Run(tc.name+"/parse", func(t *testing.T) {
			res := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					tree, errs := NewParser(tc.payload).Parse()
					if len(errs) > 0 || len(tree.Children) != 1 {
						b.Fatalf("parse failed: children=%d errs=%v", len(tree.Children), errs)
					}
				}
			})
			allocs := res.AllocsPerOp()
			bytes := res.AllocedBytesPerOp()
			t.Logf("%s parse: %d allocs/op, %d B/op", tc.name, allocs, bytes)
			if allocs > maxAllocs {
				t.Fatalf("%s parse allocated %d times/op, want <= %d", tc.name, allocs, maxAllocs)
			}
			if bytes > maxBytes {
				t.Fatalf("%s parse allocated %d B/op, want <= %d", tc.name, bytes, maxBytes)
			}
		})
	}
}

func TestLexerInterleavedBracketAndGiantBlockCommentBounded19250(t *testing.T) {
	// Interleaved brackets force multiple skipWhitespaceAndComments calls within
	// a single Next() call; the builder and cap must span the entire gap.
	interleaved := strings.Repeat("[/*a*/]", 50_000) + "system { host-name fw1; }\n"
	start := time.Now()
	tree, errs := NewParser(interleaved).Parse()
	elapsed := time.Since(start)
	if len(errs) > 0 {
		t.Fatalf("interleaved parse errors: %v", errs)
	}
	if elapsed >= time.Second {
		t.Fatalf("interleaved parse took %v, want < 1s", elapsed)
	}
	if len(tree.Children) != 1 {
		t.Fatalf("interleaved parse children=%d, want 1", len(tree.Children))
	}
	if len(tree.Children[0].Annotation) > maxPendingCommentBytes {
		t.Fatalf("interleaved annotation len=%d exceeds cap %d", len(tree.Children[0].Annotation), maxPendingCommentBytes)
	}

	// Single giant block comment with many whitespace-separated tokens must also
	// cap annotation retention without allocating an unbounded strings.Fields slice.
	giant := "/* " + strings.Repeat("word ", 50_000) + "*/\nsystem { host-name fw1; }\n"
	start = time.Now()
	tree, errs = NewParser(giant).Parse()
	elapsed = time.Since(start)
	if len(errs) > 0 {
		t.Fatalf("giant comment parse errors: %v", errs)
	}
	if elapsed >= time.Second {
		t.Fatalf("giant comment parse took %v, want < 1s", elapsed)
	}
	if len(tree.Children) != 1 {
		t.Fatalf("giant comment parse children=%d, want 1", len(tree.Children))
	}
	if len(tree.Children[0].Annotation) > maxPendingCommentBytes {
		t.Fatalf("giant comment annotation len=%d exceeds cap %d", len(tree.Children[0].Annotation), maxPendingCommentBytes)
	}
	if !strings.HasPrefix(tree.Children[0].Annotation, "word word word") {
		t.Fatalf("giant comment annotation prefix unexpected: %q", tree.Children[0].Annotation[:min(32, len(tree.Children[0].Annotation))])
	}
}

func TestLexerPeekMemoizationAndConsistency19250(t *testing.T) {
	// Repeated Peek() calls on a large comment gap must hit the single-token
	// lookahead cache instead of rescanning the gap every time.
	payload := strings.Repeat("/*a*/", 50_000) + "system;\n"
	l := NewLexer(payload)
	first := l.Peek()
	if first.Type != TokenIdentifier || first.Value != "system" {
		t.Fatalf("first Peek = %s, want identifier(system)", first)
	}
	ann, ok := l.LastGapComment()
	if !ok || len(ann) > maxPendingCommentBytes {
		t.Fatalf("LastGapComment after Peek: ok=%v len=%d", ok, len(ann))
	}
	if l.Position() != 0 {
		t.Fatalf("Position after Peek = %d, want 0", l.Position())
	}

	start := time.Now()
	for i := 0; i < 1000; i++ {
		tok := l.Peek()
		if tok != first {
			t.Fatalf("Peek #%d = %+v, want %+v", i, tok, first)
		}
	}
	if d := time.Since(start); d >= 250*time.Millisecond {
		t.Fatalf("1000 cached Peek() calls took %v, want < 250ms (cache miss?)", d)
	}

	// Next() immediately after Peek() over the 50k-comment gap must consume the
	// memoized token with zero allocations (proving no gap rescan).
	const nextRuns = 20
	peekedLexers := make([]*Lexer, nextRuns+1)
	for i := range peekedLexers {
		lp := NewLexer(payload)
		if tok := lp.Peek(); tok != first {
			t.Fatalf("pre-peek %d = %+v, want %+v", i, tok, first)
		}
		peekedLexers[i] = lp
	}
	idx := 0
	nextAllocs := testing.AllocsPerRun(nextRuns, func() {
		tok := peekedLexers[idx].Next()
		idx++
		if tok != first {
			t.Fatalf("cached Next() = %+v, want %+v", tok, first)
		}
	})
	if nextAllocs != 0 {
		t.Fatalf("Next() immediately after Peek() allocated %.1f times, want 0", nextAllocs)
	}

	// Next() must consume the memoized token and advance position while
	// preserving the exact annotation and line/column metadata.
	got := l.Next()
	if got != first {
		t.Fatalf("Next() = %+v, want %+v", got, first)
	}
	annAfterNext, okAfterNext := l.LastGapComment()
	if !okAfterNext || annAfterNext != ann {
		t.Fatalf("LastGapComment after Next: ok=%v match=%v", okAfterNext, annAfterNext == ann)
	}
	if l.Position() != len(payload)-len(";\n") {
		t.Fatalf("Position after Next = %d, want %d", l.Position(), len(payload)-len(";\n"))
	}
	if semi := l.Next(); semi.Type != TokenSemicolon {
		t.Fatalf("following token = %s, want ';'", semi)
	}
	if annSemi, hasSemi := l.LastGapComment(); hasSemi || annSemi != "" {
		t.Fatalf("LastGapComment after ';' = (%q, %v), want empty/false", annSemi, hasSemi)
	}

	// Peek + Next across brackets, endpoint literals, and gap-loss/gap-closed.
	l2 := NewLexer("/* lead */ a /* mid */ [ /* in */ b ] /* end */ [2001:db8::1]:51820 [] ;")
	if tok := l2.Peek(); tok.Value != "a" || l2.Position() != 0 || l2.InBracket() {
		t.Fatalf("peek a: tok=%+v pos=%d inBracket=%v", tok, l2.Position(), l2.InBracket())
	}
	if c, ok := l2.LastGapComment(); !ok || c != "lead" {
		t.Fatalf("peek a comment = (%q, %v), want (lead, true)", c, ok)
	}
	if tok := l2.Next(); tok.Value != "a" || l2.InBracket() {
		t.Fatalf("next a: tok=%+v inBracket=%v", tok, l2.InBracket())
	}
	if tok := l2.Peek(); tok.Value != "b" || l2.InBracket() || l2.PeekBracketDepth() != 1 {
		t.Fatalf("peek b: tok=%+v inBracket=%v peekDepth=%d", tok, l2.InBracket(), l2.PeekBracketDepth())
	}
	if c, ok := l2.LastGapComment(); !ok || c != "mid in" {
		t.Fatalf("peek b comment = (%q, %v), want ('mid in', true)", c, ok)
	}
	if tok := l2.Next(); tok.Value != "b" || !l2.InBracket() {
		t.Fatalf("next b: tok=%+v inBracket=%v", tok, l2.InBracket())
	}
	if tok := l2.Peek(); tok.Value != "[2001:db8::1]:51820" || !l2.LastGapClosed() || l2.PeekBracketDepth() != 0 {
		t.Fatalf("peek endpoint: tok=%+v gapClosed=%v peekDepth=%d", tok, l2.LastGapClosed(), l2.PeekBracketDepth())
	}
	if c, ok := l2.LastGapComment(); !ok || c != "end" {
		t.Fatalf("peek endpoint comment = (%q, %v), want (end, true)", c, ok)
	}
	if tok := l2.Next(); tok.Value != "[2001:db8::1]:51820" || l2.InBracket() || !l2.LastGapClosed() {
		t.Fatalf("next endpoint: tok=%+v inBracket=%v gapClosed=%v", tok, l2.InBracket(), l2.LastGapClosed())
	}
	if tok := l2.Peek(); tok.Type != TokenSemicolon || !l2.LastGapLoss() || !l2.LastGapClosed() {
		t.Fatalf("peek ';': tok=%+v gapLoss=%v gapClosed=%v", tok, l2.LastGapLoss(), l2.LastGapClosed())
	}
	if tok := l2.Next(); tok.Type != TokenSemicolon || !l2.LastGapLoss() {
		t.Fatalf("next ';': tok=%+v gapLoss=%v", tok, l2.LastGapLoss())
	}
}

func TestLexerUnterminatedBlockCommentAfterCap19250(t *testing.T) {
	// Exceed maxPendingCommentBytes with multiline block comments, then leave
	// a final block comment unterminated. The lexer must still scan to EOF,
	// track exact line/column numbers, and report TokenError/ParseError.
	const lines = 40_000
	payload := strings.Repeat("/*a*/\n", lines) + "  /* unterminated"

	l := NewLexer(payload)
	p1 := l.Peek()
	p2 := l.Peek()
	if p1 != p2 {
		t.Fatalf("repeated Peek mismatch: %+v vs %+v", p1, p2)
	}
	if p1.Type != TokenError || p1.Value != "unterminated block comment" {
		t.Fatalf("Peek = %+v, want unterminated block comment error", p1)
	}
	if p1.Line != lines+1 || p1.Column != 3 {
		t.Fatalf("Peek error pos = %d:%d, want %d:3", p1.Line, p1.Column, lines+1)
	}
	n1 := l.Next()
	if n1 != p1 {
		t.Fatalf("Next = %+v, want %+v", n1, p1)
	}
	if eof := l.Next(); eof.Type != TokenEOF {
		t.Fatalf("Next after unterminated comment error = %+v, want EOF", eof)
	}

	_, errs := NewParser(payload).Parse()
	if len(errs) == 0 {
		t.Fatal("Parse accepted unterminated block comment after cap")
	}
	if errs[0].Line != lines+1 || errs[0].Column != 3 {
		t.Fatalf("ParseError pos = %d:%d, want %d:3 (msg=%q)", errs[0].Line, errs[0].Column, lines+1, errs[0].Message)
	}
}

func TestLexerBlockCommentNormalizationAndUTF8Truncation19250(t *testing.T) {
	// Normal #15718 normalization: single, multi-comment, whitespace-only,
	// tabs/newlines, and Unicode whitespace (\u00a0) match strings.Fields join
	// and survive Format()->Parse() round-trip.
	input := "/*   first\t\ncomment  */\n/*   */\n/* second\u00a0part */\nsystem {\n    /*   leaf\n    note */\n    host-name fw1;\n}\n"
	tree, errs := NewParser(input).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse normal annotations: %v", errs)
	}
	if got := tree.Children[0].Annotation; got != "first comment second part" {
		t.Fatalf("container Annotation = %q, want %q", got, "first comment second part")
	}
	if got := tree.Children[0].Children[0].Annotation; got != "leaf note" {
		t.Fatalf("leaf Annotation = %q, want %q", got, "leaf note")
	}
	rt, errs := NewParser(tree.Format()).Parse()
	if len(errs) > 0 {
		t.Fatalf("round-trip parse: %v", errs)
	}
	if rt.Children[0].Annotation != "first comment second part" || rt.Children[0].Children[0].Annotation != "leaf note" {
		t.Fatalf("round-trip annotations mismatch: container=%q leaf=%q",
			rt.Children[0].Annotation, rt.Children[0].Children[0].Annotation)
	}

	// Whitespace-only comment must not set hasComment.
	lEmpty := NewLexer("/* \t\n */ system;")
	lEmpty.Next()
	if c, ok := lEmpty.LastGapComment(); ok || c != "" {
		t.Fatalf("whitespace-only comment: got (%q, %v), want ('', false)", c, ok)
	}

	// UTF-8 rune boundary at maxPendingCommentBytes: a 4-byte rune straddling
	// the cap must not be split, must leave valid UTF-8, and must latch the cap
	// so a subsequent comment is NOT spliced after the truncated rune.
	prefix := strings.Repeat("x", maxPendingCommentBytes-2)
	utf8Input := "/* " + prefix + "😀 */ /* tail */ system;"
	lUTF8 := NewLexer(utf8Input)
	tok := lUTF8.Next()
	if tok.Type != TokenIdentifier || tok.Value != "system" {
		t.Fatalf("utf8 lex token = %+v, want system", tok)
	}
	ann, ok := lUTF8.LastGapComment()
	if !ok {
		t.Fatal("utf8 lex LastGapComment has=false, want true")
	}
	if len(ann) > maxPendingCommentBytes {
		t.Fatalf("utf8 annotation len=%d exceeds cap %d", len(ann), maxPendingCommentBytes)
	}
	if !utf8.ValidString(ann) {
		t.Fatal("utf8 annotation split a multi-byte rune")
	}
	if ann != prefix {
		t.Fatalf("utf8 annotation len=%d, want exact prefix len=%d (must not splice 'tail')", len(ann), len(prefix))
	}

	// Pin the needSpace == true && cut == 0 dangling-space guard: when a space
	// separator plus a 4-byte rune cannot fit in the remaining 3 bytes, neither
	// a trailing space nor a split rune is emitted, and the cap latches so
	// subsequent comments are not spliced.
	prefixSpace := strings.Repeat("x", maxPendingCommentBytes-3)
	utf8SpaceInput := "/* " + prefixSpace + " 😀 */ /* tail */ system;"
	lUTF8Space := NewLexer(utf8SpaceInput)
	tok = lUTF8Space.Next()
	if tok.Type != TokenIdentifier || tok.Value != "system" {
		t.Fatalf("utf8-space lex token = %+v, want system", tok)
	}
	annSpace, okSpace := lUTF8Space.LastGapComment()
	if !okSpace {
		t.Fatal("utf8-space lex LastGapComment has=false, want true")
	}
	if len(annSpace) > maxPendingCommentBytes {
		t.Fatalf("utf8-space annotation len=%d exceeds cap %d", len(annSpace), maxPendingCommentBytes)
	}
	if !utf8.ValidString(annSpace) {
		t.Fatal("utf8-space annotation split a multi-byte rune")
	}
	if strings.HasSuffix(annSpace, " ") {
		t.Fatal("utf8-space annotation left a dangling trailing space")
	}
	if annSpace != prefixSpace {
		t.Fatalf("utf8-space annotation len=%d, want exact prefix len=%d (must not emit trailing space or splice 'tail')",
			len(annSpace), len(prefixSpace))
	}
}
