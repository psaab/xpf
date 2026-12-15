package refactoraudit

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// rustVis strips ANY Rust visibility prefix.
//
// #6937: this was a hardcoded list — "pub ", "pub(crate) ", "pub(super) ",
// "pub(in crate) " — and it silently missed `pub(in crate::afxdp)`, which
// is how `ForwardingState` (one of the two god-structs the issue was filed
// about) produced NO ROW AT ALL. Not a wrong count: absent, with no error.
//
// An unreadable declaration must never be indistinguishable from an absent
// one, which is why TestRustScannerSeesPubInPathStructs6937 pins this exact
// shape.
var rustVis = regexp.MustCompile(`^pub(\s*\([^)]*\))?\s+`)

// RustStructs is the Rust half of the #6937 signal.
//
// Rust has no AST available here the way go/ast is, so this is a token- and
// delimiter-tracking scanner rather than a full parser. It is deliberately
// conservative: a shape it cannot read confidently is SKIPPED rather than
// guessed at, because a wrong distinct-type count on a real struct is
// worse than an absent row.
//
// What it counts: top-level brace structs (`struct Name { ... }` at brace
// depth 0), accumulating each complete field declaration (`name: Type`) up
// to its top-level comma or closing brace so multi-line formatting (wrapping
// after `:`, nested multi-line generics with trailing commas, multi-line
// attributes, inline comments) produces identical field and distinct-type
// counts to single-line formatting (#19836). What it skips: tuple structs
// (`struct P(u32, u32);`), unit structs (`struct M;`), anything inside a
// `fn`/`impl`/`mod` block, and nested brace interiors.
func RustStructs(root string, audited func(relPath string) bool) ([]StructRow, error) {
	var rows []StructRow
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".rs") {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil || !audited(rel) {
			return nil
		}
		src, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		rows = append(rows, scanRustStructs(src, rel)...)
		return nil
	})
	return rows, err
}

func scanRustStructs(src []byte, rel string) []StructRow {
	var rows []StructRow
	var headerBuf strings.Builder
	depth := 0
	parenDepth := 0
	bracketDepth := 0
	angleDepth := 0
	var angleStack []int

	pushAngle := func() {
		angleStack = append(angleStack, angleDepth)
		angleDepth = 0
	}
	popAngle := func() {
		if n := len(angleStack); n > 0 {
			angleDepth = angleStack[n-1]
			angleStack = angleStack[:n-1]
		} else {
			angleDepth = 0
		}
	}
	resetHeader := func() {
		headerBuf.Reset()
		angleDepth = 0
		angleStack = angleStack[:0]
	}

	for i := 0; i < len(src); {
		b := src[i]

		// Line comment: //...\n
		if b == '/' && i+1 < len(src) && src[i+1] == '/' {
			i = skipRustLineComment(src, i)
			if depth == 0 {
				headerBuf.WriteByte(' ')
			}
			continue
		}
		// Nested block comment: /* ... */
		if b == '/' && i+1 < len(src) && src[i+1] == '*' {
			i = skipRustBlockComment(src, i)
			if depth == 0 {
				headerBuf.WriteByte(' ')
			}
			continue
		}
		// Top-level outer/inner attributes (#[...] / #![...]).
		if depth == 0 && parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 && b == '#' {
			if end, ok := skipRustAttribute(src, i); ok {
				headerBuf.WriteByte(' ')
				i = end
				continue
			}
		}
		// Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
		if end, ok := rawRustStringEnd(src, i); ok {
			if depth == 0 {
				headerBuf.Write(src[i:end])
			}
			i = end
			continue
		}
		// Normal / byte / C string literal.
		if b == '"' {
			end := skipRustStringLiteral(src, i)
			if depth == 0 {
				headerBuf.Write(src[i:end])
			}
			i = end
			continue
		}
		// Char literal (distinct from lifetime 'a).
		if b == '\'' {
			if end, ok := charRustLiteralEnd(src, i); ok {
				if depth == 0 {
					headerBuf.Write(src[i:end])
				}
				i = end
				continue
			}
		}
		// Arrows `->` and `=>` contain `>` but are NOT closing angle brackets.
		if (b == '-' || b == '=') && i+1 < len(src) && src[i+1] == '>' {
			if depth == 0 {
				headerBuf.WriteByte(b)
				headerBuf.WriteByte('>')
			}
			i += 2
			continue
		}

		switch b {
		case '(':
			if depth == 0 {
				pushAngle()
				parenDepth++
				headerBuf.WriteByte(b)
			}
			i++
		case ')':
			if depth == 0 {
				if parenDepth > 0 {
					parenDepth--
					popAngle()
				}
				headerBuf.WriteByte(b)
			}
			i++
		case '[':
			if depth == 0 {
				pushAngle()
				bracketDepth++
				headerBuf.WriteByte(b)
			}
			i++
		case ']':
			if depth == 0 {
				if bracketDepth > 0 {
					bracketDepth--
					popAngle()
				}
				headerBuf.WriteByte(b)
			}
			i++
		case '<':
			if depth == 0 {
				angleDepth++
				headerBuf.WriteByte(b)
			}
			i++
		case '>':
			if depth == 0 {
				if angleDepth > 0 {
					angleDepth--
				}
				headerBuf.WriteByte(b)
			}
			i++
		case ';':
			if depth == 0 && parenDepth == 0 && bracketDepth == 0 {
				resetHeader()
			} else if depth == 0 {
				headerBuf.WriteByte(b)
			}
			i++
		case '{':
			if depth == 0 && parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
				name, ok := rustStructHeader(headerBuf.String())
				resetHeader()
				if ok {
					nextIdx, fields, types := parseRustStructBody(src, i+1)
					rows = append(rows, StructRow{
						Name:          name,
						Path:          rel,
						Fields:        fields,
						DistinctTypes: len(types),
					})
					i = nextIdx
					continue
				}
				pushAngle()
				depth++
				i++
			} else {
				if depth == 0 {
					pushAngle()
				}
				depth++
				i++
			}
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 {
					popAngle()
					if parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
						resetHeader()
					}
				}
			}
			i++
		default:
			if depth == 0 {
				headerBuf.WriteByte(b)
			}
			i++
		}
	}
	return rows
}

// parseRustStructBody scans the body of a brace struct starting immediately
// after its opening '{' and returns the byte index immediately after its
// matching '}' along with the struct's field count and canonical distinct types.
func parseRustStructBody(src []byte, start int) (int, int, map[string]struct{}) {
	var fieldBuf strings.Builder
	fields := 0
	types := map[string]struct{}{}

	braceDepth := 0
	parenDepth := 0
	bracketDepth := 0
	angleDepth := 0
	var angleStack []int

	pushAngle := func() {
		angleStack = append(angleStack, angleDepth)
		angleDepth = 0
	}
	popAngle := func() {
		if n := len(angleStack); n > 0 {
			angleDepth = angleStack[n-1]
			angleStack = angleStack[:n-1]
		} else {
			angleDepth = 0
		}
	}

	flushField := func() {
		decl := fieldBuf.String()
		fieldBuf.Reset()
		if _, typ, ok := rustField(decl); ok {
			fields++
			types[typ] = struct{}{}
		}
	}

	for i := start; i < len(src); {
		b := src[i]

		// Line comment.
		if b == '/' && i+1 < len(src) && src[i+1] == '/' {
			i = skipRustLineComment(src, i)
			fieldBuf.WriteByte(' ')
			continue
		}
		// Nested block comment.
		if b == '/' && i+1 < len(src) && src[i+1] == '*' {
			i = skipRustBlockComment(src, i)
			fieldBuf.WriteByte(' ')
			continue
		}
		// Top-level field/inner attribute (#[...] or #![...]).
		if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 && b == '#' {
			if end, ok := skipRustAttribute(src, i); ok {
				fieldBuf.WriteByte(' ')
				i = end
				continue
			}
		}
		// Raw string literal.
		if end, ok := rawRustStringEnd(src, i); ok {
			fieldBuf.Write(src[i:end])
			i = end
			continue
		}
		// Normal string literal.
		if b == '"' {
			end := skipRustStringLiteral(src, i)
			fieldBuf.Write(src[i:end])
			i = end
			continue
		}
		// Char literal (distinct from lifetime 'a).
		if b == '\'' {
			if end, ok := charRustLiteralEnd(src, i); ok {
				fieldBuf.Write(src[i:end])
				i = end
				continue
			}
		}
		// Arrows `->` and `=>` contain `>` but are NOT closing angle brackets.
		if (b == '-' || b == '=') && i+1 < len(src) && src[i+1] == '>' {
			fieldBuf.WriteByte(b)
			fieldBuf.WriteByte('>')
			i += 2
			continue
		}

		switch b {
		case '(':
			pushAngle()
			parenDepth++
			fieldBuf.WriteByte(b)
			i++
		case ')':
			if parenDepth > 0 {
				parenDepth--
				popAngle()
			}
			fieldBuf.WriteByte(b)
			i++
		case '[':
			pushAngle()
			bracketDepth++
			fieldBuf.WriteByte(b)
			i++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
				popAngle()
			}
			fieldBuf.WriteByte(b)
			i++
		case '{':
			pushAngle()
			braceDepth++
			fieldBuf.WriteByte(b)
			i++
		case '}':
			if braceDepth == 0 {
				flushField()
				return i + 1, fields, types
			}
			braceDepth--
			popAngle()
			fieldBuf.WriteByte(b)
			i++
		case '<':
			angleDepth++
			fieldBuf.WriteByte(b)
			i++
		case '>':
			if angleDepth > 0 {
				angleDepth--
			}
			fieldBuf.WriteByte(b)
			i++
		case ',':
			if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 && angleDepth == 0 {
				flushField()
			} else {
				fieldBuf.WriteByte(b)
			}
			i++
		default:
			fieldBuf.WriteByte(b)
			i++
		}
	}

	flushField()
	return len(src), fields, types
}

// rustStructHeader matches a brace-struct header accumulated before '{'.
// Tuple and unit structs never reach '{' at top level; headers with '('
// before the struct name end are also rejected defensively.
func rustStructHeader(header string) (string, bool) {
	s := strings.TrimSpace(wsRun.ReplaceAllString(header, " "))
	s = strings.TrimPrefix(rustVis.ReplaceAllString(s, ""), "default ")
	if !strings.HasPrefix(s, "struct ") {
		return "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(s, "struct "))
	if rest == "" {
		return "", false
	}
	name, after := cutRustIdent(rest)
	if name == "" {
		return "", false
	}
	after = strings.TrimSpace(after)
	if strings.HasPrefix(after, "(") {
		return "", false
	}
	return name, true
}

// rustField matches a complete accumulated `name: Type` field declaration
// (stripped of comments, attributes, and trailing field comma) and returns
// the field name and canonicalized type string.
func rustField(decl string) (string, string, bool) {
	// Strip visibility BEFORE splitting on the colon. #6937: a
	// `pub(in crate::afxdp)` prefix CONTAINS `::`, so splitting first put
	// the separator inside the visibility path — the name parsed as
	// "pub(in crate", failed the identifier check, and the field was
	// dropped.
	s := strings.TrimSpace(wsRun.ReplaceAllString(decl, " "))
	if s == "" {
		return "", "", false
	}
	s = strings.TrimSuffix(s, ",")
	s = rustVis.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)

	// Find the single `:` separating field name from type (never `::`,
	// which prevented a wrapped continuation like `std::sync::Arc<...>`
	// from ever being mistaken for a field named `std` — #19836).
	colon := -1
	for i := 0; i < len(s); i++ {
		if s[i] != ':' {
			continue
		}
		if i+1 < len(s) && s[i+1] == ':' {
			i++
			continue
		}
		colon = i
		break
	}
	if colon <= 0 {
		return "", "", false
	}

	name := strings.TrimSpace(s[:colon])
	if !isRustIdent(name) {
		return "", "", false
	}
	rawType := strings.TrimSpace(s[colon+1:])
	if rawType == "" {
		return "", "", false
	}
	typ := canonicalizeRustType(rawType)
	if typ == "" {
		return "", "", false
	}
	return name, typ, true
}

func isRustFnKeyword(tok string) bool {
	switch tok {
	case "fn", "Fn", "FnMut", "FnOnce", "AsyncFn", "AsyncFnMut", "AsyncFnOnce":
		return true
	default:
		return false
	}
}

// canonicalizeRustType normalizes whitespace and formatting-only trailing
// commas in a Rust type so single-line and rustfmt-wrapped writings of the
// same type hash to the exact same key (#19836).
func canonicalizeRustType(raw string) string {
	toks := tokenizeRustType(raw)
	if len(toks) == 0 {
		return ""
	}

	// Pass 1: track all nested delimiters (`(`, `[`, `{`, `<`) on a unified
	// stack so commas inside nested generics/arrays/blocks never increment an
	// enclosing tuple's comma count. Drop formatting-only trailing commas
	// before `>`, `]`, and multi-element / fn-arg `)`, while keeping the
	// load-bearing comma in a 1-tuple `(T,)`.
	type delimFrame struct {
		open     string
		isFnArgs bool
		commas   int
	}
	var stack []delimFrame
	popHard := func(open string) {
		for j := len(stack) - 1; j >= 0; j-- {
			if stack[j].open == open {
				stack = stack[:j]
				return
			}
			if stack[j].open != "<" {
				return
			}
		}
	}
	kept := make([]string, 0, len(toks))

	for i, tok := range toks {
		switch tok {
		case "(":
			isFn := len(kept) > 0 && isRustFnKeyword(kept[len(kept)-1])
			stack = append(stack, delimFrame{open: "(", isFnArgs: isFn})
			kept = append(kept, tok)
		case ")", "]", "}":
			switch tok {
			case ")":
				popHard("(")
			case "]":
				popHard("[")
			case "}":
				popHard("{")
			}
			kept = append(kept, tok)
		case "[", "{", "<":
			stack = append(stack, delimFrame{open: tok})
			kept = append(kept, tok)
		case ">":
			if len(stack) > 0 && stack[len(stack)-1].open == "<" {
				stack = stack[:len(stack)-1]
			}
			kept = append(kept, tok)
		case ",":
			next := ""
			if i+1 < len(toks) {
				next = toks[i+1]
			}
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				top.commas++
				if top.open == "<" && next == ">" {
					continue
				}
				if top.open == "[" && next == "]" {
					continue
				}
				if top.open == "(" && next == ")" && (top.isFnArgs || top.commas > 1) {
					continue
				}
			} else if next == ">" || next == "]" {
				continue
			}
			kept = append(kept, tok)
		default:
			kept = append(kept, tok)
		}
	}

	// Pass 2: join tokens with canonical spacing.
	var b strings.Builder
	for i, tok := range kept {
		if i > 0 && rustTypeNeedsSpace(kept[i-1], tok) {
			b.WriteByte(' ')
		}
		b.WriteString(tok)
	}
	return b.String()
}

func rustTypeNeedsSpace(prev, cur string) bool {
	// Never space around path separator `::`.
	if prev == "::" || cur == "::" {
		return false
	}
	// Never space after opening delimiters or unary reference/pointer prefixes.
	switch prev {
	case "<", "(", "[", "{", "&", "*":
		return false
	}
	// Never space before closing delimiters or separators.
	switch cur {
	case ">", ")", "]", "}", ",", ";":
		return false
	}
	// Always space after `,` and `;`.
	if prev == "," || prev == ";" {
		return true
	}
	// Always space around arrows and binary type operators.
	switch prev {
	case "->", "=>", "+", "=":
		return true
	}
	switch cur {
	case "->", "=>", "+", "=":
		return true
	}
	// `<` attaches to its type/path/for (`Arc<T>`, `for<'a>`), except after
	// keywords that precede a qualified path (`mut <T as A>::B`).
	if cur == "<" {
		switch prev {
		case "mut", "const", "dyn", "impl", "as":
			return true
		default:
			return false
		}
	}
	// `(` attaches to fn/Fn* traits, otherwise separates from keywords.
	if cur == "(" {
		if isRustFnKeyword(prev) {
			return false
		}
		switch prev {
		case "mut", "const", "dyn", "impl", "as":
			return true
		default:
			return false
		}
	}
	// `[` attaches after `&`/`*` (handled above) and separates from keywords (`mut [u8]`).
	if cur == "[" {
		switch prev {
		case "mut", "const", "dyn", "impl", "as":
			return true
		default:
			return false
		}
	}
	// `&` or `*` after a keyword (`mut &T`, `impl &T`) needs a space.
	if cur == "&" || cur == "*" {
		switch prev {
		case "mut", "const", "dyn", "impl", "as":
			return true
		default:
			return false
		}
	}
	// Default: separate adjacent words/lifetimes/closing-delimiters-before-word
	// (e.g. `dyn Fn`, `'a mut T`, `for<'a> fn(...)`, `*const u8`).
	return true
}

func tokenizeRustType(raw string) []string {
	src := []byte(raw)
	var toks []string
	for i := 0; i < len(src); {
		b := src[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			i++
			continue
		}
		// Raw string literal.
		if end, ok := rawRustStringEnd(src, i); ok {
			toks = append(toks, string(src[i:end]))
			i = end
			continue
		}
		// String literal.
		if b == '"' {
			end := skipRustStringLiteral(src, i)
			toks = append(toks, string(src[i:end]))
			i = end
			continue
		}
		// Char literal or lifetime `'a` / `'static` / `'_`.
		if b == '\'' {
			if end, ok := charRustLiteralEnd(src, i); ok {
				toks = append(toks, string(src[i:end]))
				i = end
				continue
			}
			j := i + 1
			for j < len(src) && isRustIdentContinue(src[j]) {
				j++
			}
			toks = append(toks, string(src[i:j]))
			i = j
			continue
		}
		// Raw identifier `r#ident`.
		if b == 'r' && i+2 < len(src) && src[i+1] == '#' && isRustIdentStart(src[i+2]) {
			j := i + 3
			for j < len(src) && isRustIdentContinue(src[j]) {
				j++
			}
			toks = append(toks, string(src[i:j]))
			i = j
			continue
		}
		// Multi-character operators / separators.
		if i+1 < len(src) {
			two := string(src[i : i+2])
			if two == "::" || two == "->" || two == "=>" {
				toks = append(toks, two)
				i += 2
				continue
			}
		}
		// Identifier or numeric literal.
		if isRustIdentStart(b) || (b >= '0' && b <= '9') {
			j := i + 1
			for j < len(src) && isRustIdentContinue(src[j]) {
				j++
			}
			toks = append(toks, string(src[i:j]))
			i = j
			continue
		}
		// Single-character punctuation.
		toks = append(toks, string(b))
		i++
	}
	return toks
}

func skipRustLineComment(src []byte, i int) int {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	return i
}

func skipRustBlockComment(src []byte, i int) int {
	depth := 1
	i += 2
	for i < len(src) && depth > 0 {
		if src[i] == '/' && i+1 < len(src) && src[i+1] == '*' {
			depth++
			i += 2
			continue
		}
		if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
			depth--
			i += 2
			continue
		}
		i++
	}
	return i
}

func skipRustAttribute(src []byte, i int) (int, bool) {
	if i >= len(src) || src[i] != '#' {
		return 0, false
	}
	j := i + 1
	if j < len(src) && src[j] == '!' {
		j++
	}
	for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
		j++
	}
	if j >= len(src) || src[j] != '[' {
		return 0, false
	}
	depth := 1
	j++
	for j < len(src) && depth > 0 {
		b := src[j]
		if b == '/' && j+1 < len(src) && src[j+1] == '/' {
			j = skipRustLineComment(src, j)
			continue
		}
		if b == '/' && j+1 < len(src) && src[j+1] == '*' {
			j = skipRustBlockComment(src, j)
			continue
		}
		if end, ok := rawRustStringEnd(src, j); ok {
			j = end
			continue
		}
		if b == '"' {
			j = skipRustStringLiteral(src, j)
			continue
		}
		if b == '\'' {
			if end, ok := charRustLiteralEnd(src, j); ok {
				j = end
				continue
			}
		}
		switch b {
		case '[':
			depth++
		case ']':
			depth--
		}
		j++
	}
	return j, true
}

func rawRustStringEnd(src []byte, i int) (int, bool) {
	if i > 0 && isRustIdentContinue(src[i-1]) {
		return 0, false
	}
	j := i
	switch {
	case src[j] == 'r':
		j++
	case (src[j] == 'b' || src[j] == 'c') && j+1 < len(src) && src[j+1] == 'r':
		j += 2
	default:
		return 0, false
	}
	hashes := 0
	for j < len(src) && src[j] == '#' {
		hashes++
		j++
	}
	if j >= len(src) || src[j] != '"' {
		return 0, false
	}
	j++ // consume opening '"'
	for j < len(src) {
		if src[j] == '"' {
			k := 0
			for k < hashes && j+1+k < len(src) && src[j+1+k] == '#' {
				k++
			}
			if k == hashes {
				return j + 1 + hashes, true
			}
		}
		j++
	}
	return len(src), true
}

func skipRustStringLiteral(src []byte, i int) int {
	i++ // consume opening '"'
	for i < len(src) {
		if src[i] == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if src[i] == '"' {
			return i + 1
		}
		i++
	}
	return len(src)
}

func charRustLiteralEnd(src []byte, i int) (int, bool) {
	if i+2 >= len(src) || src[i] != '\'' {
		return 0, false
	}
	if src[i+1] == '\\' {
		j := i + 3
		for j < len(src) && src[j] != '\n' {
			if src[j] == '\'' {
				return j + 1, true
			}
			j++
		}
		return 0, false
	}
	if src[i+1] == '\'' || src[i+1] == '\n' {
		return 0, false
	}
	_, size := utf8.DecodeRune(src[i+1:])
	if size > 0 && i+1+size < len(src) && src[i+1+size] == '\'' {
		return i + 1 + size + 1, true
	}
	return 0, false
}

func isRustIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isRustIdentContinue(b byte) bool {
	return isRustIdentStart(b) || (b >= '0' && b <= '9')
}

func cutRustIdent(s string) (string, string) {
	start := 0
	if strings.HasPrefix(s, "r#") {
		start = 2
	}
	if start >= len(s) || !isRustIdentStart(s[start]) {
		return "", s
	}
	j := start + 1
	for j < len(s) && isRustIdentContinue(s[j]) {
		j++
	}
	return s[:j], s[j:]
}

func isRustIdent(s string) bool {
	if s == "" {
		return false
	}
	ident, rest := cutRustIdent(s)
	return ident != "" && rest == ""
}
