// Package config implements the Junos configuration parser and data model.
package config

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxPendingCommentBytes caps the normalized block-comment annotation bytes
// retained for a single inter-token gap (#19250). Remaining comments in the
// gap are still lexed (so closing delimiters, unterminated-comment errors,
// and line/column tracking stay exact), keeping per-gap memory O(1) and scan
// time O(N).
const maxPendingCommentBytes = 64 << 10

// TokenType represents the type of a lexer token.
type TokenType int

const (
	TokenLBrace     TokenType = iota // {
	TokenRBrace                      // }
	TokenSemicolon                   // ;
	TokenIdentifier                  // unquoted word
	TokenString                      // "quoted string"
	TokenPipe                        // |
	TokenEOF
	TokenError
)

func (t TokenType) String() string {
	switch t {
	case TokenLBrace:
		return "'{'"
	case TokenRBrace:
		return "'}'"
	case TokenSemicolon:
		return "';'"
	case TokenIdentifier:
		return "identifier"
	case TokenString:
		return "string"
	case TokenPipe:
		return "'|'"
	case TokenEOF:
		return "EOF"
	case TokenError:
		return "error"
	default:
		return "unknown"
	}
}

// Token is a single lexer token.
type Token struct {
	Type   TokenType
	Value  string
	Line   int
	Column int
}

func (t Token) String() string {
	if t.Type == TokenIdentifier || t.Type == TokenString {
		return fmt.Sprintf("%s(%q)", t.Type, t.Value)
	}
	return t.Type.String()
}

// peekCache memoizes a single lookahead token and its post-token lexer state
// (#19250). Without this, repeated Peek() calls on the same gap (for example
// parseStatements -> parseStatement -> parseKeys -> Next, or repeated Peek()
// calls on a terminator) rescan the entire leading whitespace/comment gap
// multiple times.
type peekCache struct {
	valid        bool
	tok          Token
	pos          int
	line         int
	column       int
	pending      *Token
	bracketDepth int
	tokInBracket bool
	gapLoss      bool
	gapClosed    bool
	comment      string
	hasComment   bool
}

// Lexer tokenizes Junos configuration text.
type Lexer struct {
	input  string
	pos    int
	line   int
	column int
	// pending holds a TokenError produced while skipping whitespace and
	// comments (an unterminated block comment) that must be surfaced by the
	// next call to Next. skipWhitespaceAndComments cannot return a token, so
	// the error is stashed here and drained at the top of Next.
	pending *Token
	// bracketDepth counts the '[' the skip loop has consumed and not yet
	// balanced with a ']'. The lexer still STRIPS the delimiters (#2419) —
	// this only records, for the token about to be returned, whether it was
	// authored INSIDE a bracket list.
	//
	// #6668: the flat-set language has no other way to say where one node's
	// key group ends. `set <parent> a b c` is re-split by SetPath at the
	// schema's arity, so a CONTAINER node carrying more keys than its arity
	// (`interfaces [ ge-0/0/0 ge-0/0/1 ] { ... }`) cannot be written down at
	// all: the surplus members are demoted to a leaf keyword and the body is
	// re-parented under them. Preserving the bracket lets the replay put the
	// boundary back exactly where it was authored.
	bracketDepth int
	// tokInBracket is bracketDepth > 0 as of the token most recently returned
	// by Next — OR the gap-loss mark when the preceding gap stripped
	// tokenless brackets (see gapLoss). It is sampled after the skip loop,
	// so it describes THAT token and not the lexer's current position.
	tokInBracket bool
	// gapLoss records whether the gap most recently scanned by Next (or by
	// Peek's internal Next) stripped tokenless brackets: an empty `[]` pair,
	// including the POSIX `[]...]` char-class head, or a stray `]` at depth
	// zero. It is sampled into tokInBracket for the token the gap precedes,
	// and ALSO persists after the return so a span-end check can ask about a
	// TRAILING gap. Reset at every Next entry; Peek deliberately does NOT
	// restore it (see Peek).
	gapLoss bool
	// gapClosed records a real closing `]` in the most recently scanned gap.
	// Like gapLoss, it survives Peek so parsers can inspect the terminating
	// semicolon's/EOF's gap without consuming the terminator.
	gapClosed bool
	// peekBracketDepth is the depth after the last token and its leading gap
	// were scanned by Peek, before Peek restores the lexer's position.
	peekBracketDepth int
	// pendingComment is the normalized text of the block comments most
	// recently skipped in a gap, in source order (#15718), capped at
	// maxPendingCommentBytes (#19250).
	pendingComment string
	hasComment     bool
	// peeked holds the memoized single-token lookahead populated by Peek and
	// consumed/invalidated by Next (#19250).
	peeked peekCache
}

// InBracket reports whether the token most recently returned by Next was
// authored inside a `[ ... ]` list. It ALSO reports true when the token
// follows a gap in which brackets were stripped tokenlessly — an empty `[]`
// pair (including the POSIX `[]...]` char-class head) or a stray `]` at
// depth zero (#9881): those delimiters vanish leaving no inside token, so
// the following token carries the loss instead. Balanced, non-empty lists
// never mark this way — their delimiters always have a token between them.
// It is only meaningful immediately after a Next that returned an identifier
// or string; callers that do not need the grouping ignore it, which is every
// caller predating #6668.
func (l *Lexer) InBracket() bool { return l.tokInBracket }

// LastGapLoss reports whether the most recently scanned gap — the one just
// before the token Peek returned, or just before the EOF/semicolon that
// ended the loop — stripped tokenless brackets (#9881). Span-end checks
// (parseKeys, ParseSetVerbGrouped) taint the span's last key with it, so a
// trailing `[]` or stray `]` cannot silently narrow a value. Meaningful only
// immediately after the Peek/Next that scanned the span-ending gap.
func (l *Lexer) LastGapLoss() bool { return l.gapLoss }

// LastGapClosed reports whether the most recently scanned gap consumed a real
// closing `]`. Unlike LastGapLoss, this is positive structural evidence that
// an opened list ended; a stray close never sets it.
func (l *Lexer) LastGapClosed() bool { return l.gapClosed }

// PeekBracketDepth reports bracket depth after the last token scanned by Peek.
// Peek restores the live depth, so span parsers use this projected value to
// distinguish balanced key spans from a list that remains open at `;` or EOF.
func (l *Lexer) PeekBracketDepth() int { return l.peekBracketDepth }

// LastGapComment returns the normalized block-comment text skipped in
// the most recently scanned gap (#15718); like LastGapLoss it survives Peek.
func (l *Lexer) LastGapComment() (string, bool) { return l.pendingComment, l.hasComment }

// Position returns the lexer's current byte offset into the input
// (#15759). Callers that consumed a known number of tokens can slice
// the original text at this offset to recover the unconsumed tail
// byte-for-byte instead of re-joining token values.
func (l *Lexer) Position() int { return l.pos }

// NewLexer creates a new Lexer for the given input string.
func NewLexer(input string) *Lexer {
	return &Lexer{
		input:  input,
		line:   1,
		column: 1,
	}
}

// Next returns the next token, advancing the position.
func (l *Lexer) Next() Token {
	if l.peeked.valid {
		p := l.peeked
		l.peeked = peekCache{}
		l.pos = p.pos
		l.line = p.line
		l.column = p.column
		l.pending = p.pending
		l.bracketDepth = p.bracketDepth
		l.tokInBracket = p.tokInBracket
		l.gapLoss = p.gapLoss
		l.gapClosed = p.gapClosed
		l.pendingComment = p.comment
		l.hasComment = p.hasComment
		return p.tok
	}
	return l.nextUncached()
}

func (l *Lexer) nextUncached() Token {
	// Gap-loss state is recomputed from scratch on every call (see gapLoss):
	// whatever a previous gap (or a Peek's internal scan) recorded is dead
	// the moment a new scan starts.
	l.gapLoss = false
	l.gapClosed = false
	l.pendingComment = ""
	l.hasComment = false
	var commentBuf strings.Builder
	tok := l.scanNextToken(&commentBuf)
	if commentBuf.Len() > 0 {
		l.pendingComment = commentBuf.String()
		l.hasComment = true
	}
	return tok
}

func (l *Lexer) scanNextToken(commentBuf *strings.Builder) Token {
	// sawOpenAtZero remembers a `[` consumed at depth zero during THIS
	// call's gap. If the gap later closes back to zero, the pair was
	// tokenless — no Next returned between the delimiters, so no token
	// carries the inside bit for them.
	sawOpenAtZero := false
	commentCapped := false
	// Skip leading whitespace, comments, and bracket-list delimiters. The
	// bracket characters of a Junos list (`[ a b c ]`) are structural sugar:
	// the lexer strips them and yields the enclosed words as ordinary tokens
	// (#2419). Consuming them in this loop — rather than the old
	// `l.advance(); return l.Next()` self-recursion — keeps bracket handling
	// O(1) stack. Otherwise a payload of N consecutive '[' recurses one
	// goroutine-stack frame per bracket and a sub-4 MiB config overflows Go's
	// 1 GiB maxstacksize with an unrecoverable `fatal error: stack overflow`
	// (fable-review-164 H-2).
	for {
		commentCapped = l.skipWhitespaceAndComments(commentBuf, commentCapped)

		// An unterminated block comment detected during skipping surfaces as a
		// TokenError here so parseStatements records a ParseError and the load
		// / commit paths reject the config instead of silently accepting a
		// truncated one (matching the unterminated-string behavior, M-8
		// #4149). This MUST be checked BEFORE the EOF return: an unterminated
		// `/* */` consumes to EOF AND sets l.pending, so an EOF-first check
		// would swallow the error and return TokenEOF — reopening the #4147
		// fail-open (a truncated config parses with zero errors).
		if l.pending != nil {
			tok := *l.pending
			l.pending = nil
			return tok
		}

		if l.pos >= len(l.input) {
			return Token{Type: TokenEOF, Line: l.line, Column: l.column}
		}
		if c := l.input[l.pos]; c == '[' || c == ']' {
			// A bracketed IPv6 socket literal `[<addr>]:port` is NOT
			// bracket-list sugar — emit it whole so the address's inner
			// colons and its port survive (#5182). Only the '[' form can
			// open such a literal.
			if c == '[' {
				if tok, ok := l.tryBracketedEndpointLiteral(); ok {
					l.tokInBracket = l.bracketDepth > 0 || l.gapLoss
					return tok
				}
				if l.bracketDepth == 0 {
					sawOpenAtZero = true
				}
				l.bracketDepth++
			} else if l.bracketDepth > 0 {
				// Floor at zero: a stray ']' with no opener must not make the
				// depth negative and mark every LATER token as un-bracketed by
				// underflow. The parser reports the malformed input; the
				// grouping record simply stays off.
				l.bracketDepth--
				l.gapClosed = true
				if l.bracketDepth == 0 && sawOpenAtZero {
					// Tokenless pair: the gap opened at zero and closed
					// within itself — `[]`, `[ ]`, or the POSIX `[]...]`
					// char-class head — so the delimiters vanish leaving
					// no inside token. The following token carries the
					// loss instead (#9881).
					l.gapLoss = true
				}
			} else {
				// Stray ']' at depth zero: floored (see above), and it
				// vanishes with no trace — no depth change for any later
				// token to observe. The following token carries the loss
				// instead (#9881).
				l.gapLoss = true
			}
			l.advance()
			continue
		}
		break
	}
	l.tokInBracket = l.bracketDepth > 0 || l.gapLoss

	ch := l.input[l.pos]
	line, col := l.line, l.column

	switch ch {
	case '{':
		l.advance()
		return Token{Type: TokenLBrace, Value: "{", Line: line, Column: col}
	case '}':
		l.advance()
		return Token{Type: TokenRBrace, Value: "}", Line: line, Column: col}
	case ';':
		l.advance()
		return Token{Type: TokenSemicolon, Value: ";", Line: line, Column: col}
	case '|':
		l.advance()
		return Token{Type: TokenPipe, Value: "|", Line: line, Column: col}
	case '"':
		return l.readString(line, col)
	default:
		if isIdentChar(ch) {
			return l.readIdentifier(line, col)
		}
		l.advance()
		return Token{
			Type:   TokenError,
			Value:  fmt.Sprintf("unexpected character: %c", ch),
			Line:   line,
			Column: col,
		}
	}
}

// tryBracketedEndpointLiteral recognizes a bracketed IPv6 socket literal
// `[<addr>]:port` at the current '[' and, on a match, returns it as ONE
// identifier token WITH the brackets and port intact. The lexer otherwise
// strips '[' / ']' as bracket-list sugar (#2419), which split a WireGuard
// `endpoint [2001:db8::1]:51820` into a bare host `2001:db8::1` plus an
// orphan `:51820` — dropping the port so the peer hydrated responder-only
// (#5182). Keeping the brackets means both net.SplitHostPort (Go commit
// gate) and SocketAddr::parse (Rust hydrate) recover host and port.
//
// The match is deliberately narrow so it can NEVER collide with a genuine
// bracket list: it requires '[' immediately followed (no interior
// whitespace) by a run of identifier chars, a closing ']', and then a ':'
// port separator. A list `[ a b c ]` has whitespace after '['; a
// single-element `[tcp]` has no trailing ':'; a spaceless `[a b]` has no
// ']' terminating the first run — all three fail the match and fall
// through to the existing strip path. Returns ok=false leaving l
// unmodified when the pattern does not match.
func (l *Lexer) tryBracketedEndpointLiteral() (Token, bool) {
	// Caller guarantees l.input[l.pos] == '['.
	j := l.pos + 1
	if j >= len(l.input) || !isIdentChar(l.input[j]) {
		return Token{}, false // '[' opens a list / empty list, not a literal
	}
	for j < len(l.input) && isIdentChar(l.input[j]) {
		j++
	}
	if j >= len(l.input) || l.input[j] != ']' {
		return Token{}, false // first run not closed by ']' — list sugar
	}
	j++ // consume ']'
	if j >= len(l.input) || l.input[j] != ':' {
		return Token{}, false // no ':port' — a bare `[x]`, keep stripping
	}
	for j < len(l.input) && isIdentChar(l.input[j]) {
		j++ // ':port' (and any trailing identifier chars, e.g. a scope)
	}
	line, col := l.line, l.column
	value := l.input[l.pos:j]
	for l.pos < j {
		l.advance()
	}
	return Token{Type: TokenIdentifier, Value: value, Line: line, Column: col}, true
}

// Peek returns the next token without advancing.
//
// The lookahead token and its post-token lexer state are memoized in l.peeked
// until the next Next() consumes them (#19250), so repeated Peek() calls on the
// same gap and the subsequent Next() scan the gap once instead of rescanning.
func (l *Lexer) Peek() Token {
	if l.peeked.valid {
		return l.peeked.tok
	}
	savedPos := l.pos
	savedLine := l.line
	savedCol := l.column
	savedPending := l.pending
	// #6668: Next consumes (and counts) any bracket delimiters it skips, so
	// the bracket state is part of the position Peek must restore. Without
	// this a Peek that stepped over a '[' left the depth incremented, and
	// every token after it — including tokens outside the list — reported as
	// bracketed.
	savedDepth := l.bracketDepth
	savedInBracket := l.tokInBracket
	tok := l.nextUncached()
	l.peeked = peekCache{
		valid:        true,
		tok:          tok,
		pos:          l.pos,
		line:         l.line,
		column:       l.column,
		pending:      l.pending,
		bracketDepth: l.bracketDepth,
		tokInBracket: l.tokInBracket,
		gapLoss:      l.gapLoss,
		gapClosed:    l.gapClosed,
		comment:      l.pendingComment,
		hasComment:   l.hasComment,
	}
	l.peekBracketDepth = l.bracketDepth
	l.pos = savedPos
	l.line = savedLine
	l.column = savedCol
	l.pending = savedPending
	l.bracketDepth = savedDepth
	l.tokInBracket = savedInBracket
	// gapLoss, gapClosed, pendingComment, and hasComment are deliberately NOT
	// restored: the peeked gap may BE the span's trailing gap (parseKeys breaks
	// on the peeked `;`/`}`/EOF) or a statement's leading annotation gap
	// (parseStatement reads LastGapComment right after Peek), and those values
	// must survive to the caller's check. Every Next either consumes this exact
	// cached state or recomputes from scratch, so the leak cannot contaminate a
	// later span.
	return tok
}

func (l *Lexer) advance() {
	if l.pos < len(l.input) {
		if l.input[l.pos] == '\n' {
			l.line++
			l.column = 1
		} else {
			l.column++
		}
		l.pos++
	}
}

func (l *Lexer) skipWhitespaceAndComments(commentBuf *strings.Builder, commentCapped bool) bool {
	for l.pos < len(l.input) {
		ch := l.input[l.pos]

		// Whitespace
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			l.advance()
			continue
		}

		// Line comment: # ... \n
		if ch == '#' {
			for l.pos < len(l.input) && l.input[l.pos] != '\n' {
				l.advance()
			}
			continue
		}

		// Block comment: /* ... */
		if ch == '/' && l.pos+1 < len(l.input) && l.input[l.pos+1] == '*' {
			startLine, startCol := l.line, l.column
			contentStart := l.pos + 2
			l.advance() // /
			l.advance() // *
			terminated := false
			contentEnd := l.pos
			for l.pos+1 < len(l.input) {
				if l.input[l.pos] == '*' && l.input[l.pos+1] == '/' {
					contentEnd = l.pos
					l.advance() // *
					l.advance() // /
					terminated = true
					break
				}
				l.advance()
			}
			if !terminated {
				// Reached EOF without a closing */. Consume the final byte the
				// pos+1 loop bound left behind and stash an error keyed to the
				// opening /* so the truncation is reported, not swallowed.
				for l.pos < len(l.input) {
					l.advance()
				}
				l.pending = &Token{
					Type:   TokenError,
					Value:  "unterminated block comment",
					Line:   startLine,
					Column: startCol,
				}
				return commentCapped
			}
			if !commentCapped {
				commentCapped = appendNormalizedComment(commentBuf, l.input[contentStart:contentEnd])
			}
			continue
		}

		// Line comment: // ... \n
		if ch == '/' && l.pos+1 < len(l.input) && l.input[l.pos+1] == '/' {
			for l.pos < len(l.input) && l.input[l.pos] != '\n' {
				l.advance()
			}
			continue
		}

		break
	}
	return commentCapped
}

// appendNormalizedComment normalizes whitespace in raw identically to
// strings.Join(strings.Fields(raw), " ") and appends the result (space-
// separated from any prior comment in the same gap) into b, bounded by
// maxPendingCommentBytes (#19250). It returns true once the byte cap is
// reached so callers skip normalizing subsequent block comments in the same
// gap in O(1) while still scanning them for closing delimiters and line/column
// tracking.
func appendNormalizedComment(b *strings.Builder, raw string) bool {
	if b.Len() >= maxPendingCommentBytes {
		return true
	}
	i := 0
	n := len(raw)
	for i < n {
		// Skip whitespace (ASCII fast path, Unicode fallback matching strings.Fields).
		for i < n {
			c := raw[i]
			if c < utf8.RuneSelf {
				if c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r' {
					i++
					continue
				}
				break
			}
			r, size := utf8.DecodeRuneInString(raw[i:])
			if !unicode.IsSpace(r) {
				break
			}
			i += size
		}
		if i >= n {
			break
		}
		// Scan one non-whitespace field.
		start := i
		for i < n {
			c := raw[i]
			if c < utf8.RuneSelf {
				if c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r' {
					break
				}
				i++
				continue
			}
			r, size := utf8.DecodeRuneInString(raw[i:])
			if unicode.IsSpace(r) {
				break
			}
			i += size
		}
		field := raw[start:i]
		rem := maxPendingCommentBytes - b.Len()
		needSpace := b.Len() > 0
		if needSpace {
			if rem <= 1 {
				return true
			}
			rem--
		}
		if len(field) <= rem {
			if needSpace {
				b.WriteByte(' ')
			}
			b.WriteString(field)
			if b.Len() >= maxPendingCommentBytes {
				return true
			}
			continue
		}
		// Truncate field on a UTF-8 rune boundary so valid UTF-8 stays valid
		// and we never emit a dangling separator space.
		cut := 0
		for cut < len(field) {
			var size int
			if field[cut] < utf8.RuneSelf {
				size = 1
			} else {
				_, size = utf8.DecodeRuneInString(field[cut:])
			}
			if cut+size > rem {
				break
			}
			cut += size
		}
		if cut > 0 {
			if needSpace {
				b.WriteByte(' ')
			}
			b.WriteString(field[:cut])
		}
		return true
	}
	return false
}

// NormalizeAnnotationText canonicalizes annotation comment text identically to
// the hierarchical lexer's block-comment normalization (#15718, #19250, #19479):
// ASCII and Unicode whitespace runs (matching unicode.IsSpace / strings.Fields)
// collapse to a single ASCII space, leading/trailing whitespace is trimmed
// (whitespace-only input becomes ""), and output is bounded by
// maxPendingCommentBytes on a valid UTF-8 rune boundary.
func NormalizeAnnotationText(comment string) string {
	if comment == "" {
		return ""
	}
	var b strings.Builder
	appendNormalizedComment(&b, comment)
	return b.String()
}

// NormalizeTreeAnnotations canonicalizes every Node.Annotation in tree in place
// using NormalizeAnnotationText so trees decoded from pre-#19479 JSON match the
// hierarchical Format()->Parse() representation identically. Returns true if
// any node's annotation changed.
func NormalizeTreeAnnotations(tree *ConfigTree) bool {
	if tree == nil {
		return false
	}
	return normalizeNodeAnnotations(tree.Children)
}

func normalizeNodeAnnotations(nodes []*Node) bool {
	changed := false
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.Annotation != "" {
			if norm := NormalizeAnnotationText(n.Annotation); norm != n.Annotation {
				n.Annotation = norm
				changed = true
			}
		}
		if len(n.Children) > 0 && normalizeNodeAnnotations(n.Children) {
			changed = true
		}
	}
	return changed
}

func (l *Lexer) readString(line, col int) Token {
	l.advance() // opening quote
	var b strings.Builder
	for l.pos < len(l.input) {
		ch := l.input[l.pos]
		if ch == '\\' && l.pos+1 < len(l.input) {
			l.advance()
			switch l.input[l.pos] {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case 'n':
				b.WriteByte('\n')
			default:
				b.WriteByte('\\')
				b.WriteByte(l.input[l.pos])
			}
			l.advance()
			continue
		}
		if ch == '"' {
			l.advance()
			return Token{Type: TokenString, Value: b.String(), Line: line, Column: col}
		}
		b.WriteByte(ch)
		l.advance()
	}
	return Token{Type: TokenError, Value: "unterminated string", Line: line, Column: col}
}

// readIdentifier scans one identifier token.
//
// #8453: a '[' or ']' reached MID-TOKEN, outside any open bracket list, is a
// literal character of the value rather than list sugar.
//
// isIdentChar excludes both brackets, so before this the scanner stopped at one
// and Next's skip loop then consumed it as a list delimiter (#2419). For a value
// whose domain legitimately contains brackets that silently rewrote the value
// into a different, still-valid one:
//
//	as-path ap1 .*65000[0-9]*   ->  stored ".*65000 0-9 *"   (a valid regex that
//	                                 matches literal "65000 0-9", so the term
//	                                 never fires; ValidASPathRegex compiles it)
//	community c1 members a[b]c  ->  ["a","b","c"]            (one member became
//	                                 three — the route-map now matches a OR b OR c)
//
// The quoted spelling was preserved byte-for-byte through the same path, which
// is what made the diagnosis unambiguous.
//
// THE DISCRIMINATOR IS POSITION, NOT SHAPE. A Junos list opener always BEGINS a
// token — `[ a b c ]` — so a bracket the scanner meets after already consuming a
// character cannot be one. That is the same principle #5182's
// tryBracketedEndpointLiteral established for `[<addr>]:port`, narrowed further:
// that one looks FORWARD from a leading '[' and needs a ':port' suffix to stay
// unambiguous, while this one never fires on a leading '[' at all.
//
// "Never fires on a leading '['" is STRUCTURAL, not a condition checked here.
// Next's skip loop `continue`s on every '[' / ']' and breaks only on a character
// that is neither, so by the time this function runs `l.input[l.pos]` cannot be
// a bracket and the first iteration cannot see one. An earlier draft also tested
// `l.pos > start` for that; a mutation deleting it survived the whole package
// suite, because no input can distinguish it. It is gone rather than kept as
// belt-and-braces: an unfalsifiable condition reads as a guard while binding
// nothing, and the property it was meant to express is the skip loop's.
//
// GATED ON bracketDepth == 0, which is what keeps a genuine list intact. Inside
// `[ a b ]` the depth is 1, so the closing ']' still terminates `b` and closes
// the list; a spaceless `[a b]` likewise still yields `a`,`b`. Only a bracket met
// outside any list changes meaning, and outside a list there is no list for it to
// belong to.
//
// Deliberately NOT fixed here: a LEADING '[' — `as-path ap1 [0-9]+` — is
// genuinely indistinguishable from a one-element list by any local rule, and
// still requires quoting. See lexer_mid_token_bracket_8453_test.go. The
// quoting requirement is ENFORCED, not aspirational: the bracket bit travels
// with the token (InBracket) into the AST (Node.KeysBracketed), and the
// strict commit gate rejects an unquoted-bracketed as-path tail with a
// quote-the-regex diagnostic (#9881).
func (l *Lexer) readIdentifier(line, col int) Token {
	start := l.pos
	for l.pos < len(l.input) {
		ch := l.input[l.pos]
		if !isIdentChar(ch) {
			if !(l.bracketDepth == 0 && (ch == '[' || ch == ']')) {
				break
			}
		}
		l.pos++
		l.column++
	}
	return Token{Type: TokenIdentifier, Value: l.input[start:l.pos], Line: line, Column: col}
}

// isIdentChar returns true if ch is valid in a Junos identifier.
// Junos identifiers can contain letters, digits, hyphens, underscores,
// dots, slashes, colons, asterisks, plus signs, percent signs, and angle
// brackets.
// This handles IP addresses (10.0.1.0/24), interface names (eth0.0),
// wildcards (*), and group wildcards (<*>).
func isIdentChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '-' || ch == '_' || ch == '.' ||
		ch == '/' || ch == ':' || ch == '*' || ch == '+' ||
		ch == '%' || ch == '=' || ch == ',' ||
		ch == '<' || ch == '>'
}

// IsIdentRune is the rune version for use in tab completion.
func IsIdentRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) ||
		r == '-' || r == '_' || r == '.' ||
		r == '/' || r == ':' || r == '*' || r == '+' ||
		r == '%' || r == '=' || r == ',' ||
		r == '<' || r == '>'
}
