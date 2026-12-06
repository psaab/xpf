package frr

import (
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

const (
	// minLiteralScrubSecretLen bounds Layer-2 literal secret replacement so short
	// secrets (such as "1", "a", "ip", "no", "md5") cannot corrupt unrelated FRR
	// diagnostic tokens like exit codes or line numbers. Layer-1 directive-aware
	// scrubbing handles secrets of any length, including 1-byte passwords.
	minLiteralScrubSecretLen = 4

	// maxRetainedFRRAuthSecrets caps the number of plaintext auth secrets kept
	// on Manager across unconverged/degraded reload generations (#19295). Active
	// secrets (current managed section + unmanaged frr.conf lines) are always
	// prioritized first; oldest retired entries are evicted past this cap so
	// persistent degraded retries cannot grow memory or Layer-2 scrub CPU
	// without bound.
	maxRetainedFRRAuthSecrets = 256

	// Token-length caps for Layer-1 directive probes so scrubFRRAuthLine stays
	// strictly O(N) on adversarial inputs without spaces (e.g. 1 MB of '-' or
	// compact JSON).
	maxAuthDirectiveKeywordLen = 18  // len("message-digest-key") == len("authentication-key")
	maxAuthPeerTokenLen        = 256 // BGP peer IP / peer-group / interface operand
	maxAuthIDTokenLen          = 16  // OSPF MD5 key-id (1-255) / OSPFv3 IPsec SPI
)

// quoteMode tracks the enclosing literal context on a single physical line so
// Layer 1 treats Python backslash escapes (\n, \r, \', \") as active only in
// Python repr literals (b'...', b"...", pformat lists, e.args tuples) and never
// mis-splits raw unescaped frr-reload.py "%s" double-quoted log strings.
type quoteMode uint8

const (
	quoteNone quoteMode = iota
	quoteRawDouble
	quotePythonReprSingle
	quotePythonReprDouble
)

func (m quoteMode) quoteByte() byte {
	switch m {
	case quoteRawDouble, quotePythonReprDouble:
		return '"'
	case quotePythonReprSingle:
		return '\''
	default:
		return 0
	}
}

func (m quoteMode) isPythonRepr() bool {
	return m == quotePythonReprSingle || m == quotePythonReprDouble
}

// scrubbedError wraps an underlying error with a redacted message while
// preserving errors.Is / errors.As traversal through Unwrap.
type scrubbedError struct {
	msg   string
	cause error
}

// Error returns the scrubbed error text.
func (e *scrubbedError) Error() string { return e.msg }

// Unwrap exposes the wrapped error for structural classification
// (errors.Is / errors.As on os.ErrNotExist, exec.ErrNotFound, context errors,
// *os.PathError, ErrFRRReloadDegraded, etc.).
func (e *scrubbedError) Unwrap() error { return e.cause }

// scrubError returns err with routing-authentication secrets removed from its
// rendered error text while preserving its Unwrap chain. Returns err unchanged
// when scrubbing makes no modifications.
func scrubError(err error, secrets []string) error {
	if err == nil {
		return nil
	}
	raw := err.Error()
	clean := scrubFRROutput(raw, secrets...)
	if clean == raw {
		return err
	}
	return &scrubbedError{msg: clean, cause: err}
}

// scrubFRROutput applies defense-in-depth scrubbing to FRR command output and
// error text (#19295):
//
//  1. Layer 1 (directive-aware): scrubs the secret operand of every FRR
//     routing-authentication command (BGP neighbor password, OSPF
//     authentication-key and message-digest-key, RIP authentication string,
//     IS-IS area-password/domain-password/isis password, key-chain key-string,
//     OSPFv3 IPsec SPI key, and VTY enable/line passwords), handling raw vtysh
//     echoes, frr-reload.py quoted logs, Python bytes repr (b'...\n'), and
//     pformat diffs. Works for secrets of any length, including 1-char keys.
//  2. Layer 2 (known-secret literal): scrubs any remaining verbatim or
//     quote-escaped occurrence of known plaintext secrets (len >= 4) at token
//     boundaries, catching unexpected FRR diagnostic formats or truncated tails.
func scrubFRROutput(s string, secrets ...string) string {
	if s == "" {
		return ""
	}
	out := scrubFRRAuthDirectives(s)
	if len(secrets) > 0 {
		out = scrubKnownFRRSecrets(out, secrets)
	}
	return out
}

// scrubFRROutputForConf scrubs output using Layer 1 directives plus Layer 2
// secrets extracted best-effort from the FRR config file at conf.
func scrubFRROutputForConf(out, conf string) string {
	if out == "" {
		return ""
	}
	var secrets []string
	if conf != "" {
		if data, err := readFRRConfNoFollow19532(conf); err == nil {
			secrets = capUniqueSecrets(maxRetainedFRRAuthSecrets, extractFRRAuthSecrets(string(data)))
		}
	}
	return scrubFRROutput(out, secrets...)
}

// readDiskAuthSecretsLocked reads auth secrets from m.frrConf. Caller holds
// reloadMu.
func (m *Manager) readDiskAuthSecretsLocked() []string {
	if m.frrConf == "" {
		return nil
	}
	data, err := readFRRConfNoFollow19532(m.frrConf)
	if err != nil {
		return nil
	}
	return extractFRRAuthSecrets(string(data))
}

// refreshDiskAuthSecretsLocked resets m.authSecrets to the current on-disk
// frr.conf secrets after a degraded retry converges. Caller holds reloadMu.
func (m *Manager) refreshDiskAuthSecretsLocked() {
	m.authSecrets = capUniqueSecrets(maxRetainedFRRAuthSecrets, m.readDiskAuthSecretsLocked())
	m.authSecretsLoaded = true
}

// updateAuthSecretsLocked merges current managed-section secrets, unmanaged
// outside-marker secrets, pre-write on-disk secrets, and previously retained
// unconverged secrets in priority order (active first, then most-recent
// retired), capped at maxRetainedFRRAuthSecrets. Caller holds reloadMu.
func (m *Manager) updateAuthSecretsLocked(sectionSecrets, unmanagedSecrets, prevDiskSecrets []string) {
	m.authSecrets = capUniqueSecrets(maxRetainedFRRAuthSecrets,
		sectionSecrets, unmanagedSecrets, prevDiskSecrets, m.authSecrets)
	m.authSecretsLoaded = true
}

// finalizeAuthSecretsLocked shrinks retained secrets after a full reload
// converges, keeping active managed-section and unmanaged outside-marker
// secrets while releasing retired historical credentials. Caller holds
// reloadMu.
func (m *Manager) finalizeAuthSecretsLocked(sectionSecrets, unmanagedSecrets []string) {
	m.authSecrets = capUniqueSecrets(maxRetainedFRRAuthSecrets, sectionSecrets, unmanagedSecrets)
	m.authSecretsLoaded = true
}

// activeAuthSecretsLocked returns the known auth secrets for scrubbing under
// reloadMu, loading m.frrConf at most once on error paths when no prior commit
// has populated m.authSecrets. Caller holds reloadMu.
func (m *Manager) activeAuthSecretsLocked() []string {
	if !m.authSecretsLoaded {
		m.authSecrets = capUniqueSecrets(maxRetainedFRRAuthSecrets, m.readDiskAuthSecretsLocked())
		m.authSecretsLoaded = true
	}
	return m.authSecrets
}

// scrubOutputLocked scrubs FRR command output using Layer 1 directives and the
// manager's active auth secrets. Caller holds reloadMu.
func (m *Manager) scrubOutputLocked(s string) string {
	if s == "" {
		return ""
	}
	return scrubFRROutput(s, m.activeAuthSecretsLocked()...)
}

// scrubErrorLocked scrubs an executor error using Layer 1 directives and the
// manager's active auth secrets while preserving its Unwrap chain. Caller holds
// reloadMu.
func (m *Manager) scrubErrorLocked(err error) error {
	if err == nil {
		return nil
	}
	return scrubError(err, m.activeAuthSecretsLocked())
}

// extractFRRAuthSecrets parses FRR config text line-by-line and returns the
// deduplicated list of cleartext routing-authentication tokens in encounter
// order.
func extractFRRAuthSecrets(configText string) []string {
	if configText == "" {
		return nil
	}
	var raw []string
	for _, line := range strings.Split(configText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		if strings.EqualFold(fields[0], "no") {
			fields = fields[1:]
			if len(fields) == 0 {
				continue
			}
		}
		if sec := extractAuthSecretFromFields(fields); sec != "" && sec != config.SecretRedacted {
			raw = append(raw, sec)
		}
	}
	return capUniqueSecrets(0, raw)
}

// extractAuthSecretFromFields returns the secret operand from a tokenized FRR
// config line, or "" when the line is not an authentication directive.
func extractAuthSecretFromFields(fields []string) string {
	n := len(fields)
	if n < 2 {
		return ""
	}
	// BGP / LDP: neighbor <peer> password <secret...>
	if n >= 4 && strings.EqualFold(fields[0], "neighbor") && strings.EqualFold(fields[2], "password") {
		return strings.Join(fields[3:], " ")
	}
	// IS-IS interface: isis password [clear|md5] <secret>
	if n >= 3 && strings.EqualFold(fields[0], "isis") && strings.EqualFold(fields[1], "password") {
		return extractISISSecretToken(fields[2:])
	}
	// IS-IS area/domain: area-password|domain-password [clear|md5] <secret> [authenticate snp ...]
	if strings.EqualFold(fields[0], "area-password") || strings.EqualFold(fields[0], "domain-password") {
		return extractISISSecretToken(fields[1:])
	}
	// Key-chain: key-string <secret...>
	if strings.EqualFold(fields[0], "key-string") {
		return strings.Join(fields[1:], " ")
	}
	// VTY enable password [8] <secret>
	if n >= 3 && strings.EqualFold(fields[0], "enable") && strings.EqualFold(fields[1], "password") {
		if fields[2] == "8" && n >= 4 {
			return strings.Join(fields[3:], " ")
		}
		return strings.Join(fields[2:], " ")
	}
	// Standalone VTY password [8] <secret>
	if strings.EqualFold(fields[0], "password") {
		if fields[1] == "8" && n == 3 {
			return fields[2]
		}
		if n == 2 {
			return fields[1]
		}
	}
	// Scoped directives (ip ospf ..., area ... virtual-link ..., ip rip ..., ipv6 ospf6 ...).
	for i := 0; i < n; i++ {
		switch {
		case strings.EqualFold(fields[i], "message-digest-key") && i+3 < n && strings.EqualFold(fields[i+2], "md5"):
			return fields[i+3]
		case (strings.EqualFold(fields[i], "authentication-key") ||
			strings.EqualFold(fields[i], "auth-key") ||
			strings.EqualFold(fields[i], "md5-key")) && i+1 < n:
			return fields[i+1]
		case strings.EqualFold(fields[i], "authentication") && i+2 < n && strings.EqualFold(fields[i+1], "string"):
			return strings.Join(fields[i+2:], " ")
		case strings.EqualFold(fields[i], "authentication") && i+5 < n &&
			strings.EqualFold(fields[i+1], "ipsec") && strings.EqualFold(fields[i+2], "spi") &&
			(strings.EqualFold(fields[i+4], "md5") || strings.EqualFold(fields[i+4], "sha1")):
			return fields[i+5]
		}
	}
	return ""
}

// extractISISSecretToken extracts the secret from the arguments following
// `area-password`, `domain-password`, or `isis password`, skipping an optional
// `clear`/`md5` mode keyword and stopping before `authenticate snp`.
func extractISISSecretToken(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if strings.EqualFold(args[0], "clear") || strings.EqualFold(args[0], "md5") {
		args = args[1:]
		if len(args) == 0 {
			return ""
		}
	}
	end := 1
	for end < len(args) {
		if end+1 < len(args) && strings.EqualFold(args[end], "authenticate") && strings.EqualFold(args[end+1], "snp") {
			break
		}
		end++
	}
	return strings.Join(args[:end], " ")
}

// capUniqueSecrets merges secret slices in priority order, deduplicating while
// preserving priority and truncating at limit when limit > 0.
func capUniqueSecrets(limit int, groups ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, g := range groups {
		for _, s := range g {
			if s == "" || s == config.SecretRedacted {
				continue
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
			if limit > 0 && len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// mergeUniqueSecretsDesc merges one or more secret slices, deduplicating and
// sorting by descending byte length (lexicographic tie-break) so longer secrets
// are replaced before any shorter substring.
func mergeUniqueSecretsDesc(groups ...[]string) []string {
	out := capUniqueSecrets(0, groups...)
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// scrubFRRAuthDirectives scans multiline FRR output and replaces the secret
// operand of every recognized FRR authentication directive with
// config.SecretRedacted while preserving line numbers, keywords, peer IPs, and
// diagnostic messages.
func scrubFRRAuthDirectives(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	changed := false
	start := 0
	for start <= len(s) {
		nl := strings.IndexByte(s[start:], '\n')
		var line string
		var next int
		if nl < 0 {
			line = s[start:]
			next = len(s) + 1
		} else {
			line = s[start : start+nl]
			next = start + nl + 1
		}
		clean := scrubFRRAuthLine(line)
		if clean != line {
			if !changed {
				b.Grow(len(s))
				b.WriteString(s[:start])
				changed = true
			}
			b.WriteString(clean)
			if nl >= 0 {
				b.WriteByte('\n')
			}
		} else if changed {
			b.WriteString(line)
			if nl >= 0 {
				b.WriteByte('\n')
			}
		}
		start = next
	}
	if !changed {
		return s
	}
	return b.String()
}

// scrubFRRAuthLine scrubs all FRR authentication directives within a single
// physical line in strictly O(N) time, tracking enclosing quote mode and
// bare-password command-start state incrementally.
func scrubFRRAuthLine(line string) string {
	if line == "" {
		return ""
	}
	var b strings.Builder
	changed := false
	mode := quoteNone
	barePassOK := true
	copied := 0
	i := 0
	for i < len(line) {
		c := line[i]
		if mode != quoteNone {
			if mode.isPythonRepr() && c == '\\' && i+1 < len(line) {
				next := line[i+1]
				if next == 'n' || next == 'r' || next == 't' {
					barePassOK = true
				} else if next != '\\' {
					barePassOK = false
				}
				i += 2
				continue
			}
			if c == mode.quoteByte() && isClosingQuoteBoundary(line, i, mode) {
				mode = quoteNone
				barePassOK = true
				i++
				continue
			}
		} else if c == '\'' || c == '"' {
			if opened := detectOpeningQuoteMode(line, i); opened != quoteNone {
				mode = opened
				barePassOK = true
				i++
				continue
			}
		}

		if atDirectiveBoundary(line, i, mode) {
			if secStart, secEnd, ok := matchFRRAuthDirective(line, i, mode, barePassOK); ok {
				if line[secStart:secEnd] != config.SecretRedacted {
					if !changed {
						b.Grow(len(line))
						changed = true
					}
					b.WriteString(line[copied:secStart])
					b.WriteString(config.SecretRedacted)
					copied = secEnd
				}
				barePassOK = false
				i = secEnd
				continue
			}
		}

		// Update barePassOK incrementally in O(1): resets after logical command
		// delimiters (:, quote, or Python escaped \n/\r/\t including \\n in
		// e.args tuples), stays true across leading whitespace, diff +/-, and
		// leading `no `, and drops to false on any other token.
		switch c {
		case ':':
			barePassOK = true
		case ' ', '\t', '+', '-':
			// Keep barePassOK as-is.
		case 'n', 'N':
			if barePassOK && i+2 < len(line) &&
				(line[i+1] == 'o' || line[i+1] == 'O') &&
				(line[i+2] == ' ' || line[i+2] == '\t') {
				i += 2
				continue
			}
			if mode.isPythonRepr() && endsWithEscapedWhitespace(line, i+1) {
				barePassOK = true
			} else {
				barePassOK = false
			}
		case 'r', 't':
			if mode.isPythonRepr() && endsWithEscapedWhitespace(line, i+1) {
				barePassOK = true
			} else {
				barePassOK = false
			}
		default:
			barePassOK = false
		}
		i++
	}
	if !changed {
		return line
	}
	b.WriteString(line[copied:])
	return b.String()
}

// detectOpeningQuoteMode classifies line[i] (' or ") as a Python repr literal,
// a raw unescaped double-quoted log string, or not a quote opener (e.g.
// apostrophe inside "can't").
func detectOpeningQuoteMode(line string, i int) quoteMode {
	c := line[i]
	if c == '\'' {
		if i == 0 {
			return quotePythonReprSingle
		}
		prev := line[i-1]
		switch prev {
		case ' ', '\t', '[', '(', ',', ':', '=', '{':
			return quotePythonReprSingle
		case 'b', 'B', 'r', 'R', 'u', 'U':
			if i == 1 || !isSecretWordByte(line[i-2]) {
				return quotePythonReprSingle
			}
		}
		return quoteNone
	}
	if c == '"' {
		if i >= 1 {
			prev := line[i-1]
			switch prev {
			case 'b', 'B', 'r', 'R', 'u', 'U':
				if i == 1 || !isSecretWordByte(line[i-2]) {
					return quotePythonReprDouble
				}
				return quoteNone
			case '[', '(', ',':
				return quotePythonReprDouble
			case ' ':
				if i >= 2 && (line[i-2] == ',' || line[i-2] == '[' || line[i-2] == '(') {
					return quotePythonReprDouble
				}
				return quoteRawDouble
			case '\t', ':', '=', '{':
				return quoteRawDouble
			default:
				return quoteNone
			}
		}
		return quoteRawDouble
	}
	return quoteNone
}

// isClosingQuoteBoundary reports whether line[i] is at a valid closing boundary
// of the active quote mode in strictly O(1) time, never closing mid-secret on
// embedded punctuation such as `abc",SecretTail` or `abc":SecretTail`.
func isClosingQuoteBoundary(line string, i int, mode quoteMode) bool {
	if i+1 >= len(line) {
		return true
	}
	next := line[i+1]
	if next == ' ' || next == '\t' || next == '\r' {
		return true
	}
	if mode == quoteRawDouble {
		// Allow `": ` or `"; ` (e.g. Go fmt %q `vtysh "...": exit status 1`),
		// never mid-token punctuation like `",SecretTail` or `":SecretTail`.
		if next == ':' || next == ';' {
			return i+2 >= len(line) || line[i+2] == ' ' || line[i+2] == '\t' || line[i+2] == '\r'
		}
		return false
	}
	// Python repr modes may close into container punctuation (`, `, `,)`, `]`,
	// `)`) provided that short punctuation run ends at whitespace or EOF.
	if next == ',' || next == ']' || next == ')' || next == '}' || next == ':' {
		j := i + 1
		limit := i + 9
		if limit > len(line) {
			limit = len(line)
		}
		for j < limit && (line[j] == ',' || line[j] == ']' || line[j] == ')' || line[j] == '}' || line[j] == ':') {
			j++
		}
		return j >= len(line) || line[j] == ' ' || line[j] == '\t' || line[j] == '\r'
	}
	return false
}

// atDirectiveBoundary reports whether position i can begin an FRR directive
// keyword. Diff prefixes (+/-) only count as boundaries when not preceded by a
// word byte (so `foo-neighbor` is not split).
func atDirectiveBoundary(line string, i int, mode quoteMode) bool {
	if i == 0 {
		return true
	}
	switch line[i-1] {
	case ' ', '\t', ':', '"', '\'', ',', '[', '(':
		return true
	case '+', '-':
		return i == 1 || !isSecretWordByte(line[i-2])
	}
	return mode.isPythonRepr() && endsWithEscapedWhitespace(line, i)
}

// endsWithEscapedWhitespace reports whether line[:i] ends with an escaped
// whitespace sequence (\n, \r, \t) or double-escaped equivalent (\\n, \\r, \\t
// inside Python e.args tuples).
func endsWithEscapedWhitespace(line string, i int) bool {
	if i < 2 {
		return false
	}
	switch line[i-1] {
	case 'n', 'r', 't':
	default:
		return false
	}
	return line[i-2] == '\\'
}

// matchFRRAuthDirective checks whether an FRR authentication directive begins
// at line[i:] and, if so, returns the byte span [secStart, secEnd) of its
// secret operand. Every keyword/peer/ID probe is length-capped so non-matching
// positions execute in O(1).
func matchFRRAuthDirective(line string, i int, mode quoteMode, barePassOK bool) (secStart, secEnd int, ok bool) {
	t1s, t1e, ok1 := nextBoundedDirectiveToken(line, i, maxAuthDirectiveKeywordLen, mode)
	if !ok1 || t1s != i {
		return 0, 0, false
	}
	tok1 := line[t1s:t1e]
	switch {
	case strings.EqualFold(tok1, "neighbor"):
		// neighbor <peer> password <secret...>
		_, t2e, ok2 := nextBoundedDirectiveToken(line, t1e, maxAuthPeerTokenLen, mode)
		if !ok2 {
			return 0, 0, false
		}
		t3s, t3e, ok3 := nextBoundedDirectiveToken(line, t2e, len("password"), mode)
		if !ok3 || !strings.EqualFold(line[t3s:t3e], "password") {
			return 0, 0, false
		}
		return consumeSecretSpan(line, t3e, mode, false)

	case strings.EqualFold(tok1, "message-digest-key"):
		// message-digest-key <id> md5 <secret...>
		_, t2e, ok2 := nextBoundedDirectiveToken(line, t1e, maxAuthIDTokenLen, mode)
		if !ok2 {
			return 0, 0, false
		}
		t3s, t3e, ok3 := nextBoundedDirectiveToken(line, t2e, len("md5"), mode)
		if !ok3 || !strings.EqualFold(line[t3s:t3e], "md5") {
			return 0, 0, false
		}
		return consumeSecretSpan(line, t3e, mode, false)

	case strings.EqualFold(tok1, "authentication-key"),
		strings.EqualFold(tok1, "auth-key"),
		strings.EqualFold(tok1, "md5-key"),
		strings.EqualFold(tok1, "key-string"):
		// authentication-key <secret...> | key-string <secret...>
		return consumeSecretSpan(line, t1e, mode, false)

	case strings.EqualFold(tok1, "authentication"):
		// authentication string <secret...> | authentication ipsec spi <id> (md5|sha1) <secret...>
		t2s, t2e, ok2 := nextBoundedDirectiveToken(line, t1e, len("string"), mode)
		if !ok2 {
			return 0, 0, false
		}
		if strings.EqualFold(line[t2s:t2e], "string") {
			return consumeSecretSpan(line, t2e, mode, false)
		}
		if strings.EqualFold(line[t2s:t2e], "ipsec") {
			t3s, t3e, ok3 := nextBoundedDirectiveToken(line, t2e, len("spi"), mode)
			if !ok3 || !strings.EqualFold(line[t3s:t3e], "spi") {
				return 0, 0, false
			}
			_, t4e, ok4 := nextBoundedDirectiveToken(line, t3e, maxAuthIDTokenLen, mode)
			if !ok4 {
				return 0, 0, false
			}
			t5s, t5e, ok5 := nextBoundedDirectiveToken(line, t4e, len("sha1"), mode)
			if !ok5 || (!strings.EqualFold(line[t5s:t5e], "md5") && !strings.EqualFold(line[t5s:t5e], "sha1")) {
				return 0, 0, false
			}
			return consumeSecretSpan(line, t5e, mode, false)
		}
		return 0, 0, false

	case strings.EqualFold(tok1, "isis"):
		// isis password [clear|md5] <secret...>
		t2s, t2e, ok2 := nextBoundedDirectiveToken(line, t1e, len("password"), mode)
		if !ok2 || !strings.EqualFold(line[t2s:t2e], "password") {
			return 0, 0, false
		}
		return matchISISPasswordSecret(line, t2e, mode)

	case strings.EqualFold(tok1, "area-password"), strings.EqualFold(tok1, "domain-password"):
		// area-password|domain-password [clear|md5] <secret...> [authenticate snp ...]
		return matchISISPasswordSecret(line, t1e, mode)

	case strings.EqualFold(tok1, "enable"):
		// enable password [8] <secret...>
		t2s, t2e, ok2 := nextBoundedDirectiveToken(line, t1e, len("password"), mode)
		if !ok2 || !strings.EqualFold(line[t2s:t2e], "password") {
			return 0, 0, false
		}
		after := t2e
		if t3s, t3e, ok3 := nextBoundedDirectiveToken(line, t2e, 1, mode); ok3 && line[t3s:t3e] == "8" {
			after = t3e
		}
		return consumeSecretSpan(line, after, mode, false)

	case strings.EqualFold(tok1, "password"):
		// Standalone VTY `password [8] <secret>` only at config-command start
		// and only with 1 secret token (avoiding English diagnostic prose like
		// "password length must be between 1 and 80").
		if !barePassOK {
			return 0, 0, false
		}
		t2s, t2e, ok2 := nextBoundedDirectiveToken(line, t1e, 0, mode)
		if !ok2 {
			return 0, 0, false
		}
		if line[t2s:t2e] == "8" {
			t3s, t3e, ok3 := nextBoundedDirectiveToken(line, t2e, 0, mode)
			if !ok3 {
				return 0, 0, false
			}
			if hasNextDirectiveToken(line, t3e, mode) {
				return 0, 0, false
			}
			return t3s, t3e, true
		}
		if hasNextDirectiveToken(line, t2e, mode) {
			return 0, 0, false
		}
		return t2s, t2e, true
	}
	return 0, 0, false
}

// matchISISPasswordSecret consumes the optional `clear`/`md5` mode token and
// then returns the secret span (preserving any trailing `authenticate snp ...`).
func matchISISPasswordSecret(line string, afterKW int, mode quoteMode) (int, int, bool) {
	t1s, t1e, ok1 := nextBoundedDirectiveToken(line, afterKW, len("clear"), mode)
	if ok1 && (strings.EqualFold(line[t1s:t1e], "clear") || strings.EqualFold(line[t1s:t1e], "md5")) {
		return consumeSecretSpan(line, t1e, mode, true)
	}
	return consumeSecretSpan(line, afterKW, mode, true)
}

// hasNextDirectiveToken reports in O(1) whether another non-whitespace token
// exists on the current logical command line at or after pos.
func hasNextDirectiveToken(line string, pos int, mode quoteMode) bool {
	i := pos
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return !atLogicalLineEnd(line, i, mode)
}

// nextBoundedDirectiveToken scans the next non-whitespace token in line
// starting at or after pos, stopping at end-of-line, CR, or (inside a quoted
// literal) a closing quote boundary or Python repr escaped newline/CR. When
// maxLen > 0, scanning aborts immediately with ok=false once the token exceeds
// maxLen bytes.
func nextBoundedDirectiveToken(line string, pos, maxLen int, mode quoteMode) (tokStart, tokEnd int, ok bool) {
	i := pos
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if atLogicalLineEnd(line, i, mode) {
		return 0, 0, false
	}
	tokStart = i
	qByte := mode.quoteByte()
	pyRepr := mode.isPythonRepr()
	for i < len(line) {
		c := line[i]
		if c == ' ' || c == '\t' || c == '\r' {
			break
		}
		if pyRepr && c == '\\' && i+1 < len(line) {
			next := line[i+1]
			if next == 'n' || next == 'r' {
				break
			}
			i += 2
			if maxLen > 0 && i-tokStart > maxLen {
				return 0, 0, false
			}
			continue
		}
		if qByte != 0 && c == qByte && isClosingQuoteBoundary(line, i, mode) {
			break
		}
		i++
		if maxLen > 0 && i-tokStart > maxLen {
			return 0, 0, false
		}
	}
	if i == tokStart {
		return 0, 0, false
	}
	return tokStart, i, true
}

// atLogicalLineEnd reports whether pos is at the end of the current logical FRR
// command line.
func atLogicalLineEnd(line string, pos int, mode quoteMode) bool {
	if pos >= len(line) || line[pos] == '\r' {
		return true
	}
	if mode.isPythonRepr() && line[pos] == '\\' && pos+1 < len(line) && (line[pos+1] == 'n' || line[pos+1] == 'r') {
		return true
	}
	if q := mode.quoteByte(); q != 0 && line[pos] == q && isClosingQuoteBoundary(line, pos, mode) {
		return true
	}
	return false
}

// consumeSecretSpan consumes the secret operand starting after a matched
// directive keyword through the end of the logical command line (so multi-word
// rejected passwords never leak trailing tokens), preserving an optional IS-IS
// `authenticate snp ...` clause when allowISISAuthSNP is true.
func consumeSecretSpan(line string, pos int, mode quoteMode, allowISISAuthSNP bool) (int, int, bool) {
	secStart, secEnd, ok := nextBoundedDirectiveToken(line, pos, 0, mode)
	if !ok {
		return 0, 0, false
	}
	for {
		nextStart, nextEnd, hasNext := nextBoundedDirectiveToken(line, secEnd, 0, mode)
		if !hasNext {
			break
		}
		if allowISISAuthSNP && strings.EqualFold(line[nextStart:nextEnd], "authenticate") {
			if snpStart, snpEnd, hasSNP := nextBoundedDirectiveToken(line, nextEnd, len("snp"), mode); hasSNP &&
				strings.EqualFold(line[snpStart:snpEnd], "snp") {
				break
			}
		}
		secEnd = nextEnd
	}
	return secStart, secEnd, true
}

// scrubKnownFRRSecrets applies Layer-2 token-bounded literal scrubbing for
// configured plaintext secrets (len >= minLiteralScrubSecretLen), including
// quote/backslash-escaped forms produced by Python repr or Go %q.
func scrubKnownFRRSecrets(s string, secrets []string) string {
	candidates := expandSecretVariants(secrets)
	if len(candidates) == 0 {
		return s
	}
	out := s
	for _, sec := range candidates {
		if !strings.Contains(out, sec) {
			continue
		}
		out = replaceSecretTokenBounded(out, sec)
	}
	return out
}

// expandSecretVariants builds the deduplicated, length-descending list of raw
// and escaped forms for secrets meeting minLiteralScrubSecretLen.
func expandSecretVariants(secrets []string) []string {
	var all []string
	for _, sec := range secrets {
		if len(sec) < minLiteralScrubSecretLen || sec == config.SecretRedacted {
			continue
		}
		all = append(all, sec)
		if strings.ContainsAny(sec, `\"'`) {
			bs := strings.ReplaceAll(sec, `\`, `\\`)
			all = append(all, bs)
			if strings.ContainsRune(sec, '\'') {
				all = append(all, strings.ReplaceAll(bs, `'`, `\'`))
			}
			if strings.ContainsRune(sec, '"') {
				all = append(all, strings.ReplaceAll(bs, `"`, `\"`))
			}
		}
	}
	return mergeUniqueSecretsDesc(all)
}

// replaceSecretTokenBounded replaces every occurrence of sec in s that sits on
// word boundaries (so a secret like "pass" does not corrupt "password" or
// "--test") with config.SecretRedacted.
func replaceSecretTokenBounded(s, sec string) string {
	var b strings.Builder
	changed := false
	leftWord := isSecretWordByte(sec[0])
	rightWord := isSecretWordByte(sec[len(sec)-1])
	copied := 0
	for i := 0; i <= len(s)-len(sec); {
		idx := strings.Index(s[i:], sec)
		if idx < 0 {
			break
		}
		pos := i + idx
		end := pos + len(sec)
		leftOK := !leftWord || pos == 0 || !isSecretWordByte(s[pos-1]) || endsWithEscapedWhitespace(s, pos)
		rightOK := !rightWord || end == len(s) || !isSecretWordByte(s[end])
		if leftOK && rightOK {
			if !changed {
				b.Grow(len(s))
				changed = true
			}
			b.WriteString(s[copied:pos])
			b.WriteString(config.SecretRedacted)
			copied = end
			i = end
			continue
		}
		i = pos + 1
	}
	if !changed {
		return s
	}
	b.WriteString(s[copied:])
	return b.String()
}

// isSecretWordByte reports whether c is an identifier/word byte for token
// boundary checks in Layer-2 literal scrubbing.
func isSecretWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '-'
}
