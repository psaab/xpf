package config

import (
	"fmt"
	"strings"
)

// #1798: free-text config values (interface/zone/policy descriptions,
// annotations, auth keys, IKE secrets) flow verbatim into generated
// config files — systemd-networkd units, frr.conf, swanctl.conf. The
// lexer maps the `\n` escape inside a quoted string to a real newline
// (lexer.go readString), so a value like "lan\nDHCP=ipv4" injects an
// arbitrary directive into the generated file. Two config-level layers
// defend against this:
//
//   - The STRICT compile path (CompileConfig / CompileConfigForNode,
//     reached only via commit / commit-check — Store.compileTree)
//     hard-rejects any tree value or annotation containing an ASCII
//     control character, so a new operator edit fails loudly at commit
//     time. This check deliberately does NOT live in SchemaValidate:
//     the lenient boot/peer-sync paths need the value scrubbed IN
//     PLACE, which the read-only schema walk cannot do. (Since #1319
//     PR 2, SchemaValidate violations are themselves downgraded to a
//     warning on those tolerant paths — configstore.compileTreeLenient
//     — so a bad persisted typed leaf cannot fail boot either.)
//
//   - The LENIENT compile path (CompileConfigLenient /
//     CompileConfigForNodeLenient — Store.Load, Store.SyncApply, and
//     read-only peer-interface display) sanitizes the values in place
//     with a warning instead, and the configstore migration helper
//     SanitizeTreeControlChars cleans the stored tree itself so an
//     already-persisted bad value can neither fail boot nor make the
//     operator's next unrelated commit fail mysteriously.
//
// The RENDER-SIDE layer is independent of both: networkd sanitizes controls
// and trailing-backslash continuations only in free-text Description= fields,
// and refuses unsafe single-token structured values (#10718); FRR and IPsec
// apply their own consumer-grammar sanitizers and guards at render time.
//
// #3900: a second, annotation-only injection class rides the same two
// layers. Node annotations (the `annotate` command) are emitted VERBATIM
// into `/* ... */` block comments by ast_format.go. An annotation
// containing the sequence `*/` closes the comment early, so every token
// after it is re-lexed as real configuration on the next Format→Parse
// round-trip — HA config sync (the primary formats, the secondary
// re-parses) and rollback/archive reload. `/*` is neutralized on the
// same footing (a stray open would swallow following statements as an
// unterminated comment). The strict commit path REJECTS a comment
// delimiter in an annotation; the lenient load/peer-sync path scrubs it
// in place (breaking the pair with a space). The comment-delimiter guard
// is applied to annotations only, because config VALUES cannot open a
// comment: quoteKey quotes any value that would, and the lexer never
// starts a comment inside a quoted string.
//
// #6523 corrected the justification for that last clause. The original
// #3900 wording was "values are emitted quoted", which was never true:
// quoteKey emitted a value bare whenever every byte satisfied
// isIdentChar, and isIdentChar admits `/`, `*` and `:` — so a value of
// `//x`, `/*x*/` or `inactive:` went out unquoted and was re-read as a
// comment or as the parser's deactivation marker on the next Parse. The
// premise holds now, for a narrower reason: quoteKey's predicate was
// tightened (bareKeySafe, ast.go) so that bare emission requires the
// text to re-lex through the REAL lexer as exactly one identifier equal
// to itself, and to not be a parser-level marker. Values still need no
// scrubbing here — but because the serializer quotes SPECIFICALLY WHAT
// IS UNSAFE, not because all values are quoted. Most still go bare.

// hasControlChars reports whether s contains any ASCII control
// character: the full C0 set (0x00–0x1F, which includes \n, \r and \t)
// or DEL (0x7F). The byte-wise scan is correct for UTF-8 input because
// multi-byte sequences never contain bytes below 0x80.
func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// sanitizeControlChars returns s with every ASCII control character
// (C0 set and DEL) replaced by a single space. Replacing rather than
// deleting keeps adjacent words readable ("lan\nDHCP=ipv4" becomes
// "lan DHCP=ipv4", not "lanDHCP=ipv4").
func sanitizeControlChars(s string) string {
	if !hasControlChars(s) {
		return s
	}
	b := []byte(s)
	for i := range b {
		if b[i] < 0x20 || b[i] == 0x7f {
			b[i] = ' '
		}
	}
	return string(b)
}

// ValidateAnnotationText returns a non-nil error if the annotation text
// contains an ASCII control character or a `*/`/`/*` block-comment
// delimiter (#3900). It is the single validation entry point for the
// `annotate` command path (configstore.Store.Annotate), giving the
// operator immediate feedback instead of deferring the rejection to
// commit. The strict commit path (validateNodesControlChars) applies the
// same rule as a backstop for annotations introduced by any other route.
func ValidateAnnotationText(annotation string) error {
	if hasControlChars(annotation) {
		return fmt.Errorf("annotation %q contains control characters (newlines and other control characters are not allowed in annotations)", annotation)
	}
	if hasCommentDelim(annotation) {
		return fmt.Errorf("annotation %q contains a comment delimiter (the sequences '*/' and '/*' are not allowed in annotations — they would close the comment and inject the remaining text as configuration on reload)", annotation)
	}
	return nil
}

// hasCommentDelim reports whether s contains a block-comment delimiter
// (`*/` or `/*`). Annotations are emitted verbatim between `/* */`, so
// either sequence lets annotation text escape the comment on the next
// Format→Parse round-trip (#3900). Values never need this check — a value
// carrying a comment delimiter is emitted QUOTED by quoteKey/bareKeySafe
// (#6523), and the lexer does not start a comment inside a quoted string, so
// the delimiter cannot escape. Most values are still emitted BARE; it is
// specifically the unsafe ones that get quoted. The guard is therefore used on
// annotations only, which are emitted verbatim between `/* */` and so have no
// equivalent protection.
func hasCommentDelim(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '*' && s[i+1] == '/' {
			return true
		}
		if s[i] == '/' && s[i+1] == '*' {
			return true
		}
	}
	return false
}

// sanitizeCommentDelim breaks every block-comment delimiter (`*/`, `/*`)
// in s by inserting a single space between the two characters, so the
// text can no longer close or open a `/* */` comment. The single
// left-to-right pass also splits chained delimiters such as `*/*` and
// `/*/` (a delimiter created by a preceding split is re-examined on the
// next byte), so the result is guaranteed free of both sequences.
// Replacing rather than deleting keeps the annotation readable.
func sanitizeCommentDelim(s string) string {
	if !hasCommentDelim(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		b.WriteByte(s[i])
		if i+1 < len(s) {
			if (s[i] == '*' && s[i+1] == '/') || (s[i] == '/' && s[i+1] == '*') {
				b.WriteByte(' ')
			}
		}
	}
	return b.String()
}

// joinNodePath builds a human-readable config path for error/warning
// messages. Key values are sanitized for display so a path containing
// the offending newline does not itself produce a multi-line message.
func joinNodePath(prefix string, keys []string) string {
	clean := make([]string, len(keys))
	for i, k := range keys {
		clean[i] = sanitizeControlChars(k)
	}
	joined := strings.Join(clean, " ")
	if prefix == "" {
		return joined
	}
	return prefix + " " + joined
}

// renderNodePathFlat builds the human-readable path from a FLATTENED key path,
// masking every secret VALUE token (#7395).
//
// It resolves secrecy through secretIndices (ast_redact.go) — the SAME
// resolution the raw-AST display paths use, and the only one in the tree that is
// AST-SHAPE INDEPENDENT. That is the whole point: `authentication-key <PSK>`
// arrives either as ONE node whose Keys are ["authentication-key", "<PSK>"]
// (flat-set) or as TWO chained nodes (hierarchical parse), and a predicate that
// reads keys[0] matches the keyword in the first shape and the VALUE in the
// second. secretIndices sees the flattened path, so both shapes resolve
// identically.
func renderNodePathFlat(fp []string) string {
	clean := make([]string, len(fp))
	for i, k := range fp {
		clean[i] = sanitizeControlChars(k)
	}
	secIdxs := secretValueIndicesFlat(fp)
	for idx := range secIdxs {
		if idx >= 0 && idx < len(clean) {
			clean[idx] = SecretRedacted
		}
	}
	for _, idx := range urlLeafIndices(fp) {
		if idx >= 0 && idx < len(clean) && !secIdxs[idx] {
			if red := RedactURL(fp[idx]); red != fp[idx] {
				clean[idx] = sanitizeControlChars(red)
			}
		}
	}
	return strings.Join(clean, " ")
}

// classifyControlCharNode renders the diagnostic path tokens for node n at
// flattened path fp (base + n.Keys) and reports which local n.Keys indices
// carry a credential whose raw value must be withheld from strict control-char
// errors (#6625, #7395, #18998).
//
// displayBase carries the already-redacted ancestor tokens (len == len(base))
// so descendants can never re-render an unredacted ancestor embedded command.
//
// It reuses the existing #17270/#18997 classifiers directly —
// secretValueIndicesFlat (secretIndices ∪ secretLeafKeywords),
// urlLeafIndices + RedactURL, and the embedded change-configuration commands
// sites discovered by forEachEmbeddedPayload + redactEmbeddedCommand /
// embeddedJudgedTokens16726 — rather than maintaining a parallel classifier.
func classifyControlCharNode(n *Node, fp, base, displayBase []string, sites []embeddedPayloadSite) ([]string, map[int]bool) {
	clean := make([]string, len(fp))
	copy(clean, displayBase)
	for i, k := range n.Keys {
		clean[len(base)+i] = sanitizeControlChars(k)
	}
	withhold := map[int]bool{}

	secIdxs := secretValueIndicesFlat(fp)
	for idx := range secIdxs {
		if idx >= 0 && idx < len(clean) {
			clean[idx] = SecretRedacted
			if idx >= len(base) {
				withhold[idx-len(base)] = true
			}
		}
	}

	for _, idx := range urlLeafIndices(fp) {
		if idx < 0 || idx >= len(clean) || secIdxs[idx] {
			continue
		}
		if idx < len(displayBase) && displayBase[idx] != sanitizeControlChars(base[idx]) {
			continue
		}
		if red := RedactURL(fp[idx]); red != fp[idx] {
			clean[idx] = sanitizeControlChars(red)
			if idx >= len(base) {
				withhold[idx-len(base)] = true
			}
		}
	}

	for _, site := range sites {
		if site.node != n || site.start < 0 || site.start >= len(n.Keys) {
			continue
		}
		if !site.joined {
			local := site.start
			fpIdx := len(base) + local
			disp, sensitive := redactEmbeddedCommandForControlChar(n.Keys[local])
			if sensitive && fpIdx >= 0 && fpIdx < len(clean) {
				clean[fpIdx] = disp
				withhold[local] = true
			}
			continue
		}

		// Joined (unquoted) embedded command tail: evaluate BOTH the canonical
		// #17270 site.command() contract (catching split/quoted keywords,
		// unterminated comment prefixes, and provenance-less control-byte
		// payloads) AND per-token verb-normalized secret/URL classifiers. If
		// either flags the tail as sensitive, fail closed across the entire
		// joined span so no credential fragment can survive into errors or
		// logs (#18998).
		tail := n.Keys[site.start:]
		_, joinedSensitive := redactEmbeddedCommandForControlChar(site.command())
		if !joinedSensitive {
			judged := embeddedJudgedTokens16726(tail)
			if len(secretValueIndicesFlat(judged)) > 0 {
				joinedSensitive = true
			}
			if !joinedSensitive {
				for _, j := range urlLeafIndices(judged) {
					local := site.start + j
					if local >= 0 && local < len(n.Keys) && RedactURL(n.Keys[local]) != n.Keys[local] {
						joinedSensitive = true
						break
					}
				}
			}
			if !joinedSensitive {
				for j, tok := range tail {
					local := site.start + j
					if !n.KeyQuoted(local) && !strings.ContainsAny(tok, " \t\r\n") {
						continue
					}
					if _, sens := redactEmbeddedTokenForControlChar(tok); sens {
						joinedSensitive = true
						break
					}
				}
			}
		}
		if joinedSensitive {
			for j := range tail {
				local := site.start + j
				fpIdx := len(base) + local
				if fpIdx >= 0 && fpIdx < len(clean) {
					clean[fpIdx] = SecretRedacted
					withhold[local] = true
				}
			}
		}
	}

	return clean, withhold
}

// redactEmbeddedCommandForControlChar runs the canonical #16726/#17270
// embedded-command redactor on a change-configuration command payload before
// it is rendered into a control-char error or sanitizer log (#18998).
// Whenever the payload carries control characters and triggers any secret/URL
// or fail-closed redaction (or fails to lex cleanly end-to-end), it fails
// closed to SecretRedacted instead of trusting control-char-corrupted token
// boundaries (for example, a bare missing-'@' URL split across '\n' or '\x07').
func redactEmbeddedCommandForControlChar(raw string) (display string, sensitive bool) {
	redacted, changed := redactEmbeddedCommand(raw, false)
	sanitized := sanitizeControlChars(raw)
	if !changed && sanitized != raw {
		if redSan, chSan := redactEmbeddedCommand(sanitized, false); chSan {
			redacted, changed = redSan, true
		}
	}
	if !changed {
		return sanitized, false
	}
	if hasControlChars(raw) {
		return SecretRedacted, true
	}
	if _, _, lexOK, _ := lexConfigMutationLineStrict15167WithComments(sanitized); !lexOK {
		return SecretRedacted, true
	}
	return sanitizeControlChars(redacted), true
}

// redactEmbeddedTokenForControlChar checks a single quoted or whitespace-bearing
// token inside a joined embedded-command tail for nested commands or comments,
// without false-redacting an ordinary single-word identifier that happens to
// carry a non-whitespace control byte.
func redactEmbeddedTokenForControlChar(tok string) (display string, sensitive bool) {
	sanitized := sanitizeControlChars(tok)
	redacted, changed := redactEmbeddedCommand(sanitized, false)
	if !changed && strings.ContainsAny(tok, "\"#/") {
		if redOrig, chOrig := redactEmbeddedCommand(tok, false); chOrig {
			redacted, changed = redOrig, true
		}
	}
	if !changed {
		return sanitized, false
	}
	if hasControlChars(tok) {
		return SecretRedacted, true
	}
	if _, _, lexOK, _ := lexConfigMutationLineStrict15167WithComments(sanitized); !lexOK {
		return SecretRedacted, true
	}
	return sanitizeControlChars(redacted), true
}

// secretValueIndicesFlat returns the positions of the flattened key path that
// hold a secret VALUE, as the UNION of the tree's two secret-leaf resolutions.
//
// There are two because #6625 added one (secretLeafKeywords / isSecretLeaf, in
// secret.go) beside the one the raw-AST display paths already used
// (secretIndices, in ast_redact.go), and they do not agree: `password` is
// unconditional in the first and gated to `api-auth`/`dynamic-dns` in the
// second, while the second additionally knows authentication-password,
// privacy-password, simple-password, api-token, aws-secret-key,
// `community` under snmp and `key` under `authentication md5`.
//
// Taking the union rather than picking one is deliberate. Each list is a claim
// that something IS a credential; disagreement means one of them has a leaf the
// other has not learned about yet, and in a redactor the safe resolution of
// "one says secret" is secret. The cost of over-redacting is a lost diagnostic;
// the cost of under-redacting is a published credential.
//
// It is evaluated over the FLATTENED path, which is what makes it independent
// of AST shape: `authentication-key <PSK>` arrives either as ONE node whose Keys
// are ["authentication-key", "<PSK>"] (flat-set) or as TWO chained nodes
// (hierarchical parse). A predicate reading keys[0] matches the keyword in the
// first and the VALUE in the second — which is why #6625's fix covered only the
// flat shape (#7395).
//
// Both root-gated cases survive the union intact: a policy-options `community`
// is a BGP route-target name and stays legible in BOTH resolutions, so #4097's
// diagnostic is not broken.
func secretValueIndicesFlat(fp []string) map[int]bool {
	out := map[int]bool{}
	for _, i := range secretIndices(fp) {
		out[i] = true
	}
	for i, k := range fp {
		if !IsSecretLeafKeyword(k) {
			continue
		}
		// Every token after the keyword is its value (covers a multi-token or
		// bracketed-list value), matching redactSecretKeys' keys[1:] rule.
		for j := i + 1; j < len(fp); j++ {
			out[j] = true
		}
	}
	return out
}

// IsSecretValueInPath16794 reports whether the flattened config path fp
// carries a secret value at any position, resolved by the union of the
// tree's two secret resolutions (secretIndices and secretLeafKeywords —
// secretValueIndicesFlat). It is the exported form of that union for
// callers outside package config that judge a flat token path rather
// than an AST node — pkg/cliterm's history filter (#16794) resolves an
// operator's resolved set/edit path (edit cursor + line tokens) through
// this predicate so the history denylist cannot drift from the SSOT:
// a keyword either resolution claims as a credential suppresses the
// line, exactly as it would be masked on every display surface.
func IsSecretValueInPath16794(fp []string) bool {
	return len(secretValueIndicesFlat(fp)) > 0
}

// SecretLeafKeywordSet16794 returns a copy of the schema-pinned
// secretLeafKeywords set (#6625) so out-of-package pins (pkg/cliterm's
// history drift test, #16794) can iterate it without the map being
// mutable through the return value.
func SecretLeafKeywordSet16794() map[string]bool {
	out := make(map[string]bool, len(secretLeafKeywords))
	for k, v := range secretLeafKeywords {
		out[k] = v
	}
	return out
}

// SecretContextKeywords16794 returns the gated and distinctive keyword
// spellings secretIndices resolves beyond secretLeafKeywords: dual-use
// keywords secret only under an ancestor/root context, the gated
// generic keywords, and the credential-shaped/distinctive spellings
// the AST resolution knows. It exists solely so pkg/cliterm's drift
// pin (#16794) can enumerate the full keyword population both
// resolutions know; the behavioural resolution stays secretIndices /
// secretValueIndicesFlat, and callers must judge paths through
// IsSecretValueInPath16794 rather than re-implementing gates from
// this list.
func SecretContextKeywords16794() []string {
	seen := map[string]bool{}
	var out []string
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for kw := range secretLeafKeywordsByRoot {
		add(kw)
	}
	for _, k := range []string{"password", "secret", "key", "community", "trap-group", "user-password"} {
		add(k)
	}
	for _, k := range []string{
		"additional-authentication-key", "authentication-password",
		"privacy-password", "simple-password", "api-token",
		"aws-secret-key", "client-secret", "shared-secret",
		"radius-shared-secret", "auth-token", "community-name",
	} {
		add(k)
	}
	return out
}

// isSecretValueIndex reports whether position idx of the flattened key path is a
// secret VALUE token.
func isSecretValueIndex(fp []string, idx int) bool {
	return secretValueIndicesFlat(fp)[idx]
}

// splitNodePathPrefix recovers the flattened key path from the joined string
// form the exported entry points still accept. Empty prefix is the root.
func splitNodePathPrefix(prefix string) []string {
	if prefix == "" {
		return nil
	}
	return strings.Split(prefix, " ")
}

// validateNodesControlChars walks the (group-expanded) AST and returns
// an error for the first value or annotation containing a control
// character, or the first annotation containing a `*/`/`/*` comment
// delimiter (#3900). Strict commit-path only — see the package comment
// above.
func validateNodesControlChars(nodes []*Node, prefix string) error {
	return validateNodesControlCharsAt(nodes, splitNodePathPrefix(prefix))
}

// validateNodesControlCharsAt is the recursion, carrying the path as a SLICE.
//
// The slice is what makes shape-independent secrecy possible: secretIndices
// resolves a keyword to the positions of its value tokens, so it needs the
// components. Re-splitting the joined form per level would also split a string
// built from SANITIZED components, and a sanitized token can contain the space
// being split on — silently shifting every index after it.
func initialDisplayBase(base []string) []string {
	if len(base) == 0 {
		return nil
	}
	out := make([]string, len(base))
	for i, k := range base {
		out[i] = sanitizeControlChars(k)
	}
	return out
}

func validateNodesControlCharsAt(nodes []*Node, base []string) error {
	return validateNodesControlCharsWithSites(nodes, base, initialDisplayBase(base), nil)
}

func validateNodesControlCharsWithSites(nodes []*Node, base, displayBase []string, inherited map[*Node][]embeddedPayloadSite) error {
	for _, n := range nodes {
		// #6625/#7395/#18998: a credential leaf, credentialed URL, or embedded
		// change-configuration command carrying a credential must never have
		// its secret rendered into either the path prefix or the quoted value.
		fp := append(append([]string(nil), base...), n.Keys...)
		var selfSites []embeddedPayloadSite
		if inherited != nil {
			selfSites = append(selfSites, inherited[n]...)
		}
		var childSites map[*Node][]embeddedPayloadSite
		forEachEmbeddedPayload(n, fp, base, func(payload embeddedPayloadSite) {
			if payload.node == n {
				selfSites = append(selfSites, payload)
				return
			}
			if childSites == nil {
				childSites = make(map[*Node][]embeddedPayloadSite)
			}
			childSites[payload.node] = append(childSites[payload.node], payload)
		})
		for i, k := range n.Keys {
			if hasControlChars(k) {
				dispTokens, withhold := classifyControlCharNode(n, fp, base, displayBase, selfSites)
				nodePath := strings.Join(dispTokens, " ")
				if withhold[i] {
					// Report WHERE and WHAT, never the value. The offset plus
					// the byte is enough to fix the input — a leading tab from
					// a password manager is offset 0, a trailing CR is the last
					// offset — and discloses nothing. Rendering it would put the
					// credential into commit output, the daemon log and the
					// audit journal, which is exactly what the operator was
					// trying to set privately.
					return fmt.Errorf("%s: value contains %s (newlines and other control characters are not allowed in configuration values; the value is not shown because this statement carries a credential)", nodePath, describeControlChar(k))
				}
				return fmt.Errorf("%s: value %q contains control characters (newlines and other control characters are not allowed in configuration values)", nodePath, k)
			}
		}
		if hasControlChars(n.Annotation) {
			dispTokens, _ := classifyControlCharNode(n, fp, base, displayBase, selfSites)
			return fmt.Errorf("%s: annotation %q contains control characters (newlines and other control characters are not allowed in annotations)", strings.Join(dispTokens, " "), n.Annotation)
		}
		if hasCommentDelim(n.Annotation) {
			dispTokens, _ := classifyControlCharNode(n, fp, base, displayBase, selfSites)
			return fmt.Errorf("%s: annotation %q contains a comment delimiter (the sequences '*/' and '/*' are not allowed in annotations — they would close the comment and inject the remaining text as configuration on reload)", strings.Join(dispTokens, " "), n.Annotation)
		}
		if len(n.Children) > 0 {
			var childDisplayBase []string
			if len(selfSites) > 0 {
				childDisplayBase, _ = classifyControlCharNode(n, fp, base, displayBase, selfSites)
			} else {
				childDisplayBase = make([]string, len(fp))
				copy(childDisplayBase, displayBase)
				for i, k := range n.Keys {
					childDisplayBase[len(base)+i] = sanitizeControlChars(k)
				}
			}
			if err := validateNodesControlCharsWithSites(n.Children, fp, childDisplayBase, childSites); err != nil {
				return err
			}
		}
	}
	return nil
}

// sanitizeNodesControlChars walks the AST replacing control characters
// in values and annotations in place — and breaking any `*/`/`/*`
// comment delimiter in an annotation (#3900) — returning one
// human-readable config path per modified node. Lenient-path
// counterpart of validateNodesControlChars.
func sanitizeNodesControlChars(nodes []*Node, prefix string) []string {
	return sanitizeNodesControlCharsAt(nodes, splitNodePathPrefix(prefix))
}

// sanitizeNodesControlCharsAt is the lenient recursion, carrying the path as a
// slice for the same reason its strict twin does.
func sanitizeNodesControlCharsAt(nodes []*Node, base []string) []string {
	return sanitizeNodesControlCharsWithSites(nodes, base, initialDisplayBase(base), nil)
}

func sanitizeNodesControlCharsWithSites(nodes []*Node, base, displayBase []string, inherited map[*Node][]embeddedPayloadSite) []string {
	var warnings []string
	for _, n := range nodes {
		// #7395/#18998: discover embedded payload sites and classify against
		// the PRE-sanitized keys BEFORE mutating n.Keys in place, so
		// non-whitespace control bytes (\x07, \x00) cannot be rewritten into
		// spaces before !lexOK / embeddedKeyIsQuoted / hasControlChars see
		// them. The caller LOGS each path this returns on Store.Load (boot)
		// and Store.SyncApply (HA peer-sync).
		origFP := append(append([]string(nil), base...), n.Keys...)
		var selfSites []embeddedPayloadSite
		if inherited != nil {
			selfSites = append(selfSites, inherited[n]...)
		}
		var childSites map[*Node][]embeddedPayloadSite
		forEachEmbeddedPayload(n, origFP, base, func(payload embeddedPayloadSite) {
			if payload.node == n {
				selfSites = append(selfSites, payload)
				return
			}
			if childSites == nil {
				childSites = make(map[*Node][]embeddedPayloadSite)
			}
			childSites[payload.node] = append(childSites[payload.node], payload)
		})

		changed := false
		for _, k := range n.Keys {
			if hasControlChars(k) {
				changed = true
				break
			}
		}
		if !changed && (hasControlChars(n.Annotation) || hasCommentDelim(n.Annotation)) {
			changed = true
		}

		var childDisplayBase []string
		if changed || (len(n.Children) > 0 && len(selfSites) > 0) {
			dispTokens, _ := classifyControlCharNode(n, origFP, base, displayBase, selfSites)
			if changed {
				warnings = append(warnings, strings.Join(dispTokens, " "))
			}
			if len(n.Children) > 0 {
				childDisplayBase = dispTokens
			}
		}

		for i, k := range n.Keys {
			if hasControlChars(k) {
				n.Keys[i] = sanitizeControlChars(k)
			}
		}
		if hasControlChars(n.Annotation) {
			n.Annotation = sanitizeControlChars(n.Annotation)
		}
		if hasCommentDelim(n.Annotation) {
			n.Annotation = sanitizeCommentDelim(n.Annotation)
		}

		if len(n.Children) > 0 {
			sanFP := append(append([]string(nil), base...), n.Keys...)
			if childDisplayBase == nil {
				childDisplayBase = append(append([]string(nil), displayBase...), n.Keys...)
			}
			warnings = append(warnings, sanitizeNodesControlCharsWithSites(n.Children, sanFP, childDisplayBase, childSites)...)
		}
	}
	return warnings
}

// SanitizeTreeControlChars replaces ASCII control characters (C0 set
// and DEL) with spaces in every value and annotation of the tree, in
// place, and returns one human-readable config path per modified node.
//
// This is the #1798 migration helper for the tolerant ingest paths
// (Store.Load on boot, Store.SyncApply on HA peer-sync): it cleans the
// tree that will become the active/candidate config so an
// already-persisted bad value cannot fail boot now or fail the
// operator's next unrelated strict commit later. Callers should log
// each returned path as a warning.
func SanitizeTreeControlChars(tree *ConfigTree) []string {
	if tree == nil {
		return nil
	}
	return sanitizeNodesControlChars(tree.Children, "")
}
