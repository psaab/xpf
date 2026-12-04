package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// ast_redact.go masks secret leaf VALUES in the raw-AST render paths.
//
// #2053 made the TYPED compiled-config render safe: the config.Secret newtype
// redacts Secret-typed secrets on JSON marshal (and YAML for Secret-typed
// fields), so GET /api/v1/config
// (which json-encodes the compiled *config.Config) no longer leaks cleartext.
// But the AST-render surface — Format / FormatSet / FormatJSON / FormatXML /
// FormatInheritance / FormatCompare in ast_format.go — walks the *ConfigTree
// AST and prints leaf key tokens VERBATIM. That surface backs the REST config
// show / export / search / rollback endpoints and the gRPC ShowConfig RPC, so
// those returned the same secrets (#2053 protects) in CLEARTEXT (#4051, fable
// F-020). Junos redacts secrets in `show configuration` (SECRET-DATA); xpf's
// raw-AST paths did not.
//
// RedactedClone masks the secret leaf values so the AST-render display paths
// mirror the #2053 guarantee. It is a DISPLAY-only transform applied at the
// REST + gRPC boundary: the cleartext Format() on the real tree still backs HA
// config sync (daemon_ha_sync.go), the DR/compliance archive (daemon_flow.go),
// on-disk persistence + rollback (configstore) and the on-box CLI, none of
// which may lose the real secret.
//
// Secret-leaf and URL-leaf classification lives in secret_classify.go
// (secretIndices / urlLeafIndices), the single canonical classifier shared by
// AST display redaction, schema diagnostics, control-character validation, and
// CLI history suppression (#17274).

// SecretDataPlaceholder is the mask emitted in place of a secret leaf value on
// the raw-AST render/display paths. It mirrors the Junos SECRET-DATA idiom and
// is deliberately distinct from the typed-struct redaction sentinel
// (SecretRedacted, "<redacted>") so the two surfaces stay independently
// greppable. It contains non-identifier characters, so a text/set/XML render
// quotes it — the output stays structurally valid.
const SecretDataPlaceholder = "##SECRET-DATA##"

// RedactedClone returns a deep copy of the tree with every secret leaf value
// masked by SecretDataPlaceholder, for the raw-AST DISPLAY paths (REST config
// show / export / search / rollback + gRPC ShowConfig / ShowCompare /
// ShowRollback). Structure, ordering, inactive markers and all non-secret
// values are preserved, so the redacted render is byte-identical to the
// cleartext render except at the masked value tokens. Returns nil for a nil
// receiver (callers mirror the nil handling of their cleartext siblings).
//
// It operates on a clone so the live tree — the SSOT for HA sync, the DR
// archive and persistence — is never mutated.
func (t *ConfigTree) RedactedClone() *ConfigTree {
	if t == nil {
		return nil
	}
	c := t.Clone()
	redactNodes(c.Children, nil)
	return c
}

// FormatCompareRedacted returns a hierarchical diff with secret values
// constant-masked on both arms. A changed secret also emits an adjacent
// 8-hex SHA-256 fingerprint metadata line, so equality is preserved without
// placing the fingerprint in the rendered value arm. URL credentials receive
// the same treatment while their already-redacted URL context is preserved.
func FormatCompareRedacted(oldTree, newTree *ConfigTree) string {
	diff := FormatCompare(fingerprintRedactedClone(oldTree), fingerprintRedactedClone(newTree))
	return maskCompareFingerprints(diff)
}

// FormatCompareRedactedAtPath is FormatCompareRedacted filtered to path
// (#15272 B24-03).
//
// #15942 H2-03: the path is navigated on the UNREDACTED trees first and
// only the matched subtrees are fingerprint-redacted. Redacting the
// whole tree first rewrites identity tokens the path itself names
// (`snmp community <name>`, a credential-bearing `archive-sites <url>`),
// so navigation by the caller's original path matched nothing and a
// valid secret-identity path rendered "" / "[no changes]" even when
// the subtree changed.
func FormatCompareRedactedAtPath(oldTree, newTree *ConfigTree, path []string) string {
	if len(path) == 0 {
		return FormatCompareRedacted(oldTree, newTree)
	}
	oldMatches, oldWidth := scopedMatches15942(oldTree, path)
	newMatches, newWidth := scopedMatches15942(newTree, path)
	if len(oldMatches) == 0 && len(newMatches) == 0 {
		return ""
	}
	width := oldWidth
	if len(oldMatches) == 0 {
		width = newWidth
	}
	parentPrefix := append([]string(nil), path[:len(path)-width]...)
	// #15942 (fold): a DESCENDANT scope's parent prefix is rendered as
	// output context ([edit …] header, set-line prefixes), so it must
	// not reprint secret identity tokens the scope passed THROUGH
	// (`snmp community public authorization` must not print `public`).
	parentPrefix = maskSecretPathComponents15942(parentPrefix)
	var b strings.Builder
	diffNodes(&b, fingerprintMatches15942(oldMatches, parentPrefix), fingerprintMatches15942(newMatches, parentPrefix), parentPrefix)
	return maskCompareFingerprints(b.String())
}

// scopedMatches15942 navigates path on tree (unredacted) and reports the
// matches plus the consumed width, mirroring FormatCompareAtPath.
func scopedMatches15942(t *ConfigTree, path []string) ([]*Node, int) {
	if t == nil {
		return nil, 0
	}
	return navigatePathWidth(t.Children, path)
}

// fingerprintMatches15942 fingerprint-redacts clones of matched nodes.
// base is the parent prefix the matches sit under, so secretIndices /
// urlLeafIndices see the same flattened path the whole-tree walk saw.
func fingerprintMatches15942(matches []*Node, base []string) []*Node {
	if len(matches) == 0 {
		return nil
	}
	out := make([]*Node, len(matches))
	for i, m := range matches {
		out[i] = cloneNodes([]*Node{m})[0]
	}
	fingerprintCompareNodes(out, append([]string(nil), base...))
	return out
}

// FormatPathRedacted renders the subtree at path with secrets masked
// (#15942 H2-03) — the navigate-then-redact order: the path is navigated
// on the UNREDACTED tree and cloned matches are masked before rendering,
// so a path naming a masked identity token (`snmp community <name>`)
// finds its subtree where redact-then-navigate matched nothing.
func (t *ConfigTree) FormatPathRedacted(path []string) string {
	matches, _ := t.redactedScopedMatches(path)
	if matches == nil {
		return ""
	}
	var b strings.Builder
	for _, n := range matches {
		renderScopedHierarchical15942(&b, n)
	}
	return b.String()
}

// FormatPathSetRedacted is FormatPathRedacted in `display set` form.
func (t *ConfigTree) FormatPathSetRedacted(path []string) string {
	matches, width := t.redactedScopedMatches(path)
	if matches == nil {
		return ""
	}
	if len(path) == 0 {
		return (&ConfigTree{Children: matches}).FormatSet()
	}
	// FormatPathSet renders from path prefixes reconstructed from the
	// caller's tokens. Feed it an ephemeral parent chain whose matched
	// terminal nodes are the already-masked clones; joining the set lines
	// with the original prefix restores the exact requested spelling.
	// The set-line prefix is output, not navigation: mask any secret
	// identity component it names (see FormatCompareRedactedAtPath).
	parentPrefix := maskSecretPathComponents15942(append([]string(nil), path[:len(path)-width]...))
	var b strings.Builder
	for _, n := range matches {
		prefix, prefixQuote, prefixGroup := appendNodeKeysGrouped(parentPrefix, nil, nil, n)
		if n.IsLeaf {
			fmt.Fprintf(&b, "set %s\n", joinKeysProvGrouped(prefix, prefixQuote, prefixGroup))
		} else {
			if len(n.Children) == 0 {
				fmt.Fprintf(&b, "set %s\n", joinKeysProvGrouped(prefix, prefixQuote, prefixGroup))
			}
			formatSetNodes(&b, n.Children, prefix, prefixQuote, prefixGroup)
		}
		if n.Annotation != "" {
			fmt.Fprintf(&b, "annotate %s %s\n", joinKeysProvGrouped(prefix, prefixQuote, prefixGroup), EscapedAnnotation(n.Annotation))
		}
		if n.Inactive {
			fmt.Fprintf(&b, "deactivate %s\n", joinKeysProvGrouped(prefix, prefixQuote, prefixGroup))
		}
	}
	return b.String()
}

// FormatPathJSONRedacted is FormatPathRedacted in JSON form.
func (t *ConfigTree) FormatPathJSONRedacted(path []string) string {
	matches, width := t.redactedScopedMatches(path)
	if matches == nil {
		return ""
	}
	parentPath := ""
	if len(path) > 0 {
		parentPath = strings.Join(maskSecretPathComponents15942(append([]string(nil), path[:len(path)-width]...)), " ")
	}
	data, err := marshalScopedJSON15942(matches, parentPath)
	if err != nil {
		return "{}"
	}
	return data
}

// FormatPathXMLRedacted is FormatPathRedacted in XML form.
func (t *ConfigTree) FormatPathXMLRedacted(path []string) string {
	matches, _ := t.redactedScopedMatches(path)
	if matches == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString("<configuration>\n")
	formatXMLNodes(&b, matches, 1)
	b.WriteString("</configuration>\n")
	return b.String()
}

// FormatPathInheritanceRedactedForNode is FormatPathRedacted with
// apply-groups inheritance annotations for nodeID. Inheritance expansion
// returns a fresh expanded tree, so it can use the same order: navigate
// the expanded tree by the original path, clone the matches, and mask
// only those matches before rendering with inheritance annotations.
func (t *ConfigTree) FormatPathInheritanceRedactedForNode(path []string, nodeID int) (string, error) {
	if t == nil {
		return "", nil
	}
	if len(path) == 0 {
		return t.RedactedClone().FormatPathInheritanceForNode(path, nodeID)
	}
	expanded, err := t.expandForInheritance(nodeID)
	if err != nil {
		return "", err
	}
	matches, width := navigatePathWidth(expanded.Children, path)
	if len(matches) == 0 {
		return "", nil
	}
	clones := cloneNodes(matches)
	// Mask with the true ancestor prefix the matches sit under, exactly
	// as redactedScopedMatches does: context-gated predicates test the path
	// ancestors above the matched node. The shared walker leaves the
	// caller's navigation tokens untouched.
	parentPrefix := append([]string(nil), path[:len(path)-width]...)
	redactNodes(clones, parentPrefix)
	var b strings.Builder
	for _, n := range clones {
		if n.Annotation != "" {
			fmt.Fprintf(&b, "/* %s */\n", n.Annotation)
		}
		if n.IsLeaf {
			fmt.Fprintf(&b, "%s%s;\n", inactivePrefix(n), n.QuotedKeyPath())
		} else {
			fmt.Fprintf(&b, "%s%s {\n", inactivePrefix(n), n.QuotedKeyPath())
			formatNodesInheritance(&b, n.Children, 1)
			fmt.Fprintf(&b, "}\n")
		}
	}
	return b.String(), nil
}

func renderScopedHierarchical15942(b *strings.Builder, n *Node) {
	if n.Annotation != "" {
		fmt.Fprintf(b, "/* %s */\n", n.Annotation)
	}
	if n.IsLeaf {
		fmt.Fprintf(b, "%s%s;\n", inactivePrefix(n), n.QuotedKeyPath())
		return
	}
	fmt.Fprintf(b, "%s%s {\n", inactivePrefix(n), n.QuotedKeyPath())
	formatNodes(b, n.Children, 1)
	fmt.Fprintf(b, "}\n")
}

func marshalScopedJSON15942(matches []*Node, parentPath string) (string, error) {
	obj := nodesToJSONAt(matches, parentPath)
	data, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

func (t *ConfigTree) redactedScopedMatches(path []string) ([]*Node, int) {
	if t == nil {
		return nil, 0
	}
	if len(path) == 0 {
		c := t.RedactedClone()
		if c == nil {
			return nil, 0
		}
		return c.Children, 0
	}
	matches, width := navigatePathWidth(t.Children, path)
	if len(matches) == 0 {
		return nil, width
	}
	clones := cloneNodes(matches)
	parentPrefix := append([]string(nil), path[:len(path)-width]...)
	redactNodes(clones, parentPrefix)
	return clones, width
}

func maskSecretPathComponents15942(path []string) []string {
	if len(path) == 0 {
		return path
	}
	out := append([]string(nil), path...)
	for _, idx := range secretIndices(out) {
		if idx >= 0 && idx < len(out) {
			out[idx] = SecretDataPlaceholder
		}
	}
	for _, idx := range urlLeafIndices(out) {
		if idx >= 0 && idx < len(out) {
			out[idx] = RedactURL(out[idx])
		}
	}
	return out
}

func fingerprintRedactedClone(t *ConfigTree) *ConfigTree {
	if t == nil {
		return nil
	}
	c := t.Clone()
	fingerprintCompareNodes(c.Children, nil)
	return c
}

func fingerprintCompareNodes(nodes []*Node, base []string) {
	walkSecretSites(nodes, base, func(sites redactionSiteList) bool {
		fingerprintSecretSites(sites)
		redactEmbeddedPayloads(sites.embedded, true)
		return true
	})
}

// RedactEmbeddedChangeConfigCommand masks credential values inside one
// `event-options … then change-configuration commands` payload for DISPLAY
// (#14413, fail-closed #16726). The stored command is never mutated by
// callers: the event engine executes the raw text, so this is a render-time
// transform shared by RedactedClone, `show event-options` (gRPC and CLI),
// FormatCompareRedacted, and the event-engine journal warnings.
//
// Fail closed (#16726): the redactor must cover what the store holds, not
// only what classifyPlan would run. Any verb (any case), or no verb at all,
// is judged by the SAME secretIndices/urlLeafIndices sets the AST redactor
// uses — no second list — so `pre-shared-key`, gated
// `password`/`key`/`community`, URL userinfo and every other existing leaf
// keep their exact semantics inside a command, and the value token(s) after
// a secret keyword are masked regardless of the leading verb. When the
// command does not lex cleanly end-to-end, the lenient lexer's prefix is
// judged; if it marks nothing, the credential may sit in the dropped tail,
// so the whole payload is replaced by SecretDataPlaceholder. A nonempty
// payload that lexes to zero tokens (for example, a comment-only command) is
// also replaced whole. Only an actually empty or whitespace-only command is
// returned unchanged.
// Masked tokens are replaced by SecretDataPlaceholder; tokens are re-joined
// with quoteKey so a multi-word value stays one re-parseable token.
func RedactEmbeddedChangeConfigCommand(cmd string) string {
	redacted, _ := redactEmbeddedCommand(cmd, false)
	return redacted
}

// redactEmbeddedCommand is RedactEmbeddedChangeConfigCommand plus the
// compare-fingerprint variant: a masked secret token gets the same
// \x00xpf-sha256= suffix fingerprintCompareNodes appends, so FormatCompare
// preserves secret-equality without leaking the value.
//
// Lexing: the lenient lexer's PREFIX tokens are judged even when the line
// does not lex cleanly end-to-end. If the prefix already marks a secret/URL
// token (an unbalanced quote AFTER the credential, a `@` truncating a
// credential URL — `@` is not an identifier char, so every bare URL lexes
// as a prefix), that token is masked and the command renders from the
// masked prefix: the raw credential tail is never re-joined. Only when the
// prefix marks NOTHING and the payload is nonempty — either because the line
// does not lex cleanly and the credential may sit in the dropped tail
// (`… ascii-text "<secret>`), or because the lexer discarded a comment-only
// command — is the whole payload replaced (fingerprinted as one unit in
// compare mode, so two different unjudgeable credentials still diff as
// changed). Empty and whitespace-only commands alone stay unchanged.
func redactEmbeddedCommand(cmd string, fingerprint bool) (string, bool) {
	tokens, quoted, lexOK, comments := lexConfigMutationLineStrict15167WithComments(cmd)
	if len(tokens) == 0 {
		if strings.TrimSpace(cmd) == "" {
			return cmd, false
		}
		return wholePayloadMask16726(cmd, fingerprint)
	}
	// The outer config lexer unwraps a quoted commands value as one opaque
	// token (tokens[0] is the unwrapped text). Lex those contents as an
	// embedded command too, for ANY such token: a quoted whole-command
	// (`"set ... pre-shared-key ascii-text SECRET"`) or a value whose text
	// turns the credential into a trailing comment
	// (`"set system host-name harmless # pre-shared-key ... SENTINEL"`) is
	// otherwise one harmless-looking token and its credential survives.
	// Recursion cannot loop: the inner text replays the same grammar with
	// strictly fewer quote characters. When the inner command masks
	// nothing, return it with changed=false so the caller keeps the
	// authored (quoted) token byte-identical — no churn, and the inner
	// render is never substituted for clean text. When it does mask,
	// return the FINGERPRINTED inner render verbatim: embedding the masked
	// text back into the outer token would needlessly re-encode nested
	// quotes, and the placeholder the inner render produces is exactly
	// what the outer quotes framed.
	if len(tokens) == 1 && quoted[0] && lexOK {
		if innerRendered, innerChanged := redactEmbeddedCommand(tokens[0], fingerprint); innerChanged {
			return innerRendered, true
		}
		if comments {
			return wholePayloadMask16726(cmd, fingerprint)
		}
		return cmd, false
	}
	// A quoted first token followed by ANY tail (valid token, comment,
	// or junk) hides the credential inside the opaque quoted sentence:
	// the outer token judge never marks a token inside quotes, so fail
	// closed unless the quoted content itself masks cleanly above.
	if len(tokens) > 1 && quoted[0] {
		if _, innerChanged := redactEmbeddedCommand(tokens[0], fingerprint); innerChanged {
			return wholePayloadMask16726(cmd, fingerprint)
		}
		if !lexOK || comments {
			return wholePayloadMask16726(cmd, fingerprint)
		}
		// Well-formed tail after a clean quoted sentence: judge the
		// tail tokens; if none mask, the payload still cannot be
		// rendered safely token-wise (the quoted sentence stays one
		// opaque token), so fail closed.
		return wholePayloadMask16726(cmd, fingerprint)
	}
	// A quoted credential sentence at ANY token position (not just
	// first) is one opaque token to the judge below; recurse into it
	// and fail closed when its content masks.
	for i, tok := range tokens {
		if i < len(quoted) && quoted[i] {
			if _, innerChanged := redactEmbeddedCommand(tok, fingerprint); innerChanged {
				return wholePayloadMask16726(cmd, fingerprint)
			}
		}
	}
	changed := redactEmbeddedTokens(tokens, fingerprint)
	if !lexOK && !changed {
		return wholePayloadMask16726(cmd, fingerprint)
	}
	parts := make([]string, len(tokens))
	for i, tok := range tokens {
		parts[i] = quoteKey(tok)
	}
	rendered := strings.Join(parts, " ")
	return rendered, changed || (comments && rendered != cmd)
}

func wholePayloadMask16726(cmd string, fingerprint bool) (string, bool) {
	if fingerprint {
		return SecretDataPlaceholder + compareFingerprintSuffix(cmd), true
	}
	return SecretDataPlaceholder, true
}

// redactEmbeddedTokens masks secret/URL token indices in one lexed embedded
// command in place (#16726). There is no verb gate: a `delete`, a mis-cased
// `Set`/`SET`, or any other verb can carry a credential value token in the
// stored text (the store holds it whether or not classifyPlan would run
// it), so every token is judged. The leading verb token itself (index 0) is
// never masked — secretIndices/urlLeafIndices never mark it for a real
// command, and a bare secret keyword with no following value masks nothing.
// Returns whether any token changed.
func redactEmbeddedTokens(tokens []string, fingerprint bool) bool {
	if len(tokens) == 0 {
		return false
	}
	judged := embeddedJudgedTokens16726(tokens)
	idxs := make(map[int]bool)
	for _, idx := range secretIndices(judged) {
		idxs[idx] = true
	}
	urls := make(map[int]bool)
	for _, idx := range urlLeafIndices(judged) {
		if !idxs[idx] {
			urls[idx] = true
		}
	}
	// A secret keyword in the FINAL position has no following value token
	// (its credential is a child in the hierarchical shape); secretIndices
	// only reports following indices, so nothing is masked — matching the
	// AST walk, which masks nothing there either.
	changed := false
	for idx := range idxs {
		if idx < 0 || idx >= len(tokens) {
			continue
		}
		if fingerprint {
			tokens[idx] = SecretDataPlaceholder + compareFingerprintSuffix(tokens[idx])
		} else {
			tokens[idx] = SecretDataPlaceholder
		}
		changed = true
	}
	for idx := range urls {
		if idx < 0 || idx >= len(tokens) {
			continue
		}
		redacted := RedactURL(tokens[idx])
		if redacted == tokens[idx] {
			continue
		}
		if fingerprint {
			tokens[idx] = redacted + compareURLFingerprintSuffix(tokens[idx])
		} else {
			tokens[idx] = redacted
		}
		changed = true
	}
	return changed
}

// embeddedJudgedTokens16726 returns the token slice secretIndices /
// urlLeafIndices must judge for an embedded command (#16726):
//
//   - A command whose first token IS a secret keyword (`pre-shared-key
//     ascii-text <v>`, no verb at all) is judged as-is: prepending a verb
//     would shift the keyword off its value.
//   - Otherwise the first token is a verb slot: an exact `set` is judged
//     as-is (isADUserPasswordLeaf15996 skips it), and any other verb is
//     rewritten to `set` in a COPY so that gate aligns for delete/Set/any
//     verb. The rendered tokens keep the authored verb.
//   - A single-token command has no verb+path structure; judged as-is.
func embeddedJudgedTokens16726(tokens []string) []string {
	if len(tokens) < 2 || tokens[0] == "set" || isSecretKeywordToken16726(tokens[0]) {
		return tokens
	}
	judged := append([]string(nil), tokens...)
	judged[0] = "set"
	return judged
}

// embeddedPayloadSite identifies one command stored in the AST. Quoted
// commands occupy a single key; an unquoted command is the joined tail from
// start onward. The location is the name-only outer path used by ingest errors.
type embeddedPayloadSite struct {
	node     *Node
	start    int
	joined   bool
	location string
}

func (site embeddedPayloadSite) command() string {
	if site.joined {
		return strings.Join(site.node.Keys[site.start:], " ")
	}
	return site.node.Keys[site.start]
}

func (site embeddedPayloadSite) replace(command string) {
	if !site.joined {
		site.node.Keys[site.start] = command
		return
	}
	tokens, _ := lexConfigMutationLine9938(command)
	if len(tokens) == 0 {
		// Whole-payload masks begin with `#`; preserve the placeholder as one
		// AST key instead of letting the config lexer discard it as a comment.
		site.node.replaceKeys(append(site.node.Keys[:site.start], command), nil, nil, false)
		return
	}
	keys := make([]string, 0, site.start+len(tokens))
	keys = append(keys, site.node.Keys[:site.start]...)
	keys = append(keys, tokens...)
	// Joined tails are re-tokenized; clear quote provenance rather than
	// carrying positional bits over from the old key span.
	site.node.replaceKeys(keys, nil, nil, false)
}

func redactEmbeddedPayloads(sites []embeddedPayloadSite, fingerprint bool) {
	for _, site := range sites {
		if redacted, changed := redactEmbeddedCommand(site.command(), fingerprint); changed {
			site.replace(redacted)
		}
	}
}

// forEachEmbeddedPayload is the single locator for
// `change-configuration commands` in every AST shape. The commands keyword
// must belong to n, not an ancestor; block/bracket children are grouped by the
// same quote-provenance rule as flat tails.
func forEachEmbeddedPayload(n *Node, full, base []string, visit func(embeddedPayloadSite)) {
	ci := -1
	for i := 0; i+1 < len(full); i++ {
		if full[i] == "change-configuration" && full[i+1] == "commands" {
			ci = i
			break
		}
	}
	if ci < 0 || ci+1 < len(base) {
		return
	}
	local := ci + 1 - len(base)
	if local < 0 || local >= len(n.Keys) {
		return
	}
	tailStart := local + 1
	if len(n.Children) > 0 {
		for _, child := range n.Children {
			if len(child.Keys) == 0 {
				continue
			}
			childFull := append(append([]string(nil), full...), child.Keys...)
			location := redactedLocName(childFull, len(full)-1)
			appendEmbeddedPayloadSites(child, 0, location, visit)
		}
	}
	if tailStart < len(n.Keys) {
		location := redactedLocName(full, len(base)+tailStart-1)
		appendEmbeddedPayloadSites(n, tailStart, location, visit)
	}
}

func appendEmbeddedPayloadSites(n *Node, start int, location string, visit func(embeddedPayloadSite)) {
	if embeddedKeyIsQuoted(n, start) {
		for i := start; i < len(n.Keys); i++ {
			visit(embeddedPayloadSite{node: n, start: i, location: location})
		}
		return
	}
	visit(embeddedPayloadSite{node: n, start: start, joined: true, location: location})
}

func embeddedKeyIsQuoted(n *Node, index int) bool {
	if n.KeysHaveQuoteProvenance() {
		return n.KeyQuoted(index)
	}
	return n.Keys[index] == "" || strings.Contains(n.Keys[index], " ")
}

const compareFingerprintMarker = "\x00xpf-sha256="

func compareFingerprintSuffix(value string) string {
	fingerprint := sha256.Sum256([]byte(value))
	return compareFingerprintMarker + hex.EncodeToString(fingerprint[:4]) + "\x00"
}

func compareURLFingerprintSuffix(value string) string {
	authStart := urlAuthorityStart(value)
	authEnd := len(value)
	for i := authStart; i < len(value); i++ {
		if value[i] == '/' || value[i] == '?' || value[i] == '#' {
			authEnd = i
			break
		}
	}
	authority := value[authStart:authEnd]
	var material strings.Builder
	at := strings.LastIndex(authority, "@")
	host := authority
	if at >= 0 {
		host = authority[at+1:]
	}
	if !urlHostPortPlausible(host) {
		material.WriteString(authority)
	} else if at >= 0 {
		material.WriteString(authority[:at])
	}
	if query := strings.IndexByte(value, '?'); query >= 0 {
		if material.Len() > 0 {
			material.WriteByte('\x00')
		}
		material.WriteString(value[query:])
	} else if fragment := strings.IndexByte(value, '#'); fragment >= 0 {
		if material.Len() > 0 {
			material.WriteByte('\x00')
		}
		material.WriteString(value[fragment:])
	}
	fingerprint := sha256.Sum256([]byte(material.String()))
	return compareFingerprintMarker + hex.EncodeToString(fingerprint[:4]) + "\x00"
}

func maskCompareFingerprints(diff string) string {
	var out strings.Builder
	for _, line := range strings.SplitAfter(diff, "\n") {
		maskedLine := line
		var fingerprints []string
		for {
			start := strings.Index(maskedLine, compareFingerprintMarker)
			if start < 0 {
				break
			}
			hashStart := start + len(compareFingerprintMarker)
			hashEnd := hashStart + 8
			if hashEnd >= len(maskedLine) || maskedLine[hashEnd] != '\x00' {
				break
			}
			fingerprints = append(fingerprints, maskedLine[hashStart:hashEnd])
			maskedLine = maskedLine[:start] + maskedLine[hashEnd+1:]
		}
		out.WriteString(maskedLine)
		if len(fingerprints) == 0 {
			continue
		}
		action := ""
		if strings.HasPrefix(line, "-") {
			action = "removed"
		} else if strings.HasPrefix(line, "+") {
			action = "added"
		}
		if action == "" {
			continue
		}
		for _, fingerprint := range fingerprints {
			fmt.Fprintf(&out, "    [secret fingerprint %s: %s]\n", action, fingerprint)
		}
	}
	return out.String()
}

// redactionSiteList is the single per-node inventory consumed by display
// masking, compare fingerprinting, and the ingest guard. It contains only
// sites owned by node; indices naming ancestors are retained for classification
// but consumers transform or inspect only indices at or beyond baseLen.
type redactionSiteList struct {
	node     *Node
	full     []string
	baseLen  int
	secrets  []int
	urls     []int
	embedded []embeddedPayloadSite
}

// walkSecretSites is the only recursive AST redaction walk. It classifies each
// flattened path once, locates any embedded command payload once, then gives
// that complete site list to the operation-specific visitor before descending.
// The visitor returns false to stop the traversal (the ingest guard stops once
// it finds the higher-priority secret-placeholder error).
func walkSecretSites(nodes []*Node, base []string, visit func(redactionSiteList) bool) bool {
	for _, n := range nodes {
		full := append(append([]string(nil), base...), n.Keys...)
		site := redactionSiteList{
			node:    n,
			full:    full,
			baseLen: len(base),
			secrets: secretIndices(full),
			urls:    urlLeafIndices(full),
		}
		forEachEmbeddedPayload(n, full, base, func(payload embeddedPayloadSite) {
			site.embedded = append(site.embedded, payload)
		})
		if !visit(site) {
			return false
		}
		if !n.IsLeaf && !walkSecretSites(n.Children, full, visit) {
			return false
		}
	}
	return true
}

func redactNodes(nodes []*Node, base []string) {
	walkSecretSites(nodes, base, func(site redactionSiteList) bool {
		maskRedactionSites(site)
		redactEmbeddedPayloads(site.embedded, false)
		return true
	})
}

func maskRedactionSites(site redactionSiteList) {
	for _, idx := range site.secrets {
		if idx >= site.baseLen && idx < len(site.full) {
			site.node.Keys[idx-site.baseLen] = SecretDataPlaceholder
		}
	}
	// URL-bearing leaves are transformed, not masked: RedactURL strips
	// userinfo/query/fragment while preserving the URL context.
	for _, idx := range site.urls {
		if idx >= site.baseLen && idx < len(site.full) {
			site.node.Keys[idx-site.baseLen] = RedactURL(site.node.Keys[idx-site.baseLen])
		}
	}
}

func fingerprintSecretSites(site redactionSiteList) {
	// Dedupe by path index, never value bytes: quoted strings may contain NUL.
	var seen map[int]struct{}
	if len(site.secrets)+len(site.urls) > 0 {
		seen = make(map[int]struct{}, len(site.secrets)+len(site.urls))
	}
	for _, idx := range site.secrets {
		if idx < site.baseLen || idx >= len(site.full) {
			continue
		}
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		valueIndex := idx - site.baseLen
		site.node.Keys[valueIndex] = SecretDataPlaceholder + compareFingerprintSuffix(site.node.Keys[valueIndex])
	}
	for _, idx := range site.urls {
		if idx < site.baseLen || idx >= len(site.full) {
			continue
		}
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		valueIndex := idx - site.baseLen
		value := site.node.Keys[valueIndex]
		redacted := RedactURL(value)
		if redacted != value {
			site.node.Keys[valueIndex] = redacted + compareURLFingerprintSuffix(value)
		}
	}
}

// errRedactionPlaceholderIngest is returned by checkRedactionPlaceholder when a
// SECRET leaf carries the raw-AST redaction placeholder (SecretDataPlaceholder,
// "##SECRET-DATA##"). It is the symmetric commit-ingest guard for the raw-AST
// display redaction, mirroring errRedactedSecretIngest (secret.go), which
// refuses the typed-struct sentinel ("<redacted>") on a JSON round-trip.
//
// Why this exists (#4060): RedactedClone masks every secret leaf with the
// placeholder for the REST config show / export + gRPC ShowConfig surfaces
// (#4051). Those renders are DISPLAY-only and deliberately NOT restorable — the
// cleartext SSOT still backs HA sync, the DR/compliance archive and persistence.
// But an operator who does a REST `export` (now secret-redacted) and then
// re-applies that text (a `load`/commit) would otherwise silently commit
// "##SECRET-DATA##" as the LITERAL secret for every secret leaf — the IKE PSK,
// key or community becomes the nonsense string and the tunnel/auth breaks. The
// guard rejects it on strict commits and tolerant Load / SyncApply ingress so
// the redacted export cannot masquerade as a restorable backup.
var errRedactionPlaceholderIngest = errors.New(
	"config contains the redaction placeholder " + SecretDataPlaceholder +
		" — this is a redacted export (REST show/export / gRPC ShowConfig), not a " +
		"restorable config; restore from the DR archive (request system " +
		"configuration rescue) or re-enter the secret in cleartext")

// IsRedactionPlaceholderIngestError reports whether err is the raw-AST secret
// redaction-placeholder rejection, including when wrapped by an ingress path.
func IsRedactionPlaceholderIngestError(err error) bool {
	return errors.Is(err, errRedactionPlaceholderIngest)
}

// errRedactedURLIngest is the URL-leaf sibling of errRedactionPlaceholderIngest
// (#6703). RedactURL rewrites a credential-bearing URL leaf to contain the
// typed sentinel ("<redacted>") on the display paths, and unlike the secret
// placeholder the result still LOOKS like a valid URL — so re-committing a
// redacted export would silently install a broken endpoint (a DDNS provider
// publishing to "https://host/upd?<redacted>", a feed fetched from a mangled
// URL) instead of failing loudly. That is a worse failure than the secret case,
// which is why the ingest guard is symmetric rather than optional.
var errRedactedURLIngest = errors.New(
	"config contains a redacted URL value (" + SecretRedacted + ") — this is a " +
		"redacted export (REST show/export / gRPC ShowConfig), not a restorable " +
		"config; restore from the DR archive (request system configuration " +
		"rescue) or re-enter the URL in cleartext")

// checkRedactionPlaceholder rejects a tree whose SECRET leaf value is exactly
// SecretDataPlaceholder ("##SECRET-DATA##"). It is invoked by the commit-ingest
// schema gate (SchemaValidateWithDefinitions), so it fails strict operator
// commits and remains a hard error on tolerant Load / SyncApply ingress: the
// display-only placeholder is never a valid persisted secret.
//
// Scope is exactly RedactedClone's: the SAME secret-leaf set (secretIndices) is
// used to detect the placeholder that RedactedClone used to PRODUCE it. A
// non-secret leaf that happens to carry the literal "##SECRET-DATA##" string is
// NOT rejected — RedactedClone never masks it, so ingesting it is harmless and
// rejecting it would be an over-reach. The returned error names the offending
// config path for the operator.
//
// #15209: the shared site walker also locates embedded
// `event-options … then change-configuration commands` payloads. The guard
// judges their inner tokens with the same secret/URL classifiers as display
// redaction; it does not mistake a cleartext credential for an already
// redacted export.
func checkRedactionPlaceholder(t *ConfigTree) error {
	if t == nil {
		return nil
	}
	// Fold 5 (#16090): "(at %s)" names the stanza/leaf path as rendered by
	// redactedLocName — names plus safely-masked URL context (RedactURL),
	// never a raw flattened path carrying operator-supplied values.
	var secretLoc, urlLoc string
	walkSecretSites(t.Children, nil, func(site redactionSiteList) bool {
		for _, idx := range site.secrets {
			if idx >= site.baseLen && idx < len(site.full) &&
				site.node.Keys[idx-site.baseLen] == SecretDataPlaceholder {
				secretLoc = redactedLocName(site.full, secretLeafKeywordIndex(site.full, idx))
				return false
			}
		}
		for _, idx := range site.urls {
			if urlLoc == "" && idx >= site.baseLen && idx < len(site.full) &&
				strings.Contains(site.node.Keys[idx-site.baseLen], SecretRedacted) {
				urlLoc = redactedLocName(site.full, urlLeafKeywordIndex(site.full, idx))
				break
			}
		}
		for _, payload := range site.embedded {
			if urlLoc == "" {
				urlLoc = embeddedCommandURLHit15209(payload.command(), payload.location)
			}
			if secretLoc == "" {
				secretLoc = embeddedCommandSecretHit15209(payload.command(), payload.location)
			}
			if secretLoc != "" {
				return false
			}
		}
		return true
	})
	if secretLoc != "" {
		return fmt.Errorf("%w (at %s)", errRedactionPlaceholderIngest, secretLoc)
	}
	if urlLoc != "" {
		return fmt.Errorf("%w (at %s)", errRedactedURLIngest, urlLoc)
	}
	return nil
}

// redactedLocName renders a safe location for a guard hit: the flattened
// path up to and including the offending leaf KEYWORD, with secret-indexed
// values masked and URL-classified values transformed by redactSecretPath.
// For an embedded change-configuration hit, the location is the outer
// event-policy stanza path without the payload token. Callers pass the
// flattened path and the index of the last token to keep.
func redactedLocName(full []string, keep int) string {
	if keep >= len(full) {
		keep = len(full) - 1
	}
	if keep < 0 {
		return ""
	}
	return strings.Join(redactSecretPath(full[:keep+1]), " ")
}

// secretLeafKeywordIndex returns the index in full of the keyword that
// opened the secret span containing value index idx: walk back from
// idx-1 while the token is itself secret-indexed as a value.
func secretLeafKeywordIndex(full []string, idx int) int {
	keep := idx - 1
	for keep > 0 {
		isVal := false
		for _, si := range secretIndices(full[:keep+1]) {
			if si == keep {
				isVal = true
				break
			}
		}
		if !isVal {
			break
		}
		keep--
	}
	if keep < 0 {
		keep = idx
	}
	return keep
}

// urlLeafKeywordIndex is the urlLeafIndices twin: the keyword is the
// token immediately before the first URL value token; walk back over
// any additional URL-indexed tokens.
func urlLeafKeywordIndex(full []string, idx int) int {
	keep := idx - 1
	for keep > 0 {
		isVal := false
		for _, ui := range urlLeafIndices(full[:keep+1]) {
			if ui == keep {
				isVal = true
				break
			}
		}
		if !isVal {
			break
		}
		keep--
	}
	if keep < 0 {
		keep = idx
	}
	return keep
}

// embeddedCommandSecretHit15209 reports path when an embedded command
// ALREADY carries SecretDataPlaceholder in a secret VALUE position
// (#15209, #16726) — i.e. it is a redacted export being re-ingested, not a
// cleartext command (whose secret value renders to the placeholder only
// AFTER redaction, so judging the render would false-positive on every
// cleartext credential). No verb gate: judged on the same verb-normalised
// copy as redactEmbeddedTokens. The bare whole-payload placeholder is a
// hit. Because the placeholder starts with `#`, an authored (unquoted-tail
// / re-lexed) occurrence truncates the command as a lexer comment: that
// truncation is a hit iff the surviving prefix ends at a secret keyword
// (plus optional qualifier). The placeholder glued inside a larger token,
// or standing as a non-secret value (host-name, GRE key, value-less
// delete), is NOT a hit — the redactor replaces whole secret tokens only.
func embeddedCommandSecretHit15209(cmd, path string) string {
	if cmd == SecretDataPlaceholder {
		return path
	}
	tokens, _, lexOK := lexConfigMutationLineStrict15167(cmd)
	if !lexOK {
		return ""
	}
	for _, idx := range secretIndices(embeddedJudgedTokens16726(tokens)) {
		if idx >= 0 && idx < len(tokens) && tokens[idx] == SecretDataPlaceholder {
			return path
		}
	}
	// The placeholder starts with `#`: inside an authored command the
	// lexer treats it (and everything after it) as a comment, so a
	// re-ingested redacted command truncates exactly at the placeholder.
	// The truncation is a hit iff the surviving prefix ends at a secret
	// keyword (optionally past its ascii-text/hexadecimal qualifier) —
	// i.e. the placeholder occupied the secret VALUE position. A
	// non-secret truncation (`… host-name ##…`) ends elsewhere and is
	// not a hit.
	if i := strings.Index(cmd, SecretDataPlaceholder); i >= 0 {
		prefix := strings.TrimSpace(cmd[:i])
		ptoks, _, _ := lexConfigMutationLineStrict15167(prefix)
		if len(ptoks) == 0 {
			return ""
		}
		judged := embeddedJudgedTokens16726(ptoks)
		probe := append(append([]string(nil), judged...), "x")
		for _, idx := range secretIndices(probe) {
			if idx == len(judged) {
				return path
			}
		}
	}
	return ""
}

// embeddedCommandURLHit15209 reports path when a urlLeafIndices token
// contains SecretRedacted (#15209, #16726): no verb gate, judged on the
// same verb-normalised copy and the lenient lexer's prefix tokens (a bare
// URL truncates at `@`, and the sentinel sits before it in every RedactURL
// output). A cleartext credential URL contains no sentinel, so it is not
// a hit — only an already-redacted export is refused.
func embeddedCommandURLHit15209(cmd, path string) string {
	tokens, _ := lexConfigMutationLine9938(cmd)
	for _, idx := range urlLeafIndices(embeddedJudgedTokens16726(tokens)) {
		if idx >= 0 && idx < len(tokens) && strings.Contains(tokens[idx], SecretRedacted) {
			return path
		}
	}
	return ""
}
