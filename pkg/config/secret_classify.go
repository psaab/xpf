package config

import "strings"

// secret_classify.go is the single canonical secret- and URL-leaf classifier
// for pkg/config (#17274).
//
// Every redaction, validation, scrubbing, and history-filtering surface in
// pkg/config (and downstream callers such as pkg/cliterm) derives its secrecy
// decision from secretIndices and urlLeafIndices here:
//   - AST display redaction (ast_redact.go: RedactedClone, FormatCompareRedacted,
//     embedded change-configuration command redaction, checkRedactionPlaceholder)
//   - Schema-walk path redaction and fold-6 construction-time operand dropping
//     (secret.go redactSecretPath, schema_walk_errors.go typedLeafErrorf /
//     typedLeafInvalidErrorf / scrubSecretTokens)
//   - Belt public-vocabulary exemption (schema_walk_entry.go isPublicVocabulary)
//   - Control-character validators (freetext.go validateNodesControlChars /
//     sanitizeNodesControlChars / secretValueIndicesFlat)
//   - CLI history suppression (freetext.go IsSecretValueInPath16794 /
//     SecretLeafKeywordSet16794 / SecretContextKeywords16794)
//
// Do not add a second keyword list elsewhere in pkg/config; add new
// unambiguous secret keywords to distinctiveSecretKeywordTable below, or new
// context-gated rules to secretIndices / contextGatedSecretKeywordList.

// secretKeywordEntry describes one entry in distinctiveSecretKeywordTable.
type secretKeywordEntry struct {
	keyword    string
	unmodelled bool // AST-only unmodelled Junos leaf not present in setSchema (e.g. #15655 JIMS)
}

// distinctiveSecretKeywordTable is the single canonical table of unambiguous
// secret leaf keywords. secretIndices, IsSecretLeafKeyword,
// SecretLeafKeywordSet16794, SecretContextKeywords16794,
// isClassifiedSecretKeyword, and isSecretKeywordToken16726 all read from this
// table (populated into maps in init).
//
// `pre-shared-key` is handled by its qualifier-preserving arm in secretIndices
// (keeping an optional leading `ascii-text` / `hexadecimal` token).
// `password` is masked in every schema-keyword and open-world position while
// schema value slots (such as `system login user password`) stay unmasked via
// the schema position walker (#17806).
//
// Context-gated keywords (`secret`, `key`, `community`, `trap-group`,
// `user-password`) live in contextGatedSecretKeywordList instead because their
// secrecy depends on ancestor/structural context.
var distinctiveSecretKeywordTable = []secretKeywordEntry{
	{keyword: "pre-shared-key"},
	{keyword: "authentication-key"},
	{keyword: "additional-authentication-key"},
	{keyword: "authentication-password"},
	{keyword: "privacy-password"},
	{keyword: "encrypted-password"},
	{keyword: "simple-password"},
	{keyword: "api-key"},
	{keyword: "tsig-secret"},
	{keyword: "plain-text-password"},
	{keyword: "plain-text-password-value"},
	{keyword: "api-token"},
	{keyword: "aws-secret-key"},
	{keyword: "private-key"},
	{keyword: "preshared-key"},
	{keyword: "auth-key"},
	{keyword: "client-secret", unmodelled: true},
	{keyword: "shared-secret", unmodelled: true},
	{keyword: "radius-shared-secret", unmodelled: true},
	{keyword: "password"},
}

// contextGatedSecretKeywordList enumerates keywords that secretIndices masks
// only under specific ancestor/structural context (never unconditionally).
var contextGatedSecretKeywordList = []string{
	"secret",
	"key",
	"community",
	"trap-group",
	"user-password",
}

// credentialShapeExactKeywords are exact-match credential-shaped keywords
// matched by isCredentialShapedKeyword16731 without containing "secret" or
// "password".
var credentialShapeExactKeywords = []string{
	"auth-token",
	"community-name",
}

// urlLeafKeywordList enumerates keywords handled by urlLeafIndices.
var urlLeafKeywordList = []string{
	"url",
	"asn-url",
	"url-template",
	"checkip-url",
	"server",
	"update-server",
	"target",
	"path",
	"hostname",
	"endpoint",
	"login-server",
	"archive-sites",
}

var (
	distinctiveSecretKeywords  map[string]bool
	contextGatedSecretKeywords map[string]bool
	urlLeafKeywords            map[string]bool
)

func init() {
	distinctiveSecretKeywords = make(map[string]bool, len(distinctiveSecretKeywordTable))
	for _, entry := range distinctiveSecretKeywordTable {
		distinctiveSecretKeywords[entry.keyword] = true
	}
	contextGatedSecretKeywords = make(map[string]bool, len(contextGatedSecretKeywordList))
	for _, kw := range contextGatedSecretKeywordList {
		contextGatedSecretKeywords[kw] = true
	}
	urlLeafKeywords = make(map[string]bool, len(urlLeafKeywordList))
	for _, kw := range urlLeafKeywordList {
		urlLeafKeywords[kw] = true
	}
}

// IsSecretLeafKeyword reports whether an UNAMBIGUOUS config leaf keyword
// carries a credential as its value. Computed from secretIndices' single
// distinctive-keyword table. Context-gated keywords (`community`,
// `trap-group`, `secret`, `key`, `user-password`) are resolved by
// isSecretLeaf / isSecretLeafTokens / secretIndices, which consider the path
// context.
func IsSecretLeafKeyword(keyword string) bool {
	return distinctiveSecretKeywords[keyword]
}

// isClassifiedSecretKeyword reports whether keyword is any classified secret
// leaf keyword (distinctive, context-gated, or exact credential-shaped). Used
// by isPublicVocabulary so diagnostics never mangle public keyword names.
func isClassifiedSecretKeyword(keyword string) bool {
	if distinctiveSecretKeywords[keyword] || contextGatedSecretKeywords[keyword] {
		return true
	}
	for _, kw := range credentialShapeExactKeywords {
		if keyword == kw {
			return true
		}
	}
	return false
}

// secretLeafProbeValue is a neutral, non-qualifier synthetic operand appended
// by isSecretLeafTokens when probing a leaf path that carries only the keyword
// (or `pre-shared-key` + format qualifier) and no value token yet. It must not
// itself be credential-shaped (must not contain "secret" or "password").
const secretLeafProbeValue = "xpf-probe"

// isSecretLeafTokens reports whether keys[0] under prefix carries a secret
// value according to secretIndices — the single canonical classifier.
//
// When keys has no value token yet (e.g. fold-6 calls from typedLeafErrorf /
// typedLeafInvalidErrorf where path ends at the leaf keyword) or has only a
// `pre-shared-key` format qualifier, a synthetic value token is appended so
// secretIndices evaluates the value position of keys[0]. Only secret indices
// strictly after keys[0] count, so a secret ancestor (e.g. `snmp community
// <secret>`) does not cause a non-secret descendant leaf (`authorization`) to
// be misclassified as secret.
func isSecretLeafTokens(prefix, keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	kwIdx := len(prefix)
	fp := make([]string, 0, len(prefix)+len(keys)+1)
	fp = append(fp, prefix...)
	fp = append(fp, keys...)
	if len(keys) == 1 || (len(keys) == 2 && keys[0] == "pre-shared-key" && (keys[1] == "ascii-text" || keys[1] == "hexadecimal")) {
		fp = append(fp, secretLeafProbeValue)
	}
	for _, idx := range secretIndices(fp) {
		if idx > kwIdx {
			return true
		}
	}
	return false
}

// isSecretLeaf reports whether the leaf named by keys carries a credential,
// given the space-separated path prefix it was found under. Derived directly
// from secretIndices via isSecretLeafTokens.
func isSecretLeaf(prefix string, keys []string) bool {
	return isSecretLeafTokens(strings.Fields(prefix), keys)
}

// isAPIAuthNamedKeySecretPath qualifies the generic `secret` keyword only for
// the named API-key leaf (`api-auth ... key <name> ... secret`). Matching a
// non-adjacent `key` after `api-auth` covers packed multi-statement `api-auth`
// tails such as `api-auth class read-only key k1 secret <val>;` (#18771).
func isAPIAuthNamedKeySecretPath(path []string) bool {
	seenAPIAuth := false
	for _, tok := range path {
		if tok == "api-auth" {
			seenAPIAuth = true
			continue
		}
		if seenAPIAuth && tok == "key" {
			return true
		}
	}
	return false
}

// isAAASecretPath qualifies the generic `secret` keyword for the AAA server
// stanzas whose shared secret is valid on an external RADIUS/TACACS+ server
// (#15019): `system radius-server <addr> secret`, `system tacplus-server
// <addr> secret`, and `system accounting ... server <addr> secret`. The
// ancestor token anywhere before the `secret` keyword is the gate, mirroring
// the ancestry (not exact-position) doctrine of the other gated keywords, so
// the flat-set and hierarchical spellings mask identically. `accounting`
// alone suffices: it is only an AAA container under `system`.
func isAAASecretPath(path []string) bool {
	return containsAnyOf(path, "radius-server", "tacplus-server", "accounting")
}

// isSecretKeywordToken16726 reports whether k is a token secretIndices /
// urlLeafIndices can mark values after (distinctive, gated, or URL-bearing),
// so an embedded change-configuration command STARTING with it carries its
// credential without any verb.
func isSecretKeywordToken16726(k string) bool {
	if distinctiveSecretKeywords[k] || contextGatedSecretKeywords[k] || urlLeafKeywords[k] {
		return true
	}
	// #18435 (F1): a bare valued *-key spelling (`signing-key <v>`,
	// `ssh-key <v>`, `master-key <v>` in an embedded change-configuration
	// command with no verb) carries its credential exactly as the
	// valued-*-key fallback in secretIndices masks it mid-path; without
	// this arm embeddedJudgedTokens16726 rewrote the keyword to `set`
	// and the value rendered clear. Classification is case-insensitive
	// (#18435 F2) and keeps the documented public exclusions.
	if isValuedKeyCredentialFallback18435(k) {
		return true
	}
	// A bare command whose first token is credential-shaped (#16731:
	// *password*/*secret*, auth-token, community-name) carries its
	// value at index 1; judging it as a verb would rewrite it to
	// `set` and drop the keyword before secretIndices could fire
	// (#18384 fold, Rev18384FoldKimi).
	return isCredentialShapedKeyword16731(k)
}

// isValuedKeyCredentialFallback18435 is shared by ordinary and embedded
// command classification so they preserve the same valued-*key boundary,
// case handling and public identifier exclusions. The lower-case
// `pre-shared-key` exclusion keeps its qualifier-preserving dedicated arm;
// mixed-case variants are still credentials. Deliberate residual: suffixed
// forms NOT ending in -key (signing-keys, signing-key-v2, rsa-key-2048) still
// leak; Contains(-key) would wrongly catch public authentication-key-chain
// names.
func isValuedKeyCredentialFallback18435(k string) bool {
	lowerK := strings.ToLower(k)
	if !strings.HasSuffix(lowerK, "-key") {
		return false
	}
	switch lowerK {
	case "pre-shared-key":
		return k != lowerK
	case "trusted-key", "tsig-key", "aws-access-key":
		return false
	default:
		return true
	}
}

// isCredentialShapedKeyword16731 reports whether a schema keyword-position or
// open-world token is credential-shaped (#16731).
//
// The classifier must not inspect schema argument slots or dynamic instance
// names: those are identifiers/values, even when they contain `secret` or
// `password` (`system login user password-admin class read-only`, #17806).
// The keyword-position walker follows the live schema and skips each
// recognized keyword's declared arguments. Open-world tokens (schema
// position lost) are still substring-classified fail-closed, so an
// unmodelled *password*/*secret* leaf masks instead of leaking
// (#18384 review fold).
//
// Exact-name exemptions keep non-credentials legible: bare `secret` (a generic
// token, gated in secretIndices to api-auth/AAA/outbound-ssh), `user-password`
// (structurally gated in secretIndices because it is also a legal login
// username, #15996), and the value-less spellings `master-password` (closed
// container), `no-password-authentication` / `no-passwords` (flags). Valued
// `*-key` is NOT shape-masked here: `trusted-key`/`tsig-key`/`aws-access-key`
// are public identifiers and `isValuedKeyCredentialFallback18435` handles
// valued `*-key` fallbacks separately.
func isCredentialShapedKeyword16731(k string) bool {
	for _, exact := range credentialShapeExactKeywords {
		if k == exact {
			return true
		}
	}
	switch k {
	case "secret", "master-password", "no-password-authentication", "no-passwords", "user-password",
		"password-file", "secret-file":
		// user-password (#15996) is structurally gated below: it is also a
		// legal login user NAME, so shape-masking would hide the account
		// identity in `system login user user-password class …`.
		// password-file / secret-file carry filesystem paths to external
		// secret files, never the secret bytes themselves (#19589).
		return false
	}
	return strings.Contains(k, "secret") || strings.Contains(k, "password")
}

// credentialShapeSchemaRoot17806 is assigned by schema initialization after
// the groups wildcard is wired. Keeping this as a pointer populated in init
// avoids a package-initialization dependency cycle through schemaErrorf,
// which also uses secretIndices.
var credentialShapeSchemaRoot17806 *schemaNode

// credentialShapePositionWalker17806 follows schema keyword slots once over
// a flattened path. It avoids allocating a per-token position map and skips
// declared argument spans as a unit.
type credentialShapePositionWalker17806 struct {
	schema    *schemaNode
	skipUntil int
	// inMultiValueRun: inside a childless multi leaf's value run —
	// every remaining token is a value of that leaf until the walk
	// would resolve a token as a sibling keyword (a container/leaf
	// with children); such a sibling ends the run.
	inMultiValueRun bool
	multiParent     *schemaNode
}

// position reports whether fp[index] is a schema child keyword or a value/
// identifier slot. The remaining false/false case is an open-world token.
func (w *credentialShapePositionWalker17806) position(fp []string, index int) (schemaKeyword, valuePosition, positionKnown bool) {
	if w.inMultiValueRun {
		// A compound credential token (password-admin, secret-agent)
		// is a VALUE, not a keyword — it never ends the run. A bare
		// credential keyword (password, pre-shared-key, ...) DOES
		// end the run so its gated/distinctive arm can fire —
		// `archive-sites <url> password <v>` must mask (verified by
		// TestRedactEmbeddedNonSetVerbs16726/gated_password). A
		// sibling child with children of its own also ends the run.
		// Either way the walker resumes at the leaf's PARENT schema
		// so the run-ending token classifies normally.
		k := fp[index]
		endRun := k == "pre-shared-key" ||
			(!strings.Contains(k, "-") && isCredentialShapedKeyword16731(k))
		if !endRun {
			if _, ok := w.multiParent.children[k]; ok {
				// ANY resolvable sibling ends the run: containers,
				// plain leaves, and wildcard-only siblings (groups)
				// alike start a new statement whose tokens must
				// classify through the schema (Rev18384FinalKimi:
				// apply-groups -> groups leak).
				endRun = true
			}
		}
		if endRun {
			w.schema = w.multiParent
			w.inMultiValueRun = false
			w.multiParent = nil
		} else {
			return false, true, true
		}
	}
	if index < w.skipUntil {
		return false, true, true
	}
	if index == 0 {
		switch fp[index] {
		case "set", "delete", "activate", "deactivate", "insert",
			"rename", "copy", "replace", "annotate", "protect",
			"unprotect":
			w.skipUntil = index + 1
			return false, true, true
		}
	}
	if w.schema == nil {
		return false, false, false
	}
	child, ok := w.schema.children[fp[index]]
	if !ok {
		if w.schema.wildcard != nil {
			// The token occupies a dynamic name slot; descend into that
			// instance's schema for the next token.
			w.schema = w.schema.wildcard
			w.skipUntil = index + 1
			return false, true, true
		}
		// Open-world token: the path has left the known grammar.
		w.schema = nil
		return false, false, false
	}
	consumed, next := consumeNodeKeys(fp[index:], child)
	if child.multi && len(child.children) == 0 {
		// A multi-value leaf (e.g. domain-search, args:1 multi:true):
		// every remaining token is a value of this leaf until a
		// sibling keyword (above) ends the run — consumeNodeKeys
		// counts only args, so later values must not fall into the
		// open-world arm (#18384 fold, Rev18384FoldR2Kimi).
		parent := w.schema
		w.inMultiValueRun = true
		w.multiParent = parent
		w.schema = nil
		w.skipUntil = index + consumed
		return true, false, true
	}
	w.schema = next
	w.skipUntil = index + consumed
	return true, false, true
}

// secretIndices returns the indices into the flattened key path fp that carry
// a secret value and must be masked. It is the single canonical secret-leaf
// classifier for pkg/config (#17274):
//   - Distinctive keywords come from distinctiveSecretKeywordTable.
//   - Generic keywords (`password`, `secret`, `key`, `community`,
//     `trap-group`, `user-password`) are disambiguated by schema position
//     and/or required ancestor/structural context so non-secret uses (a GRE
//     tunnel `key`, a chassis identity `key`, a routing-policy `community`, or
//     a login user named `password`/`secret`/`user-password`) are never masked.
//   - #16731/#17806/#18384 fail-closed arm: credential-shaped keywords mask in
//     schema keyword positions and open-world positions, never in schema
//     argument/identifier slots.
//   - #17787/#18435 fail-closed arm: valued `*-key` keywords mask except for
//     explicit public identifiers (`trusted-key`, `tsig-key`,
//     `aws-access-key`) and exact `security ssh-known-hosts host <name> <type>`
//     public trust-anchor paths.
func secretIndices(fp []string) []int {
	var out []int
	positionWalker := credentialShapePositionWalker17806{schema: credentialShapeSchemaRoot17806}
	for i, k := range fp {
		outStart := len(out)
		schemaKeyword, valuePosition, positionKnown := positionWalker.position(fp, i)
		// The broad shape classifier applies only to schema keywords.
		// In the open world (path left the modelled grammar) a
		// credential-shaped token is not a value position, so it
		// stays fail-closed (#16731): an unmodelled *password*/
		// *secret* leaf masks its value rather than leaking it
		// (#18384 review fold; unmodelled spellings need no
		// enumeration — the fail-closed arm covers them).
		if isCredentialShapedKeyword16731(k) && !valuePosition &&
			(schemaKeyword || !positionKnown) {
			for j := i + 1; j < len(fp); j++ {
				out = append(out, j)
			}
			continue
		}
		switch {
		case k == "pre-shared-key" && distinctiveSecretKeywords[k]:
			// Value token(s) follow; keep a leading ascii-text|hexadecimal
			// format qualifier so the render stays structurally valid.
			j := i + 1
			if j < len(fp) && (fp[j] == "ascii-text" || fp[j] == "hexadecimal") {
				j++
			}
			for ; j < len(fp); j++ {
				out = append(out, j)
			}
		case k != "password" && distinctiveSecretKeywords[k]:
			// Distinctive secret keywords from distinctiveSecretKeywordTable:
			// every token after the keyword is secret value (covers
			// multi-token / bracketed list values too). `password` is excluded
			// here because the `!valuePosition` credential-shape arm above
			// handles it in every schema-keyword and open-world position while
			// keeping schema value slots (such as `system login user password`)
			// unmasked (#17806).
			for j := i + 1; j < len(fp); j++ {
				out = append(out, j)
			}
		case k == "user-password":
			// AD bind credential (#15996, #16850) — STRUCTURALLY GATED, not
			// distinctive: `user-password` is also a legal login USER NAME
			// (`system login user user-password class …`), where every token
			// after it is the account's class/full-name, not a credential.
			// An ancestor scan is not enough either: a config GROUP named
			// `active-directory-access`/`user-identification` (apply-groups
			// bodies flatten to `groups <name> system login user
			// user-password …`) would put those tokens earlier in the path
			// and mask the login identity. The leaf is secret only beneath
			// the structural root chain rooted at services/security
			// (optionally under one groups <name> prefix) through
			// active-directory-access; beneath that stanza it may sit at
			// any depth (#16850: `domain <D>`, packed `domain-name <D>`,
			// hierarchical `domain D { … }`, the optional `user-name <name>`
			// pair, and any other sibling/instance layers Junos AD
			// profiles carry).
			if isADUserPasswordLeaf15996(fp, i) {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case k == "secret":
			// `secret` alone is NOT credential-shaped by substring alone in
			// the fail-closed sense — it is a bare generic token that could
			// be an identifier — so it stays gated: named API-key identities,
			// the AAA server stanzas (#15019), and outbound-ssh clients
			// (#16731: `system services outbound-ssh client <c> secret <s>`
			// is an unmodelled Junos leaf whose value is live on the
			// management server).
			if !valuePosition && (isAPIAuthNamedKeySecretPath(fp[:i]) || isAAASecretPath(fp[:i]) || containsAnyOf(fp[:i], "outbound-ssh")) {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case k == "key":
			// `authentication md5 <key-id> key <secret>`. A GRE tunnel `key`
			// or a chassis device-map identity `key` has no such context.
			//
			// #14389: an exact-position window (md5 at i-2, authentication
			// at i-3) misses the hierarchical spelling
			// `md5 1 2 { key SECRET; }`, which flattens to
			// [..., authentication, md5, 1, 2, key, SECRET] — the compiler
			// still installs that key (id 1), so it leaked live on every
			// redacted display surface. Mask every token after `key` when
			// a consecutive ("authentication", "md5") pair appears strictly
			// before it.
			if keyHasOSPFMD5Ancestor(fp, i) {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case k == "community":
			// SNMP v1/v2c community string is the container-identity token
			// directly under `snmp` (the whole point of the community is a
			// shared secret). A policy-options `community` is a routing object
			// under policy-options, not snmp — left unmasked.
			if i >= 1 && fp[i-1] == "snmp" && i+1 < len(fp) {
				out = append(out, i+1)
			}
		case k == "trap-group":
			// #16728: since #15052 the trap-group name IS the v1/v2c trap
			// community sent on the wire (pkg/snmp trapCommunityForGroup
			// returns tg.Name), so the identity token directly under
			// `snmp trap-group` is a credential exactly like the query
			// community above. Gate on the exact `snmp trap-group`
			// adjacency (allowing a `groups <name>` config-group prefix,
			// whose raw render is itself a PermView surface) so no other
			// `trap-group` spelling can arm it.
			if isSNMPTrapGroupIdentity(fp, i) && i+1 < len(fp) {
				out = append(out, i+1)
			}
		}
		// #17787: the closed secret-keyword switch cannot anticipate every
		// unmodeled credential leaf (e.g. ssh-key or master-key). Treat a
		// valued *-key schema keyword, or open-world token, as secret only
		// after the specific arms above; the structural public-key exclusion
		// below preserves known SSH host-key material.
		// #18435 (F2): the shared classifier lowercases before checking the
		// suffix and public exclusions, so accepted spellings such as
		// `Signing-Key` / `SSH-Key` cannot leak for casing alone.
		if len(out) == outStart && !valuePosition &&
			(schemaKeyword || !positionKnown) && i+1 < len(fp) &&
			!isSSHKnownHostKeyPath17787(fp, i) &&
			isValuedKeyCredentialFallback18435(k) {
			for j := i + 1; j < len(fp); j++ {
				out = append(out, j)
			}
		}
	}
	return out
}

// isSSHKnownHostKeyPath17787 recognizes a host-key type inside the exact
// public SSH known-hosts branch. The opaque schema body intentionally admits
// supported algorithm names (including future vendor extensions), whose key
// blobs are trust anchors rather than credentials to redact. Allow an
// optional set verb and config-group definition prefix, but no looser
// ancestor match.
func isSSHKnownHostKeyPath17787(fp []string, i int) bool {
	if i < 0 || i+1 >= len(fp) {
		return false
	}
	off := 0
	if fp[off] == "set" {
		off++
	}
	if off+1 < len(fp) && fp[off] == "groups" {
		off += 2
	}
	return i == off+4 &&
		fp[off] == "security" &&
		fp[off+1] == "ssh-known-hosts" &&
		fp[off+2] == "host"
}

// isSNMPTrapGroupIdentity reports whether fp[i] (a `trap-group` token) is
// the SNMP trap-group container whose next token is the trap community
// (#16728). Structural position — the exact `snmp trap-group` adjacency,
// optionally behind one `groups <name>` config-group prefix (with an
// optional leading `set` verb from embedded commands) — so a subtree
// merely NAMED trap-group cannot arm it.
func isSNMPTrapGroupIdentity(fp []string, i int) bool {
	if i < 1 || fp[i] != "trap-group" || fp[i-1] != "snmp" {
		return false
	}
	off := 0
	if len(fp) > 0 && fp[0] == "set" {
		off = 1
	}
	if off+1 < len(fp) && fp[off] == "groups" {
		off += 2
	}
	return i-1 == off
}

// isADUserPasswordLeaf15996 reports whether fp[i] (a `user-password` token)
// is the value leaf of the AD identity stanza (#15996, #16850). The
// structural ROOT chain is exact — never a bare ancestor scan — so any
// other subtree merely NAMED active-directory-access / user-identification
// cannot arm it, and a login user named user-password (system login
// user …) never matches. Beneath that root chain the leaf may sit at ANY
// depth: Junos AD access profiles carry `domain <D>`,
// `domain-name <D>`, the `user-name <name>` pair and other sibling or
// instance layers between active-directory-access and user-password
// (#16850).
//
// Accepted flattened shape (prefix = "" | "groups <name>", root =
// services|security, ADA = active-directory-access, UP = user-password
// at i):
//
//	prefix root [user-identification] ADA <any tokens> UP
func isADUserPasswordLeaf15996(fp []string, i int) bool {
	if i < 2 || i >= len(fp) || fp[i] != "user-password" {
		return false
	}
	// Embedded change-configuration commands are judged as lexed `set …`
	// token slices; skip the verb so the structural chain aligns.
	off := 0
	if fp[0] == "set" {
		off = 1
	}
	// Optional config-group definition prefix: groups <name>.
	if off+1 < len(fp) && fp[off] == "groups" {
		off += 2
	}
	// Root chain: (services|security) [user-identification]
	// active-directory-access, anchored at off.
	if off >= len(fp) || (fp[off] != "services" && fp[off] != "security") {
		return false
	}
	p := off + 1
	if p < len(fp) && fp[p] == "user-identification" {
		p++
	}
	if p >= len(fp) || fp[p] != "active-directory-access" {
		return false
	}
	// ADA must be strictly before the leaf; any tokens between them
	// (domain/domain-name instance, user-name pair, nested blocks
	// flattened onto the path) are the stanza's own interior.
	return p < i
}

// keyHasOSPFMD5Ancestor reports whether the flattened path fp contains a
// consecutive ("authentication", "md5") pair strictly before index i — the
// OSPF MD5 context that makes a generic `key` leaf secret (#14389). The scan
// is over fp[:i] only, never at or after the `key` token itself.
func keyHasOSPFMD5Ancestor(fp []string, i int) bool {
	for j := 0; j+1 < i; j++ {
		if fp[j] == "authentication" && fp[j+1] == "md5" {
			return true
		}
	}
	return false
}

// urlLeafIndices returns the indices into the flattened key path fp that hold a
// URL-BEARING leaf value. These are redacted by TRANSFORM (RedactURL) rather
// than by replacement with SecretDataPlaceholder, because a URL is
// secret-BEARING without being a secret (#6703): the credential lives in the
// userinfo, query or fragment, while the scheme/host/path are the diagnostic
// payload an operator needs to keep seeing. Masking the whole token would make
// a credential-free URL — the overwhelmingly common case — unreadable.
//
// KEYED ON THE LEAF NAME, not on a list of config locations. `url` is matched
// in EVERY context, so a future url-bearing leaf inherits redaction with no
// extra step; that is deliberate, and it is why this does not repeat the
// hand-scoped mistake that produced #6703 in the first place. Applying
// RedactURL universally is safe precisely because it is a no-op on a URL with
// no credential-bearing component.
//
// The two DDNS leaves that are URLs without being named `url`
// (`url-template`, `checkip-url`) are distinctive enough to match unqualified.
// `server` and `update-server` are NOT — `server` is also an NTP leaf
// (schema_system.go) — so both are gated on a `dynamic-dns` ancestor, the same
// context-gate doctrine secretIndices uses for generic keywords.
func urlLeafIndices(fp []string) []int {
	var out []int
	for i, k := range fp {
		if !urlLeafKeywords[k] {
			continue
		}
		switch k {
		case "url", "asn-url", "url-template", "checkip-url", "login-server":
			for j := i + 1; j < len(fp); j++ {
				out = append(out, j)
			}
		case "server", "update-server":
			// Generic keywords — a URL only under a DDNS provider.
			if containsAnyOf(fp[:i], "dynamic-dns") {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case "target":
			// #14379 (DR4-H7 + DR4-H7-ext): the RPM probe target carries a
			// credential-bearing URL in every spelling the compiler
			// installs (compiler_services.go `target` case): bare
			// `target <url>`, `target address <url>` (flat, block and
			// grandchild — all flatten to [..., "target", "address",
			// <url>]) and `target url <url>`. Gated on an `rpm` ancestor.
			if containsAnyOf(fp[:i], "rpm") {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case "path":
			// #7406: the per-feed path under `security dynamic-address
			// feed-server <s> feed-name <f> path <p>`. Gated on `feed-server`.
			if containsAnyOf(fp[:i], "feed-server") {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case "hostname":
			// #8104: `security dynamic-address feed-server <s> hostname`.
			// Gated on `feed-server` because `hostname` is generic.
			if containsAnyOf(fp[:i], "feed-server") {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case "endpoint":
			// #8104: `interfaces <if> [unit <u>] tunnel wireguard peer <p>
			// endpoint`. Gated on `wireguard`.
			if containsAnyOf(fp[:i], "wireguard") {
				for j := i + 1; j < len(fp); j++ {
					out = append(out, j)
				}
			}
		case "archive-sites":
			// #7511: an archive TRANSFER url — `scp://user:pw@host/dir` —
			// under `system syslog file <n> archive archive-sites <url>` and
			// `system archival configuration archive-sites <url>`.
			// STOPS AT `password`, which follows the url as a sibling token in
			// the flat path (`archive-sites <url> password <secret>`). The
			// secret is masked outright by secretIndices' `password` case.
			for j := i + 1; j < len(fp); j++ {
				if fp[j] == "password" {
					break
				}
				out = append(out, j)
			}
		}
	}
	return out
}

// containsAnyOf reports whether seq contains any of names.
func containsAnyOf(seq []string, names ...string) bool {
	for _, s := range seq {
		for _, n := range names {
			if s == n {
				return true
			}
		}
	}
	return false
}
