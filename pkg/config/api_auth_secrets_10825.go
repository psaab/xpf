package config

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	apiAuthBcryptPrefix        = "$xpf-bcrypt$"
	apiAuthInvalidBcryptPrefix = "$xpf-invalid$"
	// Cost 12 raises API-auth offline-guessing work fourfold over the
	// previous cost 10 while keeping admission throttling ahead of compares.
	apiAuthBcryptCost = 12
)

// APIAuthBasicPasswordMinRunes is the strict-commit minimum for an api-auth
// Basic password (#10825). Requiring twelve characters prevents the shortest
// human-password guesses from being valid online-guessing targets.
const APIAuthBasicPasswordMinRunes = 12

// APIAuthKeyMinRunes is the strict-commit minimum for an api-auth API key
// (#10825). API keys are machine-generated; sixteen characters is the floor.
const APIAuthKeyMinRunes = 16

// ValidateAPIAuthBasicPassword rejects too-short operator passwords and
// invalid verifiers produced while tolerantly loading those old values.
func ValidateAPIAuthBasicPassword(raw string) error {
	if strings.HasPrefix(raw, apiAuthInvalidBcryptPrefix) {
		return fmt.Errorf("api-auth Basic password is an invalid stored verifier")
	}
	if strings.HasPrefix(raw, apiAuthBcryptPrefix) {
		if !IsAPIAuthSecretHash(raw) {
			return fmt.Errorf("api-auth Basic password is a malformed stored verifier")
		}
		return nil
	}
	if utf8.RuneCountInString(raw) < APIAuthBasicPasswordMinRunes {
		return fmt.Errorf("api-auth Basic password must be at least %d characters (#10825)", APIAuthBasicPasswordMinRunes)
	}
	return nil
}

// ValidateAPIAuthKey rejects too-short operator keys and invalid verifiers
// produced while tolerantly loading those old values.
func ValidateAPIAuthKey(raw string) error {
	if strings.HasPrefix(raw, apiAuthInvalidBcryptPrefix) {
		return fmt.Errorf("api-auth API key is an invalid stored verifier")
	}
	if strings.HasPrefix(raw, apiAuthBcryptPrefix) {
		if !IsAPIAuthSecretHash(raw) {
			return fmt.Errorf("api-auth API key is a malformed stored verifier")
		}
		return nil
	}
	if utf8.RuneCountInString(raw) < APIAuthKeyMinRunes {
		return fmt.Errorf("api-auth API key must be at least %d characters (#10825)", APIAuthKeyMinRunes)
	}
	return nil
}

// ValidateAPIAuthExpiry validates the UTC calendar-date form used by api-auth.
func ValidateAPIAuthExpiry(raw string) error {
	if _, err := time.Parse("2006-01-02", raw); err != nil {
		return fmt.Errorf("api-auth expiry must be a UTC date in YYYY-MM-DD form")
	}
	return nil
}

// ParseAPIAuthExpiry turns a validated UTC date into an exclusive expiry
// instant: a credential remains usable throughout the named UTC calendar day.
func ParseAPIAuthExpiry(raw string) (time.Time, error) {
	date, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("api-auth expiry must be a UTC date in YYYY-MM-DD form")
	}
	return date.AddDate(0, 0, 1), nil
}

// IsAPIAuthSecretHash reports whether raw contains a valid xpf-tagged bcrypt
// verifier. The tag prevents a compiled tree from hashing the verifier again.
func IsAPIAuthSecretHash(raw string) bool {
	return taggedAPIAuthHash(raw, apiAuthBcryptPrefix)
}

func isStoredAPIAuthSecret(raw string) bool {
	return strings.HasPrefix(raw, apiAuthBcryptPrefix) ||
		strings.HasPrefix(raw, apiAuthInvalidBcryptPrefix)
}

func taggedAPIAuthHash(raw, prefix string) bool {
	if !strings.HasPrefix(raw, prefix) {
		return false
	}
	encoded := strings.TrimPrefix(raw, prefix)
	if len(encoded) != 60 {
		return false
	}
	for i := 7; i < len(encoded); i++ {
		c := encoded[i]
		if !(c == '.' || c == '/' || c >= 'A' && c <= 'Z' ||
			c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	_, err := bcrypt.Cost([]byte(encoded))
	return err == nil
}

// HashAPIAuthSecret produces the persisted bcrypt verifier for an api-auth
// secret. A SHA-256 prehash keeps bcrypt's input fixed-size without truncating
// long operator secrets. Already-compiled verifiers are returned unchanged.
func HashAPIAuthSecret(raw string) (string, error) {
	return hashAPIAuthSecretAtMinimum(raw, 0)
}

func hashAPIAuthSecretAtMinimum(raw string, minimum int) (string, error) {
	if raw == "" || isStoredAPIAuthSecret(raw) {
		return raw, nil
	}
	prefix := apiAuthBcryptPrefix
	if minimum > 0 && utf8.RuneCountInString(raw) < minimum {
		prefix = apiAuthInvalidBcryptPrefix
	}
	prehash := sha256.Sum256([]byte(raw))
	hash, err := bcrypt.GenerateFromPassword(prehash[:], apiAuthBcryptCost)
	if err != nil {
		return "", fmt.Errorf("hashing api-auth secret failed")
	}
	return prefix + string(hash), nil
}

// VerifyAPIAuthSecret checks a presented cleartext secret against a compiled
// xpf bcrypt verifier.
func VerifyAPIAuthSecret(encoded, presented string) bool {
	if !IsAPIAuthSecretHash(encoded) {
		return false
	}
	prehash := sha256.Sum256([]byte(presented))
	return bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(encoded, apiAuthBcryptPrefix)), prehash[:]) == nil
}

// HashAPIAuthSecrets rewrites only credential leaves in the
// system/services/web-management/api-auth schema subtree to salted bcrypt
// verifiers. Short legacy values use a well-formed, non-authenticating
// `$xpf-invalid$` marker so the migration remains idempotent after restart.
// It intentionally mutates only the tree supplied by its caller; compile and
// commit boundaries pass a private clone.
func HashAPIAuthSecrets(tree *ConfigTree) (bool, error) {
	changed, err := hashAPIAuthSecrets(tree, nil)
	return changed, err
}

// HashAPIAuthSecretsWithInvalidPaths also reports distinct leaf paths whose
// cleartext values were replaced by non-authenticating short-secret markers.
// The paths never contain credential values; already-stored verifiers are not
// reported.
func HashAPIAuthSecretsWithInvalidPaths(tree *ConfigTree) (bool, []string, error) {
	report := &apiAuthSecretHashReport{}
	changed, err := hashAPIAuthSecrets(tree, report)
	if err != nil {
		return false, nil, err
	}
	return changed, report.invalidPaths, nil
}

func hashAPIAuthSecrets(tree *ConfigTree, report *apiAuthSecretHashReport) (bool, error) {
	if tree == nil {
		return false, nil
	}
	changed := false
	var walk func(nodes []*Node, parent []string, parentBracketed, parentNodeStart []bool) error
	walk = func(nodes []*Node, parent []string, parentBracketed, parentNodeStart []bool) error {
		for i, node := range nodes {
			if node == nil {
				continue
			}
			// Schema-driven scan covers both braced/flat credential nodes and
			// packed multi-statement `api-auth` tails (including bracketed
			// `api-key [ ... ] class ...;` without corrupting following
			// statements, #10825/#18771).
			spans, childSlot, childLeafPath := scanAPIAuthSecretNode18771(parent, parentBracketed, parentNodeStart, node, apiAuthStrandingDeclined18771(nodes, i))
			for _, sp := range spans {
				if isMalformedAPIAuthSecretTag(node.Keys[sp.keyIndex]) {
					return fmt.Errorf("api-auth secret has a malformed reserved verifier tag")
				}
				raw := node.Keys[sp.keyIndex]
				hash, err := hashAPIAuthSecretAtMinimum(raw, apiAuthSecretMinRunes(sp.keyword))
				if err != nil {
					return err
				}
				if report != nil && !isStoredAPIAuthSecret(raw) &&
					strings.HasPrefix(hash, apiAuthInvalidBcryptPrefix) {
					report.addPath(sp.leafPath)
				}
				if hash != raw {
					node.Keys[sp.keyIndex] = hash
					changed = true
				}
			}

			// Leaf values represented as children are used by repeated
			// `api-key` list members and parser-normalized singleton leaves.
			if childSlot != "" {
				for _, child := range node.Children {
					if child == nil || len(child.Keys) == 0 {
						continue
					}
					count := 1
					if childSlot == "api-key" {
						count = len(child.Keys)
					}
					for j := 0; j < count; j++ {
						if isMalformedAPIAuthSecretTag(child.Keys[j]) {
							return fmt.Errorf("api-auth secret has a malformed reserved verifier tag")
						}
						raw := child.Keys[j]
						hash, err := hashAPIAuthSecretAtMinimum(raw, apiAuthSecretMinRunes(childSlot))
						if err != nil {
							return err
						}
						if report != nil && !isStoredAPIAuthSecret(raw) &&
							strings.HasPrefix(hash, apiAuthInvalidBcryptPrefix) {
							report.addPath(childLeafPath)
						}
						if hash != raw {
							child.Keys[j] = hash
							changed = true
						}
					}
				}
			}

			parentLen := len(parent)
			parent = append(parent, node.Keys...)
			parentBracketed = appendAPIAuthMask18771(parentBracketed, node.KeysBracketed, len(node.Keys))
			parentNodeStart = appendAPIAuthNodeStart18771(parentNodeStart, len(node.Keys))
			if err := walk(node.Children, parent, parentBracketed, parentNodeStart); err != nil {
				return err
			}
			parent = parent[:parentLen]
			parentBracketed = parentBracketed[:parentLen]
			parentNodeStart = parentNodeStart[:parentLen]
		}
		return nil
	}
	if err := walk(tree.Children, nil, nil, nil); err != nil {
		return false, err
	}
	return changed, nil
}

type apiAuthSecretHashReport struct {
	invalidPaths []string
	seenPaths    map[string]struct{}
}

func (report *apiAuthSecretHashReport) addPath(path string) {
	if report.seenPaths == nil {
		report.seenPaths = make(map[string]struct{})
	}
	if _, exists := report.seenPaths[path]; exists {
		return
	}
	report.seenPaths[path] = struct{}{}
	report.invalidPaths = append(report.invalidPaths, path)
}

func isMalformedAPIAuthSecretTag(raw string) bool {
	if strings.HasPrefix(raw, apiAuthInvalidBcryptPrefix) {
		// This well-formed deny marker is persisted for short legacy values.
		// It must survive later loads, but never passes IsAPIAuthSecretHash or
		// the strict credential validators.
		return !taggedAPIAuthHash(raw, apiAuthInvalidBcryptPrefix)
	}
	return strings.HasPrefix(raw, apiAuthBcryptPrefix) && !IsAPIAuthSecretHash(raw)
}

// HasMalformedAPIAuthSecretTag reports whether an API-auth credential slot
// contains a reserved verifier tag with an invalid encoding. A well-formed
// `$xpf-invalid$` is the durable deny marker for short legacy secrets; it is
// structurally stable but remains unusable and is rejected by schema validation.
// It checks the schema-defined root and group paths without mutating the tree.
func HasMalformedAPIAuthSecretTag(tree *ConfigTree) bool {
	if tree == nil {
		return false
	}
	var walk func(nodes []*Node, parent []string, parentBracketed, parentNodeStart []bool) bool
	walk = func(nodes []*Node, parent []string, parentBracketed, parentNodeStart []bool) bool {
		for i, node := range nodes {
			if node == nil {
				continue
			}
			spans, childSlot, _ := scanAPIAuthSecretNode18771(parent, parentBracketed, parentNodeStart, node, apiAuthStrandingDeclined18771(nodes, i))
			for _, sp := range spans {
				if isMalformedAPIAuthSecretTag(node.Keys[sp.keyIndex]) {
					return true
				}
			}

			if childSlot != "" {
				for _, child := range node.Children {
					if child == nil || len(child.Keys) == 0 {
						continue
					}
					count := 1
					if childSlot == "api-key" {
						count = len(child.Keys)
					}
					for j := 0; j < count; j++ {
						if isMalformedAPIAuthSecretTag(child.Keys[j]) {
							return true
						}
					}
				}
			}
			parentLen := len(parent)
			parent = append(parent, node.Keys...)
			parentBracketed = appendAPIAuthMask18771(parentBracketed, node.KeysBracketed, len(node.Keys))
			parentNodeStart = appendAPIAuthNodeStart18771(parentNodeStart, len(node.Keys))
			if walk(node.Children, parent, parentBracketed, parentNodeStart) {
				return true
			}
			parent = parent[:parentLen]
			parentBracketed = parentBracketed[:parentLen]
			parentNodeStart = parentNodeStart[:parentLen]
		}
		return false
	}
	return walk(tree.Children, nil, nil, nil)
}

func appendAPIAuthMask18771(dst, mask []bool, n int) []bool {
	if len(mask) == n {
		return append(dst, mask...)
	}
	for i := 0; i < n; i++ {
		dst = append(dst, false)
	}
	return dst
}

func appendAPIAuthNodeStart18771(dst []bool, n int) []bool {
	for i := 0; i < n; i++ {
		dst = append(dst, i == 0)
	}
	return dst
}

func apiAuthStrandingDeclined18771(nodes []*Node, i int) bool {
	if i < 0 || i >= len(nodes) || nodes[i] == nil || len(nodes[i].Keys) == 0 {
		return false
	}
	var container *schemaNode
	switch nodes[i].Keys[0] {
	case "api-auth":
		container = refWebMgmtAPIAuth.resolve()
	case "web-management":
		if svc := refSystemServices.resolve(); svc != nil {
			container = svc.children["web-management"]
		}
	default:
		return false
	}
	if container == nil {
		return false
	}
	// Match WithoutInactive() before normalizeCompactStanzas: inspect the
	// first active following sibling, skipping any nil/inactive/empty nodes.
	for j := i + 1; j < len(nodes); j++ {
		if nodes[j] == nil || nodes[j].Inactive || len(nodes[j].Keys) == 0 {
			continue
		}
		_, isChild := container.children[nodes[j].Keys[0]]
		return isChild
	}
	return false
}

type apiAuthSecretValueSpan18771 struct {
	keyIndex int
	keyword  string
	leafPath string
}

// scanAPIAuthSecretNode18771 walks the combined `parent + node.Keys` path
// starting at `system` (or `groups <g> system`) through the live `system ->
// services -> web-management -> api-auth` schema stack using the same
// statement-boundary, braced-boundary, and bracketed-list rules as
// `packedBodyChildrenWithDecline` (#10825/#18771). It returns:
//   - every credential value index in `node.Keys` (with its slot keyword and
//     canonical formatted leaf path), and
//   - the child-value slot (`"api-key"`, `"password"`, `"secret"`, or `""`)
//     and formatted path when `node` itself terminates on a credential leaf
//     whose value(s) live in `node.Children`.
func scanAPIAuthSecretNode18771(parent []string, parentBracketed, parentNodeStart []bool, node *Node, strandingDeclined bool) (spans []apiAuthSecretValueSpan18771, childSlot, childLeafPath string) {
	if node == nil || len(node.Keys) == 0 {
		return nil, "", ""
	}
	total := len(parent) + len(node.Keys)
	if total < 2 {
		return nil, "", ""
	}
	start := 0
	var groupName string
	switch apiAuthPathPart(parent, node.Keys, 0) {
	case "system":
		start = 0
	case "groups":
		if total < 4 || apiAuthPathPart(parent, node.Keys, 2) != "system" {
			return nil, "", ""
		}
		start = 2
		groupName = apiAuthPathPart(parent, node.Keys, 1)
	default:
		return nil, "", ""
	}
	sysSchema := systemSchema9792()
	if sysSchema == nil {
		return nil, "", ""
	}
	full := make([]string, total)
	copy(full, parent)
	copy(full[len(parent):], node.Keys)
	bracketed := make([]bool, total)
	copy(bracketed, parentBracketed)
	if len(node.KeysBracketed) == len(node.Keys) {
		copy(bracketed[len(parent):], node.KeysBracketed)
	}
	nodeStart := make([]bool, total)
	copy(nodeStart, parentNodeStart)
	nodeStart[len(parent)] = true

	var scopePrefix []string
	if start == 2 {
		scopePrefix = []string{"groups", fmt.Sprintf("%q", groupName), "system", "services", "web-management", "api-auth"}
	} else {
		scopePrefix = []string{"system", "services", "web-management", "api-auth"}
	}
	formatPath := func(extra ...string) string {
		parts := make([]string, 0, len(scopePrefix)+len(extra))
		parts = append(parts, scopePrefix...)
		parts = append(parts, extra...)
		return strings.Join(parts, " ")
	}

	type openLevel struct {
		schema   *schemaNode
		kind     string // "system", "services", "web-management", "api-auth", "user", "key", "api-key", "password", "secret", ""
		name     string // username or key-name for "user"/"key"
		pos      int    // index in `full` where this level's keyword appeared
		hasValue bool
	}
	levels := []openLevel{{schema: sysSchema, kind: "system", pos: start}}
	minLevel := 0
	apiAuthLevel := -1
	apiAuthPos := -1

	isOpenLevelDeclaredChild := func(word string, upTo int) bool {
		if isApplyStatementKeyword(word) {
			return true
		}
		for i := upTo; i >= minLevel; i-- {
			if levels[i].schema != nil && levels[i].schema.children[word] != nil {
				return true
			}
		}
		return false
	}

	pos := start + 1
	for pos < total {
		if nodeStart[pos] {
			top := levels[len(levels)-1]
			attached := false
			// #14415: when a braced child node follows a leaf packed directly
			// onto a `packedTail: true` container with no intervening AST node
			// boundary, the child attaches as a sibling of that `packedTail`
			// container (never popping above it and never attaching to an
			// intermediate non-`packedTail` container like `user`).
			if top.schema == nil || (len(top.schema.children) == 0 && top.schema.wildcard == nil) {
				for cIdx := len(levels) - 2; cIdx >= minLevel; cIdx-- {
					if levels[cIdx].schema == nil || !levels[cIdx].schema.packedTail {
						continue
					}
					crossedNode := false
					for k := levels[cIdx].pos + 1; k < pos; k++ {
						if nodeStart[k] {
							crossedNode = true
							break
						}
					}
					if !crossedNode {
						levels = levels[:cIdx+1]
						minLevel = cIdx
						if apiAuthLevel >= len(levels) {
							apiAuthLevel = -1
							apiAuthPos = -1
						}
						attached = true
						break
					}
				}
			}
			if !attached {
				// Every other braced child transition stays strictly inside
				// the enclosing AST node's terminal level.
				minLevel = len(levels) - 1
			}
		}
		tok := full[pos]
		at := -1
		var cs *schemaNode
		for i := len(levels) - 1; i >= minLevel; i-- {
			if c := resolveSchemaChild(levels[i].schema, tok); c != nil {
				at, cs = i, c
				break
			}
		}
		if cs == nil {
			// Unrecognized / declined token: stop scanning further statements
			// while preserving any valid credential spans already found.
			return spans, "", ""
		}
		parentLv := levels[at]
		n, refined := consumeNodeKeys(full[pos:], cs)
		if cs.multi && cs.children == nil {
			if apiAuthLevel >= 0 && parentLv.kind == "api-auth" && tok == "api-key" {
				isStandaloneAPIKeyNode := pos == len(parent)
				isMonolithicFold := !strandingDeclined && pos > len(parent) && pos == apiAuthPos+1 &&
					len(node.Children) == 0 &&
					((node.Keys[0] == "api-auth" && len(parent) == apiAuthPos) ||
						(node.Keys[0] == "web-management" && len(parent) == apiAuthPos-1))
				isRootPackedAPIKey := pos > len(parent) && pos == apiAuthPos+1 &&
					len(node.Children) == 0 &&
					((len(parent) == start && node.Keys[0] == "system") ||
						(start == 2 && len(parent) == 0 && node.Keys[0] == "groups"))
				if isStandaloneAPIKeyNode || isMonolithicFold {
					// Standalone `api-key` child node (including under a packed
					// `api-auth <stmt> { api-key ...; }` block) OR a childless,
					// non-stranding `api-auth api-key <ALL>;` / `web-management
					// api-auth api-key <ALL>;` line that `normalizeCompactStanzas`
					// folds monolithically onto one `api-key` leaf.
					n = total - pos
				} else if n > 1 && pos+n-1 < total && bracketed[pos+n-1] {
					// Packed bracketed list `api-key [ k1 k2 ] ...`: consume ONLY
					// the contiguous bracketed run (checked before root-packed
					// absorption so tokens after `]` are never swallowed).
					for pos+n < total && bracketed[pos+n] {
						n++
					}
				} else if isRootPackedAPIKey {
					// Synthetic single-node flat-path root (`system services
					// web-management api-auth api-key k1 k2`, #10825): absorb
					// consecutive non-keyword values up to any declared child
					// of an open level in `levels` or an apply keyword.
					for pos+n < total && !isOpenLevelDeclaredChild(full[pos+n], at) {
						n++
					}
				}
			} else if n > 1 && pos+n-1 < total && bracketed[pos+n-1] {
				for pos+n < total && bracketed[pos+n] {
					n++
				}
			}
		}
		if n <= 0 {
			return spans, "", ""
		}

		if at < apiAuthLevel {
			apiAuthLevel = -1
			apiAuthPos = -1
		}
		nextLv := openLevel{
			schema: refined,
			pos:    pos,
		}
		switch {
		case parentLv.kind == "system" && tok == "services":
			nextLv.kind = "services"
		case parentLv.kind == "services" && tok == "web-management":
			nextLv.kind = "web-management"
		case parentLv.kind == "web-management" && tok == "api-auth":
			nextLv.kind = "api-auth"
			apiAuthLevel = at + 1
			apiAuthPos = pos
		case apiAuthLevel >= 0 && parentLv.kind == "api-auth" && tok == "user":
			nextLv.kind = "user"
			if n >= 2 {
				nextLv.name = full[pos+1]
			}
		case apiAuthLevel >= 0 && parentLv.kind == "api-auth" && tok == "key":
			nextLv.kind = "key"
			if n >= 2 {
				nextLv.name = full[pos+1]
			}
		case apiAuthLevel >= 0 && parentLv.kind == "api-auth" && tok == "api-key":
			nextLv.kind = "api-key"
			nextLv.hasValue = n > 1
			lp := formatPath("api-key")
			for j := pos + 1; j < pos+n; j++ {
				if j >= len(parent) {
					spans = append(spans, apiAuthSecretValueSpan18771{
						keyIndex: j - len(parent),
						keyword:  "api-key",
						leafPath: lp,
					})
				}
			}
		case apiAuthLevel >= 0 && parentLv.kind == "user" && tok == "password":
			nextLv.kind = "password"
			nextLv.name = parentLv.name
			nextLv.hasValue = n >= 2
			if n >= 2 && pos+1 >= len(parent) {
				spans = append(spans, apiAuthSecretValueSpan18771{
					keyIndex: pos + 1 - len(parent),
					keyword:  "password",
					leafPath: formatPath("user", fmt.Sprintf("%q", parentLv.name), "password"),
				})
			}
		case apiAuthLevel >= 0 && parentLv.kind == "key" && tok == "secret":
			nextLv.kind = "secret"
			nextLv.name = parentLv.name
			nextLv.hasValue = n >= 2
			if n >= 2 && pos+1 >= len(parent) {
				spans = append(spans, apiAuthSecretValueSpan18771{
					keyIndex: pos + 1 - len(parent),
					keyword:  "secret",
					leafPath: formatPath("key", fmt.Sprintf("%q", parentLv.name), "secret"),
				})
			}
		}
		levels = append(levels[:at+1], nextLv)
		for k := pos + 1; k < pos+n; k++ {
			if nodeStart[k] {
				// Crossing an AST node boundary inside a consumed argument
				// (e.g. peeled `user { admin ...; }` or `key { k1 ...; }`)
				// pins `minLevel` so trailing tokens stay strictly inside
				// this peeled container.
				minLevel = len(levels) - 1
				break
			}
		}
		pos += n
	}

	if apiAuthLevel >= 0 {
		top := levels[len(levels)-1]
		if !top.hasValue {
			switch top.kind {
			case "api-key":
				return spans, "api-key", formatPath("api-key")
			case "password":
				return spans, "password", formatPath("user", fmt.Sprintf("%q", top.name), "password")
			case "secret":
				return spans, "secret", formatPath("key", fmt.Sprintf("%q", top.name), "secret")
			}
		}
	}
	return spans, "", ""
}

func apiAuthPathPart(parent, keys []string, index int) string {
	if index < len(parent) {
		return parent[index]
	}
	index -= len(parent)
	if index < 0 || index >= len(keys) {
		return ""
	}
	return keys[index]
}

// ConfigTreesEquivalentForSync compares two parsed source trees without
// mutating either. The only non-identical values it accepts are incoming
// cleartext API-auth credentials that verify against the corresponding valid
// tagged bcrypt verifier already stored in active.
func ConfigTreesEquivalentForSync(active, incoming *ConfigTree) bool {
	if active == nil || incoming == nil {
		return active == incoming
	}
	return equivalentSyncNodes(active.Children, incoming.Children, nil, nil, nil, nil, nil, nil, "", "")
}

func equivalentSyncNodes(active, incoming []*Node, activePath, incomingPath []string, activeBracketed, incomingBracketed, activeNodeStart, incomingNodeStart []bool, activeValueSlot, incomingValueSlot string) bool {
	if len(active) != len(incoming) {
		return false
	}
	for i := range active {
		a, b := active[i], incoming[i]
		if a == nil || b == nil {
			if a != b {
				return false
			}
			continue
		}
		if a.IsLeaf != b.IsLeaf || a.Annotation != b.Annotation ||
			a.Inactive != b.Inactive || a.InheritedFrom != b.InheritedFrom ||
			!equalStrings(a.fromGroups, b.fromGroups) ||
			!equalLeafMemberGroups(a.leafMemberGroups9862, b.leafMemberGroups9862) ||
			!equalBools(a.KeysQuoted, b.KeysQuoted) ||
			!equalBools(a.KeysBracketed, b.KeysBracketed) ||
			len(a.Keys) != len(b.Keys) || len(a.Children) != len(b.Children) {
			return false
		}
		aSpans, aChildSlot, _ := scanAPIAuthSecretNode18771(activePath, activeBracketed, activeNodeStart, a, apiAuthStrandingDeclined18771(active, i))
		bSpans, bChildSlot, _ := scanAPIAuthSecretNode18771(incomingPath, incomingBracketed, incomingNodeStart, b, apiAuthStrandingDeclined18771(incoming, i))
		aSlotByIdx := make(map[int]string, len(aSpans))
		for _, sp := range aSpans {
			aSlotByIdx[sp.keyIndex] = sp.keyword
		}
		bSlotByIdx := make(map[int]string, len(bSpans))
		for _, sp := range bSpans {
			bSlotByIdx[sp.keyIndex] = sp.keyword
		}
		for k := range a.Keys {
			aSlot := ""
			if activeValueSlot != "" && (activeValueSlot == "api-key" || k == 0) {
				aSlot = activeValueSlot
			} else if s, ok := aSlotByIdx[k]; ok {
				aSlot = s
			}
			bSlot := ""
			if incomingValueSlot != "" && (incomingValueSlot == "api-key" || k == 0) {
				bSlot = incomingValueSlot
			} else if s, ok := bSlotByIdx[k]; ok {
				bSlot = s
			}
			if (aSlot != "") != (bSlot != "") {
				return false
			}
			if a.Keys[k] != b.Keys[k] && (aSlot == "" || !syncCredentialValueEquivalent(a.Keys[k], b.Keys[k], bSlot)) {
				return false
			}
		}

		if aChildSlot != bChildSlot {
			return false
		}
		activePathLen, incomingPathLen := len(activePath), len(incomingPath)
		activePath = append(activePath, a.Keys...)
		incomingPath = append(incomingPath, b.Keys...)
		activeBracketed = appendAPIAuthMask18771(activeBracketed, a.KeysBracketed, len(a.Keys))
		incomingBracketed = appendAPIAuthMask18771(incomingBracketed, b.KeysBracketed, len(b.Keys))
		activeNodeStart = appendAPIAuthNodeStart18771(activeNodeStart, len(a.Keys))
		incomingNodeStart = appendAPIAuthNodeStart18771(incomingNodeStart, len(b.Keys))
		if !equivalentSyncNodes(a.Children, b.Children, activePath, incomingPath, activeBracketed, incomingBracketed, activeNodeStart, incomingNodeStart, aChildSlot, bChildSlot) {
			return false
		}
		activePath = activePath[:activePathLen]
		incomingPath = incomingPath[:incomingPathLen]
		activeBracketed = activeBracketed[:activePathLen]
		incomingBracketed = incomingBracketed[:incomingPathLen]
		activeNodeStart = activeNodeStart[:activePathLen]
		incomingNodeStart = incomingNodeStart[:incomingPathLen]
	}
	return true
}

func syncCredentialValueEquivalent(active, incoming, slot string) bool {
	if active == incoming {
		return true
	}
	// Below-minimum cleartext must NOT verify-equivalent: promotion would
	// install the $xpf-invalid$ deny marker while dedup suppresses the
	// only push capturing the working verifier (GLM round-1 F1). The minimum
	// is slot-aware (password 12, api-key/secret 16) matching promotion
	// (GLM F1-confirmation follow-up).
	if utf8.RuneCountInString(incoming) < apiAuthSecretMinRunes(slot) {
		return false
	}
	return IsAPIAuthSecretHash(active) && VerifyAPIAuthSecret(active, incoming)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalLeafMemberGroups(a, b []leafListMemberGroups9862) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].value != b[i].value || a[i].quoted != b[i].quoted ||
			!equalStrings(a[i].groups, b[i].groups) {
			return false
		}
	}
	return true
}

func apiAuthSecretMinRunes(keyword string) int {
	if keyword == "password" {
		return APIAuthBasicPasswordMinRunes
	}
	return APIAuthKeyMinRunes
}
