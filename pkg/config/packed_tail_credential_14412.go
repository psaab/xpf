package config

import "strings"

// #14412 (DR13-H5): credential tokens carried in a packed tail that no
// reader consumes.
//
// A credential keyword is derived directly from the canonical secret classifier
// in secret_classify.go (distinctiveSecretKeywords) — never a separate
// hand-maintained list — excluding the generic `password` keyword and adding
// `user-password` (which is structurally gated in secretIndices because it is
// also a legal login username, but unambiguous at a packed-tail statement
// head). Generic dual-use keywords (`key`, `password`, `secret`, `community`,
// `trap-group`) are deliberately excluded: they need ancestor context to mean
// "credential" (see secretIndices), and gating on them here would false-reject
// ordinary value tokens. Case-insensitive matching is the point:
// `Authentication-Key` names nothing in the (lowercase) schema yet is
// unambiguously an attempted credential.
func isPackedTailCredentialToken14412(tok string) bool {
	lower := strings.ToLower(tok)
	if lower == "password" {
		return false
	}
	return distinctiveSecretKeywords[lower] || lower == "user-password"
}

// packedTailCredentialRefused14412 reports whether child, resolved at a
// statement HEAD, is modelled only so it is refused (its typed-leaf
// validator rejects every value — the unmodeled*Leaf shape of
// schema_ospf_authentication_8443.go). Such a child packed at a head is
// never validated on the non-packedTail path, so it is dropped exactly
// as a misplaced credential. A credential child with any other validator
// (or none) is genuinely consumed/validated at its head. #16108.
func packedTailCredentialRefused14412(child *schemaNode) bool {
	if child == nil || child.validator == nil || child.valueType != ValueEnumOf || len(child.valueExamples) != 0 {
		return false
	}
	// A refusal stub rejects EVERY value; a real enum leaf only rejects
	// values outside its (here empty) example set but its validator may
	// still accept. Probe with a sentinel: refusal stubs ignore the
	// value and always error.
	return child.validator("xpf-probe-16108") != nil
}

// packedTailCredential14412 returns the first dropped credential token in
// node.Keys[from:], with its index in node.Keys, or ""/-1. Only STATEMENT
// HEAD positions count: the tail is walked through descend's grammar the
// way packedBodyChildren / firstUnknownPackedKeyword15778 walk it — a
// resolving head consumes its 1+args span (plus a compoundKey sub-token),
// a leaf with no children/wildcard owns the rest of the tail as values,
// and a multi/valueList leaf absorbs values until a sibling head or its
// own modifier child appears. A credential-spelled token in a VALUE
// position (e.g. the bare MD5 key in
// `authentication md5 1 key authentication-key`) is consumed, never
// reported (#16108 fold). A head token is dropped when it does not
// resolve as a child of the current grammar level (misplaced or
// case-variant), or when it resolves only to a refusal stub
// (packedTailCredentialRefused14412). Walking stops at the first token
// that leaves the modelled grammar: heads at/after it cannot be judged
// (their predecessors were not consumed either), except that a
// credential head already seen at a judged position is reported first.
// A token authored as a quoted or bracketed value (#9635) is a value,
// not a statement head, and is never reported.
func packedTailCredential14412(node *Node, descend *schemaNode, from int) (string, int) {
	if node == nil || descend == nil || from >= len(node.Keys) || descend.packedTail || descend.closedWorldOpaque {
		return "", -1
	}
	mask := authoredValueMask9635(node.KeysQuoted, node.KeysBracketed, len(node.Keys))
	// Open grammar levels, deepest last — the stack packedBodyChildren
	// keeps. A head resolves at the deepest level declaring it; levels
	// below that are popped. A childless leaf therefore does not end
	// the walk: the next token is judged again at the shallower levels
	// (`passive authentication-key …`).
	levels := []*schemaNode{descend}
	i := from
	for i < len(node.Keys) {
		tok := node.Keys[i]
		if mask != nil && mask[i] {
			// A quoted/bracketed token at a would-be head is an authored
			// value (#9635); its arity is unknowable, so stop judging.
			return "", -1
		}
		at := -1
		var child *schemaNode
		for lvl := len(levels) - 1; lvl >= 0; lvl-- {
			if cs := resolveSchemaChild(levels[lvl], tok); cs != nil {
				at, child = lvl, cs
				break
			}
		}
		if child == nil {
			if isPackedTailCredentialToken14412(tok) {
				return tok, i
			}
			// Outside the modelled grammar: heads past here cannot be
			// judged (this statement's arity is unknown).
			return "", -1
		}
		if isPackedTailCredentialToken14412(tok) && packedTailCredentialRefused14412(child) {
			return tok, i
		}
		owner := levels[at]
		if child.multi || child.valueList {
			consumed, _ := consumeNodeKeys(node.Keys[i:], child)
			j := i + consumed
			if node.BracketedClosed {
				return "", -1
			}
			resumed := false
			for j < len(node.Keys) {
				if mask != nil && mask[j] {
					j++
					continue
				}
				t := node.Keys[j]
				if mod, isMod := child.children[t]; isMod {
					j += 1 + mod.args
					continue
				}
				if resolveSchemaChild(owner, t) != nil {
					// Resume as a head owned by `owner`; it is
					// re-resolved on the next iteration against
					// the stack truncated to owner.
					levels = levels[:at+1]
					i = j
					resumed = true
					break
				}
				j++
			}
			if !resumed {
				return "", -1
			}
			continue
		}
		consumed, next := consumeNodeKeys(node.Keys[i:], child)
		i += consumed
		levels = append(levels[:at+1], next)
	}
	return "", -1
}

// declinedPackedTailDiag interprets a packedBodyDecline from
// packedBodyChildrenWithDecline for schema_walk.go and
// compiler_openworld_10707.go so strict SchemaValidate and lenient #10707
// warnings share the exact same stepping, decline index, #14412 credential
// classification, and secret/URL scrubbing as packedBodyChildren.
//
// Returns:
//   - credTok: non-empty when the declined token (or an earlier refusal-stub
//     head in the same bailed tail) is an unquoted/unbracketed #14412
//     credential keyword.
//   - unknownTok: non-empty (scrubbed via scrubDeclinedPackedTailToken) when
//     credTok == "" and the decline pinpointed a tail token (declineIdx >= 0).
//   - fallbackTok: scrubbed fallback token for closed-world SchemaValidate
//     when the decline happened at braced-body attachment (declineIdx < 0).
func declinedPackedTailDiag(path []string, node *Node, descend *schemaNode, consumed int, decline packedBodyDecline) (credTok, unknownTok, fallbackTok string) {
	if !decline.declined || node == nil || descend == nil || descend.closedWorldOpaque {
		return "", "", ""
	}
	if decline.refusedCredIdx >= 0 && decline.refusedCredIdx < len(node.Keys) {
		return node.Keys[decline.refusedCredIdx], "", ""
	}
	if decline.declineIdx >= 0 && decline.declineIdx < len(node.Keys) {
		mask := authoredValueMask9635(node.KeysQuoted, node.KeysBracketed, len(node.Keys))
		if (mask == nil || !mask[decline.declineIdx]) && isPackedTailCredentialToken14412(node.Keys[decline.declineIdx]) {
			return node.Keys[decline.declineIdx], "", ""
		}
		scrubbed := scrubDeclinedPackedTailToken(path, node, consumed, decline.prevStmtPath, decline.declineIdx)
		return "", scrubbed, scrubbed
	}
	if consumed >= 0 && consumed < len(node.Keys) {
		return "", "", scrubDeclinedPackedTailToken(path, node, consumed, nil, consumed)
	}
	return "", "", ""
}

// scrubDeclinedPackedTailToken renders node.Keys[badIdx] safely for strict
// SchemaValidate errors and lenient #10707 warnings on a declined packedTail
// line under container path (which already includes node.Keys[:consumed]).
//
// Any token at a secret-indexed position in the full node path (path +
// node.Keys[consumed:]) or immediately following a secret or URL-classified
// leaf on the packed line is replaced unconditionally with SecretRedacted
// ("<redacted>") — including <4-byte secret tails that length-gated belt
// scrubbing cannot mask (Fold 6). All other tokens pass through RedactURL so
// credential-bearing URLs (userinfo, query, fragment, missing-'@' host:port)
// never echo cleartext credentials.
func scrubDeclinedPackedTailToken(path []string, node *Node, consumed int, prevStmtPath []string, badIdx int) string {
	if node == nil || badIdx < 0 || badIdx >= len(node.Keys) {
		return ""
	}
	tok := node.Keys[badIdx]
	if badIdx >= consumed {
		fullPath := make([]string, 0, len(path)+len(node.Keys)-consumed)
		fullPath = append(fullPath, path...)
		fullPath = append(fullPath, node.Keys[consumed:]...)
		targetIdx := len(path) + (badIdx - consumed)
		for _, idx := range secretIndices(fullPath) {
			if idx == targetIdx {
				return SecretRedacted
			}
		}
	}
	if len(prevStmtPath) > 0 {
		stmtPath := make([]string, 0, len(path)+len(prevStmtPath)+1)
		stmtPath = append(stmtPath, path...)
		stmtPath = append(stmtPath, prevStmtPath...)
		stmtPath = append(stmtPath, tok)
		targetIdx := len(stmtPath) - 1
		for _, idx := range secretIndices(stmtPath) {
			if idx == targetIdx {
				return SecretRedacted
			}
		}
		for _, idx := range urlLeafIndices(stmtPath) {
			if idx == targetIdx {
				return SecretRedacted
			}
		}
	}
	return RedactURL(tok)
}
