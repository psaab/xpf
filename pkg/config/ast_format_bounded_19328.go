package config

import (
	"errors"
	"fmt"
	"strings"
)

// MaxFormatSetBytes bounds the cumulative byte size of flat `set` output
// lowered from a hierarchical ConfigTree (#19328). A <16 MiB hierarchical tree
// with a long ancestor key (or deep nested ancestors) and tens of thousands of
// short leaves passes MaxConfigSize, maxParseDepth, and MaxParseNodes, yet
// repeats the full ancestor path on every leaf line (up to ~1.5 TiB). 32 MiB
// (2x the 16 MiB input ceiling) admits any legitimate configuration while
// rejecting path-amplification bombs before unbounded allocation occurs.
const MaxFormatSetBytes = 32 << 20 // 32 MiB

// MaxFormatSetLines bounds the number of flat lines lowered from a ConfigTree
// (#19328), matching the shared MaxParseNodes replay work cap (#15999).
const MaxFormatSetLines = MaxParseNodes

// ErrFormatSetBudgetExceeded reports that lowering a ConfigTree to flat `set`
// lines exceeds the configured byte or line ceiling (#19328).
var ErrFormatSetBudgetExceeded = errors.New("flat set lowering exceeds output budget")

type formatSetBudget struct {
	maxBytes   int
	maxLines   int
	totalBytes int
	totalLines int
}

func newFormatSetBudget(maxBytes, maxLines int) formatSetBudget {
	if maxBytes <= 0 {
		maxBytes = MaxFormatSetBytes
	}
	if maxLines <= 0 {
		maxLines = MaxFormatSetLines
	}
	return formatSetBudget{
		maxBytes: maxBytes,
		maxLines: maxLines,
	}
}

func (b *formatSetBudget) remainingBytes() int {
	return b.maxBytes - b.totalBytes
}

func (b *formatSetBudget) remainingLines() int {
	return b.maxLines - b.totalLines
}

func (b *formatSetBudget) chargeLine(lineBytes int) error {
	if b.totalLines >= b.maxLines {
		return fmt.Errorf("%w: line count exceeds %d (#19328)", ErrFormatSetBudgetExceeded, b.maxLines)
	}
	if lineBytes < 0 || lineBytes > b.maxBytes-b.totalBytes {
		return fmt.Errorf("%w: output exceeds %d bytes (#19328)", ErrFormatSetBudgetExceeded, b.maxBytes)
	}
	b.totalLines++
	b.totalBytes += lineBytes
	return nil
}

// keyMinBytes returns a strict lower bound on the rendered byte length of key
// in a flat `set` line, accounting for quoting and escape expansion without
// allocating. Authored quotes or bracket delimiters are accounted for by the
// node preflight walk.
func keyMinBytes(key string, limit int) (int, error) {
	if limit < 0 || len(key) > limit {
		return 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
	}
	if bareKeySafe(key) {
		return len(key), nil
	}
	if len(key)+2 > limit {
		return 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
	}
	total := len(key) + 2
	for i := 0; i < len(key); i++ {
		switch key[i] {
		case '\\', '"', '\n':
			total++
			if total > limit {
				return 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
			}
		}
	}
	return total, nil
}

func annotationMinBytes(annotation string, limit int) (int, error) {
	if limit < 2 || len(annotation)+2 > limit {
		return 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
	}
	total := len(annotation) + 2
	for i := 0; i < len(annotation); i++ {
		switch annotation[i] {
		case '\\', '"', '\n':
			total++
			if total > limit {
				return 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
			}
		}
	}
	return total, nil
}

func nodeKeysMinBytes(keys []string, limit int) (int, error) {
	total := 0
	for _, k := range keys {
		if total >= limit {
			return 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
		}
		kLen, err := keyMinBytes(k, limit-total-1)
		if err != nil {
			return 0, err
		}
		total += 1 + kLen
	}
	return total, nil
}

// nodePreflightBytes computes the minimum byte contribution of n's keys
// (including space separators, quote/escape expansion, guaranteed authored
// quotes, and bracket group delimiters) without allocating or overcounting
// relative to appendFormatSetLineRaw.
func nodePreflightBytes(n *Node, preserveLeafBrackets bool, trailingGroupRun, limit int) (selfBytes, childPendingQuote, childGroupRun int, err error) {
	if len(n.Keys) == 0 {
		return 0, 0, trailingGroupRun, nil
	}
	bracket := nodeKeyBracketMask(n)
	if preserveLeafBrackets && n.IsLeaf && len(n.KeysBracketed) == len(n.Keys) {
		bracket = n.KeysBracketed
	}
	addBytes := func(delta int) error {
		if delta < 0 || delta > limit-selfBytes {
			return fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
		}
		selfBytes += delta
		return nil
	}
	for i, k := range n.Keys {
		if selfBytes >= limit {
			return 0, 0, 0, fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
		}
		kLen, kerr := keyMinBytes(k, limit-selfBytes-1)
		if kerr != nil {
			return 0, 0, 0, kerr
		}
		selfBytes += 1 + kLen
		if bareKeySafe(k) && n.KeyQuoted(i) {
			isLast := i == len(n.Keys)-1
			isBrk := i < len(bracket) && bracket[i]
			if !isLast {
				if err := addBytes(2); err != nil {
					return 0, 0, 0, err
				}
			} else if (preserveLeafBrackets && n.IsLeaf && isBrk) || (!isBrk && isPolicyTermInlineKeyword(k)) {
				if err := addBytes(2); err != nil {
					return 0, 0, 0, err
				}
			} else {
				// Terminal authored quote on an ordinary bare key is suppressed on
				// n's own line, but preserved once any non-empty child follows.
				childPendingQuote = 2
			}
		}
	}
	childGroupRun = trailingGroupRun
	for i := 0; i < len(n.Keys); {
		if i >= len(bracket) || !bracket[i] {
			childGroupRun = 0
			i++
			continue
		}
		run := 0
		for i+run < len(n.Keys) && i+run < len(bracket) && bracket[i+run] {
			run++
		}
		if i == 0 && trailingGroupRun > 0 {
			if trailingGroupRun == 1 {
				if err := addBytes(4); err != nil {
					return 0, 0, 0, err
				}
			}
			childGroupRun = trailingGroupRun + run
		} else {
			if run >= 2 || (preserveLeafBrackets && n.IsLeaf && run == 1) {
				if err := addBytes(4); err != nil {
					return 0, 0, 0, err
				}
			}
			childGroupRun = run
		}
		i += run
	}
	return selfBytes, childPendingQuote, childGroupRun, nil
}

type formatSetBudgetChecker struct {
	path                 []string
	preserveLeafBrackets bool
	budget               *formatSetBudget
}

func (c *formatSetBudgetChecker) walk(nodes []*Node, prefixBytes, pendingQuote, trailingGroupRun int) error {
	baseLen := len(c.path)
	for _, n := range nodes {
		if n == nil {
			continue
		}
		c.path = append(c.path[:baseLen], n.Keys...)
		curPrefix := prefixBytes
		curPending := pendingQuote
		if len(n.Keys) > 0 && curPending > 0 {
			if curPending > c.budget.maxBytes-curPrefix {
				c.path = c.path[:baseLen]
				return fmt.Errorf("%w: output exceeds budget (#19328)", ErrFormatSetBudgetExceeded)
			}
			curPrefix += curPending
			curPending = 0
		}
		nodeKeyBytes, nextPending, nextGroupRun, err := nodePreflightBytes(n, c.preserveLeafBrackets, trailingGroupRun, c.budget.maxBytes-curPrefix)
		if err != nil {
			c.path = c.path[:baseLen]
			return err
		}
		if len(n.Keys) > 0 {
			curPending = nextPending
		}
		curBytes := curPrefix + nodeKeyBytes
		if n.IsLeaf || len(n.Children) == 0 {
			if err := c.budget.chargeLine(len("set") + curBytes + 1); err != nil {
				c.path = c.path[:baseLen]
				return err
			}
		} else {
			if err := c.walk(n.Children, curBytes, curPending, nextGroupRun); err != nil {
				c.path = c.path[:baseLen]
				return err
			}
		}
		if n.Annotation != "" {
			annLimit := c.budget.remainingBytes() - len("annotate") - curBytes - 2
			annLen, err := annotationMinBytes(n.Annotation, annLimit)
			if err != nil {
				c.path = c.path[:baseLen]
				return err
			}
			if err := c.budget.chargeLine(len("annotate") + curBytes + 1 + annLen + 1); err != nil {
				c.path = c.path[:baseLen]
				return err
			}
		}
		if !n.Inactive {
			continue
		}
		if c.preserveLeafBrackets && policyStatementTermPath12598(c.path) &&
			len(n.Keys) == 1 && n.Keys[0] == "term" && len(n.Children) > 0 {
			for _, child := range n.Children {
				if child == nil || len(child.Keys) == 0 {
					continue
				}
				keyLimit := c.budget.remainingBytes() - len("deactivate") - curBytes - 2
				firstLen, err := keyMinBytes(child.Keys[0], keyLimit)
				if err != nil {
					c.path = c.path[:baseLen]
					return err
				}
				if err := c.budget.chargeLine(len("deactivate") + curBytes + 1 + firstLen + 1); err != nil {
					c.path = c.path[:baseLen]
					return err
				}
			}
		} else {
			if err := c.budget.chargeLine(len("deactivate") + curBytes + 1); err != nil {
				c.path = c.path[:baseLen]
				return err
			}
		}
	}
	c.path = c.path[:baseLen]
	return nil
}

func checkFormatSetNodesBudget(nodes []*Node, prefix []string, preserveLeafBrackets bool, maxBytes, maxLines int) (formatSetBudget, error) {
	budget := newFormatSetBudget(maxBytes, maxLines)
	prefixBytes, err := nodeKeysMinBytes(prefix, budget.maxBytes)
	if err != nil {
		return budget, err
	}
	checker := formatSetBudgetChecker{
		path:                 append([]string(nil), prefix...),
		preserveLeafBrackets: preserveLeafBrackets,
		budget:               &budget,
	}
	if err := checker.walk(nodes, prefixBytes, 0, 0); err != nil {
		return budget, err
	}
	return budget, nil
}

func checkScopedSetBudget(sel scopedSelection, maxBytes, maxLines int) (formatSetBudget, error) {
	if sel.wholeTree {
		return checkFormatSetNodesBudget(sel.matches, nil, false, maxBytes, maxLines)
	}
	budget := newFormatSetBudget(maxBytes, maxLines)
	if len(sel.matches) == 0 {
		return budget, nil
	}
	displayPrefixBytes, err := nodeKeysMinBytes(sel.displayPrefix, budget.maxBytes)
	if err != nil {
		return budget, err
	}
	checker := formatSetBudgetChecker{
		path:                 append([]string(nil), sel.displayPrefix...),
		preserveLeafBrackets: false,
		budget:               &budget,
	}
	baseLen := len(checker.path)
	for _, n := range sel.matches {
		if n == nil {
			continue
		}
		checker.path = append(checker.path[:baseLen], n.Keys...)
		nodeKeyBytes, nextPending, nextGroupRun, err := nodePreflightBytes(n, false, 0, budget.maxBytes-displayPrefixBytes)
		if err != nil {
			return budget, err
		}
		curBytes := displayPrefixBytes + nodeKeyBytes
		if n.IsLeaf || len(n.Children) == 0 {
			if err := budget.chargeLine(len("set") + curBytes + 1); err != nil {
				return budget, err
			}
		} else {
			if err := checker.walk(n.Children, curBytes, nextPending, nextGroupRun); err != nil {
				return budget, err
			}
		}
		if n.Annotation != "" {
			annLimit := budget.remainingBytes() - len("annotate") - curBytes - 2
			annLen, err := annotationMinBytes(n.Annotation, annLimit)
			if err != nil {
				return budget, err
			}
			if err := budget.chargeLine(len("annotate") + curBytes + 1 + annLen + 1); err != nil {
				return budget, err
			}
		}
		if n.Inactive {
			if err := budget.chargeLine(len("deactivate") + curBytes + 1); err != nil {
				return budget, err
			}
		}
	}
	return budget, nil
}

// treeHasMultipleSetLines reports whether lowering nodes produces more than
// one flat set line, short-circuiting as soon as a second line is found with
// zero allocations.
func treeHasMultipleSetLines(nodes []*Node) bool {
	return countFormatSetLinesCapped(nodes, 2) > 1
}

func countFormatSetLinesCapped(nodes []*Node, cap int) int {
	total := 0
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.IsLeaf || len(n.Children) == 0 {
			total++
		} else {
			total += countFormatSetLinesCapped(n.Children, cap-total)
		}
		if total >= cap {
			return total
		}
		if n.Annotation != "" {
			total++
			if total >= cap {
				return total
			}
		}
		if n.Inactive {
			total++
			if total >= cap {
				return total
			}
		}
	}
	return total
}

// CheckFormatSetBudget verifies in O(nodes) with zero output allocation that
// lowering t to flat `set` lines stays within maxBytes and maxLines (#19328).
// Passing <= 0 uses MaxFormatSetBytes / MaxFormatSetLines.
func (t *ConfigTree) CheckFormatSetBudget(maxBytes, maxLines int) error {
	if t == nil {
		return nil
	}
	_, err := checkFormatSetNodesBudget(t.Children, nil, false, maxBytes, maxLines)
	return err
}

// FormatSetBounded renders the tree as flat "set" commands while enforcing
// cumulative byte and line caps (#19328).
func (t *ConfigTree) FormatSetBounded(maxBytes, maxLines int) (string, error) {
	return renderScopedSetBounded(selectScoped(t, nil, scopedCleartext), maxBytes, maxLines)
}

// FormatPathSetBounded renders a subtree as flat "set" commands while
// enforcing cumulative byte and line caps (#19328).
func (t *ConfigTree) FormatPathSetBounded(path []string, maxBytes, maxLines int) (string, error) {
	return renderScopedSetBounded(selectScoped(t, path, scopedCleartext), maxBytes, maxLines)
}

// FormatPathSetRedactedBounded renders a redacted subtree as flat "set"
// commands while enforcing cumulative byte and line caps (#19328).
func (t *ConfigTree) FormatPathSetRedactedBounded(path []string, maxBytes, maxLines int) (string, error) {
	return renderScopedSetBounded(selectScoped(t, path, scopedRedacted), maxBytes, maxLines)
}

// FormatSetForLoadMergeBounded renders hierarchical input as replayable flat
// `set` commands for LoadMerge while enforcing cumulative byte and line caps
// (#19328).
func (t *ConfigTree) FormatSetForLoadMergeBounded(maxBytes, maxLines int) (string, error) {
	if t == nil {
		return "", nil
	}
	preBudget, err := checkFormatSetNodesBudget(t.Children, nil, true, maxBytes, maxLines)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if preBudget.totalBytes > 0 {
		b.Grow(preBudget.totalBytes)
	}
	emitBudget := newFormatSetBudget(maxBytes, maxLines)
	if err := formatSetNodesModeBounded(&b, t.Children, nil, nil, nil, true, &emitBudget); err != nil {
		return "", err
	}
	return b.String(), nil
}

// FormatSetLinesBounded renders ordered flat commands matching FormatSetLines
// while enforcing cumulative byte and line caps before allocation (#19328).
func (t *ConfigTree) FormatSetLinesBounded(reuse []string, maxBytes, maxLines int) ([]string, error) {
	if t == nil {
		return nil, nil
	}
	return formatSetLinesModeBounded(t.Children, nil, nil, nil, false, reuse, maxBytes, maxLines)
}

// FormatSetLinesForLoadMergeBounded renders ordered flat replay lines matching
// FormatSetForLoadMerge without materializing a single giant string, enforcing
// cumulative byte and line caps before allocation (#19328).
func (t *ConfigTree) FormatSetLinesForLoadMergeBounded(maxBytes, maxLines int) ([]string, error) {
	if t == nil {
		return nil, nil
	}
	return formatSetLinesModeBounded(t.Children, nil, nil, nil, true, nil, maxBytes, maxLines)
}

// FormatPathSetLinesBounded renders ordered flat commands for the subtree at
// path while enforcing cumulative byte and line caps (#19328).
func (t *ConfigTree) FormatPathSetLinesBounded(path []string, maxBytes, maxLines int) ([]string, error) {
	sel := selectScoped(t, path, scopedCleartext)
	if sel.wholeTree {
		return formatSetLinesModeBounded(sel.matches, nil, nil, nil, false, nil, maxBytes, maxLines)
	}
	if len(sel.matches) == 0 {
		return nil, nil
	}
	preBudget, err := checkScopedSetBudget(sel, maxBytes, maxLines)
	if err != nil {
		return nil, err
	}
	emitBudget := newFormatSetBudget(maxBytes, maxLines)
	lines := make([]string, 0, preBudget.totalLines)
	lineBuffer := make([]byte, 0, 128)
	emit := func(verb string, linePath []string, forceQuote, group []bool, annotation string, singleBracketFrom int) error {
		lineBuffer = trimFormatSetLine(appendFormatSetLineRaw(lineBuffer[:0], verb, linePath, forceQuote, group, annotation, singleBracketFrom))
		if err := emitBudget.chargeLine(len(lineBuffer) + 1); err != nil {
			return err
		}
		lines = append(lines, string(lineBuffer))
		return nil
	}
	for _, n := range sel.matches {
		if n == nil {
			continue
		}
		prefix, prefixQuote, prefixGroup := appendNodeKeysGrouped(sel.displayPrefix, nil, nil, n)
		if n.IsLeaf || len(n.Children) == 0 {
			if err := emit("set", prefix, prefixQuote, prefixGroup, "", -1); err != nil {
				return nil, err
			}
		} else {
			walker := newFormatSetLineWalker(prefix, prefixQuote, prefixGroup, false, emit)
			if err := walker.walk(n.Children); err != nil {
				return nil, err
			}
		}
		if n.Annotation != "" {
			if err := emit("annotate", prefix, prefixQuote, prefixGroup, n.Annotation, -1); err != nil {
				return nil, err
			}
		}
		if n.Inactive {
			if err := emit("deactivate", prefix, prefixQuote, prefixGroup, "", -1); err != nil {
				return nil, err
			}
		}
	}
	return lines, nil
}

func renderScopedSetBounded(sel scopedSelection, maxBytes, maxLines int) (string, error) {
	if !sel.wholeTree && len(sel.matches) == 0 {
		return "", nil
	}
	preBudget, err := checkScopedSetBudget(sel, maxBytes, maxLines)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if preBudget.totalBytes > 0 {
		b.Grow(preBudget.totalBytes)
	}
	emitBudget := newFormatSetBudget(maxBytes, maxLines)
	if sel.wholeTree {
		if err := formatSetNodesModeBounded(&b, sel.matches, nil, nil, nil, false, &emitBudget); err != nil {
			return "", err
		}
		return b.String(), nil
	}
	lineBuffer := make([]byte, 0, 128)
	emit := func(verb string, path []string, forceQuote, group []bool, annotation string, singleBracketFrom int) error {
		lineBuffer = appendFormatSetLineRaw(lineBuffer[:0], verb, path, forceQuote, group, annotation, singleBracketFrom)
		if err := emitBudget.chargeLine(len(lineBuffer) + 1); err != nil {
			return err
		}
		b.Write(lineBuffer)
		b.WriteByte('\n')
		return nil
	}
	for _, n := range sel.matches {
		if n == nil {
			continue
		}
		prefix, prefixQuote, prefixGroup := appendNodeKeysGrouped(sel.displayPrefix, nil, nil, n)
		if n.IsLeaf {
			if err := emit("set", prefix, prefixQuote, prefixGroup, "", -1); err != nil {
				return "", err
			}
		} else {
			if len(n.Children) == 0 {
				if err := emit("set", prefix, prefixQuote, prefixGroup, "", -1); err != nil {
					return "", err
				}
			}
			walker := newFormatSetLineWalker(prefix, prefixQuote, prefixGroup, false, emit)
			if err := walker.walk(n.Children); err != nil {
				return "", err
			}
		}
		if n.Annotation != "" {
			if err := emit("annotate", prefix, prefixQuote, prefixGroup, n.Annotation, -1); err != nil {
				return "", err
			}
		}
		if n.Inactive {
			if err := emit("deactivate", prefix, prefixQuote, prefixGroup, "", -1); err != nil {
				return "", err
			}
		}
	}
	return b.String(), nil
}

func formatSetNodesModeBounded(b *strings.Builder, nodes []*Node, prefix []string, prefixQuote, prefixGroup []bool, preserveLeafBrackets bool, budget *formatSetBudget) error {
	lineBuffer := make([]byte, 0, 128)
	walker := newFormatSetLineWalker(prefix, prefixQuote, prefixGroup, preserveLeafBrackets,
		func(verb string, path []string, forceQuote, group []bool, annotation string, singleBracketFrom int) error {
			lineBuffer = appendFormatSetLineRaw(lineBuffer[:0], verb, path, forceQuote, group, annotation, singleBracketFrom)
			if err := budget.chargeLine(len(lineBuffer) + 1); err != nil {
				return err
			}
			b.Write(lineBuffer)
			b.WriteByte('\n')
			return nil
		})
	return walker.walk(nodes)
}

func formatSetLinesModeBounded(nodes []*Node, prefix []string, prefixQuote, prefixGroup []bool, preserveLeafBrackets bool, reuse []string, maxBytes, maxLines int) ([]string, error) {
	preBudget, err := checkFormatSetNodesBudget(nodes, prefix, preserveLeafBrackets, maxBytes, maxLines)
	if err != nil {
		return nil, err
	}
	emitBudget := newFormatSetBudget(maxBytes, maxLines)
	lines := make([]string, 0, preBudget.totalLines)
	lineBuffer := make([]byte, 0, 128)
	walker := newFormatSetLineWalker(prefix, prefixQuote, prefixGroup, preserveLeafBrackets,
		func(verb string, path []string, forceQuote, group []bool, annotation string, singleBracketFrom int) error {
			lineBuffer = trimFormatSetLine(appendFormatSetLineRaw(lineBuffer[:0], verb, path, forceQuote, group, annotation, singleBracketFrom))
			if err := emitBudget.chargeLine(len(lineBuffer) + 1); err != nil {
				return err
			}
			if index := len(lines); index < len(reuse) && equalFormatSetLine(lineBuffer, reuse[index]) {
				lines = append(lines, reuse[index])
				return nil
			}
			lines = append(lines, string(lineBuffer))
			return nil
		})
	if err := walker.walk(nodes); err != nil {
		return nil, err
	}
	return lines, nil
}

func appendFormatSetLineRaw(line []byte, verb string, path []string, forceQuote, group []bool, annotation string, singleBracketFrom int) []byte {
	line = append(line, verb...)
	line = append(line, ' ')
	line = appendFormatSetKeysFrom(line, path, forceQuote, group, singleBracketFrom)
	if verb == "annotate" || annotation != "" {
		line = append(line, ' ')
		line = appendFormatSetAnnotation(line, annotation)
	}
	return line
}

func appendFormatSetKeysFrom(line []byte, keys []string, forceQuote, group []bool, singleBracketFrom int) []byte {
	first := true
	if len(group) != len(keys) {
		for i := range keys {
			line = appendFormatSetKeyToken(line, &first, keys, forceQuote, i)
		}
		return line
	}
	for i := 0; i < len(keys); {
		if !group[i] {
			line = appendFormatSetKeyToken(line, &first, keys, forceQuote, i)
			i++
			continue
		}
		run := 0
		for i+run < len(keys) && group[i+run] {
			run++
		}
		if run < 2 && (singleBracketFrom < 0 || i < singleBracketFrom) {
			line = appendFormatSetKeyToken(line, &first, keys, forceQuote, i)
			i++
			continue
		}
		line = appendFormatSetToken(line, &first, "[")
		for j := i; j < i+run; j++ {
			preserveQuote := singleBracketFrom >= 0 && j >= singleBracketFrom
			line = appendFormatSetGroupedKeyTokenMode(line, &first, keys, forceQuote, j, preserveQuote)
		}
		line = appendFormatSetToken(line, &first, "]")
		i += run
	}
	return line
}

func appendFormatSetGroupedKeyTokenMode(line []byte, first *bool, keys []string, forceQuote []bool, i int, preserveFinalQuote bool) []byte {
	if !preserveFinalQuote {
		return appendFormatSetGroupedKeyToken(line, first, keys, forceQuote, i)
	}
	if !*first {
		line = append(line, ' ')
	}
	*first = false
	if preserveAuthoredQuote(keys, forceQuote, i, authoredQuoteKeepFinal) {
		line = append(line, '"')
		line = appendFormatSetEscaped(line, keys[i])
		return append(line, '"')
	}
	return appendFormatSetQuotedKey(line, keys[i])
}
