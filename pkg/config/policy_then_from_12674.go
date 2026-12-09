package config

import "slices"

// policyStatementThenFromSplit12674 locates a `from` clause following the
// policy-level default `then` action. That path has no term container, so the
// SetPath schema walk otherwise nests `from` under the preceding action and the
// compiler never observes it. Shares scanPolicyThenFromSplit12516 (#19331) so
// statement-level `then` modifiers (including a community literally named
// `from`) are scanned identically to term-level `then`.
func policyStatementThenFromSplit12674(path []string, quoted, grouped []bool) (thenAt, fromAt int, err error) {
	if !slices.Contains(path, "from") {
		return -1, -1, nil
	}
	thenSchema := policyStatementThenSchema8939()
	schema := setSchema
	thenAt = -1
	for i := 0; i < len(path); {
		child := schemaChildFor(schema, path[i])
		if child == nil {
			return -1, -1, nil
		}
		if child == thenSchema {
			thenAt = i
			break
		}
		i = widenKeyCountToGroupEnd(grouped, i, i+1+child.args)
		schema = child
	}
	if thenAt < 0 {
		return -1, -1, nil
	}
	fromAt, err = scanPolicyThenFromSplit12516(path, quoted, grouped, thenAt)
	return thenAt, fromAt, err
}

// setPolicyStatementThenFrom12674 replays a policy-level then-first line as a
// `from` clause on the policy-statement followed by its default action.
func (t *ConfigTree) setPolicyStatementThenFrom12674(path []string, quoted, grouped []bool, thenAt, fromAt int, closed ...bool) error {
	fromPath := append(append([]string(nil), path[:thenAt]...), path[fromAt:]...)
	var fromQuoted, fromGrouped []bool
	if quoted != nil {
		fromQuoted = append(append([]bool(nil), quoted[:thenAt]...), quoted[fromAt:]...)
	}
	if grouped != nil {
		fromGrouped = append(append([]bool(nil), grouped[:thenAt]...), grouped[fromAt:]...)
	}
	if err := t.SetPathQuotedGrouped(fromPath, fromQuoted, fromGrouped, closed...); err != nil {
		return err
	}
	return t.SetPathQuotedGrouped(path[:fromAt], headSpan12516(quoted, fromAt), headSpan12516(grouped, fromAt), closed...)
}
