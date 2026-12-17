package config

import (
	"encoding/json"
	"sync/atomic"
)

// orderedPolicyJSONProbes counts per-entry identity lookup steps during
// ordered security-policy JSON projection so tests can verify O(1) lookup
// scaling per policy (#20891).
var orderedPolicyJSONProbes atomic.Int64

// orderedPolicyListJSON preserves source-order policy arrays while indexing
// policy names in O(1) during construction and repeated-context merges
// (#20605, #20891). Temporary index maps are discarded by
// unwrapOrderedPoliciesJSON before JSON marshaling.
type orderedPolicyListJSON struct {
	entries []interface{}
	index   map[string]int
}

func newOrderedPolicyListJSON() *orderedPolicyListJSON {
	return &orderedPolicyListJSON{
		index: make(map[string]int),
	}
}

func (l *orderedPolicyListJSON) appendEntry(name string, children interface{}) {
	orderedPolicyJSONProbes.Add(1)
	if idx, ok := l.index[name]; ok {
		existingEntry := l.entries[idx].(map[string]interface{})
		existingChildren := existingEntry[name]
		existingObj, existingIsObj := existingChildren.(map[string]interface{})
		incomingObj, incomingIsObj := children.(map[string]interface{})
		if existingIsObj && incomingIsObj {
			mergeJSONObjects(existingObj, incomingObj)
		} else {
			existingEntry[name] = children
		}
		return
	}
	l.index[name] = len(l.entries)
	l.entries = append(l.entries, map[string]interface{}{name: children})
}

func (l *orderedPolicyListJSON) appendRaw(incoming interface{}) {
	incomingEntry, ok := incoming.(map[string]interface{})
	if !ok || len(incomingEntry) != 1 {
		l.entries = append(l.entries, incoming)
		return
	}
	for name, children := range incomingEntry {
		l.appendEntry(name, children)
	}
}

func (l *orderedPolicyListJSON) appendValue(v interface{}) {
	switch x := v.(type) {
	case *orderedPolicyListJSON:
		l.merge(x)
	case []interface{}:
		for _, elem := range x {
			l.appendValue(elem)
		}
	default:
		l.appendRaw(x)
	}
}

func (l *orderedPolicyListJSON) merge(other *orderedPolicyListJSON) {
	if other == nil {
		return
	}
	for _, entry := range other.entries {
		l.appendRaw(entry)
	}
}

func (l *orderedPolicyListJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(l.entries)
}

func getOrCreateOrderedPolicyListJSON(result map[string]interface{}, key string) *orderedPolicyListJSON {
	if existing, ok := result[key]; ok {
		if list, ok := existing.(*orderedPolicyListJSON); ok {
			return list
		}
		list := newOrderedPolicyListJSON()
		list.appendValue(existing)
		result[key] = list
		return list
	}
	list := newOrderedPolicyListJSON()
	result[key] = list
	return list
}

// unwrapOrderedPoliciesJSON replaces every temporary *orderedPolicyListJSON
// builder in obj with its plain []interface{} slice so temporary name-to-index
// maps are released before marshaling (#20891).
func unwrapOrderedPoliciesJSON(v interface{}) interface{} {
	switch x := v.(type) {
	case *orderedPolicyListJSON:
		out := make([]interface{}, len(x.entries))
		for i, elem := range x.entries {
			out[i] = unwrapOrderedPoliciesJSON(elem)
		}
		return out
	case map[string]interface{}:
		for k, val := range x {
			x[k] = unwrapOrderedPoliciesJSON(val)
		}
		return x
	case []interface{}:
		for i, val := range x {
			x[i] = unwrapOrderedPoliciesJSON(val)
		}
		return x
	default:
		return v
	}
}
