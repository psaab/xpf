package config

// #16160 (schema R1), #20327: the live-value completion switch and the
// hint-roots table live here as one canonical implementation shared by both
// ProvideValues (unrestricted) and ProvideValuesAuthorized (filtered by login
// class regexes). Consolidating both onto provideValuesWithFilter ensures
// group unwrapping, nil-slot guards (#3493/#3476/#5068/#5886), and predefined
// catalogue shadowing can never drift between restricted and unrestricted
// callers. Snapshot acquisition (which config completes, and whether the
// predefined catalogue is suppressed) stays at the callers — completionConfig()
// is per-frontend store/candidate logic, so callers pass cfg and
// catalogueSuppressed in. No schema, wire, or authz-semantics change: a hint
// absent from HintRoots still fails closed in ProvideValuesAuthorized and each
// frontend's providerHintAllowed.

// HintRoots maps a ValueHint to the config subtree(s) its live values
// are read from, in the space-joined spelling *-configuration regexes
// match (#14708). It is config-path data, not an authz decision: each
// frontend's authz wrapper consults it and still applies its own
// cursor-path and class checks. A hint absent from the map draws only on
// the cursor path itself (or on no configured data), so the cursor check
// suffices for it; unknown hints fail closed in providerHintAllowed.
var HintRoots = map[ValueHint][]string{
	ValueHintZoneName:      {"security zones"},
	ValueHintAddressName:   {"security address-book"},
	ValueHintAppName:       {"applications"},
	ValueHintAppSetName:    {"applications"},
	ValueHintPoolName:      {"security nat"},
	ValueHintInterfaceName: {"interfaces"},
	ValueHintScreenProfile: {"security screen"},
	ValueHintStreamName:    {"security log"},
	ValueHintPolicyAddress: {"security address-book"},
	ValueHintPolicyApp:     {"applications"},
	ValueHintPolicyName:    {"security policies"},
	ValueHintUnitNumber:    {"interfaces"},
}

// ProvideValues returns the live completion values for hint drawn from
// cfg without authorization filtering. It delegates directly to
// provideValuesWithFilter so unrestricted and allow-all restricted
// completion produce identical candidates, share `groups <name>` unwrapping,
// guard every tolerant-path nil slot (#3494), and suppress predefined names
// shadowed by configured applications/sets (#20327).
func ProvideValues(cfg *Config, hint ValueHint, path []string, catalogueSuppressed bool) []SchemaCompletion {
	return provideValuesWithFilter(cfg, hint, path, catalogueSuppressed, nil, nil)
}
