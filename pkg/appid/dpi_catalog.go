package appid

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
)

// Built-in L7 DPI protocol definitions (#19583).
//
// The AppIDs (`60001..60023`) match `L7Proto::default_app_id()` in
// `userspace-dp/src/dpi/mod.rs` and live inside the L4-disjoint reserved range
// `[config.DPIReservedAppIDMin..config.DPIReservedAppIDMax]` (`60000..60489`).
// Custom L7 signatures defined under `services application-identification
// application <name>` receive hash-stable FNV-1a IDs in
// `[DPICustomAppIDBase..DPICustomAppIDMax]` (`60064..60489`) so adding a new
// custom app never shifts existing custom app IDs.

const (
	// DPIBuiltinAppIDBase is the base ID for built-in L7 DPI protocols.
	DPIBuiltinAppIDBase config.AssignedAppID = config.DPIReservedAppIDMin
	// DPICustomAppIDBase is the lowest ID for operator custom L7 DPI signatures.
	DPICustomAppIDBase config.AssignedAppID = config.DPICustomAppIDBase
	// DPICustomAppIDMax is the highest ID for operator custom L7 DPI signatures.
	DPICustomAppIDMax config.AssignedAppID = config.DPIReservedAppIDMax
	// MaxDPICustomApps is the exact capacity of the custom L7 AppID range.
	MaxDPICustomApps = config.MaxDPICustomApps
	// DefaultDPIMaxPackets is the default per-flow DPI inspection packet budget.
	DefaultDPIMaxPackets = 12
	// DefaultDPIMaxBytes is the default per-flow DPI inspection byte budget.
	DefaultDPIMaxBytes = 65536
	// DefaultDPICustomCategory is the runtime default category assigned by
	// userspace-dp/src/dpi/catalog.rs when a custom signature omits `category` (#19637).
	DefaultDPICustomCategory = "custom"
)

// BuiltinL7Protocol describes one built-in pure-Rust L7 DPI protocol signature.
type BuiltinL7Protocol struct {
	Key      string
	Name     string
	Category string
	AppID    config.AssignedAppID
	Aliases  []string
}

// BuiltinL7Protocols lists all built-in L7 protocols classified by the
// pure-Rust zero-alloc DPI engine in `userspace-dp/src/dpi/`.
var BuiltinL7Protocols = []BuiltinL7Protocol{
	{Key: "tls", Name: "junos:TLS", Category: "encrypted", AppID: 60001, Aliases: []string{"ssl", "https"}},
	{Key: "http", Name: "junos:HTTP", Category: "web", AppID: 60002},
	{Key: "http2", Name: "junos:HTTP2", Category: "web", AppID: 60003, Aliases: []string{"h2"}},
	{Key: "quic", Name: "junos:QUIC", Category: "web", AppID: 60004, Aliases: []string{"http3"}},
	{Key: "dns", Name: "junos:DNS", Category: "infrastructure", AppID: 60005},
	{Key: "ssh", Name: "junos:SSH", Category: "remote-access", AppID: 60006},
	{Key: "wireguard", Name: "junos:WIREGUARD", Category: "vpn", AppID: 60007, Aliases: []string{"wg"}},
	{Key: "ntp", Name: "junos:NTP", Category: "infrastructure", AppID: 60008},
	{Key: "bgp", Name: "junos:BGP", Category: "routing", AppID: 60009},
	{Key: "smtp", Name: "junos:SMTP", Category: "mail", AppID: 60010},
	{Key: "redis", Name: "junos:REDIS", Category: "database", AppID: 60011},
	{Key: "postgres", Name: "junos:POSTGRES", Category: "database", AppID: 60012, Aliases: []string{"postgresql"}},
	{Key: "mysql", Name: "junos:MYSQL", Category: "database", AppID: 60013},
	{Key: "mqtt", Name: "junos:MQTT", Category: "iot", AppID: 60014},
	{Key: "kafka", Name: "junos:KAFKA", Category: "messaging", AppID: 60015},
	{Key: "smb", Name: "junos:SMB", Category: "file-sharing", AppID: 60016, Aliases: []string{"smb2", "cifs"}},
	{Key: "ldap", Name: "junos:LDAP", Category: "directory", AppID: 60017},
	{Key: "sip", Name: "junos:SIP", Category: "voip", AppID: 60018},
	{Key: "rtmp", Name: "junos:RTMP", Category: "media", AppID: 60019},
	{Key: "stun", Name: "junos:STUN", Category: "voip", AppID: 60020},
	{Key: "snmp", Name: "junos:SNMP", Category: "infrastructure", AppID: 60021},
	{Key: "grpc", Name: "junos:GRPC", Category: "web", AppID: 60022},
	{Key: "doh", Name: "junos:DOH", Category: "infrastructure", AppID: 60023},
}

var (
	builtinL7ByID    = make(map[config.AssignedAppID]BuiltinL7Protocol, len(BuiltinL7Protocols))
	builtinL7ByName  = make(map[string]BuiltinL7Protocol, len(BuiltinL7Protocols)*2)
	builtinL7ByAlias = make(map[string]BuiltinL7Protocol, len(BuiltinL7Protocols)*2)
)

func init() {
	for _, p := range BuiltinL7Protocols {
		builtinL7ByID[p.AppID] = p
		builtinL7ByName[strings.ToLower(p.Name)] = p
		keyLower := strings.ToLower(p.Key)
		builtinL7ByName[keyLower] = p
		builtinL7ByAlias[keyLower] = p
		for _, alias := range p.Aliases {
			builtinL7ByAlias[strings.ToLower(alias)] = p
		}
	}
}

// LookupBuiltinL7Protocol resolves a short key, canonical "junos:*"/"junos-*"
// name, or accepted alias (e.g. "https", "h2", "http3", "wg", "postgresql",
// "smb2", "cifs") to its BuiltinL7Protocol entry, mirroring
// userspace-dp/src/dpi/mod.rs L7Proto::from_name (#20111).
func LookupBuiltinL7Protocol(name string) (BuiltinL7Protocol, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return BuiltinL7Protocol{}, false
	}
	if rest, ok := strings.CutPrefix(lower, "junos:"); ok {
		lower = rest
	} else if rest, ok := strings.CutPrefix(lower, "junos-"); ok {
		lower = rest
	}
	p, ok := builtinL7ByAlias[lower]
	return p, ok
}

// CustomAppAssignment binds a custom L7 application name to its deterministic AppID.
type CustomAppAssignment struct {
	Name  string
	AppID config.AssignedAppID
	App   *config.AppIDCustomApp
}

// CustomL7Assignments returns operator custom L7 applications sorted by name
// with pure name-derived FNV-1a IDs in [DPICustomAppIDBase..DPICustomAppIDMax]
// (#19583, #19630). Strict compile rejects candidate ID collisions so adding a
// custom app can never shift an existing live ID; on tolerant loads, a later-
// sorting colliding entry is quarantined instead of probing onto another app's
// slot, preserving HA parity without node-local history.
func CustomL7Assignments(cfg *config.Config) []CustomAppAssignment {
	if cfg == nil || cfg.Services.AppID == nil || len(cfg.Services.AppID.CustomApps) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.Services.AppID.CustomApps))
	for name := range cfg.Services.AppID.CustomApps {
		names = append(names, name)
	}
	sort.Strings(names)
	taken := make(map[config.AssignedAppID]bool, len(names))
	seenNorm := make(map[string]bool, len(names))
	out := make([]CustomAppAssignment, 0, len(names))
	for _, name := range names {
		if len(out) >= MaxDPICustomApps {
			break
		}
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" || seenNorm[lower] {
			continue
		}
		id := config.CustomL7CandidateID(name)
		if taken[id] {
			continue
		}
		seenNorm[lower] = true
		taken[id] = true
		out = append(out, CustomAppAssignment{
			Name:  name,
			AppID: id,
			App:   cfg.Services.AppID.CustomApps[name],
		})
	}
	return out
}

// loadProtocolsFileFn is a test seam for counting protocols-file loads (#20872).
var loadProtocolsFileFn = LoadProtocolsFile

// protocolsFileRulesForConfig returns validated protocols-file rules when configured.
func protocolsFileRulesForConfig(cfg *config.Config) []ProtocolsFileRule {
	if cfg == nil || cfg.Services.AppID == nil || cfg.Services.AppID.ProtocolsFile == "" {
		return nil
	}
	rules, err := loadProtocolsFileFn(cfg.Services.AppID.ProtocolsFile)
	if err != nil {
		return nil
	}
	return rules
}

// ConfiguredCustomSignatureCount returns the number of configured custom L7 DPI
// signatures across both inline `custom-application` entries and valid
// `protocols-file` signature atoms, capped at MaxDPICustomApps and applying the
// same collision/validity rules as dataplane lowering (#20805).
func ConfiguredCustomSignatureCount(cfg *config.Config) int {
	if cfg == nil || cfg.Services.AppID == nil {
		return 0
	}
	customs := CustomL7Assignments(cfg)
	idOwner := make(map[config.AssignedAppID]string, len(customs))
	count := 0
	for _, c := range customs {
		if c.App == nil {
			continue
		}
		if len(c.App.Hostnames) > 0 && !hasValidHostPattern(c.App.Hostnames) {
			continue
		}
		if len(c.App.SNIs) > 0 && !hasValidHostPattern(c.App.SNIs) {
			continue
		}
		idOwner[c.AppID] = strings.ToLower(strings.TrimSpace(c.Name))
		count++
	}
	for _, r := range protocolsFileRulesForConfig(cfg) {
		if count >= MaxDPICustomApps {
			break
		}
		if r.DstIPPrefix != "" {
			continue
		}
		normName := strings.ToLower(strings.TrimSpace(r.AppName))
		if owner, exists := idOwner[r.AppID]; exists && owner != normName {
			continue
		}
		if r.IPProto == 0 && r.DstPortLow == 0 && len(r.Hostnames) == 0 &&
			len(r.SNIPatterns) == 0 && r.PayloadPrefixHex == "" {
			continue
		}
		idOwner[r.AppID] = normName
		count++
	}
	return count
}

func hasValidHostPattern(patterns []string) bool {
	for _, pat := range patterns {
		if ValidateHostPattern(pat) == nil {
			return true
		}
	}
	return false
}

// DPIAppNameTable is an immutable, apply-time-built lookup table mapping
// dataplane-stamped L7 DPI AppIDs (built-in, custom, and protocols-file) to
// display application names (#20130). EventReader flow-export callbacks read
// from this table in O(1) without touching the filesystem or re-parsing
// protocols-file under flowStateMu.
type DPIAppNameTable struct {
	names map[config.AssignedAppID]string
}

// NewDPIAppNameTable builds an immutable DPI AppID -> name lookup table from
// cfg, preserving ResolveDPIAppName precedence (built-in > custom >
// protocols-file).
func NewDPIAppNameTable(cfg *config.Config) *DPIAppNameTable {
	names := make(map[config.AssignedAppID]string, len(builtinL7ByID))
	for _, r := range protocolsFileRulesForConfig(cfg) {
		if r.AppID != 0 && r.AppName != "" {
			if _, exists := names[r.AppID]; !exists {
				names[r.AppID] = r.AppName
			}
		}
	}
	for _, c := range CustomL7Assignments(cfg) {
		if c.AppID != 0 && c.Name != "" {
			names[c.AppID] = c.Name
		}
	}
	for id, p := range builtinL7ByID {
		names[id] = p.Name
	}
	return &DPIAppNameTable{names: names}
}

// Lookup resolves appID from the precomputed table with zero filesystem I/O
// or allocations. A nil receiver falls back to built-in L7 DPI protocol names.
func (t *DPIAppNameTable) Lookup(appID config.AssignedAppID) string {
	if appID == 0 {
		return ""
	}
	if t != nil {
		return t.names[appID]
	}
	if p, ok := builtinL7ByID[appID]; ok {
		return p.Name
	}
	return ""
}

// ResolveDPIAppName resolves a dataplane-stamped L7 DPI app_id (either a
// built-in L7 protocol ID or a configured custom L7 signature ID) back to its
// display application name. Returns "" if appID is not a DPI L7 ID.
func ResolveDPIAppName(cfg *config.Config, appID config.AssignedAppID) string {
	if appID == 0 {
		return ""
	}
	if p, ok := builtinL7ByID[appID]; ok {
		return p.Name
	}
	for _, c := range CustomL7Assignments(cfg) {
		if c.AppID == appID {
			return c.Name
		}
	}
	for _, r := range protocolsFileRulesForConfig(cfg) {
		if r.AppID == appID {
			return r.AppName
		}
	}
	return ""
}

// ResolveAppIDByName resolves a configured application name (built-in L7 DPI
// protocol key/name, custom L7 DPI application name, or static L4 application
// name from BuildCatalog) to its stable AssignedAppID (#19645). Returns
// (0, false) if the name is unknown so callers can fail closed rather than
// emitting an empty application predicate.
func ResolveAppIDByName(cfg *config.Config, name string) (config.AssignedAppID, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return 0, false
	}
	if p, ok := builtinL7ByName[lower]; ok {
		return p.AppID, true
	}
	for _, c := range CustomL7Assignments(cfg) {
		if strings.ToLower(strings.TrimSpace(c.Name)) == lower {
			return c.AppID, true
		}
	}
	for _, r := range protocolsFileRulesForConfig(cfg) {
		if strings.ToLower(strings.TrimSpace(r.AppName)) == lower {
			return r.AppID, true
		}
	}
	if cfg != nil {
		if cat, err := BuildCatalog(cfg); err == nil {
			var matched config.AssignedAppID
			for id, appName := range cat.AppNames {
				if strings.ToLower(strings.TrimSpace(appName)) == lower {
					if matched == 0 || id < matched {
						matched = id
					}
				}
			}
			if matched != 0 {
				return matched, true
			}
		}
	}
	return 0, false
}

// CategoryForApp returns the L7 application category for a resolved app name
// or app_id (e.g. "web", "encrypted", "database", explicit custom category, or
// DefaultDPICustomCategory "custom" for recognized uncategorized custom apps) (#19637).
// Unknown IDs and non-L7 applications return "".
func CategoryForApp(cfg *config.Config, appName string, appID config.AssignedAppID) string {
	if p, ok := builtinL7ByID[appID]; ok {
		return p.Category
	}
	trimmedName := strings.TrimSpace(appName)
	if appID == 0 {
		if p, ok := builtinL7ByName[strings.ToLower(trimmedName)]; ok {
			return p.Category
		}
	}
	if cfg == nil || cfg.Services.AppID == nil {
		return ""
	}
	if appID != 0 {
		// Short-circuit O(1) for non-custom L4 AppIDs outside
		// [DPICustomAppIDBase..DPICustomAppIDMax] so L4 sessions never scan
		// CustomL7Assignments or fall through to name matching (#19637).
		if appID < DPICustomAppIDBase || appID > DPICustomAppIDMax {
			return ""
		}
		for _, c := range CustomL7Assignments(cfg) {
			if c.AppID == appID && c.App != nil {
				if cat := strings.TrimSpace(c.App.Category); cat != "" {
					return cat
				}
				return DefaultDPICustomCategory
			}
		}
		for _, r := range protocolsFileRulesForConfig(cfg) {
			if r.AppID == appID {
				if cat := strings.TrimSpace(r.Category); cat != "" {
					return cat
				}
				return DefaultDPICustomCategory
			}
		}
		return ""
	}
	if trimmedName != "" {
		for _, c := range CustomL7Assignments(cfg) {
			if c.App != nil && strings.EqualFold(strings.TrimSpace(c.Name), trimmedName) {
				if cat := strings.TrimSpace(c.App.Category); cat != "" {
					return cat
				}
				return DefaultDPICustomCategory
			}
		}
		for _, r := range protocolsFileRulesForConfig(cfg) {
			if strings.EqualFold(strings.TrimSpace(r.AppName), trimmedName) {
				if cat := strings.TrimSpace(r.Category); cat != "" {
					return cat
				}
				return DefaultDPICustomCategory
			}
		}
	}
	return ""
}

// DPIStats carries live aggregated L7 DPI telemetry from the userspace
// dataplane for `show services application-identification statistics` and
// Prometheus export.
type DPIStats struct {
	Enabled                 bool
	Backend                 string
	MaxPackets              uint8
	MaxBytes                uint32
	PendingAction           string
	CustomSignatures        uint32
	HasCustomSignatures     bool
	PacketsInspected        uint64
	BytesInspected          uint64
	FlowsClassified         uint64
	FlowsBudgetExhausted    uint64
	FlowsBypassedFinalized  uint64
	FlowsSeededFromHASync   uint64
	CustomSignatureHits     uint64
	LateBindingPermits      uint64
	LateBindingDenies       uint64
	LateBindingRejects      uint64
	LateBindingCoSOverrides uint64
	LateBindingPBROverrides uint64
	ProtocolCounts          map[string]uint64
}

// RenderStatistics writes `show services application-identification statistics`
// output to buf. Shared by local CLI (`pkg/cli`) and gRPC (`pkg/grpcapi`).
func RenderStatistics(buf *strings.Builder, cfg *config.Config, stats *DPIStats) {
	enabled := cfg != nil && cfg.Services.ApplicationIdentification
	if stats != nil && stats.Enabled {
		enabled = true
	}
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}

	maxPkts := DefaultDPIMaxPackets
	maxBytes := DefaultDPIMaxBytes
	pendingAction := "permit"
	customCount := ConfiguredCustomSignatureCount(cfg)
	if cfg != nil && cfg.Services.AppID != nil {
		if cfg.Services.AppID.MaxPackets > 0 {
			maxPkts = cfg.Services.AppID.MaxPackets
		}
		if cfg.Services.AppID.MaxBytes > 0 {
			maxBytes = cfg.Services.AppID.MaxBytes
		}
		if cfg.Services.AppID.PendingAction != "" {
			pendingAction = cfg.Services.AppID.PendingAction
		}
	}
	backend := "pure-rust-zero-alloc"
	if stats != nil {
		if stats.Backend != "" {
			backend = stats.Backend
		}
		if stats.MaxPackets > 0 {
			maxPkts = int(stats.MaxPackets)
		}
		if stats.MaxBytes > 0 {
			maxBytes = int(stats.MaxBytes)
		}
		if stats.PendingAction != "" {
			pendingAction = stats.PendingAction
		}
	}

	buf.WriteString("Application identification (AppID) L7 DPI statistics:\n")
	fmt.Fprintf(buf, "  DPI enabled:                 %s\n", yesNo(enabled))
	fmt.Fprintf(buf, "  Engine backend:              %s\n", termsafe.SanitizeForDisplay(backend))
	fmt.Fprintf(buf, "  Inspection budget:           %d packets / %d bytes per flow\n", maxPkts, maxBytes)
	fmt.Fprintf(buf, "  Pending policy action:       %s\n", termsafe.SanitizeForDisplay(pendingAction))
	fmt.Fprintf(buf, "  Built-in L7 protocols:       %d\n", len(BuiltinL7Protocols))
	fmt.Fprintf(buf, "  Custom L7 signatures:        %d configured\n", customCount)
	buf.WriteString("\n")

	if stats == nil {
		buf.WriteString("Runtime counters:\n")
		buf.WriteString("  (dataplane telemetry unavailable)\n")
		return
	}

	buf.WriteString("Runtime counters:\n")
	if stats.HasCustomSignatures || stats.CustomSignatures > 0 {
		fmt.Fprintf(buf, "  Custom signatures loaded:    %d\n", stats.CustomSignatures)
	} else {
		buf.WriteString("  Custom signatures loaded:    unavailable\n")
	}
	fmt.Fprintf(buf, "  Packets inspected:           %d\n", stats.PacketsInspected)
	fmt.Fprintf(buf, "  Bytes inspected:             %d\n", stats.BytesInspected)
	fmt.Fprintf(buf, "  Flows classified:            %d\n", stats.FlowsClassified)
	fmt.Fprintf(buf, "  Flows budget exhausted:      %d\n", stats.FlowsBudgetExhausted)
	fmt.Fprintf(buf, "  Flows bypassed (finalized):  %d\n", stats.FlowsBypassedFinalized)
	fmt.Fprintf(buf, "  Flows seeded from HA sync:   %d\n", stats.FlowsSeededFromHASync)
	fmt.Fprintf(buf, "  Custom signature hits:       %d\n", stats.CustomSignatureHits)
	buf.WriteString("\n")
	buf.WriteString("Late-binding policy / steering counters:\n")
	fmt.Fprintf(buf, "  Permits:                     %d\n", stats.LateBindingPermits)
	fmt.Fprintf(buf, "  Denies:                      %d\n", stats.LateBindingDenies)
	fmt.Fprintf(buf, "  Rejects:                     %d\n", stats.LateBindingRejects)
	fmt.Fprintf(buf, "  CoS forwarding-class steers: %d\n", stats.LateBindingCoSOverrides)
	fmt.Fprintf(buf, "  PBR routing-instance steers: %d\n", stats.LateBindingPBROverrides)

	if len(stats.ProtocolCounts) > 0 {
		buf.WriteString("\nClassified flows by L7 protocol:\n")
		keys := make([]string, 0, len(stats.ProtocolCounts))
		for k, v := range stats.ProtocolCounts {
			if v > 0 {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			buf.WriteString("  (none)\n")
		} else {
			for _, k := range keys {
				fmt.Fprintf(buf, "  %-28s %d\n", termsafe.SanitizeForDisplay(k), stats.ProtocolCounts[k])
			}
		}
	}
}
