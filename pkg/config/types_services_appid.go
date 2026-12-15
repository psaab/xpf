package config

// AppIDConfig holds `services application-identification` L7 DPI runtime
// settings and operator-defined custom L7 application signatures (#19583).
//
// Presence of `services application-identification` sets
// `ServicesConfig.ApplicationIdentification = true` (preserving existing
// boolean presence semantics across every consumer) and populates `AppID`
// whenever DPI options or custom application definitions are configured.
type AppIDConfig struct {
	// MaxPackets bounds per-flow L7 inspection packets (default 12, range 1..64).
	MaxPackets int `json:",omitempty"`
	// MaxBytes bounds per-flow L7 inspected payload bytes (default 65536, range 256..262144).
	MaxBytes int `json:",omitempty"`
	// PendingAction controls packets arriving while a dynamic-application
	// policy flow is still within its inspection budget: "permit" (default,
	// fail-open) or "deny" (fail-closed).
	PendingAction string `json:",omitempty"`
	// ProtocolsFile is an optional path to an nDPI-compatible custom protocols
	// signature file loaded into the L7 DPI catalog (#19812).
	ProtocolsFile string `json:",omitempty"`
	// CustomApps holds operator-defined L7 signature overlays keyed by name.
	CustomApps map[string]*AppIDCustomApp `json:",omitempty"`
	// parseErrors records malformed leaf values captured during AST lowering
	// so validateServicesAppID can reject (strict) or warn (tolerant) cleanly.
	parseErrors []string
}

// AppIDCustomApp defines one operator custom L7 signature overlay under
// `services application-identification application <name>`.
type AppIDCustomApp struct {
	Name            string   `json:",omitempty"`
	Category        string   `json:",omitempty"`
	Protocol        string   `json:",omitempty"` // optional L4/L7 protocol hint: tcp, udp, tls, http, quic, dns, ...
	DestinationPort int      `json:",omitempty"` // optional destination port filter (0 = any)
	Hostnames       []string `json:",omitempty"` // HTTP Host / DNS QNAME exact or *.suffix patterns
	SNIs            []string `json:",omitempty"` // TLS / QUIC SNI exact or *.suffix patterns
	PayloadPrefix   string   `json:",omitempty"` // hex-encoded payload prefix match
}
