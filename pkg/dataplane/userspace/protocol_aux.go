package userspace

type UserspaceMapPins struct {
	Ctrl        string `json:"ctrl,omitempty"`
	CtrlGen     string `json:"ctrl_gen,omitempty"`
	Bindings    string `json:"bindings,omitempty"`
	Heartbeat   string `json:"heartbeat,omitempty"`
	XSK         string `json:"xsk,omitempty"`
	LocalV4     string `json:"local_v4,omitempty"`
	LocalV6     string `json:"local_v6,omitempty"`
	Sessions    string `json:"sessions,omitempty"`
	ConntrackV4 string `json:"conntrack_v4,omitempty"`
	ConntrackV6 string `json:"conntrack_v6,omitempty"`
	Trace       string `json:"trace,omitempty"`
}

type UserspaceCapabilities struct {
	ForwardingSupported bool     `json:"forwarding_supported"`
	UnsupportedReasons  []string `json:"unsupported_reasons,omitempty"`
	// PolicyContentRejected lists Go-side policy-content diagnostics. Most
	// entries correspond to a reserved __unsupported__ sentinel and a whole-
	// snapshot integrity rejection by Rust. DNS-only rules instead carry the
	// dedicated __dns_unavailable__ marker: Rust quarantines that rule to deny
	// while accepting siblings, and this entry remains visible to operators.
	// Neither class sets ForwardingSupported=false. The diagnostic is Go-side
	// only; the Rust helper has no capability field and ignores it on decode.
	// omitempty keeps representable configs' wire shape and snapshot hash stable.
	PolicyContentRejected []string `json:"policy_content_rejected,omitempty"`
}

// SYNCookieKeyRingSnapshot is the #9173 SYN-cookie key ring; see
// ConfigSnapshot.SYNCookieKeyRing and buildSYNCookieKeys.
type SYNCookieKeyRingSnapshot struct {
	// PeriodSecs is the rotation period. It must be a whole number of 64-second
	// cookie epochs, or the helper fails the ring closed.
	PeriodSecs uint64                     `json:"period_secs"`
	Bases      []SYNCookieKeyBaseSnapshot `json:"bases"`
}

// SYNCookieKeyBaseSnapshot is one ring base: 64 hex characters for the 32-byte
// HMAC key every period's key derives from, and whether those keys are only
// accepted and never minted with (a #6630 additional-authentication-key base).
type SYNCookieKeyBaseSnapshot struct {
	Base       string `json:"base"`
	AcceptOnly bool   `json:"accept_only,omitempty"`
}

// FlowExportSnapshot captures flow monitoring/export configuration for the
// userspace dataplane.
type FlowExportSnapshot struct {
	CollectorAddress string `json:"collector_address"`
	CollectorPort    int    `json:"collector_port"`
	SamplingRate     int    `json:"sampling_rate"`
	ActiveTimeout    int    `json:"active_timeout,omitempty"`   // seconds, 0=default 60
	InactiveTimeout  int    `json:"inactive_timeout,omitempty"` // seconds, 0=default 15
}

// MirrorConfigSnapshot captures one ingress SPAN mapping for userspace-dp.
// It is snapshot/admission state only until the userspace runtime clone path is
// wired. Runtime delivery must use full-L2 cross-binding inject; the L3 TUN
// slow-path is not a valid mirror sink because it strips Ethernet framing.
type MirrorConfigSnapshot struct {
	IngressIfindex int    `json:"ingress_ifindex"`
	OutputIfindex  int    `json:"output_ifindex"`
	Rate           uint32 `json:"rate"`
	// IngressVLANID is the unit scope of the ingress (#15113): the
	// configured VLAN id of the named unit (0 for an untagged unit 0 or
	// a bare physical input). UnitScoped distinguishes the two: a
	// unit-scoped row matches only its own VID (or the native VID
	// resolved for VID 0), while a bare physical row matches every
	// unit on the bind port. Without the distinction, a unit-0 row
	// keyed by the shared base ifindex mirrored every tagged sibling.
	IngressVLANID int  `json:"ingress_vlan_id"`
	UnitScoped    bool `json:"unit_scoped"`
	// IngressUnit is the logical unit number of the named unit (#16063):
	// the VID cannot distinguish tunnel units that share one netdev
	// (wg0.0 / wg0.1 both carry VID 0 on ifindex wg0), so a unit-scoped
	// row also carries its unit number and the Rust resolver matches
	// only packets whose resolved logical ingress IS that unit.
	IngressUnit int `json:"ingress_unit"`
}

type InterfaceAddressSnapshot struct {
	Family  string `json:"family"`
	Address string `json:"address"`
	Scope   int    `json:"scope,omitempty"`
	// Primary marks the address the operator designated `primary` on
	// the owning unit (#15155). The builders sort addresses for a
	// deterministic wire, so without this marker the first-in-order
	// pick in pickInterfaceSnapshotV4/V6 (and Rust pick_interface_v4/v6)
	// used whichever address sorted first as a string, not the
	// designated one. Omitted when false: an unmarked snapshot decodes
	// exactly as before and every pick keeps the order-based rule.
	Primary bool `json:"primary,omitempty"`
}
