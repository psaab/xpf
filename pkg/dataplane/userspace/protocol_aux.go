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
