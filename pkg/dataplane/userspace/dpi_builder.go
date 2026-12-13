package userspace

import (
	"strings"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
)

// buildDPIConfigSnapshot lowers `services application-identification` into the
// wire DpiConfigSnapshot consumed by the per-worker Rust L7 DPI engine (#19583).
// Returns nil when AppID is disabled so disabled configs omit `dpi_config` from
// JSON and keep the Rust fast path on a single predicted-not-taken branch.
func buildDPIConfigSnapshot(cfg *config.Config) *DpiConfigSnapshot {
	if cfg == nil || !cfg.Services.ApplicationIdentification {
		return nil
	}
	snap := &DpiConfigSnapshot{
		Enabled:       true,
		MaxPackets:    appid.DefaultDPIMaxPackets,
		MaxBytes:      appid.DefaultDPIMaxBytes,
		PendingAction: "permit",
	}
	if cfg.Services.AppID != nil {
		if cfg.Services.AppID.MaxPackets > 0 {
			mp := cfg.Services.AppID.MaxPackets
			if mp > 64 {
				mp = 64
			}
			snap.MaxPackets = uint8(mp)
		}
		if cfg.Services.AppID.MaxBytes > 0 {
			snap.MaxBytes = uint32(cfg.Services.AppID.MaxBytes)
		}
		if cfg.Services.AppID.PendingAction != "" {
			snap.PendingAction = cfg.Services.AppID.PendingAction
		}
	}

	snap.BuiltinBindings = make([]DpiProtocolBindingSnapshot, 0, len(appid.BuiltinL7Protocols))
	for _, p := range appid.BuiltinL7Protocols {
		snap.BuiltinBindings = append(snap.BuiltinBindings, DpiProtocolBindingSnapshot{
			Protocol: p.Key,
			AppID:    p.AppID,
			Name:     p.Name,
			Category: p.Category,
		})
	}

	customs := appid.CustomL7Assignments(cfg)
	if len(customs) > 0 {
		snap.CustomSignatures = make([]DpiCustomSignatureSnapshot, 0, len(customs))
		for _, c := range customs {
			if c.App == nil {
				continue
			}
			sig := DpiCustomSignatureSnapshot{
				AppID:            c.AppID,
				Name:             c.Name,
				Category:         c.App.Category,
				Hostnames:        append([]string(nil), c.App.Hostnames...),
				SNIPatterns:      append([]string(nil), c.App.SNIs...),
				PayloadPrefixHex: c.App.PayloadPrefix,
			}
			switch strings.ToLower(strings.TrimSpace(c.App.Protocol)) {
			case "":
			case "tcp":
				sig.IPProto = 6
			case "udp":
				sig.IPProto = 17
			default:
				sig.BaseProtocol = strings.ToLower(strings.TrimSpace(c.App.Protocol))
			}
			if c.App.DestinationPort > 0 && c.App.DestinationPort <= 65535 {
				sig.DstPortLow = uint16(c.App.DestinationPort)
				sig.DstPortHigh = uint16(c.App.DestinationPort)
			}
			snap.CustomSignatures = append(snap.CustomSignatures, sig)
		}
	}
	return snap
}

// ToAppIDStats converts the wire DpiStatusSnapshot reported by the Rust helper
// into the shared pkg/appid.DPIStats structure consumed by CLI and gRPC renderers.
func (s *DpiStatusSnapshot) ToAppIDStats() *appid.DPIStats {
	if s == nil {
		return nil
	}
	out := &appid.DPIStats{
		Enabled:                 s.Enabled,
		Backend:                 s.Backend,
		PacketsInspected:        s.PacketsInspected,
		BytesInspected:          s.BytesInspected,
		FlowsClassified:         s.FlowsClassified,
		FlowsBudgetExhausted:    s.FlowsBudgetExhausted,
		FlowsBypassedFinalized:  s.FlowsBypassedFinalized,
		FlowsSeededFromHASync:   s.FlowsSeededFromHASync,
		CustomSignatureHits:     s.CustomSignatureHits,
		LateBindingPermits:      s.LateBindingPermits,
		LateBindingDenies:       s.LateBindingDenies,
		LateBindingRejects:      s.LateBindingRejects,
		LateBindingCoSOverrides: s.LateBindingCoSOverrides,
		LateBindingPBROverrides: s.LateBindingPBROverrides,
	}
	if len(s.ProtocolFlows) > 0 {
		out.ProtocolCounts = make(map[string]uint64, len(s.ProtocolFlows))
		for k, v := range s.ProtocolFlows {
			out.ProtocolCounts[k] = v
		}
	}
	return out
}
