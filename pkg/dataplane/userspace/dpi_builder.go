package userspace

import (
	"log/slog"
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
			validHosts := filterValidDPIHostPatterns(c.Name, "hostname", c.App.Hostnames)
			validSNIs := filterValidDPIHostPatterns(c.Name, "sni", c.App.SNIs)
			if (len(c.App.Hostnames) > 0 && len(validHosts) == 0) ||
				(len(c.App.SNIs) > 0 && len(validSNIs) == 0) {
				slog.Warn("dpi: skipping custom application with no valid hostname/sni patterns",
					"app", c.Name,
				)
				continue
			}
			sig := DpiCustomSignatureSnapshot{
				AppID:            c.AppID,
				Name:             c.Name,
				Category:         c.App.Category,
				Hostnames:        validHosts,
				SNIPatterns:      validSNIs,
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

	// #19812: lower optional nDPI-compatible `protocols-file` rules into
	// `CustomSignatures` (additive, zero wire schema / ProtocolVersion change).
	if cfg.Services.AppID != nil && cfg.Services.AppID.ProtocolsFile != "" {
		pfRules, err := appid.LoadProtocolsFile(cfg.Services.AppID.ProtocolsFile)
		if err != nil {
			slog.Warn("dpi: failed to load protocols-file",
				"path", cfg.Services.AppID.ProtocolsFile,
				"err", err,
			)
		} else {
			// Map each custom AppID to its normalized owner name so multiple
			// signature atoms for the SAME app are preserved while different-name
			// hash collisions remain quarantined.
			idOwner := make(map[config.AssignedAppID]string, len(snap.CustomSignatures)+len(pfRules))
			for _, s := range snap.CustomSignatures {
				idOwner[s.AppID] = strings.ToLower(strings.TrimSpace(s.Name))
			}
			for _, r := range pfRules {
				if len(snap.CustomSignatures) >= appid.MaxDPICustomApps {
					break
				}
				// Fail closed on ANY rule carrying DstIPPrefix: wire
				// DpiCustomSignatureSnapshot has no dst_ip_prefix field, so
				// emitting `ip:<cidr>:<port>` without its IP constraint would
				// silently broaden it into a wildcard port match (security bypass).
				if r.DstIPPrefix != "" {
					slog.Warn("dpi: skipping protocols-file ip/cidr rule unsupported on wire snapshot",
						"app", r.AppName,
						"dst_ip_prefix", r.DstIPPrefix,
					)
					continue
				}
				normName := strings.ToLower(strings.TrimSpace(r.AppName))
				if owner, exists := idOwner[r.AppID]; exists && owner != normName {
					slog.Warn("dpi: skipping protocols-file rule colliding on custom AppID",
						"app", r.AppName,
						"existing_owner", owner,
						"app_id", r.AppID,
					)
					continue
				}
				// Skip unconstrained rules.
				if r.IPProto == 0 && r.DstPortLow == 0 && len(r.Hostnames) == 0 &&
					len(r.SNIPatterns) == 0 && r.PayloadPrefixHex == "" {
					continue
				}
				idOwner[r.AppID] = normName
				snap.CustomSignatures = append(snap.CustomSignatures, DpiCustomSignatureSnapshot{
					AppID:            r.AppID,
					Name:             r.AppName,
					Category:         r.Category,
					IPProto:          r.IPProto,
					DstPortLow:       r.DstPortLow,
					DstPortHigh:      r.DstPortHigh,
					Hostnames:        append([]string(nil), r.Hostnames...),
					SNIPatterns:      append([]string(nil), r.SNIPatterns...),
					PayloadPrefixHex: r.PayloadPrefixHex,
				})
			}
		}
	}
	return snap
}

func filterValidDPIHostPatterns(appName, field string, patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]string, 0, len(patterns))
	for _, pat := range patterns {
		if err := appid.ValidateHostPattern(pat); err != nil {
			slog.Warn("dpi: skipping invalid host pattern unsupported by dataplane",
				"app", appName,
				"field", field,
				"pattern", pat,
				"err", err,
			)
			continue
		}
		out = append(out, pat)
	}
	return out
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
