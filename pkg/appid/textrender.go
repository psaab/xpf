package appid

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
)

// RenderStatus writes the `show services application-identification
// status` operator-facing output to buf. Single source of truth so the
// local CLI (`pkg/cli`) and the gRPC text-show surface (`pkg/grpcapi`)
// never drift apart.
//
// #19583: updated from the pre-DPI port-only stub to reflect the pure-Rust
// zero-alloc per-worker L7 DPI engine (plus optional `--features libndpi`
// FFI backend hook), custom L7 hostname/SNI/port/payload signatures,
// late-binding `dynamic-application` / `application-category` policy and
// CoS/PBR steering, and HA session-sync `app_id` replication.
func RenderStatus(buf *strings.Builder, cfg *config.Config) {
	enabled := cfg != nil && cfg.Services.ApplicationIdentification

	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}

	maxPkts := DefaultDPIMaxPackets
	maxBytes := DefaultDPIMaxBytes
	pendingAction := "permit"
	customCount := 0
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
		customCount = len(cfg.Services.AppID.CustomApps)
	}

	buf.WriteString("Application identification (AppID) status:\n")
	fmt.Fprintf(buf, "  Configured:                  %s\n", yesNo(enabled))
	buf.WriteString("  Engine implementation:        pure-Rust per-worker L7 DPI + catalog matching\n")
	if enabled {
		buf.WriteString("  L7 DPI / signature engine:    active (zero-alloc pure-Rust; optional libnDPI FFI hook)\n")
	} else {
		buf.WriteString("  L7 DPI / signature engine:    inactive (enable services application-identification)\n")
	}
	fmt.Fprintf(buf, "  Built-in L7 protocols:        %d (TLS/SNI, HTTP, HTTP/2, QUIC, DNS, SSH, WireGuard, NTP, BGP, SMTP, Redis, Postgres, MySQL, MQTT, Kafka, SMB, LDAP, SIP, RTMP, STUN, SNMP, gRPC, DoH)\n", len(BuiltinL7Protocols))
	fmt.Fprintf(buf, "  Inspection budget:            %d packets / %d bytes per flow\n", maxPkts, maxBytes)
	fmt.Fprintf(buf, "  Pending policy action:        %s\n", termsafe.SanitizeForDisplay(pendingAction))
	fmt.Fprintf(buf, "  Custom L7 signatures:         %d configured\n", customCount)
	if enabled {
		buf.WriteString("  Late-binding AppID policy:    enabled (dynamic-application, application-category, CoS/PBR steering)\n")
		buf.WriteString("  HA session AppID sync:        enabled (app_id replicated across cluster failover)\n")
	} else {
		buf.WriteString("  Late-binding AppID policy:    inactive (enable services application-identification)\n")
		buf.WriteString("  HA session AppID sync:        inactive (enable services application-identification)\n")
	}
	buf.WriteString("  Signature package download:   not supported (built-in + custom config signatures)\n")
	buf.WriteString("\n")
	buf.WriteString("How sessions get their app name:\n")
	buf.WriteString("  1. At session-create time the dataplane looks up\n")
	buf.WriteString("     (protocol, dst_port[, src_port_range]) in the\n")
	buf.WriteString("     compiled `applications` catalog and stamps the\n")
	buf.WriteString("     initial app_id on the session.\n")
	buf.WriteString("  2. When `services application-identification` is\n")
	buf.WriteString("     ENABLED, the per-worker lock-free L7 DPI engine\n")
	buf.WriteString("     inspects initial payload packets (bounded by\n")
	buf.WriteString("     max-packets / max-bytes), restamps the resolved\n")
	buf.WriteString("     L7 app_id, evaluates late-binding policies/steering,\n")
	buf.WriteString("     and marks the flow finalized (zero steady-state cost).\n")
	buf.WriteString("  3. If no L7 or catalog match exists when ENABLED,\n")
	buf.WriteString("     the session name is `UNKNOWN`.\n")
	buf.WriteString("  4. When DISABLED, sessions fall back by tuple\n")
	buf.WriteString("     (protocol, src/dst port). The user-defined\n")
	buf.WriteString("     `applications` are scanned FIRST (deterministic\n")
	buf.WriteString("     best-match: a port-constrained app wins over a\n")
	buf.WriteString("     protocol-only one, ties broken by lowest assigned app_id); only when\n")
	buf.WriteString("     none match does a built-in port→name heuristic\n")
	buf.WriteString("     (junos-http=80, junos-ssh=22, etc.) apply.\n")
	buf.WriteString("\n")
	buf.WriteString("Catalog statistics:\n")
	if cfg == nil {
		buf.WriteString("  (no active configuration)\n")
		return
	}
	fmt.Fprintf(buf, "  Predefined applications:     %d\n", len(config.PredefinedApplications))
	fmt.Fprintf(buf, "  User-defined applications:   %d\n", len(cfg.Applications.Applications))
	fmt.Fprintf(buf, "  Application sets:            %d\n", len(cfg.Applications.ApplicationSets))
	fmt.Fprintf(buf, "  Built-in L7 DPI protocols:   %d\n", len(BuiltinL7Protocols))
	fmt.Fprintf(buf, "  Custom L7 DPI signatures:    %d\n", customCount)
	buf.WriteString("\n")
	buf.WriteString("See:\n")
	buf.WriteString("  show services application-identification statistics\n")
	buf.WriteString("  show configuration applications\n")
	buf.WriteString("  show security flow session\n")
}
