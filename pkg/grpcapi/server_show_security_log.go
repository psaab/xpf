package grpcapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// showSecurityLog renders recent security events from the daemon's event ring
// buffer. `filter` carries the full `show security log` argument string
// forwarded by the remote `cli` (`[<count>] [zone <name>] [protocol <proto>]
// [action <action>]`), parsed by logging.ParseEventFilterArgsWithConfig so
// this path and the local CLI share one grammar (#3547) and colliding low-16
// zone IDs corroborate zone names (#19938).
//
// Parse errors are returned as typed gRPC status errors (#19939):
// FailedPrecondition when active zone state is unavailable, InvalidArgument
// for invalid filter syntax or unresolved zones. Valid empty histories return
// nil. Finite ring evictions emit one bounded-history notice (#19940), and
// non-close diagnostic reasons/interfaces are rendered safely without
// fabricating flow fields for BOOTSTRAP_IMPORT_FAILED (#19942).
func (s *Server) showSecurityLog(filter string, buf *strings.Builder) error {
	if s.eventBuf == nil {
		buf.WriteString("no events (event buffer not initialized)\n")
		return nil
	}

	cr := s.applyResult()
	var zoneIDs map[string]uint32
	if cr != nil {
		zoneIDs = cr.ZoneIDs
	}
	var cfg *config.Config
	if s.store != nil {
		cfg = s.store.ActiveConfig()
	}
	filterParts := strings.Fields(filter)
	n, evFilter, err := logging.ParseEventFilterArgsWithConfig(filterParts, zoneIDs, cr != nil, cfg)
	if err != nil {
		code := codes.InvalidArgument
		if errors.Is(err, logging.ErrEventFilterZoneStateUnavailable) {
			code = codes.FailedPrecondition
		}
		return status.Error(code, err.Error())
	}
	filterZoneName := ""
	for i := 0; i+1 < len(filterParts); i++ {
		if filterParts[i] == "zone" {
			filterZoneName = filterParts[i+1]
		}
	}
	filterZoneQualifier := ""
	if cfg != nil && filterZoneName != "" &&
		config.ZoneQuarantineExcludedReason(filterZoneName, cfg) != "" {
		filterZoneQualifier = config.ZoneQuarantineReferenceQualifier
		fmt.Fprintf(buf, "zone %s %s\n", filterZoneName, filterZoneQualifier)
	}

	var snap logging.EventHistorySnapshot
	if evFilter.IsEmpty() {
		snap = s.eventBuf.LatestSnapshot(n)
	} else {
		snap = s.eventBuf.LatestFilteredSnapshot(n, evFilter)
	}
	events := snap.Events
	if len(events) == 0 {
		buf.WriteString("no events recorded\n")
		if notice := logging.FormatHistoryTruncatedNotice(snap); notice != "" {
			buf.WriteString(notice)
			buf.WriteByte('\n')
		}
		return nil
	}

	// Build the CURRENT-config reverse zone ID → name map. This is only a
	// fallback for legacy records that lack a resolved-at-event-time name
	// (#3335): each EventRecord stores InZoneName/OutZoneName as resolved when
	// the event fired, so a later zone rename / delete / ID reuse (#3075) must
	// NOT retroactively rewrite an old event's zone name from the live config.
	// Prefer the stored name; consult this map (then a bare numeric fallback)
	// only when the record carries no resolved name.
	evZoneNames := make(map[uint16]string)
	if cr != nil {
		evZoneNames = survivorZoneNames16(cr.ZoneIDs, cfg)
	}
	zoneName := func(stored string, id uint16) string {
		name := stored
		if name == "" {
			if n, ok := evZoneNames[id]; ok {
				name = n
			} else {
				name = fmt.Sprintf("%d", id)
			}
		}
		if filterZoneQualifier != "" && evFilter.Zone == id {
			return name + " " + filterZoneQualifier
		}
		return name
	}
	for _, e := range events {
		ts := e.Time.Format("15:04:05")
		policyDisp := e.PolicyName
		if policyDisp == "" {
			policyDisp = fmt.Sprintf("%d", e.PolicyID)
		}
		switch e.Type {
		case "BOOTSTRAP_IMPORT_FAILED":
			buf.WriteString(logging.FormatBootstrapEventText(ts, e))
			buf.WriteByte('\n')
		case "SCREEN_DROP":
			fmt.Fprintf(buf, "%s %-14s screen=%-16s %s -> %s %s action=%s zone=%s%s\n",
				ts, e.Type, e.ScreenCheck, e.SrcAddr, e.DstAddr, e.Protocol, e.Action,
				zoneName(e.InZoneName, e.InZone), logging.FormatEventDiagnosticSuffix(e))
		case "SESSION_CLOSE":
			fmt.Fprintf(buf, "%s %-14s %s -> %s %s action=%-6s policy=%s zone=%s->%s client=%d/%d server=%d/%d reason=%q\n",
				ts, e.Type, e.SrcAddr, e.DstAddr, e.Protocol, e.Action,
				policyDisp, zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
				e.SessionPkts, e.SessionBytes, e.RevSessionPkts, e.RevSessionBytes,
				logging.SanitizeEventFieldForDisplay(e.CloseReason))
		default:
			fmt.Fprintf(buf, "%s %-14s %s -> %s %s action=%-6s policy=%s zone=%s->%s%s\n",
				ts, e.Type, e.SrcAddr, e.DstAddr, e.Protocol, e.Action,
				policyDisp, zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
				logging.FormatEventDiagnosticSuffix(e))
		}
	}
	fmt.Fprintf(buf, "(%d events shown)\n", len(events))
	if notice := logging.FormatHistoryTruncatedNotice(snap); notice != "" {
		buf.WriteString(notice)
		buf.WriteByte('\n')
	}
	return nil
}
