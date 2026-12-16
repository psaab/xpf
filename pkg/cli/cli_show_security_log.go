package cli

import (
	"fmt"
	"os"
	"strconv"

	"github.com/psaab/xpf/pkg/clockskew"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/natpoolalarm"
)

func (c *CLI) showSecurityLog(args []string) error {
	if c.eventBuf == nil {
		fmt.Println("no events (event buffer not initialized)")
		return nil
	}

	cr := c.applyResult()

	// Parse arguments: [N] [zone <name>] [protocol <proto>] [action <act>].
	//
	// The grammar is owned by logging.ParseEventFilterArgs (#3547) so the
	// local CLI and the remote `cli` gRPC text path share one parser and
	// cannot drift. Parsing fails CLOSED (#3347): an unknown token, a filter
	// keyword with no value, a non-positive count, or an unresolvable named
	// zone is a usage error — never silently ignored. A typo (`show security
	// log zon trust`) or a bare trailing keyword (`show security log action`)
	// used to fall through to an unfiltered dump of every event; in incident
	// response, silently widening a scoped forensic query is worse than
	// refusing it. The unknown/none/0 sentinels select the unassigned zone 0
	// (#3338); a named zone filter requires the apply result for name -> ID
	// resolution (M02).
	var zoneIDs map[string]uint32
	if cr != nil {
		zoneIDs = cr.ZoneIDs
	}
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	n, filter, err := logging.ParseEventFilterArgsWithConfig(args, zoneIDs, cr != nil, cfg)
	if err != nil {
		return err
	}
	filterZoneName := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "zone" {
			filterZoneName = args[i+1]
		}
	}
	filterZoneQualifier := ""
	if cfg != nil && filterZoneName != "" &&
		config.ZoneQuarantineExcludedReason(filterZoneName, cfg) != "" {
		filterZoneQualifier = config.ZoneQuarantineReferenceQualifier
		fmt.Printf("zone %s %s\n", filterZoneName, filterZoneQualifier)
	}

	var snap logging.EventHistorySnapshot
	if !filter.IsEmpty() {
		snap = c.eventBuf.LatestFilteredSnapshot(n, filter)
	} else {
		snap = c.eventBuf.LatestSnapshot(n)
	}
	events := snap.Events
	if len(events) == 0 {
		fmt.Println("no events recorded")
		if notice := logging.FormatHistoryTruncatedNotice(snap); notice != "" {
			fmt.Println(notice)
		}
		return nil
	}

	// Build reverse zone ID → name map from the CURRENT config. This is only a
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
		if filterZoneQualifier != "" && filter.Zone == id {
			return name + " " + filterZoneQualifier
		}
		return name
	}
	policyName := func(e logging.EventRecord) string {
		if e.PolicyName != "" {
			return e.PolicyName
		}
		return fmt.Sprintf("%d", e.PolicyID)
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "xpf"
	}

	for _, e := range events {
		ts := e.Time.Format("2006-01-02T15:04:05")

		// Parse source/destination address:port
		srcAddr, srcPort := splitAddrPort(e.SrcAddr)
		dstAddr, dstPort := splitAddrPort(e.DstAddr)
		natSrcAddr, natSrcPort := splitAddrPort(e.NATSrcAddr)
		natDstAddr, natDstPort := splitAddrPort(e.NATDstAddr)
		if natSrcAddr == "" {
			natSrcAddr = srcAddr
			natSrcPort = srcPort
		}
		if natDstAddr == "" {
			natDstAddr = dstAddr
			natDstPort = dstPort
		}

		// #11072: an empty ingress interface renders "unknown" — falling
		// back to the zone name misattributes the packet to an interface
		// it may never have touched.
		inIface := e.IngressIface
		if inIface == "" {
			inIface = "unknown"
		}
		appName := e.AppName
		if appName == "" {
			appName = "UNKNOWN"
		}

		switch e.Type {
		case "SESSION_OPEN":
			fmt.Printf("%s %s RT_FLOW - RT_FLOW_SESSION_CREATE [source-address=\"%s\" source-port=\"%s\" destination-address=\"%s\" destination-port=\"%s\" nat-source-address=\"%s\" nat-source-port=\"%s\" nat-destination-address=\"%s\" nat-destination-port=\"%s\" protocol-id=\"%s\" policy-name=\"%s\" source-zone-name=\"%s\" destination-zone-name=\"%s\" session-id-32=\"%d\" application=\"%s\" packet-incoming-interface=\"%s\"]\n",
				ts, hostname, srcAddr, srcPort, dstAddr, dstPort,
				natSrcAddr, natSrcPort, natDstAddr, natDstPort,
				eventProtocolID(e), policyName(e),
				zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
				e.SessionID, appName, inIface)

		case "SESSION_CLOSE":
			reason := e.CloseReason
			if reason == "" {
				reason = "N/A"
			}
			fmt.Printf("%s %s RT_FLOW - RT_FLOW_SESSION_CLOSE [reason=\"%s\" source-address=\"%s\" source-port=\"%s\" destination-address=\"%s\" destination-port=\"%s\" nat-source-address=\"%s\" nat-source-port=\"%s\" nat-destination-address=\"%s\" nat-destination-port=\"%s\" protocol-id=\"%s\" policy-name=\"%s\" source-zone-name=\"%s\" destination-zone-name=\"%s\" session-id-32=\"%d\" packets-from-client=\"%d\" bytes-from-client=\"%d\" packets-from-server=\"%d\" bytes-from-server=\"%d\" elapsed-time=\"%d\" application=\"%s\" packet-incoming-interface=\"%s\"]\n",
				ts, hostname, reason, srcAddr, srcPort, dstAddr, dstPort,
				natSrcAddr, natSrcPort, natDstAddr, natDstPort,
				eventProtocolID(e), policyName(e),
				zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
				e.SessionID, e.SessionPkts, e.SessionBytes,
				e.RevSessionPkts, e.RevSessionBytes, e.ElapsedTime,
				appName, inIface)

		case "POLICY_DENY", "POLICY_REJECT":
			// #11072: a reject renders distinctly from a deny (it sends a
			// reset/unreachable where a deny drops silently).
			denyTag := "RT_FLOW_SESSION_DENY"
			if e.Type == "POLICY_REJECT" {
				denyTag = "RT_FLOW_SESSION_REJECT"
			}
			safeIface := logging.SanitizeEventFieldForDisplay(inIface)
			if e.Reason != "" {
				fmt.Printf("%s %s RT_FLOW - %s [source-address=\"%s\" source-port=\"%s\" destination-address=\"%s\" destination-port=\"%s\" protocol-id=\"%s\" policy-name=\"%s\" source-zone-name=\"%s\" destination-zone-name=\"%s\" application=\"%s\" packet-incoming-interface=\"%s\" reason=\"%s\"]\n",
					ts, hostname, denyTag, srcAddr, srcPort, dstAddr, dstPort,
					eventProtocolID(e), policyName(e),
					zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
					appName, safeIface, logging.SanitizeEventFieldForDisplay(e.Reason))
			} else {
				fmt.Printf("%s %s RT_FLOW - %s [source-address=\"%s\" source-port=\"%s\" destination-address=\"%s\" destination-port=\"%s\" protocol-id=\"%s\" policy-name=\"%s\" source-zone-name=\"%s\" destination-zone-name=\"%s\" application=\"%s\" packet-incoming-interface=\"%s\"]\n",
					ts, hostname, denyTag, srcAddr, srcPort, dstAddr, dstPort,
					eventProtocolID(e), policyName(e),
					zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
					appName, safeIface)
			}

		case "SCREEN_DROP":
			fmt.Printf("%s %s RT_IDS - RT_SCREEN_DROP [attack-name=\"%s\" source-address=\"%s\" destination-address=\"%s\" protocol-id=\"%s\" source-zone-name=\"%s\" action=\"%s\"]\n",
				ts, hostname, e.ScreenCheck, srcAddr, dstAddr,
				eventProtocolID(e), zoneName(e.InZoneName, e.InZone), e.Action)

		case "BOOTSTRAP_IMPORT_FAILED":
			// #19942: dedicated non-flow rendering so bootstrap failures surface
			// their diagnostic Reason without fabricating flow/zone/policy fields.
			fmt.Println(logging.FormatLocalBootstrapEventText(ts, hostname, e))

		default:
			// Fallback for other event types
			safeIface := logging.SanitizeEventFieldForDisplay(inIface)
			if e.Reason != "" {
				fmt.Printf("%s %s RT_FLOW - %s [source-address=\"%s\" source-port=\"%s\" destination-address=\"%s\" destination-port=\"%s\" protocol-id=\"%s\" policy-name=\"%s\" source-zone-name=\"%s\" destination-zone-name=\"%s\" application=\"%s\" packet-incoming-interface=\"%s\" reason=\"%s\"]\n",
					ts, hostname, e.Type, srcAddr, srcPort, dstAddr, dstPort,
					eventProtocolID(e), policyName(e),
					zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
					appName, safeIface, logging.SanitizeEventFieldForDisplay(e.Reason))
			} else {
				fmt.Printf("%s %s RT_FLOW - %s [source-address=\"%s\" source-port=\"%s\" destination-address=\"%s\" destination-port=\"%s\" protocol-id=\"%s\" policy-name=\"%s\" source-zone-name=\"%s\" destination-zone-name=\"%s\" application=\"%s\" packet-incoming-interface=\"%s\"]\n",
					ts, hostname, e.Type, srcAddr, srcPort, dstAddr, dstPort,
					eventProtocolID(e), policyName(e),
					zoneName(e.InZoneName, e.InZone), zoneName(e.OutZoneName, e.OutZone),
					appName, safeIface)
			}
		}
	}
	fmt.Printf("(%d events shown)\n", len(events))
	if notice := logging.FormatHistoryTruncatedNotice(snap); notice != "" {
		fmt.Println(notice)
	}
	return nil
}

// eventProtocolID renders an EventRecord's decimal IP protocol number for
// `protocol-id="..."`, preferring the stored raw ProtocolNum and falling back
// to protoNameToID for records that carry only the protocol name (#20470).
func eventProtocolID(e logging.EventRecord) string {
	if e.ProtocolNum != 0 {
		return strconv.Itoa(int(e.ProtocolNum))
	}
	return protoNameToID(e.Protocol)
}

func (c *CLI) showSecurityAlarms(args []string) error {
	detail := len(args) >= 1 && args[0] == "detail"

	cfg := c.store.ActiveConfig()
	var alarmCount int

	// Config validation warnings
	if cfg != nil {
		warnings := config.ValidateConfig(cfg)
		warnings = append(warnings, config.ToleratedTypedLeafWarnings(cfg)...)
		warnings = append(warnings, config.ToleratedUnknownTopLevelStanzaWarnings(cfg)...)
		warnings = append(warnings, config.UnimplementedAAAWarnings(cfg)...)
		warnings = append(warnings, config.NamelessTermAlarmWarnings17257(cfg)...)
		warnings = append(warnings, config.ZoneInterfaceQuarantineAlarmWarnings(cfg)...)
		for _, w := range warnings {
			alarmCount++
			if detail {
				fmt.Printf("Alarm %d:\n  Class: Configuration\n  Severity: Warning\n  Description: %s\n\n", alarmCount, w)
			}
		}
	}

	// Screen drop alarms — any non-zero screen counter indicates detected attacks
	if c.dp != nil && c.dp.IsLoaded() {
		// #17193: shared snapshot classification. #3345: a genuine failure
		// still warns; unavailable screen counters raise no alarm and no
		// warning.
		indexes := make([]uint32, 0, len(dataplane.ScreenReasonCounters))
		for i := range dataplane.ScreenReasonCounters {
			indexes = append(indexes, dataplane.ScreenReasonCounters[i].Index)
		}
		snap := dataplane.ReadGlobalCounters(c.dp, indexes...)
		// #3343: iterate the shared screen-reason table so port-scan, ip-sweep,
		// and session-limit raise alarms too (they were omitted before, so an
		// active scan/sweep/session-limit attack read "No security alarms
		// currently active"), and the reason set matches the other surfaces.
		for i := range dataplane.ScreenReasonCounters {
			rc := &dataplane.ScreenReasonCounters[i]
			val, _ := snap.Value(rc.Index)
			if val > 0 {
				alarmCount++
				if detail {
					fmt.Printf("Alarm %d:\n  Class: IDS\n  Severity: Major\n  Description: %s attack detected (%d drops)\n\n", alarmCount, rc.Label, val)
				}
			}
		}
		if snap.Err != nil {
			fmt.Printf("warning: screen counter read failed (alarms may be incomplete): %v\n", snap.Err)
		}
	}

	// #2079: NAT source pool-utilization alarms from the daemon monitor.
	if c.natPoolAlarmsFn != nil {
		alarmCount = natpoolalarm.RenderAlarms(os.Stdout, c.natPoolAlarmsFn(), alarmCount, detail)
	}
	// #9902 F-026: NAT source pool-exhaustion alarms from the daemon monitor.
	if c.natPoolExhaustionAlarmsFn != nil {
		alarmCount = natpoolalarm.RenderExhaustionAlarms(os.Stdout, c.natPoolExhaustionAlarmsFn(), alarmCount, detail)
	}
	// #10025: daemon-resident pre-break fabric-auth clock alarms.
	if c.clockSkewAlarmsFn != nil {
		alarmCount = clockskew.RenderAlarms(os.Stdout, c.clockSkewAlarmsFn(), alarmCount, detail)
	}

	if alarmCount == 0 {
		fmt.Println("No security alarms currently active")
	} else if !detail {
		fmt.Printf("%d security alarm(s) currently active\n", alarmCount)
		fmt.Println("  run 'show security alarms detail' for details")
	}

	return nil
}
