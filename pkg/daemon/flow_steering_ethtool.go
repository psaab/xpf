// Package daemon implements the xpf daemon lifecycle.
//
// This file provides the context-cancellable ethtool executor seam, tuple
// parsing/formatting, and error classification helpers for the hardware
// ntuple elephant-flow RX-ring balancer (flow_steering.go).
package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// flowSteerExecutor abstracts ethtool invocation and sysfs RX-queue
// enumeration so unit tests can inject a deterministic fake without touching
// the real ethtool binary or sysfs (mirroring rssExecutor in rss_indirection.go).
type flowSteerExecutor interface {
	runEthtool(ctx context.Context, args ...string) ([]byte, error)
	readQueueCount(iface string) (int, error)
}

// realFlowSteerExecutor is the production implementation of flowSteerExecutor.
type realFlowSteerExecutor struct{}

func (realFlowSteerExecutor) runEthtool(ctx context.Context, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	execCtx, cancel := context.WithTimeout(ctx, externalCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(execCtx, "ethtool", args...)
	waitDelay := 5 * time.Second
	if deadline, ok := execCtx.Deadline(); ok {
		if rem := time.Until(deadline); rem < waitDelay {
			if rem < 0 {
				rem = 0
			}
			waitDelay = rem
		}
	}
	cmd.WaitDelay = waitDelay
	return cmd.CombinedOutput()
}

func (realFlowSteerExecutor) readQueueCount(iface string) (int, error) {
	return (realRSSExecutor{}).readQueueCount(iface)
}

// flowSteerTuple is a validated, canonical pre-NAT ingress 5-tuple suitable
// for an `ethtool -N` hardware ntuple rule.
type flowSteerTuple struct {
	flowType string // "tcp4", "udp4", "tcp6", "udp6"
	srcIP    string
	dstIP    string
	srcPort  uint16
	dstPort  uint16
}

func flowSteerTupleLess(a, b flowSteerTuple) bool {
	if a.flowType != b.flowType {
		return a.flowType < b.flowType
	}
	if a.srcIP != b.srcIP {
		return a.srcIP < b.srcIP
	}
	if a.dstIP != b.dstIP {
		return a.dstIP < b.dstIP
	}
	if a.srcPort != b.srcPort {
		return a.srcPort < b.srcPort
	}
	return a.dstPort < b.dstPort
}

type ntupleFeatureState uint8

const (
	ntupleFeatureUnknown ntupleFeatureState = iota
	ntupleFeatureOn
	ntupleFeatureOff
	ntupleFeatureFixedOff
)

func parseNtupleFilterFeature(out []byte) ntupleFeatureState {
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		val, ok := strings.CutPrefix(lower, "ntuple-filters:")
		if !ok {
			continue
		}
		fields := strings.Fields(val)
		if len(fields) == 0 {
			return ntupleFeatureUnknown
		}
		fixed := strings.Contains(val, "[fixed]")
		switch fields[0] {
		case "on":
			return ntupleFeatureOn
		case "off":
			if fixed {
				return ntupleFeatureFixedOff
			}
			return ntupleFeatureOff
		default:
			return ntupleFeatureUnknown
		}
	}
	return ntupleFeatureUnknown
}

func resolveSteeringInterface(rawIface string, allowedSet map[string]bool) (string, bool) {
	rawIface = strings.TrimSpace(rawIface)
	if rawIface == "" {
		return "", false
	}
	if allowedSet[rawIface] {
		return rawIface, true
	}
	if dot := strings.IndexByte(rawIface, '.'); dot > 0 {
		parent := rawIface[:dot]
		if allowedSet[parent] {
			return parent, true
		}
	}
	return "", false
}

func parseFlowSteerTuple(t dpuserspace.FlowTupleStatus) (flowSteerTuple, bool) {
	if t.SrcPort == 0 || t.DstPort == 0 {
		return flowSteerTuple{}, false
	}
	src, err := netip.ParseAddr(strings.TrimSpace(t.SrcIP))
	if err != nil || !src.IsValid() || src.IsUnspecified() || src.Zone() != "" || src.Is4In6() {
		return flowSteerTuple{}, false
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(t.DstIP))
	if err != nil || !dst.IsValid() || dst.IsUnspecified() || dst.Zone() != "" || dst.Is4In6() {
		return flowSteerTuple{}, false
	}
	if src.Is4() != dst.Is4() {
		return flowSteerTuple{}, false
	}

	isV4 := src.Is4()
	if t.AddrFamily != 0 {
		switch t.AddrFamily {
		case syscall.AF_INET:
			if !isV4 {
				return flowSteerTuple{}, false
			}
		case syscall.AF_INET6:
			if isV4 {
				return flowSteerTuple{}, false
			}
		default:
			return flowSteerTuple{}, false
		}
	}

	var flowType string
	switch t.Protocol {
	case syscall.IPPROTO_TCP:
		if isV4 {
			flowType = "tcp4"
		} else {
			flowType = "tcp6"
		}
	case syscall.IPPROTO_UDP:
		if isV4 {
			flowType = "udp4"
		} else {
			flowType = "udp6"
		}
	default:
		return flowSteerTuple{}, false
	}

	return flowSteerTuple{
		flowType: flowType,
		srcIP:    src.String(),
		dstIP:    dst.String(),
		srcPort:  t.SrcPort,
		dstPort:  t.DstPort,
	}, true
}

func buildEthtoolSteerArgs(iface string, tuple flowSteerTuple, queue uint32) []string {
	return []string{
		"-N", iface,
		"flow-type", tuple.flowType,
		"src-ip", tuple.srcIP,
		"dst-ip", tuple.dstIP,
		"src-port", strconv.FormatUint(uint64(tuple.srcPort), 10),
		"dst-port", strconv.FormatUint(uint64(tuple.dstPort), 10),
		"action", strconv.FormatUint(uint64(queue), 10),
	}
}

func parseAddedRuleID(out []byte) (uint32, bool) {
	const prefix = "added rule with id "
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		idx := strings.Index(lower, prefix)
		if idx < 0 {
			continue
		}
		rest := strings.Fields(trimmed[idx+len(prefix):])
		if len(rest) == 0 {
			continue
		}
		id, err := strconv.ParseUint(rest[0], 10, 32)
		if err != nil {
			continue
		}
		return uint32(id), true
	}
	return 0, false
}

// isEthtoolPermanentUnsupported classifies errors that indicate the NIC/driver
// or host genuinely cannot support ntuple steering (distinct from transient
// EBUSY / ENODEV / timeout errors that should retry with backoff).
func isEthtoolPermanentUnsupported(err error, out []byte) bool {
	if isExecNotFound(err) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) {
		return true
	}
	lower := strings.ToLower(string(out))
	if err != nil {
		lower += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(lower, "operation not supported") ||
		strings.Contains(lower, "not supported") ||
		strings.Contains(lower, "eopnotsupp")
}

// isEthtoolRuleAbsent reports whether an `ethtool -N delete` failure means the
// rule or netdev is already gone (ENOENT / ENODEV), so the caller can drop
// ownership immediately rather than retrying deletion.
func isEthtoolRuleAbsent(err error, out []byte) bool {
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENODEV) {
		return true
	}
	lower := strings.ToLower(string(out))
	if err != nil {
		lower += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "no such device") ||
		strings.Contains(lower, "cannot find") ||
		strings.Contains(lower, "enoent")
}

// isEthtoolNoSpace reports hardware TCAM / flow-table exhaustion (ENOSPC).
func isEthtoolNoSpace(err error, out []byte) bool {
	if errors.Is(err, syscall.ENOSPC) {
		return true
	}
	lower := strings.ToLower(string(out))
	if err != nil {
		lower += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(lower, "no space left") ||
		strings.Contains(lower, "table full") ||
		strings.Contains(lower, "enospc")
}
