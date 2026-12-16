package frr

import (
	"context"
	"fmt"
	"strings"
)

// ClearBGPResult reports which BGP instances were soft-cleared and any
// non-error vtysh output returned (#20553).
type ClearBGPResult struct {
	Cleared []string
	Output  string
}

// ClearBGPSoft soft-clears BGP sessions across the default instance (when
// includeDefault is true or routingInstances is empty) and every named
// routing-instance VRF. Any vtysh process error OR FRR CLI warning line
// (starting with '%') is treated as a per-instance failure rather than
// reporting unconditional success (#20553).
func (m *Manager) ClearBGPSoft(ctx context.Context, includeDefault bool, routingInstances []string) (ClearBGPResult, error) {
	type target struct {
		label string
		cmd   string
	}
	var vrfTargets []target
	seen := make(map[string]bool, len(routingInstances))
	for _, ri := range routingInstances {
		if ri == "" || seen[ri] {
			continue
		}
		seen[ri] = true
		vrf := frrVRFName(ri)
		if !validFRRInterfaceOperand(vrf) {
			return ClearBGPResult{}, fmt.Errorf("invalid routing instance %q for BGP clear", ri)
		}
		vrfTargets = append(vrfTargets, target{
			label: ri,
			cmd:   "clear bgp vrf " + vrf + " * soft",
		})
	}
	targets := make([]target, 0, len(vrfTargets)+1)
	if includeDefault || len(vrfTargets) == 0 {
		targets = append(targets, target{label: "default", cmd: "clear bgp * soft"})
	}
	targets = append(targets, vrfTargets...)

	var res ClearBGPResult
	var outBuf strings.Builder
	var errs []string
	for _, tgt := range targets {
		out, err := m.vtysh(ctx, tgt.cmd)
		if out != "" {
			if outBuf.Len() > 0 && !strings.HasSuffix(outBuf.String(), "\n") {
				outBuf.WriteByte('\n')
			}
			outBuf.WriteString(out)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", tgt.label, err))
			continue
		}
		if warn := vtyshWarningLine(out); warn != "" {
			errs = append(errs, fmt.Sprintf("%s: %s", tgt.label, warn))
			continue
		}
		res.Cleared = append(res.Cleared, tgt.label)
	}
	res.Output = outBuf.String()
	if len(errs) > 0 {
		return res, fmt.Errorf("clear BGP: %s", strings.Join(errs, "; "))
	}
	return res, nil
}

// vtyshWarningLine returns the first FRR vtysh warning/error line (prefixed
// with '%', which vtysh prints with exit status 0 when a BGP instance does not
// exist or a clear command is refused), or "" if none is present.
func vtyshWarningLine(output string) string {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "%") {
			return trimmed
		}
	}
	return ""
}
