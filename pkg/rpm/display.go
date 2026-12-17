package rpm

import (
	"fmt"
	"io"
	"sort"

	"github.com/psaab/xpf/pkg/config"
)

// SortedProbeNames returns RPM probe names in deterministic order.
func SortedProbeNames(probes map[string]*config.RPMProbe) []string {
	names := make([]string, 0, len(probes))
	for name := range probes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// SortedTestNames returns RPM test names in deterministic order.
func SortedTestNames(tests map[string]*config.RPMTest) []string {
	names := make([]string, 0, len(tests))
	for name := range tests {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// WriteConfiguredTest renders a single configured RPM test using effective defaults.
func WriteConfiguredTest(w io.Writer, probeName, testName string, test *config.RPMTest) {
	fmt.Fprintf(w, "  Probe: %s, Test: %s\n", probeName, testName)
	fmt.Fprintf(w, "    Type: %s, Target: %s\n", test.EffectiveProbeType(), config.RedactURL(test.Target))
	if test.SourceAddress != "" {
		fmt.Fprintf(w, "    Source: %s\n", test.SourceAddress)
	}
	if test.RoutingInstance != "" {
		fmt.Fprintf(w, "    Routing instance: %s\n", test.RoutingInstance)
	}
	fmt.Fprintf(w, "    Probe interval: %ds\n", test.EffectiveProbeInterval())
	fmt.Fprintf(w, "    Probe count: %d\n", test.EffectiveProbeCount())
	fmt.Fprintf(w, "    Test interval: %ds\n", test.EffectiveTestInterval())
	fmt.Fprintf(w, "    Successive loss threshold: %d\n", test.EffectiveSuccessiveLossThreshold())
	if test.ProbeLimit > 0 {
		fmt.Fprintf(w, "    Probe limit: %d\n", test.ProbeLimit)
	} else {
		fmt.Fprintln(w, "    Probe limit: unlimited")
	}
	if test.EffectiveProbeType() == "tcp-ping" || test.DestPort > 0 {
		fmt.Fprintf(w, "    Destination port: %d\n", test.EffectiveDestinationPort())
	}
}

// WriteProbeResults renders live RPM probe results in deterministic text format.
// Shared by the local CLI and gRPC text-show surfaces so both display identical
// endpoint and path provenance (effective TCP destination port, source address,
// routing instance, next-hop, and configured/resolved egress interface) without
// joining live rows back to newer config or exposing the private identity token
// (#19937). HTTP target URLs remain redacted via config.RedactURL (#14370).
func WriteProbeResults(w io.Writer, results []*ProbeResult) {
	fmt.Fprintln(w, "RPM Probe Results:")
	for _, r := range results {
		if r == nil {
			continue
		}
		fmt.Fprintf(w, "  Probe: %s, Test: %s\n", r.ProbeName, r.TestName)
		fmt.Fprintf(w, "    Type: %s, Target: %s", r.ProbeType, config.RedactURL(r.Target))
		if r.ProbeType == "tcp-ping" && r.DestPort > 0 {
			fmt.Fprintf(w, ", Destination port: %d", r.DestPort)
		}
		fmt.Fprintln(w)
		if r.SourceAddress != "" {
			fmt.Fprintf(w, "    Source: %s\n", r.SourceAddress)
		}
		if r.RoutingInstance != "" {
			fmt.Fprintf(w, "    Routing instance: %s\n", r.RoutingInstance)
		}
		if r.NextHop != "" {
			fmt.Fprintf(w, "    Next hop: %s\n", r.NextHop)
		}
		if r.DestinationInterface != "" {
			if r.ResolvedInterface != "" && r.ResolvedInterface != r.DestinationInterface {
				fmt.Fprintf(w, "    Destination interface: %s (resolved: %s)\n", r.DestinationInterface, r.ResolvedInterface)
			} else {
				fmt.Fprintf(w, "    Destination interface: %s\n", r.DestinationInterface)
			}
		} else if r.ResolvedInterface != "" {
			fmt.Fprintf(w, "    Destination interface: %s\n", r.ResolvedInterface)
		}
		fmt.Fprintf(w, "    Status: %s", r.LastStatus)
		if r.LastRTT > 0 && r.LastStatus != "fail" && r.SuccFail == 0 {
			fmt.Fprintf(w, ", RTT: %s", r.LastRTT)
		}
		fmt.Fprintln(w)
		if r.LastRTT > 0 && (r.LastStatus == "fail" || r.SuccFail > 0) {
			if !r.LastSuccessAt.IsZero() {
				fmt.Fprintf(w, "    Last successful RTT: %s (%s)\n",
					r.LastRTT, r.LastSuccessAt.Format("2006-01-02 15:04:05"))
			} else {
				fmt.Fprintf(w, "    Last successful RTT: %s\n", r.LastRTT)
			}
		}
		if r.MinRTT > 0 {
			fmt.Fprintf(w, "    RTT: min %s, max %s, avg %s, jitter %s\n",
				r.MinRTT, r.MaxRTT, r.AvgRTT, r.Jitter)
		}
		fmt.Fprintf(w, "    Sent: %d, Received: %d", r.TotalSent, r.TotalRecv)
		if r.TotalSent > 0 {
			loss := float64(r.TotalSent-r.TotalRecv) / float64(r.TotalSent) * 100
			fmt.Fprintf(w, ", Loss: %.1f%%", loss)
		}
		fmt.Fprintln(w)
		if !r.LastProbeAt.IsZero() {
			fmt.Fprintf(w, "    Last probe: %s\n", r.LastProbeAt.Format("2006-01-02 15:04:05"))
		}
	}
}
