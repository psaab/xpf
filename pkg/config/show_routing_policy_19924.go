package config

import (
	"fmt"
	"io"
	"strings"
)

// WritePolicyTermActions writes all configured `then` continuation, terminal,
// and route-attribute modification lines of term using indent as the line
// prefix (#19924). Both the local CLI (pkg/cli/cli_show_routing.go) and the
// gRPC ShowText policy-options presenter (pkg/grpcapi/server_show_policies_text.go)
// share this writer for both named terms (includeAction=true) and statement
// DefaultThen blocks (includeAction=false, since DefaultAction is printed in
// the statement header), preserving explicit zero values via HasLocalPreference
// and HasMetric.
func WritePolicyTermActions(w io.Writer, indent string, term *PolicyTerm, includeAction bool) {
	if term == nil {
		return
	}
	if term.NextTerm {
		fmt.Fprintf(w, "%sthen next term\n", indent)
	}
	if term.NextPolicy {
		fmt.Fprintf(w, "%sthen next policy\n", indent)
	}
	if includeAction && term.Action != "" {
		fmt.Fprintf(w, "%sthen %s\n", indent, term.Action)
	}
	if term.NextHop != "" {
		fmt.Fprintf(w, "%sthen next-hop %s\n", indent, term.NextHop)
	}
	if term.LoadBalance != "" {
		fmt.Fprintf(w, "%sthen load-balance %s\n", indent, term.LoadBalance)
	}
	if term.HasLocalPreference {
		fmt.Fprintf(w, "%sthen local-preference %d\n", indent, term.LocalPreference)
	}
	if term.HasMetric {
		fmt.Fprintf(w, "%sthen metric %d\n", indent, term.Metric)
	}
	if term.MetricType != 0 {
		fmt.Fprintf(w, "%sthen metric-type %d\n", indent, term.MetricType)
	}
	if term.Origin != "" {
		fmt.Fprintf(w, "%sthen origin %s\n", indent, term.Origin)
	}
	if len(term.ASPathPrepend) > 0 {
		fmt.Fprintf(w, "%sthen as-path-prepend %s\n", indent, strings.Join(term.ASPathPrepend, " "))
	}
	for _, comm := range term.CommunityDelete {
		fmt.Fprintf(w, "%sthen community delete %s\n", indent, comm)
	}
	if term.CommunityOp == "none" {
		fmt.Fprintf(w, "%sthen community none\n", indent)
	}
	if term.Community != "" {
		if term.CommunityOp == "set" {
			fmt.Fprintf(w, "%sthen community set %s\n", indent, term.Community)
		} else {
			fmt.Fprintf(w, "%sthen community %s\n", indent, term.Community)
		}
	}
	if term.CommunityAdd != "" {
		fmt.Fprintf(w, "%sthen community add %s\n", indent, term.CommunityAdd)
	}
}
