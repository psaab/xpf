package policymatch

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// WritePolicyExtraMatchDetails renders the L7 dynamic-application/category and
// GeoIP country/ASN match selectors (including exclusion flags) of m with the
// given line prefix indent (#19642 / PM05). Shared by the local CLI
// (pkg/cli/cli_show_security.go) and the gRPC ShowText policy-detail renderer
// (pkg/grpcapi/server_show_policies_text.go) so both text surfaces stay in
// lockstep. Rules with none of these selectors write nothing, preserving
// byte-identical output for existing policies.
func WritePolicyExtraMatchDetails(w io.Writer, indent string, m config.PolicyMatch) {
	if len(m.DynamicApplications) > 0 {
		fmt.Fprintf(w, "%sDynamic applications: %s\n", indent, strings.Join(m.DynamicApplications, ", "))
	}
	if len(m.ApplicationCategories) > 0 {
		fmt.Fprintf(w, "%sApplication categories: %s\n", indent, strings.Join(m.ApplicationCategories, ", "))
	}
	if len(m.SourceCountries) > 0 || m.SourceCountryExcluded {
		writeDetailLabeledList(w, indent, "Source countries", m.SourceCountryExcluded, m.SourceCountries)
	}
	if len(m.DestinationCountries) > 0 || m.DestinationCountryExcluded {
		writeDetailLabeledList(w, indent, "Destination countries", m.DestinationCountryExcluded, m.DestinationCountries)
	}
	if len(m.SourceASNs) > 0 || m.SourceASNExcluded {
		writeDetailLabeledList(w, indent, "Source ASNs", m.SourceASNExcluded, formatDetailUint32s(m.SourceASNs))
	}
	if len(m.DestinationASNs) > 0 || m.DestinationASNExcluded {
		writeDetailLabeledList(w, indent, "Destination ASNs", m.DestinationASNExcluded, formatDetailUint32s(m.DestinationASNs))
	}
}

func writeDetailLabeledList(w io.Writer, indent, label string, excluded bool, vals []string) {
	suffix := ""
	if excluded {
		suffix = " (except)"
	}
	fmt.Fprintf(w, "%s%s%s: %s\n", indent, label, suffix, strings.Join(vals, ", "))
}

func formatDetailUint32s(vals []uint32) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = strconv.FormatUint(uint64(v), 10)
	}
	return out
}

// WritePolicyActionOverrides renders configured policy-level steering
// overrides (forwarding-class and routing-instance) with the given line prefix
// indent (#19921). Shared by the local CLI and gRPC policy-detail renderers so
// plain permits remain byte-identical while steering overrides are preserved
// for both zone-pair and global policies.
func WritePolicyActionOverrides(w io.Writer, indent string, p *config.Policy) {
	if p == nil {
		return
	}
	if p.CoSForwardingClass != "" {
		fmt.Fprintf(w, "%sForwarding class: %s\n", indent, p.CoSForwardingClass)
	}
	if p.PBRRoutingInstance != "" {
		fmt.Fprintf(w, "%sRouting instance: %s\n", indent, p.PBRRoutingInstance)
	}
}
