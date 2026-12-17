package cmdtree

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// TestForwardingUsage is the canonical usage string shared by console and
// remote CLI for `test forwarding` (#20372).
const TestForwardingUsage = "usage: test forwarding interface <if> source-ip <ip> destination-ip <ip> [protocol <proto>] [source-port <port>] [destination-port <port>] [application <app>]"

// TestForwardingSpec holds the validated selectors parsed from `test forwarding`
// CLI arguments or the gRPC `test-forwarding:<k=v,...>` topic (#20372).
type TestForwardingSpec struct {
	Interface   string
	Src         netip.Addr
	Dst         netip.Addr
	Proto       uint8
	SrcPort     uint16
	DstPort     uint16
	SrcPortSet  bool
	DstPortSet  bool
	Application string
	Pairs       []string
}

// ParseForwardingProto parses a `test forwarding` protocol token (empty
// defaults to TCP/6) using the canonical named-protocol set shared across
// console, remote CLI, gRPC, and REST (#20372).
func ParseForwardingProto(p string) (uint8, error) {
	trimmed := strings.TrimSpace(p)
	switch strings.ToLower(trimmed) {
	case "", "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	case "icmp":
		return 1, nil
	case "icmpv6", "icmp6":
		return 58, nil
	case "gre":
		return 47, nil
	case "esp":
		return 50, nil
	default:
		n, err := strconv.Atoi(trimmed)
		if err != nil || n < 0 || n > 255 {
			return 0, fmt.Errorf("invalid protocol %q", p)
		}
		return uint8(n), nil
	}
}

// ParseTestForwardingArgs strictly parses `test forwarding` CLI arguments
// (key/value pairs). Duplicate selectors, unknown selectors, missing/empty
// values, reserved topic characters, invalid IPs/ports, and invalid protocols
// are all rejected uniformly across console and remote CLI (#20372).
func ParseTestForwardingArgs(args []string) (TestForwardingSpec, error) {
	var spec TestForwardingSpec
	var srcStr, dstStr, protoStr string
	seen := make(map[string]bool, 7)
	pairs := make([]string, 0, len(args)/2)

	for i := 0; i < len(args); i++ {
		k := args[i]
		if !isTestForwardingSelector(k) {
			return TestForwardingSpec{}, fmt.Errorf("unknown test forwarding selector %q (%s)", k, TestForwardingUsage)
		}
		if seen[k] {
			return TestForwardingSpec{}, fmt.Errorf("duplicate selector %q", k)
		}
		if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
			return TestForwardingSpec{}, fmt.Errorf("selector %q requires a value", k)
		}
		v := args[i+1]
		if strings.ContainsAny(v, ",= \t\r\n") {
			return TestForwardingSpec{}, fmt.Errorf("invalid value %q for selector %q", v, k)
		}
		i++
		seen[k] = true
		if err := applyTestForwardingKV(&spec, &srcStr, &dstStr, &protoStr, k, v); err != nil {
			return TestForwardingSpec{}, err
		}
		pairs = append(pairs, k+"="+v)
	}
	if err := finalizeTestForwardingSpec(&spec, srcStr, dstStr, protoStr); err != nil {
		return TestForwardingSpec{}, err
	}
	spec.Pairs = pairs
	return spec, nil
}

// TestForwardingSelectorPair is one ordered key=value selector decoded from a
// `test-forwarding:<rest>` topic payload, preserving the original spelling
// (#20882).
type TestForwardingSelectorPair struct {
	Key   string
	Value string
}

// DecodeTestForwardingTopicSelectors decodes and structurally validates the
// comma-separated `k=v` payload of a `test-forwarding:<rest>` ShowText topic.
// It is the single shared selector grammar used by both ParseTestForwardingTopic
// (execution) and argforms.TestForwardingForms (authorization form
// reconstruction), so empty components (leading/internal/trailing commas),
// duplicates, unknown keys, reserved characters, and missing mandatory
// selectors produce identical decisions across both consumers (#20882).
func DecodeTestForwardingTopicSelectors(rest string) ([]TestForwardingSelectorPair, error) {
	if rest == "" {
		return nil, fmt.Errorf("%s", TestForwardingUsage)
	}
	seen := make(map[string]bool, 7)
	var out []TestForwardingSelectorPair
	for _, kv := range strings.Split(rest, ",") {
		if kv == "" {
			return nil, fmt.Errorf("invalid test-forwarding selector %q", kv)
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" || seen[k] {
			return nil, fmt.Errorf("invalid test-forwarding selector %q", kv)
		}
		if !isTestForwardingSelector(k) {
			return nil, fmt.Errorf("unknown test-forwarding selector %q", k)
		}
		if strings.ContainsAny(v, ",= \t\r\n") {
			return nil, fmt.Errorf("invalid value %q for selector %q", v, k)
		}
		seen[k] = true
		out = append(out, TestForwardingSelectorPair{Key: k, Value: v})
	}
	if !seen["interface"] || !seen["source-ip"] || !seen["destination-ip"] {
		return nil, fmt.Errorf("%s", TestForwardingUsage)
	}
	return out, nil
}

// ParseTestForwardingTopic parses the comma-separated `k=v` payload of a gRPC
// `test-forwarding:<rest>` ShowText topic using the exact same strict grammar
// and protocol table as ParseTestForwardingArgs (#20372, #20882).
func ParseTestForwardingTopic(rest string) (TestForwardingSpec, error) {
	decoded, err := DecodeTestForwardingTopicSelectors(rest)
	if err != nil {
		return TestForwardingSpec{}, err
	}
	var spec TestForwardingSpec
	var srcStr, dstStr, protoStr string
	pairs := make([]string, 0, len(decoded))
	for _, p := range decoded {
		if err := applyTestForwardingKV(&spec, &srcStr, &dstStr, &protoStr, p.Key, p.Value); err != nil {
			return TestForwardingSpec{}, err
		}
		pairs = append(pairs, p.Key+"="+p.Value)
	}
	if err := finalizeTestForwardingSpec(&spec, srcStr, dstStr, protoStr); err != nil {
		return TestForwardingSpec{}, err
	}
	spec.Pairs = pairs
	return spec, nil
}

func isTestForwardingSelector(k string) bool {
	switch k {
	case "interface", "source-ip", "destination-ip", "protocol",
		"source-port", "destination-port", "application":
		return true
	default:
		return false
	}
}

func applyTestForwardingKV(spec *TestForwardingSpec, srcStr, dstStr, protoStr *string, k, v string) error {
	switch k {
	case "interface":
		spec.Interface = v
	case "source-ip":
		*srcStr = v
	case "destination-ip":
		*dstStr = v
	case "protocol":
		*protoStr = v
	case "source-port":
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("invalid source-port %q", v)
		}
		spec.SrcPort = uint16(n)
		spec.SrcPortSet = true
	case "destination-port":
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("invalid destination-port %q", v)
		}
		spec.DstPort = uint16(n)
		spec.DstPortSet = true
	case "application":
		spec.Application = v
	}
	return nil
}

func finalizeTestForwardingSpec(spec *TestForwardingSpec, srcStr, dstStr, protoStr string) error {
	if spec.Interface == "" || srcStr == "" || dstStr == "" {
		return fmt.Errorf("%s", TestForwardingUsage)
	}
	src, err := netip.ParseAddr(srcStr)
	if err != nil {
		return fmt.Errorf("invalid source-ip %q: %w", srcStr, err)
	}
	dst, err := netip.ParseAddr(dstStr)
	if err != nil {
		return fmt.Errorf("invalid destination-ip %q: %w", dstStr, err)
	}
	proto, err := ParseForwardingProto(protoStr)
	if err != nil {
		return err
	}
	spec.Src = src
	spec.Dst = dst
	spec.Proto = proto
	return nil
}
