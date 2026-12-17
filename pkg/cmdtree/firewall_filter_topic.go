package cmdtree

// #20670: reversible ShowText topic codec shared by the remote CLI encoder
// (cmd/cli/show.go), authorization form reconstruction (pkg/argforms), and both
// gRPC firewall filter handlers (pkg/grpcapi/server_show_firewall.go).
//
// Mirroring #6858 (cos_filter_topic.go): colons are legal identifier characters
// in firewall filter names (e.g. "branch:east", "branch:inet"), so raw
// concatenation into "<prefix><name>[:<family>]" collided with the trailing
// ":<family>" separator. Percent-escaping '%' and ':' inside the encoded name
// and family keeps ordinary names byte-identical to legacy wire strings while
// making every (name, family) tuple uniquely reversible and strictly canonical.

import "strings"

// FirewallFilterTopic encodes a firewall filter name and optional address
// family into a reversible ShowText topic of the form:
//
//	<prefix><escapedName>[:<escapedFamily>]
//
// where prefix is typically "firewall-filter:" or "firewall-effective-filter:".
func FirewallFilterTopic(prefix, name, family string) string {
	topic := prefix + escapeFirewallFilterTopicValue(name)
	if family != "" {
		topic += ":" + escapeFirewallFilterTopicValue(family)
	}
	return topic
}

// ParseFirewallFilterTopic strictly decodes a ShowText topic produced by
// FirewallFilterTopic (or an unambiguous legacy "<prefix><name>[:<family>]"
// topic) into its filter name and optional address family.
//
// It fails closed (ok=false) on prefix mismatch, empty name, extra unescaped
// colons, leading/trailing bare colons, raw whitespace/control bytes, or any
// percent sequence other than the canonical "%25" ('%') and "%3A" (':') escapes.
func ParseFirewallFilterTopic(topic, prefix string) (name, family string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(topic, prefix)
	if !hasPrefix || rest == "" {
		return "", "", false
	}
	if strings.Count(rest, ":") > 1 {
		return "", "", false
	}
	namePart, familyPart, hasFamily := strings.Cut(rest, ":")
	if hasFamily && (namePart == "" || familyPart == "") {
		return "", "", false
	}
	name, ok = unescapeFirewallFilterTopicValue(namePart)
	if !ok || name == "" {
		return "", "", false
	}
	if hasFamily {
		family, ok = unescapeFirewallFilterTopicValue(familyPart)
		if !ok || family == "" {
			return "", "", false
		}
	}
	return name, family, true
}

func escapeFirewallFilterTopicValue(v string) string {
	if strings.IndexAny(v, "%:") < 0 {
		return v
	}
	var b strings.Builder
	b.Grow(len(v) + 8)
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '%', ':':
			b.WriteByte('%')
			b.WriteByte(topicHexDigits[c>>4])
			b.WriteByte(topicHexDigits[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// unescapeFirewallFilterTopicValue strictly reverses
// escapeFirewallFilterTopicValue. Only canonical "%25" and "%3A" escapes are
// admitted; raw whitespace/control bytes and any other or malformed "%XX"
// sequences fail closed so wire tokens cannot smuggle whitespace or alias.
func unescapeFirewallFilterTopicValue(v string) (string, bool) {
	if v == "" {
		return "", false
	}
	hasPct := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= 0x20 || c == 0x7f {
			return "", false
		}
		if c == '%' {
			hasPct = true
		}
	}
	if !hasPct {
		return v, true
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		if v[i] != '%' {
			b.WriteByte(v[i])
			continue
		}
		if i+2 >= len(v) {
			return "", false
		}
		switch {
		case v[i+1] == '2' && v[i+2] == '5':
			b.WriteByte('%')
		case v[i+1] == '3' && v[i+2] == 'A':
			b.WriteByte(':')
		default:
			return "", false
		}
		i += 2
	}
	return b.String(), true
}
