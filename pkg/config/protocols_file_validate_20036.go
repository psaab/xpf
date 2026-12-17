package config

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const dpiProtocolsFileMaxLines = 4096

// validateProtocolsFileContent20036 parses an on-disk `protocols-file` using
// the exact match-expression grammar of pkg/appid.ParseProtocolsFile (#20036)
// and rejects any malformed atom or runtime-dropped `ip:`/`cidr:` prefix rule
// at strict commit. Because runtime loading discards the entire file on its
// first parse error, customNames/customCats are registered ONLY when the entire
// file parses cleanly with zero errors.
func validateProtocolsFileContent20036(path, content string, customNames, customCats map[string]bool) []string {
	return validateProtocolsFileContentWithState(path, content, customNames, customCats, nil)
}

func validateProtocolsFileContentWithState(path, content string, customNames, customCats map[string]bool, state *appIDAdmissionState) []string {
	if len(content) > dpiProtocolsFileMaxBytes {
		return []string{fmt.Sprintf("services application-identification protocols-file %q exceeds maximum size (%d bytes)", path, dpiProtocolsFileMaxBytes)}
	}
	var issues []string
	pendingNames := make(map[string]bool)
	pendingCats := make(map[string]bool)
	fileSeenAppID := make(map[AssignedAppID]string)
	fileOwnerDisplay := make(map[string]string)
	fileOwnerCategory := make(map[string]string)
	inlineCount := 0
	if state != nil {
		inlineCount = state.inlineCount
	}
	lookupOwner := func(id AssignedAppID) (lower string, display string, ok bool) {
		if state != nil {
			if l, exists := state.seenAppID[id]; exists {
				return l, state.ownerDisplay[l], true
			}
		}
		if l, exists := fileSeenAppID[id]; exists {
			return l, fileOwnerDisplay[l], true
		}
		return "", "", false
	}
	lookupCategory := func(lower string) (string, bool) {
		if state != nil {
			if c, exists := state.ownerCategory[lower]; exists {
				return c, true
			}
		}
		c, exists := fileOwnerCategory[lower]
		return c, exists
	}
	activeLines := 0
	compiledRules := 0

lineLoop:
	for idx, rawLine := range strings.Split(content, "\n") {
		lineNo := idx + 1
		if len(rawLine) > dpiProtocolsFileMaxLineBytes {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d exceeds maximum line length", path, lineNo))
			break
		}
		line := strings.TrimSpace(stripProtocolsFileComment(rawLine))
		if line == "" {
			continue
		}
		activeLines++
		if activeLines > dpiProtocolsFileMaxLines {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d exceeds maximum %d rules", path, lineNo, dpiProtocolsFileMaxLines))
			break
		}
		at := lastAtOutsideQuotes(line)
		if at < 0 {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d missing '@AppName'", path, lineNo))
			continue
		}
		lhs := strings.TrimSpace(line[:at])
		rhs := strings.TrimSpace(line[at+1:])
		if lhs == "" {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d has empty match expression", path, lineNo))
			continue
		}
		appName, cat := rhs, ""
		if n, c, ok := strings.Cut(rhs, ":"); ok {
			appName = strings.TrimSpace(n)
			cat = strings.TrimSpace(c)
		}
		if !isValidProtocolsFileAppName20036(appName) {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d has invalid application name %q", path, lineNo, appName))
			continue
		}
		if appName == ReservedApplicationName {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d application %q is reserved for the AppID unclassified-session sentinel (#20651)", path, lineNo, appName))
			continue
		}
		lowerName := strings.ToLower(appName)
		candID := CustomL7CandidateID(appName)
		effCat := effectiveDPICustomCategory(cat)
		lineOK := true
		if prevLower, prevDisplay, exists := lookupOwner(candID); exists && prevLower != lowerName {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d application %q collides with %q on custom L7 AppID %d; rename one application to preserve stable AppIDs (#20626)", path, lineNo, appName, prevDisplay, candID))
			lineOK = false
		}
		if prevCat, exists := lookupCategory(lowerName); exists && prevCat != effCat {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d application %q declares conflicting category %q (already associated with %q; #20631)", path, lineNo, appName, effCat, prevCat))
			lineOK = false
		}
		atoms := splitProtocolsFileCommasOutsideQuotes(lhs)
		for _, atom := range atoms {
			atom = strings.TrimSpace(atom)
			if atom == "" {
				issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d has empty comma-separated atom", path, lineNo))
				lineOK = false
				continue
			}
			compiledRules++
			totalRules := inlineCount + compiledRules
			if totalRules > MaxDPICustomApps {
				if inlineCount > 0 {
					issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d brings combined custom DPI signatures to %d (%d inline + %d file), exceeding shared limit %d (#20619)", path, lineNo, totalRules, inlineCount, compiledRules, MaxDPICustomApps))
				} else {
					issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d exceeds maximum %d compiled rules", path, lineNo, MaxDPICustomApps))
				}
				break lineLoop
			}
			if err := validateProtocolsFileAtom20036(atom); err != nil {
				issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d: %v", path, lineNo, err))
				lineOK = false
			}
		}
		if lineOK {
			if _, exists := fileSeenAppID[candID]; !exists {
				fileSeenAppID[candID] = lowerName
			}
			if _, exists := fileOwnerDisplay[lowerName]; !exists {
				fileOwnerDisplay[lowerName] = appName
			}
			if _, exists := fileOwnerCategory[lowerName]; !exists {
				fileOwnerCategory[lowerName] = effCat
			}
			pendingNames[lowerName] = true
			if lowerCat := strings.ToLower(cat); lowerCat != "" {
				pendingCats[lowerCat] = true
			}
		}
	}

	if len(issues) > 0 {
		return issues
	}
	for name := range pendingNames {
		customNames[name] = true
	}
	for cat := range pendingCats {
		customCats[cat] = true
	}
	return nil
}

func isValidProtocolsFileAppName20036(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func validateProtocolsFileAtom20036(atom string) error {
	kind, val, ok := strings.Cut(atom, ":")
	if !ok {
		return fmt.Errorf("malformed rule atom %q (expected kind:value)", atom)
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	val = strings.TrimSpace(val)
	if val == "" {
		return fmt.Errorf("empty value for rule %q", kind)
	}
	switch kind {
	case "tcp", "udp", "port":
		return validateProtocolsFilePortRange20036(val)
	case "host", "sni":
		pat, err := unquoteProtocolsFileVal20036(val)
		if err != nil {
			return err
		}
		return validateProtocolsFileHostPattern20036(pat)
	case "ip", "cidr":
		ipPart, portSpec := splitProtocolsFileIPPort20036(val)
		if err := validateProtocolsFileIPOrCIDR20036(ipPart); err != nil {
			return err
		}
		if portSpec != "" {
			if err := validateProtocolsFilePortRange20036(portSpec); err != nil {
				return err
			}
		}
		return fmt.Errorf("unsupported rule prefix %q: IP/CIDR rules are skipped by the runtime DPI snapshot builder (wire format carries no destination IP prefix; #20036)", kind)
	case "hex":
		clean := strings.TrimPrefix(strings.TrimSpace(val), "0x")
		if len(clean) < 2 || len(clean)%2 != 0 || len(clean) > 128 {
			return fmt.Errorf("invalid hex payload prefix %q", val)
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return fmt.Errorf("invalid hex payload prefix %q: %w", val, err)
		}
		return nil
	case "prefix", "payload":
		rawBytes, err := decodeProtocolsFileEscapedPrefix20036(val)
		if err != nil {
			return err
		}
		if len(rawBytes) == 0 || len(rawBytes) > 64 {
			return fmt.Errorf("payload prefix length %d out of range (1..=64)", len(rawBytes))
		}
		return nil
	default:
		return fmt.Errorf("unsupported rule prefix %q", kind)
	}
}

func validateProtocolsFilePortRange20036(spec string) error {
	if loStr, hiStr, ok := strings.Cut(spec, "-"); ok {
		lo, err := strconv.Atoi(strings.TrimSpace(loStr))
		if err != nil || lo < 1 || lo > 65535 {
			return fmt.Errorf("invalid port range start %q", loStr)
		}
		hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
		if err != nil || hi < 1 || hi > 65535 || lo > hi {
			return fmt.Errorf("invalid port range %q", spec)
		}
		return nil
	}
	p, err := strconv.Atoi(strings.TrimSpace(spec))
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port %q", spec)
	}
	return nil
}

func splitProtocolsFileIPPort20036(val string) (string, string) {
	if strings.HasPrefix(val, "[") {
		if inside, after, ok := strings.Cut(val[1:], "]"); ok {
			if port, hasPort := strings.CutPrefix(after, ":"); hasPort {
				return inside, port
			}
			return inside, ""
		}
	}
	if strings.Count(val, ":") == 1 {
		ipPart, portPart, _ := strings.Cut(val, ":")
		return ipPart, portPart
	}
	return val, ""
}

func validateProtocolsFileIPOrCIDR20036(spec string) error {
	if strings.Contains(spec, "/") {
		if _, err := netip.ParsePrefix(spec); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", spec, err)
		}
		return nil
	}
	if _, err := netip.ParseAddr(spec); err != nil {
		return fmt.Errorf("invalid IP %q: %w", spec, err)
	}
	return nil
}

func unquoteProtocolsFileVal20036(val string) (string, error) {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "\"") {
		if len(trimmed) < 2 || !strings.HasSuffix(trimmed, "\"") {
			return "", fmt.Errorf("unterminated quote in %q", val)
		}
		inner := trimmed[1 : len(trimmed)-1]
		if len(inner) == 0 || len(inner) > 255 {
			return "", fmt.Errorf("pattern length %d out of range (1..=255)", len(inner))
		}
		return inner, nil
	}
	if len(trimmed) == 0 || len(trimmed) > 255 {
		return "", fmt.Errorf("pattern length %d out of range (1..=255)", len(trimmed))
	}
	return trimmed, nil
}

// validateProtocolsFileHostPattern20036 mirrors pkg/appid.ValidateHostPattern
// and Rust HostPattern::parse (userspace-dp/src/dpi/catalog.rs) so any
// host:/sni: pattern that the runtime parser or Rust DPI catalog would reject
// (e.g. "foo*bar", "*", "**", ".", "*a*b*", "*.a*b") is rejected at strict
// commit with its line number (#20036, #20610).
func validateProtocolsFileHostPattern20036(raw string) error {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), ".")
	if len(trimmed) == 0 || len(trimmed) > 255 || trimmed == "*" {
		return fmt.Errorf("empty or wildcard-only host/SNI pattern %q", raw)
	}
	if strings.HasPrefix(trimmed, "*") && strings.HasSuffix(trimmed, "*") {
		inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		if len(inner) == 0 || strings.Contains(inner, "*") {
			return fmt.Errorf("invalid substring host/SNI pattern %q", raw)
		}
		return nil
	}
	if rest, ok := strings.CutPrefix(trimmed, "*."); ok {
		rest = strings.TrimLeft(rest, ".")
		if len(rest) == 0 || strings.Contains(rest, "*") {
			return fmt.Errorf("invalid suffix host/SNI pattern %q", raw)
		}
		return nil
	}
	if rest, ok := strings.CutPrefix(trimmed, "."); ok {
		if len(rest) == 0 || strings.Contains(rest, "*") {
			return fmt.Errorf("invalid leading-dot suffix host/SNI pattern %q", raw)
		}
		return nil
	}
	if strings.Contains(trimmed, "*") {
		return fmt.Errorf("unexpected wildcard in exact host/SNI pattern %q", raw)
	}
	return nil
}

func decodeProtocolsFileEscapedPrefix20036(val string) ([]byte, error) {
	inner, err := unquoteProtocolsFileVal20036(val)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(inner))
	for i := 0; i < len(inner); {
		if inner[i] == '\\' && i+3 < len(inner) && inner[i+1] == 'x' {
			b, err := hex.DecodeString(inner[i+2 : i+4])
			if err != nil {
				return nil, fmt.Errorf("invalid \\x escape in %q", val)
			}
			out = append(out, b[0])
			i += 4
		} else {
			out = append(out, inner[i])
			i++
		}
	}
	return out, nil
}

func splitProtocolsFileCommasOutsideQuotes(s string) []string {
	var parts []string
	inQuotes := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
