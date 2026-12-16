package appid

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/psaab/xpf/pkg/config"
)

const (
	// MaxProtocolsFileBytes bounds the maximum nDPI protocols-file read into memory.
	MaxProtocolsFileBytes = 256 * 1024
	// MaxProtocolsFileLines bounds non-empty rule lines processed per file.
	MaxProtocolsFileLines = 4096
	// MaxProtocolsFileLineBytes bounds any single line length in a protocols-file.
	MaxProtocolsFileLineBytes = 4096
)

// ProtocolsFileRule represents one parsed rule from an nDPI-compatible
// `protocols-file` (`#19812`).
type ProtocolsFileRule struct {
	AppName          string
	AppID            config.AssignedAppID
	Category         string
	IPProto          uint8
	DstPortLow       uint16
	DstPortHigh      uint16
	DstIPPrefix      string
	Hostnames        []string
	SNIPatterns      []string
	PayloadPrefixHex string
}

// LoadProtocolsFile reads and validates an nDPI-compatible custom protocols file
// from disk using O_NOFOLLOW|O_NONBLOCK, regular-file verification, and a strict
// io.LimitReader cap (prevents symlink TOCTOU, FIFO hangs, and OOM).
func LoadProtocolsFile(path string) ([]ProtocolsFileRule, error) {
	if strings.ContainsAny(path, "\x00\r\n") {
		return nil, fmt.Errorf("protocols-file %q contains forbidden control character", path)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("protocols-file %q must be an absolute path", path)
	}
	if strings.Contains(path, "..") {
		return nil, fmt.Errorf("protocols-file %q must not contain parent-dir traversal", path)
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open protocols-file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat protocols-file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("protocols-file %q must be a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxProtocolsFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read protocols-file %q: %w", path, err)
	}
	if len(raw) > MaxProtocolsFileBytes {
		return nil, fmt.Errorf("protocols-file %q exceeds maximum size (> %d bytes)", path, MaxProtocolsFileBytes)
	}
	return ParseProtocolsFile(string(raw))
}

// ParseProtocolsFile parses an nDPI-compatible custom protocols file string into
// validated ProtocolsFileRule entries matching Rust HostPattern::parse (#20269).
func ParseProtocolsFile(content string) ([]ProtocolsFileRule, error) {
	if len(content) > MaxProtocolsFileBytes {
		return nil, fmt.Errorf("protocols-file exceeds maximum size (%d > %d bytes)", len(content), MaxProtocolsFileBytes)
	}
	lines := strings.Split(content, "\n")
	var out []ProtocolsFileRule
	activeLines := 0
	for idx, rawLine := range lines {
		lineNo := idx + 1
		if len(rawLine) > MaxProtocolsFileLineBytes {
			return nil, fmt.Errorf("protocols-file line %d: exceeds maximum line length (%d > %d bytes)", lineNo, len(rawLine), MaxProtocolsFileLineBytes)
		}
		line := strings.TrimSpace(stripCommentOutsideQuotes(rawLine))
		if line == "" {
			continue
		}
		activeLines++
		if activeLines > MaxProtocolsFileLines {
			return nil, fmt.Errorf("protocols-file line %d: exceeds maximum %d rules", lineNo, MaxProtocolsFileLines)
		}
		lhs, rhs, ok := splitAtOutsideQuotes(line)
		if !ok {
			return nil, fmt.Errorf("protocols-file line %d: missing '@AppName' suffix", lineNo)
		}
		lhs = strings.TrimSpace(lhs)
		rhs = strings.TrimSpace(rhs)
		if lhs == "" {
			return nil, fmt.Errorf("protocols-file line %d: empty match expression", lineNo)
		}
		appName, category := rhs, DefaultDPICustomCategory
		if n, c, hasCat := strings.Cut(rhs, ":"); hasCat {
			appName = strings.TrimSpace(n)
			if trimmedCat := strings.TrimSpace(c); trimmedCat != "" {
				category = trimmedCat
			}
		}
		if !isValidProtocolsFileAppName(appName) {
			return nil, fmt.Errorf("protocols-file line %d: invalid application name %q", lineNo, appName)
		}
		appID := config.CustomL7CandidateID(appName)
		for _, atom := range splitCommasOutsideQuotes(lhs) {
			atom = strings.TrimSpace(atom)
			if atom == "" {
				return nil, fmt.Errorf("protocols-file line %d: empty comma-separated atom", lineNo)
			}
			if len(out) >= MaxDPICustomApps {
				return nil, fmt.Errorf("protocols-file line %d: exceeds maximum %d compiled rules", lineNo, MaxDPICustomApps)
			}
			r, err := parseProtocolsFileAtom(atom, appName, appID, category)
			if err != nil {
				return nil, fmt.Errorf("protocols-file line %d: %w", lineNo, err)
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func isValidProtocolsFileAppName(name string) bool {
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

func parseProtocolsFileAtom(atom, appName string, appID config.AssignedAppID, category string) (ProtocolsFileRule, error) {
	kind, val, ok := strings.Cut(atom, ":")
	if !ok {
		return ProtocolsFileRule{}, fmt.Errorf("malformed rule atom %q (expected kind:value)", atom)
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	val = strings.TrimSpace(val)
	if val == "" {
		return ProtocolsFileRule{}, fmt.Errorf("empty value for rule %q", kind)
	}
	rule := ProtocolsFileRule{
		AppName:  appName,
		AppID:    appID,
		Category: category,
	}
	switch kind {
	case "tcp", "udp", "port":
		if kind == "tcp" {
			rule.IPProto = 6
		} else if kind == "udp" {
			rule.IPProto = 17
		}
		lo, hi, err := parseProtocolsPortRange(val)
		if err != nil {
			return ProtocolsFileRule{}, err
		}
		rule.DstPortLow = lo
		rule.DstPortHigh = hi
	case "host":
		pat, err := unquoteProtocolsVal(val)
		if err != nil {
			return ProtocolsFileRule{}, err
		}
		if err := ValidateHostPattern(pat); err != nil {
			return ProtocolsFileRule{}, fmt.Errorf("invalid host pattern %q: %w", pat, err)
		}
		rule.Hostnames = []string{pat}
	case "sni":
		pat, err := unquoteProtocolsVal(val)
		if err != nil {
			return ProtocolsFileRule{}, err
		}
		if err := ValidateHostPattern(pat); err != nil {
			return ProtocolsFileRule{}, fmt.Errorf("invalid sni pattern %q: %w", pat, err)
		}
		rule.SNIPatterns = []string{pat}
	case "ip", "cidr":
		ipPart, portSpec := splitIPAndOptionalPort(val)
		if err := validateIPOrCIDR(ipPart); err != nil {
			return ProtocolsFileRule{}, err
		}
		rule.DstIPPrefix = ipPart
		if portSpec != "" {
			lo, hi, err := parseProtocolsPortRange(portSpec)
			if err != nil {
				return ProtocolsFileRule{}, err
			}
			rule.DstPortLow = lo
			rule.DstPortHigh = hi
		}
	case "hex":
		clean := strings.TrimPrefix(strings.TrimSpace(val), "0x")
		if len(clean) < 2 || len(clean)%2 != 0 || len(clean) > 128 {
			return ProtocolsFileRule{}, fmt.Errorf("invalid hex payload prefix %q", val)
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return ProtocolsFileRule{}, fmt.Errorf("invalid hex payload prefix %q: %w", val, err)
		}
		rule.PayloadPrefixHex = strings.ToLower(clean)
	case "prefix", "payload":
		rawBytes, err := decodeEscapedPrefix(val)
		if err != nil {
			return ProtocolsFileRule{}, err
		}
		if len(rawBytes) == 0 || len(rawBytes) > 64 {
			return ProtocolsFileRule{}, fmt.Errorf("payload prefix length %d out of range (1..=64)", len(rawBytes))
		}
		rule.PayloadPrefixHex = hex.EncodeToString(rawBytes)
	default:
		return ProtocolsFileRule{}, fmt.Errorf("unsupported rule prefix %q", kind)
	}
	return rule, nil
}

func parseProtocolsPortRange(spec string) (uint16, uint16, error) {
	if loStr, hiStr, ok := strings.Cut(spec, "-"); ok {
		lo, err := strconv.Atoi(strings.TrimSpace(loStr))
		if err != nil || lo < 1 || lo > 65535 {
			return 0, 0, fmt.Errorf("invalid port range start %q", loStr)
		}
		hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
		if err != nil || hi < 1 || hi > 65535 || lo > hi {
			return 0, 0, fmt.Errorf("invalid port range %q", spec)
		}
		return uint16(lo), uint16(hi), nil
	}
	p, err := strconv.Atoi(strings.TrimSpace(spec))
	if err != nil || p < 1 || p > 65535 {
		return 0, 0, fmt.Errorf("invalid port %q", spec)
	}
	return uint16(p), uint16(p), nil
}

func splitIPAndOptionalPort(val string) (string, string) {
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

func validateIPOrCIDR(spec string) error {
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

// ValidateHostPattern enforces the exact hostname/SNI pattern grammar accepted
// by Rust `HostPattern::parse` in `userspace-dp/src/dpi/catalog.rs` (#20269),
// preventing Go from accepting inert patterns (such as "**", "*.", or ".") that
// the dataplane would silently drop.
func ValidateHostPattern(raw string) error {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), ".")
	if len(trimmed) == 0 || len(trimmed) > 255 || trimmed == "*" {
		return fmt.Errorf("empty or wildcard-only host pattern")
	}
	if strings.HasPrefix(trimmed, "*") && strings.HasSuffix(trimmed, "*") {
		inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		if len(inner) == 0 || strings.Contains(inner, "*") {
			return fmt.Errorf("invalid substring host pattern")
		}
		return nil
	}
	if strings.HasPrefix(trimmed, "*.") {
		rest := strings.TrimLeft(trimmed[2:], ".")
		if len(rest) == 0 || strings.Contains(rest, "*") {
			return fmt.Errorf("invalid suffix host pattern")
		}
		return nil
	}
	if strings.HasPrefix(trimmed, ".") {
		rest := trimmed[1:]
		if len(rest) == 0 || strings.Contains(rest, "*") {
			return fmt.Errorf("invalid leading-dot suffix host pattern")
		}
		return nil
	}
	if strings.Contains(trimmed, "*") {
		return fmt.Errorf("unexpected wildcard in exact host pattern")
	}
	return nil
}

func unquoteProtocolsVal(val string) (string, error) {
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

func decodeEscapedPrefix(val string) ([]byte, error) {
	inner, err := unquoteProtocolsVal(val)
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

func stripCommentOutsideQuotes(line string) string {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case '#':
			if !inQuotes {
				return line[:i]
			}
		}
	}
	return line
}

func splitAtOutsideQuotes(line string) (string, string, bool) {
	inQuotes := false
	lastAt := -1
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case '@':
			if !inQuotes {
				lastAt = i
			}
		}
	}
	if lastAt < 0 {
		return "", "", false
	}
	return line[:lastAt], line[lastAt+1:], true
}

func splitCommasOutsideQuotes(s string) []string {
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
