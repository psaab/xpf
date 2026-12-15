package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	dpiMinPackets    = 1
	dpiMaxPackets    = 64
	dpiMinBytes      = 256
	dpiMaxBytes      = 262144
	dpiMaxCustomApps = MaxDPICustomApps
)

// isImplementedAppIDChild reports whether a child under
// `services application-identification` is compiled into runtime L7 DPI config
// rather than being an accepted-only Junos stub (#16079 / #19583).
func isImplementedAppIDChild(name string) bool {
	switch name {
	case "max-packets", "max-bytes", "pending-action", "protocols-file", "application":
		return true
	default:
		return false
	}
}

func isCustomAppFieldKeyword(tok string) bool {
	switch tok {
	case "category", "protocol", "destination-port", "hostname", "sni", "payload-prefix":
		return true
	default:
		return false
	}
}

// builtinL7DPIProtocolNames and builtinL7DPICategories mirror
// pkg/appid/dpi_catalog.go and userspace-dp/src/dpi/mod.rs.
var builtinL7DPIProtocolNames = map[string]bool{
	"tls": true, "ssl": true, "https": true, "junos:tls": true,
	"http": true, "junos:http": true,
	"http2": true, "h2": true, "junos:http2": true,
	"quic": true, "http3": true, "junos:quic": true,
	"dns": true, "junos:dns": true,
	"ssh": true, "junos:ssh": true,
	"wireguard": true, "wg": true, "junos:wireguard": true,
	"ntp": true, "junos:ntp": true,
	"bgp": true, "junos:bgp": true,
	"smtp": true, "junos:smtp": true,
	"redis": true, "junos:redis": true,
	"postgres": true, "postgresql": true, "junos:postgres": true,
	"mysql": true, "junos:mysql": true,
	"mqtt": true, "junos:mqtt": true,
	"kafka": true, "junos:kafka": true,
	"smb": true, "smb2": true, "cifs": true, "junos:smb": true,
	"ldap": true, "junos:ldap": true,
	"sip": true, "junos:sip": true,
	"rtmp": true, "junos:rtmp": true,
	"stun": true, "junos:stun": true,
	"snmp": true, "junos:snmp": true,
	"grpc": true, "junos:grpc": true,
	"doh": true, "junos:doh": true,
}

var builtinL7DPIBareProtocolNames = map[string]bool{
	"tls": true, "ssl": true, "https": true,
	"http":  true,
	"http2": true, "h2": true,
	"quic": true, "http3": true,
	"dns":       true,
	"ssh":       true,
	"wireguard": true, "wg": true,
	"ntp":      true,
	"bgp":      true,
	"smtp":     true,
	"redis":    true,
	"postgres": true, "postgresql": true,
	"mysql": true,
	"mqtt":  true,
	"kafka": true,
	"smb":   true, "smb2": true, "cifs": true,
	"ldap": true,
	"sip":  true,
	"rtmp": true,
	"stun": true,
	"snmp": true,
	"grpc": true,
	"doh":  true,
}

// isValidCustomAppProtocolHint reports whether raw is a supported custom
// application protocol hint matching pkg/dataplane/userspace/dpi_builder.go
// (`tcp`, `udp`) and userspace-dp/src/dpi/mod.rs (`L7Proto::from_name`) (#19633).
// Strips at most one `junos:` or `junos-` prefix and matches bare protocol
// names so doubly-prefixed tokens like `junos:junos:tls` are rejected.
func isValidCustomAppProtocolHint(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "tcp" || lower == "udp" {
		return true
	}
	if rest, ok := strings.CutPrefix(lower, "junos:"); ok {
		lower = rest
	} else if rest, ok := strings.CutPrefix(lower, "junos-"); ok {
		lower = rest
	}
	return builtinL7DPIBareProtocolNames[lower]
}

var builtinL7DPICategories = map[string]bool{
	"any": true, "encrypted": true, "web": true, "infrastructure": true,
	"remote-access": true, "vpn": true, "routing": true, "mail": true,
	"database": true, "iot": true, "messaging": true, "file-sharing": true,
	"directory": true, "voip": true, "media": true, "custom": true,
}

type appIDCompiler struct {
	cfg *AppIDConfig
}

func (c *appIDCompiler) ensureCfg() *AppIDConfig {
	if c.cfg == nil {
		c.cfg = &AppIDConfig{}
	}
	return c.cfg
}

func (c *appIDCompiler) ensureCustomApp(name string) *AppIDCustomApp {
	cfg := c.ensureCfg()
	if cfg.CustomApps == nil {
		cfg.CustomApps = make(map[string]*AppIDCustomApp)
	}
	app, ok := cfg.CustomApps[name]
	if !ok {
		app = &AppIDCustomApp{Name: name}
		cfg.CustomApps[name] = app
	}
	return app
}

func (c *appIDCompiler) applyCustomAppField(app *AppIDCustomApp, field string, vals []string) {
	if app == nil || len(vals) == 0 {
		return
	}
	last := strings.TrimSpace(vals[len(vals)-1])
	switch field {
	case "category":
		app.Category = last
	case "protocol":
		app.Protocol = strings.ToLower(last)
	case "destination-port":
		p, err := strconv.Atoi(last)
		if err != nil || p < 1 || p > 65535 {
			c.ensureCfg().parseErrors = append(c.ensureCfg().parseErrors,
				fmt.Sprintf("services application-identification application %q destination-port %q must be 1..65535", app.Name, last))
			return
		}
		app.DestinationPort = p
	case "hostname":
		app.Hostnames = append(app.Hostnames, vals...)
	case "sni":
		app.SNIs = append(app.SNIs, vals...)
	case "payload-prefix":
		app.PayloadPrefix = last
	}
}

func (c *appIDCompiler) applyCustomAppTokenRun(app *AppIDCustomApp, tokens []string) {
	for i := 0; i < len(tokens); {
		field := tokens[i]
		if !isCustomAppFieldKeyword(field) {
			i++
			continue
		}
		i++
		switch field {
		case "hostname", "sni":
			start := i
			for i < len(tokens) && !isCustomAppFieldKeyword(tokens[i]) {
				i++
			}
			if i > start {
				c.applyCustomAppField(app, field, tokens[start:i])
			}
		default:
			if i < len(tokens) {
				c.applyCustomAppField(app, field, tokens[i:i+1])
				i++
			}
		}
	}
}

func (c *appIDCompiler) compileCustomAppBody(app *AppIDCustomApp, prop *Node) {
	if prop == nil {
		return
	}
	if len(prop.Keys) > 2 && isCustomAppFieldKeyword(prop.Name()) {
		c.applyCustomAppTokenRun(app, prop.Keys)
		for _, child := range prop.Children {
			c.applyCustomAppField(app, child.Name(), firewallMatchValues(child))
		}
		return
	}
	c.applyCustomAppField(app, prop.Name(), firewallMatchValues(prop))
}

func (c *appIDCompiler) compileCustomAppNode(appNode *Node, appSchema *schemaNode) {
	if appNode == nil {
		return
	}
	if len(appNode.Keys) < 2 {
		for _, named := range appNode.Children {
			if len(named.Keys) == 0 {
				continue
			}
			app := c.ensureCustomApp(named.Keys[0])
			if len(named.Keys) >= 3 {
				c.applyCustomAppTokenRun(app, named.Keys[1:])
			}
			for _, prop := range hoistAndSplitRun8939(named.Children, appSchema) {
				c.compileCustomAppBody(app, prop)
			}
		}
		return
	}
	app := c.ensureCustomApp(appNode.Keys[1])
	if len(appNode.Keys) >= 4 {
		c.applyCustomAppTokenRun(app, appNode.Keys[2:])
	}
	for _, prop := range hoistAndSplitRun8939(appNode.Children, appSchema) {
		c.compileCustomAppBody(app, prop)
	}
}

func (c *appIDCompiler) applyTokens(tokens []string) {
	for i := 0; i < len(tokens); {
		switch tokens[i] {
		case "max-packets":
			if i+1 < len(tokens) {
				v, err := strconv.Atoi(tokens[i+1])
				if err != nil {
					c.ensureCfg().parseErrors = append(c.ensureCfg().parseErrors,
						fmt.Sprintf("services application-identification max-packets %q must be an integer (%d..%d)", tokens[i+1], dpiMinPackets, dpiMaxPackets))
				} else {
					c.ensureCfg().MaxPackets = v
				}
				i += 2
			} else {
				i++
			}
		case "max-bytes":
			if i+1 < len(tokens) {
				v, err := strconv.Atoi(tokens[i+1])
				if err != nil {
					c.ensureCfg().parseErrors = append(c.ensureCfg().parseErrors,
						fmt.Sprintf("services application-identification max-bytes %q must be an integer (%d..%d)", tokens[i+1], dpiMinBytes, dpiMaxBytes))
				} else {
					c.ensureCfg().MaxBytes = v
				}
				i += 2
			} else {
				i++
			}
		case "pending-action":
			if i+1 < len(tokens) {
				c.ensureCfg().PendingAction = strings.ToLower(strings.TrimSpace(tokens[i+1]))
				i += 2
			} else {
				i++
			}
		case "protocols-file":
			if i+1 < len(tokens) {
				c.ensureCfg().ProtocolsFile = strings.TrimSpace(tokens[i+1])
				i += 2
			} else {
				i++
			}
		case "application":
			if i+1 < len(tokens) {
				app := c.ensureCustomApp(tokens[i+1])
				if i+2 < len(tokens) {
					c.applyCustomAppTokenRun(app, tokens[i+2:])
				}
				return
			}
			i++
		default:
			i++
		}
	}
}

// compileServicesAppID compiles `services application-identification` presence,
// DPI budget parameters, and custom L7 application signature overlays (#19583).
func compileServicesAppID(servicesNode *Node, svc *ServicesConfig) {
	if servicesNode == nil || svc == nil {
		return
	}
	var appIDNodes []*Node
	for _, child := range servicesNode.Children {
		if child.Name() == "application-identification" {
			appIDNodes = append(appIDNodes, child)
		}
	}
	packedPresence := len(servicesNode.Keys) > 1 && servicesNode.Keys[1] == "application-identification"
	if len(appIDNodes) == 0 && !packedPresence {
		return
	}
	svc.ApplicationIdentification = true

	comp := &appIDCompiler{}
	appIDSchema := schemaForPath("services", "application-identification")
	appSchema := schemaForPath("services", "application-identification", "application")

	if packedPresence && len(servicesNode.Keys) > 2 {
		comp.applyTokens(servicesNode.Keys[2:])
	}
	for _, n := range appIDNodes {
		if len(n.Keys) > 1 {
			comp.applyTokens(n.Keys[1:])
		}
		for _, sub := range hoistAndSplitRun8939(n.Children, appIDSchema) {
			switch sub.Name() {
			case "max-packets", "max-bytes", "pending-action", "protocols-file":
				if len(sub.Keys) > 2 {
					comp.applyTokens(sub.Keys)
				} else {
					comp.applyTokens([]string{sub.Name(), nodeVal(sub)})
				}
			case "application":
				comp.compileCustomAppNode(sub, appSchema)
			}
		}
	}
	if comp.cfg != nil {
		svc.AppID = comp.cfg
	}
}

// validateServicesAppID validates `services application-identification` bounds,
// custom L7 signatures, and policy/filter dynamic-application references (#19583).
// Strict compiles return the first error; tolerant loads return warnings.
func validateServicesAppID(cfg *Config, tolerant bool) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}
	var issues []string
	customNames := map[string]bool{}
	customCats := map[string]bool{}
	if cfg.Services.AppID != nil {
		issues = append(issues, validateAppIDConfigBlock(cfg.Services.AppID, customNames, customCats)...)
	}
	issues = append(issues, validatePolicyAppIDRefs(cfg, customNames, customCats)...)
	issues = append(issues, validateFilterAppIDRefs(cfg, customNames, customCats)...)
	if len(issues) == 0 {
		return nil, nil
	}
	if tolerant {
		return issues, nil
	}
	return nil, fmt.Errorf("%s", issues[0])
}

func validateAppIDConfigBlock(appCfg *AppIDConfig, customNames, customCats map[string]bool) []string {
	var issues []string
	issues = append(issues, appCfg.parseErrors...)
	if appCfg.MaxPackets != 0 && (appCfg.MaxPackets < dpiMinPackets || appCfg.MaxPackets > dpiMaxPackets) {
		issues = append(issues, fmt.Sprintf("services application-identification max-packets %d out of range (%d..%d)", appCfg.MaxPackets, dpiMinPackets, dpiMaxPackets))
	}
	if appCfg.MaxBytes != 0 && (appCfg.MaxBytes < dpiMinBytes || appCfg.MaxBytes > dpiMaxBytes) {
		issues = append(issues, fmt.Sprintf("services application-identification max-bytes %d out of range (%d..%d)", appCfg.MaxBytes, dpiMinBytes, dpiMaxBytes))
	}
	if appCfg.PendingAction != "" && appCfg.PendingAction != "permit" && appCfg.PendingAction != "deny" {
		issues = append(issues, fmt.Sprintf("services application-identification pending-action %q must be \"permit\" or \"deny\"", appCfg.PendingAction))
	}
	if appCfg.ProtocolsFile != "" {
		if strings.ContainsAny(appCfg.ProtocolsFile, "\x00\r\n") || strings.Contains(appCfg.ProtocolsFile, "..") {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q contains forbidden path sequence or control character", appCfg.ProtocolsFile))
		} else if !filepath.IsAbs(appCfg.ProtocolsFile) {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q must be an absolute path", appCfg.ProtocolsFile))
		} else {
			issues = append(issues, validateProtocolsFileIfPresent(appCfg.ProtocolsFile, customNames, customCats)...)
		}
	}
	if len(appCfg.CustomApps) > dpiMaxCustomApps {
		issues = append(issues, fmt.Sprintf("services application-identification defines %d custom applications, exceeding limit %d", len(appCfg.CustomApps), dpiMaxCustomApps))
	}
	names := make([]string, 0, len(appCfg.CustomApps))
	for name := range appCfg.CustomApps {
		names = append(names, name)
	}
	sort.Strings(names)
	seenNorm := make(map[string]string, len(names))
	seenAppID := make(map[AssignedAppID]string, len(names))
	for _, name := range names {
		app := appCfg.CustomApps[name]
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			issues = append(issues, fmt.Sprintf("services application-identification application %q must have a non-empty name", name))
			continue
		}
		if builtinL7DPIProtocolNames[lower] {
			issues = append(issues, fmt.Sprintf("services application-identification application %q collides with built-in L7 protocol name", name))
		}
		if prev, dup := seenNorm[lower]; dup {
			issues = append(issues, fmt.Sprintf("services application-identification application %q duplicates %q after case-folding", name, prev))
		} else {
			seenNorm[lower] = name
			candID := CustomL7CandidateID(name)
			if prev, dup := seenAppID[candID]; dup {
				issues = append(issues, fmt.Sprintf("services application-identification application %q collides with %q on custom L7 AppID %d; rename one application to preserve stable AppIDs", name, prev, candID))
			} else {
				seenAppID[candID] = name
			}
		}
		customNames[lower] = true
		if app == nil {
			continue
		}
		if cat := strings.ToLower(strings.TrimSpace(app.Category)); cat != "" {
			customCats[cat] = true
		}
		if app.Protocol != "" && !isValidCustomAppProtocolHint(app.Protocol) {
			issues = append(issues, fmt.Sprintf("services application-identification application %q protocol %q is not a supported L4/L7 protocol hint", name, app.Protocol))
		}
		if app.DestinationPort < 0 || app.DestinationPort > 65535 {
			issues = append(issues, fmt.Sprintf("services application-identification application %q destination-port %d out of range (1..65535)", name, app.DestinationPort))
		}
		if app.PayloadPrefix != "" {
			clean := strings.TrimPrefix(strings.TrimSpace(app.PayloadPrefix), "0x")
			if len(clean) < 2 || len(clean)%2 != 0 || len(clean) > 128 {
				issues = append(issues, fmt.Sprintf("services application-identification application %q payload-prefix %q must be 2..128 even hex characters", name, app.PayloadPrefix))
			} else if _, err := hex.DecodeString(clean); err != nil {
				issues = append(issues, fmt.Sprintf("services application-identification application %q payload-prefix %q is not valid hex", name, app.PayloadPrefix))
			}
		}
		if app.Protocol == "" && app.DestinationPort == 0 && len(app.Hostnames) == 0 && len(app.SNIs) == 0 && app.PayloadPrefix == "" {
			issues = append(issues, fmt.Sprintf("services application-identification application %q must specify at least one signature criterion (protocol, destination-port, hostname, sni, or payload-prefix)", name))
		}
	}
	return issues
}

func isValidDynamicAppRef(token string, customNames map[string]bool) bool {
	lower := strings.ToLower(strings.TrimSpace(token))
	if lower == "" {
		return false
	}
	if lower == "any" || lower == "none" || lower == "unknown" {
		return true
	}
	if strings.HasPrefix(lower, "sni:") || strings.HasPrefix(lower, "host:") {
		return len(strings.TrimSpace(lower[strings.IndexByte(lower, ':')+1:])) > 0
	}
	if builtinL7DPIProtocolNames[lower] || customNames[lower] {
		return true
	}
	if stripped := strings.TrimPrefix(lower, "junos:"); builtinL7DPIProtocolNames[stripped] {
		return true
	}
	return false
}

func validatePolicyAppIDRefs(cfg *Config, customNames, customCats map[string]bool) []string {
	var issues []string
	checkPol := func(scope string, pol *Policy) {
		if pol == nil {
			return
		}
		hasDyn := len(pol.Match.DynamicApplications) > 0 || len(pol.Match.ApplicationCategories) > 0
		if hasDyn && !cfg.Services.ApplicationIdentification {
			issues = append(issues, fmt.Sprintf("security policy %s %q uses dynamic-application/application-category but `services application-identification` is not enabled", scope, pol.Name))
			return
		}
		for _, da := range pol.Match.DynamicApplications {
			if !isValidDynamicAppRef(da, customNames) {
				issues = append(issues, fmt.Sprintf("security policy %s %q references unknown dynamic-application %q", scope, pol.Name, da))
			}
		}
		for _, cat := range pol.Match.ApplicationCategories {
			lower := strings.ToLower(strings.TrimSpace(cat))
			if !builtinL7DPICategories[lower] && !customCats[lower] {
				issues = append(issues, fmt.Sprintf("security policy %s %q references unknown application-category %q", scope, pol.Name, cat))
			}
		}
		if pol.CoSForwardingClass != "" && len(cfg.ClassOfService.ForwardingClasses) > 0 {
			if _, ok := cfg.ClassOfService.ForwardingClasses[pol.CoSForwardingClass]; !ok {
				issues = append(issues, fmt.Sprintf("security policy %s %q references undefined forwarding-class %q", scope, pol.Name, pol.CoSForwardingClass))
			}
		}
		if pol.PBRRoutingInstance != "" && pol.PBRRoutingInstance != "default" && pol.PBRRoutingInstance != "master" {
			found := false
			for _, ri := range cfg.RoutingInstances {
				if ri != nil && ri.Name == pol.PBRRoutingInstance {
					found = true
					break
				}
			}
			if !found {
				issues = append(issues, fmt.Sprintf("security policy %s %q references undefined routing-instance %q", scope, pol.Name, pol.PBRRoutingInstance))
			}
		}
	}
	for _, zpp := range cfg.Security.Policies {
		scope := fmt.Sprintf("from-zone %s to-zone %s", zpp.FromZone, zpp.ToZone)
		for _, pol := range zpp.Policies {
			checkPol(scope, pol)
		}
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		checkPol("global", pol)
	}
	return issues
}

func validateFilterAppIDRefs(cfg *Config, customNames, customCats map[string]bool) []string {
	var issues []string
	checkFamily := func(family string, filters map[string]*FirewallFilter) {
		names := make([]string, 0, len(filters))
		for n := range filters {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, fname := range names {
			f := filters[fname]
			if f == nil {
				continue
			}
			for _, term := range f.Terms {
				if term == nil {
					continue
				}
				hasDyn := len(term.DynamicApplications) > 0 || len(term.ApplicationCategories) > 0
				if !hasDyn {
					continue
				}
				if !cfg.Services.ApplicationIdentification {
					issues = append(issues, fmt.Sprintf("firewall family %s filter %q term %q uses dynamic-application/application-category but `services application-identification` is not enabled", family, fname, term.Name))
					continue
				}
				for _, da := range term.DynamicApplications {
					if !isValidDynamicAppRef(da, customNames) {
						issues = append(issues, fmt.Sprintf("firewall family %s filter %q term %q references unknown dynamic-application %q", family, fname, term.Name, da))
					}
				}
				for _, cat := range term.ApplicationCategories {
					lower := strings.ToLower(strings.TrimSpace(cat))
					if !builtinL7DPICategories[lower] && !customCats[lower] {
						issues = append(issues, fmt.Sprintf("firewall family %s filter %q term %q references unknown application-category %q", family, fname, term.Name, cat))
					}
				}
			}
		}
	}
	checkFamily("inet", cfg.Firewall.FiltersInet)
	checkFamily("inet6", cfg.Firewall.FiltersInet6)
	return issues
}

const (
	dpiProtocolsFileMaxBytes     = 256 * 1024
	dpiProtocolsFileMaxLineBytes = 4096
)

// validateProtocolsFileIfPresent safely opens an on-disk `protocols-file`
// (rejecting symlinks, non-regular files, and >256 KiB inputs) and registers
// its declared `@AppName[:category]` entries into customNames/customCats so
// dynamic-application and application-category policies validate cleanly (#19812).
func validateProtocolsFileIfPresent(path string, customNames, customCats map[string]bool) []string {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return []string{fmt.Sprintf("services application-identification protocols-file %q: %v", path, err)}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return []string{fmt.Sprintf("services application-identification protocols-file %q: %v", path, err)}
	}
	if !info.Mode().IsRegular() {
		return []string{fmt.Sprintf("services application-identification protocols-file %q must be a regular file", path)}
	}
	raw, err := io.ReadAll(io.LimitReader(f, dpiProtocolsFileMaxBytes+1))
	if err != nil {
		return []string{fmt.Sprintf("services application-identification protocols-file %q: %v", path, err)}
	}
	if len(raw) > dpiProtocolsFileMaxBytes {
		return []string{fmt.Sprintf("services application-identification protocols-file %q exceeds maximum size (%d bytes)", path, dpiProtocolsFileMaxBytes)}
	}
	var issues []string
	for idx, rawLine := range strings.Split(string(raw), "\n") {
		if len(rawLine) > dpiProtocolsFileMaxLineBytes {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d exceeds maximum line length", path, idx+1))
			break
		}
		line := strings.TrimSpace(stripProtocolsFileComment(rawLine))
		if line == "" {
			continue
		}
		at := lastAtOutsideQuotes(line)
		if at < 0 {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d missing '@AppName'", path, idx+1))
			continue
		}
		rhs := strings.TrimSpace(line[at+1:])
		appName, cat := rhs, ""
		if n, c, ok := strings.Cut(rhs, ":"); ok {
			appName = strings.TrimSpace(n)
			cat = strings.TrimSpace(c)
		}
		lowerName := strings.ToLower(appName)
		if lowerName == "" {
			issues = append(issues, fmt.Sprintf("services application-identification protocols-file %q line %d has empty application name", path, idx+1))
			continue
		}
		customNames[lowerName] = true
		if lowerCat := strings.ToLower(cat); lowerCat != "" {
			customCats[lowerCat] = true
		}
	}
	return issues
}

func stripProtocolsFileComment(line string) string {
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

func lastAtOutsideQuotes(line string) int {
	inQuotes := false
	last := -1
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case '@':
			if !inQuotes {
				last = i
			}
		}
	}
	return last
}
