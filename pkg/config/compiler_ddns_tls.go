package config

import "strings"

// DDNSCredentialBearing reports whether an HTTP DDNS provider attaches
// credentials to its update requests — Basic auth (dyndns2/generic), a query or
// bearer token (DuckDNS/Cloudflare), or SigV4 (Route 53). Such a backend must
// only ever talk to an https:// endpoint (#4861); an rfc2136 backend (DNS, not
// HTTP) and an unknown backend are false. For the generic templated backend the
// credential may be Basic auth (typed username/password), an inadyn %u/%p
// specifier embedded in the url-template, a LITERAL "user:secret@host"
// userinfo written directly into the template authority (#5471), a credential
// in the dyndns2 server URL userinfo, or a literal credential-named token in
// the generic template query/path (#14386/#14439) — those forms must classify
// as credentialed or the http-vs-https gate would let them leak in cleartext.
// A bare path segment ("/update/SECRET") is intentionally NOT flagged: the
// backend documents credential channels as userinfo or query only, and no
// precise detector exists for bare segments without heuristics that would
// break the pinned non-credentialed http:// acceptance.
func DDNSCredentialBearing(p *DDNSProvider) bool {
	if p == nil {
		return false
	}
	if DDNSCredentialBearingFields(p.Backend, p.Username, p.Password.Reveal(), p.Server, p.URLTemplate) {
		return true
	}
	switch p.Backend {
	case "duckdns", "cloudflare":
		return p.APIToken.Reveal() != ""
	case "route53":
		return p.AWSAccessKeyID != "" || p.AWSSecretAccessKey.Reveal() != ""
	}
	return false
}

// DDNSCredentialBearingFields reports whether the dyndns2 or generic HTTP
// fields carried by a live backend attach credentials. The issuance path uses
// this same predicate after a backend has been built and no longer holds its
// source DDNSProvider. Other HTTP backend credential kinds (API tokens and
// SigV4 keys) are covered by DDNSCredentialBearing at construction.
func DDNSCredentialBearingFields(backend, user, pass, server, urlTemplate string) bool {
	switch backend {
	case "dyndns2":
		return user != "" || pass != "" ||
			ddnsTemplateAuthorityHasUserinfo(server)
	case "generic":
		return user != "" || pass != "" ||
			strings.Contains(urlTemplate, "%u") || strings.Contains(urlTemplate, "%p") ||
			ddnsTemplateAuthorityHasUserinfo(urlTemplate) ||
			DDNSTemplateCarriesLiteralToken(urlTemplate)
	}
	return false
}

// DDNSTemplateCarriesLiteralToken reports whether a generic url-template
// carries ANY literal query value (#15225 A40-03, widening
// #14386/#14439): a fixed credential key-name list misses pass=, key=,
// api-token=, pwd=, p= and every provider-specific spelling, and any
// literal query value on an http:// template is operator-supplied data
// sent in cleartext — the safe rule is that a literal query value counts
// as credential-carrying. A value counts as literal when, after removing
// every recognised renderGenericURL specifier (%h/%i/%u/%p/%%), any byte
// remains (#16573, #19569): a percent-escaped token such
// as %2B%2F%3D is NOT a specifier — renderGenericURL transmits unknown
// %x verbatim, so the escaped credential goes out unchanged in
// cleartext. Likewise nothing expands {{...}}; renderGenericURL transmits
// braces and enclosed bytes verbatim, so {{SECRET}} is literal (#19569). A keyless query component counts as literal only when it
// contains such an escaped/unknown '%' sequence (?%2B%2F%3D carries the
// escaped token with no key at all); a plain keyless flag (?flag) is a
// pinned value-less control and stays unflagged. Bare path segments
// ("/update/SECRET") are intentionally not flagged, while
// credential-NAMED path pairs ("/update/token=SECRET", #14439) still
// are — see DDNSCredentialBearing and the pinned controls.
func DDNSTemplateCarriesLiteralToken(tmpl string) bool {
	tmpl = strings.TrimSpace(tmpl)
	if i := strings.Index(tmpl, "#"); i >= 0 {
		tmpl = tmpl[:i]
	}
	authStart := 0
	if i := strings.Index(tmpl, "://"); i >= 0 {
		authStart = i + len("://")
	}
	authEnd := len(tmpl)
	for j := authStart; j < len(tmpl); j++ {
		if c := tmpl[j]; c == '/' || c == '?' {
			authEnd = j
			break
		}
	}
	rest := tmpl[authEnd:]
	path, query := rest, ""
	if i := strings.Index(rest, "?"); i >= 0 {
		path, query = rest[:i], rest[i+1:]
	}
	isLiteral := func(v string) bool {
		return ddnsTemplateValueHasLiteral(v)
	}
	isCredKey := func(k string) bool {
		switch strings.ToLower(k) {
		case "token", "access-token", "access_token", "accesstoken",
			"api-key", "api_key", "apikey", "auth", "auth-key", "authkey",
			"password", "passwd", "secret", "session-key", "sessionkey":
			return true
		}
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.Index(seg, "="); i > 0 && isCredKey(seg[:i]) && isLiteral(seg[i+1:]) {
			return true
		}
	}
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		if i := strings.Index(pair, "="); i >= 0 {
			if i > 0 {
				if isLiteral(pair[i+1:]) {
					return true
				}
			} else if v := pair[i+1:]; v != "" && strings.Contains(v, "%") && isLiteral(v) {
				// Empty-key escaped value (= %2B...): the escaped-token cell
				// with no key. A plain =value was unflagged pre-#16573.
				return true
			}
		} else if strings.Contains(pair, "%") && isLiteral(pair) {
			// Keyless escaped component (?%2B%2F%3D): the escaped token
			// with no key at all. A plain keyless flag (?flag) and a
			// specifier-only component (?%h) stay unflagged (pinned).
			return true
		}
	}
	return false
}

// ddnsTemplateValueHasLiteral reports whether a template value carries any
// literal byte after removing recognised renderGenericURL specifiers.
// Recognised specifiers are %h, %i, %u, %p and %% (pkg/ddns renderGenericURL).
// Any other byte — including unknown %x sequences, percent-escapes such as
// %2B/%2F/%3D, a trailing '%', and brace-wrapped values such as "{{SECRET}}"
// (nothing expands "{{...}}"; renderGenericURL transmits braces and their
// contents verbatim, #19569) — is transmitted verbatim, hence literal.
func ddnsTemplateValueHasLiteral(v string) bool {
	for i := 0; i < len(v); {
		if v[i] == '%' && i+1 < len(v) {
			switch v[i+1] {
			case 'h', 'i', 'u', 'p', '%':
				i += 2
				continue
			}
		}
		return true
	}
	return false
}

// ddnsTemplateAuthorityHasUserinfo reports whether a generic url-template's
// AUTHORITY carries a nonempty userinfo ("user:pass@" or "user@" before the
// host) — a LITERAL embedded credential (#5471). The %u/%p specifier form is
// already handled by DDNSCredentialBearingFields; this catches the literal
// "user:secret@host" case, which has none of those markers.
//
// The authority is the network location: it begins after "://" for a scheme'd
// template, or at index 0 for a schemeless one, and ends at the first '/', '?'
// or '#'. Bounding the '@' scan to the authority is what keeps an '@' in a PATH
// ("host/p@th") or QUERY ("host?x=a@b") from being misread as userinfo — the
// same authority-bounded logic as RedactURL (#5464/#5458). The template is
// TrimSpace'd first to stay in lockstep with the runtime gate and the other
// template validators (which trim). Scheme/host may themselves contain inadyn
// %h/%i specifiers; the scan is byte-based so it tolerates them.
//
// Only a nonempty userinfo counts: an empty userinfo ("@host", '@' at the start
// of the authority) is not a credential.
func ddnsTemplateAuthorityHasUserinfo(tmpl string) bool {
	tmpl = strings.TrimSpace(tmpl)
	authStart := 0
	if i := strings.Index(tmpl, "://"); i >= 0 {
		authStart = i + len("://")
	}
	authEnd := len(tmpl)
	for j := authStart; j < len(tmpl); j++ {
		if c := tmpl[j]; c == '/' || c == '?' || c == '#' {
			authEnd = j
			break
		}
	}
	authority := tmpl[authStart:authEnd]
	// A nonempty userinfo requires at least one character before the last '@'
	// within the authority; '@' at index 0 (empty userinfo) does not count.
	return strings.LastIndex(authority, "@") > 0
}

// ddnsPlaintextCredentialEndpoint reports the operator-supplied endpoint field
// (server / url-template / checkip-url) and value when it carries an explicit
// non-https scheme that must not be plaintext.
//
// server / url-template are gated only for a CREDENTIALED HTTP DDNS backend
// (#4861): an explicit http:// (or any non-https scheme) endpoint would carry
// the update credential in cleartext.
//
// checkip-url is gated UNCONDITIONALLY (#14372): it carries no update
// credential, but its response is an unauthenticated ORACLE — Surface A
// trusts it as this firewall's public address and publishes it as the DNS
// record, so a spoofed plaintext response controls the published record
// (and an API key embedded in the URL leaks in cleartext on every probe).
// The credentialed-only condition therefore does not apply to it.
//
// A bare host with no scheme is fine — every HTTP backend composes it over
// https — so only an explicit non-https scheme is flagged. Returns bad=false
// for an https/empty/bare endpoint (and, for server/url-template, for a
// non-credentialed backend).
//
// Scheme extraction is the substring before "://" compared case-insensitively
// (RFC 3986 §3.1), string-based rather than url.Parse-based because a generic
// url-template legitimately embeds %h/%i/%u/%p specifiers (and a userinfo
// credential) that make url.Parse mangle or reject the value — the same reason
// validateGenericURLTemplate is string-based.
func ddnsPlaintextCredentialEndpoint(p *DDNSProvider) (field, value string, bad bool) {
	check := func(field, s string) (string, string, bool) {
		s = strings.TrimSpace(s)
		if s == "" {
			return "", "", false
		}
		i := strings.Index(s, "://")
		if i < 0 {
			// Bare host (no scheme) → composed over https by the backend.
			return "", "", false
		}
		if !strings.EqualFold(s[:i], "https") {
			return field, s, true
		}
		return "", "", false
	}
	// checkip-url first and unconditional (#14372): even when the backend
	// carries no credential at all, a plaintext checkip response is trusted
	// as the published address.
	if f, v, b := check("checkip-url", p.CheckIPURL); b {
		return f, v, true
	}
	if !DDNSCredentialBearing(p) {
		return "", "", false
	}
	if f, v, b := check("server", p.Server); b {
		return f, v, true
	}
	if p.Backend == "generic" {
		if f, v, b := check("url-template", p.URLTemplate); b {
			return f, v, true
		}
	}
	return "", "", false
}
