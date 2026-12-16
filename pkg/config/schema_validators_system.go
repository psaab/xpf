package config

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// validateLoginClassRef accepts a `system login user <n> class <c>` value that
// is EITHER a system-defined built-in class (super-user/operator/read-only/
// config-viewer/unauthorized, from LoginClassPermissions) OR a custom `system
// login class <c>` defined in the same candidate tree (#4304 S-2). It replaces
// the fixed enum so a valid vSRX RBAC config that defines its own class is no
// longer hard-rejected at commit, while an undefined class still fails closed.
func validateLoginClassRef(raw string, refs *schemaRefs) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("missing value (expected a login class name)")
	}
	if _, ok := LoginClassPermissions[raw]; ok {
		return nil
	}
	if refs != nil {
		if _, ok := refs.loginClasses[raw]; ok {
			return nil
		}
	}
	return fmt.Errorf("login class %q is not defined; use a system-defined class (one of: %s) or add `set system login class %s permissions <...>` in the same commit",
		raw, strings.Join(ValidLoginClasses(), ", "), raw)
}

// cryptModularIDs is the set of crypt(3) modular-hash identifiers xpf accepts
// for encrypted-password values. Weak md5crypt and sha256crypt are deliberately
// excluded. #1944 §5.5, #10830.
var cryptModularIDs = map[string]bool{
	"2a": true, "2b": true, "2y": true, "6": true, "7": true, "y": true, "gy": true,
}

// cryptFieldRune reports whether r is in crypt's modular-base64 alphabet.
// Parameter fields are parsed separately; '=' is not part of that alphabet.
func cryptFieldRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z':
		return true
	case r >= 'A' && r <= 'Z':
		return true
	case r >= '0' && r <= '9':
		return true
	case r == '.' || r == '/':
		return true
	}
	return false
}

// cryptBase64Value returns a character's index in the crypt-base64 alphabet.
func cryptBase64Value(b byte) int {
	switch {
	case b == '.':
		return 0
	case b == '/':
		return 1
	case b >= '0' && b <= '9':
		return int(b-'0') + 2
	case b >= 'A' && b <= 'Z':
		return int(b-'A') + 12
	case b >= 'a' && b <= 'z':
		return int(b-'a') + 38
	default:
		return -1
	}
}

const (
	minCryptSaltLength = 8
	minSHA512Rounds    = 5000
	minBcryptCost      = 10
	minYescryptCost    = 5
)

// ValidateCryptHash accepts a structurally valid, sufficiently costly crypt(3)
// modular password hash or an explicit lock sentinel, and HARD-REJECTS
// plaintext. It is shared by `system root-authentication encrypted-password`
// and `system login user <name> authentication encrypted-password` (#1944, E1).
//
// Algorithms with fixed-size checksums are checked against their actual MCF
// structure, not just the generic `$id$salt$checksum` shape. In particular,
// `chpasswd -e` accepts malformed hashes without necessarily rejecting the
// write, leaving PAM unable to verify the password.
//
// #16066: no error from this validator (or its per-algorithm helpers) may
// interpolate the raw value. A mistyped plaintext IS the secret, and callers
// log/return these errors verbatim (the daemon apply boundary slog.Warn +
// fail), which widens the audience from the root-only config store to
// journal/syslog forwarding and support bundles. Errors name only the defect
// class and the expected form; the id is echoed only in the unreachable
// default arm where it is already a recognized non-secret algorithm token.
// The schema-walk redaction (#8434) is retained as defense in depth.
func ValidateCryptHash(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing value (expected a crypt(3) hash, e.g. from `openssl passwd -6`)")
	}
	if raw == "*" || raw == "!" || raw == "!!" {
		return nil
	}
	body := raw
	if strings.HasPrefix(body, "!!") {
		body = body[2:]
	} else if strings.HasPrefix(body, "!") {
		body = body[1:]
	}
	if !strings.HasPrefix(body, "$") {
		return fmt.Errorf("not an encrypted password hash — plaintext is not " +
			"allowed; generate a hash with `openssl passwd -6` or `mkpasswd -m sha512crypt`")
	}
	fields := strings.Split(body, "$")
	if len(fields) < 4 {
		return fmt.Errorf("malformed crypt hash — expected a complete modular crypt hash")
	}
	id := fields[1]
	if !cryptModularIDs[id] {
		return fmt.Errorf("unsupported crypt hash id — accepted ids: " +
			"2a, 2b, 2y, 6, 7, y, gy")
	}
	for i, field := range fields[2:] {
		if field == "" {
			return fmt.Errorf("empty field in crypt hash — a doubled or trailing '$' is malformed")
		}
		for _, r := range field {
			if !cryptFieldRune(r) && !(id == "6" && len(fields) == 5 && i == 0 && r == '=') {
				return fmt.Errorf("invalid character in crypt hash")
			}
		}
	}

	switch id {
	case "6":
		return validateSHA512Crypt(fields)
	case "2a", "2b", "2y":
		return validateBcrypt(fields)
	case "y", "gy":
		return validateYescrypt(fields)
	case "7":
		return validateScrypt(fields)
	default:
		return fmt.Errorf("unsupported crypt hash id %q", id)
	}
}

func validateSHA512Crypt(fields []string) error {
	if len(fields) != 4 && len(fields) != 5 {
		return fmt.Errorf("malformed sha512crypt hash — expected optional rounds, salt, and 86-character checksum")
	}
	saltField := 2
	if len(fields) == 5 {
		const prefix = "rounds="
		if !strings.HasPrefix(fields[2], prefix) {
			return fmt.Errorf("malformed sha512crypt parameters")
		}
		roundsText := strings.TrimPrefix(fields[2], prefix)
		rounds, err := strconv.ParseUint(roundsText, 10, 32)
		if err != nil || strconv.FormatUint(rounds, 10) != roundsText ||
			rounds < minSHA512Rounds || rounds > 999_999_999 {
			return fmt.Errorf("sha512crypt rounds must be between %d and 999999999",
				minSHA512Rounds)
		}
		saltField = 3
	}
	if len(fields[saltField]) < minCryptSaltLength || len(fields[saltField]) > 16 {
		return fmt.Errorf("sha512crypt salt must be between %d and 16 characters",
			minCryptSaltLength)
	}
	if len(fields[saltField+1]) != 86 {
		return fmt.Errorf("sha512crypt checksum must be exactly 86 characters")
	}
	return nil
}

func validateBcrypt(fields []string) error {
	if len(fields) != 4 || len(fields[2]) != 2 || len(fields[3]) != 53 {
		return fmt.Errorf("malformed bcrypt hash — expected a two-digit cost and 53-character salt/checksum field")
	}
	if fields[2][0] < '0' || fields[2][0] > '9' || fields[2][1] < '0' || fields[2][1] > '9' {
		return fmt.Errorf("bcrypt cost must be a two-digit number")
	}
	cost, err := strconv.Atoi(fields[2])
	if err != nil || cost < minBcryptCost || cost > 31 {
		return fmt.Errorf("bcrypt cost must be between %d and 31", minBcryptCost)
	}
	return nil
}

func validateYescrypt(fields []string) error {
	if len(fields) != 5 || len(fields[2]) != 3 || fields[2][0] != 'j' ||
		fields[2][2] != 'T' || len(fields[3]) < minCryptSaltLength ||
		len(fields[3]) > 86 || len(fields[4]) != 43 {
		return fmt.Errorf("malformed yescrypt hash — expected j<cost>T parameters, a salt of 8-86 characters, and a 43-character checksum")
	}
	// In libxcrypt's yescrypt encoding, the second parameter character stores
	// cost + 6 for costs 3-11. Require at least cost 5 (j9T, the default),
	// and reject values above the supported maximum cost 11.
	costCode := cryptBase64Value(fields[2][1])
	if costCode < minYescryptCost+6 || costCode > 11+6 {
		return fmt.Errorf("yescrypt cost must be between %d and 11", minYescryptCost)
	}
	return nil
}

func validateScrypt(fields []string) error {
	if len(fields) != 4 || len(fields[2]) < 11 || len(fields[2]) > 97 || len(fields[3]) != 43 {
		return fmt.Errorf("malformed scrypt hash — expected an 11-97-character setting and a 43-character checksum")
	}
	return nil
}

// MaxRingEntries is the inclusive upper bound for the AF_XDP `ring-entries`
// per-queue knob (#2524). The Rust helper preallocates UMEM frames directly
// from this value: per bind.rs binding_frame_count_for_driver, a virtio_net
// binding reserves ~3×ring_entries frames at UMEM_FRAME_SIZE=4096, i.e.
// ~96 MB per binding at ring_entries=8192 (×queues ×interfaces). With no
// ceiling a fat-fingered or malicious value drove an enormous preallocation
// and OOM'd at bring-up instead of failing as a clean commit/startup error.
// 16384 is double the documented 8192 example (~192 MB/binding worst case)
// and is the largest value we consider sane on a router; it must agree with
// the Rust backstop (afxdp/coordinator/reconcile/bringup.rs clamps to the
// same ceiling). The value must additionally be a power of two — the helper
// rounds ring sizes up to a power of two (xsk_ffi.rs next_power_of_two), so
// requiring it at commit keeps the configured number honest about the size
// actually allocated.
// MinRingEntries is the inclusive lower bound for the AF_XDP `ring-entries`
// per-queue knob (#20540). Must agree with Rust's `MIN_RING_ENTRIES = 64`
// (`userspace-dp/src/afxdp/mod.rs`), because bring-up cannot allocate rings
// smaller than the 64-descriptor RX/TX/fill batch size.
const MinRingEntries = int64(64)

const MaxRingEntries = int64(16384)

// ValidateRingEntries accepts a bare integer in [MinRingEntries, MaxRingEntries]
// that is also a power of two. It is the typed-leaf gate for `system dataplane
// ring-entries` (#2524/#20540). Both the lower bound (64) and upper bound
// (16384) match the Rust helper so the operator-visible status number always
// equals the allocated ring depth.
func ValidateRingEntries(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("missing value (expected integer)")
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("not an integer: %q", raw)
	}
	if v < MinRingEntries || v > MaxRingEntries {
		return fmt.Errorf("ring-entries out of range [%d..%d] (got %d)", MinRingEntries, MaxRingEntries, v)
	}
	if v&(v-1) != 0 {
		return fmt.Errorf("ring-entries must be a power of two in [%d..%d] (got %d)", MinRingEntries, MaxRingEntries, v)
	}
	return nil
}

// #4902: several untyped `system` string leaves are rendered VERBATIM into
// root-owned host service / resolver config files that are then reloaded:
//
//   - `system ntp server <s>`                  -> chrony sources
//   - `system domain-name`/`domain-search`     -> Domains=/search (resolved/resolv.conf)
//   - `system services ssh key-exchange|ciphers|macs` -> sshd drop-in
//   - `system syslog file <name>`/`user <user>`-> /etc/rsyslog.d drop-in + filename
//
// The lexer decodes `\n` inside a quoted string into a literal newline, so a
// crafted value could inject an additional directive line or make a reload
// fail. The global control-char gate (freetext.go: validateNodesControlChars
// strict-rejects, SanitizeTreeControlChars scrubs on lenient load) closes the
// NEWLINE vector, but a value that is control-char-clean yet still outside the
// token's grammar — an embedded SPACE (a second directive token), a path
// separator in a syslog filename, or a malformed value — is not caught by that
// generic gate. It commits, reaches the root-owned config, and either injects
// an extra token or persistently fails the service reload (read as ordinary
// apply degradation). These typed validators constrain each rendered token to
// its real grammar, strict at commit-check (SchemaValidate). The tolerant load
// / peer-sync path keeps booting (#1960); the render-side belts (pkg/daemon
// renderChronySources / buildSSHDConfig / applySyslogFiles / mergeDNSInput)
// re-apply the same checks so a leniently-loaded bad value never reaches the
// generated file.

// sshAlgorithmRE is the safe OpenSSH algorithm-token shape for a single
// KexAlgorithms / Ciphers / MACs entry. OpenSSH algorithm names are letters,
// digits, and the punctuation `- _ . @ +` (e.g. curve25519-sha256@libssh.org,
// diffie-hellman-group-exchange-sha256, hmac-sha2-256-etm@openssh.com,
// aes256-gcm@openssh.com). It deliberately excludes whitespace, control
// characters, and the comma that joins the list — a token carrying a comma or
// space would smuggle a second sshd directive token onto the rendered line (or
// fail the sshd reload).
var sshAlgorithmRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]*$`)

// syslogNameRE is the safe shape for a `system syslog file <name>` filename or
// a `system syslog user <user>` account token. The name is formatted into a
// file path (/var/log/<name>, /etc/rsyslog.d/10-xpf-<name>.conf) and into the
// rsyslog drop-in body, so it must not contain a path separator, whitespace,
// control characters, or rsyslog metacharacters. A leading alnum plus
// [A-Za-z0-9._-] covers real log/account names while excluding `/`, spaces, and
// directive punctuation.
var syslogNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// validateDNSNameShape checks that name is a syntactically valid DNS name: LDH
// labels (letters, digits, hyphens; no leading/trailing hyphen) joined by dots,
// an optional single trailing dot, within the RFC length caps. `what` names the
// leaf for the error. A control-char or space value fails here (space is
// non-LDH), so a domain/hostname value cannot inject a second config token.
func validateDNSNameShape(name, what string) error {
	stripped := strings.TrimSuffix(name, ".")
	if stripped == "" {
		return fmt.Errorf("%s %q has no labels", what, name)
	}
	if len(stripped) > maxDNSNameLen {
		return fmt.Errorf("%s %q exceeds %d octets", what, name, maxDNSNameLen)
	}
	for _, lbl := range strings.Split(stripped, ".") {
		if lbl == "" {
			return fmt.Errorf("%s %q has an empty label (leading/trailing/doubled dot)", what, name)
		}
		if len(lbl) > maxDNSLabelLen {
			return fmt.Errorf("%s label %q exceeds %d octets", what, lbl, maxDNSLabelLen)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%s label %q begins or ends with '-'", what, lbl)
		}
		for _, r := range lbl {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
				r >= '0' && r <= '9', r == '-':
				// LDH.
			default:
				return fmt.Errorf("%s %q contains the non-LDH character %q "+
					"(only letters, digits, hyphens, and dots are allowed)", what, name, r)
			}
		}
	}
	return nil
}

// ValidateNTPServer accepts a `system ntp server` value that is either a bare
// IP address (chrony `server`/`pool` target) or a DNS hostname. It rejects an
// embedded space (a second chrony directive token such as `trust`/`prefer`), a
// control character, or a malformed value — any of which would inject an extra
// token into the rendered chrony source line or fail the chrony reload (#4902).
func ValidateNTPServer(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing NTP server (expected an IP address or hostname)")
	}
	if net.ParseIP(raw) != nil {
		return nil
	}
	return validateDNSNameShape(raw, "ntp server")
}

// ValidateSyslogHost accepts a `security log stream <s> host` /
// `system syslog host <h>` value: an IP address or a DNS hostname.
//
// #9326: this leaf was UNTYPED (`args: 1`, no valueType, no validator), so any
// string an operator typed reached `net.Dial`'s resolver on the commit path —
// including one that is not a hostname at all. The dial is now deferred for
// TCP/TLS and bounded for UDP, so this is no longer the only thing standing
// between a typo and a stalled commit; it is the half that gives the operator
// the error at the point they can act on it, naming the leaf, instead of a
// resolver failure logged later from a background warm.
//
// Same admission shape as ValidateNTPServer, which is the closest sibling: both
// are "an address or a name" leaves that end up in a dialer. The noun differs so
// the message names the leaf the operator actually typed.
func ValidateSyslogHost(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing syslog host (expected an IP address or hostname)")
	}
	if net.ParseIP(raw) != nil {
		return nil
	}
	return validateDNSNameShape(raw, "syslog host")
}

// ValidateDNSDomain accepts a `system domain-name` / `system domain-search`
// value: a DNS domain name (LDH labels, optional trailing dot). An empty value
// is accepted (the compiler/renderer skips it); a space/control/malformed value
// is rejected so it cannot inject an extra token into the resolved.conf
// `Domains=` line or the resolv.conf `search` line (#4902).
func ValidateDNSDomain(raw string) error {
	if raw == "" {
		return nil
	}
	return validateDNSNameShape(raw, "domain")
}

// ValidateDNSProxyDefaultDomain is ValidateDNSDomain plus the one
// documented wildcard form: `system services dns dns-proxy
// default-domain *` means "all domains" (valueDesc on the leaf, and
// TestDNSProxyWarned strict-compiles it). The wildcard is a named
// exception here, NOT part of ValidateDNSDomain: `system domain-name *`
// and a DHCP pool domain of `*` are not wildcards and must still reject.
// #16163 fold: wiring plain ValidateDNSDomain onto the dns-proxy leaf
// silently revoked the documented `*` spelling at commit-check.
func ValidateDNSProxyDefaultDomain(raw string) error {
	if raw == "*" {
		return nil
	}
	return ValidateDNSDomain(raw)
}

// ValidateSystemHostname accepts the `system host-name` value. Unlike the
// resolver/domain leaves, this name becomes the kernel node identity and is
// persisted verbatim, so its admission diagnostic names `host-name` directly.
// Empty is the unset form and remains valid: compileSystem leaves it empty and
// applyHostname's empty early-return is load-bearing for config loads that do
// not configure a system name.
func ValidateSystemHostname(raw string) error {
	if raw == "" {
		return nil
	}
	if err := validateDNSNameShape(raw, "system host-name"); err != nil {
		return err
	}
	// Linux sethostname(2) rejects names longer than HOST_NAME_MAX (64
	// bytes), even though DNS permits up to 253 octets. Keep admission aligned
	// with the syscall that applyHostname ultimately invokes.
	if len(raw) > maxSystemHostnameLen {
		return fmt.Errorf("system host-name %q exceeds Linux HOST_NAME_MAX of %d bytes",
			raw, maxSystemHostnameLen)
	}
	return nil
}

const maxSystemHostnameLen = 64

// ValidateSSHAlgorithm accepts one `system services ssh key-exchange | ciphers
// | macs` token: a safe OpenSSH algorithm name (sshAlgorithmRE). It rejects a
// comma (the list separator), whitespace, control characters, or any other
// metacharacter so a crafted token cannot smuggle a second sshd directive token
// onto the rendered KexAlgorithms/Ciphers/MACs line or fail the sshd reload
// (#4902).
func ValidateSSHAlgorithm(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing SSH algorithm name")
	}
	if !sshAlgorithmRE.MatchString(raw) {
		return fmt.Errorf("invalid SSH algorithm %q (must match %s: a letter or digit "+
			"followed by letters, digits, or the punctuation . _ @ + - ; no whitespace, "+
			"commas, or control characters)", raw, sshAlgorithmRE.String())
	}
	return nil
}

// ValidateSyslogFileName accepts a `system syslog file <name>` destination
// name. The name is formatted into a file path (/var/log/<name>) and a drop-in
// filename (/etc/rsyslog.d/10-xpf-<name>.conf), so it must be a safe base name
// with no path separator, no `..`, no whitespace, and no rsyslog
// metacharacters (#4902).
func ValidateSyslogFileName(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing syslog file name")
	}
	if strings.Contains(raw, "..") || !syslogNameRE.MatchString(raw) {
		return fmt.Errorf("invalid syslog file name %q (must match %s: a letter or digit "+
			"followed by letters, digits, or . _ - ; no '/', '..', whitespace, or control "+
			"characters — it is written to /var/log/<name>)", raw, syslogNameRE.String())
	}
	return nil
}

// ValidateSyslogUser accepts a `system syslog user <user>` destination: either
// the wildcard `*` (all logged-in users) or a safe account name (syslogNameRE).
// The value is formatted into a drop-in filename and the rsyslog
// `:omusrmsg:<user>` directive, so a path separator, whitespace, or control
// character is rejected (#4902).
func ValidateSyslogUser(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing syslog user")
	}
	if raw == "*" {
		return nil
	}
	if strings.Contains(raw, "..") || !syslogNameRE.MatchString(raw) {
		return fmt.Errorf("invalid syslog user %q (must be '*' or match %s: a letter or "+
			"digit followed by letters, digits, or . _ - ; no '/', whitespace, or control "+
			"characters)", raw, syslogNameRE.String())
	}
	return nil
}

// SyslogSelectorAtomSafe reports whether one atom of an rsyslog selector token
// can be interpolated without escaping it.
//
// This is the SINGLE SOURCE of that rule. pkg/daemon's render belt (#5797/#6829)
// delegates to it, and the #6844 commit-time facility gate uses it, so what the
// commit path ACCEPTS and what the render path WRITES cannot diverge.
//
// The direction is forced: pkg/daemon imports pkg/config, so the rule has to
// live here for the render belt to reach it. Two copies would drift, and the
// drift has a name -- a config that commits cleanly and whose destination then
// silently disappears at render, which is the exact failure class #6844 exists
// to close. A gate that admits bytes the renderer rejects has not closed it.
//
// LOAD-BEARING: the ordinary SPACE is the byte this exists for, not the control
// characters it superficially resembles a check for. A newline cannot reach here
// (the lexer folds it to a space), while a space alone separates an rsyslog
// selector from its ACTION field, so a token containing one can push text into
// the action position of a managed line. Relaxing this to "printable ASCII" or
// "no control bytes" would keep rejecting the newline and start admitting the
// space: the guard would look intact and stop guarding anything.
//
// #6829 B1: the hyphen is legal INSIDE an atom and never at its head. A leading
// `-` is a legacy sysklogd/rsyslog HOSTNAME-FILTER directive, which scopes every
// selector that follows it -- so the byte does not merely appear in the line, it
// changes what the following lines MEAN. Internal hyphens stay legal;
// `interactive-commands` is a real Junos facility and a real rendered selector.
func SyslogSelectorAtomSafe(atom string) bool {
	if atom == "" {
		return false
	}
	if c := atom[0]; !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') {
		return false
	}
	for i := 0; i < len(atom); i++ {
		c := atom[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}

// SyslogSelectorFacilitySafe reports whether a facility token can be
// interpolated into the FACILITY position of an rsyslog selector.
//
// The rule is position-aware because rsyslog's selector grammar is
// `<facility>.<priority>`, where `*` stands for all facilities and the comma
// operator specifies several facilities with one priority pattern. Both are
// NATIVE syntax in this position, both commit on this box today, and both are
// asserted to render (`auth,authpriv.info`, `*.info`).
//
// Rejecting them would not be conservative, it would be a silent regression:
// a strict-commit-clean, rsyslog-valid destination would be warned about and
// reconciled AWAY on upgrade.
//
// Admitting them costs nothing, because neither can carry a payload. `*` is
// accepted only as the WHOLE token, and one byte rendered as `%s.%s` can only
// produce `*.<severity>`. A comma list is accepted only when EVERY member is a
// nonempty safe atom, so `auth,authpriv` renders while `auth,`, `,auth` and
// `auth,,authpriv` are rejected -- an empty member is malformed rsyslog, and
// accepting it would let the size of the accepted set stop being a function of
// the bytes in it.
//
// Everything rejected for structural reasons -- `;`, `.`, `:`, `_`, whitespace,
// control bytes, arbitrary punctuation -- is still rejected in every position.
// `daemon;*.* /tmp/pwn` is still dropped.
//
// Empty is SAFE here: the render call sites fold an empty facility to the `*`
// wildcard before building the selector, so an unset facility is ordinary
// configuration rather than an omission to reject. The commit-time gate applies
// its own non-empty check, because a schema KEY always has a token.
func SyslogSelectorFacilitySafe(tok string) bool {
	if tok == "" || tok == "*" {
		return true
	}
	for _, atom := range strings.Split(tok, ",") {
		if !SyslogSelectorAtomSafe(atom) {
			return false
		}
	}
	return true
}

// maxSyslogFacilityLen bounds the facility name. The longest real one,
// `interactive-commands`, is 20 characters; 64 leaves generous headroom while
// keeping an absurd value out of a rendered selector line.
const maxSyslogFacilityLen = 64

// ValidateSyslogFacility gates the `system syslog <dest> <facility> <severity>`
// facility KEY.
//
// The severity half of that pair has been enum-gated since #2008; the facility
// half was an unvalidated wildcard key, so `set system syslog file audit
// "daemon;*.* /tmp/pwn" info` passed SchemaValidate and landed in
// SyslogFileConfig.Facility verbatim (#6844). #6829 belted the render site, so
// nothing injected reaches rendered rsyslog configuration; this is the other
// half -- the commit path told the operator nothing, and their configuration
// silently did not do what it said.
//
// It delegates to SyslogSelectorFacilitySafe, the same predicate the render
// belt uses, RATHER than carrying its own alphabet. A first cut did carry one,
// and it was wrong in both directions: it rejected `auth,authpriv` and bare `*`
// (documented, supported, render-tested forms, so valid configs would have
// stopped committing) while admitting `.` and `_`, which the renderer drops --
// leaving the "commit succeeds, destination disappears" class the gate was
// written to close still open. Sharing the predicate makes commit-accepts and
// render-writes the same set by construction.
//
// It is NOT an enum of Junos facility names. That vocabulary already exists in
// pkg/logging, which imports pkg/config, so the two cannot be single-sourced
// without a new leaf package; two copies drift, and the drift is silent in the
// direction that REJECTS a valid operator config the renderer maps correctly.
// #6830 diagnoses an unmapped facility at render, by name.
//
// Strictness is bounded by the existing #1319 split rather than by a new lenient
// opt: SchemaValidate is strict only on the operator-driven commit /
// commit-check path, and Store.compileTreeLenient downgrades a violation to a
// warning on the tolerant Load / SyncApply ingress. So a persisted or
// peer-synced config carrying a name this rejects still BOOTS, per #1960.
func ValidateSyslogFacility(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing syslog facility")
	}
	if len(raw) > maxSyslogFacilityLen {
		return fmt.Errorf("syslog facility %q is %d characters (max %d)",
			raw, len(raw), maxSyslogFacilityLen)
	}
	if !SyslogSelectorFacilitySafe(raw) {
		return fmt.Errorf("invalid syslog facility %q: a facility is `*`, or a "+
			"comma-separated list of names each starting with a letter or digit and "+
			"containing only letters, digits and internal hyphens. No whitespace, "+
			"control characters, or rsyslog selector punctuation such as ';' '.' ':' "+
			"'_'. Junos facility names are %s, or a BSD name / local0-local7",
			raw, junosSyslogFacilityList())
	}
	return nil
}

// junosSyslogFacilityNames is the `[edit system syslog]` facility vocabulary
// this box advertises to an operator in a commit error.
//
// IT IS A CLAIM, NOT A DECORATION. An operator reads this list, writes one of
// the names, and expects records under it. A name that appears here but is not
// mapped commits, files silently to local0, and emits nothing under the name
// the operator asked for -- which is exactly the failure the list exists to
// prevent.
//
// Two names were removed in #7187 because they were never `[edit system
// syslog]` facilities, and the repository had ALREADY established that in
// pkg/logging (parse_facility_checked_5797_test.go, verified against the
// documentation) while this message went on advertising them:
//
//   - `security` names a DIFFERENT hierarchy, `[edit security log]`.
//   - `ntp` is excluded by the empty-second-column rule: Table 2 carries the
//     NTP code with no Junos facility name against it, and such a code "cannot
//     be included in a statement at the [edit system syslog] hierarchy level".
//     junosRemoteFacility documents this at length and deliberately omits it.
//
// The two are kept honest by TestConfigFacilityAdviceMatchesTheWireMapping7187
// in pkg/logging, which asserts this list and the wire mapping agree in BOTH
// directions. The agreement is asserted rather than one side pinned to a
// literal, because a literal encodes which side you trust -- and here the side
// everyone trusted (this message) was the wrong one.
//
// `any` is deliberately present and is deliberately the ONE exception to the
// mapping agreement: it is a selector wildcard valid on the rsyslog-backed
// file/user destinations, not a numeric facility a host client can stamp.
var junosSyslogFacilityNames = []string{
	"any",
	"authorization", "change-log", "conflict-log", "daemon", "dfc",
	"firewall", "ftp", "interactive-commands", "kernel", "pfe", "user",
}

// JunosSyslogFacilityNames returns the advertised `[edit system syslog]`
// facility vocabulary. Exported so pkg/logging can assert it against the wire
// mapping; pkg/logging imports pkg/config, so the dependency cannot run the
// other way and the two lists cannot be single-sourced.
func JunosSyslogFacilityNames() []string {
	return append([]string(nil), junosSyslogFacilityNames...)
}

// junosSyslogFacilityList renders the vocabulary for an operator-facing error.
func junosSyslogFacilityList() string {
	quoted := make([]string, 0, len(junosSyslogFacilityNames))
	for _, n := range junosSyslogFacilityNames {
		quoted = append(quoted, "`"+n+"`")
	}
	return strings.Join(quoted, ", ")
}

// zoneNameSegmentRE is the safe shape for one `/`-separated segment of a
// `system time-zone` value (an IANA tz-database / zoneinfo name). Real zone
// segments are letters, digits, and the punctuation `_ + -`
// (America/Los_Angeles, Etc/GMT+5, Etc/GMT-14, America/Port-au-Prince), each
// beginning with a letter or digit. The alphabet deliberately EXCLUDES '.' (so
// a '.' or '..' path component can never appear), '/' (the segment separator),
// whitespace, and control characters — any of which could turn the rendered
// /etc/localtime symlink target into a path-traversal.
var zoneNameSegmentRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+-]*$`)

// maxTimeZoneLen bounds a `system time-zone` value. IANA zone names are short
// (the longest shipped name is well under 40 octets); 64 is a comfortable cap
// that still rejects an absurdly long traversal string.
const maxTimeZoneLen = 64

// maxUnixSocketPathLen aliases MaxUnixSocketPathLen for in-package callers.
const maxUnixSocketPathLen = MaxUnixSocketPathLen

// ValidateUnixSocketPath accepts a `system dataplane control-socket` value: the
// filesystem path the Rust helper binds its control listener on and the daemon
// dials (pkg/dataplane/userspace/process.go, process_control.go).
//
// It must be an ABSOLUTE, traversal-free path that names a file, because:
//
//   - the daemon and the helper are separate processes, so a relative path is
//     resolved against whatever working directory each happens to hold;
//   - the path is handed to the stale-socket unlink at every bring-up, so a
//     `..` component lets a stored config aim that unlink outside the runtime
//     directory it appears to name (#5839);
//   - a trailing slash or a bare `/` names no socket at all;
//   - neither the control socket nor any companion AF_UNIX socket derived in
//     its parent directory (userspace-dp-sessions.sock, userspace-dp-events.sock,
//     reinject-complete.sock, reinject-submit.sock) may exceed sun_path's 107
//     usable octets or alias the control socket itself (#19556).
//
// Strict at commit-check (SchemaValidate) and strict CompileConfig; the tolerant
// load / peer-sync path keeps booting on a stale value (#1960 no-brick:
// pkg/configstore compileTreeLenient warns and continues), and the runtime is
// not relying on this gate — preflightHelperPaths and removeStaleUnixSocket
// re-judge the path defensively at every bring-up, which is what protects a
// value that never passed through a strict commit at all. Rejecting `.`/`..`
// here removes the traversal spelling most likely to be written by hand; it
// does NOT make the runtime path alias-proof — a symlinked parent still
// aliases (#7139).
func ValidateUnixSocketPath(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing value (expected an absolute socket path, e.g. /run/xpf/userspace-dp.sock)")
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("socket path %q must be absolute (start with '/'): the daemon and the "+
			"dataplane helper are separate processes and resolve a relative path against "+
			"their own working directories", raw)
	}
	if len(raw) > maxUnixSocketPathLen {
		return fmt.Errorf("socket path %q is %d octets, over the %d-octet AF_UNIX sun_path limit",
			raw, len(raw), maxUnixSocketPathLen)
	}
	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("socket path %q must name a socket file, not a directory (no trailing '/')", raw)
	}
	for _, seg := range strings.Split(raw, "/")[1:] {
		switch seg {
		case "":
			return fmt.Errorf("socket path %q must not contain an empty component (doubled '/')", raw)
		case ".", "..":
			return fmt.Errorf("socket path %q must not contain a %q component: the path is unlinked "+
				"at every dataplane bring-up and must not be able to leave the directory it names", raw, seg)
		}
		if strings.IndexFunc(seg, func(r rune) bool { return r < 0x20 }) >= 0 {
			return fmt.Errorf("socket path %q must not contain control characters (including NUL)", raw)
		}
	}
	if err := ValidateUserspaceDerivedSockets(raw); err != nil {
		return err
	}
	return nil
}

// Reserved helper-state paths (#10769 d05-F6). The factory-reset helper
// sweep unlinks the configured state-file path; a value aliasing one of
// these would delete a reset gate or OS identity file instead of helper
// state. Literals (not configstore/daemon vars): pkg/config cannot import
// those packages; TestReservedHelperStatePathsMatchOwners pins them equal.
var (
	// reservedHelperStateExact are files that must never be named as
	// helper state: reset gates/identity the sweep would otherwise delete.
	reservedHelperStateExact = []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
		"/etc/hostname",
		"/etc/hosts",
		"/etc/resolv.conf",
		"/etc/passwd",
		"/etc/shadow",
		"/etc/group",
		"/etc/gshadow",
		"/etc/xpf/.day0-config-applied",
		"/etc/xpf/.reset-handoff",
	}
	// reservedHelperStateDir is the subtree holding xpf control-plane
	// state (config roots, markers, handoff flag, DB): no helper state
	// belongs inside it.
	reservedHelperStateDir = "/etc/xpf"
	// reservedHelperStateBases are gate basenames rejected anywhere:
	// custom -config roots relocate the markers outside /etc/xpf, but
	// the names stay reserved.
	reservedHelperStateBases = []string{".day0-config-applied", ".reset-handoff"}
)

// IsReservedHelperStatePath reports whether path aliases reset-gate or OS
// identity state a helper sweep must never unlink: the exact reserved
// files, anything under the xpf control subtree, or a gate basename in
// any directory. Used by commit validation and by the runtime sweeps
// (fail-closed for smuggled values).
func IsReservedHelperStatePath(path string) bool {
	clean := filepath.Clean(path)
	for _, reserved := range reservedHelperStateExact {
		if clean == reserved {
			return true
		}
	}
	if clean == reservedHelperStateDir || strings.HasPrefix(clean, reservedHelperStateDir+"/") {
		return true
	}
	base := filepath.Base(clean)
	for _, reserved := range reservedHelperStateBases {
		if base == reserved {
			return true
		}
	}
	return false
}

// HelperStatePathTouchesReserved reports whether path or its
// symlink-resolved form aliases reserved helper-state targets: a smuggled
// value can hide behind a symlinked parent (e.g. /var/lib/xpf -> /etc).
// Unresolvable parents (usually: missing directory) fall back to the
// lexical check. TOCTOU-accepted like every path-based guard: a link
// swapped between this check and the unlink is the #9013 class. Bind
// mounts are an accepted residual: EvalSymlinks does not resolve them,
// so a bind-mounted alias needs mount-namespace control (not
// config-only) to plant, consistent with the repo's path-based-guard
// exclusions.
func HelperStatePathTouchesReserved(path string) bool {
	if IsReservedHelperStatePath(path) {
		return true
	}
	resolved, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return false
	}
	return IsReservedHelperStatePath(filepath.Join(resolved, filepath.Base(path)))
}

const (
	maxStateFilePathLen = 4096
	// DefaultGeoIPStateDir is the dedicated directory confining GeoIP MMDB
	// database paths so auto-update downloads cannot overwrite arbitrary host
	// files (#20125).
	DefaultGeoIPStateDir = "/var/lib/xpf/geoip"
)

// ValidateGeoIPDBPath accepts a `services geoip country-db` or `asn-db` value:
// an absolute, normalized path strictly inside DefaultGeoIPStateDir
// (`/var/lib/xpf/geoip/`) with no traversal, empty segments, trailing slash,
// or control characters (#20125). Confining destination paths prevents a
// services-configured auto-update refresh from creating directories or
// atomically renaming a downloaded file over arbitrary root-owned host files.
func ValidateGeoIPDBPath(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing value (expected an absolute path under %s/, e.g. %s/dbip-country-lite.mmdb)", DefaultGeoIPStateDir, DefaultGeoIPStateDir)
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("geoip database path %q must be absolute and inside %s/", raw, DefaultGeoIPStateDir)
	}
	if len(raw) > maxStateFilePathLen {
		return fmt.Errorf("geoip database path %q is %d octets, over the %d-octet path limit",
			raw, len(raw), maxStateFilePathLen)
	}
	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("geoip database path %q must name a file, not a directory (no trailing '/')", raw)
	}
	for _, seg := range strings.Split(raw, "/")[1:] {
		switch seg {
		case "":
			return fmt.Errorf("geoip database path %q must not contain an empty component (doubled '/')", raw)
		case ".", "..":
			return fmt.Errorf("geoip database path %q must not contain a %q component", raw, seg)
		}
		if strings.IndexFunc(seg, func(r rune) bool { return r < 0x20 }) >= 0 {
			return fmt.Errorf("geoip database path %q must not contain control characters (including NUL)", raw)
		}
	}
	if !strings.HasPrefix(raw, DefaultGeoIPStateDir+"/") {
		return fmt.Errorf("geoip database path %q must reside under %s/ (arbitrary host paths are refused to prevent auto-update from overwriting system files)", raw, DefaultGeoIPStateDir)
	}
	return nil
}

// ValidateStateFilePath accepts a `system dataplane state-file` value: an
// absolute path with no traversal, naming a file the reset helper sweep
// may manage (unlink). Reserved reset-gate/identity paths are rejected:
// the sweep deletes exactly what this names, so an alias would delete a
// gate or identity file instead of helper state (#10769 d05-F6).
func ValidateStateFilePath(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing value (expected an absolute state-file path, e.g. /var/lib/xpf/userspace-dp.json)")
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("state-file path %q must be absolute (start with '/'): the daemon and the "+
			"dataplane helper are separate processes and resolve a relative path against "+
			"their own working directories", raw)
	}
	if len(raw) > maxStateFilePathLen {
		return fmt.Errorf("state-file path %q is %d octets, over the %d-octet path limit",
			raw, len(raw), maxStateFilePathLen)
	}
	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("state-file path %q must name a state file, not a directory (no trailing '/')", raw)
	}
	for _, seg := range strings.Split(raw, "/")[1:] {
		switch seg {
		case "":
			return fmt.Errorf("state-file path %q must not contain an empty component (doubled '/')", raw)
		case ".", "..":
			return fmt.Errorf("state-file path %q must not contain a %q component: the path is unlinked "+
				"by the factory-reset helper sweep and must not be able to leave the directory it names", raw, seg)
		}
		if strings.IndexFunc(seg, func(r rune) bool { return r < 0x20 }) >= 0 {
			return fmt.Errorf("state-file path %q must not contain control characters (including NUL)", raw)
		}
	}
	if IsReservedHelperStatePath(raw) {
		return fmt.Errorf("state-file path %q aliases reserved reset-gate or system-identity state; "+
			"the factory-reset helper sweep unlinks this path and must never delete gates or identity files", raw)
	}
	return nil
}

// ValidateTimeZone accepts a `system time-zone` value: a resolvable IANA
// tz-database / zoneinfo name such as `UTC`, `America/Los_Angeles`, or
// `Etc/GMT+5`. Delegates to ValidateTimeZoneInRoot(defaultZoneinfoRoot, raw),
// which is the single canonical gate shared by SchemaValidate, strict
// CompileConfig, daemon applyTimezonePaths, and policySchedulerLocation
// (#5011, #19483).
func ValidateTimeZone(raw string) error {
	return ValidateTimeZoneInRoot(defaultZoneinfoRoot, raw)
}

// ValidateDDNSInstallID validates a `system services dynamic-dns provider
// <n> install-id` value (#16585): the durable per-install Cloudflare
// ownership component carried in committed config. It must be exactly
// 32 lowercase hex chars (16 random bytes, hex-encoded) so the value
// round-trips through the Cloudflare comment tag without ambiguity and
// two installs cannot alias by case or separator tricks. Empty is
// rejected here (the schema only calls the validator when a value is
// present); an unset leaf means "auto-mint at first use".
func ValidateDDNSInstallID(raw string) error {
	if raw == "" {
		return fmt.Errorf("missing value (expected a 32-char lowercase hex install-id, or omit the leaf to auto-mint one)")
	}
	if len(raw) != 32 {
		return fmt.Errorf("install-id %q must be exactly 32 lowercase hex characters", raw)
	}
	for _, c := range raw {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("install-id %q must be lowercase hex (0-9, a-f)", raw)
		}
	}
	return nil
}
