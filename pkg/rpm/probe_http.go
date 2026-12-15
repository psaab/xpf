package rpm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// canonicalizeHTTPTarget turns an http-get probe target into a fully
// schemed URL suitable for http.NewRequestWithContext.
//
// A bare hostname, IP literal, or host:port (no "://" separator) gets
// the default "http://" scheme prepended. This replaces the fragile
// first-char heuristic (`url[0] != 'h'`) that decided whether a scheme
// was already present by looking at the first byte: a bare hostname
// starting with 'h' (host.example.com, h2.lan) was wrongly assumed to
// be already-schemed, so no prefix was added and the schemeless URL was
// rejected by http.NewRequestWithContext before any packet was sent —
// a healthy h-host probe never ran (#2495). The "://" containment test
// is the correct scheme detector: a bare "host:port" has no "://", so
// it is treated as schemeless (url.Parse would otherwise mistake "host"
// for a scheme).
//
// A target that already carries a scheme must be http or https; any
// other scheme (ftp://, gopher://, …) is rejected, since only http and
// https make sense for an http-get probe.
func canonicalizeHTTPTarget(target string) (string, error) {
	if target == "" {
		return "", fmt.Errorf("%w: no target specified", ErrProbeSetup)
	}
	if !strings.Contains(target, "://") {
		// Schemeless: prepend the default scheme. C179-042: reject a
		// canonicalized target with no host (a schemeless ":8080") here so a
		// dead probe surfaces as a setup failure that HOLDS the test state,
		// rather than http.NewRequestWithContext failing per attempt and the
		// permanent no-run being counted as path loss (#14727: every error
		// from this function is a setup failure — the request was never
		// constructed, let alone sent). Stay lenient on a url.Parse
		// failure (unchanged behavior) — that path is handled downstream
		// exactly as before, where NewRequestWithContext re-parses and
		// its error is likewise setup-classified in probeHTTP.
		canon := "http://" + target
		if u, err := url.Parse(canon); err == nil && u.Hostname() == "" {
			return "", fmt.Errorf("%w: http-get target %q has no host", ErrProbeSetup, config.RedactURL(target))
		}
		return canon, nil
	}
	u, err := url.Parse(target)
	if err != nil {
		// #16642: do not wrap url.Parse's *url.Error — it re-embeds the
		// raw credential-bearing target — and do not quote the raw
		// target. Render the redacted target plus the inner error class,
		// as the config gate does (compiler_services.go).
		return "", fmt.Errorf("%w: invalid http-get target URL %q: %v", ErrProbeSetup, config.RedactURL(target), urlParseErrClass16642(err, target))
	}
	switch u.Scheme {
	case "http", "https":
		// supported
	default:
		return "", fmt.Errorf("%w: unsupported http-get target scheme %q (want http or https): %q", ErrProbeSetup, u.Scheme, config.RedactURL(target))
	}
	// C179-042: reject a scheme'd target with no host ("http://").
	if u.Hostname() == "" {
		return "", fmt.Errorf("%w: http-get target %q has no host", ErrProbeSetup, config.RedactURL(target))
	}
	return target, nil
}

func (m *Manager) probeHTTP(ctx context.Context, test *config.RPMTest, opts probeSockOpts) (time.Duration, error) {
	// #12908: attach the IPv6 link-local scope BEFORE any request, exactly
	// as probeTCP / probeICMP do (#9026) — scopeHTTPTargetZone12908. Without
	// it an unscoped http://[fe80::1]/ reached http.Client, whose dial error
	// this package counts as PATH LOSS (SuccFail++, state transition,
	// ip-monitoring failover) — for a probe that never left the box.
	target, err := m.scopeHTTPTargetZoneWithSnapshot(test.Target, test.DestinationInterface, opts.resolveSnap)
	if err != nil {
		return 0, err
	}
	url, err := canonicalizeHTTPTarget(target)
	if err != nil {
		return 0, err
	}

	dialer, sink, err := probeDialer(10*time.Second, test.SourceAddress, opts)
	if err != nil {
		return 0, err
	}
	// This transport is created per-probe and dropped when probeHTTP returns.
	// DisableKeepAlives means the underlying TCP connection is closed after the
	// single request instead of being parked in the transport's idle pool. A
	// pooled connection would leak here (#4912): a bodyless response (HTTP 204
	// or Content-Length: 0) is fully consumed by resp.Body.Close(), so the
	// keep-alive path returns the socket to the pool — but the transport has no
	// owner and IdleConnTimeout == 0 (no limit), so the socket and its
	// persistent-connection read-loop goroutine retain each other forever.
	// Frequent probes to an empty health endpoint would then leak one fd +
	// goroutine per attempt. CloseIdleConnections() on return is a belt-and-
	// suspenders drop of anything that did get pooled.
	transport := &http.Transport{
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// A network-reachable health endpoint can return attacker-controlled
			// Location headers. Keep one probe from fanning out into an unbounded
			// chain of additional requests.
			if len(via) > maxProbeRedirectHops {
				return fmt.Errorf("RPM HTTP probe redirect limit (%d hops) exceeded", maxProbeRedirectHops)
			}
			// #14178: the redirect target is chosen by the probed
			// endpoint, not by the operator. The initial target was
			// scoped and validated (scopeHTTPTargetZone12908 +
			// canonicalizeHTTPTarget); a Location must not abandon
			// that boundary for another origin — a different scheme,
			// host, or effective port is a different service whose
			// 2xx says nothing about the configured path, yet would
			// be scored as this probe's pass and published to
			// ip-monitoring. Same-origin hops (a path move on the
			// configured endpoint) remain legitimate. Return a plain
			// error, not ErrUseLastResponse: a refused redirect MUST
			// fail the probe, never be scored from the 3xx response.
			// Do not render the endpoint-supplied target in the
			// error: it is untrusted and unbounded.
			if len(via) > 0 && (req == nil || req.URL == nil || via[0] == nil || via[0].URL == nil ||
				!sameOriginProbeURL(via[0].URL, req.URL)) {
				return fmt.Errorf("RPM HTTP probe redirect to a different origin refused")
			}
			return nil
		},
	}

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		// #16642: NewRequest's *url.Error re-embeds the full raw target
		// (userinfo + query). Render the redacted target plus the inner
		// error class instead of wrapping it.
		return 0, fmt.Errorf("%w: HTTP request error: %v (target %q)", ErrProbeSetup, urlParseErrClass16642(err, url), config.RedactURL(url))
	}
	resp, err := client.Do(req)
	if err != nil {
		// Re-tag a VRF-bound resolver socket-setup failure as ErrProbeSetup
		// from the out-of-band sink (the sentinel is lost through the
		// *net.DNSError / *url.Error wrapping on this path) so the probe
		// holds state instead of counting loss (#5061).
		if se := sink.load(); se != nil {
			return 0, se
		}
		if isLocalBindSetupError(err) {
			// #16642: the wrapped *url.Error quotes the target with only
			// the password masked (username + query token remain). Scrub
			// every URL spelling in its text through RedactURL.
			return 0, fmt.Errorf("%w: HTTP local source bind failed (source-address not assigned locally): %v", ErrProbeSetup, scrubProbeURLError16642(err, url))
		}
		return 0, fmt.Errorf("HTTP GET failed: %w", err)
	}
	// #9049: RTT is TIME TO RESPONSE, not time to drain.
	//
	// It used to be measured after the body drain, so a fast server with a slow
	// or stalled body reported its transfer time as its round-trip time. In one
	// measured case 704 us of true responsiveness was reported as 2.0 s -- a
	// ~2800x distortion folded straight into MinRTT / MaxRTT / AvgRTT and the
	// jitter figure an operator reads to judge a path.
	//
	// client.Do has returned, which means the status line and headers are in
	// hand; that is what "round trip" means to the operator reading this
	// number, and it matches what every other probe in this file measures.
	rtt := time.Since(start)

	// Drain then close the body on every path -- including a bodyless 204 -- so
	// the connection is fully consumed before close and never lingers half-read
	// (#4912).
	//
	// #9049: THE DRAIN ERROR IS NO LONGER DISCARDED. It was `_, _ =`, so a body
	// read that hit http.Client.Timeout returned `rtt ~= 10s, err = nil` and the
	// caller scored the probe a SUCCESS. A timed-out response was
	// indistinguishable, in the probe's own verdict, from a fast complete one --
	// the probe reported the path healthy precisely when it was not, which is
	// the direction that matters.
	//
	// The drain is bounded twice over: http.Client{Timeout: 10s} covers body
	// reads, and the LimitReader below stops a large but healthy body from
	// dominating the probe window inside that ceiling. Hitting the limit is NOT
	// an error -- the response arrived and was readable, which is what the probe
	// asked; only a read FAILURE is.
	drainErr := drainProbeBody(resp.Body)
	resp.Body.Close()

	if resp.StatusCode >= 400 {
		return rtt, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if drainErr != nil {
		// Reported with the header RTT, not a zero: the round trip really did
		// take that long and the caller's loss accounting is separate from its
		// timing accounting.
		return rtt, fmt.Errorf("HTTP response body read failed: %w", drainErr)
	}
	return rtt, nil
}

// urlParseErrClass16642 renders the inner error of a *url.Error (e.g.
// `invalid character " " in host name`) without the URL the wrapper
// re-embeds. If RedactURL would change the input, quoted parser payloads
// are replaced too: net/url's invalid-port error quotes the entire
// authority suffix, which can contain a missing-`@` credential (#17725).
// Clean targets keep their specific parser diagnostic unchanged.
func urlParseErrClass16642(err error, rawURL string) string {
	class := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Err == nil {
			return "URL parse error"
		}
		class = ue.Err.Error()
	}
	if config.RedactURL(rawURL) != rawURL {
		class = redactQuotedParsePayload16642(class)
	}
	return class
}

// redactQuotedParsePayload16642 drops every quoted payload from a parser
// diagnostic once the corresponding input is credential-capable. The parser
// uses quoted input for invalid hosts and ports; retaining only the surrounding
// text preserves the error class without exposing an untrusted substring.
func redactQuotedParsePayload16642(text string) string {
	if !strings.ContainsRune(text, '"') {
		return text
	}
	var b strings.Builder
	for {
		open := strings.IndexByte(text, '"')
		if open < 0 {
			b.WriteString(text)
			return b.String()
		}
		b.WriteString(text[:open])
		close := -1
		for i := open + 1; i < len(text); i++ {
			switch text[i] {
			case '\\':
				i++ // skip the escaped byte
			case '"':
				close = i
				break
			}
			if close >= 0 {
				break
			}
		}
		if close < 0 {
			// Malformed/future diagnostics fail closed: discard the remaining
			// text rather than risk returning an unbounded quoted payload.
			b.WriteString("<redacted>")
			return b.String()
		}
		b.WriteString("<redacted>")
		text = text[close+1:]
	}
}

// scrubProbeURLError16642 returns err's text with every URL spelling
// redacted through config.RedactURL (#16642, mirroring feeds
// #9164/#12883). net/http masks only the password in a *url.Error
// (user:***@host), so the raw target, its password-masked spelling, and
// any other scheme:// token in the text (e.g. a redirect-changed URL)
// are each replaced/scrubbed; the surrounding diagnostic (dial addresses,
// errno text) is preserved.
func scrubProbeURLError16642(err error, rawURL string) string {
	text := err.Error()
	if rawURL != "" {
		redacted := config.RedactURL(rawURL)
		text = strings.ReplaceAll(text, rawURL, redacted)
		if u, perr := url.Parse(rawURL); perr == nil && u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				masked := *u
				masked.User = url.UserPassword(u.User.Username(), "***")
				text = strings.ReplaceAll(text, masked.String(), redacted)
			}
		}
	}
	return scrubURLsInText16642(text)
}

// scrubURLsInText16642 redacts every scheme:// token in text (terminated
// by whitespace or a quote) via config.RedactURL.
func scrubURLsInText16642(text string) string {
	var b strings.Builder
	rest := text
	for {
		i := strings.Index(rest, "://")
		if i < 0 {
			b.WriteString(rest)
			return b.String()
		}
		start := strings.LastIndexAny(rest[:i], " \t\"'`(<[{") + 1
		end := i + 3
		for end < len(rest) && !strings.ContainsRune(" \t\"'`>", rune(rest[end])) {
			end++
		}
		b.WriteString(rest[:start])
		b.WriteString(config.RedactURL(rest[start:end]))
		rest = rest[end:]
	}
}

// maxProbeBodyBytes9049 bounds how much of a probe response body is drained.
//
// A health endpoint's body is a few bytes; anything large is not what the probe
// is measuring, and reading it bills transfer time to a window meant for
// reachability. 1 MiB is far above any plausible health response and far below
// anything that would keep a 10-second probe busy on a working link.
//
// Reaching the limit is deliberately NOT a failure. io.LimitReader returns EOF
// at the boundary, so a body larger than this drains to the limit and the probe
// succeeds -- the server answered. Treating a big body as a failed probe would
// score a healthy path down for a property the probe does not measure.
const maxProbeBodyBytes9049 = 1 << 20

// maxProbeRedirectHops bounds the number of additional requests one probe can
// make after the configured target redirects.
const maxProbeRedirectHops = 3

// sameOriginProbeURL reports whether two HTTP URLs share an origin for
// #14178 redirect admission: scheme, hostname, and effective port must
// all match. Credentials and paths are intentionally excluded — the
// configured target may carry either, and a path move is the legitimate
// redirect. Mirrors the feeds package's same-origin rule
// (checkFeedRedirect) so endpoint-chosen redirects get one in-tree
// doctrine.
func sameOriginProbeURL(a, b *url.URL) bool {
	if a == nil || b == nil || a.Hostname() == "" || b.Hostname() == "" {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) ||
		!strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return probeOriginPort(a) == probeOriginPort(b)
}

func probeOriginPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func drainProbeBody(body io.Reader) error {
	_, err := io.Copy(io.Discard, io.LimitReader(body, maxProbeBodyBytes9049))
	return err
}
