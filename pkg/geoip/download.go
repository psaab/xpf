package geoip

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/termsafe"
)

// Provider identifies a GeoIP database download source.
type Provider string

const (
	ProviderDBIP    Provider = "dbip"    // DB-IP Lite (no credentials, CC BY 4.0)
	ProviderIPinfo  Provider = "ipinfo"  // IPinfo Lite (token; single country+ASN file, CC BY-SA 4.0)
	ProviderMaxMind Provider = "maxmind" // MaxMind GeoLite2 (license key; tar.gz)
	ProviderCustom  Provider = "custom"  // Operator-supplied HTTP/HTTPS URL
)

// Hardening bounds for downloaded GeoIP payloads and archives.
const (
	// maxDownloadBytes caps both compressed wire bytes and decompressed output
	// written to disk to defend against gzip/tar bombs.
	maxDownloadBytes = 512 << 20 // 512 MiB
	maxTarEntries    = 1024
	maxRedirects     = 10
)

// DownloadRequest describes a single GeoIP database fetch.
type DownloadRequest struct {
	Provider       Provider
	URL            string // Used when Provider == ProviderCustom (or overrides default URL)
	ASN            bool   // true for ASN DB, false for Country DB (IPinfo serves both in one file)
	Token          string // IPinfo API token or MaxMind license key
	Dest           string // Target file path for atomic swap
	ETag           string // Previous ETag for If-None-Match conditional GET
	ETagURL        string // Effective redacted URL that supplied ETag; when non-empty, ETag applies only to that exact URL (#19817)
	ExpectedSHA256 string // Optional hex SHA-256 digest required for the decompressed MMDB
	Now            time.Time

	// AllowLoopbackForTest permits loopback HTTP targets (127.0.0.1 / ::1) in
	// unit tests only; production callers leave this false to block SSRF.
	AllowLoopbackForTest bool
}

// DownloadResult summarizes a completed download attempt.
type DownloadResult struct {
	URL         string // Redacted URL used
	Bytes       int64
	ETag        string
	SHA256      string
	NotModified bool // True on HTTP 304 or matching SHA-256 with existing Dest
	Meta        Meta
}

type httpStatusError struct {
	host       string
	statusCode int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("fetch %s: HTTP %d %s", e.host, e.statusCode, http.StatusText(e.statusCode))
}

// httpDo is an optional HTTP transport hook for unit tests. When nil, Download
// uses a hardened http.Client with SSRF and redirect protections.
var httpDo func(*http.Request) (*http.Response, error)

func newHardenedHTTPClient(allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if err := checkDownloadAddr(ip, allowLoopback); err != nil {
					return nil, err
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("geoip download: no IP addresses resolved for %s", host)
			}
			// Dial the validated IP directly to close DNS-rebinding TOCTOU.
			var lastErr error
			for _, ip := range ips {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   5 * time.Minute,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if err := validateTargetURL(req.URL, allowLoopback); err != nil {
				return err
			}
			prev := via[len(via)-1]
			if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing redirect downgrade from https to %s", req.URL.Scheme)
			}
			if !strings.EqualFold(prev.URL.Host, req.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Referer")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
}

func validateTargetURL(u *url.URL, allowLoopback bool) error {
	if u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid geoip download url: must be http or https")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("invalid geoip download url: empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return checkDownloadAddr(ip, allowLoopback)
	}
	if !allowLoopback && (strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost")) {
		return fmt.Errorf("geoip download refused: loopback host %q is blocked", host)
	}
	return nil
}

func checkDownloadAddr(ip netip.Addr, allowLoopback bool) error {
	ip = ip.Unmap()
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("geoip download refused: loopback address %s is blocked", ip)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("geoip download refused: non-routable/metadata address %s is blocked", ip)
	}
	return nil
}

// URLFor returns the download URL for req without performing network I/O.
func URLFor(req DownloadRequest) (string, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if req.URL != "" {
		u, err := url.Parse(req.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return "", fmt.Errorf("invalid geoip download url %q: must be http or https", RedactURL(req.URL))
		}
		return req.URL, nil
	}
	switch req.Provider {
	case ProviderDBIP:
		db := "country"
		if req.ASN {
			db = "asn"
		}
		return fmt.Sprintf("https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz",
			db, now.Format("2006-01")), nil
	case ProviderIPinfo:
		if req.Token == "" {
			return "", fmt.Errorf("ipinfo provider requires api-token")
		}
		return "https://ipinfo.io/data/ipinfo_lite.mmdb?token=" + url.QueryEscape(req.Token), nil
	case ProviderMaxMind:
		if req.Token == "" {
			return "", fmt.Errorf("maxmind provider requires api-token (license key)")
		}
		edition := "GeoLite2-Country"
		if req.ASN {
			edition = "GeoLite2-ASN"
		}
		return fmt.Sprintf("https://download.maxmind.com/app/geoip_download?edition_id=%s&license_key=%s&suffix=tar.gz",
			edition, url.QueryEscape(req.Token)), nil
	case ProviderCustom:
		return "", fmt.Errorf("custom provider requires url")
	default:
		return "", fmt.Errorf("unknown geoip provider %q (expected dbip, ipinfo, maxmind, or custom)", req.Provider)
	}
}

// DownloadWithFallback calls Download and, for DB-IP when the current month's
// archive returns HTTP 404 (not yet published), retries the previous calendar month.
func DownloadWithFallback(ctx context.Context, req DownloadRequest) (DownloadResult, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	req.Now = now
	res, err := Download(ctx, req)
	if err == nil || req.Provider != ProviderDBIP || req.URL != "" {
		return res, err
	}
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) || statusErr.statusCode != http.StatusNotFound {
		return res, err
	}
	// #19817: fallback targets a different monthly resource; never reuse an
	// unbound ETag across resources (bound ETagURL is verified inside Download).
	if req.ETagURL == "" {
		req.ETag = ""
	}
	// Pin to day 1 so subtracting a month never skips a shorter month (e.g. Mar 31 -> Mar 3).
	req.Now = time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, time.UTC)
	return Download(ctx, req)
}

// Download fetches, decompresses, verifies (checksum + hardened MMDB open),
// and atomically installs a GeoIP database to req.Dest. On any error, the
// previous file at req.Dest (if any) is preserved untouched.
func Download(ctx context.Context, req DownloadRequest) (DownloadResult, error) {
	rawURL, err := URLFor(req)
	if err != nil {
		return DownloadResult{}, err
	}
	redacted := RedactURL(rawURL)
	if req.Dest == "" {
		return DownloadResult{URL: redacted}, fmt.Errorf("geoip download: destination path is empty")
	}

	if ctx == nil {
		ctx = context.Background()
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return DownloadResult{URL: redacted}, scrubURLError(err)
	}
	if err := validateTargetURL(hreq.URL, req.AllowLoopbackForTest); err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("fetch %s: %w", providerHost(rawURL), err)
	}
	destExists := false
	if st, serr := os.Stat(req.Dest); serr == nil && st.Mode().IsRegular() {
		destExists = true
	}
	useETag := req.ETag
	if req.ETagURL != "" && req.ETagURL != redacted {
		useETag = ""
	}
	if useETag != "" && destExists {
		hreq.Header.Set("If-None-Match", useETag)
	}

	var resp *http.Response
	if httpDo != nil {
		resp, err = httpDo(hreq)
	} else {
		resp, err = newHardenedHTTPClient(req.AllowLoopbackForTest).Do(hreq)
	}
	if err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("fetch %s: %w", providerHost(rawURL), scrubURLError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		if !destExists || useETag == "" {
			return DownloadResult{URL: redacted}, fmt.Errorf("fetch %s: received 304 Not Modified without matching conditional validator for %s",
				providerHost(rawURL), req.Dest)
		}
		return DownloadResult{
			URL:         redacted,
			ETag:        useETag,
			NotModified: true,
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return DownloadResult{URL: redacted}, &httpStatusError{
			host:       providerHost(rawURL),
			statusCode: resp.StatusCode,
		}
	}

	dir := filepath.Dir(req.Dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("create geoip dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".geoip-*.tmp")
	if err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("create geoip temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	// Bound compressed bytes read from the network BEFORE decompression.
	boundedBody := io.LimitReader(resp.Body, maxDownloadBytes+1)
	srcReader, closer, err := openArchiveReader(rawURL, resp.Header.Get("Content-Type"), boundedBody)
	if err != nil {
		_ = tmp.Close()
		return DownloadResult{URL: redacted}, fmt.Errorf("decompress %s: %w", providerHost(rawURL), err)
	}
	if closer != nil {
		defer closer.Close()
	}

	hasher := sha256.New()
	limited := io.LimitReader(srcReader, maxDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if copyErr == nil {
		copyErr = tmp.Chmod(0o644)
	}
	if copyErr == nil {
		copyErr = tmp.Sync()
	}
	closeErr := tmp.Close()
	if copyErr != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("write %s: %w", tmpName, copyErr)
	}
	if closeErr != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("close %s: %w", tmpName, closeErr)
	}
	if written > maxDownloadBytes {
		return DownloadResult{URL: redacted}, fmt.Errorf("fetch %s: file exceeds %d bytes limit",
			providerHost(rawURL), maxDownloadBytes)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if req.ExpectedSHA256 != "" {
		want := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
		if gotSHA != want {
			return DownloadResult{URL: redacted}, fmt.Errorf("fetch %s: sha256 mismatch (got %s, want %s)",
				providerHost(rawURL), gotSHA, want)
		}
	}

	// Verify the downloaded file parses cleanly as a hardened MMDB before
	// touching req.Dest (protects last-known-good DB against error pages,
	// truncated transfers, or hostile search trees).
	db, err := Open(tmpName)
	if err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("downloaded file is not a valid geoip database: %w", err)
	}
	meta := db.Meta()
	validateKind := KindCountry
	if req.Provider == ProviderIPinfo {
		// #19713: IPinfo combined mode skips separate ASN download and relies on
		// one KindBoth MMDB for both country and ASN lookups. Reject single-kind
		// replacements before os.Rename so a working combined file is preserved.
		if meta.Kind != KindBoth {
			_ = db.Close()
			return DownloadResult{URL: redacted}, fmt.Errorf("downloaded ipinfo database %q answers %s, expected %s",
				meta.Type, meta.Kind, KindBoth)
		}
		validateKind = KindBoth
	} else {
		wantKind := KindCountry
		if req.ASN {
			wantKind = KindASN
		}
		if !meta.Kind.Answers(wantKind) {
			_ = db.Close()
			return DownloadResult{URL: redacted}, fmt.Errorf("downloaded database %q answers %s, expected %s",
				meta.Type, meta.Kind, wantKind)
		}
		if req.ASN {
			validateKind = KindASN
		} else if meta.Kind == KindBoth {
			validateKind = KindBoth
		}
	}
	// #20046: Decode every record for the promised product(s) and require at
	// least one usable row BEFORE replacing req.Dest so tree-valid files with
	// corrupt data-section pointers or wrong/empty schemas never clobber the
	// last-known-good file on disk.
	if err := validateDatabaseRecords(ctx, db, validateKind); err != nil {
		_ = db.Close()
		return DownloadResult{URL: redacted}, err
	}
	_ = db.Close()

	// Skip atomic replace if destination already holds identical bytes.
	if existingSHA, ok := fileSHA256(req.Dest); ok && existingSHA == gotSHA {
		return DownloadResult{
			URL:         redacted,
			Bytes:       written,
			ETag:        resp.Header.Get("ETag"),
			SHA256:      gotSHA,
			NotModified: true,
			Meta:        meta,
		}, nil
	}

	if err := os.Rename(tmpName, req.Dest); err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("install %s: %w", req.Dest, err)
	}
	cleanupTmp = false
	if err := fsatomic.SyncDir(dir); err != nil {
		return DownloadResult{URL: redacted}, fmt.Errorf("sync geoip dir %s: %w", dir, err)
	}
	meta.Path = req.Dest

	return DownloadResult{
		URL:    redacted,
		Bytes:  written,
		ETag:   resp.Header.Get("ETag"),
		SHA256: gotSHA,
		Meta:   meta,
	}, nil
}

func validateDatabaseRecords(ctx context.Context, db *DB, want Kind) error {
	meta := db.Meta()
	if want == KindCountry || want == KindBoth {
		rows := 0
		if err := db.EachCountryContext(ctx, func(netip.Prefix, CountryCode) {
			rows++
		}); err != nil {
			return fmt.Errorf("downloaded database %q failed country record decode: %w", meta.Type, err)
		}
		if rows == 0 {
			return fmt.Errorf("downloaded database %q (%s) contains no usable country records", meta.Type, meta.Kind)
		}
	}
	if want == KindASN || want == KindBoth {
		rows := 0
		if err := db.EachASNContext(ctx, func(netip.Prefix, uint32) {
			rows++
		}); err != nil {
			return fmt.Errorf("downloaded database %q failed ASN record decode: %w", meta.Type, err)
		}
		if rows == 0 {
			return fmt.Errorf("downloaded database %q (%s) contains no usable ASN records", meta.Type, meta.Kind)
		}
	}
	return nil
}

func openArchiveReader(rawURL, contentType string, body io.Reader) (io.Reader, io.Closer, error) {
	lower := strings.ToLower(rawURL)
	isTarGz := strings.Contains(lower, ".tar.gz") || strings.Contains(lower, ".tgz") || strings.Contains(lower, "suffix=tar.gz")
	if isTarGz {
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, nil, err
		}
		// Cap total decompressed bytes consumed across tar headers + skipped entries.
		tr := tar.NewReader(io.LimitReader(gz, maxDownloadBytes+1))
		for entries := 0; entries < maxTarEntries; entries++ {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				_ = gz.Close()
				return nil, nil, errors.New("tar.gz archive contains no .mmdb file")
			}
			if err != nil {
				_ = gz.Close()
				return nil, nil, err
			}
			if hdr.Typeflag == tar.TypeReg && strings.HasSuffix(strings.ToLower(hdr.Name), ".mmdb") {
				if hdr.Size > maxDownloadBytes {
					_ = gz.Close()
					return nil, nil, fmt.Errorf("tar.gz entry %q size %d exceeds %d byte limit", hdr.Name, hdr.Size, maxDownloadBytes)
				}
				return tr, gz, nil
			}
		}
		_ = gz.Close()
		return nil, nil, fmt.Errorf("tar.gz archive exceeds %d header entry limit without finding .mmdb", maxTarEntries)
	}
	if strings.Contains(lower, ".gz") || strings.Contains(strings.ToLower(contentType), "gzip") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, nil, err
		}
		return io.LimitReader(gz, maxDownloadBytes+1), gz, nil
	}
	return body, nil, nil
}

func fileSHA256(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxFileBytes+1)); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// DefaultFileName returns the canonical local filename for a provider request.
func DefaultFileName(req DownloadRequest) string {
	switch req.Provider {
	case ProviderIPinfo:
		return "ipinfo-lite.mmdb"
	case ProviderMaxMind:
		if req.ASN {
			return "GeoLite2-ASN.mmdb"
		}
		return "GeoLite2-Country.mmdb"
	default:
		if req.ASN {
			return "dbip-asn-lite.mmdb"
		}
		return "dbip-country-lite.mmdb"
	}
}

// indexFoldASCII returns the byte offset of the first ASCII case-insensitive
// match of lowerNeedle (which must be lowercase ASCII) inside haystack, or -1.
// Unlike strings.ToLower, ASCII byte folding preserves 1:1 byte offsets across
// all UTF-8 sequences (including multi-byte runes such as U+0130 'İ' that
// expand in Unicode ToLower) (#20420).
func indexFoldASCII(haystack, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	if n > len(haystack) {
		return -1
	}
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		match := true
		for j := 0; j < n; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// RedactURL scrubs credentials (userinfo and sensitive query parameters such as
// token, license_key, key, api_key) from a URL before display or logging.
func RedactURL(raw string) string {
	if raw == "" {
		return ""
	}
	out := raw
	// Only take the single-URL url.Parse fast path when raw has no whitespace
	// and contains at most one "://"; free-text errors starting with a URL and
	// referencing a redirect URL must run the multi-URL fallback scrubber (#20420).
	singleURL := !strings.ContainsAny(raw, " \t\r\n")
	if singleURL {
		if idx := strings.Index(raw, "://"); idx >= 0 && strings.Contains(raw[idx+3:], "://") {
			singleURL = false
		}
	}
	if singleURL {
		if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
			if u.User != nil {
				u.User = url.User("REDACTED")
			}
			if u.RawQuery != "" {
				q := u.Query()
				changed := false
				for k := range q {
					lk := strings.ToLower(k)
					if lk == "token" || lk == "license_key" || lk == "key" || lk == "api_key" || lk == "apikey" || lk == "secret" {
						q.Set(k, "REDACTED")
						changed = true
					}
				}
				if changed {
					u.RawQuery = q.Encode()
				}
			}
			return u.String()
		}
	}
	// Fallback scrubbing for malformed URLs or free-text error sentences that
	// embed URLs: strip any ://userinfo@ authority credentials and
	// case-insensitive sensitive query parameter values without destroying
	// normal colon-bearing diagnostics such as "fetch host: HTTP 401" (#20420).
	searchFrom := 0
	for searchFrom < len(out) {
		rel := strings.Index(out[searchFrom:], "://")
		if rel < 0 {
			break
		}
		authStart := searchFrom + rel + 3
		authEnd := strings.IndexAny(out[authStart:], "/?# \t\r\n\"'<>")
		if authEnd < 0 {
			authEnd = len(out)
		} else {
			authEnd += authStart
		}
		if atRel := strings.LastIndexByte(out[authStart:authEnd], '@'); atRel >= 0 {
			out = out[:authStart] + "REDACTED" + out[authStart+atRel:]
			searchFrom = authStart + len("REDACTED") + 1
			continue
		}
		searchFrom = authEnd
	}
	for _, param := range []string{"token=", "license_key=", "api_key=", "apikey=", "key=", "secret="} {
		searchFrom := 0
		for searchFrom < len(out) {
			rel := indexFoldASCII(out[searchFrom:], param)
			if rel < 0 {
				break
			}
			valStart := searchFrom + rel + len(param)
			end := strings.IndexAny(out[valStart:], "& \t\r\n#:\"';,)]")
			if end < 0 {
				out = out[:valStart] + "REDACTED"
				break
			}
			out = out[:valStart] + "REDACTED" + out[valStart+end:]
			searchFrom = valStart + len("REDACTED")
		}
	}
	return out
}

// FormatLastError prepares a stored GeoIP diagnostic string for local and
// remote show renderers: it scrubs embedded URL credentials/query secrets and
// terminal control sequences without running schemeless-authority URL redaction
// over free text (#20420).
func FormatLastError(raw string) string {
	return termsafe.SanitizeForDisplay(RedactURL(raw))
}

func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return errors.New(RedactURL(ue.Err.Error()))
	}
	return errors.New(RedactURL(err.Error()))
}

func providerHost(raw string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	if at := strings.LastIndexByte(u, '@'); at >= 0 {
		u = u[at+1:]
	}
	return u
}
