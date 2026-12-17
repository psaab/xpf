package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

func compileGeoIP(node *Node, svc *ServicesConfig) error {
	if svc.GeoIP == nil {
		svc.GeoIP = &GeoIPConfig{}
	}
	geoSchema := schemaForPath("services", "geoip")
	auSchema := schemaForPath("services", "geoip", "auto-update")
	for _, child := range expandFlatRun(packedBodyChildren(node, geoSchema), geoSchema) {
		switch child.Name() {
		case "country-db":
			if v := nodeVal(child); v != "" {
				svc.GeoIP.CountryDB = v
			}
		case "asn-db":
			if v := nodeVal(child); v != "" {
				svc.GeoIP.ASNDB = v
			}
		case "auto-update":
			if svc.GeoIP.AutoUpdate == nil {
				svc.GeoIP.AutoUpdate = &GeoIPAutoUpdateConfig{}
			}
			au := svc.GeoIP.AutoUpdate
			for _, sub := range expandFlatRun(packedBodyChildren(child, auSchema), auSchema) {
				switch sub.Name() {
				case "provider":
					if v := nodeVal(sub); v != "" {
						au.Provider = v
					}
				case "url":
					if v := nodeVal(sub); v != "" {
						au.URL = v
					}
				case "asn-url":
					if v := nodeVal(sub); v != "" {
						au.ASNURL = v
					}
				case "api-token":
					if v := nodeVal(sub); v != "" {
						au.APIToken = NewSecret(v)
					}
				case "interval":
					if v := nodeVal(sub); v != "" {
						n, err := strconv.Atoi(v)
						if err != nil {
							au.Interval = -1
						} else {
							au.Interval = n
						}
					}
				case "sha256":
					if v := nodeVal(sub); v != "" {
						au.SHA256 = strings.ToLower(v)
					}
				case "asn-sha256":
					if v := nodeVal(sub); v != "" {
						au.ASNSHA256 = strings.ToLower(v)
					}
				}
			}
		}
	}
	return nil
}

func validateGeoIPHTTPURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid HTTP/HTTPS URL %q", RedactURL(v))
	}
	return nil
}

func validateGeoIPSHA256(v string) error {
	if !isValidSHA256Hex(v) {
		return fmt.Errorf("expected 64-character hex digest")
	}
	return nil
}

// validateGeoIPStrict validates services geoip paths and auto-update fields on
// the strict commit path (#19584, #20125). Lenient load / peer-sync downgrades
// failures to warnings so an already-persisted config still boots (#1960).
func validateGeoIPStrict(cfg *Config) error {
	if cfg == nil || cfg.Services.GeoIP == nil {
		return nil
	}
	g := cfg.Services.GeoIP
	if g.AutoUpdate != nil {
		au := g.AutoUpdate
		if au.Provider != "" {
			switch au.Provider {
			case "dbip", "ipinfo", "maxmind", "custom":
			default:
				return fmt.Errorf("services geoip auto-update provider: unknown provider %q (expected dbip, ipinfo, maxmind, or custom)", au.Provider)
			}
		}
		if au.URL != "" {
			if err := validateGeoIPHTTPURL(au.URL); err != nil {
				return fmt.Errorf("services geoip auto-update url: %w", err)
			}
		}
		if au.ASNURL != "" {
			if err := validateGeoIPHTTPURL(au.ASNURL); err != nil {
				return fmt.Errorf("services geoip auto-update asn-url: %w", err)
			}
		}
		if au.Interval < 0 || (au.Interval > 0 && (au.Interval < 300 || int64(au.Interval) > MaxDurationSeconds)) {
			return fmt.Errorf("services geoip auto-update interval: invalid seconds %d (expected 300..%d)", au.Interval, MaxDurationSeconds)
		}
		if au.SHA256 != "" {
			if err := validateGeoIPSHA256(au.SHA256); err != nil {
				return fmt.Errorf("services geoip auto-update sha256: %w", err)
			}
		}
		if au.ASNSHA256 != "" {
			if err := validateGeoIPSHA256(au.ASNSHA256); err != nil {
				return fmt.Errorf("services geoip auto-update asn-sha256: %w", err)
			}
		}
		// #19814: require an explicit provider rather than admitting an
		// interval-only (or providerless) auto-update stanza that schedules a
		// no-op refresh timer.
		if au.Provider == "" {
			return fmt.Errorf("services geoip auto-update: provider is required (expected dbip, ipinfo, maxmind, or custom)")
		}
		if au.Provider == "custom" && au.URL == "" && au.ASNURL == "" {
			return fmt.Errorf("services geoip auto-update: provider \"custom\" requires at least one of url or asn-url")
		}
		// #19816: IPinfo Lite uses a single combined country+ASN database and
		// RefreshNow categorically skips any separate ASN download.
		if au.Provider == "ipinfo" && au.ASNURL != "" {
			return fmt.Errorf("services geoip auto-update asn-url: provider \"ipinfo\" uses a single combined country+ASN database and does not support a separate asn-url")
		}
		// #20763: reject checksums for products that the selected provider
		// never downloads (downgraded to a warning on tolerant loads).
		willDownloadCountry, willDownloadASN := GeoIPPlannedProducts(au)
		if au.Provider == "ipinfo" && au.ASNSHA256 != "" {
			return fmt.Errorf("services geoip auto-update asn-sha256: provider \"ipinfo\" downloads a single combined country+ASN database (use sha256 to verify the combined file; asn-sha256 has no planned ASN transfer) (#20763)")
		}
		if !willDownloadCountry && au.SHA256 != "" {
			return fmt.Errorf("services geoip auto-update sha256: no country download is planned for provider %q without url (use asn-sha256 for the planned ASN download) (#20763)", au.Provider)
		}
		if !willDownloadASN && au.ASNSHA256 != "" {
			return fmt.Errorf("services geoip auto-update asn-sha256: no ASN download is planned for provider %q without asn-url (#20763)", au.Provider)
		}
		// #19815: validate per-product token prerequisites for every planned
		// built-in endpoint left without an explicit URL override.
		token := au.APIToken.Reveal()
		switch au.Provider {
		case "ipinfo":
			if au.URL == "" && token == "" {
				return fmt.Errorf("services geoip auto-update: provider \"ipinfo\" requires api-token when url is not overridden")
			}
		case "maxmind":
			if token == "" {
				switch {
				case au.URL == "" && au.ASNURL == "":
					return fmt.Errorf("services geoip auto-update: provider \"maxmind\" requires api-token (license key) for built-in country and asn endpoints")
				case au.URL == "":
					return fmt.Errorf("services geoip auto-update: provider \"maxmind\" requires api-token (license key) when url is not overridden")
				case au.ASNURL == "":
					return fmt.Errorf("services geoip auto-update: provider \"maxmind\" requires api-token (license key) when asn-url is not overridden")
				}
			}
		}
		if err := validateGeoIPDownloadDestinations(g); err != nil {
			return err
		}
	}
	// #20125: confine explicit country-db/asn-db paths under /var/lib/xpf/geoip/.
	if g.CountryDB != "" {
		if err := ValidateGeoIPDBPath(g.CountryDB); err != nil {
			return fmt.Errorf("services geoip country-db: %w", err)
		}
	}
	if g.ASNDB != "" {
		if err := ValidateGeoIPDBPath(g.ASNDB); err != nil {
			return fmt.Errorf("services geoip asn-db: %w", err)
		}
	}
	return nil
}

// GeoIPPlannedProducts reports whether an auto-update configuration plans to
// download the country (or combined) database and/or a separate ASN database,
// matching pkg/geoip.Manager's RefreshNow selection (#20763).
func GeoIPPlannedProducts(au *GeoIPAutoUpdateConfig) (willDownloadCountry, willDownloadASN bool) {
	if au == nil {
		return false, false
	}
	switch au.Provider {
	case "ipinfo":
		return true, false
	case "custom":
		return au.URL != "", au.ASNURL != ""
	default:
		return true, true
	}
}

// validateGeoIPDownloadDestinations rejects configurations where two separate
// auto-updated GeoIP products (country and ASN) resolve to the same destination
// path (#19714). Combined local files (no dual download) and IPinfo combined
// downloads remain permitted.
func validateGeoIPDownloadDestinations(g *GeoIPConfig) error {
	if g == nil || g.AutoUpdate == nil {
		return nil
	}
	au := g.AutoUpdate
	willDownloadCountry, willDownloadASN := GeoIPPlannedProducts(au)
	if !willDownloadCountry || !willDownloadASN {
		return nil
	}
	const defaultStateDir = "/var/lib/xpf/geoip"
	cDest := g.CountryDB
	if cDest == "" {
		cDest = filepath.Join(defaultStateDir, defaultGeoIPFileName(au.Provider, false))
	}
	aDest := g.ASNDB
	if aDest == "" {
		aDest = filepath.Join(defaultStateDir, defaultGeoIPFileName(au.Provider, true))
	}
	if canonicalGeoIPPath(cDest) == canonicalGeoIPPath(aDest) {
		return fmt.Errorf("services geoip: country-db and asn-db resolve to the same download destination %q (separate country and ASN downloads must use distinct paths)", filepath.Clean(cDest))
	}
	return nil
}

// canonicalGeoIPPath resolves relative paths and symlinked ancestor
// directories (even when the target leaf does not yet exist) so aliasing paths
// for separate country/ASN downloads are detected reliably (#19714).
func canonicalGeoIPPath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, 1+len(tail))
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func defaultGeoIPFileName(provider string, asn bool) string {
	switch provider {
	case "ipinfo":
		return "ipinfo-lite.mmdb"
	case "maxmind":
		if asn {
			return "GeoLite2-ASN.mmdb"
		}
		return "GeoLite2-Country.mmdb"
	default:
		if asn {
			return "dbip-asn-lite.mmdb"
		}
		return "dbip-country-lite.mmdb"
	}
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
