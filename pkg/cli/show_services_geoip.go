package cli

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

// handleShowServicesGeoIP dispatches `show services geoip status` and
// `show services geoip lookup <ip>` (#19584).
func (c *CLI) handleShowServicesGeoIP(args []string) error {
	if len(args) == 0 {
		cmdtree.PrintTreeHelp("show services geoip:", operationalTree, "show", "services", "geoip")
		return nil
	}
	switch args[0] {
	case "status":
		if len(args) > 1 {
			return fmt.Errorf("unexpected arguments after `show services geoip status`: %s", strings.Join(args[1:], " "))
		}
		return c.showServicesGeoIPStatus()
	case "lookup":
		if len(args) != 2 {
			return fmt.Errorf("usage: show services geoip lookup <ip-address>")
		}
		return c.showServicesGeoIPLookup(args[1])
	default:
		return fmt.Errorf("unknown geoip target: %s (expected `status` or `lookup <ip>`)", args[0])
	}
}

func (c *CLI) showServicesGeoIPStatus() error {
	if c.geoipStatusFn != nil {
		st := c.geoipStatusFn()
		fmt.Print(formatGeoIPStatus(st))
		return nil
	}
	// Offline / no-daemon fallback: summarize active config.
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	if cfg == nil || cfg.Services.GeoIP == nil {
		fmt.Println("GeoIP service is not configured")
		return nil
	}
	g := cfg.Services.GeoIP
	fmt.Println("GeoIP Status (configured, offline):")
	if g.CountryDB != "" {
		fmt.Printf("  Country DB: %s\n", g.CountryDB)
	}
	if g.ASNDB != "" {
		fmt.Printf("  ASN DB:     %s\n", g.ASNDB)
	}
	if g.AutoUpdate != nil {
		fmt.Printf("  Auto-update: provider=%s interval=%ds", g.AutoUpdate.Provider, g.AutoUpdate.Interval)
		if g.AutoUpdate.URL != "" {
			fmt.Printf(" url=%s", config.RedactURL(g.AutoUpdate.URL))
		}
		if g.AutoUpdate.ASNURL != "" {
			fmt.Printf(" asn-url=%s", config.RedactURL(g.AutoUpdate.ASNURL))
		}
		fmt.Println()
	}
	return nil
}

func (c *CLI) showServicesGeoIPLookup(rawIP string) error {
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return fmt.Errorf("invalid IP address %q: %w", rawIP, err)
	}
	if c.geoipLookupFn != nil {
		res := c.geoipLookupFn(ip)
		fmt.Print(formatGeoIPLookup(res))
		return nil
	}
	// Offline fallback: open configured DB files directly if present.
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	if cfg == nil || cfg.Services.GeoIP == nil || (cfg.Services.GeoIP.CountryDB == "" && cfg.Services.GeoIP.ASNDB == "") {
		fmt.Printf("IP: %s\n  Country: -- (no GeoIP database loaded)\n  ASN:     -- (no GeoIP database loaded)\n", ip)
		return nil
	}
	res := geoip.LookupResult{IP: ip}
	if cfg.Services.GeoIP.CountryDB != "" {
		if db, err := geoip.Open(cfg.Services.GeoIP.CountryDB); err == nil {
			cc, pfx := db.LookupCountry(ip)
			if cc != geoip.CountryUnknown {
				res.Country = cc
				res.CountryNet = pfx
				res.FoundCountry = true
			}
			if db.Meta().Kind == geoip.KindBoth && cfg.Services.GeoIP.ASNDB == "" {
				asn, org, apfx := db.LookupASN(ip)
				if asn != 0 {
					res.ASN = asn
					res.ASOrg = org
					res.ASNNet = apfx
					res.FoundASN = true
				}
			}
			_ = db.Close()
		}
	}
	if cfg.Services.GeoIP.ASNDB != "" {
		if db, err := geoip.Open(cfg.Services.GeoIP.ASNDB); err == nil {
			asn, org, pfx := db.LookupASN(ip)
			if asn != 0 {
				res.ASN = asn
				res.ASOrg = org
				res.ASNNet = pfx
				res.FoundASN = true
			}
			_ = db.Close()
		}
	}
	fmt.Print(formatGeoIPLookup(res))
	return nil
}

func formatGeoIPStatus(st geoip.Status) string {
	if !st.Configured && st.CountryDB == nil && st.ASNDB == nil {
		return "GeoIP service is not configured\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GeoIP Status:\n")
	fmt.Fprintf(&b, "  Generation:       %d (reloads: %d)\n", st.Generation, st.ReloadCount)
	if st.CountryDB != nil {
		fmt.Fprintf(&b, "  Country DB:       %s (%s, ip_v%d, %d nodes, built %s)\n",
			st.CountryDB.Path, st.CountryDB.Type, st.CountryDB.IPVersion, st.CountryDB.Nodes,
			st.CountryDB.Build.Format("2006-01-02"))
		fmt.Fprintf(&b, "    Networks:       %d IPv4, %d IPv6 (%d countries)\n",
			st.NetsCountryV4, st.NetsCountryV6, st.Countries)
		if st.CountryDB.Attribution != "" {
			fmt.Fprintf(&b, "    Attribution:    %s\n", st.CountryDB.Attribution)
		}
	} else {
		fmt.Fprintf(&b, "  Country DB:       not loaded\n")
	}
	if st.ASNDB != nil {
		fmt.Fprintf(&b, "  ASN DB:           %s (%s, ip_v%d, %d nodes, built %s)\n",
			st.ASNDB.Path, st.ASNDB.Type, st.ASNDB.IPVersion, st.ASNDB.Nodes,
			st.ASNDB.Build.Format("2006-01-02"))
		fmt.Fprintf(&b, "    Networks:       %d IPv4, %d IPv6 (%d ASNs)\n",
			st.NetsASNV4, st.NetsASNV6, st.ASNs)
		if st.ASNDB.Attribution != "" {
			fmt.Fprintf(&b, "    Attribution:    %s\n", st.ASNDB.Attribution)
		}
	} else {
		fmt.Fprintf(&b, "  ASN DB:           not loaded\n")
	}
	if st.AutoUpdateEnabled {
		fmt.Fprintf(&b, "  Auto-update:      enabled (provider=%s, interval=%s)\n", st.Provider, st.Interval)
	} else {
		fmt.Fprintf(&b, "  Auto-update:      disabled\n")
	}
	if !st.LastRefresh.IsZero() {
		fmt.Fprintf(&b, "  Last refresh:     %s (%s)\n", st.LastRefresh.Format("2006-01-02 15:04:05 UTC"), st.LastRefreshStatus)
	}
	if st.LastError != "" {
		fmt.Fprintf(&b, "  Last error:       %s\n", geoip.FormatLastError(st.LastError))
	}
	return b.String()
}

func formatGeoIPLookup(res geoip.LookupResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GeoIP Lookup: %s\n", res.IP)
	if res.FoundCountry {
		fmt.Fprintf(&b, "  Country: %s", res.Country.String())
		if res.CountryNet.IsValid() {
			fmt.Fprintf(&b, " (prefix %s)", res.CountryNet.String())
		}
		fmt.Fprintln(&b)
	} else {
		fmt.Fprintf(&b, "  Country: --\n")
	}
	if res.FoundASN {
		fmt.Fprintf(&b, "  ASN:     AS%d", res.ASN)
		if res.ASOrg != "" {
			fmt.Fprintf(&b, " (%s)", res.ASOrg)
		}
		if res.ASNNet.IsValid() {
			fmt.Fprintf(&b, " (prefix %s)", res.ASNNet.String())
		}
		fmt.Fprintln(&b)
	} else {
		fmt.Fprintf(&b, "  ASN:     --\n")
	}
	return b.String()
}
