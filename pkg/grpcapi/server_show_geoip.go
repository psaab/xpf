package grpcapi

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/termsafe"
)

func (s *Server) showServicesGeoIPStatus(cfg *config.Config, buf *strings.Builder) {
	if s.geoIPStatusFn == nil {
		if cfg != nil && cfg.Services.GeoIP != nil {
			fmt.Fprintln(buf, "GeoIP status: configured (runtime manager unavailable)")
		} else {
			fmt.Fprintln(buf, "GeoIP status: not configured")
		}
		return
	}
	st := s.geoIPStatusFn()
	if !st.Configured && st.CountryDB == nil && st.ASNDB == nil {
		fmt.Fprintln(buf, "GeoIP status: not configured")
		return
	}
	fmt.Fprintln(buf, "GeoIP Status:")
	fmt.Fprintf(buf, "  Generation:        %d\n", st.Generation)
	fmt.Fprintf(buf, "  Reload count:      %d\n", st.ReloadCount)
	if st.CountryDB != nil {
		fmt.Fprintf(buf, "  Country DB:        %s (%s, built %s, %d nodes)\n",
			termsafe.SanitizeForDisplay(st.CountryDB.Path),
			termsafe.SanitizeForDisplay(st.CountryDB.Type),
			st.CountryDB.Build.Format(time.RFC3339), st.CountryDB.Nodes)
		fmt.Fprintf(buf, "    Countries:       %d (IPv4 nets: %d, IPv6 nets: %d)\n",
			st.Countries, st.NetsCountryV4, st.NetsCountryV6)
		if st.CountryDB.Attribution != "" {
			fmt.Fprintf(buf, "    Attribution:     %s\n", termsafe.SanitizeForDisplay(st.CountryDB.Attribution))
		}
	} else {
		fmt.Fprintln(buf, "  Country DB:        not loaded")
	}
	if st.ASNDB != nil {
		fmt.Fprintf(buf, "  ASN DB:            %s (%s, built %s, %d nodes)\n",
			termsafe.SanitizeForDisplay(st.ASNDB.Path),
			termsafe.SanitizeForDisplay(st.ASNDB.Type),
			st.ASNDB.Build.Format(time.RFC3339), st.ASNDB.Nodes)
		fmt.Fprintf(buf, "    ASNs:            %d (IPv4 nets: %d, IPv6 nets: %d)\n",
			st.ASNs, st.NetsASNV4, st.NetsASNV6)
		if st.ASNDB.Attribution != "" && (st.CountryDB == nil || st.ASNDB.Attribution != st.CountryDB.Attribution) {
			fmt.Fprintf(buf, "    Attribution:     %s\n", termsafe.SanitizeForDisplay(st.ASNDB.Attribution))
		}
	} else {
		fmt.Fprintln(buf, "  ASN DB:            not loaded")
	}
	if st.AutoUpdateEnabled {
		prov := st.Provider
		if prov == "" {
			prov = "custom"
		}
		fmt.Fprintf(buf, "  Auto-update:       enabled (provider: %s, interval: %s)\n",
			termsafe.SanitizeForDisplay(prov), st.Interval)
	} else {
		fmt.Fprintln(buf, "  Auto-update:       disabled")
	}
	if !st.LastRefresh.IsZero() {
		fmt.Fprintf(buf, "  Last refresh:      %s (%s)\n",
			st.LastRefresh.Format(time.RFC3339),
			termsafe.SanitizeForDisplay(st.LastRefreshStatus))
	}
	if st.LastError != "" {
		fmt.Fprintf(buf, "  Last error:        %s\n", geoip.FormatLastError(st.LastError))
	}
}

func (s *Server) showServicesGeoIPLookup(rawIP string, buf *strings.Builder) error {
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid IP address %q: %v", rawIP, err)
	}
	if s.geoIPLookupFn == nil {
		fmt.Fprintf(buf, "GeoIP Lookup: %s\n  Country: unknown (GeoIP database not loaded)\n  ASN:     unknown (GeoIP database not loaded)\n", ip)
		return nil
	}
	res := s.geoIPLookupFn(ip)
	fmt.Fprintf(buf, "GeoIP Lookup: %s\n", res.IP)
	if res.FoundCountry {
		fmt.Fprintf(buf, "  Country:   %s", termsafe.SanitizeForDisplay(res.Country.String()))
		if res.CountryNet.IsValid() {
			fmt.Fprintf(buf, " (network %s)", res.CountryNet)
		}
		fmt.Fprintln(buf)
	} else {
		fmt.Fprintln(buf, "  Country:   unknown")
	}
	if res.FoundASN {
		fmt.Fprintf(buf, "  ASN:       AS%d", res.ASN)
		if res.ASOrg != "" {
			fmt.Fprintf(buf, " (%s)", termsafe.SanitizeForDisplay(res.ASOrg))
		}
		if res.ASNNet.IsValid() {
			fmt.Fprintf(buf, " (network %s)", res.ASNNet)
		}
		fmt.Fprintln(buf)
	} else {
		fmt.Fprintln(buf, "  ASN:       unknown")
	}
	return nil
}
