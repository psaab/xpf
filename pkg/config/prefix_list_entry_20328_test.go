package config

import (
	"net/netip"
	"testing"
)

func TestNormalizePrefixListEntryV4MappedHostIs128_20328(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		want   string
		wantV6 bool
	}{
		{
			name:   "bare_v4_mapped_v6_host",
			input:  "::ffff:192.0.2.1",
			want:   "::ffff:192.0.2.1/128",
			wantV6: true,
		},
		{
			name:   "bare_v4_mapped_v6_hex_host",
			input:  "::ffff:c000:0201",
			want:   "::ffff:192.0.2.1/128",
			wantV6: true,
		},
		{
			name:   "explicit_v4_mapped_v6_cidr_128",
			input:  "::ffff:192.0.2.1/128",
			want:   "::ffff:192.0.2.1/128",
			wantV6: true,
		},
		{
			name:   "bare_ipv4_host_unchanged",
			input:  "192.0.2.1",
			want:   "192.0.2.1/32",
			wantV6: false,
		},
		{
			name:   "bare_ipv6_host_unchanged",
			input:  "2001:db8::1",
			want:   "2001:db8::1/128",
			wantV6: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := NormalizePrefixListEntry(tc.input)
			if !ok {
				t.Fatalf("NormalizePrefixListEntry(%q) ok=false, want true", tc.input)
			}
			if got != tc.want {
				t.Fatalf("NormalizePrefixListEntry(%q) = %q, want %q", tc.input, got, tc.want)
			}
			pfx, err := netip.ParsePrefix(got)
			if err != nil {
				t.Fatalf("normalized %q does not parse as prefix: %v", got, err)
			}
			if pfx.Bits() != pfx.Addr().BitLen() {
				t.Fatalf("normalized %q has prefix len %d != host bit len %d", got, pfx.Bits(), pfx.Addr().BitLen())
			}
			isV6, okFilter := classifyFilterAddrFamily(tc.input)
			if !okFilter {
				t.Fatalf("classifyFilterAddrFamily(%q) ok=false, want true", tc.input)
			}
			if isV6 != tc.wantV6 || isV6 != pfx.Addr().Is6() {
				t.Fatalf("family mismatch for %q: filter isV6=%v, normalized isV6=%v, want %v", tc.input, isV6, pfx.Addr().Is6(), tc.wantV6)
			}
		})
	}
}
