package dhcp

import (
	"math"
	"net/netip"
	"testing"
	"time"
)

func TestDeriveSubPrefixAddress19359(t *testing.T) {
	cases := []struct {
		name string
		in   netip.Prefix
		want string
	}{
		{"/64 standard", netip.MustParsePrefix("2600:1234:1000::/64"), "2600:1234:1000::1/64"},
		{"/64 masks host bits first", netip.MustParsePrefix("2600:1234:1000::abcd/64"), "2600:1234:1000::1/64"},
		{"/56 direct", netip.MustParsePrefix("2600:1234:1000::/56"), "2600:1234:1000::1/56"},
		{"/127 point-to-point", netip.MustParsePrefix("2600:1234:1000::/127"), "2600:1234:1000::1/127"},
		{"/128 host", netip.MustParsePrefix("2600:1234:1000::42/128"), "2600:1234:1000::42/128"},
		{"/0 default rejected", netip.MustParsePrefix("::/0"), ""},
		{"IPv4 rejected", netip.MustParsePrefix("192.0.2.0/24"), ""},
		{"invalid rejected", netip.Prefix{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DeriveSubPrefixAddress(tc.in)
			if tc.want == "" {
				if got.IsValid() {
					t.Fatalf("DeriveSubPrefixAddress(%v) = %v, want invalid", tc.in, got)
				}
				return
			}
			if !got.IsValid() || got.String() != tc.want {
				t.Fatalf("DeriveSubPrefixAddress(%v) = %v, want %s", tc.in, got, tc.want)
			}
		})
	}
}

func TestDelegatedPrefixKernelAddrLifetimes19359(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		dp        DelegatedPrefix
		now       time.Time
		wantValid uint32
		wantPref  uint32
	}{
		{
			name: "finite decayed",
			dp: DelegatedPrefix{
				Obtained:          t0,
				PreferredLifetime: 1800 * time.Second,
				ValidLifetime:     3600 * time.Second,
			},
			now:       t0.Add(600 * time.Second),
			wantValid: 3000,
			wantPref:  1200,
		},
		{
			name: "expired yields zero",
			dp: DelegatedPrefix{
				Obtained:          t0,
				PreferredLifetime: 1800 * time.Second,
				ValidLifetime:     3600 * time.Second,
			},
			now:       t0.Add(3600 * time.Second),
			wantValid: 0,
			wantPref:  0,
		},
		{
			name: "zero valid unknown/test-seeded yields zero",
			dp: DelegatedPrefix{
				Prefix: netip.MustParsePrefix("2600:1234:1000::/56"),
			},
			now:       t0,
			wantValid: 0,
			wantPref:  0,
		},
		{
			name: "infinite yields MaxUint32",
			dp: DelegatedPrefix{
				Obtained:          t0,
				PreferredLifetime: infiniteLifetime,
				ValidLifetime:     infiniteLifetime,
			},
			now:       t0.Add(time.Hour),
			wantValid: math.MaxUint32,
			wantPref:  math.MaxUint32,
		},
		{
			name: "deprecated preferred=0 keeps valid",
			dp: DelegatedPrefix{
				Obtained:          t0,
				PreferredLifetime: 0,
				ValidLifetime:     7200 * time.Second,
			},
			now:       t0.Add(100 * time.Second),
			wantValid: 7100,
			wantPref:  0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotValid, gotPref := tc.dp.KernelAddrLifetimes(tc.now)
			if gotValid != tc.wantValid || gotPref != tc.wantPref {
				t.Fatalf("KernelAddrLifetimes = (%d, %d), want (%d, %d)",
					gotValid, gotPref, tc.wantValid, tc.wantPref)
			}
		})
	}
}
