package frr

import (
	"bytes"
	"log/slog"
	"math"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// 1..254, the installable range (255 is FRR's distance-infinity sentinel).
func TestStaticRoutePreferenceRenderRange12060(t *testing.T) {
	m := New()
	cases := []struct {
		name string
		sr   *config.StaticRoute
		want string
	}{
		{
			name: "route preference 256",
			sr: &config.StaticRoute{
				Destination: "10.0.0.0/8",
				Preference:  256,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.1"}},
			},
			want: "ip route 10.0.0.0/8 192.0.2.1 254\n",
		},
		{
			name: "route preference maximum i32",
			sr: &config.StaticRoute{
				Destination: "10.1.0.0/16",
				Preference:  2147483647,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.2"}},
			},
			want: "ip route 10.1.0.0/16 192.0.2.2 254\n",
		},
		{
			name: "qualified-next-hop preference 256",
			sr: &config.StaticRoute{
				Destination: "10.2.0.0/16",
				Preference:  5,
				NextHops: []config.NextHopEntry{{
					Address: "192.0.2.3", Preference: 256, HasPreference: true,
				}},
			},
			want: "ip route 10.2.0.0/16 192.0.2.3 254\n",
		},
		{
			name: "discard preference 256",
			sr: &config.StaticRoute{
				Destination: "10.3.0.0/16", Discard: true, Preference: 256,
			},
			want: "ip route 10.3.0.0/16 Null0 254\n",
		},
		{
			name: "reject preference 256",
			sr: &config.StaticRoute{
				Destination: "10.4.0.0/16", Reject: true, Preference: 256,
			},
			want: "ip route 10.4.0.0/16 reject 254\n",
		},
		{
			name: "maximum installable preference",
			sr: &config.StaticRoute{
				Destination: "10.5.0.0/16",
				Preference:  254,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.5"}},
			},
			want: "ip route 10.5.0.0/16 192.0.2.5 254\n",
		},
		{
			name: "FRR distance infinity clamps to maximum installable",
			sr: &config.StaticRoute{
				Destination: "10.7.0.0/16",
				Preference:  255,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.7"}},
			},
			want: "ip route 10.7.0.0/16 192.0.2.7 254\n",
		},
		{
			name: "omitted preference renders Junos distance 5",
			sr: &config.StaticRoute{
				Destination: "10.6.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.6"}},
			},
			want: "ip route 10.6.0.0/16 192.0.2.6 5\n",
		},
		{
			name: "explicit preference remains unchanged",
			sr: &config.StaticRoute{
				Destination: "10.10.0.0/16",
				Preference:  20,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.10"}},
			},
			want: "ip route 10.10.0.0/16 192.0.2.10 20\n",
		},
		{
			name: "omitted IPv6 preference renders Junos distance 5",
			sr: &config.StaticRoute{
				Destination: "::/0",
				NextHops:    []config.NextHopEntry{{Address: "2001:db8::6"}},
			},
			want: "ipv6 route ::/0 2001:db8::6 5\n",
		},
		{
			name: "omitted discard preference renders Junos distance 5",
			sr:   &config.StaticRoute{Destination: "10.8.0.0/16", Discard: true},
			want: "ip route 10.8.0.0/16 Null0 5\n",
		},
		{
			name: "omitted reject preference renders Junos distance 5",
			sr:   &config.StaticRoute{Destination: "10.9.0.0/16", Reject: true},
			want: "ip route 10.9.0.0/16 reject 5\n",
		},
	}

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.generateStaticRoute(tc.sr, "", nil, nil, nil); got != tc.want {
				t.Fatalf("rendered route = %q, want %q", got, tc.want)
			}
		})
	}
	if !strings.Contains(logs.String(), "static route preference exceeds FRR's installable distance; clamping (#12060)") ||
		!strings.Contains(logs.String(), "preference=256") ||
		!strings.Contains(logs.String(), "preference=255") ||
		!strings.Contains(logs.String(), "maximum=254") {
		t.Fatalf("clamping an out-of-range preference must warn with its value and limit; logs: %s", logs.String())
	}
}

func TestEffectiveStaticRouteDistanceOmittedPreference17699(t *testing.T) {
	if got := effectiveStaticRouteDistance(0); got != 5 {
		t.Fatalf("omitted static preference distance = %d, want Junos default 5", got)
	}
}

// #19464: negative and >i32::MAX tolerant-path static preferences must render
// explicit installable FRR distances (5 for negative, 254 for >254) matching
// the userspace snapshot coercion — never omitting the distance (which FRR
// staticd would install at distance 1) and never emitting an out-of-range value.
//
// FAIL-ON-REVERT: reverting the negative guard in clampFRRStaticRouteDistance
// drops the distance operand (rendering `ip route ... 192.0.2.1\n` = FRR
// distance 1 instead of `5`), and effectiveStaticRouteDistance returns a
// negative number instead of 5.
func TestStaticRoutePreferenceExtremeBounds_19464(t *testing.T) {
	m := New()
	cases := []struct {
		name string
		sr   *config.StaticRoute
		want string
	}{
		{
			name: "above i32 max clamps to 254",
			sr: &config.StaticRoute{
				Destination: "10.10.0.0/16",
				Preference:  math.MaxInt32 + 1,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.1"}},
			},
			want: "ip route 10.10.0.0/16 192.0.2.1 254\n",
		},
		{
			name: "u32 max clamps to 254",
			sr: &config.StaticRoute{
				Destination: "10.11.0.0/16",
				Preference:  math.MaxUint32,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.2"}},
			},
			want: "ip route 10.11.0.0/16 192.0.2.2 254\n",
		},
		{
			name: "max int64 clamps to 254",
			sr: &config.StaticRoute{
				Destination: "10.12.0.0/16",
				Preference:  math.MaxInt64,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.3"}},
			},
			want: "ip route 10.12.0.0/16 192.0.2.3 254\n",
		},
		{
			name: "negative route preference normalizes to explicit 5",
			sr: &config.StaticRoute{
				Destination: "10.13.0.0/16",
				Preference:  -5,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.4"}},
			},
			want: "ip route 10.13.0.0/16 192.0.2.4 5\n",
		},
		{
			name: "below i32 min normalizes to explicit 5",
			sr: &config.StaticRoute{
				Destination: "2001:db8:14::/48",
				Preference:  math.MinInt32 - 1,
				NextHops:    []config.NextHopEntry{{Address: "2001:db8::4"}},
			},
			want: "ipv6 route 2001:db8:14::/48 2001:db8::4 5\n",
		},
		{
			name: "negative qnh preference normalizes to explicit 5",
			sr: &config.StaticRoute{
				Destination: "10.15.0.0/16",
				Preference:  10,
				NextHops: []config.NextHopEntry{{
					Address: "192.0.2.5", Preference: math.MinInt64, HasPreference: true,
				}},
			},
			want: "ip route 10.15.0.0/16 192.0.2.5 5\n",
		},
		{
			name: "negative discard preference normalizes to explicit 5",
			sr:   &config.StaticRoute{Destination: "10.16.0.0/16", Discard: true, Preference: -1},
			want: "ip route 10.16.0.0/16 Null0 5\n",
		},
		{
			name: "negative reject preference normalizes to explicit 5",
			sr:   &config.StaticRoute{Destination: "10.17.0.0/16", Reject: true, Preference: -1},
			want: "ip route 10.17.0.0/16 reject 5\n",
		},
	}

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.generateStaticRoute(tc.sr, "", nil, nil, nil); got != tc.want {
				t.Fatalf("rendered route = %q, want %q", got, tc.want)
			}
		})
	}
	if !strings.Contains(logs.String(), "static route preference is negative; normalizing to default distance (#19464)") {
		t.Fatalf("expected negative preference warning (#19464), got logs: %s", logs.String())
	}
	for _, neg := range []int{-1, -5, math.MinInt32 - 1, math.MinInt64} {
		if got := effectiveStaticRouteDistance(neg); got != config.DefaultStaticRoutePreference {
			t.Fatalf("effectiveStaticRouteDistance(%d) = %d, want %d", neg, got, config.DefaultStaticRoutePreference)
		}
	}
	for _, high := range []int{255, math.MaxInt32 + 1, math.MaxUint32, math.MaxInt64} {
		if got := effectiveStaticRouteDistance(high); got != config.MaxStaticRoutePreference {
			t.Fatalf("effectiveStaticRouteDistance(%d) = %d, want %d", high, got, config.MaxStaticRoutePreference)
		}
	}
}
