package frr

import (
	"context"
	"testing"
)

// #20762: GetBGPRoutesVRF and StreamBGPRoutesVRF must parse Metric, LocPrf,
// Weight, and Path using header-derived column boundaries so LocPrf and Weight
// are never misreported as AS path entries, including on blank-LocPrf,
// blank-Metric, and locally-originated rows.
func TestBGPRouteColumnParsingBothPaths_20762(t *testing.T) {
	const table = "   Network          Next Hop            Metric LocPrf Weight Path\n" +
		"*> 198.51.100.0/24  10.10.0.2                0    100      0 65100 i\n" +
		"*> 203.0.113.0/24   10.10.0.3                0             0 65200 65300 i\n" +
		"*> 192.0.2.0/24     0.0.0.0                  0         32768 i\n" +
		"*> 198.18.0.0/16    10.10.0.4                     100      0 65400 ?\n"

	want := []BGPRoute{
		{Network: "198.51.100.0/24", NextHop: "10.10.0.2", Metric: "0", LocPrf: "100", Weight: "0", Path: "65100 i", Instance: "tenant"},
		{Network: "203.0.113.0/24", NextHop: "10.10.0.3", Metric: "0", LocPrf: "", Weight: "0", Path: "65200 65300 i", Instance: "tenant"},
		{Network: "192.0.2.0/24", NextHop: "0.0.0.0", Metric: "0", LocPrf: "", Weight: "32768", Path: "i", Instance: "tenant"},
		{Network: "198.18.0.0/16", NextHop: "10.10.0.4", Metric: "", LocPrf: "100", Weight: "0", Path: "65400 ?", Instance: "tenant"},
	}

	fake := &fakeExecutor{vtyshResp: map[string]string{
		"show bgp vrf vrf-tenant ipv4 unicast": table,
	}}
	m := &Manager{exec: fake}

	gotBuf, err := m.GetBGPRoutesVRF(context.Background(), "tenant")
	if err != nil {
		t.Fatalf("GetBGPRoutesVRF: %v", err)
	}
	if len(gotBuf) != len(want) {
		t.Fatalf("GetBGPRoutesVRF count = %d, want %d: %+v", len(gotBuf), len(want), gotBuf)
	}
	for i := range want {
		if gotBuf[i] != want[i] {
			t.Fatalf("GetBGPRoutesVRF[%d] = %+v, want %+v", i, gotBuf[i], want[i])
		}
	}

	var gotStream []BGPRoute
	trunc, err := m.StreamBGPRoutesVRF(context.Background(), "tenant", 10, func(r BGPRoute) error {
		gotStream = append(gotStream, r)
		return nil
	})
	if err != nil || trunc {
		t.Fatalf("StreamBGPRoutesVRF = (trunc=%v, err=%v), want (false, nil)", trunc, err)
	}
	if len(gotStream) != len(want) {
		t.Fatalf("StreamBGPRoutesVRF count = %d, want %d", len(gotStream), len(want))
	}
	for i := range want {
		if gotStream[i] != want[i] {
			t.Fatalf("StreamBGPRoutesVRF[%d] = %+v, want %+v", i, gotStream[i], want[i])
		}
	}

	// Streaming cap must still trigger truncation.
	var capped []BGPRoute
	trunc, err = m.StreamBGPRoutesVRF(context.Background(), "tenant", 2, func(r BGPRoute) error {
		capped = append(capped, r)
		return nil
	})
	if err != nil || !trunc || len(capped) != 2 {
		t.Fatalf("StreamBGPRoutesVRF(limit=2) = (len=%d, trunc=%v, err=%v), want (2, true, nil)",
			len(capped), trunc, err)
	}
}
