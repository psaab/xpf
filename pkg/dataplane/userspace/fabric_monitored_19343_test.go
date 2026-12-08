package userspace

import "testing"

// TestFabricMonitoredFromStatus19343 pins the canonical dataplane fabric
// installability predicate used by `show chassis cluster interfaces` (#19343).
// Every invalid field is mutated independently from a valid baseline so
// reverting any individual check trips RED.
func TestFabricMonitoredFromStatus19343(t *testing.T) {
	validFab := func(name string) FabricSnapshot {
		return FabricSnapshot{
			Name:            name,
			ParentInterface: "ge-0/0/7",
			ParentLinuxName: "ge-0-0-7",
			ParentIfindex:   7,
			PeerAddress:     "10.99.13.2",
			LocalMAC:        "02:aa:bb:cc:dd:01",
			PeerMAC:         "02:aa:bb:cc:dd:02",
			Up:              true,
		}
	}

	t.Run("empty and stale always return non-nil empty map", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			st   ProcessStatus
		}{
			{"nil fabrics", ProcessStatus{}},
			{"empty fabrics", ProcessStatus{Fabrics: []FabricSnapshot{}}},
			{"stale status", ProcessStatus{HelperStatusStale: true, Fabrics: []FabricSnapshot{validFab("fab0")}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := FabricMonitoredFromStatus(tc.st)
				if got == nil {
					t.Fatalf("FabricMonitoredFromStatus returned nil map, want non-nil empty map")
				}
				if len(got) != 0 {
					t.Fatalf("got %v, want empty map", got)
				}
			})
		}
	})

	t.Run("valid ipv4 and ipv6 fabrics return ready", func(t *testing.T) {
		fab1 := validFab("fab1")
		fab1.PeerAddress = "2001:db8::2"
		got := FabricMonitoredFromStatus(ProcessStatus{
			Fabrics: []FabricSnapshot{validFab("fab0"), fab1},
		})
		if !got["fab0"] || !got["fab1"] {
			t.Fatalf("got %v, want fab0=true and fab1=true", got)
		}
	})

	cases := []struct {
		name   string
		mutate func(*FabricSnapshot)
	}{
		{"fabric Up false", func(f *FabricSnapshot) { f.Up = false }},
		{"parent unbindable", func(f *FabricSnapshot) { f.ParentUnbindable = true }},
		{"parent ifindex zero", func(f *FabricSnapshot) { f.ParentIfindex = 0 }},
		{"parent ifindex negative", func(f *FabricSnapshot) { f.ParentIfindex = -1 }},
		{"peer address empty", func(f *FabricSnapshot) { f.PeerAddress = "" }},
		{"peer address invalid", func(f *FabricSnapshot) { f.PeerAddress = "not-an-ip" }},
		{"local mac empty", func(f *FabricSnapshot) { f.LocalMAC = "" }},
		{"local mac all zero", func(f *FabricSnapshot) { f.LocalMAC = "00:00:00:00:00:00" }},
		{"local mac broadcast", func(f *FabricSnapshot) { f.LocalMAC = "ff:ff:ff:ff:ff:ff" }},
		{"local mac multicast", func(f *FabricSnapshot) { f.LocalMAC = "01:00:5e:00:00:01" }},
		{"local mac 8-byte", func(f *FabricSnapshot) { f.LocalMAC = "02:aa:bb:cc:dd:ee:00:11" }},
		{"peer mac empty", func(f *FabricSnapshot) { f.PeerMAC = "" }},
		{"peer mac all zero", func(f *FabricSnapshot) { f.PeerMAC = "00:00:00:00:00:00" }},
		{"peer mac broadcast", func(f *FabricSnapshot) { f.PeerMAC = "ff:ff:ff:ff:ff:ff" }},
		{"peer mac multicast", func(f *FabricSnapshot) { f.PeerMAC = "01:00:5e:00:00:01" }},
		{"peer mac 8-byte", func(f *FabricSnapshot) { f.PeerMAC = "02:aa:bb:cc:dd:ee:00:11" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := validFab("fab0")
			tc.mutate(&bad)
			good := validFab("fab1")
			got := FabricMonitoredFromStatus(ProcessStatus{
				Fabrics: []FabricSnapshot{bad, good},
			})
			if got["fab0"] {
				t.Errorf("fab0 (%s) = true, want false", tc.name)
			}
			if !got["fab1"] {
				t.Errorf("fab1 = false, want independent true alongside bad fab0")
			}
		})
	}
}
