package ddns

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestZeroizeAbandonPendingRowLogsConfirmedDesiredAndAmbiguous20386(t *testing.T) {
	t.Run("SurfaceAManager.AbandonForReset", func(t *testing.T) {
		logs := captureWarn16086(t)
		statePath := filepath.Join(t.TempDir(), "surface-a.json")
		m := NewSurfaceAManagerForTesting(statePath, newFakeUpdater(), time.Now)

		sc := ScopeKey{Family: FamilyV4, Interface: "ge-0/0/0", Unit: 0, PolicyID: "cf-wan", FQDN: "wan.example.net"}
		pending := ownedRecord{
			Family:                  4,
			Identity:                surfaceAIdentity,
			FQDN:                    "wan.example.net",
			ForwardType:             "A",
			AddrText:                "198.51.100.30", // unconfirmed desired
			PriorAddrText:           "198.51.100.10", // last confirmed live
			PublishPending:          true,
			AmbiguousPriorAddrText:  "198.51.100.20",
			AmbiguousPriorAddrTexts: []string{"198.51.100.20", "198.51.100.25"},
		}.withScope(sc)
		m.state.put(pending)
		if err := m.state.save(); err != nil {
			t.Fatalf("save: %v", err)
		}

		abandoned := m.AbandonForReset()
		if len(abandoned) != 1 {
			t.Fatalf("AbandonForReset returned %d records, want 1", len(abandoned))
		}
		got := abandoned[0]
		if !got.PublishPending {
			t.Fatal("expected PublishPending=true on abandoned pending record")
		}
		if got.Address != "198.51.100.10" || got.ConfirmedAddress != "198.51.100.10" {
			t.Fatalf("Address=%q ConfirmedAddress=%q, want 198.51.100.10 (live prior)", got.Address, got.ConfirmedAddress)
		}
		if got.DesiredAddress != "198.51.100.30" {
			t.Fatalf("DesiredAddress=%q, want 198.51.100.30", got.DesiredAddress)
		}
		if !slices.Contains(got.AmbiguousAddresses, "198.51.100.20") || !slices.Contains(got.AmbiguousAddresses, "198.51.100.25") {
			t.Fatalf("AmbiguousAddresses=%v, want [198.51.100.20 198.51.100.25]", got.AmbiguousAddresses)
		}

		out := logs.String()
		for _, want := range []string{
			"publish_pending=true",
			"confirmed_address=198.51.100.10",
			"desired_unconfirmed_address=198.51.100.30",
			"198.51.100.20",
			"198.51.100.25",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("abandon audit log missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("EraseStateAbandon durable store", func(t *testing.T) {
		logs := captureWarn16086(t)
		statePath := filepath.Join(t.TempDir(), "surface-a-durable.json")
		st, err := loadDDNSState(statePath)
		if err != nil {
			t.Fatalf("loadDDNSState: %v", err)
		}
		sc := ScopeKey{Family: FamilyV4, Interface: "ge-0/0/1", Unit: 0, PolicyID: "cf-wan", FQDN: "wan2.example.net"}
		st.put(ownedRecord{
			Family:                  4,
			Identity:                surfaceAIdentity,
			FQDN:                    "wan2.example.net",
			ForwardType:             "A",
			AddrText:                "203.0.113.99",
			PriorAddrText:           "203.0.113.11",
			PublishPending:          true,
			AmbiguousPriorAddrTexts: []string{"203.0.113.55"},
		}.withScope(sc))
		if err := st.save(); err != nil {
			t.Fatalf("save: %v", err)
		}

		rep, err := EraseStateAbandon(statePath, "surface-a")
		if err != nil {
			t.Fatalf("EraseStateAbandon: %v", err)
		}
		if len(rep.Records) != 1 || rep.Records[0].ConfirmedAddress != "203.0.113.11" || rep.Records[0].DesiredAddress != "203.0.113.99" {
			t.Fatalf("EraseStateAbandon report records = %+v", rep.Records)
		}
		out := logs.String()
		for _, want := range []string{"confirmed_address=203.0.113.11", "desired_unconfirmed_address=203.0.113.99", "203.0.113.55"} {
			if !strings.Contains(out, want) {
				t.Fatalf("durable abandon log missing %q:\n%s", want, out)
			}
		}
	})
}
