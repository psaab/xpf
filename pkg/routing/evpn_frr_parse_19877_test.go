package routing

import (
	"context"
	"sync"
	"testing"
)

type scriptedVtysh19877 struct {
	mu  sync.Mutex
	out []byte
}

func (s *scriptedVtysh19877) set(raw string) {
	s.mu.Lock()
	s.out = []byte(raw)
	s.mu.Unlock()
}

func (s *scriptedVtysh19877) run(_ context.Context, _ ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.out...), nil
}

// #19877: Blank vtysh stdout and undecodable recognized Type-2/Type-3 route
// groups must surface provider errors (so CompositeEVPNFDBProvider retains
// lastGood and reports Stale), while unrelated metadata keys, unsupported route
// types, and valid authoritative `{}` continue to work as intended.
func TestFRREVPNParserRejectsBlankAndMalformedGroupsButAcceptsValidEmpty19877(t *testing.T) {
	vty := &scriptedVtysh19877{}
	frr := FRREVPNFDBProvider{RunVtysh: vty.run}
	// Include an empty secondary provider so CompositeEVPNFDBProvider returns
	// retained lastGood + Stale()==true when FRR errors (matching production).
	netlinkStub := &fakeEVPNProvider19576{}
	comp := &CompositeEVPNFDBProvider{Providers: []EVPNFDBProvider{frr, netlinkStub}}

	// 1. Seed one healthy Type-2 route alongside metadata + unsupported Type-5 prefix.
	vty.set(`{
		"numPrefix": 2,
		"10.255.0.2:100": {
			"[5]:[0]:[24]:[192.0.2.0]": [{"valid": true, "bestpath": true}],
			"[2]:[0]:[48]:[02:aa:bb:cc:dd:01]": [[{"valid": true, "bestpath": true, "nexthops": [{"ip": "10.255.0.2"}], "vnis": [10100]}]]
		}
	}`)
	got, err := comp.ListEVPNFDB(context.Background(), []uint32{10100})
	if err != nil {
		t.Fatalf("seed ListEVPNFDB: %v", err)
	}
	if comp.Stale() || len(got) != 1 || got[0].MAC != "02:aa:bb:cc:dd:01" {
		t.Fatalf("seeded state = %+v stale=%v, want 1 healthy Type-2 row", got, comp.Stale())
	}

	// 2. Whitespace-only stdout with nil process error MUST error, retain seeded row, and report Stale.
	vty.set("   \n\t  ")
	if _, perr := frr.ListEVPNFDB(context.Background(), []uint32{10100}); perr == nil {
		t.Fatalf("expected error on blank vtysh output, got nil")
	}
	got, err = comp.ListEVPNFDB(context.Background(), []uint32{10100})
	if err != nil {
		t.Fatalf("composite blank ListEVPNFDB: %v", err)
	}
	if !comp.Stale() || len(got) != 1 || got[0].MAC != "02:aa:bb:cc:dd:01" {
		t.Fatalf("blank output withdrew retained route or cleared stale: rows=%+v stale=%v", got, comp.Stale())
	}

	// 3. Malformed RD sub-object MUST error, retain seeded row, and report Stale.
	vty.set(`{"10.255.0.2:100": "corrupted-rd-value"}`)
	if _, perr := frr.ListEVPNFDB(context.Background(), []uint32{10100}); perr == nil {
		t.Fatalf("expected error on malformed RD object, got nil")
	}
	got, err = comp.ListEVPNFDB(context.Background(), []uint32{10100})
	if err != nil {
		t.Fatalf("composite malformed-RD ListEVPNFDB: %v", err)
	}
	if !comp.Stale() || len(got) != 1 {
		t.Fatalf("malformed RD withdrew retained route or cleared stale: rows=%+v stale=%v", got, comp.Stale())
	}

	// 4. Malformed recognized Type-2 path payload (object lacking "paths") MUST error & retain.
	vty.set(`{"10.255.0.2:100": {"[2]:[0]:[48]:[02:aa:bb:cc:dd:01]": {"unexpected": 123}}}`)
	if _, perr := frr.ListEVPNFDB(context.Background(), []uint32{10100}); perr == nil {
		t.Fatalf("expected error on undecodable Type-2 path object, got nil")
	}
	got, err = comp.ListEVPNFDB(context.Background(), []uint32{10100})
	if err != nil {
		t.Fatalf("composite malformed-Type2 ListEVPNFDB: %v", err)
	}
	if !comp.Stale() || len(got) != 1 {
		t.Fatalf("malformed Type-2 withdrew retained route or cleared stale: rows=%+v stale=%v", got, comp.Stale())
	}

	// 5. Valid authoritative `{}` MUST succeed, withdraw retained row, and clear Stale.
	vty.set(`{}`)
	got, err = comp.ListEVPNFDB(context.Background(), []uint32{10100})
	if err != nil {
		t.Fatalf("valid {} ListEVPNFDB: %v", err)
	}
	if comp.Stale() || len(got) != 0 {
		t.Fatalf("valid {} did not withdraw or clear stale: rows=%+v stale=%v", got, comp.Stale())
	}
}
