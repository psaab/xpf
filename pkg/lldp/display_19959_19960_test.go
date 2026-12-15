package lldp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// #19959: Snapshot returns both Running and Neighbors atomically under one
// read lock, and RenderNeighbors distinguishes stopped/all-unresolved
// generations from running-empty and populated generations.
func TestSnapshotAndRenderNeighborsStates19959(t *testing.T) {
	present := map[string]bool{}
	SetInterfaceByNameForTesting(func(name string) (*net.Interface, error) {
		if present[name] {
			return &net.Interface{Index: 5, Name: name}, nil
		}
		return nil, errors.New("no such interface: " + name)
	})
	StubIfSessionForTesting(true, nil)
	t.Cleanup(func() {
		SetInterfaceByNameForTesting(nil)
		StubIfSessionForTesting(false, nil)
	})

	m := New()
	t.Cleanup(m.Stop)
	now := time.Unix(1_800_000_100, 0)

	// 1. Newly constructed / disabled manager: Running=false.
	var buf bytes.Buffer
	snap := m.Snapshot()
	if snap.Running || len(snap.Neighbors) != 0 {
		t.Fatalf("fresh Snapshot = %+v, want Running=false empty", snap)
	}
	RenderNeighbors(&buf, snap, now)
	if buf.String() != "LLDP not running\n" {
		t.Fatalf("disabled render = %q, want %q", buf.String(), "LLDP not running\n")
	}

	// 2. All-unresolved generation: Apply runs with zero live sessions.
	unresolved := m.Apply(context.Background(), &LLDPConfig{
		Interfaces: []LLDPInterface{{Name: "ge-0/0/0"}},
	})
	if len(unresolved) != 1 {
		t.Fatalf("unresolved=%v, want [ge-0/0/0]", unresolved)
	}
	buf.Reset()
	snap = m.Snapshot()
	if snap.Running {
		t.Fatalf("all-unresolved generation must report Running=false")
	}
	RenderNeighbors(&buf, snap, now)
	if buf.String() != "LLDP not running\n" {
		t.Fatalf("all-unresolved render = %q, want %q", buf.String(), "LLDP not running\n")
	}

	// 3. Running-empty generation: active session with zero neighbors.
	present["ge-0-0-0"] = true
	unresolved = m.Apply(context.Background(), &LLDPConfig{
		Interfaces: []LLDPInterface{{Name: "ge-0/0/0"}},
	})
	if len(unresolved) != 0 {
		t.Fatalf("unresolved=%v, want empty", unresolved)
	}
	buf.Reset()
	snap = m.Snapshot()
	if !snap.Running || len(snap.Neighbors) != 0 {
		t.Fatalf("running-empty Snapshot = %+v, want Running=true empty", snap)
	}
	RenderNeighbors(&buf, snap, now)
	if buf.String() != "No LLDP neighbors discovered\n" {
		t.Fatalf("running-empty render = %q, want %q", buf.String(), "No LLDP neighbors discovered\n")
	}

	// 4. Populated generation.
	n := mkNeighbor("ge-0-0-0", "00:11:22:33:44:55", "ge-0/0/1")
	n.SystemName = "core-sw1"
	n.LastSeen = now.Add(-5 * time.Second)
	m.learnNeighbor(neighborKeyFor("ge-0-0-0", n), n)
	buf.Reset()
	snap = m.Snapshot()
	if !snap.Running || len(snap.Neighbors) != 1 {
		t.Fatalf("populated Snapshot = %+v, want Running=true 1 neighbor", snap)
	}
	RenderNeighbors(&buf, snap, now)
	if !strings.Contains(buf.String(), `"00:11:22:33:44:55"`) || !strings.Contains(buf.String(), `"core-sw1"`) {
		t.Fatalf("populated render missing neighbor fields:\n%s", buf.String())
	}

	// 5. Stop returns to stopped state, and nil-only slices never emit blank rows.
	buf.Reset()
	RenderNeighbors(&buf, NeighborSnapshot{Running: true, Neighbors: []*Neighbor{nil}}, now)
	if buf.String() != "No LLDP neighbors discovered\n" {
		t.Fatalf("nil-only neighbor slice render = %q, want %q", buf.String(), "No LLDP neighbors discovered\n")
	}
	m.Stop()
	buf.Reset()
	RenderNeighbors(&buf, m.Snapshot(), now)
	if buf.String() != "LLDP not running\n" {
		t.Fatalf("post-Stop render = %q, want %q", buf.String(), "LLDP not running\n")
	}
}

// #19960: Distinct keyed neighbors whose display ChassisID/PortID collide must
// render distinct rows qualified by subtype and, where subtype is insufficient,
// a stable bounded raw-identity discriminator, while ordinary rows stay concise
// and terminal escaping + column alignment remain intact.
func TestRenderNeighborsDisambiguatesCollidingIdentities19960(t *testing.T) {
	now := time.Unix(1_800_000_100, 0)
	seen := now.Add(-12 * time.Second)

	t.Run("cross-subtype-port-collision-and-withdrawal", func(t *testing.T) {
		chassis := append([]byte{chassisSubtypeMACAddr}, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
		byName := ParseTLVs(frame16673(chassis, encodePortID("eth0"), 120))
		byLocal := ParseTLVs(frame16673(chassis, append([]byte{portSubtypeLocallyAssigned}, []byte("eth0")...), 120))
		byAlias := ParseTLVs(frame16673(chassis, append([]byte{portSubtypeInterfaceAlias}, []byte("eth0")...), 120))
		for _, n := range []*Neighbor{byName, byLocal, byAlias} {
			n.Interface = "eth0"
			n.SystemName = "leaf-sw"
			n.LastSeen = seen
			n.ExpiresAt = seen.Add(120 * time.Second)
		}

		m := New()
		kAlias := neighborKeyFor("eth0", byAlias)
		kName := neighborKeyFor("eth0", byName)
		kLocal := neighborKeyFor("eth0", byLocal)
		m.learnNeighbor(kAlias, byAlias)
		m.learnNeighbor(kName, byName)
		m.learnNeighbor(kLocal, byLocal)

		var before bytes.Buffer
		RenderNeighbors(&before, NeighborSnapshot{Running: true, Neighbors: m.Neighbors()}, now)
		lines := strings.Split(strings.TrimSuffix(before.String(), "\n"), "\n")
		if len(lines) != 4 {
			t.Fatalf("want header + 3 rows, got %d:\n%s", len(lines), before.String())
		}
		if lines[1] == lines[2] || lines[2] == lines[3] || lines[1] == lines[3] {
			t.Fatalf("colliding cross-subtype neighbors rendered identical rows:\n%s", before.String())
		}
		if !strings.Contains(before.String(), `"eth0" [ifalias]`) ||
			!strings.Contains(before.String(), `"eth0" [ifname]`) ||
			!strings.Contains(before.String(), `"eth0" [local]`) {
			t.Fatalf("missing subtype qualifiers:\n%s", before.String())
		}
		// Header TTL column must align with every row.
		ttlCol := strings.Index(lines[0], "TTL")
		for i := 1; i < len(lines); i++ {
			if got := strings.Index(lines[i], "120"); got != ttlCol {
				t.Errorf("row %d TTL at col %d, header at %d:\n%s", i, got, ttlCol, before.String())
			}
		}

		// Withdraw the first neighbor (ifalias): the remaining two keep their
		// exact stable discriminators ([ifname] and [local]).
		m.withdrawNeighbor(kAlias)
		var afterOne bytes.Buffer
		RenderNeighbors(&afterOne, NeighborSnapshot{Running: true, Neighbors: m.Neighbors()}, now)
		if !strings.Contains(afterOne.String(), `"eth0" [ifname]`) ||
			!strings.Contains(afterOne.String(), `"eth0" [local]`) ||
			strings.Contains(afterOne.String(), `[ifalias]`) {
			t.Fatalf("after withdrawing ifalias, surviving qualifiers drifted:\n%s", afterOne.String())
		}

		// Withdraw a second neighbor so no collision remains: ordinary single
		// row returns to concise unqualified form.
		m.withdrawNeighbor(kName)
		var single bytes.Buffer
		RenderNeighbors(&single, NeighborSnapshot{Running: true, Neighbors: m.Neighbors()}, now)
		if strings.Contains(single.String(), "[local]") || strings.Contains(single.String(), "[ifname]") {
			t.Fatalf("ordinary non-colliding single neighbor should stay concise:\n%s", single.String())
		}
	})

	t.Run("same-subtype-raw-bytes-collision-and-withdrawal", func(t *testing.T) {
		port := encodePortID("eth0")
		longA := ParseTLVs(frame16673(append([]byte{chassisSubtypeMACAddr}, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01), port, 120))
		longB := ParseTLVs(frame16673(append([]byte{chassisSubtypeMACAddr}, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02), port, 120))
		longC := ParseTLVs(frame16673(append([]byte{chassisSubtypeMACAddr}, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03), port, 120))
		for _, n := range []*Neighbor{longA, longB, longC} {
			n.Interface = "eth0"
			n.SystemName = "leaf-sw"
			n.LastSeen = seen
			n.ExpiresAt = seen.Add(120 * time.Second)
		}

		m := New()
		kA := neighborKeyFor("eth0", longA)
		kB := neighborKeyFor("eth0", longB)
		kC := neighborKeyFor("eth0", longC)
		m.learnNeighbor(kA, longA)
		m.learnNeighbor(kB, longB)
		m.learnNeighbor(kC, longC)

		var before bytes.Buffer
		RenderNeighbors(&before, NeighborSnapshot{Running: true, Neighbors: m.Neighbors()}, now)
		beforeLines := strings.Split(strings.TrimSuffix(before.String(), "\n"), "\n")
		if len(beforeLines) != 4 {
			t.Fatalf("want header + 3 rows, got %d:\n%s", len(beforeLines), before.String())
		}
		if beforeLines[1] == beforeLines[2] || beforeLines[2] == beforeLines[3] || beforeLines[1] == beforeLines[3] {
			t.Fatalf("same-subtype raw-bytes neighbors rendered identical rows:\n%s", before.String())
		}
		if !strings.Contains(beforeLines[1], `[mac#`) || !strings.Contains(beforeLines[2], `[mac#`) {
			t.Fatalf("missing raw-identity hash qualifier:\n%s", before.String())
		}
		// Header TTL alignment holds even with widened Chassis ID column.
		ttlCol := strings.Index(beforeLines[0], "TTL")
		for i := 1; i < len(beforeLines); i++ {
			if got := strings.Index(beforeLines[i], "120"); got != ttlCol {
				t.Errorf("row %d TTL at col %d, header at %d:\n%s", i, got, ttlCol, before.String())
			}
		}

		rowB := beforeLines[2]
		rowC := beforeLines[3]

		// Withdraw longA: longB and longC must keep the exact same rendered
		// rows (proving raw-identity discriminator is stable, not positional).
		m.withdrawNeighbor(kA)
		var after bytes.Buffer
		RenderNeighbors(&after, NeighborSnapshot{Running: true, Neighbors: m.Neighbors()}, now)
		afterLines := strings.Split(strings.TrimSuffix(after.String(), "\n"), "\n")
		if len(afterLines) != 3 {
			t.Fatalf("after withdraw want header + 2 rows, got %d:\n%s", len(afterLines), after.String())
		}
		if afterLines[1] != rowB || afterLines[2] != rowC {
			t.Fatalf("discriminators shifted after withdrawal:\nbefore:\n%s\n%s\nafter:\n%s\n%s",
				rowB, rowC, afterLines[1], afterLines[2])
		}
	})
}
