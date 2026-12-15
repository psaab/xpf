package nicjournal

import "testing"

func TestParseEthtoolFeatures19808(t *testing.T) {
	raw := `Features for eth0:
rx-checksumming: on
generic-receive-offload: on
rx-gro-hw: off [fixed]
large-receive-offload: on [fixed]
`
	got := ParseEthtoolFeatures(raw)
	if st, ok := got["rx-gro"]; !ok || !st.Active || !st.Changeable {
		t.Fatalf("rx-gro = %+v (ok=%v), want active+changeable", st, ok)
	}
	if st, ok := got["rx-gro-hw"]; !ok || st.Active || st.Changeable {
		t.Fatalf("rx-gro-hw = %+v (ok=%v), want inactive+fixed", st, ok)
	}
	if st, ok := got["rx-lro"]; !ok || !st.Active || st.Changeable {
		t.Fatalf("rx-lro = %+v (ok=%v), want active+fixed", st, ok)
	}
	turnOff, stuck := DecideGROOffloads(got)
	if len(turnOff) != 1 || turnOff[0] != "rx-gro" {
		t.Fatalf("turnOff = %v, want [rx-gro]", turnOff)
	}
	if len(stuck) != 1 || stuck[0] != "rx-lro" {
		t.Fatalf("stuck = %v, want [rx-lro]", stuck)
	}
}
