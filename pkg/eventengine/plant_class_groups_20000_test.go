package eventengine

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestEventEngineExpandedCandidatePlantClass20000 verifies that event-options
// change-configuration batches adjudicate the post-staging expanded candidate
// against the planting class via AuthorizeExpandedCandidate before system
// promotion, blocking groups+apply-groups privilege escalation (credential
// surcharge #16080 and deny-configuration) while allowing benign group
// remediations and super-user payloads (#20000).
func TestEventEngineExpandedCandidatePlantClass20000(t *testing.T) {
	t.Run("configure-only class groups+apply-groups super-user escalation is refused", func(t *testing.T) {
		s := newStore(t)
		cfg := installConfigSource9984(t, s, permissiveConfigSource9984())

		eng := New(s, nil)
		t.Cleanup(eng.Close)

		pol := &config.EventPolicy{
			Name:       "escalate-groups",
			Events:     []string{"ping_test_failed"},
			PlantClass: "planter",
			ThenCommands: []string{
				"set groups G system login user backdoor class super-user",
				"set apply-groups G",
			},
		}
		eng.ApplyWithConfig([]*config.EventPolicy{pol}, cfg)
		eng.HandleEvent(event9984("ping_test_failed"))

		wait9984(t, "expanded plant-class rejection", func() bool {
			return eng.Stats().PlantClassInvalid >= 1 && eng.Stats().Rejected >= 1
		})
		if eng.Stats().Committed != 0 {
			t.Fatalf("escalating groups+apply-groups payload committed (%d times)", eng.Stats().Committed)
		}
		activeText := s.ShowActive()
		if strings.Contains(activeText, "backdoor") || strings.Contains(activeText, "apply-groups G") {
			t.Fatalf("escalating payload leaked into active config:\n%s", activeText)
		}
	})

	t.Run("deny-configuration blocks inherited path via groups+apply-groups", func(t *testing.T) {
		s := newStore(t)
		cfg := installRestrictedConfig9984(t, s, "interfaces ge-0/0/1")

		eng := New(s, nil)
		t.Cleanup(eng.Close)

		pol := &config.EventPolicy{
			Name:       "deny-cfg-group-bypass",
			Events:     []string{"ping_test_failed"},
			PlantClass: "planter",
			ThenCommands: []string{
				"set groups G interfaces ge-0/0/1 description hijacked",
				"set apply-groups G",
			},
		}
		eng.ApplyWithConfig([]*config.EventPolicy{pol}, cfg)
		eng.HandleEvent(event9984("ping_test_failed"))

		wait9984(t, "deny-configuration expanded rejection", func() bool {
			return eng.Stats().PlantClassInvalid >= 1 && eng.Stats().Rejected >= 1
		})
		if eng.Stats().Committed != 0 {
			t.Fatalf("deny-configuration group bypass committed (%d times)", eng.Stats().Committed)
		}
		if strings.Contains(s.ShowActive(), "hijacked") {
			t.Fatalf("denied interface mutation leaked into active config:\n%s", s.ShowActive())
		}
	})

	t.Run("benign group remediation by restricted configure class still commits", func(t *testing.T) {
		s := newStore(t)
		cfg := installRestrictedConfig9984(t, s, "interfaces ge-0/0/1")

		eng := New(s, nil)
		t.Cleanup(eng.Close)

		pol := &config.EventPolicy{
			Name:       "benign-group",
			Events:     []string{"ping_test_failed"},
			PlantClass: "planter",
			ThenCommands: []string{
				"set groups G system host-name remediated-box",
				"set apply-groups G",
			},
		}
		eng.ApplyWithConfig([]*config.EventPolicy{pol}, cfg)
		eng.HandleEvent(event9984("ping_test_failed"))

		wait9984(t, "benign group remediation commit", func() bool {
			return eng.Stats().Committed >= 1
		})
		if eng.Stats().Committed != 1 {
			t.Fatalf("Committed = %d, want 1", eng.Stats().Committed)
		}
		if !strings.Contains(s.ShowActive(), "remediated-box") {
			t.Fatalf("benign group remediation missing from active config:\n%s", s.ShowActive())
		}
	})
}
