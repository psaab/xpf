package feeds

import (
	"os"
	"strings"
	"testing"
)

// TestHoldIntervalContractDocsConsistent_20381 pins #20381:
// pkg/feeds/README.md must not deny the implemented per-binding fail-mode
// feature (#9689), and feeds.go's recordFailure doc comment must qualify the
// hold-drop enforcement outcome by fail-mode (drop vs default retain).
func TestHoldIntervalContractDocsConsistent_20381(t *testing.T) {
	readmeBytes, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)
	if strings.Contains(readme, "per-binding fail mode") && strings.Contains(readme, "is not implemented") {
		t.Fatal("README.md contradicts #9689 by claiming per-binding fail mode is not implemented")
	}
	if !strings.Contains(readme, "Hold-interval fail mode per binding (#9689)") {
		t.Fatal("README.md missing #9689 hold-interval fail mode section")
	}

	feedsBytes, err := os.ReadFile("feeds.go")
	if err != nil {
		t.Fatalf("read feeds.go: %v", err)
	}
	feedsSrc := string(feedsBytes)
	if strings.Contains(feedsSrc, "with an onUpdate so enforcement sees the now-empty set") {
		t.Fatal("feeds.go recordFailure comment still claims unconditional enforced empty set without fail-mode qualifier")
	}
	if !strings.Contains(feedsSrc, "under `fail-mode drop` (#9689)") || !strings.Contains(feedsSrc, "default `fail-mode retain` (#9527)") {
		t.Fatal("feeds.go recordFailure comment must distinguish fail-mode drop vs default fail-mode retain")
	}
}
