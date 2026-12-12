package networkd

import (
	"os"
	"testing"
)

// #16791: Apply's activation tail now consults linkExists (over
// net.InterfaceByName) to skip managed rows that name no live netdev.
// The unit sandbox guarantees only the loopback, so tests whose fixtures
// use production-style names (trust0, dmz0, wan0, ...) would otherwise see
// those names as "absent" and never exercise the normal reconfigure path
// their argv/count assertions were written against. Default linkExists in
// tests to "present" so every pre-existing tail test keeps exercising the
// path it always did; the #16791 tests override it per-test to model
// absent (and, via stubLinkExists16791, present) links explicitly.
// prodNetworkdFailedLinks / prodNetworkdLinkStates / prodLinkExists are the
// production queries saved before TestMain stubs them, so unit cells and
// isolated-netns tests can run the real functions explicitly (#18597, #18615).
var (
	prodNetworkdFailedLinks func() (map[string]bool, error)
	prodNetworkdLinkStates  func() (map[string]networkdLinkState, error)
	prodLinkExists          func(string) (bool, error)
)

func TestMain(m *testing.M) {
	origLinkExists := linkExists
	prodLinkExists = origLinkExists
	linkExists = func(string) (bool, error) { return true, nil }
	// #18597/#18615: the tail queries networkd link states; the sandbox has no
	// networkd, and a failed query falls back to the full pass. Default to
	// "no links listed as failed/configuring" so tail tests exercise the
	// narrowed set they assert; keep_master_18597_test.go and
	// stuck_configuring_18615_test.go cover failed, stuck-configuring, and
	// query-error arms explicitly. Leave networkdFailedLinks nil (production
	// default) so tests that override networkdFailedLinks directly are honoured
	// cleanly by queryNetworkdLinkStatesForApply.
	origLinkStates := networkdLinkStates
	prodNetworkdLinkStates = origLinkStates
	networkdLinkStates = func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{}, nil
	}
	prodNetworkdFailedLinks = defaultNetworkdFailedLinks
	code := m.Run()
	networkdLinkStates = origLinkStates
	linkExists = origLinkExists
	os.Exit(code)
}
