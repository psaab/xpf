package daemon

import (
	"os"
	"testing"
)

type fakeBusyPollFS20532 struct {
	files     map[string]string
	writes    int
	failWrite bool
}

func (f *fakeBusyPollFS20532) listCPUGovernorPaths() []string { return nil }
func (f *fakeBusyPollFS20532) listNeighDirs(string) []string  { return nil }
func (f *fakeBusyPollFS20532) readFile(path string) ([]byte, error) {
	v, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return []byte(v), nil
}
func (f *fakeBusyPollFS20532) writeFile(path string, data []byte) error {
	f.writes++
	if f.failWrite {
		return os.ErrPermission
	}
	f.files[path] = string(data)
	return nil
}

func TestBusyPollTunablesOptInRaiseOnlyAndRestore20532(t *testing.T) {
	fs := &fakeBusyPollFS20532{
		files: map[string]string{
			"/proc/sys/net/core/busy_poll": "0\n",
			"/proc/sys/net/core/busy_read": "120\n",
		},
	}
	d := &Daemon{}

	// 1. Default claim-host-tunables=false must never write either sysctl.
	d.applyBusyPollTunablesWith(true, false, true, fs)
	if fs.writes != 0 {
		t.Fatalf("claim-host-tunables=false wrote %d times, want 0", fs.writes)
	}

	// 2. Claim enabled + busy-poll raises 0 -> 50 and preserves 120 (raise-only).
	d.applyBusyPollTunablesWith(true, true, true, fs)
	if got := fs.files["/proc/sys/net/core/busy_poll"]; got != "50" {
		t.Fatalf("busy_poll = %q, want 50", got)
	}
	if got := fs.files["/proc/sys/net/core/busy_read"]; got != "120\n" {
		t.Fatalf("busy_read = %q, want untouched 120", got)
	}

	// 3. Switching to interrupt mode restores busy_poll back to exact prior 0.
	d.applyBusyPollTunablesWith(true, true, false, fs)
	if got := fs.files["/proc/sys/net/core/busy_poll"]; got != "0" {
		t.Fatalf("busy_poll after interrupt mode = %q, want 0", got)
	}

	// 4. Re-claim in busy-poll, then disable claim-host-tunables -> restores 0.
	d.applyBusyPollTunablesWith(true, true, true, fs)
	if got := fs.files["/proc/sys/net/core/busy_poll"]; got != "50" {
		t.Fatalf("busy_poll re-claimed = %q, want 50", got)
	}
	d.applyBusyPollTunablesWith(true, false, true, fs)
	if got := fs.files["/proc/sys/net/core/busy_poll"]; got != "0" {
		t.Fatalf("busy_poll after claim disable = %q, want 0", got)
	}

	// 5. Re-claim in busy-poll, simulate a transient write failure on a later
	// re-apply after a lower value appears -> MUST preserve original captured "0"
	// so shutdown restore still reverts to "0" (#20532).
	d.applyBusyPollTunablesWith(true, true, true, fs)
	if got := fs.files["/proc/sys/net/core/busy_poll"]; got != "50" {
		t.Fatalf("busy_poll before re-apply = %q, want 50", got)
	}
	fs.files["/proc/sys/net/core/busy_poll"] = "25"
	fs.failWrite = true
	d.applyBusyPollTunablesWith(true, true, true, fs)
	fs.failWrite = false
	fs.files["/proc/sys/net/core/busy_poll"] = "50"
	restoreStep0Captures(d.priorTunables, false, fs, nil)
	if got := fs.files["/proc/sys/net/core/busy_poll"]; got != "0" {
		t.Fatalf("busy_poll after failed re-apply + shutdown restore = %q, want 0", got)
	}
}
