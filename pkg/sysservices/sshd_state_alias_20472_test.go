package sysservices

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestProbeSSHDFallsBackToSSHServiceAlias20472 verifies that ProbeSSHDState
// shares the #19335 sshd.service -> ssh.service alias fallback when
// sshd.service reports LoadState=not-found.
func TestProbeSSHDFallsBackToSSHServiceAlias20472(t *testing.T) {
	tests := []struct {
		name      string
		sshSvcOut string
		socketOut string
		wantState SSHDState
		wantUnits string
	}{
		{
			name:      "socket-activated via ssh.service fallback",
			sshSvcOut: "loaded\\ninactive\\ndead\\n",
			socketOut: "loaded\\nactive\\nlistening\\n",
			wantState: SSHDRunningSocketActivated,
			wantUnits: "sshd.service\nssh.service\nssh.socket\n",
		},
		{
			name:      "active via ssh.service fallback",
			sshSvcOut: "loaded\\nactive\\nrunning\\n",
			socketOut: "loaded\\ninactive\\ndead\\n",
			wantState: SSHDRunning,
			wantUnits: "sshd.service\nssh.service\n",
		},
		{
			name:      "stopped via ssh.service fallback",
			sshSvcOut: "loaded\\ninactive\\ndead\\n",
			socketOut: "loaded\\ninactive\\ndead\\n",
			wantState: SSHDStopped,
			wantUnits: "sshd.service\nssh.service\nssh.socket\n",
		},
		{
			name:      "both sshd.service and ssh.service not-found stays unknown",
			sshSvcOut: "not-found\\ninactive\\ndead\\n",
			socketOut: "loaded\\nactive\\nlistening\\n",
			wantState: SSHDUnknown,
			wantUnits: "sshd.service\nssh.service\n",
		},
		{
			name:      "malformed ssh.service output stays unknown",
			sshSvcOut: "loaded\\n",
			socketOut: "loaded\\nactive\\nlistening\\n",
			wantState: SSHDUnknown,
			wantUnits: "sshd.service\nssh.service\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			unitLog := filepath.Join(dir, "units")
			fakeSystemctl := filepath.Join(dir, "systemctl")
			script := "#!/bin/sh\n" +
				"printf '%s\\n' \"$2\" >> \"$XPF_SSHD_UNIT_LOG\"\n" +
				"case \"$2\" in\n" +
				"  sshd.service) printf 'not-found\\ninactive\\ndead\\n' ;;\n" +
				"  ssh.service) printf '" + tc.sshSvcOut + "' ;;\n" +
				"  ssh.socket) printf '" + tc.socketOut + "' ;;\n" +
				"  *) exit 1 ;;\n" +
				"esac\n"
			if err := os.WriteFile(fakeSystemctl, []byte(script), 0o755); err != nil {
				t.Fatalf("write fake systemctl: %v", err)
			}
			t.Setenv("XPF_SSHD_UNIT_LOG", unitLog)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

			got := ProbeSSHDState(context.Background())
			if got != tc.wantState {
				t.Fatalf("ProbeSSHDState() = %v (%q), want %v (%q)", got, got.String(), tc.wantState, tc.wantState.String())
			}
			units, err := os.ReadFile(unitLog)
			if err != nil {
				t.Fatalf("read unit log: %v", err)
			}
			if string(units) != tc.wantUnits {
				t.Fatalf("queried units = %q, want %q", string(units), tc.wantUnits)
			}
		})
	}
}
