package sysinfo

import (
	"strings"
	"testing"
)

func TestWriteProcessesSummaryUsesPSOutput(t *testing.T) {
	var got strings.Builder
	WriteProcessesSummary(&got, []byte("PID USER PRI NI VSZ RSS STAT TIME %CPU COMMAND\n42 root 20 0 2048 1024 R 00:01 12.5 fixture\n"))
	for _, want := range []string{
		"load averages:",
		" processes:",
		"CPU:",
		"Mem:",
		"Swap:",
		"  PID USERNAME",
		"42 root",
		"fixture",
	} {
		if !strings.Contains(got.String(), want) {
			t.Errorf("summary output missing %q:\n%s", want, got.String())
		}
	}
}

func TestWriteProcessesSummaryPreservesMultiwordComm_19778(t *testing.T) {
	var got strings.Builder
	psOut := strings.Join([]string{
		"  PID USER PRI  NI    VSZ    RSS STAT     TIME %CPU COMMAND",
		"  101 root  20   0   4096   2048 R    00:01:02 45.2 worker east",
		"  102 root  20   0   4096   2048 R    00:00:58 41.0 worker west",
		"  103 root  20   0   2048   1024 S    00:00:10  1.5 tmux: server",
		"  104 root  20   0   1024    512 S    00:00:01  0.1 single",
		"  105 root  20   0   1024    512 S    00:00:01  0.1",
	}, "\n") + "\n"

	WriteProcessesSummary(&got, []byte(psOut))
	out := got.String()
	for _, want := range []string{
		"101 root", "45.2% worker east\n",
		"102 root", "41.0% worker west\n",
		"103 root", "1.5% tmux: server\n",
		"104 root", "0.1% single\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "105 root") {
		t.Errorf("row missing COMMAND column should be skipped:\n%s", out)
	}
}
