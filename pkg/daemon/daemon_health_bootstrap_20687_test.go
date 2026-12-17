package daemon

import (
	"bytes"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/bootstrapshow"
)

func TestBootstrapShowSnapshotWiresLiveBootstrapMode20687(t *testing.T) {
	d := &Daemon{}
	d.bootstrapMu.Lock()
	d.bootstrapImportStatus = bootstrapshow.StatusFailed
	d.bootstrapImportError = "parse error at line 7: bad stanza"
	d.bootstrapImportUnixSec = 1755792000
	d.bootstrapMu.Unlock()

	// 1. While still in bootstrap mode, snapshot reports CurrentBootstrapKnown=true,
	// InBootstrap=true, and Render retains lifeline-safe recovery guidance.
	d.bootstrapMode.Store(true)
	activeSnap := d.bootstrapShowSnapshot()
	if !activeSnap.CurrentBootstrapKnown || !activeSnap.InBootstrap || !activeSnap.Failed {
		t.Fatalf("active bootstrapShowSnapshot() = %+v, want CurrentBootstrapKnown=true InBootstrap=true Failed=true", activeSnap)
	}
	var activeBuf bytes.Buffer
	bootstrapshow.Render(&activeBuf, activeSnap)
	activeOut := activeBuf.String()
	if !strings.Contains(activeOut, "The box is in the lifeline-safe") {
		t.Fatalf("active bootstrap render missing recovery guidance:\n%s", activeOut)
	}
	if !strings.Contains(activeOut, "parse error at line 7: bad stanza") {
		t.Fatalf("active bootstrap render missing historical error:\n%s", activeOut)
	}

	// 2. After successful first non-empty config exits bootstrap mode,
	// snapshot reports CurrentBootstrapKnown=true, InBootstrap=false: Render
	// preserves historical status/cause/timestamp while removing present-tense
	// bootstrap claims and recovery instructions.
	d.bootstrapMode.Store(false)
	recoveredSnap := d.bootstrapShowSnapshot()
	if !recoveredSnap.CurrentBootstrapKnown || recoveredSnap.InBootstrap || !recoveredSnap.Failed {
		t.Fatalf("recovered bootstrapShowSnapshot() = %+v, want CurrentBootstrapKnown=true InBootstrap=false Failed=true", recoveredSnap)
	}
	var recBuf bytes.Buffer
	bootstrapshow.Render(&recBuf, recoveredSnap)
	recOut := recBuf.String()
	for _, want := range []string{
		"Status:   import-failed",
		"parse error at line 7: bad stanza",
		"2025-08-21 16:00:00 UTC",
		"exited bootstrap mode",
	} {
		if !strings.Contains(recOut, want) {
			t.Fatalf("recovered render missing %q:\n%s", want, recOut)
		}
	}
	if strings.Contains(recOut, "The box is in the lifeline-safe") {
		t.Fatalf("recovered render must omit present-tense bootstrap claim:\n%s", recOut)
	}

	// 3. Control: failed takeover restores bootstrap mode and recovery guidance.
	d.bootstrapMode.Store(true)
	restoredSnap := d.bootstrapShowSnapshot()
	if !restoredSnap.CurrentBootstrapKnown || !restoredSnap.InBootstrap {
		t.Fatalf("restored bootstrapShowSnapshot() = %+v, want InBootstrap=true", restoredSnap)
	}
}
