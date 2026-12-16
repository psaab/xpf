package grpcapi

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/bmp"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestShowBMPSanitizesSenderTLVs20363 verifies that showBMP escapes terminal
// control sequences, newlines, OSC payloads, and invalid UTF-8 in BMP
// Initiation SysName and SysDescr TLVs while preserving ordinary UTF-8 text
// (#20363).
func TestShowBMPSanitizesSenderTLVs20363(t *testing.T) {
	s := &Server{
		bmpStatusFn: func(includeProvenance bool, limit int) bmp.StatusSnapshot {
			return bmp.StatusSnapshot{
				Configured: true,
				Listen:     "127.0.0.1:11019",
				Table:      "inet.0",
				State:      "settled",
				Stats: bmp.Stats{
					Connected: true,
					SysName:   "edge-1\x1b]52;c;ZGF0YQ==\x07\nForged: row",
					SysDescr:  "FRR\x1b[31m-München-\xff",
				},
			}
		},
	}

	resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "bmp"})
	if err != nil {
		t.Fatalf("ShowText(bmp) error = %v", err)
	}
	out := resp.GetOutput()

	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("raw ESC byte leaked into showBMP output:\n%q", out)
	}
	if strings.ContainsRune(out, '\x07') {
		t.Fatalf("raw BEL byte leaked into showBMP output:\n%q", out)
	}
	if strings.Contains(out, "\nForged: row") {
		t.Fatalf("embedded newline forged a new output line:\n%s", out)
	}
	wantSubstrings := []string{
		`edge-1\x1b]52;c;ZGF0YQ==\x07\x0aForged: row`,
		`FRR\x1b[31m-München-\xff`,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(out, want) {
			t.Errorf("showBMP output missing sanitized substring %q:\n%s", want, out)
		}
	}
}
