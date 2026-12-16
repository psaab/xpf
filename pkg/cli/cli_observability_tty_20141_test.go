package cli

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type countingStartObsDP struct {
	fakeCLIObsDP
	startCalls int
}

func (c *countingStartObsDP) CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error) {
	c.startCalls++
	return c.fakeCLIObsDP.CaptureStart(req)
}

// TestDataplaneBinaryCaptureRefusedOnTTY20141 verifies #20141:
// `monitor traffic ... dataplane format pcap|pcapng` must refuse to stream raw
// packet bytes to an interactive terminal (zero bytes written, no dataplane
// capture armed), while redirected non-TTY output remains byte-exact and text
// format stays allowed on a TTY.
func TestDataplaneBinaryCaptureRefusedOnTTY20141(t *testing.T) {
	origCheck := dataplaneCaptureWriterIsTTY
	t.Cleanup(func() { dataplaneCaptureWriterIsTTY = origCheck })

	t.Run("writer_refuses_pcap_and_pcapng_on_tty", func(t *testing.T) {
		dataplaneCaptureWriterIsTTY = func(io.Writer) bool { return true }
		for _, format := range []string{"pcap", "pcapng"} {
			var out bytes.Buffer
			w, finish, err := buildDataplaneCaptureWriter(
				&out,
				dataplaneCaptureArgs{iface: "ge-0/0/0", direction: "rx", format: format},
				"ge-0-0-0",
				256,
				dpuserspace.LinkTypeEthernet,
			)
			if err == nil {
				t.Fatalf("format %q on TTY: expected error, got nil", format)
			}
			if w != nil || finish != nil {
				t.Fatalf("format %q on TTY: expected nil writer and nil finish", format)
			}
			if out.Len() != 0 {
				t.Fatalf("format %q on TTY wrote %d bytes before failing", format, out.Len())
			}
			if !strings.Contains(err.Error(), "redirect") {
				t.Fatalf("format %q error lacks redirect guidance: %v", format, err)
			}
		}
	})

	t.Run("handler_refuses_before_capture_start_on_tty", func(t *testing.T) {
		dataplaneCaptureWriterIsTTY = func(io.Writer) bool { return true }
		dp := &countingStartObsDP{fakeCLIObsDP: fakeCLIObsDP{Manager: dataplane.New()}}
		c := &CLI{dp: dp}
		for _, format := range []string{"pcap", "pcapng"} {
			err := c.handleMonitorTrafficDataplane([]string{
				"interface", "ge-0/0/0", "dataplane", "format", format,
			})
			if err == nil {
				t.Fatalf("handleMonitorTrafficDataplane(format=%s) on TTY: expected error, got nil", format)
			}
			if dp.startCalls != 0 {
				t.Fatalf("handleMonitorTrafficDataplane(format=%s) armed dataplane capture %d times on TTY", format, dp.startCalls)
			}
		}
	})

	t.Run("cli_pipe_filter_cannot_bypass_tty_check", func(t *testing.T) {
		// Even with real writerIsTerminal (where dispatchWithPipe replaces
		// os.Stdout with an os.Pipe whose TCGETS probe is false), piping a
		// binary capture through `| no-more` or `| match` must be refused
		// before CaptureStart so raw bytes never reach the terminal behind
		// the CLI pipe (#20141).
		dataplaneCaptureWriterIsTTY = writerIsTerminal
		dp := &countingStartObsDP{fakeCLIObsDP: fakeCLIObsDP{Manager: dataplane.New()}}
		c := &CLI{dp: dp}
		for _, line := range []string{
			"monitor traffic interface ge-0/0/0 dataplane format pcap | no-more",
			"monitor traffic interface ge-0/0/0 dataplane format pcapng | match foo",
		} {
			var err error
			out := captureStdout(t, func() {
				err = c.dispatch(line)
			})
			if err == nil {
				t.Fatalf("dispatch(%q) = nil, want rejection", line)
			}
			if dp.startCalls != 0 {
				t.Fatalf("dispatch(%q) armed dataplane capture %d times", line, dp.startCalls)
			}
			if len(out) != 0 {
				t.Fatalf("dispatch(%q) wrote %d bytes before failing: %q", line, len(out), out)
			}
		}
	})

	t.Run("text_format_allowed_on_tty", func(t *testing.T) {
		dataplaneCaptureWriterIsTTY = func(io.Writer) bool { return true }
		var out bytes.Buffer
		w, _, err := buildDataplaneCaptureWriter(
			&out,
			dataplaneCaptureArgs{iface: "ge-0/0/0", direction: "rx", format: "text"},
			"ge-0-0-0",
			256,
			dpuserspace.LinkTypeEthernet,
		)
		if err != nil {
			t.Fatalf("text format on TTY unexpectedly failed: %v", err)
		}
		if err := w(dpuserspace.CapturePacketWire{
			TsSec: 1700000000, Interface: "ge-0/0/0\x1b]0;pwn\x07", Direction: "rx",
			LinkType: dpuserspace.LinkTypeEthernet, OrigLen: 8,
			DataHex: hex.EncodeToString([]byte("\x1b]0;evil\x07")),
		}); err != nil {
			t.Fatalf("write text packet: %v", err)
		}
		if strings.ContainsRune(out.String(), '\x1b') {
			t.Fatalf("text output leaked raw ESC byte: %q", out.String())
		}
	})

	t.Run("redirected_non_tty_remains_byte_exact", func(t *testing.T) {
		dataplaneCaptureWriterIsTTY = writerIsTerminal
		r, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer r.Close()
		if writerIsTerminal(wPipe) {
			wPipe.Close()
			t.Fatalf("writerIsTerminal(pipe) = true, want false")
		}
		wPipe.Close()

		rawPayload := []byte{0x1b, ']', '0', ';', 't', 'e', 's', 't', 0x07, 0xde, 0xad, 0xbe, 0xef}

		var pcapBuf bytes.Buffer
		pcapWrite, _, err := buildDataplaneCaptureWriter(
			&pcapBuf,
			dataplaneCaptureArgs{iface: "ge-0/0/0", direction: "rx", format: "pcap"},
			"ge-0-0-0",
			256,
			dpuserspace.LinkTypeEthernet,
		)
		if err != nil {
			t.Fatalf("pcap on redirected buffer failed: %v", err)
		}
		if err := pcapWrite(dpuserspace.CapturePacketWire{
			TsSec: 1700000000, TsNsec: 5000, OrigLen: uint16(len(rawPayload)),
			LinkType: dpuserspace.LinkTypeEthernet, DataHex: hex.EncodeToString(rawPayload),
		}); err != nil {
			t.Fatalf("pcap WritePacket: %v", err)
		}
		if pcapBuf.Len() < 24+16+len(rawPayload) {
			t.Fatalf("pcap buffer too short: %d bytes", pcapBuf.Len())
		}
		if magic := binary.LittleEndian.Uint32(pcapBuf.Bytes()[:4]); magic != 0xa1b23c4d {
			t.Fatalf("pcap magic = 0x%x, want 0xa1b23c4d", magic)
		}
		if !bytes.Contains(pcapBuf.Bytes(), rawPayload) {
			t.Fatalf("redirected pcap corrupted raw packet bytes")
		}

		var ngBuf bytes.Buffer
		ngWrite, _, err := buildDataplaneCaptureWriter(
			&ngBuf,
			dataplaneCaptureArgs{iface: "ge-0/0/0", direction: "rx", format: "pcapng"},
			"ge-0-0-0",
			256,
			dpuserspace.LinkTypeEthernet,
		)
		if err != nil {
			t.Fatalf("pcapng on redirected buffer failed: %v", err)
		}
		if err := ngWrite(dpuserspace.CapturePacketWire{
			TsSec: 1700000000, TsNsec: 5000, OrigLen: uint16(len(rawPayload)),
			LinkType: dpuserspace.LinkTypeEthernet, DataHex: hex.EncodeToString(rawPayload),
		}); err != nil {
			t.Fatalf("pcapng WritePacket: %v", err)
		}
		if ngBuf.Len() < 4 || binary.LittleEndian.Uint32(ngBuf.Bytes()[:4]) != 0x0a0d0d0a {
			t.Fatalf("pcapng SHB magic missing")
		}
		if !bytes.Contains(ngBuf.Bytes(), rawPayload) {
			t.Fatalf("redirected pcapng corrupted raw packet bytes")
		}
	})
}
