package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/api"
)

func minimalClassicPCAPHeader() []byte {
	// Standard 24-byte nanosecond classic PCAP global header (little-endian).
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b23c4d)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	return hdr
}

// TestCaptureClassicPCAPTrailers20611 verifies that CaptureStream, Capture, and
// CaptureWithStats retain HTTP completion trailers on classic-PCAP streams:
//   - HTTP 200 classic PCAP with aborted trailer errors as *CaptureTerminalError
//     through both CaptureStream and Capture/CaptureWithStats;
//   - HTTP 200 classic PCAP with complete/0-drop succeeds and exposes stats;
//   - HTTP 200 classic PCAP with complete + reported drops succeeds and exposes
//     the dropped count through both streaming and buffered APIs;
//   - HTTP 200 classic PCAP with cancelled or missing announced status fails closed;
//   - legacy responses omitting X-XPF-Capture-* trailers succeed with
//     TrailersPresent=false.
func TestCaptureClassicPCAPTrailers20611(t *testing.T) {
	pcapHeader := minimalClassicPCAPHeader()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req CaptureRequest
		_ = r.ParseForm()
		rawBody, _ := io.ReadAll(r.Body)
		bodyStr := string(rawBody)

		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		flusher, _ := w.(http.Flusher)

		switch {
		case strings.Contains(bodyStr, `"aborted"`):
			w.Header().Add("Trailer", api.CaptureTrailerCaptured)
			w.Header().Add("Trailer", api.CaptureTrailerDropped)
			w.Header().Add("Trailer", api.CaptureTrailerStatus)
			w.Header().Add("Trailer", api.CaptureTrailerError)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pcapHeader)
			if flusher != nil {
				flusher.Flush()
			}
			w.Header().Set(api.CaptureTrailerCaptured, "7")
			w.Header().Set(api.CaptureTrailerDropped, "3")
			w.Header().Set(api.CaptureTrailerStatus, "aborted")
			w.Header().Set(api.CaptureTrailerError, "helper drain RPC failed")

		case strings.Contains(bodyStr, `"cancelled"`):
			w.Header().Add("Trailer", api.CaptureTrailerCaptured)
			w.Header().Add("Trailer", api.CaptureTrailerDropped)
			w.Header().Add("Trailer", api.CaptureTrailerStatus)
			w.Header().Add("Trailer", api.CaptureTrailerError)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pcapHeader)
			if flusher != nil {
				flusher.Flush()
			}
			w.Header().Set(api.CaptureTrailerCaptured, "2")
			w.Header().Set(api.CaptureTrailerDropped, "0")
			w.Header().Set(api.CaptureTrailerStatus, "cancelled")

		case strings.Contains(bodyStr, `"missing-status"`):
			w.Header().Add("Trailer", api.CaptureTrailerStatus)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pcapHeader)
			if flusher != nil {
				flusher.Flush()
			}

		case strings.Contains(bodyStr, `"complete-zero-drop"`):
			w.Header().Add("Trailer", api.CaptureTrailerCaptured)
			w.Header().Add("Trailer", api.CaptureTrailerDropped)
			w.Header().Add("Trailer", api.CaptureTrailerStatus)
			w.Header().Add("Trailer", api.CaptureTrailerError)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pcapHeader)
			if flusher != nil {
				flusher.Flush()
			}
			w.Header().Set(api.CaptureTrailerCaptured, "5")
			w.Header().Set(api.CaptureTrailerDropped, "0")
			w.Header().Set(api.CaptureTrailerStatus, "complete")

		case strings.Contains(bodyStr, `"complete-with-drops"`):
			w.Header().Add("Trailer", api.CaptureTrailerCaptured)
			w.Header().Add("Trailer", api.CaptureTrailerDropped)
			w.Header().Add("Trailer", api.CaptureTrailerStatus)
			w.Header().Add("Trailer", api.CaptureTrailerError)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pcapHeader)
			if flusher != nil {
				flusher.Flush()
			}
			w.Header().Set(api.CaptureTrailerCaptured, "10")
			w.Header().Set(api.CaptureTrailerDropped, "42")
			w.Header().Set(api.CaptureTrailerStatus, "complete")

		case strings.Contains(bodyStr, `"legacy-no-trailers"`):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pcapHeader)

		default:
			_ = req
			http.Error(w, "unknown test scenario", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := New(srv.URL)
	defer c.Close()
	ctx := context.Background()

	t.Run("aborted_classic_pcap_errors_in_both_methods", func(t *testing.T) {
		req := CaptureRequest{Interface: "aborted", Format: "pcap"}

		// 1. CaptureStream: draining to EOF surfaces *CaptureTerminalError.
		rc, ct, err := c.CaptureStream(ctx, req)
		if err != nil {
			t.Fatalf("CaptureStream initial err = %v, want nil before EOF", err)
		}
		if ct != "application/vnd.tcpdump.pcap" {
			t.Fatalf("CaptureStream Content-Type = %q", ct)
		}
		gotBytes, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if len(gotBytes) != len(pcapHeader) {
			t.Fatalf("CaptureStream partial bytes = %d, want %d", len(gotBytes), len(pcapHeader))
		}
		var termErr *CaptureTerminalError
		if !errors.As(readErr, &termErr) {
			t.Fatalf("CaptureStream read err = %v, want *CaptureTerminalError", readErr)
		}
		if termErr.Status != "aborted" || termErr.Captured != 7 || termErr.Dropped != 3 || termErr.Message != "helper drain RPC failed" || !termErr.TrailersPresent {
			t.Fatalf("CaptureStream terminal error = %+v", termErr)
		}
		stats, ok := CaptureStatsFromReader(rc)
		if !ok || !stats.TrailersPresent || stats.Status != "aborted" || stats.Captured != 7 || stats.Dropped != 3 {
			t.Fatalf("CaptureStatsFromReader = (%+v, %v)", stats, ok)
		}

		// 2. Capture: buffered download must ALSO fail with *CaptureTerminalError.
		buf, bufCT, capErr := c.Capture(ctx, req)
		if buf != nil || bufCT != "application/vnd.tcpdump.pcap" {
			t.Fatalf("Capture(aborted) = (%d bytes, %q, %v), want nil bytes", len(buf), bufCT, capErr)
		}
		var bufTermErr *CaptureTerminalError
		if !errors.As(capErr, &bufTermErr) || bufTermErr.Status != "aborted" || bufTermErr.Dropped != 3 {
			t.Fatalf("Capture(aborted) err = %v, want *CaptureTerminalError(aborted, dropped=3)", capErr)
		}
	})

	t.Run("cancelled_and_missing_announced_status_fail_closed", func(t *testing.T) {
		_, _, err := c.Capture(ctx, CaptureRequest{Interface: "cancelled", Format: "pcap"})
		var termErr *CaptureTerminalError
		if !errors.As(err, &termErr) || termErr.Status != "cancelled" || termErr.Captured != 2 {
			t.Fatalf("Capture(cancelled) err = %v, want *CaptureTerminalError(cancelled)", err)
		}

		_, _, err = c.Capture(ctx, CaptureRequest{Interface: "missing-status", Format: "pcap"})
		var incErr *CaptureTerminalError
		if !errors.As(err, &incErr) || incErr.Status != "incomplete" || !incErr.TrailersPresent {
			t.Fatalf("Capture(missing-status) err = %v, want *CaptureTerminalError(incomplete)", err)
		}
	})

	t.Run("complete_zero_drop_succeeds", func(t *testing.T) {
		req := CaptureRequest{Interface: "complete-zero-drop", Format: "pcap"}

		raw, ct, err := c.Capture(ctx, req)
		if err != nil || ct != "application/vnd.tcpdump.pcap" || len(raw) != len(pcapHeader) {
			t.Fatalf("Capture(complete-zero-drop) = (%d bytes, %q, %v)", len(raw), ct, err)
		}
		res, err := c.CaptureWithStats(ctx, req)
		if err != nil {
			t.Fatalf("CaptureWithStats(complete-zero-drop) err = %v", err)
		}
		if !res.Stats.TrailersPresent || res.Stats.Status != "complete" || res.Stats.Captured != 5 || res.Stats.Dropped != 0 {
			t.Fatalf("CaptureWithStats(complete-zero-drop) stats = %+v", res.Stats)
		}
	})

	t.Run("complete_with_drops_exposes_counts_in_both_apis", func(t *testing.T) {
		req := CaptureRequest{Interface: "complete-with-drops", Format: "pcap"}

		rc, _, err := c.CaptureStream(ctx, req)
		if err != nil {
			t.Fatalf("CaptureStream err = %v", err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || len(raw) != len(pcapHeader) {
			t.Fatalf("CaptureStream read = (%d bytes, %v)", len(raw), err)
		}
		stats, ok := CaptureStatsFromReader(rc)
		if !ok || !stats.TrailersPresent || stats.Status != "complete" || stats.Captured != 10 || stats.Dropped != 42 {
			t.Fatalf("CaptureStream stats = (%+v, %v), want captured=10 dropped=42", stats, ok)
		}

		res, err := c.CaptureWithStats(ctx, req)
		if err != nil {
			t.Fatalf("CaptureWithStats err = %v", err)
		}
		if !res.Stats.TrailersPresent || res.Stats.Status != "complete" || res.Stats.Captured != 10 || res.Stats.Dropped != 42 {
			t.Fatalf("CaptureWithStats stats = %+v, want captured=10 dropped=42", res.Stats)
		}
	})

	t.Run("legacy_missing_trailers_distinguished", func(t *testing.T) {
		req := CaptureRequest{Interface: "legacy-no-trailers", Format: "pcap"}

		rc, _, err := c.CaptureStream(ctx, req)
		if err != nil {
			t.Fatalf("CaptureStream(legacy) err = %v", err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || len(raw) != len(pcapHeader) {
			t.Fatalf("CaptureStream(legacy) read = (%d bytes, %v)", len(raw), err)
		}
		stats, ok := CaptureStatsFromReader(rc)
		if !ok || stats.TrailersPresent || stats.Status != "" {
			t.Fatalf("CaptureStream(legacy) stats = (%+v, %v), want TrailersPresent=false", stats, ok)
		}

		res, err := c.CaptureWithStats(ctx, req)
		if err != nil || res.Stats.TrailersPresent || len(res.Data) != len(pcapHeader) {
			t.Fatalf("CaptureWithStats(legacy) = (%+v, %v)", res.Stats, err)
		}
	})
}
