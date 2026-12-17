package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
)

// TestRatesFull24hAllInterfacesWithinSDKLimit20722 verifies that a maximum-
// supported 24h all-interface rate history (MaxRateInterfaces=512 × 1439 minute
// samples, whose unpaged JSON exceeds maxResponseBytes=64 MiB) is fetched
// series-complete by Client.Rates via bounded paging, while small-selector
// queries remain single-page and generic unrelated >64 MiB responses still fail.
func TestRatesFull24hAllInterfacesWithinSDKLimit20722(t *testing.T) {
	const (
		ifaceCount  = api.MaxRateInterfaces // 512
		minuteCount = api.RateMinuteSamples - 1
	)

	apiSrv := api.NewServer(api.Config{})
	hist := apiSrv.RateHistory()

	// Seed 512 interfaces across 1440 minute ticks (1439 rate intervals) using
	// 10-digit Unix timestamps and realistic non-zero rates so the unpaged
	// all-interface JSON exceeds 64 MiB.
	baseTime := time.Unix(1_700_000_040, 0)
	rows := make([]api.RateCounters, ifaceCount)
	for i := range rows {
		rows[i] = api.RateCounters{
			Name:   fmt.Sprintf("ge-0/0/%03d", i),
			Source: api.RateSourceDataplane,
		}
	}
	for tick := 0; tick <= minuteCount+1; tick++ {
		ts := baseTime.Add(time.Duration(tick) * time.Minute)
		for i := range rows {
			rows[i].RxBytes += uint64(12_345_678 + i*137)
			rows[i].TxBytes += uint64(23_456_789 + i*251)
			rows[i].RxPackets += uint64(123_456 + i*17)
			rows[i].TxPackets += uint64(234_567 + i*19)
			rows[i].Drops += uint64(1234 + i)
		}
		hist.Observe(ts, rows, 4096+tick)
	}

	var rateRequests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rates":
			rateRequests.Add(1)
			window := 10 * time.Minute
			if v := r.URL.Query().Get("window"); v != "" {
				d, err := time.ParseDuration(v)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				window = d
			}
			pageSize := 0
			if v := r.URL.Query().Get("page_size"); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				pageSize = n
			}
			snap, err := apiSrv.RatesSnapshotPage(window, r.URL.Query().Get("interface"), pageSize, r.URL.Query().Get("page_token"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": snap})
		case "/api/v1/system/buffers":
			// Unrelated oversized endpoint control (>64 MiB).
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"data":"`))
			chunk := bytes.Repeat([]byte("X"), 64*1024)
			for written := 0; written <= maxResponseBytes; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write([]byte(`"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	// Control 1: Prove the unpaged 24h all-interface response genuinely exceeds
	// the SDK's 64 MiB maxResponseBytes ceiling (fail-on-revert proof of #20722).
	rawResp, err := http.Get(ts.URL + "/api/v1/rates?window=24h")
	if err != nil {
		t.Fatalf("unpaged GET /api/v1/rates: %v", err)
	}
	unpagedBytes, err := io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if err != nil {
		t.Fatalf("read unpaged body: %v", err)
	}
	if unpagedBytes <= maxResponseBytes {
		t.Fatalf("unpaged 512x%d 24h fixture size = %d bytes, expected > %d bytes (64 MiB)", minuteCount, unpagedBytes, maxResponseBytes)
	}

	c := New(ts.URL)
	defer c.Close()
	ctx := context.Background()

	// 2. Full 24h all-interface query through SDK succeeds via bounded paging
	// and reassembles all 512 interfaces and all 1439 samples intact.
	rateRequests.Store(0)
	full, err := c.Rates(ctx, "24h", "")
	if err != nil {
		t.Fatalf("Client.Rates(24h, all) err = %v", err)
	}
	if gotReqs := rateRequests.Load(); gotReqs != ifaceCount/api.MaxRatesPageSize {
		t.Fatalf("Client.Rates(24h, all) made %d paged requests, want %d", gotReqs, ifaceCount/api.MaxRatesPageSize)
	}
	if len(full.Interfaces) != ifaceCount {
		t.Fatalf("Client.Rates(24h, all) interfaces = %d, want %d", len(full.Interfaces), ifaceCount)
	}
	if len(full.Total) != minuteCount {
		t.Fatalf("Client.Rates(24h, all) total samples = %d, want %d", len(full.Total), minuteCount)
	}
	if full.PageSize != 0 || full.NextPageToken != "" {
		t.Fatalf("Client.Rates leaked paging metadata: page_size=%d next_page_token=%q", full.PageSize, full.NextPageToken)
	}
	for i := 0; i < ifaceCount; i++ {
		name := fmt.Sprintf("ge-0/0/%03d", i)
		series, ok := full.Interfaces[name]
		if !ok {
			t.Fatalf("missing interface %s in reassembled rates", name)
		}
		if len(series) != minuteCount {
			t.Fatalf("interface %s samples = %d, want %d", name, len(series), minuteCount)
		}
	}

	// 3. Small-selector control: single interface completes in 1 request.
	rateRequests.Store(0)
	one, err := c.Rates(ctx, "24h", "ge-0/0/000")
	if err != nil {
		t.Fatalf("Client.Rates(24h, ge-0/0/000) err = %v", err)
	}
	if gotReqs := rateRequests.Load(); gotReqs != 1 {
		t.Fatalf("single-interface query made %d requests, want 1", gotReqs)
	}
	if len(one.Interfaces) != 1 || len(one.Interfaces["ge-0/0/000"]) != minuteCount {
		t.Fatalf("single-interface result = %d ifaces, %d samples", len(one.Interfaces), len(one.Interfaces["ge-0/0/000"]))
	}

	// 4. Generic 64 MiB response guard remains intact on unrelated endpoints.
	if _, err := c.SystemBuffers(ctx); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized unrelated endpoint err = %v, want 64 MiB limit error", err)
	}
}
