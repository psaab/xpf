package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRatesHandlerPaging20722(t *testing.T) {
	srv := NewServer(Config{})
	h := srv.RateHistory()
	base := time.Unix(1_700_000_000, 0)

	makeRows := func(mult uint64) []RateCounters {
		rows := make([]RateCounters, 5)
		for i := range rows {
			rows[i] = RateCounters{
				Name:      fmt.Sprintf("ge-0/0/%d", i),
				Source:    RateSourceDataplane,
				RxBytes:   mult * 1000 * uint64(i+1),
				TxBytes:   mult * 500 * uint64(i+1),
				RxPackets: mult * 10 * uint64(i+1),
				TxPackets: mult * 5 * uint64(i+1),
			}
		}
		return rows
	}
	h.Observe(base, makeRows(1), 5)
	h.Observe(base.Add(time.Second), makeRows(2), 7)

	doRates := func(rawURL string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.ratesHandler(rec, httptest.NewRequest(http.MethodGet, rawURL, nil))
		return rec
	}

	// 1. Multi-page walk with page_size=2 yields all 5 interfaces in sorted order
	// with Total on page 1 only and empty next_page_token on the final page.
	gotIfaces := map[string][]RateSample{}
	var gotTotal []RateSample
	token := ""
	pages := 0
	for {
		u := "/api/v1/rates?window=10m&page_size=2"
		if token != "" {
			u += "&page_token=" + token
		}
		rec := doRates(u)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200 (body=%s)", u, rec.Code, rec.Body.String())
		}
		var env struct {
			Success bool          `json:"success"`
			Data    RatesResponse `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.Success {
			t.Fatalf("decode page %d: err=%v body=%s", pages, err, rec.Body.String())
		}
		if env.Data.PageSize != 2 {
			t.Fatalf("page %d PageSize = %d, want 2", pages, env.Data.PageSize)
		}
		if pages == 0 {
			if len(env.Data.Total) == 0 {
				t.Fatalf("page 0 missing Total")
			}
			gotTotal = env.Data.Total
		} else if len(env.Data.Total) != 0 {
			t.Fatalf("continuation page %d unexpectedly repeated Total (%d samples)", pages, len(env.Data.Total))
		}
		for name, s := range env.Data.Interfaces {
			if _, dup := gotIfaces[name]; dup {
				t.Fatalf("duplicate interface %q on page %d", name, pages)
			}
			gotIfaces[name] = s
		}
		pages++
		if env.Data.NextPageToken == "" {
			break
		}
		token = env.Data.NextPageToken
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}
	if pages != 3 {
		t.Fatalf("pages = %d, want 3 for 5 interfaces at page_size=2", pages)
	}
	if len(gotIfaces) != 5 || len(gotTotal) == 0 {
		t.Fatalf("reassembled %d interfaces, %d total samples; want 5 interfaces", len(gotIfaces), len(gotTotal))
	}

	// 2. Oversized page_size clamps to MaxRatesPageSize.
	recClamp := doRates("/api/v1/rates?window=10m&page_size=999")
	if recClamp.Code != http.StatusOK {
		t.Fatalf("clamp status = %d, want 200", recClamp.Code)
	}
	var clampEnv struct {
		Data RatesResponse `json:"data"`
	}
	if err := json.Unmarshal(recClamp.Body.Bytes(), &clampEnv); err != nil {
		t.Fatal(err)
	}
	if clampEnv.Data.PageSize != MaxRatesPageSize {
		t.Fatalf("clamped PageSize = %d, want %d", clampEnv.Data.PageSize, MaxRatesPageSize)
	}

	// 3. Invalid pagination parameters return HTTP 400.
	for _, bad := range []string{
		"/api/v1/rates?page_size=-1",
		"/api/v1/rates?page_size=abc",
		"/api/v1/rates?page_token=v1:Z2UtMC8wLzA",
		"/api/v1/rates?page_size=2&page_token=not-a-valid-token",
		"/api/v1/rates?page_size=2&page_token=v1:!!!",
	} {
		rec := doRates(bad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400 (body=%s)", bad, rec.Code, rec.Body.String())
		}
	}
}
