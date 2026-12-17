package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/vishvananda/netlink"
)

const (
	// RateSampleInterval is the control-plane rate sampling cadence.
	RateSampleInterval = time.Second
	// RateSecondSamples retains 10 minutes of 1-second samples per interface.
	RateSecondSamples = 600
	// RateMinuteSamples retains 24 hours of 1-minute mean samples per interface.
	RateMinuteSamples = 1440
	// MaxRateInterfaces bounds the number of tracked interface series so
	// dynamic/churning subinterfaces cannot grow memory without bound (#19588).
	MaxRateInterfaces = 512
	// MaxRatesPageSize caps the number of interface series returned in a single
	// paged GET /api/v1/rates response so even full 24h (1440-sample) pages stay
	// well under the Go SDK's 64 MiB generic response limit (#20722).
	MaxRatesPageSize = 64
	// MaxRateAggregateInterfaces bounds lightweight aggregate-only counter
	// baselines beyond MaxRateInterfaces so traffic on interfaces past the
	// detailed-history cap still enters Total without allocating 2040-sample
	// rings per overflow interface (#19776).
	MaxRateAggregateInterfaces = 4096
	// rateInterfaceGraceTicks is the number of consecutive ticks an interface
	// must be absent before its history is evicted. This prevents a transient
	// nil/empty ActiveConfig() or netlink hiccup from wiping 24h of history.
	rateInterfaceGraceTicks = 10
	// RateActiveSessionsUnavailable is passed to Observe when the session count
	// scan failed so Total marks active sessions unavailable instead of
	// publishing a partial or fabricated zero count (#19775).
	RateActiveSessionsUnavailable = -1
	// rateSessionCountTimeout bounds how long a single 1s rate tick waits on an
	// in-flight SessionCountContext scan so a slow session-table walk never
	// stalls 1s interface rate ticks (#19775, #20160).
	rateSessionCountTimeout = 750 * time.Millisecond
	// rateSessionCountActiveTTL caps background SessionCountContext walks to at
	// most once per sessionGaugeTTL (3s) while a rates reader is active, matching
	// /metrics (#4162, #20160).
	rateSessionCountActiveTTL = sessionGaugeTTL
	// rateSessionCountIdleTTL backs off background SessionCountContext walks
	// when no rates consumer has queried RateHistory recently (#20160).
	rateSessionCountIdleTTL = 15 * time.Second
	// rateSessionCountReaderActiveWindow keeps the active TTL engaged after a
	// Query/QueryAt call before relaxing back to rateSessionCountIdleTTL.
	rateSessionCountReaderActiveWindow = 60 * time.Second
	// rateSessionCountSlowTimeout bounds a single background walk so large
	// tables (>750ms) still complete and publish a live session count instead of
	// timing out on every 1s tick (#20160).
	rateSessionCountSlowTimeout = 10 * time.Second
	// rateSessionCountMaxTTL caps adaptive backoff after slow walks.
	rateSessionCountMaxTTL = 30 * time.Second
)

// RateCounterSource identifies which counter source populated Rx/Tx counters on
// a tick so switching between dataplane and kernel netlink counters re-baselines
// cleanly instead of fabricating a lifetime-counter spike.
type RateCounterSource uint8

const (
	RateSourceUnknown RateCounterSource = iota
	RateSourceDataplane
	RateSourceNetlink
)

// RateSample is a single point-in-time traffic rate and active session sample.
type RateSample struct {
	Time                      int64   `json:"t"`
	RxBps                     float64 `json:"rx_bps"`
	TxBps                     float64 `json:"tx_bps"`
	RxPps                     float64 `json:"rx_pps"`
	TxPps                     float64 `json:"tx_pps"`
	DropPps                   float64 `json:"drop_pps"`
	ActiveSessions            int     `json:"active_sessions,omitempty"`
	ActiveSessionsUnavailable bool    `json:"active_sessions_unavailable,omitempty"`
}

// RatesResponse is the JSON payload returned by GET /api/v1/rates.
type RatesResponse struct {
	Sampled               bool                    `json:"sampled"`
	AsOf                  int64                   `json:"as_of,omitempty"`
	Window                string                  `json:"window"`
	StepSec               int                     `json:"step_sec"`
	Total                 []RateSample            `json:"total"`
	Interfaces            map[string][]RateSample `json:"interfaces"`
	UnavailableInterfaces []string                `json:"unavailable_interfaces,omitempty"`
	PartialTotal          bool                    `json:"partial_total,omitempty"`
	OmittedInterfaces     int                     `json:"omitted_interfaces,omitempty"`
	PageSize              int                     `json:"page_size,omitempty"`
	NextPageToken         string                  `json:"next_page_token,omitempty"`
}

// RateCounters is a raw cumulative counter snapshot for one interface on a tick.
type RateCounters struct {
	Name   string
	Source RateCounterSource
	// CoveredByParent is true when Source is RateSourceUnknown because this row
	// is a logical child (e.g. VLAN unit) whose traffic is already counted by an
	// AF_XDP-bound physical parent that succeeded on the same tick (#20437).
	// The child row stays marked unavailable, while Total is not marked partial.
	CoveredByParent  bool
	RxPackets        uint64
	RxBytes          uint64
	TxPackets        uint64
	TxBytes          uint64
	Drops            uint64
	HWDrops          uint64
	HWDropsSupported bool
}

type ratePrev struct {
	observedAt       time.Time
	source           RateCounterSource
	rxPackets        uint64
	rxBytes          uint64
	txPackets        uint64
	txBytes          uint64
	drops            uint64
	hwDrops          uint64
	hwDropsSupported bool
}

type rateRing struct {
	buf   []RateSample
	start int
	n     int
}

func newRateRing(capacity int) *rateRing {
	return &rateRing{buf: make([]RateSample, capacity)}
}

func (r *rateRing) push(s RateSample) {
	if r.n < len(r.buf) {
		r.buf[(r.start+r.n)%len(r.buf)] = s
		r.n++
		return
	}
	r.buf[r.start] = s
	r.start = (r.start + 1) % len(r.buf)
}

func (r *rateRing) shiftBack(delta int64) {
	if r == nil || delta <= 0 || r.n == 0 {
		return
	}
	for i := 0; i < r.n; i++ {
		idx := (r.start + i) % len(r.buf)
		if r.buf[idx].Time > delta {
			r.buf[idx].Time -= delta
		} else {
			r.buf[idx].Time = 0
		}
	}
}

func (r *rateRing) last(n int) []RateSample {
	return r.lastSince(n, 0, false)
}

func (r *rateRing) lastSince(n int, cutoffUnix int64, applyCutoff bool) []RateSample {
	if n <= 0 || r.n == 0 {
		return []RateSample{}
	}
	if n > r.n {
		n = r.n
	}
	out := make([]RateSample, 0, n)
	for i := r.n - n; i < r.n; i++ {
		s := r.buf[(r.start+i)%len(r.buf)]
		if applyCutoff && s.Time <= cutoffUnix {
			continue
		}
		out = append(out, s)
	}
	return out
}

type rateSeries struct {
	seconds             *rateRing
	minutes             *rateRing
	acc                 RateSample
	accDt               float64
	accMinute           int64
	accHasValidSessions bool
	lastTime            int64
	hasLastTime         bool
	lastSample          RateSample
	hasLastSample       bool
	unavailable         bool
	missingTicks        int
}

func newRateSeries() *rateSeries {
	return &rateSeries{
		seconds: newRateRing(RateSecondSamples),
		minutes: newRateRing(RateMinuteSamples),
	}
}

func (se *rateSeries) add(s RateSample, dt float64) {
	// Guard against backward NTP wall-clock steps creating non-monotonic 1s
	// timestamps or duplicate/regressing 1m rollup buckets without pinning a
	// persistent future offset (#20360): rebase buffered timestamps back onto
	// the new wall-clock epoch so s.Time keeps the real wall-clock timestamp
	// and subsequent 1s ticks stay aligned with wall-clock cutoff and UI
	// freshness checks.
	if se.hasLastTime && s.Time <= se.lastTime {
		if s.Time > 0 {
			stepBack := se.lastTime - s.Time + 1
			se.seconds.shiftBack(stepBack)
			se.minutes.shiftBack(stepBack)
			se.lastTime = s.Time - 1
			if se.accDt > 0 {
				if se.lastTime > 0 {
					se.accMinute = (se.lastTime - 1) / 60
				} else {
					se.accMinute = 0
				}
			}
		} else {
			s.Time = se.lastTime + 1
		}
	}
	se.lastTime = s.Time
	se.hasLastTime = true
	se.lastSample = s
	se.hasLastSample = true

	se.seconds.push(s)
	if dt <= 0 {
		dt = 1
	}
	// A sample stamped T covers the interval (T-dt, T]; minute bucket m covers
	// (m*60, (m+1)*60]. Split cross-minute intervals proportionally across wall
	// minutes, bounded by minute retention, while preserving exact-boundary
	// placement and last-valid session-gauge semantics (#20644).
	endMinute := (s.Time - 1) / 60
	if s.Time <= 0 {
		se.accumulateMinute(endMinute, s, dt, true)
		return
	}
	end := float64(s.Time)
	start := end - dt
	startMinute := int64(math.Floor(start / 60.0))
	if startMinute < 0 {
		startMinute = 0
	}
	if startMinute > endMinute {
		startMinute = endMinute
	}
	if se.accDt > 0 && startMinute < se.accMinute {
		startMinute = se.accMinute
	}
	if minMinute := endMinute - RateMinuteSamples; startMinute < minMinute {
		if se.accDt > 0 && se.accMinute < minMinute {
			se.flushMinute()
		}
		startMinute = minMinute
	}
	if startMinute == endMinute {
		se.accumulateMinute(endMinute, s, dt, true)
		return
	}
	for m := startMinute; m <= endMinute; m++ {
		segStart := float64(m * 60)
		if start > segStart {
			segStart = start
		}
		segEnd := float64((m + 1) * 60)
		if end < segEnd {
			segEnd = end
		}
		segDt := segEnd - segStart
		if segDt <= 0 {
			continue
		}
		se.accumulateMinute(m, s, segDt, m == endMinute)
	}
}

func (se *rateSeries) accumulateMinute(minute int64, s RateSample, dt float64, applyGauge bool) {
	if se.accDt > 0 && minute != se.accMinute {
		se.flushMinute()
	}
	se.accMinute = minute
	se.acc.RxBps += s.RxBps * dt
	se.acc.TxBps += s.TxBps * dt
	se.acc.RxPps += s.RxPps * dt
	se.acc.TxPps += s.TxPps * dt
	se.acc.DropPps += s.DropPps * dt
	if applyGauge || se.accDt == 0 {
		if !s.ActiveSessionsUnavailable {
			se.acc.ActiveSessions = s.ActiveSessions // gauge: last valid value wins
			se.acc.ActiveSessionsUnavailable = false
			se.accHasValidSessions = true
		} else if !se.accHasValidSessions {
			se.acc.ActiveSessionsUnavailable = true
		}
	}
	se.accDt += dt
}

func (se *rateSeries) flushMinute() {
	if se.accDt <= 0 {
		return
	}
	w := se.accDt
	se.minutes.push(RateSample{
		Time:                      (se.accMinute + 1) * 60,
		RxBps:                     se.acc.RxBps / w,
		TxBps:                     se.acc.TxBps / w,
		RxPps:                     se.acc.RxPps / w,
		TxPps:                     se.acc.TxPps / w,
		DropPps:                   se.acc.DropPps / w,
		ActiveSessions:            se.acc.ActiveSessions,
		ActiveSessionsUnavailable: se.acc.ActiveSessionsUnavailable,
	})
	se.acc = RateSample{}
	se.accDt = 0
	se.accHasValidSessions = false
}

type rateSessionCache struct {
	mu          sync.Mutex
	inFlight    bool
	hasValue    bool
	count       int
	sampledAt   time.Time
	lastErrAt   time.Time
	retryAfter  time.Time
	lastWalkDur time.Duration
	waitBudget  time.Duration
	slowTimeout time.Duration
}

// RateHistory maintains bounded fixed-size in-memory 1s (10m) and 1m (24h)
// rolling rate histories across all interfaces plus an aggregate total.
type RateHistory struct {
	mu                sync.RWMutex
	ifs               map[string]*rateSeries
	total             *rateSeries
	prev              map[string]ratePrev
	overflowPrev      map[string]ratePrev
	overflowMissed    map[string]int
	overflowLast      map[string]RateSample
	partialTotal      bool
	omittedInterfaces int
	prevTime          time.Time
	nowFn             func() time.Time
	sampled           bool
	lastQueryUnixNano atomic.Int64
	sessionCache      rateSessionCache
}

func (h *RateHistory) setClock(fn func() time.Time) {
	h.mu.Lock()
	h.nowFn = fn
	h.mu.Unlock()
}

// NewRateHistory creates an empty bounded rate history store.
func NewRateHistory() *RateHistory {
	return &RateHistory{
		ifs:            make(map[string]*rateSeries),
		total:          newRateSeries(),
		prev:           make(map[string]ratePrev),
		overflowPrev:   make(map[string]ratePrev),
		overflowMissed: make(map[string]int),
		overflowLast:   make(map[string]RateSample),
	}
}

func computeRateSample(now time.Time, p ratePrev, cur RateCounters) (smp RateSample, ifDt float64, ok bool) {
	if p.observedAt.IsZero() {
		return RateSample{}, 0, false
	}
	ifDt = now.Sub(p.observedAt).Seconds()
	if ifDt <= 0 {
		return RateSample{}, 0, false
	}
	if p.source != cur.Source ||
		cur.RxPackets < p.rxPackets || cur.TxPackets < p.txPackets ||
		cur.RxBytes < p.rxBytes || cur.TxBytes < p.txBytes {
		return RateSample{}, ifDt, false
	}
	var dropDelta uint64
	if cur.Drops >= p.drops {
		dropDelta += cur.Drops - p.drops
	}
	if cur.HWDropsSupported && p.hwDropsSupported && cur.HWDrops >= p.hwDrops {
		dropDelta += cur.HWDrops - p.hwDrops
	}
	return RateSample{
		Time:    now.Unix(),
		RxBps:   float64(cur.RxBytes-p.rxBytes) * 8.0 / ifDt,
		TxBps:   float64(cur.TxBytes-p.txBytes) * 8.0 / ifDt,
		RxPps:   float64(cur.RxPackets-p.rxPackets) / ifDt,
		TxPps:   float64(cur.TxPackets-p.txPackets) / ifDt,
		DropPps: float64(dropDelta) / ifDt,
	}, ifDt, true
}

// Observe computes deltas against the previous tick and appends samples to the
// per-interface and total rings. Counter resets (cur < prev) and counter-source
// transitions skip that sample cleanly instead of wrapping or spiking.
func (h *RateHistory) Observe(now time.Time, rows []RateCounters, activeSessions int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	dt := now.Sub(h.prevTime).Seconds()
	first := h.prevTime.IsZero()
	h.prevTime = now
	h.sampled = true

	if h.overflowPrev == nil {
		h.overflowPrev = make(map[string]ratePrev)
		h.overflowMissed = make(map[string]int)
	}
	if h.overflowLast == nil {
		h.overflowLast = make(map[string]RateSample)
	}

	seen := make(map[string]bool, len(rows))
	seenOverflow := make(map[string]bool)
	var tot RateSample
	validIfaces := 0
	omittedSeries := 0
	unaggregatedOverflow := 0
	unknownCount := 0
	rebaselineCount := 0

	for _, cur := range rows {
		se := h.ifs[cur.Name]
		if se == nil && len(h.ifs) < MaxRateInterfaces {
			se = newRateSeries()
			h.ifs[cur.Name] = se
			// Preserve an existing overflow baseline and last valid sample
			// across promotion into detailed history so Total suffers no
			// 1-tick dip on promotion or counter reset (#19776, #20686).
			if prev, ok := h.overflowPrev[cur.Name]; ok {
				h.prev[cur.Name] = prev
			}
			if last, ok := h.overflowLast[cur.Name]; ok {
				se.lastSample = last
				se.hasLastSample = true
			}
			delete(h.overflowPrev, cur.Name)
			delete(h.overflowMissed, cur.Name)
			delete(h.overflowLast, cur.Name)
		}
		if se == nil {
			// Beyond MaxRateInterfaces: omit the heavy per-interface ring, but
			// track a lightweight aggregate-only baseline (up to
			// MaxRateAggregateInterfaces) so Total still accounts for this
			// interface's traffic and drops (#19776).
			omittedSeries++
			if cur.Source == RateSourceUnknown {
				if !cur.CoveredByParent {
					unknownCount++
				}
				delete(h.overflowPrev, cur.Name)
				delete(h.overflowMissed, cur.Name)
				delete(h.overflowLast, cur.Name)
				continue
			}
			p, ok := h.overflowPrev[cur.Name]
			if !ok && len(h.overflowPrev) >= MaxRateAggregateInterfaces {
				unaggregatedOverflow++
				continue
			}
			seenOverflow[cur.Name] = true
			h.overflowMissed[cur.Name] = 0
			h.overflowPrev[cur.Name] = ratePrev{
				observedAt:       now,
				source:           cur.Source,
				rxPackets:        cur.RxPackets,
				rxBytes:          cur.RxBytes,
				txPackets:        cur.TxPackets,
				txBytes:          cur.TxBytes,
				drops:            cur.Drops,
				hwDrops:          cur.HWDrops,
				hwDropsSupported: cur.HWDropsSupported,
			}
			if first || !ok {
				if !first && !cur.CoveredByParent {
					rebaselineCount++
				}
				continue
			}
			smp, ifDt, valid := computeRateSample(now, p, cur)
			if ifDt <= 0 {
				continue
			}
			if !valid {
				// Mirror detailed-tier continuity on counter reset or source
				// switch so slot 513 does not inject a 1-tick drop into Total (#20686).
				if last, hasLast := h.overflowLast[cur.Name]; hasLast {
					tot.RxBps += last.RxBps
					tot.TxBps += last.TxBps
					tot.RxPps += last.RxPps
					tot.TxPps += last.TxPps
					tot.DropPps += last.DropPps
				} else if !cur.CoveredByParent {
					rebaselineCount++
				}
				continue
			}
			h.overflowLast[cur.Name] = smp
			validIfaces++
			tot.RxBps += smp.RxBps
			tot.TxBps += smp.TxBps
			tot.RxPps += smp.RxPps
			tot.TxPps += smp.TxPps
			tot.DropPps += smp.DropPps
			continue
		}

		seen[cur.Name] = true
		se.missingTicks = 0

		// Never compute rate deltas from an unknown counter source (missing
		// kernel link, failed LinkList, or unavailable AF_XDP telemetry).
		// Preserve bounded prior history, invalidate the baseline so recovery
		// re-baselines cleanly without a spike, and flag the interface
		// unavailable instead of fabricating authoritative zero rates (#19772).
		if cur.Source == RateSourceUnknown {
			se.unavailable = true
			se.hasLastSample = false
			if !cur.CoveredByParent {
				unknownCount++
			}
			delete(h.prev, cur.Name)
			continue
		}
		se.unavailable = false

		p, ok := h.prev[cur.Name]
		nextPrev := ratePrev{
			observedAt:       now,
			source:           cur.Source,
			rxPackets:        cur.RxPackets,
			rxBytes:          cur.RxBytes,
			txPackets:        cur.TxPackets,
			txBytes:          cur.TxBytes,
			drops:            cur.Drops,
			hwDrops:          cur.HWDrops,
			hwDropsSupported: cur.HWDropsSupported,
		}
		h.prev[cur.Name] = nextPrev

		if first || !ok || p.observedAt.IsZero() {
			if !first && !cur.CoveredByParent {
				rebaselineCount++
			}
			continue
		}
		// Compute elapsed interval against this interface's own prior baseline
		// rather than global prevTime so an interface returning within the
		// grace window divides its multi-tick counter delta by its actual
		// elapsed time instead of a single tick (#19771).
		smp, ifDt, valid := computeRateSample(now, p, cur)
		if ifDt <= 0 {
			continue
		}
		if !valid {
			// Counter source switch (e.g. dataplane <-> netlink) or primary
			// counter reset: re-baseline cleanly without emitting a bogus spike.
			if se.hasLastSample {
				tot.RxBps += se.lastSample.RxBps
				tot.TxBps += se.lastSample.TxBps
				tot.RxPps += se.lastSample.RxPps
				tot.TxPps += se.lastSample.TxPps
				tot.DropPps += se.lastSample.DropPps
			} else if !cur.CoveredByParent {
				rebaselineCount++
			}
			continue
		}

		se.add(smp, ifDt)
		validIfaces++
		tot.RxBps += smp.RxBps
		tot.TxBps += smp.TxBps
		tot.RxPps += smp.RxPps
		tot.TxPps += smp.TxPps
		tot.DropPps += smp.DropPps
	}

	// Evict interfaces only after consecutive missing ticks so a single
	// transient nil ActiveConfig() or netlink glitch never erases 24h history.
	for name, se := range h.ifs {
		if seen[name] {
			continue
		}
		se.missingTicks++
		if se.missingTicks >= rateInterfaceGraceTicks {
			delete(h.ifs, name)
			delete(h.prev, name)
		}
	}
	for name := range h.overflowPrev {
		if seenOverflow[name] {
			continue
		}
		h.overflowMissed[name]++
		if h.overflowMissed[name] >= rateInterfaceGraceTicks {
			delete(h.overflowPrev, name)
			delete(h.overflowMissed, name)
			delete(h.overflowLast, name)
		}
	}

	if len(rows) > 0 || (len(h.ifs) == 0 && len(h.overflowPrev) == 0) {
		h.omittedInterfaces = omittedSeries
		h.partialTotal = unaggregatedOverflow > 0 || unknownCount > 0 || rebaselineCount > 0
	}

	if !first && dt > 0 && ((len(rows) == 0 && len(h.ifs) == 0 && len(h.overflowPrev) == 0) || validIfaces > 0) {
		tot.Time = now.Unix()
		if activeSessions < 0 {
			tot.ActiveSessions = 0
			tot.ActiveSessionsUnavailable = true
		} else {
			tot.ActiveSessions = activeSessions
		}
		h.total.add(tot, dt)
	}
}

// Query returns samples covering window (1s..10m from the 1s ring, >10m..24h
// from the 1m ring) filtered by timestamp cutoff relative to the configured
// clock (or latest observation time when no clock is installed). An empty
// iface returns all interfaces.
func (h *RateHistory) Query(window time.Duration, iface string) RatesResponse {
	return h.QueryAt(time.Time{}, window, iface)
}

const ratesPageTokenPrefix = "v1:"

func encodeRatesPageToken(lastIface string) string {
	return ratesPageTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(lastIface))
}

func decodeRatesPageToken(tok string) (string, error) {
	raw, ok := strings.CutPrefix(tok, ratesPageTokenPrefix)
	if !ok || raw == "" {
		return "", errors.New("invalid page_token")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(b) == 0 {
		return "", errors.New("invalid page_token")
	}
	if encodeRatesPageToken(string(b)) != tok {
		return "", errors.New("non-canonical page_token")
	}
	return string(b), nil
}

// QueryAt returns samples within window ending at now (or the configured
// clock / latest observation time if now is zero), excluding stale samples
// whose timestamps predate the requested window (#19773).
func (h *RateHistory) QueryAt(now time.Time, window time.Duration, iface string) RatesResponse {
	out, _ := h.QueryAtPage(now, window, iface, 0, "")
	return out
}

// QueryAtPage returns one page of interface series when pageSize > 0 (clamped
// to MaxRatesPageSize) resuming strictly after pageToken, or the full unpaged
// response when pageSize == 0 and pageToken == "" (#20722). On continuation
// pages (pageToken != ""), Total is omitted so callers reassemble Total once
// from page 1 while keeping each page bounded well below 64 MiB.
func (h *RateHistory) QueryAtPage(now time.Time, window time.Duration, iface string, pageSize int, pageToken string) (RatesResponse, error) {
	if pageSize < 0 {
		return RatesResponse{}, fmt.Errorf("invalid page_size %d", pageSize)
	}
	if pageToken != "" && pageSize == 0 {
		return RatesResponse{}, errors.New("page_token requires page_size > 0")
	}
	var afterIface string
	if pageToken != "" {
		var err error
		afterIface, err = decodeRatesPageToken(pageToken)
		if err != nil {
			return RatesResponse{}, err
		}
	}
	if pageSize > MaxRatesPageSize {
		pageSize = MaxRatesPageSize
	}
	if window < time.Second {
		window = 10 * time.Minute
	}
	if window > 24*time.Hour {
		window = 24 * time.Hour
	}

	h.mu.RLock()
	defer h.mu.RUnlock()

	ref := now
	if ref.IsZero() {
		if h.nowFn != nil {
			ref = h.nowFn()
		} else {
			ref = h.prevTime
		}
	}
	applyCutoff := !ref.IsZero()
	var cutoffUnix int64
	var asOf int64
	if applyCutoff {
		asOf = ref.Unix()
		cutoffUnix = asOf - int64(window/time.Second)
		h.lastQueryUnixNano.Store(ref.UnixNano())
	}

	useMinutes := window > RateSecondSamples*time.Second
	stepSec := 1
	count := int(window / time.Second)
	if useMinutes {
		stepSec = 60
		count = int(window / time.Minute)
		if count < 1 {
			count = 1
		}
	}

	pick := func(se *rateSeries) []RateSample {
		if useMinutes {
			return se.minutes.lastSince(count, cutoffUnix, applyCutoff)
		}
		return se.seconds.lastSince(count, cutoffUnix, applyCutoff)
	}

	names := make([]string, 0, len(h.ifs))
	for name := range h.ifs {
		if iface != "" && name != iface && !strings.HasPrefix(name, iface+".") {
			continue
		}
		if afterIface != "" && name <= afterIface {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var nextToken string
	if pageSize > 0 && len(names) > pageSize {
		names = names[:pageSize]
		nextToken = encodeRatesPageToken(names[len(names)-1])
	}

	var total []RateSample
	if afterIface == "" {
		total = pick(h.total)
	}

	out := RatesResponse{
		Sampled:           h.sampled,
		AsOf:              asOf,
		Window:            window.String(),
		StepSec:           stepSec,
		Total:             total,
		Interfaces:        make(map[string][]RateSample, len(names)),
		PartialTotal:      h.partialTotal,
		OmittedInterfaces: h.omittedInterfaces,
		PageSize:          pageSize,
		NextPageToken:     nextToken,
	}

	for _, name := range names {
		se := h.ifs[name]
		out.Interfaces[name] = pick(se)
		if se.unavailable {
			out.UnavailableInterfaces = append(out.UnavailableInterfaces, name)
		}
	}
	return out, nil
}

// RateHistory returns the server's rolling rate history store.
func (s *Server) RateHistory() *RateHistory {
	if s == nil {
		return nil
	}
	return s.rateHistory
}

// RatesSnapshot exposes the server's rolling rate history to in-process
// callers (such as the local CLI `show interfaces rates`, #19588).
func (s *Server) RatesSnapshot(window time.Duration, iface string) RatesResponse {
	if s == nil || s.rateHistory == nil {
		return RatesResponse{Window: window.String(), StepSec: 1, Interfaces: map[string][]RateSample{}}
	}
	return s.rateHistory.Query(window, iface)
}

func (s *Server) startRateSampler(ctx context.Context) {
	if ctx == nil || s.rateHistory == nil {
		return
	}
	s.rateSamplerOnce.Do(func() {
		s.rateHistory.setClock(time.Now)
		samplerCtx, cancel := context.WithCancel(ctx)
		s.rateSamplerCancel.Store(&cancel)
		s.rateSamplerWG.Add(1)
		go func() {
			defer s.rateSamplerWG.Done()
			if samplerCtx.Err() != nil {
				return
			}
			s.sampleRatesTick(samplerCtx, time.Now())
			t := time.NewTicker(RateSampleInterval)
			defer t.Stop()
			for {
				select {
				case <-samplerCtx.Done():
					return
				case <-t.C:
					s.sampleRatesTick(samplerCtx, time.Now())
				}
			}
		}()
	})
}

// rateBindingScopeProvider is the optional lock-free userspace dataplane
// capability used by the rate sampler to distinguish AF_XDP-bound physical
// parents and their logical children from kernel-only interfaces (#19774).
type rateBindingScopeProvider interface {
	BindingIfindexScope() dpuserspace.BindingIfindexScope
}

// rateLinkAFXDPParent classifies link against AF_XDP binding scope:
//   - (attrs.Index, false) if link itself is an AF_XDP-bound physical parent,
//   - (parentIdx, true) if link is a logical child (e.g. VLAN unit) of a bound
//     physical parent (#20437),
//   - (0, false) if link is not owned by AF_XDP.
func rateLinkAFXDPParent(link netlink.Link, byIndex map[int]netlink.Link, scope dpuserspace.BindingIfindexScope) (parentIdx int, isChild bool) {
	if link == nil || len(scope.BoundParents) == 0 {
		return 0, false
	}
	attrs := link.Attrs()
	if attrs == nil || attrs.Index <= 0 {
		return 0, false
	}
	if _, bound := scope.BoundParents[attrs.Index]; bound {
		return attrs.Index, false
	}
	if pIdx, ok := scope.ChildParentByIfindex[attrs.Index]; ok && pIdx > 0 && pIdx != attrs.Index {
		if _, bound := scope.BoundParents[pIdx]; bound {
			return pIdx, true
		}
	}
	const maxDepth = 8
	cur := attrs.ParentIndex
	for depth := 0; depth < maxDepth; depth++ {
		if cur <= 0 || cur == attrs.Index {
			return 0, false
		}
		if _, bound := scope.BoundParents[cur]; bound {
			return cur, true
		}
		parent, ok := byIndex[cur]
		if !ok || parent == nil || parent.Attrs() == nil {
			return 0, false
		}
		next := parent.Attrs().ParentIndex
		if next <= 0 || next == cur {
			return 0, false
		}
		cur = next
	}
	return 0, false
}

// rateLinkOwnedByAFXDP reports whether link is an AF_XDP-bound physical parent
// or a logical child of one, meaning host-stack kernel netlink counters bypass
// its fast-path transit domain and must never be substituted for unavailable
// AF_XDP measurements (#19774, #19373).
func rateLinkOwnedByAFXDP(link netlink.Link, byIndex map[int]netlink.Link, scope dpuserspace.BindingIfindexScope) bool {
	parentIdx, _ := rateLinkAFXDPParent(link, byIndex, scope)
	return parentIdx > 0
}

func (s *Server) collectRateRows(cfg *config.Config, links []netlink.Link) []RateCounters {
	if cfg == nil {
		return nil
	}
	ifMap := allInterfaceNames(cfg)
	names := make([]string, 0, len(ifMap))
	for ifName := range ifMap {
		names = append(names, ifName)
	}
	sort.Strings(names)

	linkByName := make(map[string]netlink.Link, len(links))
	linkByIndex := make(map[int]netlink.Link, len(links))
	for _, l := range links {
		if l == nil || l.Attrs() == nil {
			continue
		}
		attrs := l.Attrs()
		if attrs.Name != "" {
			linkByName[attrs.Name] = l
		}
		if attrs.Index > 0 {
			linkByIndex[attrs.Index] = l
		}
	}

	dpLoaded := s.dp != nil && s.dp.IsLoaded()
	var bindingScope dpuserspace.BindingIfindexScope
	if dpLoaded {
		if p, ok := s.dpProbe().(rateBindingScopeProvider); ok {
			bindingScope = p.BindingIfindexScope()
		}
	}

	var rows []RateCounters
	seenKernel := make(map[string]bool, len(names))
	succeededDPByIfindex := make(map[int]bool, len(names))
	childParentByRow := make(map[int]int)
	for _, ifName := range names {
		kernel := cfg.ResolveKernelIfName(ifName)
		if kernel == "" || seenKernel[kernel] {
			continue
		}
		seenKernel[kernel] = true
		row := RateCounters{Name: ifName}
		childParentIdx := 0
		if link := linkByName[kernel]; link != nil && link.Attrs() != nil {
			attrs := link.Attrs()
			allowNetlinkFallback := !dpLoaded
			if dpLoaded && attrs.Index > 0 {
				ctrs, err := s.dp.ReadInterfaceCounters(attrs.Index)
				parentIdx, isAFXDPChild := rateLinkAFXDPParent(link, linkByIndex, bindingScope)
				switch {
				case err == nil:
					row.Source = RateSourceDataplane
					row.RxPackets = ctrs.RxPackets
					row.RxBytes = ctrs.RxBytes
					row.TxPackets = ctrs.TxPackets
					row.TxBytes = ctrs.TxBytes
					succeededDPByIfindex[attrs.Index] = true
				case parentIdx > 0:
					// #19774/#19373: never substitute host-stack netlink stats
					// for an AF_XDP-bound parent or logical VLAN child.
					allowNetlinkFallback = false
					if isAFXDPChild && errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
						childParentIdx = parentIdx
					}
				case errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable):
					// Kernel-only interface (e.g. fxp0/lo0): netlink stats are
					// the authoritative traffic domain.
					allowNetlinkFallback = true
				case len(bindingScope.BoundParents) > 0:
					// Binding scope is populated and excludes this link: safe
					// to keep sampling kernel-only interfaces even if helper
					// status is temporarily stale.
					allowNetlinkFallback = true
				default:
					// Non-sentinel DP read failure without a scope proving
					// kernel-only ownership: fail closed as unavailable.
					allowNetlinkFallback = false
				}
			}
			if attrs.Statistics != nil {
				st := attrs.Statistics
				if row.Source == RateSourceUnknown && allowNetlinkFallback {
					row.Source = RateSourceNetlink
					row.RxPackets = st.RxPackets
					row.RxBytes = st.RxBytes
					row.TxPackets = st.TxPackets
					row.TxBytes = st.TxBytes
				}
				if row.Source != RateSourceUnknown {
					row.Drops = st.RxDropped + st.TxDropped
				}
			}
		}
		if hw := s.readNICStats(kernel); hw.Supported {
			row.HWDrops = hw.Total()
			row.HWDropsSupported = true
		}
		if row.Source == RateSourceUnknown && childParentIdx > 0 {
			childParentByRow[len(rows)] = childParentIdx
		}
		rows = append(rows, row)
	}
	for rowIdx, parentIdx := range childParentByRow {
		if succeededDPByIfindex[parentIdx] {
			rows[rowIdx].CoveredByParent = true
		}
	}
	return rows
}

func (h *RateHistory) sessionCountTTL(now time.Time, lastWalkDur time.Duration) time.Duration {
	ttl := rateSessionCountIdleTTL
	if lastQ := h.lastQueryUnixNano.Load(); lastQ > 0 {
		age := now.Sub(time.Unix(0, lastQ))
		if age >= 0 && age <= rateSessionCountReaderActiveWindow {
			ttl = rateSessionCountActiveTTL
		}
	}
	if adaptive := lastWalkDur * 4; adaptive > ttl {
		ttl = adaptive
	}
	if ttl > rateSessionCountMaxTTL {
		ttl = rateSessionCountMaxTTL
	}
	return ttl
}

// sampleActiveSessions returns the active session count for this rate tick
// using a TTL + single-in-flight cache (#20160). Fast tables complete within
// the per-tick wait budget; slow large tables continue in the single background
// walk up to rateSessionCountSlowTimeout without stalling 1s interface rate
// ticks or repeatedly discarding partial progress every second.
func (s *Server) sampleActiveSessions(ctx context.Context, now time.Time) (activeSessions int, aborted bool) {
	cache := &s.rateHistory.sessionCache
	if s.dp == nil || !s.dp.IsLoaded() {
		cache.mu.Lock()
		cache.hasValue = false
		cache.count = 0
		cache.retryAfter = time.Time{}
		cache.mu.Unlock()
		return 0, false
	}
	cache.mu.Lock()
	effectiveTTL := s.rateHistory.sessionCountTTL(now, cache.lastWalkDur)
	if cache.hasValue && !now.Before(cache.sampledAt) && now.Sub(cache.sampledAt) < effectiveTTL {
		cnt := cache.count
		cache.mu.Unlock()
		return cnt, false
	}
	if cache.inFlight {
		cnt := RateActiveSessionsUnavailable
		if cache.hasValue && !now.Before(cache.sampledAt) && now.Sub(cache.sampledAt) < 2*effectiveTTL {
			cnt = cache.count
		}
		cache.mu.Unlock()
		return cnt, false
	}
	if !cache.retryAfter.IsZero() && !now.Before(cache.lastErrAt) && now.Before(cache.retryAfter) {
		cache.mu.Unlock()
		return RateActiveSessionsUnavailable, false
	}

	waitBudget := cache.waitBudget
	if waitBudget <= 0 {
		waitBudget = rateSessionCountTimeout
	}
	slowTimeout := cache.slowTimeout
	if slowTimeout <= 0 {
		slowTimeout = rateSessionCountSlowTimeout
	}
	done := make(chan struct{})
	cache.inFlight = true
	dp := s.dp
	cache.mu.Unlock()

	walkCtx, walkCancel := context.WithTimeout(ctx, slowTimeout)
	s.rateSamplerWG.Add(1)
	go func() {
		defer s.rateSamplerWG.Done()
		defer walkCancel()
		started := time.Now()
		v4, v6, err := dp.SessionCountContext(walkCtx)
		dur := time.Since(started)
		completedAt := now.Add(dur)

		cache.mu.Lock()
		cache.inFlight = false
		if err == nil {
			cache.hasValue = true
			cache.count = v4 + v6
			cache.sampledAt = completedAt
			cache.lastWalkDur = dur
			cache.retryAfter = time.Time{}
		} else if ctx.Err() == nil {
			cache.hasValue = false
			cache.count = 0
			cache.lastWalkDur = dur
			cache.lastErrAt = completedAt
			cache.retryAfter = completedAt.Add(s.rateHistory.sessionCountTTL(completedAt, dur))
		}
		close(done)
		cache.mu.Unlock()
	}()

	timer := time.NewTimer(waitBudget)
	defer timer.Stop()
	select {
	case <-done:
		if ctx.Err() != nil {
			return 0, true
		}
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if cache.hasValue {
			return cache.count, false
		}
		return RateActiveSessionsUnavailable, false
	case <-ctx.Done():
		// Wait for the cancelled SessionCountContext goroutine to exit so
		// callers never race on dataplane state after sampleRatesTick returns.
		<-done
		return 0, true
	case <-timer.C:
		if ctx.Err() != nil {
			<-done
			return 0, true
		}
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if cache.hasValue && !now.Before(cache.sampledAt) && now.Sub(cache.sampledAt) < 2*effectiveTTL {
			return cache.count, false
		}
		return RateActiveSessionsUnavailable, false
	}
}

func (s *Server) sampleRatesTick(ctx context.Context, now time.Time) {
	if s.rateHistory == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	var rows []RateCounters
	if s.store != nil {
		if cfg := s.store.ActiveConfig(); cfg != nil {
			// Fetch all kernel links once per tick (O(N) instead of O(N^2)
			// per-interface net.InterfaceByName + netlink.LinkByName dumps).
			links, _ := netlink.LinkList()
			rows = s.collectRateRows(cfg, links)
		}
	}

	activeSessions, aborted := s.sampleActiveSessions(ctx, now)
	if aborted || ctx.Err() != nil {
		return
	}
	s.rateHistory.Observe(now, rows, activeSessions)
}

// RatesSnapshotPage exposes paged rolling rate history to handlers and tests (#20722).
func (s *Server) RatesSnapshotPage(window time.Duration, iface string, pageSize int, pageToken string) (RatesResponse, error) {
	if s == nil || s.rateHistory == nil {
		if pageSize < 0 {
			return RatesResponse{}, fmt.Errorf("invalid page_size %d", pageSize)
		}
		if pageToken != "" {
			if pageSize == 0 {
				return RatesResponse{}, errors.New("page_token requires page_size > 0")
			}
			if _, err := decodeRatesPageToken(pageToken); err != nil {
				return RatesResponse{}, err
			}
		}
		if pageSize > MaxRatesPageSize {
			pageSize = MaxRatesPageSize
		}
		return RatesResponse{Window: window.String(), StepSec: 1, Interfaces: map[string][]RateSample{}, PageSize: pageSize}, nil
	}
	return s.rateHistory.QueryAtPage(time.Time{}, window, iface, pageSize, pageToken)
}

// ratesHandler answers GET /api/v1/rates?window=10m|24h[&interface=X][&page_size=N&page_token=T] (#19588, #20722).
func (s *Server) ratesHandler(w http.ResponseWriter, r *http.Request) {
	window := 10 * time.Minute
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second || d > 24*time.Hour {
			writeError(w, http.StatusBadRequest, "window must be a duration between 1s and 24h (e.g. 10m, 1h, 24h)")
			return
		}
		window = d
	}
	pageSize, ok := queryIntStrict(r, "page_size", 0)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid page_size: "+r.URL.Query().Get("page_size"))
		return
	}
	pageToken := r.URL.Query().Get("page_token")
	iface := r.URL.Query().Get("interface")
	snap, err := s.RatesSnapshotPage(window, iface, pageSize, pageToken)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, snap)
}

// flowExportTestHandler answers POST /api/v1/flows/export/test (#19588),
// emitting a synthetic test template + flow record to all configured collectors.
func (s *Server) flowExportTestHandler(w http.ResponseWriter, _ *http.Request) {
	if s.flowExportTestFn == nil {
		writeOK(w, map[string]any{
			"results": []flowexport.TestExportResult{},
			"message": "no flow export configured",
		})
		return
	}
	results, err := s.flowExportTestFn()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if results == nil {
		results = []flowexport.TestExportResult{}
	}
	writeOK(w, map[string]any{"results": results})
}
