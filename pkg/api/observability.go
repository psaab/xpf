package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/argforms"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const (
	captureStreamWriteDeadline = 5 * time.Second

	// CaptureTrailerCaptured, CaptureTrailerDropped, CaptureTrailerStatus, and
	// CaptureTrailerError are the HTTP completion trailer names emitted by
	// POST /api/v1/capture for both PCAPNG and classic PCAP streams (#20051, #20611).
	CaptureTrailerCaptured = "X-XPF-Capture-Captured"
	CaptureTrailerDropped  = "X-XPF-Capture-Dropped"
	CaptureTrailerStatus   = "X-XPF-Capture-Status"
	CaptureTrailerError    = "X-XPF-Capture-Error"

	captureTrailerCaptured = CaptureTrailerCaptured
	captureTrailerDropped  = CaptureTrailerDropped
	captureTrailerStatus   = CaptureTrailerStatus
	captureTrailerError    = CaptureTrailerError
)

type userspaceObservabilityProvider interface {
	CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error)
	CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error)
	CaptureStop(sessionID uint64) (*dpuserspace.CaptureControlResponse, error)
	TraceControl(action string, req dpuserspace.TraceControlRequest) (*dpuserspace.TraceControlResponse, error)
	ProfileControl(action string, req dpuserspace.ProfileControlRequest) (*dpuserspace.ProfileControlResponse, error)
}

// Compile-time check that the production userspace dataplane adapter satisfies
// the REST observability provider contract (#19586).
var _ userspaceObservabilityProvider = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

func (s *Server) observabilityProvider() (userspaceObservabilityProvider, bool) {
	p, ok := s.dpProbe().(userspaceObservabilityProvider)
	return p, ok
}

type restCapturePostRequest struct {
	Interface          string `json:"interface"`
	Direction          string `json:"direction"`
	Snaplen            uint16 `json:"snaplen"`
	Count              *int   `json:"count"`
	Timeout            *int   `json:"timeout"`
	Format             string `json:"format"`
	Protocol           string `json:"protocol"`
	Host               string `json:"host"`
	SrcPrefix          string `json:"src"`
	DstPrefix          string `json:"dst"`
	Port               uint16 `json:"port"`
	SrcPort            uint16 `json:"src_port"`
	DstPort            uint16 `json:"dst_port"`
	AllowHostInterface bool   `json:"allow_host_interface"`
}

type parsedCaptureREST struct {
	req       dpuserspace.CaptureControlRequest
	format    string
	linkType  uint16
	maxPkts   uint64
	ifaceDisp string
	allowHost bool
}

// resolveCaptureInterface enforces the same configured-interface allowlist as
// the local CLI (`monitor traffic`), permitting an unconfigured host interface
// only when `allowHost` is explicitly set and the OS device exists.
func resolveCaptureInterface(cfg *config.Config, requested string, allowHost bool) (string, error) {
	if requested == "" {
		return "", fmt.Errorf("interface is required")
	}
	if cfg != nil && cfg.Interfaces.Interfaces != nil {
		if _, ok := config.LookupInterface(cfg, requested); ok {
			return cfg.ResolveKernelIfName(requested), nil
		}
		base, unitText, hasUnit := strings.Cut(requested, ".")
		unit, unitErr := strconv.Atoi(unitText)
		for name, ifc := range cfg.Interfaces.Interfaces {
			if ifc == nil {
				continue
			}
			linuxName := config.LinuxIfName(name)
			ifaceName := ifc.Name
			linuxIfaceName := ""
			if ifaceName != "" {
				linuxIfaceName = config.LinuxIfName(ifaceName)
			}
			if !hasUnit && (requested == name || requested == linuxName ||
				requested == ifaceName || requested == linuxIfaceName) {
				return cfg.ResolveKernelIfName(name), nil
			}
			baseMatch := base == name || base == linuxName ||
				base == ifaceName || base == linuxIfaceName
			if hasUnit && unitErr == nil && baseMatch {
				if _, ok := config.LookupUnit(ifc, unit); ok {
					return cfg.ResolveKernelIfName(name + "." + unitText), nil
				}
			}
		}
	}
	if !allowHost {
		return "", fmt.Errorf("interface %q is not configured; set allow_host_interface=true to capture a host interface", requested)
	}
	if _, err := net.InterfaceByName(requested); err != nil {
		return "", fmt.Errorf("unknown host interface %q", requested)
	}
	return requested, nil
}

func decodeOptionalCaptureBody(w http.ResponseWriter, r *http.Request) (restCapturePostRequest, bool, int, string) {
	var body restCapturePostRequest
	if r.ContentLength == 0 {
		return body, false, 0, ""
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return body, false, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return body, false, http.StatusBadRequest, "invalid JSON body"
	}
	return body, true, 0, ""
}

type parsedCaptureScalars struct {
	maxPkts     int
	snaplen     uint16
	timeoutSecs int
	port        uint16
	srcPort     uint16
	dstPort     uint16
}

func parseCaptureScalars(r *http.Request, body restCapturePostRequest, hasBody bool) (parsedCaptureScalars, string) {
	maxPkts, ok := queryIntStrict(r, "count", 100)
	if !ok {
		return parsedCaptureScalars{}, "invalid count parameter (0..100000)"
	}
	if hasBody && body.Count != nil {
		maxPkts = *body.Count
	}
	if maxPkts < 0 || maxPkts > 100000 {
		return parsedCaptureScalars{}, "invalid count parameter (0..100000)"
	}

	snaplen, ok := queryUint16Strict(r, "snaplen", 256)
	if !ok {
		return parsedCaptureScalars{}, "invalid snaplen parameter (64..2048)"
	}
	if hasBody && body.Snaplen != 0 {
		snaplen = body.Snaplen
	}
	if snaplen < 64 || snaplen > 2048 {
		return parsedCaptureScalars{}, "invalid snaplen parameter (64..2048)"
	}

	timeoutSecs, ok := queryIntStrict(r, "timeout", 30)
	if !ok {
		return parsedCaptureScalars{}, "invalid timeout parameter (1..600)"
	}
	if hasBody && body.Timeout != nil {
		timeoutSecs = *body.Timeout
	}
	if timeoutSecs < 1 || timeoutSecs > 600 {
		return parsedCaptureScalars{}, "invalid timeout parameter (1..600)"
	}

	port, ok := queryUint16Strict(r, "port", body.Port)
	if !ok {
		return parsedCaptureScalars{}, "invalid port parameter"
	}
	srcPort, ok := queryUint16Strict(r, "src_port", body.SrcPort)
	if !ok {
		return parsedCaptureScalars{}, "invalid src_port parameter"
	}
	dstPort, ok := queryUint16Strict(r, "dst_port", body.DstPort)
	if !ok {
		return parsedCaptureScalars{}, "invalid dst_port parameter"
	}
	return parsedCaptureScalars{
		maxPkts:     maxPkts,
		snaplen:     snaplen,
		timeoutSecs: timeoutSecs,
		port:        port,
		srcPort:     srcPort,
		dstPort:     dstPort,
	}, ""
}

func (s *Server) parseCaptureRESTRequest(w http.ResponseWriter, r *http.Request) (parsedCaptureREST, int, string) {
	body, hasBody, errStatus, errMsg := decodeOptionalCaptureBody(w, r)
	if errStatus != 0 {
		return parsedCaptureREST{}, errStatus, errMsg
	}
	scalars, scalarErr := parseCaptureScalars(r, body, hasBody)
	if scalarErr != "" {
		return parsedCaptureREST{}, http.StatusBadRequest, scalarErr
	}
	q := r.URL.Query()
	pick := func(bodyVal, queryKey string) string {
		if v := strings.TrimSpace(bodyVal); v != "" {
			return v
		}
		return strings.TrimSpace(q.Get(queryKey))
	}
	format := strings.ToLower(pick(body.Format, "format"))
	if format == "" {
		format = "pcapng"
	}
	if format != "pcapng" && format != "pcap" {
		return parsedCaptureREST{}, http.StatusBadRequest, "invalid format (expected pcapng or pcap)"
	}
	direction := pick(body.Direction, "direction")
	linkType, err := dpuserspace.CaptureDirectionLinkType(direction, format == "pcapng")
	if err != nil {
		return parsedCaptureREST{}, http.StatusBadRequest, err.Error()
	}

	allowHost := body.AllowHostInterface || strings.EqualFold(strings.TrimSpace(q.Get("allow_host_interface")), "true")
	ifaceReq := pick(body.Interface, "interface")
	if ifaceReq == "" {
		return parsedCaptureREST{}, http.StatusBadRequest, "interface is required"
	}
	var cfg *config.Config
	if s.store != nil {
		cfg = s.store.ActiveConfig()
	}
	resolvedIface, err := resolveCaptureInterface(cfg, ifaceReq, allowHost)
	if err != nil {
		return parsedCaptureREST{}, http.StatusBadRequest, err.Error()
	}

	return parsedCaptureREST{
		req: dpuserspace.CaptureControlRequest{
			Interface:   resolvedIface,
			Direction:   direction,
			Snaplen:     scalars.snaplen,
			MaxPackets:  uint64(scalars.maxPkts),
			TimeoutSecs: uint64(scalars.timeoutSecs),
			Protocol:    pick(body.Protocol, "protocol"),
			Host:        pick(body.Host, "host"),
			SrcPrefix:   pick(body.SrcPrefix, "src"),
			DstPrefix:   pick(body.DstPrefix, "dst"),
			Port:        scalars.port,
			SrcPort:     scalars.srcPort,
			DstPort:     scalars.dstPort,
		},
		format:    format,
		linkType:  linkType,
		maxPkts:   uint64(scalars.maxPkts),
		ifaceDisp: ifaceReq,
		allowHost: allowHost,
	}, 0, ""
}

func flushAndClearDeadline(rc *http.ResponseController, flusher http.Flusher) error {
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if flusher != nil {
		flusher.Flush()
	}
	_ = rc.SetWriteDeadline(time.Time{})
	return nil
}

func sanitizeCaptureTrailerValue(raw string) string {
	const maxLen = 256
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func streamCapturePackets(
	w http.ResponseWriter,
	r *http.Request,
	obs userspaceObservabilityProvider,
	sessionID uint64,
	effectiveSnaplen uint32,
	parsed parsedCaptureREST,
) {
	rc := http.NewResponseController(w)
	dw := &deadlineArmingWriter{w: w, rc: rc, d: captureStreamWriteDeadline}
	flusher, _ := w.(http.Flusher)

	// Announce completion trailers before flushing headers so both PCAPNG and
	// classic PCAP clients can detect worker-ring drops and mid-stream drain
	// aborts without relying on out-of-band logs (#20051).
	w.Header().Add("Trailer", captureTrailerCaptured)
	w.Header().Add("Trailer", captureTrailerDropped)
	w.Header().Add("Trailer", captureTrailerStatus)
	w.Header().Add("Trailer", captureTrailerError)

	var (
		writePacket  func(dpuserspace.CapturePacketWire) error
		pcapngWriter *dpuserspace.PCAPNGStreamWriter
	)
	if parsed.format == "pcap" {
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		w.Header().Set("Content-Disposition", `attachment; filename="xpf-capture.pcap"`)
		pw := dpuserspace.NewPCAPStreamWriter(dw, effectiveSnaplen, uint32(parsed.linkType))
		if err := pw.WriteHeader(); err != nil {
			return
		}
		writePacket = pw.WritePacket
	} else {
		w.Header().Set("Content-Type", "application/x-pcapng")
		w.Header().Set("Content-Disposition", `attachment; filename="xpf-capture.pcapng"`)
		pw := dpuserspace.NewPCAPNGStreamWriter(dw, effectiveSnaplen)
		if err := pw.WriteHeader(); err != nil {
			return
		}
		if parsed.ifaceDisp != "" {
			if err := pw.WriteInterface(parsed.linkType, parsed.ifaceDisp); err != nil {
				return
			}
		}
		pcapngWriter = pw
		writePacket = pw.WritePacket
	}
	if err := flushAndClearDeadline(rc, flusher); err != nil {
		return
	}

	ctx := r.Context()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var (
		written       uint64
		capturedTotal uint64
		droppedTotal  uint64
		drainErr      error
		writeErr      error
		status        = "complete"
	)

loop:
	for {
		if ctx.Err() != nil {
			status = "cancelled"
			break
		}
		drained, err := obs.CaptureDrain(sessionID, 256)
		if err != nil {
			drainErr = err
			status = "aborted"
			break
		}
		if drained.CapturedTotal > capturedTotal {
			capturedTotal = drained.CapturedTotal
		}
		if drained.DroppedTotal > droppedTotal {
			droppedTotal = drained.DroppedTotal
		}
		for _, pkt := range drained.Packets {
			if err := writePacket(pkt); err != nil {
				writeErr = err
				status = "aborted"
				break loop
			}
			written++
			if parsed.maxPkts > 0 && written >= parsed.maxPkts {
				break loop
			}
		}
		if len(drained.Packets) > 0 {
			if err := flushAndClearDeadline(rc, flusher); err != nil {
				writeErr = err
				status = "aborted"
				break
			}
		}
		if !drained.Armed && drained.PendingPackets == 0 {
			break
		}
		select {
		case <-ctx.Done():
			status = "cancelled"
			break loop
		case <-ticker.C:
		}
	}

	if pcapngWriter != nil && writeErr == nil {
		var comment string
		if drainErr != nil {
			comment = "capture aborted: " + sanitizeCaptureTrailerValue(drainErr.Error())
		} else if status == "cancelled" {
			comment = "capture cancelled"
		}
		_ = pcapngWriter.WriteInterfaceStats(dpuserspace.PCAPNGInterfaceStats{
			InterfaceID: 0,
			Received:    capturedTotal + droppedTotal,
			Dropped:     droppedTotal,
			Delivered:   written,
			Comment:     comment,
		})
	}
	if writeErr == nil {
		_ = flushAndClearDeadline(rc, flusher)
	}
	w.Header().Set(captureTrailerCaptured, strconv.FormatUint(capturedTotal, 10))
	w.Header().Set(captureTrailerDropped, strconv.FormatUint(droppedTotal, 10))
	w.Header().Set(captureTrailerStatus, status)
	if drainErr != nil {
		w.Header().Set(captureTrailerError, sanitizeCaptureTrailerValue(drainErr.Error()))
	} else if writeErr != nil {
		w.Header().Set(captureTrailerError, sanitizeCaptureTrailerValue(writeErr.Error()))
	}
}

// captureHandler serves `POST /api/v1/capture` by arming in-dataplane AF_XDP
// packet capture, streaming standard PCAPNG (or nanosecond PCAP when
// `format=pcap`) chunks with per-write slow-reader deadlines, and ALWAYS
// disarming the helper on client disconnect, packet count completion, or
// timeout (#19586).
func (s *Server) captureHandler(w http.ResponseWriter, r *http.Request) {
	parsed, errStatus, errMsg := s.parseCaptureRESTRequest(w, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	obs, ok := s.observabilityProvider()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "userspace dataplane observability unavailable")
		return
	}
	started, err := obs.CaptureStart(parsed.req)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "already active") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeObservabilityError(w, http.StatusBadRequest, err)
		return
	}
	sessionID := started.SessionID
	defer func() {
		_, _ = obs.CaptureStop(sessionID)
	}()

	effectiveSnaplen := uint32(started.Snaplen)
	if effectiveSnaplen == 0 {
		effectiveSnaplen = uint32(parsed.req.Snaplen)
	}
	streamCapturePackets(w, r, obs, sessionID, effectiveSnaplen, parsed)
}

type restTracePostRequest struct {
	Action      string `json:"action"`
	Interface   string `json:"interface"`
	Zone        string `json:"zone"`
	Protocol    string `json:"protocol"`
	SrcPrefix   string `json:"src_prefix"`
	DstPrefix   string `json:"dst_prefix"`
	SrcPort     uint16 `json:"src_port"`
	DstPort     uint16 `json:"dst_port"`
	MaxPackets  uint32 `json:"max_packets"`
	TimeoutSecs uint64 `json:"timeout_secs"`
}

// tracePostHandler serves `POST /api/v1/trace` to arm or stop per-packet stage tracing.
func (s *Server) tracePostHandler(w http.ResponseWriter, r *http.Request) {
	var body restTracePostRequest
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if body.MaxPackets > 1024 {
		writeError(w, http.StatusBadRequest, "invalid max_packets (0..1024)")
		return
	}
	if body.TimeoutSecs > 600 {
		writeError(w, http.StatusBadRequest, "invalid timeout_secs (0..600)")
		return
	}
	obs, ok := s.observabilityProvider()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "userspace dataplane observability unavailable")
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if action == "" {
		action = "start"
	}
	if action != "start" && action != "stop" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid trace action %q (expected start or stop)", action))
		return
	}
	iface := strings.TrimSpace(body.Interface)
	if iface != "" && s.store != nil {
		if cfg := s.store.ActiveConfig(); cfg != nil {
			iface = cfg.ResolveKernelIfName(iface)
		}
	}
	resp, err := obs.TraceControl(action, dpuserspace.TraceControlRequest{
		Interface:   iface,
		Zone:        strings.TrimSpace(body.Zone),
		Protocol:    strings.TrimSpace(body.Protocol),
		SrcPrefix:   strings.TrimSpace(body.SrcPrefix),
		DstPrefix:   strings.TrimSpace(body.DstPrefix),
		SrcPort:     body.SrcPort,
		DstPort:     body.DstPort,
		MaxPackets:  body.MaxPackets,
		TimeoutSecs: body.TimeoutSecs,
	})
	if err != nil {
		writeObservabilityError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, Response{Success: true, Data: resp})
}

// writeObservabilityError maps helper observability protocol violations to
// HTTP 502 Bad Gateway across all observability endpoints (#19863).
func writeObservabilityError(w http.ResponseWriter, fallbackStatus int, err error) {
	if errors.Is(err, dpuserspace.ErrObservabilityProtocol) {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeError(w, fallbackStatus, err.Error())
}

// traceGetHandler serves `GET /api/v1/trace` to fetch captured per-packet stage traces.
func (s *Server) traceGetHandler(w http.ResponseWriter, r *http.Request) {
	obs, ok := s.observabilityProvider()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "userspace dataplane observability unavailable")
		return
	}
	resp, err := obs.TraceControl("status", dpuserspace.TraceControlRequest{})
	if err != nil {
		writeObservabilityError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, Response{Success: true, Data: resp})
}

type restProfilePostRequest struct {
	Action      string `json:"action"`
	Stride      uint32 `json:"stride"`
	TimeoutSecs uint64 `json:"timeout_secs"`
	Reset       bool   `json:"reset"`
}

// profileGetHandler serves `GET /api/v1/dataplane/profile`.
func (s *Server) profileGetHandler(w http.ResponseWriter, r *http.Request) {
	obs, ok := s.observabilityProvider()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "userspace dataplane observability unavailable")
		return
	}
	resp, err := obs.ProfileControl("status", dpuserspace.ProfileControlRequest{})
	if err != nil {
		writeObservabilityError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, Response{Success: true, Data: resp})
}

// profilePostHandler serves `POST /api/v1/dataplane/profile` (`start`/`stop`/`reset`).
func (s *Server) profilePostHandler(w http.ResponseWriter, r *http.Request) {
	var body restProfilePostRequest
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if body.Stride > 1024 {
		writeError(w, http.StatusBadRequest, "invalid stride (0..1024)")
		return
	}
	if body.TimeoutSecs > 600 {
		writeError(w, http.StatusBadRequest, "invalid timeout_secs (0..600)")
		return
	}
	obs, ok := s.observabilityProvider()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "userspace dataplane observability unavailable")
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if action == "" {
		action = "start"
	}
	if action != "start" && action != "stop" && action != "reset" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid profile action %q (expected start, stop, or reset)", action))
		return
	}
	resp, err := obs.ProfileControl(action, dpuserspace.ProfileControlRequest{
		Stride:      body.Stride,
		TimeoutSecs: body.TimeoutSecs,
		Reset:       body.Reset,
	})
	if err != nil {
		writeObservabilityError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, Response{Success: true, Data: resp})
}

// Argument-form reconstructions for REST command-regex authorization (#16067, #19586).

func decodeOptionalBufferedJSON(r *http.Request, v any) (bool, bool) {
	if r == nil || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false, true
	}
	raw, err := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil {
		return false, false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, true
	}
	if json.Unmarshal(raw, v) != nil {
		return false, false
	}
	return true, true
}

func captureFormsFromRequest(r *http.Request, base string) ([]string, bool) {
	var body restCapturePostRequest
	hasBody, ok := decodeOptionalBufferedJSON(r, &body)
	if !ok {
		return nil, false
	}
	q := r.URL.Query()
	pick := func(bodyVal, key string) string {
		if v := strings.TrimSpace(bodyVal); v != "" {
			return v
		}
		return strings.TrimSpace(q.Get(key))
	}
	iface := pick(body.Interface, "interface")
	if iface == "" {
		// Mirror CLI parity (#20138): REST capture requires a nonempty
		// interface; an empty interface cannot produce a scoped command form
		// and must fail closed for restricted classes.
		return nil, false
	}
	parts := []string{"monitor", "traffic", "interface", iface, "dataplane"}
	if dir := pick(body.Direction, "direction"); dir != "" {
		parts = append(parts, "direction", dir)
	}
	var bodySnap string
	if body.Snaplen != 0 {
		bodySnap = strconv.FormatUint(uint64(body.Snaplen), 10)
	}
	if snap := pick(bodySnap, "snaplen"); snap != "" && snap != "0" {
		parts = append(parts, "snaplen", snap)
	}
	if hasBody && body.Count != nil {
		parts = append(parts, "count", strconv.Itoa(*body.Count))
	} else if c := strings.TrimSpace(q.Get("count")); c != "" {
		parts = append(parts, "count", c)
	}
	if hasBody && body.Timeout != nil {
		parts = append(parts, "timeout", strconv.Itoa(*body.Timeout))
	} else if t := strings.TrimSpace(q.Get("timeout")); t != "" {
		parts = append(parts, "timeout", t)
	}
	if f := pick(body.Format, "format"); f != "" {
		parts = append(parts, "format", f)
	}
	if body.AllowHostInterface || strings.EqualFold(strings.TrimSpace(q.Get("allow_host_interface")), "true") {
		parts = append(parts, "allow-host-interface")
	}
	return argforms.CanonicalForms(strings.Join(parts, " "), base)
}

func traceFormsFromRequest(r *http.Request, base string) ([]string, bool) {
	var body restTracePostRequest
	if !decodeBufferedJSON(r, &body) {
		return nil, false
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if action == "" {
		action = "start"
	}
	switch action {
	case "stop":
		return argforms.CanonicalForms(base+" stop", base)
	case "start":
		parts := []string{base, "start"}
		if v := strings.TrimSpace(body.Interface); v != "" {
			parts = append(parts, "interface", v)
		}
		if v := strings.TrimSpace(body.Zone); v != "" {
			parts = append(parts, "zone", v)
		}
		if v := strings.TrimSpace(body.Protocol); v != "" {
			parts = append(parts, "protocol", v)
		}
		if v := strings.TrimSpace(body.SrcPrefix); v != "" {
			parts = append(parts, "source-prefix", v)
		}
		if v := strings.TrimSpace(body.DstPrefix); v != "" {
			parts = append(parts, "destination-prefix", v)
		}
		if body.SrcPort != 0 {
			parts = append(parts, "source-port", strconv.Itoa(int(body.SrcPort)))
		}
		if body.DstPort != 0 {
			parts = append(parts, "destination-port", strconv.Itoa(int(body.DstPort)))
		}
		if body.MaxPackets != 0 {
			parts = append(parts, "count", strconv.FormatUint(uint64(body.MaxPackets), 10))
		}
		if body.TimeoutSecs != 0 {
			parts = append(parts, "timeout", strconv.FormatUint(body.TimeoutSecs, 10))
		}
		return argforms.CanonicalForms(strings.Join(parts, " "), base)
	default:
		return nil, false
	}
}

func profileFormsFromRequest(r *http.Request, base string) ([]string, bool) {
	var body restProfilePostRequest
	if !decodeBufferedJSON(r, &body) {
		return nil, false
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	if action == "" {
		action = "start"
	}
	switch action {
	case "stop", "reset":
		return argforms.CanonicalForms(base+" "+action, base)
	case "start":
		parts := []string{base, "start"}
		if body.Stride != 0 {
			parts = append(parts, "stride", strconv.FormatUint(uint64(body.Stride), 10))
		}
		if body.TimeoutSecs != 0 {
			parts = append(parts, "timeout", strconv.FormatUint(body.TimeoutSecs, 10))
		}
		if body.Reset {
			parts = append(parts, "reset")
		}
		return argforms.CanonicalForms(strings.Join(parts, " "), base)
	default:
		return nil, false
	}
}
