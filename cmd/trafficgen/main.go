// Command trafficgen is a self-validating multi-backend packet generator and
// sink supporting fixed frame sizes (64B/256B/512B/1500B), IMIX, 1..65535
// flows, UDP/TCP/ICMP/GRE templates, exact drop/reorder/corruption detection,
// and HDR latency histograms.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/trafficgen"
)

type genReport struct {
	Mode           string  `json:"mode"`
	Backend        string  `json:"backend"`
	Proto          string  `json:"proto"`
	Size           string  `json:"size"`
	EffectiveSizes []int   `json:"effectiveSizes,omitempty"`
	Flows          int     `json:"flows"`
	SentPackets    uint64  `json:"sentPackets"`
	SentBytes      uint64  `json:"sentBytes"`
	Seconds        float64 `json:"seconds"`
	AchievedPps    float64 `json:"achievedPps"`
	AchievedBps    float64 `json:"achievedBps"`
}

type sinkReport struct {
	Mode              string                  `json:"mode"`
	Backend           string                  `json:"backend"`
	RecvPackets       uint64                  `json:"recvPackets"`
	ValidPackets      uint64                  `json:"validPackets"`
	RecvBytes         uint64                  `json:"recvBytes"`
	Loss              uint64                  `json:"loss"`
	LossIndeterminate bool                    `json:"lossIndeterminate,omitempty"`
	SinkDrops         uint64                  `json:"sinkDrops,omitempty"`
	Dup               uint64                  `json:"dup"`
	Reorder           uint64                  `json:"reorder"`
	Corrupt           uint64                  `json:"corrupt"`
	Foreign           uint64                  `json:"foreign"`
	LossPct           float64                 `json:"lossPct"`
	FlowsSeen         uint64                  `json:"flowsSeen"`
	ActiveSeconds     float64                 `json:"activeSeconds"`
	Latency           trafficgen.LatencyStats `json:"latency"`
}

type loopbackReport struct {
	Gen  genReport  `json:"gen"`
	Sink sinkReport `json:"sink"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		usage(stderr)
		return 0
	}
	sub := args[0]
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var err error
	switch sub {
	case "gen":
		err = runGen(ctx, args[1:], stdout)
	case "sink":
		err = runSink(ctx, args[1:], stdout)
	case "loopback":
		err = runLoopback(ctx, args[1:], stdout)
	default:
		fmt.Fprintf(stderr, "trafficgen: unknown subcommand %q\n", sub)
		usage(stderr)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "trafficgen %s: %v\n", sub, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: trafficgen <gen|sink|loopback> [flags]

Subcommands:
  gen       Generate paced self-validating traffic over afpacket or udp
  sink      Receive and validate traffic, reporting drops/reorder/corrupt/latency
  loopback  Run generator + sink in-process over mem or udp transport`)
}

func parseIPv4HostOrder(s string) (uint32, error) {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0, fmt.Errorf("invalid IPv4 address %q", s)
	}
	return binary.BigEndian.Uint32(ip), nil
}

func parseNonZeroIPv4Flag(flagName, s string) (uint32, error) {
	v, err := parseIPv4HostOrder(s)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", flagName, s, err)
	}
	if v == 0 {
		return 0, fmt.Errorf("invalid %s %q: unspecified 0.0.0.0 is not supported", flagName, s)
	}
	return v, nil
}

func parseMAC(s string) ([6]byte, error) {
	var out [6]byte
	if s == "" {
		return out, nil
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return out, fmt.Errorf("invalid MAC %q", s)
	}
	copy(out[:], hw)
	return out, nil
}

func parseSizeFlag(raw string, imixFlag bool, family, proto byte, vlan uint16) (int, bool, string, []int, error) {
	minSz := trafficgen.MinFrameSize(family, proto, vlan)
	if imixFlag || strings.EqualFold(strings.TrimSpace(raw), "imix") {
		sched := trafficgen.EffectiveIMIXSizes(family, proto, vlan)
		uniq := trafficgen.UniqueEffectiveSizes(sched)
		label := "imix"
		if minSz > 64 {
			parts := make([]string, len(uniq))
			for i, sz := range uniq {
				parts[i] = strconv.Itoa(sz)
			}
			label = fmt.Sprintf("imix(%s)", strings.Join(parts, "/"))
		}
		return minSz, true, label, uniq, nil
	}
	sz, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || sz < 64 || sz > 9000 {
		return 0, false, "", nil, fmt.Errorf("invalid -size %q (want %d..9000 or imix)", raw, minSz)
	}
	if sz < minSz {
		return 0, false, "", nil, fmt.Errorf("invalid -size %d for %s (vlan %d): minimum valid frame size is %d bytes",
			sz, trafficgen.ProtoName(proto), vlan, minSz)
	}
	return sz, false, strconv.Itoa(sz), []int{sz}, nil
}

func runGen(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	backend := fs.String("backend", "afpacket", "tx backend: afpacket|udp")
	iface := fs.String("iface", "", "network interface for afpacket backend")
	addr := fs.String("addr", "127.0.0.1:9999", "target UDP address for udp backend")
	protoName := fs.String("proto", "udp", "protocol: udp|tcp|icmp|gre")
	sizeStr := fs.String("size", "64", "frame size in bytes (64..9000) or 'imix'")
	imix := fs.Bool("imix", false, "enable 7:4:1 IMIX size profile (64/576/1500B)")
	flows := fs.Int("flows", 64, "distinct flows (1..65535)")
	pps := fs.Uint64("pps", 0, "target packets/sec (0 = unlimited)")
	bps := fs.Uint64("bps", 0, "target bits/sec (0 = unlimited)")
	dur := fs.Duration("duration", 5*time.Second, "run duration")
	maxPkts := fs.Uint64("count", 0, "stop after exact packet count (0 = duration)")
	batch := fs.Int("batch", 64, "send batch size")
	vlan := fs.Uint("vlan", 0, "optional 802.1Q VLAN ID (0..4095)")
	srcIPStr := fs.String("src-ip", "10.0.1.1", "base source IPv4")
	dstIPStr := fs.String("dst-ip", "10.0.2.1", "destination IPv4")
	srcMACStr := fs.String("src-mac", "02:00:00:00:00:01", "source MAC")
	dstMACStr := fs.String("dst-mac", "02:00:00:00:00:02", "destination MAC")
	stamp := fs.Bool("stamp", true, "stamp departure timestamp for latency measurement")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *vlan > 4095 {
		return fmt.Errorf("invalid -vlan %d (want 0..4095)", *vlan)
	}
	if *flows < 1 || *flows > 65535 {
		return fmt.Errorf("invalid -flows %d (want 1..65535)", *flows)
	}
	proto, err := trafficgen.ProtoNumber(*protoName)
	if err != nil {
		return err
	}
	pktSize, useIMIX, sizeLabel, effectiveSizes, err := parseSizeFlag(*sizeStr, *imix, 4, proto, uint16(*vlan))
	if err != nil {
		return err
	}
	srcIP, err := parseNonZeroIPv4Flag("-src-ip", *srcIPStr)
	if err != nil {
		return err
	}
	dstIP, err := parseNonZeroIPv4Flag("-dst-ip", *dstIPStr)
	if err != nil {
		return err
	}
	srcMAC, err := parseMAC(*srcMACStr)
	if err != nil {
		return err
	}
	dstMAC, err := parseMAC(*dstMACStr)
	if err != nil {
		return err
	}

	var tx trafficgen.TxBackend
	switch strings.ToLower(*backend) {
	case "afpacket":
		if *iface == "" {
			return fmt.Errorf("-iface is required for afpacket backend")
		}
		tx, err = trafficgen.OpenAFPacket(*iface, 0)
	case "udp":
		tx, err = trafficgen.OpenUDPSender(*addr)
	default:
		return fmt.Errorf("unknown backend %q", *backend)
	}
	if err != nil {
		return err
	}
	defer tx.Close()

	gen := trafficgen.NewGenerator(trafficgen.GenConfig{
		PacketSize: pktSize,
		IMIX:       useIMIX,
		Flows:      *flows,
		Proto:      proto,
		VLAN:       uint16(*vlan),
		SrcIP:      srcIP,
		DstIP:      dstIP,
		SrcMAC:     srcMAC,
		DstMAC:     dstMAC,
		PPS:        *pps,
		BPS:        *bps,
		Batch:      *batch,
		Stamp:      *stamp,
		Duration:   *dur,
		MaxPackets: *maxPkts,
	}, tx)

	start := time.Now()
	if err := gen.Run(ctx); err != nil {
		return err
	}
	secs := time.Since(start).Seconds()
	if secs <= 0 {
		secs = 1e-9
	}
	rep := genReport{
		Mode:           "gen",
		Backend:        *backend,
		Proto:          trafficgen.ProtoName(proto),
		Size:           sizeLabel,
		EffectiveSizes: effectiveSizes,
		Flows:          gen.Flows(),
		SentPackets:    gen.Sent(),
		SentBytes:      gen.Bytes(),
		Seconds:        secs,
		AchievedPps:    float64(gen.Sent()) / secs,
		AchievedBps:    float64(gen.Bytes()*8) / secs,
	}
	return emitOutput(stdout, *jsonOut, rep, fmt.Sprintf(
		"sent=%d bytes=%d secs=%.3f pps=%.0f mbps=%.2f\n",
		rep.SentPackets, rep.SentBytes, rep.Seconds, rep.AchievedPps, rep.AchievedBps/1e6,
	))
}

func runSink(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sink", flag.ContinueOnError)
	backend := fs.String("backend", "afpacket", "rx backend: afpacket|udp")
	iface := fs.String("iface", "", "network interface for afpacket backend")
	addr := fs.String("addr", "127.0.0.1:9999", "listen UDP address for udp backend")
	dur := fs.Duration("duration", 7*time.Second, "receive duration")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rx trafficgen.RxBackend
	var err error
	switch strings.ToLower(*backend) {
	case "afpacket":
		if *iface == "" {
			return fmt.Errorf("-iface is required for afpacket backend")
		}
		rx, err = trafficgen.OpenAFPacket(*iface, 50*time.Millisecond)
	case "udp":
		rx, err = trafficgen.OpenUDPReceiver(*addr, 50*time.Millisecond)
	default:
		return fmt.Errorf("unknown backend %q", *backend)
	}
	if err != nil {
		return err
	}
	defer rx.Close()

	_, err = runSinkWithBackend(ctx, rx, *backend, *dur, *jsonOut, stdout)
	return err
}

func runSinkWithBackend(
	ctx context.Context,
	rx trafficgen.RxBackend,
	backend string,
	dur time.Duration,
	jsonOut bool,
	stdout io.Writer,
) (*trafficgen.Sink, error) {
	sink := trafficgen.NewSink(rx)
	if err := sink.Run(ctx, dur); err != nil {
		return sink, err
	}
	rep := buildSinkReport(backend, sink)
	plain := fmt.Sprintf(
		"recv=%d valid=%d loss=%d (%.4f%%) dup=%d reorder=%d corrupt=%d foreign=%d p99=%v\n",
		rep.RecvPackets, rep.ValidPackets, rep.Loss, rep.LossPct, rep.Dup, rep.Reorder, rep.Corrupt, rep.Foreign, rep.Latency.P99,
	)
	if rep.LossIndeterminate {
		plain = fmt.Sprintf(
			"recv=%d valid=%d loss=%d (%.4f%% indeterminate) dup=%d reorder=%d corrupt=%d foreign=%d p99=%v\n",
			rep.RecvPackets, rep.ValidPackets, rep.Loss, rep.LossPct, rep.Dup, rep.Reorder, rep.Corrupt, rep.Foreign, rep.Latency.P99,
		)
	}
	if rep.SinkDrops > 0 {
		plain = strings.TrimSuffix(plain, "\n") + fmt.Sprintf(" sinkDrops=%d\n", rep.SinkDrops)
	}
	return sink, emitOutput(stdout, jsonOut, rep, plain)
}

func runLoopback(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("loopback", flag.ContinueOnError)
	backend := fs.String("backend", "mem", "transport: mem|udp")
	protoName := fs.String("proto", "udp", "protocol: udp|tcp|icmp|gre")
	sizeStr := fs.String("size", "64", "frame size in bytes (64..9000) or 'imix'")
	imix := fs.Bool("imix", false, "use IMIX profile")
	flows := fs.Int("flows", 64, "distinct flows (1..65535)")
	pps := fs.Uint64("pps", 50000, "target pps")
	count := fs.Uint64("count", 500, "packet count")
	vlan := fs.Uint("vlan", 0, "optional 802.1Q VLAN ID (0..4095)")
	stamp := fs.Bool("stamp", true, "stamp latency timestamps")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *vlan > 4095 {
		return fmt.Errorf("invalid -vlan %d (want 0..4095)", *vlan)
	}
	if *flows < 1 || *flows > 65535 {
		return fmt.Errorf("invalid -flows %d (want 1..65535)", *flows)
	}
	proto, err := trafficgen.ProtoNumber(*protoName)
	if err != nil {
		return err
	}
	pktSize, useIMIX, sizeLabel, effectiveSizes, err := parseSizeFlag(*sizeStr, *imix, 4, proto, uint16(*vlan))
	if err != nil {
		return err
	}

	var tx trafficgen.TxBackend
	var rx trafficgen.RxBackend
	switch strings.ToLower(*backend) {
	case "mem":
		m := trafficgen.NewMemBackend(4096, trafficgen.FaultInjector{})
		defer m.Close()
		tx, rx = m, m
	case "udp":
		uRx, err := trafficgen.OpenUDPReceiver("127.0.0.1:0", 10*time.Millisecond)
		if err != nil {
			return err
		}
		defer uRx.Close()
		uTx, err := trafficgen.OpenUDPSender(uRx.LocalAddr())
		if err != nil {
			return err
		}
		defer uTx.Close()
		tx, rx = uTx, uRx
	default:
		return fmt.Errorf("unknown loopback backend %q (want mem|udp)", *backend)
	}

	gen := trafficgen.NewGenerator(trafficgen.GenConfig{
		PacketSize: pktSize,
		IMIX:       useIMIX,
		Flows:      *flows,
		Proto:      proto,
		VLAN:       uint16(*vlan),
		PPS:        *pps,
		Batch:      32,
		Stamp:      *stamp,
		MaxPackets: *count,
	}, tx)
	sink := trafficgen.NewSink(rx)

	secs, err := runLoopbackSession(ctx, gen, sink, 0, 2*time.Second)
	if err != nil {
		return err
	}

	rep := loopbackReport{
		Gen: genReport{
			Mode:           "gen",
			Backend:        *backend,
			Proto:          trafficgen.ProtoName(proto),
			Size:           sizeLabel,
			EffectiveSizes: effectiveSizes,
			Flows:          gen.Flows(),
			SentPackets:    gen.Sent(),
			SentBytes:      gen.Bytes(),
			Seconds:        secs,
			AchievedPps:    float64(gen.Sent()) / secs,
			AchievedBps:    float64(gen.Bytes()*8) / secs,
		},
		Sink: buildLoopbackSinkReport(*backend, sink, gen.Sent()),
	}
	return emitOutput(stdout, *jsonOut, rep, formatLoopbackPlain(*backend, rep))
}

func formatLoopbackPlain(backend string, rep loopbackReport) string {
	if rep.Sink.LossIndeterminate {
		return fmt.Sprintf(
			"loopback(%s) sent=%d valid=%d loss=%d (indeterminate) corrupt=%d foreign=%d p50=%v p99=%v p999=%v\n",
			backend, rep.Gen.SentPackets, rep.Sink.ValidPackets, rep.Sink.Loss, rep.Sink.Corrupt, rep.Sink.Foreign,
			rep.Sink.Latency.P50, rep.Sink.Latency.P99, rep.Sink.Latency.P999,
		)
	}
	return fmt.Sprintf(
		"loopback(%s) sent=%d valid=%d loss=%d corrupt=%d foreign=%d p50=%v p99=%v p999=%v\n",
		backend, rep.Gen.SentPackets, rep.Sink.ValidPackets, rep.Sink.Loss, rep.Sink.Corrupt, rep.Sink.Foreign,
		rep.Sink.Latency.P50, rep.Sink.Latency.P99, rep.Sink.Latency.P999,
	)
}

func runLoopbackSession(
	ctx context.Context,
	gen *trafficgen.Generator,
	sink *trafficgen.Sink,
	sinkTimeout time.Duration,
	drainTimeout time.Duration,
) (float64, error) {
	genCtx, cancelGen := context.WithCancel(ctx)
	defer cancelGen()
	sinkCtx, cancelSink := context.WithCancel(ctx)
	defer cancelSink()

	var stoppingSink atomic.Bool
	var sinkExitedEarly atomic.Bool
	sinkDone := make(chan error, 1)
	go func() {
		sErr := sink.Run(sinkCtx, sinkTimeout)
		if !stoppingSink.Load() {
			// Sink exited while producer may still be running; mark early exit
			// before cancelling producer so a full queue cannot spin forever
			// and the caller always observes the premature termination.
			sinkExitedEarly.Store(true)
			cancelGen()
		}
		sinkDone <- sErr
	}()

	start := time.Now()
	genErr := gen.Run(genCtx)
	genAborted := genCtx.Err() != nil
	secs := time.Since(start).Seconds()
	if secs <= 0 {
		secs = 1e-9
	}
	if genErr != nil {
		stoppingSink.Store(true)
		cancelSink()
		if sErr := <-sinkDone; sErr != nil {
			if sinkExitedEarly.Load() {
				return secs, fmt.Errorf("%w (gen: %w)", sErr, genErr)
			}
			return secs, fmt.Errorf("%w (sink: %w)", genErr, sErr)
		}
		return secs, genErr
	}

	var sinkErr error
	sinkJoined := false
	deadline := time.Now().Add(drainTimeout)
	for accountedDeliveries(sink) < gen.Sent() && time.Now().Before(deadline) {
		select {
		case sinkErr = <-sinkDone:
			sinkJoined = true
		default:
			time.Sleep(time.Millisecond)
		}
		if sinkJoined {
			break
		}
	}
	if !sinkJoined {
		stoppingSink.Store(true)
		cancelSink()
		sinkErr = <-sinkDone
	}
	if sinkErr != nil {
		return secs, sinkErr
	}
	if sinkExitedEarly.Load() && ctx.Err() == nil && (genAborted || accountedDeliveries(sink) < gen.Sent()) {
		return secs, fmt.Errorf("loopback receiver exited before generator completed (sent=%d accounted=%d)",
			gen.Sent(), accountedDeliveries(sink))
	}
	return secs, nil
}

func accountedDeliveries(sink *trafficgen.Sink) uint64 {
	v := sink.Valid()
	d := sink.Dup()
	unique := uint64(0)
	if v > d {
		unique = v - d
	}
	return unique + sink.Corrupt()
}

func buildLoopbackSinkReport(backend string, sink *trafficgen.Sink, sent uint64) sinkReport {
	rep := buildSinkReport(backend, sink)
	rep.Loss, rep.LossPct = sink.ReconcileLoss(sent)
	return rep
}

func buildSinkReport(backend string, sink *trafficgen.Sink) sinkReport {
	return sinkReport{
		Mode:              "sink",
		Backend:           backend,
		RecvPackets:       sink.Received(),
		ValidPackets:      sink.Valid(),
		RecvBytes:         sink.Bytes(),
		Loss:              sink.Loss(),
		LossIndeterminate: sink.LossIndeterminate(),
		SinkDrops:         sink.RxDrops(),
		Dup:               sink.Dup(),
		Reorder:           sink.Reorder(),
		Corrupt:           sink.Corrupt(),
		Foreign:           sink.Foreign(),
		LossPct:           sink.LossPct(),
		FlowsSeen:         sink.FlowsSeen(),
		ActiveSeconds:     sink.ActiveSeconds(),
		Latency:           sink.Latency(),
	}
}

func emitOutput(w io.Writer, asJSON bool, v any, plain string) error {
	if !asJSON {
		_, err := io.WriteString(w, plain)
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
