package trafficgen

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"runtime"
	"sync/atomic"
	"time"
)

// GenConfig configures a Generator.
type GenConfig struct {
	PacketSize     int           // fixed frame size in bytes (ignored when IMIX or Sizes is set)
	IMIX           bool          // use DefaultIMIXSizes (7x64B, 4x576B, 1x1500B)
	Sizes          []int         // optional custom size schedule rotated per packet
	Flows          int           // distinct flows (1..65535; default 1)
	FlowBase       uint16        // starting flow ID offset
	DstMAC         [6]byte       // destination MAC
	SrcMAC         [6]byte       // source MAC
	Family         byte          // IP family: 4 (default) or 6
	DstIP          uint32        // IPv4 destination (host order)
	DstScatter     int           // spread per-flow dst across DstIP..DstIP+N-1 when > 1 (constant per flow)
	SrcIP          uint32        // IPv4 base source (per-flow = SrcIP + flow)
	DstIP6         [16]byte      // IPv6 destination
	SrcIP6         [16]byte      // IPv6 base source (low 32 bits += flow)
	SrcPort        uint16        // base L4 source port / ICMP echo ID
	SrcPortScatter int           // spread per-flow source port across SrcPort..SrcPort+N-1 when > 1 (constant per flow)
	DstPort        uint16        // L4 destination port
	Proto          byte          // ProtoUDP (default), ProtoTCP, ProtoICMP, or ProtoGRE
	TTL            byte          // IPv4 TTL or IPv6 hop limit (default 64)
	VLAN           uint16        // optional 802.1Q VLAN ID (0 = untagged; max 4095)
	PPS            uint64        // target packets/sec (0 = unlimited)
	BPS            uint64        // target bits/sec (0 = unlimited)
	Batch          int           // frames per SendBatch call (default/max 256)
	Stamp          bool          // embed unix-ns departure timestamp for latency measurement
	Duration       time.Duration // stop after Duration (0 = until ctx cancelled or MaxPackets)
	MaxPackets     uint64        // stop after exact packet count (0 = unlimited)
}

// Generator builds and transmits self-validating Ethernet frames.
type Generator struct {
	cfg      GenConfig
	tx       TxBackend
	sent     uint64
	bytes    uint64
	pacerNew func(rate float64) *pacer // test seam; defaults to newPacer
}

// NewGenerator normalizes cfg and returns a ready Generator.
func NewGenerator(cfg GenConfig, tx TxBackend) *Generator {
	if cfg.Family != 6 {
		cfg.Family = 4
	}
	if _, ok := l4HeaderLen(cfg.Proto); !ok {
		cfg.Proto = ProtoUDP
	}
	if cfg.Flows <= 0 {
		cfg.Flows = 1
	}
	if cfg.Flows > 65535 {
		cfg.Flows = 65535
	}
	if cfg.Batch <= 0 || cfg.Batch > 256 {
		cfg.Batch = 256
	}
	if cfg.TTL == 0 {
		cfg.TTL = 64
	}
	if cfg.SrcPort == 0 {
		cfg.SrcPort = 12345
	}
	if cfg.DstPort == 0 {
		cfg.DstPort = 5201
	}
	if cfg.DstIP == 0 && cfg.Family == 4 {
		cfg.DstIP = 0x0a000002 // 10.0.0.2
	}
	if cfg.SrcIP == 0 && cfg.Family == 4 {
		cfg.SrcIP = 0x0a000001 // 10.0.0.1
	}
	if cfg.PacketSize <= 0 {
		cfg.PacketSize = MinFrameSize(cfg.Family, cfg.Proto, cfg.VLAN)
	}
	return &Generator{cfg: cfg, tx: tx}
}

func (g *Generator) Sent() uint64  { return atomic.LoadUint64(&g.sent) }
func (g *Generator) Bytes() uint64 { return atomic.LoadUint64(&g.bytes) }
func (g *Generator) Flows() int    { return g.cfg.Flows }

// EffectiveSizes validates and returns the exact constructed frame size
// schedule for this generator configuration. Fixed or custom sizes below
// MinFrameSize are rejected; IMIX raises undersized bins to MinFrameSize.
func (g *Generator) EffectiveSizes() ([]int, error) {
	c := g.cfg
	minSz := MinFrameSize(c.Family, c.Proto, c.VLAN)
	if len(c.Sizes) > 0 {
		out := make([]int, len(c.Sizes))
		for i, sz := range c.Sizes {
			if sz < minSz {
				return nil, fmt.Errorf("trafficgen: frame size %d is below minimum %d for ipv%d/%s (vlan %d)",
					sz, minSz, c.Family, ProtoName(c.Proto), c.VLAN)
			}
			out[i] = sz
		}
		return out, nil
	}
	if c.IMIX {
		return EffectiveIMIXSizes(c.Family, c.Proto, c.VLAN), nil
	}
	if c.PacketSize < minSz {
		return nil, fmt.Errorf("trafficgen: frame size %d is below minimum %d for ipv%d/%s (vlan %d)",
			c.PacketSize, minSz, c.Family, ProtoName(c.Proto), c.VLAN)
	}
	return []int{c.PacketSize}, nil
}

// Run transmits until Duration elapses, MaxPackets are sent, ctx is cancelled,
// or TxBackend returns a permanent error.
func (g *Generator) Run(ctx context.Context) error {
	c := g.cfg
	if c.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Duration)
		defer cancel()
	}

	v6 := c.Family == 6
	if v6 && c.Proto != ProtoUDP {
		return fmt.Errorf("trafficgen: IPv6 mode currently supports UDP only (got %s)", ProtoName(c.Proto))
	}
	if c.VLAN > 4095 {
		return fmt.Errorf("trafficgen: invalid VLAN ID %d (want 0..4095)", c.VLAN)
	}
	defer g.flushTx()

	sched, err := g.EffectiveSizes()
	if err != nil {
		return err
	}
	tmpls := make([][]byte, len(sched))
	maxLen := 0
	for i, sz := range sched {
		var t []byte
		if v6 {
			t = buildTemplateV6(sz, c.DstMAC, c.SrcMAC, c.DstIP6, c.TTL, c.SrcPort, c.DstPort, c.VLAN)
		} else {
			t = buildTemplateV4(c.Proto, sz, c.DstMAC, c.SrcMAC, c.DstIP, c.TTL, c.SrcPort, c.DstPort, c.VLAN)
		}
		tmpls[i] = t
		if len(t) > maxLen {
			maxLen = len(t)
		}
	}

	backing := make([][]byte, c.Batch)
	for i := range backing {
		backing[i] = make([]byte, maxLen)
	}
	batch := make([][]byte, c.Batch)
	poOffs := make([]int, c.Batch)
	seq := make([]uint32, c.Flows)

	var pc *pacer
	perPacket := false
	effBatch := c.Batch
	paceDur := c.Duration
	if paceDur <= 0 {
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 {
				paceDur = rem
			}
		}
	}
	mkPacer := g.pacerNew
	if mkPacer == nil {
		mkPacer = newPacer
	}
	switch {
	case c.PPS > 0:
		pc, perPacket = mkPacer(float64(c.PPS)), true
		effBatch = pacedBatchLimit(c.Batch, float64(c.PPS), paceDur)
	case c.BPS > 0:
		bytesPerSec := float64(c.BPS) / 8
		pc = mkPacer(bytesPerSec)
		totalTmplBytes := 0
		for _, t := range tmpls {
			totalTmplBytes += len(t)
		}
		avgFrameBytes := float64(totalTmplBytes) / float64(len(tmpls))
		effBatch = pacedBatchLimit(c.Batch, bytesPerSec/avgFrameBytes, paceDur)
	}

	flows := uint64(c.Flows)
	sportN := uint64(0)
	if c.SrcPortScatter > 1 {
		sportN = uint64(c.SrcPortScatter)
	}
	sportDiv := uint64(1)
	if sportN > 1 {
		sportDiv = sportN
	}
	dstN := uint64(0)
	if c.DstScatter > 1 {
		dstN = uint64(c.DstScatter)
	}
	schedLen := uint64(len(tmpls))
	var idx uint64

	// When Stamp is true, defer CRC32 + L4 checksum calculation until after
	// pacing so every packet is finalized exactly once.
	finalizeNow := !c.Stamp

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		bn, batchBytes := 0, 0
		for bn < effBatch {
			if c.MaxPackets > 0 && idx >= c.MaxPackets {
				break
			}
			lf := uint16(idx % flows)
			gf := c.FlowBase + lf
			tmpl := tmpls[idx%schedLen]
			// Bind scatter slots to the logical flow so each sequence space and
			// TCP flag cadence stays on a single wire 5-tuple (#20391).
			sport := c.SrcPort
			if sportN > 1 {
				sport += uint16(uint64(lf) % sportN)
			}
			var n, po int
			if v6 {
				src6 := c.SrcIP6
				binary.BigEndian.PutUint32(src6[12:16], binary.BigEndian.Uint32(c.SrcIP6[12:16])+uint32(gf))
				n, po = stampPacketV6(backing[bn], tmpl, gf, seq[lf], src6, sport, finalizeNow)
			} else {
				dst := c.DstIP
				if dstN > 1 {
					dst += uint32((uint64(lf) / sportDiv) % dstN)
				}
				n, po = stampPacketV4(backing[bn], tmpl, gf, seq[lf], c.SrcIP+uint32(gf), dst, sport, tcpCadence(seq[lf]), finalizeNow)
			}
			batch[bn] = backing[bn][:n]
			poOffs[bn] = po
			batchBytes += n
			seq[lf]++
			idx++
			bn++
		}
		if bn == 0 {
			return nil
		}

		if pc != nil {
			units := float64(batchBytes)
			if perPacket {
				units = float64(bn)
			}
			if !pc.reserve(ctx, units) {
				return nil
			}
		}

		if c.Stamp {
			now := uint64(time.Now().UnixNano())
			for i := 0; i < bn; i++ {
				finalizePacket(batch[i], poOffs[i], now)
			}
		}

		sentBytes := 0
		for off := 0; off < bn; {
			select {
			case <-ctx.Done():
				atomic.AddUint64(&g.sent, uint64(off))
				atomic.AddUint64(&g.bytes, uint64(sentBytes))
				return nil
			default:
			}
			n, err := g.tx.SendBatch(batch[off:bn])
			for k := 0; k < n && off+k < bn; k++ {
				sentBytes += len(batch[off+k])
			}
			off += n
			if err != nil {
				atomic.AddUint64(&g.sent, uint64(off))
				atomic.AddUint64(&g.bytes, uint64(sentBytes))
				return err
			}
			if n == 0 {
				runtime.Gosched()
				continue
			}
		}
		atomic.AddUint64(&g.sent, uint64(bn))
		atomic.AddUint64(&g.bytes, uint64(sentBytes))

		if c.MaxPackets > 0 && idx >= c.MaxPackets {
			return nil
		}
	}
}

func (g *Generator) flushTx() {
	if f, ok := g.tx.(interface{ Flush() }); ok {
		f.Flush()
	}
}

func pacedBatchLimit(configuredBatch int, pps float64, dur time.Duration) int {
	if configuredBatch <= 1 || pps <= 0 || math.IsNaN(pps) {
		return configuredBatch
	}
	quantum := 10 * time.Millisecond
	if dur > 0 && dur/10 < quantum {
		quantum = dur / 10
	}
	limit := pps * quantum.Seconds()
	if math.IsNaN(limit) || limit >= float64(configuredBatch) {
		return configuredBatch
	}
	if limit < 1 {
		return 1
	}
	return int(limit)
}

func tcpCadence(seq uint32) byte {
	switch seq % 8 {
	case 0:
		return tcpSYN
	case 7:
		return tcpFIN | tcpACK
	default:
		return tcpACK
	}
}
