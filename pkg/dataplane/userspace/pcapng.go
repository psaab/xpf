package userspace

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// LinkTypeEthernet is LINKTYPE_ETHERNET (1).
	LinkTypeEthernet uint16 = 1
	// LinkTypeRaw is LINKTYPE_RAW (101) for bare IP tunnel-inner frames.
	LinkTypeRaw uint16 = 101

	pcapNanoMagic      uint32 = 0xa1b23c4d
	pcapngBlockSHB     uint32 = 0x0a0d0d0a
	pcapngBlockIDB     uint32 = 0x00000001
	pcapngBlockISB     uint32 = 0x00000005
	pcapngBlockEPB     uint32 = 0x00000006
	pcapngBOMagic      uint32 = 0x1a2b3c4d
	pcapngOptEnd       uint16 = 0
	pcapngOptComm      uint16 = 1
	pcapngOptIfName    uint16 = 2
	pcapngOptFlags     uint16 = 2
	pcapngOptApp       uint16 = 4
	pcapngOptIsbIfRecv uint16 = 4
	pcapngOptIsbIfDrop uint16 = 5
	pcapngOptIsbDeliv  uint16 = 8
	pcapngOptTsRes     uint16 = 9
)

// CaptureDirectionLinkType validates a capture direction string and returns
// the single PCAP link-layer type it produces. For classic PCAP (`allowMixed ==
// false`), direction `"all"` (mixed Ethernet + raw IP tunnel-inner) is rejected
// because classic PCAP supports only one global link type.
func CaptureDirectionLinkType(direction string, allowMixed bool) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(direction)) {
	case "", "both", "rx", "in", "ingress", "tx", "out", "egress":
		return LinkTypeEthernet, nil
	case "tunnel-inner", "tunnel", "tunnel-in", "decap", "tunnel-out", "encap":
		return LinkTypeRaw, nil
	case "all":
		if !allowMixed {
			return 0, fmt.Errorf("direction %q mixes Ethernet and raw IP tunnel-inner link types; use format=pcapng", direction)
		}
		return LinkTypeEthernet, nil
	default:
		return 0, fmt.Errorf("unsupported capture direction %q (expected rx|tx|both|tunnel-inner|tunnel-in|tunnel-out|all)", direction)
	}
}

type pcapngIfaceKey struct {
	ifindex  int32
	linkType uint16
}

type pcapngNameKey struct {
	name     string
	linkType uint16
}

// PCAPNGStreamWriter streams standard PCAPNG blocks (SHB, dynamic per-interface
// IDBs with nanosecond if_tsresol=9, and EPBs with direction flags + comments)
// to any io.Writer (HTTP response stream, file, or tcpdump pipe).
type PCAPNGStreamWriter struct {
	w                io.Writer
	snaplen          uint32
	shbWritten       bool
	ifaces           map[pcapngIfaceKey]uint32
	ifaceByName      map[pcapngNameKey]uint32
	deliveredByIface map[uint32]uint64 // per-ID EPB delivery totals (#20739)
	nextIface        uint32
}

// NewPCAPNGStreamWriter creates a streaming PCAPNG writer.
func NewPCAPNGStreamWriter(w io.Writer, snaplen uint32) *PCAPNGStreamWriter {
	if snaplen == 0 {
		snaplen = 2048
	}
	return &PCAPNGStreamWriter{
		w:                w,
		snaplen:          snaplen,
		ifaces:           make(map[pcapngIfaceKey]uint32),
		ifaceByName:      make(map[pcapngNameKey]uint32),
		deliveredByIface: make(map[uint32]uint64),
	}
}

// WriteInterface ensures an initial Interface Description Block is emitted for
// a known capture interface before any packets arrive so 0-packet captures
// remain valid PCAPNG streams for tcpdump/Wireshark.
func (pw *PCAPNGStreamWriter) WriteInterface(linkType uint16, name string) error {
	if err := pw.WriteHeader(); err != nil {
		return err
	}
	if linkType == 0 {
		linkType = LinkTypeEthernet
	}
	if name == "" {
		name = "any"
	}
	nk := pcapngNameKey{name: name, linkType: linkType}
	if _, ok := pw.ifaceByName[nk]; ok {
		return nil
	}
	id := pw.nextIface
	pw.nextIface++
	pw.ifaceByName[nk] = id
	return pw.writeIDB(linkType, name)
}

// WriteHeader emits the PCAPNG Section Header Block once.
func (pw *PCAPNGStreamWriter) WriteHeader() error {
	if pw.shbWritten {
		return nil
	}
	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, pcapngBOMagic)
	_ = binary.Write(&body, binary.LittleEndian, uint16(1))
	_ = binary.Write(&body, binary.LittleEndian, uint16(0))
	_ = binary.Write(&body, binary.LittleEndian, int64(-1)) // streaming section
	writePCAPNGOption(&body, pcapngOptApp, []byte("xpf-userspace-dp"))
	writePCAPNGEndOpt(&body)
	if err := writePCAPNGBlock(pw.w, pcapngBlockSHB, body.Bytes()); err != nil {
		return err
	}
	pw.shbWritten = true
	return nil
}

// WritePacket writes an IDB if this (ifindex, linkType) has not been seen yet,
// followed by an Enhanced Packet Block with nanosecond timestamp, direction
// flags, and interface/direction/queue comment.
func (pw *PCAPNGStreamWriter) WritePacket(pkt CapturePacketWire) error {
	if err := pw.WriteHeader(); err != nil {
		return err
	}
	data, err := hex.DecodeString(pkt.DataHex)
	if err != nil {
		return fmt.Errorf("decode captured packet hex: %w", err)
	}
	linkType := pkt.LinkType
	if linkType == 0 {
		linkType = LinkTypeEthernet
	}
	ifaceName := pkt.Interface
	if ifaceName == "" {
		ifaceName = fmt.Sprintf("ifindex:%d", pkt.Ifindex)
	}
	key := pcapngIfaceKey{ifindex: pkt.Ifindex, linkType: linkType}
	ifaceID, ok := pw.ifaces[key]
	if !ok {
		nk := pcapngNameKey{name: ifaceName, linkType: linkType}
		if preID, found := pw.ifaceByName[nk]; found {
			ifaceID = preID
			pw.ifaces[key] = ifaceID
		} else {
			ifaceID = pw.nextIface
			pw.nextIface++
			pw.ifaces[key] = ifaceID
			pw.ifaceByName[nk] = ifaceID
			if err := pw.writeIDB(linkType, ifaceName); err != nil {
				return err
			}
		}
	}
	if err := pw.writeEPB(ifaceID, pkt, ifaceName, data); err != nil {
		return err
	}
	if pw.deliveredByIface == nil {
		pw.deliveredByIface = make(map[uint32]uint64)
	}
	pw.deliveredByIface[ifaceID]++
	return nil
}

// PCAPNGInterfaceStats carries cumulative capture statistics emitted in a
// standard PCAPNG Interface Statistics Block (block type 0x00000005, #20051).
type PCAPNGInterfaceStats struct {
	InterfaceID uint32
	TimestampNs uint64
	Received    uint64 // isb_ifrecv (option 4)
	Dropped     uint64 // isb_ifdrop (option 5)
	Delivered   uint64 // isb_usrdeliv (option 8)
	Comment     string // opt_comment (option 1), e.g. drain abort reason
}

// WriteInterfaceStats emits standard PCAPNG Interface Statistics Block(s)
// recording cumulative capture statistics plus an optional completion/abort
// comment (#20051, #20739).
//
// For single-interface and empty captures (nextIface <= 1), one ISB is written
// with exact Received, Dropped, and Delivered options on stats.InterfaceID.
// For mixed-link / multi-interface captures (nextIface > 1) where callers pass
// session-wide totals on InterfaceID 0, one ISB is emitted per emitted
// interface ID carrying that ID's exact delivered packet count; unattributable
// session-wide received/dropped counts are omitted from per-ID ifrecv/ifdrop
// options and carried in explicit aggregate comment metadata instead (#20739).
func (pw *PCAPNGStreamWriter) WriteInterfaceStats(stats PCAPNGInterfaceStats) error {
	if err := pw.WriteHeader(); err != nil {
		return err
	}
	if pw.nextIface == 0 {
		if err := pw.WriteInterface(LinkTypeEthernet, "any"); err != nil {
			return err
		}
	}
	if stats.InterfaceID >= pw.nextIface {
		return fmt.Errorf("pcapng ISB interface ID %d out of range (have %d interfaces)", stats.InterfaceID, pw.nextIface)
	}
	tsNs := stats.TimestampNs
	if tsNs == 0 {
		tsNs = uint64(time.Now().UnixNano())
	}
	if pw.nextIface > 1 && stats.InterfaceID == 0 {
		aggComment := fmt.Sprintf("session_totals received=%d dropped=%d delivered=%d",
			stats.Received, stats.Dropped, stats.Delivered)
		if stats.Comment != "" {
			aggComment = stats.Comment + "; " + aggComment
		}
		for id := uint32(0); id < pw.nextIface; id++ {
			comment := ""
			if id == 0 {
				comment = aggComment
			}
			if err := pw.writeISBBlock(id, tsNs, pw.deliveredByIface[id], 0, 0, false, comment); err != nil {
				return err
			}
		}
		return nil
	}
	return pw.writeISBBlock(stats.InterfaceID, tsNs, stats.Delivered, stats.Received, stats.Dropped, true, stats.Comment)
}

func (pw *PCAPNGStreamWriter) writeISBBlock(
	ifaceID uint32,
	tsNs uint64,
	delivered uint64,
	received uint64,
	dropped uint64,
	includePerIDRecvDrop bool,
	comment string,
) error {
	tsHigh := uint32(tsNs >> 32)
	tsLow := uint32(tsNs & 0xffffffff)

	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, ifaceID)
	_ = binary.Write(&body, binary.LittleEndian, tsHigh)
	_ = binary.Write(&body, binary.LittleEndian, tsLow)
	if comment != "" {
		writePCAPNGOption(&body, pcapngOptComm, []byte(comment))
	}
	var u64 [8]byte
	if includePerIDRecvDrop {
		binary.LittleEndian.PutUint64(u64[:], received)
		writePCAPNGOption(&body, pcapngOptIsbIfRecv, u64[:])
		binary.LittleEndian.PutUint64(u64[:], dropped)
		writePCAPNGOption(&body, pcapngOptIsbIfDrop, u64[:])
	}
	binary.LittleEndian.PutUint64(u64[:], delivered)
	writePCAPNGOption(&body, pcapngOptIsbDeliv, u64[:])
	writePCAPNGEndOpt(&body)
	return writePCAPNGBlock(pw.w, pcapngBlockISB, body.Bytes())
}

func (pw *PCAPNGStreamWriter) writeIDB(linkType uint16, name string) error {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, linkType)
	_ = binary.Write(&body, binary.LittleEndian, uint16(0))
	_ = binary.Write(&body, binary.LittleEndian, pw.snaplen)
	if name != "" {
		writePCAPNGOption(&body, pcapngOptIfName, []byte(name))
	}
	writePCAPNGOption(&body, pcapngOptTsRes, []byte{9}) // 10^-9 s (nanoseconds)
	writePCAPNGEndOpt(&body)
	return writePCAPNGBlock(pw.w, pcapngBlockIDB, body.Bytes())
}

func (pw *PCAPNGStreamWriter) writeEPB(ifaceID uint32, pkt CapturePacketWire, ifaceName string, data []byte) error {
	tsNs := pkt.TsSec*1_000_000_000 + uint64(pkt.TsNsec)
	tsHigh := uint32(tsNs >> 32)
	tsLow := uint32(tsNs & 0xffffffff)
	capLen := uint32(len(data))
	origLen := uint32(pkt.OrigLen)
	if origLen < capLen {
		origLen = capLen
	}
	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, ifaceID)
	_ = binary.Write(&body, binary.LittleEndian, tsHigh)
	_ = binary.Write(&body, binary.LittleEndian, tsLow)
	_ = binary.Write(&body, binary.LittleEndian, capLen)
	_ = binary.Write(&body, binary.LittleEndian, origLen)
	body.Write(data)
	if pad := (4 - (len(data) % 4)) % 4; pad > 0 {
		body.Write(make([]byte, pad))
	}

	comment := fmt.Sprintf("iface=%s dir=%s queue=%d", ifaceName, pkt.Direction, pkt.QueueID)
	writePCAPNGOption(&body, pcapngOptComm, []byte(comment))
	if flags := pcapngDirectionFlags(pkt.Direction); flags != 0 {
		var fb [4]byte
		binary.LittleEndian.PutUint32(fb[:], flags)
		writePCAPNGOption(&body, pcapngOptFlags, fb[:])
	}
	writePCAPNGEndOpt(&body)
	return writePCAPNGBlock(pw.w, pcapngBlockEPB, body.Bytes())
}

func pcapngDirectionFlags(dir string) uint32 {
	switch dir {
	case "rx", "tunnel-in":
		return 1 // inbound
	case "tx", "tunnel-out":
		return 2 // outbound
	default:
		return 0
	}
}

func writePCAPNGOption(buf *bytes.Buffer, code uint16, val []byte) {
	_ = binary.Write(buf, binary.LittleEndian, code)
	_ = binary.Write(buf, binary.LittleEndian, uint16(len(val)))
	buf.Write(val)
	if pad := (4 - (len(val) % 4)) % 4; pad > 0 {
		buf.Write(make([]byte, pad))
	}
}

func writePCAPNGEndOpt(buf *bytes.Buffer) {
	_ = binary.Write(buf, binary.LittleEndian, pcapngOptEnd)
	_ = binary.Write(buf, binary.LittleEndian, uint16(0))
}

func writePCAPNGBlock(w io.Writer, blockType uint32, body []byte) error {
	totalLen := uint32(12 + len(body))
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], blockType)
	binary.LittleEndian.PutUint32(hdr[4:8], totalLen)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	var trl [4]byte
	binary.LittleEndian.PutUint32(trl[:], totalLen)
	_, err := w.Write(trl[:])
	return err
}

// PCAPStreamWriter writes standard nanosecond PCAP (magic 0xa1b23c4d).
type PCAPStreamWriter struct {
	w          io.Writer
	snaplen    uint32
	linkType   uint32
	hdrWritten bool
}

// NewPCAPStreamWriter creates a streaming nanosecond PCAP writer.
func NewPCAPStreamWriter(w io.Writer, snaplen, linkType uint32) *PCAPStreamWriter {
	if snaplen == 0 {
		snaplen = 2048
	}
	if linkType == 0 {
		linkType = uint32(LinkTypeEthernet)
	}
	return &PCAPStreamWriter{w: w, snaplen: snaplen, linkType: linkType}
}

// WriteHeader emits the 24-byte PCAP global header once.
func (pw *PCAPStreamWriter) WriteHeader() error {
	if pw.hdrWritten {
		return nil
	}
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pcapNanoMagic)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[8:12], 0)
	binary.LittleEndian.PutUint32(hdr[12:16], 0)
	binary.LittleEndian.PutUint32(hdr[16:20], pw.snaplen)
	binary.LittleEndian.PutUint32(hdr[20:24], pw.linkType)
	if _, err := pw.w.Write(hdr[:]); err != nil {
		return err
	}
	pw.hdrWritten = true
	return nil
}

// WritePacket emits one 16-byte PCAP packet header and payload.
func (pw *PCAPStreamWriter) WritePacket(pkt CapturePacketWire) error {
	if err := pw.WriteHeader(); err != nil {
		return err
	}
	data, err := hex.DecodeString(pkt.DataHex)
	if err != nil {
		return fmt.Errorf("decode captured packet hex: %w", err)
	}
	origLen := uint32(pkt.OrigLen)
	if origLen < uint32(len(data)) {
		origLen = uint32(len(data))
	}
	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[0:4], uint32(pkt.TsSec))
	binary.LittleEndian.PutUint32(rec[4:8], pkt.TsNsec)
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(data)))
	binary.LittleEndian.PutUint32(rec[12:16], origLen)
	if _, err := pw.w.Write(rec[:]); err != nil {
		return err
	}
	_, err = pw.w.Write(data)
	return err
}
