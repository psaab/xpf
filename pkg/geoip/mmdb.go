package geoip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Hardening bounds for untrusted / unauthenticated MMDB files.
const (
	// MaxNetworks bounds a single database walk. A real country+ASN MMDB has
	// well under 2M networks per family; 8M prevents memory exhaustion from
	// crafted graphs.
	MaxNetworks = 8 << 20

	// maxWalkSteps bounds search-tree visits during validation and walks,
	// defeating exponential DAG bombs (e.g. 128 nodes with 2^128 paths).
	maxWalkSteps = 8 * MaxNetworks

	// maxFileBytes bounds the maximum MMDB file size loaded into memory.
	maxFileBytes = 512 << 20 // 512 MiB

	// maxMetadataSearchBytes per the MaxMind DB spec (128 KiB from EOF).
	maxMetadataSearchBytes = 128 * 1024

	// maxMetadataNodes and maxMetadataBytes cap cumulative decoded nodes and
	// materialized string/byte payloads during metadata decoding, defeating
	// pointer-DAG ("billion laughs") bombs inside the metadata section.
	maxMetadataNodes = 16384
	maxMetadataBytes = 4 << 20 // 4 MiB

	// maxDecodeSteps bounds data-section skip/lookup work per record.
	maxDecodeSteps = 65536

	// maxPointerHops bounds pointer indirection chains in the data section.
	maxPointerHops = 16

	// maxNestingDepth bounds recursive map/array nesting in the data section.
	maxNestingDepth = 32

	// maxCollectionItems caps map pairs or array elements decoded in a single
	// container to prevent OOM allocation bombs.
	maxCollectionItems = 65536

	// maxRecordBytes caps cumulative key and scalar payload bytes examined or
	// materialized while decoding a single data-section record (#20048).
	maxRecordBytes = 256 * 1024

	// maxMapKeyBytes caps any single MMDB map key compared during record
	// lookup; legitimate GeoIP schema keys are short ASCII identifiers (#20048).
	maxMapKeyBytes = 256
)

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// MMDB data types (MaxMind DB v2 spec).
const (
	mmdbTypeExtended  = 0
	mmdbTypePointer   = 1
	mmdbTypeString    = 2
	mmdbTypeDouble    = 3
	mmdbTypeBytes     = 4
	mmdbTypeUint16    = 5
	mmdbTypeUint32    = 6
	mmdbTypeMap       = 7
	mmdbTypeInt32     = 8
	mmdbTypeUint64    = 9
	mmdbTypeUint128   = 10
	mmdbTypeArray     = 11
	mmdbTypeContainer = 12
	mmdbTypeEndMarker = 13
	mmdbTypeBool      = 14
	mmdbTypeFloat     = 15
)

// Kind identifies what attributes an MMDB database file can answer.
type Kind uint8

const (
	KindUnknown Kind = iota
	KindCountry      // country codes only
	KindASN          // AS numbers only
	KindBoth         // both country and ASN in one file (e.g. IPinfo Lite)
)

// Answers reports whether a file of this kind can serve what the caller wants.
func (k Kind) Answers(want Kind) bool {
	if k == KindBoth {
		return true
	}
	return k == want
}

func (k Kind) String() string {
	switch k {
	case KindCountry:
		return "country"
	case KindASN:
		return "asn"
	case KindBoth:
		return "country+asn"
	default:
		return "unknown"
	}
}

// Metadata holds parsed MaxMind DB v2 metadata fields.
type Metadata struct {
	BinaryFormatMajorVersion uint
	BinaryFormatMinorVersion uint
	BuildEpoch               uint64
	DatabaseType             string
	Description              map[string]string
	IPVersion                uint
	Languages                []string
	NodeCount                uint32
	RecordSize               uint
}

// Meta describes a loaded database file for status display and metrics.
type Meta struct {
	Path        string
	Type        string
	Kind        Kind
	Build       time.Time
	Nodes       uint32
	IPVersion   uint
	Attribution string
	SHA256      string
}

// LookupResult holds rich off-hot-path lookup details (CLI / diagnostics).
type LookupResult struct {
	IP           netip.Addr
	Country      CountryCode
	ASN          uint32
	ASOrg        string
	CountryNet   netip.Prefix
	ASNNet       netip.Prefix
	FoundCountry bool
	FoundASN     bool
}

// DB is an opened, validated MaxMind MMDB v2 database.
// Safe for concurrent read-only lookups and walks after Open/OpenBytes.
type DB struct {
	path      string
	buf       []byte
	meta      Metadata
	sha256Hex string
	kind      Kind
	ipinfo    bool

	nodeBytes    uint64
	treeSize     uint64
	dataStart    uint64
	dataEnd      uint64
	v4Root       uint32
	v4RootExists bool
}

// Open reads, validates, and opens an MMDB file from disk without a
// stat-then-read TOCTOU window: it opens the descriptor once, verifies it is a
// regular file within maxFileBytes, and reads through an io.LimitReader.
func Open(path string) (*DB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("geoip database %s: not a regular file", path)
	}
	if st.Size() > maxFileBytes {
		return nil, fmt.Errorf("geoip database %s: size %d exceeds maximum %d bytes", path, st.Size(), maxFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("geoip database %s: size exceeds maximum %d bytes", path, maxFileBytes)
	}
	return OpenBytes(data, path)
}

// OpenBytes validates and opens an MMDB database from an in-memory byte slice.
func OpenBytes(data []byte, path string) (*DB, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("geoip database %s: empty file", path)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("geoip database %s: size %d exceeds maximum %d bytes", path, len(data), maxFileBytes)
	}

	// Find last metadata marker within the trailing 128 KiB per spec.
	searchStart := 0
	if len(data) > maxMetadataSearchBytes {
		searchStart = len(data) - maxMetadataSearchBytes
	}
	relIdx := bytes.LastIndex(data[searchStart:], metadataMarker)
	if relIdx < 0 {
		return nil, fmt.Errorf("geoip database %s: missing MaxMind metadata marker", path)
	}
	metaMarkerOff := searchStart + relIdx
	metaDataOff := metaMarkerOff + len(metadataMarker)
	if metaDataOff >= len(data) {
		return nil, fmt.Errorf("geoip database %s: truncated metadata section", path)
	}

	meta, err := parseMetadata(data[metaDataOff:])
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: invalid metadata: %w", path, err)
	}
	if meta.BinaryFormatMajorVersion != 2 {
		return nil, fmt.Errorf("geoip database %s: unsupported binary format major version %d (want 2)",
			path, meta.BinaryFormatMajorVersion)
	}
	if meta.RecordSize != 24 && meta.RecordSize != 28 && meta.RecordSize != 32 {
		return nil, fmt.Errorf("geoip database %s: unsupported record_size %d (want 24, 28, or 32)",
			path, meta.RecordSize)
	}
	if meta.IPVersion != 4 && meta.IPVersion != 6 {
		return nil, fmt.Errorf("geoip database %s: unsupported ip_version %d (want 4 or 6)",
			path, meta.IPVersion)
	}
	if meta.NodeCount == 0 {
		return nil, fmt.Errorf("geoip database %s: node_count is 0", path)
	}

	nodeBytes := uint64(meta.RecordSize / 4)
	nc := uint64(meta.NodeCount)
	if nc > uint64(metaMarkerOff)/nodeBytes {
		return nil, fmt.Errorf("geoip database %s: metadata claims %d search-tree nodes, more than file holds",
			path, meta.NodeCount)
	}
	treeSize := nc * nodeBytes
	const dataSepSize = 16
	if treeSize+dataSepSize > uint64(metaMarkerOff) {
		return nil, fmt.Errorf("geoip database %s: search tree + separator (%d bytes) exceeds metadata offset (%d)",
			path, treeSize+dataSepSize, metaMarkerOff)
	}

	kind, ipinfo, err := inferDatabaseKind(path, meta.DatabaseType)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	db := &DB{
		path:      path,
		buf:       data,
		meta:      meta,
		sha256Hex: hex.EncodeToString(sum[:]),
		kind:      kind,
		ipinfo:    ipinfo,
		nodeBytes: nodeBytes,
		treeSize:  treeSize,
		dataStart: treeSize + dataSepSize,
		dataEnd:   uint64(metaMarkerOff),
	}

	if err := db.checkSearchTree(); err != nil {
		return nil, err
	}
	return db, nil
}

// Close is a no-op so *DB remains strictly immutable for concurrent Lookup
// readers after a Manager swap; GC reclaims the backing slice once the last
// reader releases its pointer.
func (d *DB) Close() error {
	return nil
}

// Meta reports metadata for the opened database. Build is left as zero
// time.Time{} when BuildEpoch == 0 so callers never confuse an unset epoch with
// 1970-01-01T00:00:00Z (#20435).
func (d *DB) Meta() Meta {
	var build time.Time
	if d.meta.BuildEpoch > 0 {
		build = time.Unix(int64(d.meta.BuildEpoch), 0).UTC()
	}
	return Meta{
		Path:        d.path,
		Type:        d.meta.DatabaseType,
		Kind:        d.kind,
		Build:       build,
		Nodes:       d.meta.NodeCount,
		IPVersion:   d.meta.IPVersion,
		Attribution: attributionFor(d.meta.DatabaseType),
		SHA256:      d.sha256Hex,
	}
}

// Metadata returns the raw parsed MMDB metadata.
func (d *DB) Metadata() Metadata {
	return d.meta
}

func inferDatabaseKind(path, dbType string) (Kind, bool, error) {
	lt := strings.ToLower(dbType)
	switch {
	case strings.Contains(lt, "ipinfo"):
		return KindBoth, true, nil
	case strings.Contains(lt, "asn"):
		return KindASN, false, nil
	case strings.Contains(lt, "country") || strings.Contains(lt, "city"):
		return KindCountry, false, nil
	default:
		return KindUnknown, false, fmt.Errorf("geoip database %s: unrecognised database_type %q "+
			"(expected a country or ASN database from DB-IP, MaxMind or IPinfo)", path, dbType)
	}
}

func attributionFor(dbType string) string {
	lt := strings.ToLower(dbType)
	switch {
	case strings.Contains(lt, "dbip"), strings.Contains(lt, "db-ip"):
		return "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
	case strings.Contains(lt, "ipinfo"):
		return "IP data by IPinfo (https://ipinfo.io), CC BY-SA 4.0"
	case strings.Contains(lt, "geolite"), strings.Contains(lt, "geoip"):
		return "This product includes GeoLite2 data created by MaxMind (https://www.maxmind.com)"
	default:
		return ""
	}
}

// readChild reads the left (right=false) or right (right=true) record of node n.
// Caller must ensure uint64(n) < uint64(d.meta.NodeCount).
func (d *DB) readChild(n uint32, right bool) uint32 {
	off := uint64(n) * d.nodeBytes
	b := d.buf[off : off+d.nodeBytes]
	switch d.meta.RecordSize {
	case 24:
		if right {
			return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5])
		}
		return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	case 28:
		if right {
			return uint32(b[3]&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
		}
		return uint32(b[3]&0xf0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	default: // 32
		if right {
			return binary.BigEndian.Uint32(b[4:8])
		}
		return binary.BigEndian.Uint32(b[0:4])
	}
}

// checkSearchTree walks the entire search tree once at Open time, counting
// visits and enforcing strict depth (32/128) and step bounds so cyclic or
// exponential-DAG hostile files are rejected immediately before any lookup or
// enumeration.
func (d *DB) checkSearchTree() error {
	nc := d.meta.NodeCount
	v6 := d.meta.IPVersion == 6
	maxDepth := 32
	if v6 {
		maxDepth = 128
		n := uint32(0)
		for i := 0; i < 96 && n < nc; i++ {
			n = d.readChild(n, false)
		}
		if n != 0 && n < nc {
			d.v4Root = n
			d.v4RootExists = true
		}
	}

	type visit struct {
		node  uint32
		depth uint8
		zero  bool // every bit so far (up to 96) was 0: above or inside ::/96 IPv4 subtree
	}
	stack := make([]visit, 1, 160)
	stack[0] = visit{node: 0, depth: 0, zero: true}
	visited := make([]bool, nc)
	stepCap := maxWalkSteps
	if capByNodes := int(nc)*2 + 16; capByNodes > 0 && capByNodes < stepCap {
		stepCap = capByNodes
	}
	steps := 0

	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for {
			steps++
			if steps > stepCap {
				return fmt.Errorf("geoip database %s: its %d-node search tree takes more than %d steps to walk: "+
					"refusing it as malformed or hostile", d.path, nc, stepCap)
			}
			if v.node >= nc {
				// Record or empty sentinel. Validate data record offset is not in the 16-byte separator.
				if v.node > nc {
					if v.node-nc < 16 {
						return fmt.Errorf("geoip database %s: record points into data separator: "+
							"refusing it as malformed or hostile", d.path)
					}
					dataOff := uint64(v.node - nc - 16)
					if d.dataStart+dataOff >= d.dataEnd {
						return fmt.Errorf("geoip database %s: data record offset %d out of bounds: "+
							"refusing it as malformed or hostile", d.path, dataOff)
					}
				}
				break
			}
			if d.v4RootExists && v.node == d.v4Root && !v.zero {
				break // skip IPv6 transition alias pointing to IPv4 subtree
			}
			if visited[v.node] {
				return fmt.Errorf("geoip database %s: search tree reuses internal node %d (cycle or DAG bomb): "+
					"refusing it as malformed or hostile", d.path, v.node)
			}
			visited[v.node] = true
			if int(v.depth) >= maxDepth {
				return fmt.Errorf("geoip database %s: search tree is deeper than an address is long (%d bits): "+
					"refusing it as malformed or hostile", d.path, maxDepth)
			}
			rightZero := v.zero && !(v6 && v.depth < 96)
			stack = append(stack, visit{
				node:  d.readChild(v.node, true),
				depth: v.depth + 1,
				zero:  rightZero,
			})
			v = visit{
				node:  d.readChild(v.node, false),
				depth: v.depth + 1,
				zero:  v.zero,
			}
		}
	}
	return nil
}

// lookupNode walks the search tree for ip, returning the data-section relative
// offset, the matched network prefix, and whether a record was found.
func (d *DB) lookupNode(ip netip.Addr) (dataOff uint64, pfx netip.Prefix, found bool) {
	if !ip.IsValid() || len(d.buf) == 0 {
		return 0, netip.Prefix{}, false
	}
	nc := d.meta.NodeCount
	if d.meta.IPVersion == 4 {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		if !ip.Is4() {
			return 0, netip.Prefix{}, false
		}
		a := ip.As4()
		node := uint32(0)
		var depth int
		for i := 0; i < 32; i++ {
			if node >= nc {
				break
			}
			bit := (a[i/8] >> (7 - uint(i%8))) & 1
			node = d.readChild(node, bit == 1)
			depth = i + 1
			if node >= nc {
				break
			}
		}
		if node <= nc || node-nc < 16 {
			return 0, netip.Prefix{}, false
		}
		off := uint64(node - nc - 16)
		if d.dataStart+off >= d.dataEnd {
			return 0, netip.Prefix{}, false
		}
		return off, netip.PrefixFrom(ip, depth).Masked(), true
	}

	// IPv6 database (holds both IPv4 under ::/96 and IPv6).
	if ip.Is4() {
		a := ip.As4()
		if !d.v4RootExists {
			// Walk from root down 96 zero bits (handles small trees where
			// a data node or empty node terminates before bit 96).
			var full [16]byte
			copy(full[12:16], a[:])
			node := uint32(0)
			depth := 0
			for i := 0; i < 128; i++ {
				if node >= nc {
					break
				}
				bit := (full[i/8] >> (7 - uint(i%8))) & 1
				node = d.readChild(node, bit == 1)
				depth = i + 1
				if node >= nc {
					break
				}
			}
			if node <= nc || node-nc < 16 {
				return 0, netip.Prefix{}, false
			}
			off := uint64(node - nc - 16)
			if d.dataStart+off >= d.dataEnd {
				return 0, netip.Prefix{}, false
			}
			bits := depth - 96
			if bits < 0 {
				bits = 0
			}
			return off, netip.PrefixFrom(ip, bits).Masked(), true
		}

		node := d.v4Root
		depth := 0
		for i := 0; i < 32; i++ {
			if node >= nc {
				break
			}
			bit := (a[i/8] >> (7 - uint(i%8))) & 1
			node = d.readChild(node, bit == 1)
			depth = i + 1
			if node >= nc {
				break
			}
		}
		if node <= nc || node-nc < 16 {
			return 0, netip.Prefix{}, false
		}
		off := uint64(node - nc - 16)
		if d.dataStart+off >= d.dataEnd {
			return 0, netip.Prefix{}, false
		}
		return off, netip.PrefixFrom(ip, depth).Masked(), true
	}

	// Pure IPv6 address in an IPv6 DB.
	a := ip.As16()
	node := uint32(0)
	depth := 0
	for i := 0; i < 128; i++ {
		if node >= nc {
			break
		}
		bit := (a[i/8] >> (7 - uint(i%8))) & 1
		node = d.readChild(node, bit == 1)
		depth = i + 1
		if node >= nc {
			break
		}
	}
	if node <= nc || node-nc < 16 {
		return 0, netip.Prefix{}, false
	}
	off := uint64(node - nc - 16)
	if d.dataStart+off >= d.dataEnd {
		return 0, netip.Prefix{}, false
	}
	p := unmapPrefix(netip.PrefixFrom(ip, depth).Masked())
	return off, p, true
}

// walkNetworks visits every data-bearing network in the search tree, skipping
// IPv6 transition aliases onto the IPv4 subtree and enforcing MaxNetworks and
// maxWalkSteps.
func (d *DB) walkNetworks(ctx context.Context, fn func(pfx netip.Prefix, dataOff uint64) error) error {
	if len(d.buf) == 0 {
		return errors.New("geoip database is closed")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	nc := d.meta.NodeCount
	v6 := d.meta.IPVersion == 6
	maxDepth := 32
	if v6 {
		maxDepth = 128
	}

	type frame struct {
		node  uint32
		depth uint8
		zero  bool
		ip    [16]byte
	}
	stack := make([]frame, 1, 160)
	stack[0] = frame{node: 0, depth: 0, zero: true}
	visited := make([]bool, nc)
	stepCap := maxWalkSteps
	if capByNodes := int(nc)*2 + 16; capByNodes > 0 && capByNodes < stepCap {
		stepCap = capByNodes
	}
	steps := 0
	networks := 0

	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for {
			steps++
			if ctx != nil && steps&0x3ff == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			if steps > stepCap {
				return fmt.Errorf("geoip database %s: search-tree walk exceeded %d steps", d.path, stepCap)
			}
			if f.node == nc {
				break // empty
			}
			if f.node > nc {
				networks++
				if networks > MaxNetworks {
					return fmt.Errorf("geoip database %s enumerates more than %d networks: "+
						"refusing it as malformed or hostile", d.path, MaxNetworks)
				}
				if f.node-nc < 16 {
					return fmt.Errorf("geoip database %s: corrupt record pointing into separator", d.path)
				}
				dataOff := uint64(f.node - nc - 16)
				if d.dataStart+dataOff >= d.dataEnd {
					return fmt.Errorf("geoip database %s: data offset %d out of bounds", d.path, dataOff)
				}
				var pfx netip.Prefix
				if !v6 {
					var b4 [4]byte
					copy(b4[:], f.ip[:4])
					pfx = netip.PrefixFrom(netip.AddrFrom4(b4), int(f.depth)).Masked()
				} else if f.zero && f.depth >= 96 {
					// Inside the ::/96 IPv4 subtree of an IPv6 MMDB.
					var b4 [4]byte
					copy(b4[:], f.ip[12:16])
					pfx = netip.PrefixFrom(netip.AddrFrom4(b4), int(f.depth)-96).Masked()
				} else {
					pfx = unmapPrefix(netip.PrefixFrom(netip.AddrFrom16(f.ip), int(f.depth)).Masked())
				}
				if err := fn(pfx, dataOff); err != nil {
					return err
				}
				break
			}
			if d.v4RootExists && f.node == d.v4Root && !f.zero {
				break // skip IPv6 transition alias
			}
			if visited[f.node] {
				return fmt.Errorf("geoip database %s: search tree reuses internal node %d", d.path, f.node)
			}
			visited[f.node] = true
			if int(f.depth) >= maxDepth {
				return fmt.Errorf("geoip database %s: depth exceeded %d", d.path, maxDepth)
			}

			// Right branch (bit = 1)
			rightIP := f.ip
			rightIP[f.depth/8] |= 1 << (7 - (f.depth % 8))
			rightZero := f.zero && !(v6 && f.depth < 96)
			stack = append(stack, frame{
				node:  d.readChild(f.node, true),
				depth: f.depth + 1,
				zero:  rightZero,
				ip:    rightIP,
			})

			// Left branch (bit = 0)
			f = frame{
				node:  d.readChild(f.node, false),
				depth: f.depth + 1,
				zero:  f.zero,
				ip:    f.ip,
			}
		}
	}
	return nil
}

// EachCountry calls fn for every network in the database that has a valid
// country code. Shared data-section offsets are decoded at most once.
func (d *DB) EachCountry(fn func(netip.Prefix, CountryCode)) error {
	return d.EachCountryContext(context.Background(), fn)
}

// EachCountryContext is like EachCountry but aborts promptly if ctx is canceled
// or expires while walking large or hostile databases (#20048).
func (d *DB) EachCountryContext(ctx context.Context, fn func(netip.Prefix, CountryCode)) error {
	if d.kind == KindASN {
		return fmt.Errorf("geoip database %s is an ASN database and carries no countries", d.path)
	}
	dataSlice := d.buf[d.dataStart:d.dataEnd]
	cache := make(map[uint64]CountryCode)
	return d.walkNetworks(ctx, func(pfx netip.Prefix, dataOff uint64) error {
		cc, cached := cache[dataOff]
		if !cached {
			iso, err := d.decodeCountryAt(dataSlice, dataOff)
			if err != nil {
				return fmt.Errorf("geoip database %s: %w", d.path, err)
			}
			if iso != "" {
				if parsed, ok := ParseCountry(iso); ok {
					cc = parsed
				}
			}
			cache[dataOff] = cc
		}
		if cc == CountryUnknown {
			return nil
		}
		fn(pfx, cc)
		return nil
	})
}

// EachASN calls fn for every network in the database that has a non-zero ASN.
// Shared data-section offsets are decoded at most once.
func (d *DB) EachASN(fn func(netip.Prefix, uint32)) error {
	return d.EachASNContext(context.Background(), fn)
}

// EachASNContext is like EachASN but aborts promptly if ctx is canceled or
// expires while walking large or hostile databases (#20048).
func (d *DB) EachASNContext(ctx context.Context, fn func(netip.Prefix, uint32)) error {
	if d.kind == KindCountry {
		return fmt.Errorf("geoip database %s is a country database and carries no AS numbers", d.path)
	}
	dataSlice := d.buf[d.dataStart:d.dataEnd]
	cache := make(map[uint64]uint32)
	return d.walkNetworks(ctx, func(pfx netip.Prefix, dataOff uint64) error {
		asn, cached := cache[dataOff]
		if !cached {
			parsed, _, err := d.decodeASNAt(dataSlice, dataOff)
			if err != nil {
				return fmt.Errorf("geoip database %s: %w", d.path, err)
			}
			asn = parsed
			cache[dataOff] = asn
		}
		if asn == 0 {
			return nil
		}
		fn(pfx, asn)
		return nil
	})
}

// LookupCountry resolves a single IP address directly from the MMDB file.
// Intended for CLI diagnostics and testing, never the packet fast path.
func (d *DB) LookupCountry(ip netip.Addr) (CountryCode, netip.Prefix) {
	if d == nil || d.kind == KindASN || len(d.buf) == 0 {
		return CountryUnknown, netip.Prefix{}
	}
	off, pfx, ok := d.lookupNode(ip)
	if !ok {
		return CountryUnknown, netip.Prefix{}
	}
	dataSlice := d.buf[d.dataStart:d.dataEnd]
	iso, err := d.decodeCountryAt(dataSlice, off)
	if err != nil || iso == "" {
		return CountryUnknown, pfx
	}
	cc, _ := ParseCountry(iso)
	return cc, pfx
}

// LookupASN resolves a single IP address to its ASN and optional org name
// directly from the MMDB file. Intended for CLI diagnostics and testing.
func (d *DB) LookupASN(ip netip.Addr) (uint32, string, netip.Prefix) {
	if d == nil || d.kind == KindCountry || len(d.buf) == 0 {
		return 0, "", netip.Prefix{}
	}
	off, pfx, ok := d.lookupNode(ip)
	if !ok {
		return 0, "", netip.Prefix{}
	}
	dataSlice := d.buf[d.dataStart:d.dataEnd]
	asn, org, err := d.decodeASNAt(dataSlice, off)
	if err != nil {
		return 0, "", pfx
	}
	return asn, org, pfx
}

// unmapPrefix turns an IPv4-in-IPv6 prefix (::ffff:a.b.c.0/120) back into a
// plain IPv4 prefix.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	a := p.Addr()
	if a.Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		return netip.PrefixFrom(a.Unmap(), bits)
	}
	return p
}

// ---- Hardened MMDB Binary Data-Section Decoder ------------------------------

type mmdbDecoder struct {
	data      []byte
	stepsLeft int
	nodesLeft int
	bytesLeft int
	maxBytes  int
}

func newRecordDecoder(data []byte) mmdbDecoder {
	return mmdbDecoder{
		data:      data,
		stepsLeft: maxDecodeSteps,
		nodesLeft: maxMetadataNodes,
		bytesLeft: maxRecordBytes,
		maxBytes:  maxRecordBytes,
	}
}

func newMetadataDecoder(data []byte) mmdbDecoder {
	return mmdbDecoder{
		data:      data,
		stepsLeft: maxDecodeSteps,
		nodesLeft: maxMetadataNodes,
		bytesLeft: maxMetadataBytes,
		maxBytes:  maxMetadataBytes,
	}
}

func (dec *mmdbDecoder) consumeStep() error {
	if dec.stepsLeft <= 0 {
		return fmt.Errorf("mmdb decode step budget (%d) exceeded", maxDecodeSteps)
	}
	dec.stepsLeft--
	return nil
}

func (dec *mmdbDecoder) consumeNode() error {
	if dec.nodesLeft <= 0 {
		return fmt.Errorf("mmdb decoded node budget (%d) exceeded", maxMetadataNodes)
	}
	dec.nodesLeft--
	return nil
}

func (dec *mmdbDecoder) consumeBytes(n uint64) error {
	if n > uint64(dec.bytesLeft) {
		return fmt.Errorf("mmdb decoded payload budget (%d bytes) exceeded", dec.maxBytes)
	}
	dec.bytesLeft -= int(n)
	return nil
}

// decodeCountryAt extracts the ISO 3166-1 alpha-2 country code from the map
// record at off without allocating or decoding unrelated fields (e.g. localized
// country names).
func (d *DB) decodeCountryAt(data []byte, off uint64) (string, error) {
	dec := newRecordDecoder(data)
	if d.ipinfo {
		v, found, err := dec.lookupMapPath(off, "country_code")
		if err != nil || !found {
			return "", err
		}
		if s, ok := v.(string); ok {
			return s, nil
		}
		return "", nil
	}
	v, found, err := dec.lookupMapPath(off, "country", "iso_code")
	if err != nil {
		return "", err
	}
	if found {
		if s, ok := v.(string); ok && s != "" {
			return s, nil
		}
	}
	// Fallback to registered_country.iso_code when country is absent (MaxMind GeoLite2).
	v, found, err = dec.lookupMapPath(off, "registered_country", "iso_code")
	if err != nil || !found {
		return "", err
	}
	if s, ok := v.(string); ok {
		return s, nil
	}
	return "", nil
}

// decodeASNAt extracts the ASN (and optional AS organization name) from the
// map record at off.
func (d *DB) decodeASNAt(data []byte, off uint64) (uint32, string, error) {
	dec := newRecordDecoder(data)
	if d.ipinfo {
		v, found, err := dec.lookupMapPath(off, "asn")
		if err != nil || !found {
			return 0, "", err
		}
		var asn uint32
		switch tv := v.(type) {
		case string:
			n, perr := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(tv, "AS"), "as"), 10, 32)
			if perr == nil {
				asn = uint32(n)
			}
		case uint64:
			if tv <= math.MaxUint32 {
				asn = uint32(tv)
			}
		}
		var org string
		if ov, ofound, oerr := dec.lookupMapPath(off, "as_name"); oerr == nil && ofound {
			if s, ok := ov.(string); ok {
				org = s
			}
		}
		return asn, org, nil
	}

	v, found, err := dec.lookupMapPath(off, "autonomous_system_number")
	if err != nil || !found {
		return 0, "", err
	}
	var asn uint32
	if u, ok := v.(uint64); ok && u <= math.MaxUint32 {
		asn = uint32(u)
	}
	var org string
	if ov, ofound, oerr := dec.lookupMapPath(off, "autonomous_system_organization"); oerr == nil && ofound {
		if s, ok := ov.(string); ok {
			org = s
		}
	}
	return asn, org, nil
}

// lookupMapPath navigates a sequence of string map keys starting at off,
// skipping non-matching values without allocating them.
func (dec *mmdbDecoder) lookupMapPath(off uint64, keys ...string) (any, bool, error) {
	cur := off
	for i, wantKey := range keys {
		resolved, err := dec.resolvePointer(cur, 0)
		if err != nil {
			return nil, false, err
		}
		typ, size, nextOff, err := dec.readHeader(resolved)
		if err != nil {
			return nil, false, err
		}
		if typ != mmdbTypeMap {
			return nil, false, nil
		}
		if size > maxCollectionItems {
			return nil, false, fmt.Errorf("mmdb map size %d exceeds limit %d", size, maxCollectionItems)
		}
		pos := nextOff
		foundKey := false
		var valOff uint64
		for pair := uint64(0); pair < size; pair++ {
			matched, afterKey, err := dec.matchMapKey(pos, wantKey)
			if err != nil {
				return nil, false, err
			}
			if matched {
				foundKey = true
				valOff = afterKey
				break
			}
			afterVal, err := dec.skipValue(afterKey, 0)
			if err != nil {
				return nil, false, err
			}
			pos = afterVal
		}
		if !foundKey {
			return nil, false, nil
		}
		if i == len(keys)-1 {
			val, _, err := dec.decodeScalar(valOff, 0)
			if err != nil {
				return nil, false, err
			}
			return val, true, nil
		}
		cur = valOff
	}
	return nil, false, nil
}

// resolvePointer follows pointer indirections at off, returning the final
// non-pointer offset. Enforces hop limit and cycle detection.
func (dec *mmdbDecoder) resolvePointer(off uint64, hops int) (uint64, error) {
	var visited [maxPointerHops]uint64
	visitedCount := 0
	cur := off
	for {
		if cur >= uint64(len(dec.data)) {
			return 0, fmt.Errorf("mmdb offset %d out of bounds (len %d)", cur, len(dec.data))
		}
		ctrl := dec.data[cur]
		typ := ctrl >> 5
		if typ != mmdbTypePointer {
			return cur, nil
		}
		if hops+visitedCount >= maxPointerHops {
			return 0, fmt.Errorf("mmdb pointer chain exceeds %d hops (possible loop)", maxPointerHops)
		}
		for i := 0; i < visitedCount; i++ {
			if visited[i] == cur {
				return 0, fmt.Errorf("mmdb pointer cycle detected at offset %d", cur)
			}
		}
		visited[visitedCount] = cur
		visitedCount++

		target, _, err := dec.readPointer(cur)
		if err != nil {
			return 0, err
		}
		cur = target
	}
}

// readPointer parses a pointer field at off, returning (targetOffset, nextOffsetAfterPointer, err).
func (dec *mmdbDecoder) readPointer(off uint64) (uint64, uint64, error) {
	if off >= uint64(len(dec.data)) {
		return 0, 0, fmt.Errorf("mmdb pointer offset %d out of bounds", off)
	}
	ctrl := dec.data[off]
	ptrSize := (ctrl >> 3) & 0x03
	valBits := uint64(ctrl & 0x07)
	need := uint64(ptrSize + 1)
	if off+1+need > uint64(len(dec.data)) {
		return 0, 0, fmt.Errorf("mmdb truncated pointer at offset %d", off)
	}
	b := dec.data[off+1 : off+1+need]
	var target uint64
	switch ptrSize {
	case 0:
		target = (valBits << 8) | uint64(b[0])
	case 1:
		target = ((valBits << 16) | (uint64(b[0]) << 8) | uint64(b[1])) + 2048
	case 2:
		target = ((valBits << 24) | (uint64(b[0]) << 16) | (uint64(b[1]) << 8) | uint64(b[2])) + 526336
	case 3:
		target = (uint64(b[0]) << 24) | (uint64(b[1]) << 16) | (uint64(b[2]) << 8) | uint64(b[3])
	}
	if target >= uint64(len(dec.data)) {
		return 0, 0, fmt.Errorf("mmdb pointer target %d out of bounds (len %d)", target, len(dec.data))
	}
	return target, off + 1 + need, nil
}

// readHeader parses a non-pointer field's control byte, optional extended type
// byte, and variable-length size bytes.
func (dec *mmdbDecoder) readHeader(off uint64) (typ byte, size uint64, payloadOff uint64, err error) {
	if off >= uint64(len(dec.data)) {
		return 0, 0, 0, fmt.Errorf("mmdb header offset %d out of bounds", off)
	}
	ctrl := dec.data[off]
	pos := off + 1
	typ = ctrl >> 5
	if typ == mmdbTypeExtended {
		if pos >= uint64(len(dec.data)) {
			return 0, 0, 0, fmt.Errorf("mmdb truncated extended type at offset %d", off)
		}
		ext := dec.data[pos]
		if ext == 0 || ext > 8 {
			return 0, 0, 0, fmt.Errorf("mmdb invalid extended type %d at offset %d", ext, off)
		}
		typ = 7 + ext
		pos++
	}

	rawSize := ctrl & 0x1f
	switch rawSize {
	case 29:
		if pos+1 > uint64(len(dec.data)) {
			return 0, 0, 0, fmt.Errorf("mmdb truncated 1-byte size at offset %d", off)
		}
		size = 29 + uint64(dec.data[pos])
		pos++
	case 30:
		if pos+2 > uint64(len(dec.data)) {
			return 0, 0, 0, fmt.Errorf("mmdb truncated 2-byte size at offset %d", off)
		}
		size = 285 + (uint64(dec.data[pos])<<8 | uint64(dec.data[pos+1]))
		pos += 2
	case 31:
		if pos+3 > uint64(len(dec.data)) {
			return 0, 0, 0, fmt.Errorf("mmdb truncated 3-byte size at offset %d", off)
		}
		size = 65821 + (uint64(dec.data[pos])<<16 | uint64(dec.data[pos+1])<<8 | uint64(dec.data[pos+2]))
		pos += 3
	default:
		size = uint64(rawSize)
	}
	return typ, size, pos, nil
}

// decodeString decodes a UTF-8 string (following a pointer if present) and
// returns the string plus the offset immediately after the field at off.
func (dec *mmdbDecoder) decodeString(off uint64, hops int) (string, uint64, error) {
	if off >= uint64(len(dec.data)) {
		return "", 0, fmt.Errorf("mmdb string offset %d out of bounds", off)
	}
	if dec.data[off]>>5 == mmdbTypePointer {
		target, afterPtr, err := dec.readPointer(off)
		if err != nil {
			return "", 0, err
		}
		resolved, err := dec.resolvePointer(target, hops+1)
		if err != nil {
			return "", 0, err
		}
		s, _, err := dec.decodeStringDirect(resolved)
		return s, afterPtr, err
	}
	return dec.decodeStringDirect(off)
}

// matchMapKey compares a map key string at off against wantKey in place
// without allocating, while enforcing maxMapKeyBytes and the decoder's step
// and byte budgets (#20048).
func (dec *mmdbDecoder) matchMapKey(off uint64, wantKey string) (bool, uint64, error) {
	if err := dec.consumeStep(); err != nil {
		return false, 0, err
	}
	if off >= uint64(len(dec.data)) {
		return false, 0, fmt.Errorf("mmdb string offset %d out of bounds", off)
	}
	strOff := off
	var after uint64
	isPtr := dec.data[off]>>5 == mmdbTypePointer
	if isPtr {
		target, afterPtr, err := dec.readPointer(off)
		if err != nil {
			return false, 0, err
		}
		resolved, err := dec.resolvePointer(target, 1)
		if err != nil {
			return false, 0, err
		}
		strOff = resolved
		after = afterPtr
	}
	typ, size, pos, err := dec.readHeader(strOff)
	if err != nil {
		return false, 0, err
	}
	if typ != mmdbTypeString {
		return false, 0, fmt.Errorf("mmdb expected string (type 2), got type %d at offset %d", typ, strOff)
	}
	if size > maxMapKeyBytes {
		return false, 0, fmt.Errorf("mmdb map key length %d exceeds limit %d at offset %d", size, maxMapKeyBytes, strOff)
	}
	if size > uint64(len(dec.data))-pos {
		return false, 0, fmt.Errorf("mmdb string length %d exceeds remaining bytes at offset %d", size, strOff)
	}
	if err := dec.consumeBytes(size); err != nil {
		return false, 0, err
	}
	if !isPtr {
		after = pos + size
	}
	return len(wantKey) == int(size) && string(dec.data[pos:pos+size]) == wantKey, after, nil
}

func (dec *mmdbDecoder) decodeStringDirect(off uint64) (string, uint64, error) {
	typ, size, pos, err := dec.readHeader(off)
	if err != nil {
		return "", 0, err
	}
	if typ != mmdbTypeString {
		return "", 0, fmt.Errorf("mmdb expected string (type 2), got type %d at offset %d", typ, off)
	}
	if size > uint64(len(dec.data))-pos {
		return "", 0, fmt.Errorf("mmdb string length %d exceeds remaining bytes at offset %d", size, off)
	}
	if err := dec.consumeBytes(size); err != nil {
		return "", 0, err
	}
	return string(dec.data[pos : pos+size]), pos + size, nil
}

// decodeScalar decodes a scalar value (string, uint16/32/64, int32, bool, etc.)
// following pointers if necessary.
func (dec *mmdbDecoder) decodeScalar(off uint64, hops int) (any, uint64, error) {
	if off >= uint64(len(dec.data)) {
		return nil, 0, fmt.Errorf("mmdb value offset %d out of bounds", off)
	}
	if dec.data[off]>>5 == mmdbTypePointer {
		target, afterPtr, err := dec.readPointer(off)
		if err != nil {
			return nil, 0, err
		}
		resolved, err := dec.resolvePointer(target, hops+1)
		if err != nil {
			return nil, 0, err
		}
		v, _, err := dec.decodeScalarDirect(resolved)
		return v, afterPtr, err
	}
	return dec.decodeScalarDirect(off)
}

func (dec *mmdbDecoder) decodeScalarDirect(off uint64) (any, uint64, error) {
	typ, size, pos, err := dec.readHeader(off)
	if err != nil {
		return nil, 0, err
	}
	switch typ {
	case mmdbTypeString:
		if size > uint64(len(dec.data))-pos {
			return nil, 0, fmt.Errorf("mmdb string out of bounds at offset %d", off)
		}
		if err := dec.consumeBytes(size); err != nil {
			return nil, 0, err
		}
		return string(dec.data[pos : pos+size]), pos + size, nil
	case mmdbTypeUint16, mmdbTypeUint32, mmdbTypeUint64:
		maxBytes := uint64(8)
		if typ == mmdbTypeUint16 {
			maxBytes = 2
		} else if typ == mmdbTypeUint32 {
			maxBytes = 4
		}
		if size > maxBytes || size > uint64(len(dec.data))-pos {
			return nil, 0, fmt.Errorf("mmdb uint size %d invalid at offset %d", size, off)
		}
		var v uint64
		for i := uint64(0); i < size; i++ {
			v = (v << 8) | uint64(dec.data[pos+i])
		}
		return v, pos + size, nil
	case mmdbTypeInt32:
		if size > 4 || size > uint64(len(dec.data))-pos {
			return nil, 0, fmt.Errorf("mmdb int32 size %d invalid at offset %d", size, off)
		}
		var v uint32
		for i := uint64(0); i < size; i++ {
			v = (v << 8) | uint32(dec.data[pos+i])
		}
		return int32(v), pos + size, nil
	case mmdbTypeBool:
		return size != 0, pos, nil
	case mmdbTypeDouble:
		if size != 8 || pos+8 > uint64(len(dec.data)) {
			return nil, 0, fmt.Errorf("mmdb double invalid at offset %d", off)
		}
		return math.Float64frombits(binary.BigEndian.Uint64(dec.data[pos : pos+8])), pos + 8, nil
	case mmdbTypeFloat:
		if size != 4 || pos+4 > uint64(len(dec.data)) {
			return nil, 0, fmt.Errorf("mmdb float invalid at offset %d", off)
		}
		return math.Float32frombits(binary.BigEndian.Uint32(dec.data[pos : pos+4])), pos + 4, nil
	case mmdbTypeBytes, mmdbTypeUint128:
		if size > uint64(len(dec.data))-pos {
			return nil, 0, fmt.Errorf("mmdb bytes out of bounds at offset %d", off)
		}
		if err := dec.consumeBytes(size); err != nil {
			return nil, 0, err
		}
		out := make([]byte, size)
		copy(out, dec.data[pos:pos+size])
		return out, pos + size, nil
	default:
		next, err := dec.skipValue(off, 0)
		return nil, next, err
	}
}

// skipValue advances past a single MMDB value (including nested maps/arrays)
// while enforcing nesting depth and collection size limits.
func (dec *mmdbDecoder) skipValue(off uint64, depth int) (uint64, error) {
	if err := dec.consumeStep(); err != nil {
		return 0, err
	}
	if depth > maxNestingDepth {
		return 0, fmt.Errorf("mmdb value nesting exceeds max depth %d", maxNestingDepth)
	}
	if off >= uint64(len(dec.data)) {
		return 0, fmt.Errorf("mmdb skip offset %d out of bounds", off)
	}
	if dec.data[off]>>5 == mmdbTypePointer {
		_, afterPtr, err := dec.readPointer(off)
		return afterPtr, err
	}
	typ, size, pos, err := dec.readHeader(off)
	if err != nil {
		return 0, err
	}
	switch typ {
	case mmdbTypeMap:
		if size > maxCollectionItems {
			return 0, fmt.Errorf("mmdb map size %d exceeds limit %d", size, maxCollectionItems)
		}
		cur := pos
		for i := uint64(0); i < size; i++ {
			var err error
			cur, err = dec.skipValue(cur, depth+1) // key
			if err != nil {
				return 0, err
			}
			cur, err = dec.skipValue(cur, depth+1) // value
			if err != nil {
				return 0, err
			}
		}
		return cur, nil
	case mmdbTypeArray:
		if size > maxCollectionItems {
			return 0, fmt.Errorf("mmdb array size %d exceeds limit %d", size, maxCollectionItems)
		}
		cur := pos
		for i := uint64(0); i < size; i++ {
			var err error
			cur, err = dec.skipValue(cur, depth+1)
			if err != nil {
				return 0, err
			}
		}
		return cur, nil
	case mmdbTypeBool, mmdbTypeEndMarker, mmdbTypeContainer:
		return pos, nil
	case mmdbTypeDouble:
		if size != 8 || pos+8 > uint64(len(dec.data)) {
			return 0, fmt.Errorf("mmdb truncated double at offset %d", off)
		}
		return pos + 8, nil
	case mmdbTypeFloat:
		if size != 4 || pos+4 > uint64(len(dec.data)) {
			return 0, fmt.Errorf("mmdb truncated float at offset %d", off)
		}
		return pos + 4, nil
	case mmdbTypeString, mmdbTypeBytes, mmdbTypeUint16, mmdbTypeUint32, mmdbTypeInt32, mmdbTypeUint64, mmdbTypeUint128:
		if size > uint64(len(dec.data))-pos {
			return 0, fmt.Errorf("mmdb field length %d out of bounds at offset %d", size, off)
		}
		return pos + size, nil
	default:
		return 0, fmt.Errorf("mmdb unknown data type %d at offset %d", typ, off)
	}
}

// decodeFull recursively decodes a value (used only for the small metadata map)
// under strict node, byte, depth, and pointer-hop budgets to defeat DAG bombs.
func (dec *mmdbDecoder) decodeFull(off uint64, depth int, hops int) (any, uint64, error) {
	if err := dec.consumeNode(); err != nil {
		return nil, 0, err
	}
	if depth > maxNestingDepth {
		return nil, 0, fmt.Errorf("mmdb metadata nesting exceeds %d", maxNestingDepth)
	}
	if off >= uint64(len(dec.data)) {
		return nil, 0, fmt.Errorf("mmdb metadata offset %d out of bounds", off)
	}
	if dec.data[off]>>5 == mmdbTypePointer {
		target, afterPtr, err := dec.readPointer(off)
		if err != nil {
			return nil, 0, err
		}
		resolved, err := dec.resolvePointer(target, hops+1)
		if err != nil {
			return nil, 0, err
		}
		v, _, err := dec.decodeFull(resolved, depth+1, hops+1)
		return v, afterPtr, err
	}
	typ, size, pos, err := dec.readHeader(off)
	if err != nil {
		return nil, 0, err
	}
	switch typ {
	case mmdbTypeMap:
		if size > maxCollectionItems || size > uint64(len(dec.data)-int(pos))/2+1 || size > uint64(dec.nodesLeft) {
			return nil, 0, fmt.Errorf("mmdb metadata map size %d invalid", size)
		}
		m := make(map[string]any, size)
		cur := pos
		for i := uint64(0); i < size; i++ {
			k, next, err := dec.decodeString(cur, hops)
			if err != nil {
				return nil, 0, err
			}
			v, next, err := dec.decodeFull(next, depth+1, hops)
			if err != nil {
				return nil, 0, err
			}
			m[k] = v
			cur = next
		}
		return m, cur, nil
	case mmdbTypeArray:
		if size > maxCollectionItems || size > uint64(len(dec.data)-int(pos))+1 || size > uint64(dec.nodesLeft) {
			return nil, 0, fmt.Errorf("mmdb metadata array size %d invalid", size)
		}
		arr := make([]any, 0, size)
		cur := pos
		for i := uint64(0); i < size; i++ {
			v, next, err := dec.decodeFull(cur, depth+1, hops)
			if err != nil {
				return nil, 0, err
			}
			arr = append(arr, v)
			cur = next
		}
		return arr, cur, nil
	default:
		v, next, err := dec.decodeScalarDirect(off)
		if err != nil {
			return nil, 0, err
		}
		return v, next, nil
	}
}

func parseMetadata(metaBytes []byte) (Metadata, error) {
	dec := newMetadataDecoder(metaBytes)
	raw, _, err := dec.decodeFull(0, 0, 0)
	if err != nil {
		return Metadata{}, err
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return Metadata{}, errors.New("metadata root is not a map")
	}
	var md Metadata
	if v, ok := m["binary_format_major_version"].(uint64); ok {
		md.BinaryFormatMajorVersion = uint(v)
	}
	if v, ok := m["binary_format_minor_version"].(uint64); ok {
		md.BinaryFormatMinorVersion = uint(v)
	}
	if v, ok := m["build_epoch"].(uint64); ok {
		md.BuildEpoch = v
	}
	if v, ok := m["database_type"].(string); ok {
		md.DatabaseType = v
	}
	if v, ok := m["ip_version"].(uint64); ok {
		md.IPVersion = uint(v)
	}
	if v, ok := m["node_count"].(uint64); ok && v <= math.MaxUint32 {
		md.NodeCount = uint32(v)
	}
	if v, ok := m["record_size"].(uint64); ok {
		md.RecordSize = uint(v)
	}
	if v, ok := m["languages"].([]any); ok {
		for _, item := range v {
			if s, ok := item.(string); ok {
				md.Languages = append(md.Languages, s)
			}
		}
	}
	if v, ok := m["description"].(map[string]any); ok {
		md.Description = make(map[string]string, len(v))
		for k, val := range v {
			if s, ok := val.(string); ok {
				md.Description[k] = s
			}
		}
	}
	return md, nil
}
