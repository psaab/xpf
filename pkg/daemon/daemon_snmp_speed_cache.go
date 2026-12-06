package daemon

import (
	"errors"
	"sync"
	"time"

	"github.com/mdlayher/genetlink"
	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// snmpLinkSpeedCacheTTL bounds how long ethtool LINKMODES_GET results are
// reused across SNMP ifTable/ifXTable polls before re-querying the kernel
// (#19512). Live link state transitions (monitorLinkState / resyncLinkState /
// recordSNMPRethRGTransition) invalidate affected entries immediately, so this
// TTL is only a safety upper bound for silent speed changes without carrier
// transitions (e.g. LAG/bond slave changes).
const snmpLinkSpeedCacheTTL = 5 * time.Second

// errEthtoolSpeedOmitted is returned when an ETHTOOL_MSG_LINKMODES_GET_REPLY
// message omits ETHTOOL_A_LINKMODES_SPEED. It is treated as a normal per-link
// "speed unavailable" response rather than a genetlink socket transport error.
var errEthtoolSpeedOmitted = errors.New("ethtool link-modes reply omitted link speed")

// snmpLinkSpeedReader is an optional package-level test seam for reading
// physical link rates in Mbps. When nil (production), Daemon's per-agent
// snmpLinkSpeedCache queries the kernel through its persistent genetlink
// ethtool client (and standalone buildSNMPIfData falls back to
// readSNMPLinkSpeeds). Tests inject a mock reader to drive speed formatting,
// cache hits/misses, and link-transition invalidation without touching kernel
// genetlink.
var snmpLinkSpeedReader func([]netlink.Link) map[int]uint32

// ethtoolConn abstracts a single generic-netlink ethtool connection for
// connection-reuse and redial unit tests.
type ethtoolConn interface {
	QuerySpeed(ifIndex int) (uint32, error)
	Close() error
}

type genetlinkEthtoolConn struct {
	conn     *genetlink.Conn
	familyID uint16
}

func dialGenetlinkEthtoolConn() (ethtoolConn, error) {
	conn, err := genetlink.Dial(nil)
	if err != nil {
		return nil, err
	}
	family, err := conn.GetFamily("ethtool")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &genetlinkEthtoolConn{conn: conn, familyID: family.ID}, nil
}

func (c *genetlinkEthtoolConn) QuerySpeed(ifIndex int) (uint32, error) {
	return readEthtoolLinkSpeed(c.conn, c.familyID, ifIndex)
}

func (c *genetlinkEthtoolConn) Close() error {
	return c.conn.Close()
}

// isEthtoolPerLinkError reports whether err is a normal per-interface kernel
// response (any NLMSG_ERROR carrying a raw unix.Errno, or an omitted speed
// attribute) rather than a broken genetlink socket that needs redial.
//
// mdlayher/netlink sets OpError.Err to a raw unix.Errno (not *os.SyscallError)
// when the kernel answered with an NLMSG_ERROR message. Any such reply proves
// the genetlink socket is healthy — even driver-specific errors like EIO,
// EBUSY, ENETDOWN, ETIMEDOUT, EAGAIN, or ENODATA — so the client must NOT
// close/redial the socket or abort remaining links (#19512).
func isEthtoolPerLinkError(err error) bool {
	if errors.Is(err, errEthtoolSpeedOmitted) {
		return true
	}
	var opErr *nl.OpError
	if errors.As(err, &opErr) {
		_, ok := opErr.Err.(unix.Errno)
		return ok
	}
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENODEV) ||
		errors.Is(err, unix.ENOENT) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

// snmpLinkSpeedSkippable reports whether link is a known virtual, tunnel, or
// loopback device that cannot report a physical ethtool link rate (#19512).
// Skipping these avoids pointless RTNL-acquiring ETHTOOL_MSG_LINKMODES_GET
// syscalls on VRFs, XFRM/GRE/WireGuard tunnels, veths, bridges, and loopback.
func snmpLinkSpeedSkippable(link netlink.Link) bool {
	if link == nil {
		return true
	}
	attrs := link.Attrs()
	if attrs == nil || attrs.Name == "lo" || attrs.Index <= 0 {
		return true
	}
	switch link.Type() {
	case "vrf", "xfrm",
		"gre", "gretap", "ip6gre", "ip6gretap",
		"ipip", "ip6tnl", "sit", "vti", "vti6",
		"wireguard", "geneve", "vxlan", "bareudp",
		"erspan", "ip6erspan", "fou", "gue",
		"dummy", "bridge", "veth", "ifb", "nlmon",
		"can", "vcan", "vxcan", "netkit":
		return true
	}
	return false
}

// snmpLinkInheritsParentSpeed reports whether link is a stacked L2 sub-device
// (VLAN, macvlan, ipvlan) whose ethtool link speed in Linux simply forwards to
// its lower/parent device (ParentIndex). Resolving these from the parent's
// cached speed eliminates O(VLANs) redundant NIC firmware queries while keeping
// RFC 2863 ifSpeed/ifHighSpeed accurate on every sub-interface (#19512).
func snmpLinkInheritsParentSpeed(link netlink.Link) bool {
	if link == nil {
		return false
	}
	switch link.Type() {
	case "vlan", "macvlan", "macvtap", "ipvlan", "ipvtap":
		return true
	}
	return false
}

type inheritedSpeedLink struct {
	idx     int
	rootIdx int
}

// classifySNMPLinksForSpeed partitions links into eligible links that require
// ethtool lookup vs stacked links (e.g. VLANs) that inherit their speed from a
// local parent link in the same LinkList snapshot.
func classifySNMPLinksForSpeed(links []netlink.Link) (byIndex map[int]netlink.Link, queryable []netlink.Link, inherited []inheritedSpeedLink) {
	byIndex = make(map[int]netlink.Link, len(links))
	for _, link := range links {
		if link == nil {
			continue
		}
		attrs := link.Attrs()
		if attrs == nil || attrs.Index <= 0 {
			continue
		}
		byIndex[attrs.Index] = link
	}
	for _, link := range links {
		if snmpLinkSpeedSkippable(link) {
			continue
		}
		attrs := link.Attrs()
		if snmpLinkInheritsParentSpeed(link) {
			rootIdx, resolved, cycled := resolveSpeedParentIndex(attrs.Index, attrs.ParentIndex, byIndex)
			if cycled {
				continue
			}
			if resolved {
				if parent := byIndex[rootIdx]; !snmpLinkSpeedSkippable(parent) {
					inherited = append(inherited, inheritedSpeedLink{idx: attrs.Index, rootIdx: rootIdx})
				}
				continue
			}
			// ParentIndex missing from this netns (e.g. cross-netns VLAN):
			// fall through to query ethtool directly if ParentIndex > 0.
			if attrs.ParentIndex <= 0 {
				continue
			}
		}
		queryable = append(queryable, link)
	}
	return byIndex, queryable, inherited
}

// resolveSpeedParentIndex follows ParentIndex chains (e.g. QinQ VLAN-on-VLAN)
// up to a non-inherited ancestor present in byIndex.
func resolveSpeedParentIndex(selfIdx, parentIdx int, byIndex map[int]netlink.Link) (rootIdx int, resolved, cycled bool) {
	if parentIdx <= 0 {
		return 0, false, false
	}
	const maxDepth = 8
	cur := parentIdx
	for depth := 0; depth < maxDepth; depth++ {
		if cur == selfIdx {
			return 0, false, true
		}
		parent, ok := byIndex[cur]
		if !ok || parent == nil || parent.Attrs() == nil {
			return 0, false, false
		}
		if !snmpLinkInheritsParentSpeed(parent) {
			return cur, true, false
		}
		next := parent.Attrs().ParentIndex
		if next <= 0 || next == cur {
			return 0, false, next == cur
		}
		cur = next
	}
	return 0, false, true
}

// ethtoolSpeedClient maintains a single reusable generic-netlink connection and
// cached "ethtool" family ID, serializing queries and transparently redialing
// once on transport errors (#19512).
type ethtoolSpeedClient struct {
	mu     sync.Mutex
	dial   func() (ethtoolConn, error)
	conn   ethtoolConn
	closed bool
}

func newEthtoolSpeedClient(dial func() (ethtoolConn, error)) *ethtoolSpeedClient {
	if dial == nil {
		dial = dialGenetlinkEthtoolConn
	}
	return &ethtoolSpeedClient{dial: dial}
}

func (c *ethtoolSpeedClient) ensureConnLocked() (ethtoolConn, error) {
	if c.conn != nil {
		return c.conn, nil
	}
	conn, err := c.dial()
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

func (c *ethtoolSpeedClient) resetLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func (c *ethtoolSpeedClient) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.resetLocked()
	c.mu.Unlock()
}

// readQueryables queries ethtool LINKMODES_GET for an already-filtered slice of
// eligible links. queried records every ifIndex for which the kernel answered
// (either a speed or a normal per-link error like EOPNOTSUPP/ENODEV); links
// skipped due to a dial/transport failure are omitted from queried so callers
// do not cache bogus zeros.
func (c *ethtoolSpeedClient) readQueryables(links []netlink.Link) (speeds map[int]uint32, queried map[int]bool) {
	if len(links) == 0 {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil
	}
	conn, err := c.ensureConnLocked()
	if err != nil {
		return nil, nil
	}
	speeds = make(map[int]uint32, len(links))
	queried = make(map[int]bool, len(links))
	for _, link := range links {
		if link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 {
			continue
		}
		idx := link.Attrs().Index
		speed, qErr := conn.QuerySpeed(idx)
		if qErr != nil && !isEthtoolPerLinkError(qErr) {
			// Socket/transport error: close and redial once, then retry this link.
			c.resetLocked()
			conn, err = c.ensureConnLocked()
			if err != nil {
				break
			}
			speed, qErr = conn.QuerySpeed(idx)
			if qErr != nil && !isEthtoolPerLinkError(qErr) {
				c.resetLocked()
				break
			}
		}
		queried[idx] = true
		if qErr == nil && speed != ^uint32(0) {
			speeds[idx] = speed
		}
	}
	return speeds, queried
}

func (c *ethtoolSpeedClient) read(links []netlink.Link) map[int]uint32 {
	if len(links) == 0 {
		return nil
	}
	_, queryable, inherited := classifySNMPLinksForSpeed(links)
	speeds, _ := c.readQueryables(queryable)
	if speeds == nil {
		speeds = make(map[int]uint32, len(inherited))
	}
	for _, inh := range inherited {
		if spd := speeds[inh.rootIdx]; spd != 0 {
			speeds[inh.idx] = spd
		}
	}
	return speeds
}

type cachedLinkSpeed struct {
	speedMbps uint32
	fetchedAt time.Time
}

// snmpLinkSpeedCache memoizes per-ifIndex ethtool link speeds with a short
// bounded TTL and immediate event-driven invalidation on link transitions
// (#19512). Cache locking is never held across ethtool I/O; generation counters
// prevent an in-flight read started before an invalidation from writing stale
// data back into the cache.
type snmpLinkSpeedCache struct {
	mu            sync.Mutex
	ttl           time.Duration
	nowFn         func() time.Time
	client        *ethtoolSpeedClient
	entries       map[int]cachedLinkSpeed
	gen           uint64
	allInvalidGen uint64
	invalidGen    map[int]uint64
	inFlight      int
}

func newSNMPLinkSpeedCache(ttl time.Duration) *snmpLinkSpeedCache {
	return &snmpLinkSpeedCache{
		ttl:        ttl,
		nowFn:      time.Now,
		client:     newEthtoolSpeedClient(dialGenetlinkEthtoolConn),
		entries:    make(map[int]cachedLinkSpeed),
		invalidGen: make(map[int]uint64),
	}
}

func (c *snmpLinkSpeedCache) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// invalidate evicts ifIndex so the next SNMP poll re-reads its link speed.
func (c *snmpLinkSpeedCache) invalidate(ifIndex int) {
	if c == nil || ifIndex <= 0 {
		return
	}
	c.mu.Lock()
	c.gen++
	delete(c.entries, ifIndex)
	if c.inFlight > 0 {
		c.invalidGen[ifIndex] = c.gen
	}
	c.mu.Unlock()
}

// invalidateAll evicts every cached link speed (used after a netlink monitor
// gap/resync or agent teardown).
func (c *snmpLinkSpeedCache) invalidateAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen++
	c.allInvalidGen = c.gen
	clear(c.entries)
	c.mu.Unlock()
}

func (c *snmpLinkSpeedCache) close() {
	if c == nil {
		return
	}
	c.invalidateAll()
	c.client.close()
}

// read returns Mbps link speeds for links, serving fresh entries from cache and
// querying only missing/expired eligible links. When overrideReader is non-nil
// (unit-test seam), it is called instead of the persistent ethtool client.
func (c *snmpLinkSpeedCache) read(links []netlink.Link, overrideReader func([]netlink.Link) map[int]uint32) map[int]uint32 {
	if len(links) == 0 {
		return nil
	}
	byIndex, queryable, inherited := classifySNMPLinksForSpeed(links)
	speeds := make(map[int]uint32, len(queryable)+len(inherited))
	if len(queryable) == 0 {
		c.mu.Lock()
		pruneDeadSpeedEntriesLocked(c.entries, byIndex)
		c.mu.Unlock()
		return speeds
	}

	now := c.now()
	var missing []netlink.Link
	var startGen uint64

	c.mu.Lock()
	for _, link := range queryable {
		idx := link.Attrs().Index
		if entry, ok := c.entries[idx]; ok && !now.Before(entry.fetchedAt) && now.Sub(entry.fetchedAt) < c.ttl {
			if entry.speedMbps != 0 {
				speeds[idx] = entry.speedMbps
			}
			continue
		}
		missing = append(missing, link)
	}
	if len(missing) == 0 {
		if len(c.entries) > len(queryable) {
			pruneDeadSpeedEntriesLocked(c.entries, byIndex)
		}
		c.mu.Unlock()
		applyInheritedSpeeds(speeds, inherited)
		return speeds
	}
	startGen = c.gen
	c.inFlight++
	c.mu.Unlock()

	var fetched map[int]uint32
	var queried map[int]bool
	allQueried := false
	if overrideReader != nil {
		fetched = overrideReader(missing)
		allQueried = true
	} else {
		fetched, queried = c.client.readQueryables(missing)
	}

	c.mu.Lock()
	c.inFlight--
	for _, link := range missing {
		idx := link.Attrs().Index
		spd := fetched[idx]
		if spd == ^uint32(0) {
			spd = 0
		}
		if spd != 0 {
			speeds[idx] = spd
		}
		if (allQueried || queried[idx]) && c.allInvalidGen <= startGen && c.invalidGen[idx] <= startGen {
			c.entries[idx] = cachedLinkSpeed{speedMbps: spd, fetchedAt: now}
		}
	}
	pruneDeadSpeedEntriesLocked(c.entries, byIndex)
	if c.inFlight == 0 && len(c.invalidGen) > 0 {
		clear(c.invalidGen)
	}
	c.mu.Unlock()

	applyInheritedSpeeds(speeds, inherited)
	return speeds
}

func pruneDeadSpeedEntriesLocked(entries map[int]cachedLinkSpeed, live map[int]netlink.Link) {
	for idx := range entries {
		if _, ok := live[idx]; !ok {
			delete(entries, idx)
		}
	}
}

func applyInheritedSpeeds(speeds map[int]uint32, inherited []inheritedSpeedLink) {
	for _, inh := range inherited {
		if spd := speeds[inh.rootIdx]; spd != 0 {
			speeds[inh.idx] = spd
		}
	}
}

// readSNMPLinkSpeeds reads physical link rates in Mbps using a one-shot
// filtered ethtool client (skipping virtual non-physical link types and
// inheriting VLAN speeds from their local parent). Used as the standalone
// fallback when buildSNMPIfData is called without a Daemon speed cache.
func readSNMPLinkSpeeds(links []netlink.Link) map[int]uint32 {
	client := newEthtoolSpeedClient(dialGenetlinkEthtoolConn)
	defer client.close()
	return client.read(links)
}

func readEthtoolLinkSpeed(conn *genetlink.Conn, familyID uint16, ifIndex int) (uint32, error) {
	attrs := nl.NewAttributeEncoder()
	attrs.Nested(uint16(unix.ETHTOOL_A_LINKMODES_HEADER), func(header *nl.AttributeEncoder) error {
		header.Uint32(uint16(unix.ETHTOOL_A_HEADER_DEV_INDEX), uint32(ifIndex))
		return nil
	})
	data, err := attrs.Encode()
	if err != nil {
		return 0, err
	}
	messages, err := conn.Execute(genetlink.Message{
		Header: genetlink.Header{
			Command: uint8(unix.ETHTOOL_MSG_LINKMODES_GET),
			Version: 1,
		},
		Data: data,
	}, familyID, nl.Request)
	if err != nil {
		return 0, err
	}
	for _, message := range messages {
		if message.Header.Command != uint8(unix.ETHTOOL_MSG_LINKMODES_GET_REPLY) {
			continue
		}
		speed, found, err := parseEthtoolLinkSpeed(message.Data)
		if err != nil {
			return 0, err
		}
		if found {
			return speed, nil
		}
	}
	return 0, errEthtoolSpeedOmitted
}

func parseEthtoolLinkSpeed(data []byte) (uint32, bool, error) {
	attrs, err := nl.NewAttributeDecoder(data)
	if err != nil {
		return 0, false, err
	}
	var speed uint32
	found := false
	for attrs.Next() {
		if attrs.Type() == uint16(unix.ETHTOOL_A_LINKMODES_SPEED) {
			speed = attrs.Uint32()
			found = true
		}
	}
	if err := attrs.Err(); err != nil {
		return 0, false, err
	}
	if speed == ^uint32(0) { // Linux SPEED_UNKNOWN is -1, encoded as all ones.
		return 0, found, nil
	}
	return speed, found, nil
}

func snmpIfSpeedValues(speedMbps uint32) (ifSpeed, ifHighSpeed uint32) {
	if speedMbps == 0 || speedMbps == ^uint32(0) {
		return 0, 0
	}
	ifHighSpeed = speedMbps
	// ifSpeed is 32-bit bits/s; saturate rates beyond its range while
	// ifHighSpeed retains the full ethtool rate in Mbps.
	maxSpeed := ^uint32(0)
	if speedMbps > maxSpeed/1_000_000 {
		ifSpeed = maxSpeed
	} else {
		ifSpeed = speedMbps * 1_000_000
	}
	return ifSpeed, ifHighSpeed
}
