//go:build linux

package nicstats

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ethtoolGDRVINFO  = 0x00000003
	ethtoolGSTRINGS  = 0x0000001b
	ethtoolGSTATS    = 0x0000001d
	ethSSStats       = 1
	ethGStringLen    = 32
	drvinfoDriverOff = 4     // offset of driver[32] in struct ethtool_drvinfo
	drvinfoDriverLen = 32    // length of driver[32]
	drvinfoNStatsOff = 180   // offset of n_stats in struct ethtool_drvinfo
	drvinfoSize      = 196   // sizeof(struct ethtool_drvinfo)
	maxEthtoolStats  = 65536 // sanity bound on kernel n_stats
	maxCacheEntries  = 512   // hard cap on cached interface entries
	negativeCacheTTL = 30 * time.Second
)

// ifreqEthtool matches Linux's struct ifreq layout for SIOCETHTOOL with
// pointer-aligned data so Go's checkptr and unsafe.Pointer Rule 4 hold.
type ifreqEthtool struct {
	name [16]byte
	data unsafe.Pointer
	pad  [16]byte
}

type cacheEntry struct {
	resolved *resolvedIndices
	negUntil time.Time // non-zero when caching an unsupported/absent device
}

var (
	mu    sync.Mutex
	fd    = -1
	cache = map[string]cacheEntry{}
)

// ResetCache clears cached ethtool stat-index mappings (intended for tests or
// post-rebind refreshes).
func ResetCache() {
	mu.Lock()
	defer mu.Unlock()
	cache = map[string]cacheEntry{}
}

// Drops returns the sum of normalized RX hardware drop counters for ifname,
// or 0 if the driver does not expose them or the ioctl fails.
func Drops(ifname string) uint64 {
	return Read(ifname).TotalRx()
}

// Read queries ETHTOOL_GDRVINFO + ETHTOOL_GSTATS for ifname and returns
// normalized hardware drop counters. Re-verifying live (driver, n_stats) before
// ETHTOOL_GSTATS prevents buffer overruns if queue counts change (ethtool -L).
// On virtual/non-ethtool devices or any ioctl error, it returns Supported=false.
func Read(ifname string) HWDrops {
	if ifname == "" || len(ifname) >= 16 {
		return HWDrops{}
	}
	mu.Lock()
	defer mu.Unlock()
	if fd < 0 {
		s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return HWDrops{}
		}
		fd = s
	}

	now := time.Now()
	if entry, ok := cache[ifname]; ok && !entry.negUntil.IsZero() && now.Before(entry.negUntil) {
		return HWDrops{}
	}

	for attempt := 0; attempt < 2; attempt++ {
		driver, nStats, ok := queryDrvInfoLinux(ifname)
		if !ok || nStats <= 0 || nStats > maxEthtoolStats {
			storeNegativeLocked(ifname, now)
			return HWDrops{}
		}

		entry, hasEntry := cache[ifname]
		var r *resolvedIndices
		if hasEntry && entry.negUntil.IsZero() && entry.resolved != nil &&
			entry.resolved.driver == driver && entry.resolved.nStats == nStats {
			r = entry.resolved
		} else {
			r = resolveStringsLinux(ifname, driver, nStats)
			if r == nil || !r.supported {
				storeNegativeLocked(ifname, now)
				return HWDrops{}
			}
			storePositiveLocked(ifname, r)
		}

		vals := make([]byte, 8+nStats*8)
		binary.NativeEndian.PutUint32(vals[0:4], ethtoolGSTATS)
		binary.NativeEndian.PutUint32(vals[4:8], uint32(nStats))
		if ethtoolIoctl(ifname, vals) != nil {
			delete(cache, ifname)
			return HWDrops{}
		}
		// Verify kernel-reported count matches the allocated buffer (guards
		// against concurrent ethtool -L queue reconfigurations).
		gotStats := int(binary.NativeEndian.Uint32(vals[4:8]))
		if gotStats != nStats {
			delete(cache, ifname)
			continue
		}

		readAt := func(indices []int) uint64 {
			var sum uint64
			for _, idx := range indices {
				off := 8 + idx*8
				if idx >= 0 && idx < gotStats && off+8 <= len(vals) {
					sum += binary.NativeEndian.Uint64(vals[off : off+8])
				}
			}
			return sum
		}

		return HWDrops{
			Driver:         r.driver,
			Supported:      true,
			RxOutOfBuffer:  readAt(r.rxOutOfBuffer),
			RxDiscardsPhy:  readAt(r.rxDiscardsPhy),
			RxMissedErrors: readAt(r.rxMissedErrors),
			RxCRCErrors:    readAt(r.rxCRCErrors),
			TxDropped:      readAt(r.txDropped),
		}
	}
	return HWDrops{}
}

func storePositiveLocked(ifname string, r *resolvedIndices) {
	if _, exists := cache[ifname]; !exists && len(cache) >= maxCacheEntries {
		evictOneLocked(time.Now())
	}
	cache[ifname] = cacheEntry{resolved: r}
}

func storeNegativeLocked(ifname string, now time.Time) {
	if _, exists := cache[ifname]; !exists && len(cache) >= maxCacheEntries {
		evictOneLocked(now)
	}
	cache[ifname] = cacheEntry{negUntil: now.Add(negativeCacheTTL)}
}

func evictOneLocked(now time.Time) {
	// Prefer evicting expired negative entries first, then any negative entry,
	// then a single entry to enforce the hard cap.
	var negKey, anyKey string
	for k, v := range cache {
		if anyKey == "" {
			anyKey = k
		}
		if !v.negUntil.IsZero() {
			if !now.Before(v.negUntil) {
				delete(cache, k)
				return
			}
			if negKey == "" {
				negKey = k
			}
		}
	}
	if negKey != "" {
		delete(cache, negKey)
		return
	}
	if anyKey != "" {
		delete(cache, anyKey)
	}
}

func queryDrvInfoLinux(ifname string) (driver string, nStats int, ok bool) {
	drv := make([]byte, drvinfoSize)
	binary.NativeEndian.PutUint32(drv[0:4], ethtoolGDRVINFO)
	if ethtoolIoctl(ifname, drv) != nil {
		return "", 0, false
	}
	driver = cString(drv[drvinfoDriverOff : drvinfoDriverOff+drvinfoDriverLen])
	n := int(binary.NativeEndian.Uint32(drv[drvinfoNStatsOff : drvinfoNStatsOff+4]))
	return driver, n, true
}

func resolveStringsLinux(ifname, driver string, nStats int) *resolvedIndices {
	if nStats <= 0 || nStats > maxEthtoolStats {
		return &resolvedIndices{driver: driver}
	}
	strs := make([]byte, 12+nStats*ethGStringLen)
	binary.NativeEndian.PutUint32(strs[0:4], ethtoolGSTRINGS)
	binary.NativeEndian.PutUint32(strs[4:8], ethSSStats)
	binary.NativeEndian.PutUint32(strs[8:12], uint32(nStats))
	if ethtoolIoctl(ifname, strs) != nil {
		return &resolvedIndices{driver: driver}
	}
	names := make([]string, nStats)
	for i := 0; i < nStats; i++ {
		off := 12 + i*ethGStringLen
		names[i] = cString(strs[off : off+ethGStringLen])
	}
	return resolveDropIndices(driver, names)
}

// cString decodes a NUL-terminated C char buffer, truncating at the first NUL
// byte so stale trailing stack/slab bytes after the terminator are ignored.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// ethtoolIoctl issues one SIOCETHTOOL ioctl with buf as the ethtool command block.
func ethtoolIoctl(ifname string, buf []byte) error {
	if len(buf) == 0 {
		return errors.New("nicstats: empty ethtool buffer")
	}
	var ifr ifreqEthtool
	copy(ifr.name[:15], ifname)
	ifr.data = unsafe.Pointer(&buf[0])
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(buf)
	runtime.KeepAlive(&ifr)
	if e != 0 {
		return e
	}
	return nil
}
