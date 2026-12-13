//go:build !linux

package nicstats

// Read is Linux-only (SIOCETHTOOL ioctl); elsewhere returns unsupported zero stats.
func Read(ifname string) HWDrops { return HWDrops{} }

// Drops is Linux-only (SIOCETHTOOL ioctl); elsewhere returns 0.
func Drops(ifname string) uint64 { return 0 }

// ResetCache is a no-op on non-Linux platforms.
func ResetCache() {}
