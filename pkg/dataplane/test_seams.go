// Test-only helpers for pkg/dataplane. They live in the production package so
// external package tests (such as pkg/daemon HA cells) can drive the real
// ReconcileProxyARP / DisableProxyResponders pipeline through fake netlink and
// sysctl seams without CAP_NET_ADMIN or touching host procfs. Not for
// production callers.
package dataplane

import "github.com/vishvananda/netlink"

// SetProxyARPSeamsForTesting swaps the netlink and sysctl seams used by
// ReconcileProxyARP and DisableProxyResponders and returns a restore function.
// Nil arguments leave the corresponding seam unchanged. Tests calling this
// must restore via t.Cleanup and must not call t.Parallel().
func SetProxyARPSeamsForTesting(
	list func(linkIndex, family int) ([]netlink.Neigh, error),
	set func(neigh *netlink.Neigh) error,
	del func(neigh *netlink.Neigh) error,
	linkByIndex func(index int) (netlink.Link, error),
	sysctl func(iface string, family int, enable bool) error,
) (restore func()) {
	origList, origSet, origDel := neighProxyListSeam, neighSetSeam, neighDelSeam
	origLink, origSysctl := linkByIndexSeam, proxyARPSysctlSeam
	if list != nil {
		neighProxyListSeam = list
	}
	if set != nil {
		neighSetSeam = set
	}
	if del != nil {
		neighDelSeam = del
	}
	if linkByIndex != nil {
		linkByIndexSeam = linkByIndex
	}
	if sysctl != nil {
		proxyARPSysctlSeam = sysctl
	}
	return func() {
		neighProxyListSeam, neighSetSeam, neighDelSeam = origList, origSet, origDel
		linkByIndexSeam, proxyARPSysctlSeam = origLink, origSysctl
	}
}
