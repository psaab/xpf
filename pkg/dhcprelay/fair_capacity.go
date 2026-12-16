package dhcprelay

const (
	// fairSendersMin is the floor on per-interface fairness sender slots
	// (256), preserving default 100 pps and low-rate rotation resistance.
	fairSendersMin = maxFairSenders
	// fairSendersMax bounds per-interface fairness table memory (~1-2 MB)
	// even when operators raise maximum-packet-rate to tens of thousands pps.
	fairSendersMax = 16384
)

// fairSenderCapacityFor derives the bounded per-interface fairness sender
// table capacity from maximum-packet-rate (#20245), mirroring
// pendingCapacityFor (#6562): operators raising maximum-packet-rate for
// boot-storm segments scale both the pending table and the active sender
// fairness table together while preserving the 256-slot floor and 16384 cap.
func fairSenderCapacityFor(maxPacketRate int) int {
	rate := resolveMaxPacketRate(maxPacketRate)
	if rate >= fairSendersMax/2 {
		return fairSendersMax
	}
	want := rate * 2
	if want < fairSendersMin {
		return fairSendersMin
	}
	return want
}
