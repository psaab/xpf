package cluster

import (
	"net"

	"github.com/psaab/xpf/pkg/l2announce"
	"github.com/psaab/xpf/pkg/linuxsock"
)

// One-release forwarding aliases/wrappers for the #8621 proxy-ARP responder,
// whose implementation now lives in leaf package pkg/l2announce (#17325).
// New callers should import github.com/psaab/xpf/pkg/l2announce directly.

var ErrNotAnARPRequest = l2announce.ErrNotAnARPRequest

type (
	ARPRequest      = l2announce.ARPRequest
	ARPAnswerPolicy = l2announce.ARPAnswerPolicy
	ARPReplyVerdict = l2announce.ARPReplyVerdict
)

const (
	ARPReplyAnswer     = l2announce.ARPReplyAnswer
	ARPReplyOwnFrame   = l2announce.ARPReplyOwnFrame
	ARPReplyGratuitous = l2announce.ARPReplyGratuitous
	ARPReplyNotOurs    = l2announce.ARPReplyNotOurs
)

func ParseARPRequest(frame []byte) (*ARPRequest, error) {
	return l2announce.ParseARPRequest(frame)
}

func BuildARPReply(ourMAC net.HardwareAddr, targetIP net.IP, req *ARPRequest) ([]byte, error) {
	return l2announce.BuildARPReply(ourMAC, targetIP, req)
}

func OpenARPReceiver(ifName string) (recv *linuxsock.PpollRecv, ifIndex int, mac net.HardwareAddr, err error) {
	return l2announce.OpenARPReceiver(ifName)
}

func DecideARPReply(req *ARPRequest, ourMAC net.HardwareAddr, ifName string, policy ARPAnswerPolicy) ARPReplyVerdict {
	return l2announce.DecideARPReply(req, ourMAC, ifName, policy)
}

func HandleARPFrame(frame []byte, ourMAC net.HardwareAddr, ifName string, policy ARPAnswerPolicy) ([]byte, *ARPRequest, ARPReplyVerdict) {
	return l2announce.HandleARPFrame(frame, ourMAC, ifName, policy)
}
