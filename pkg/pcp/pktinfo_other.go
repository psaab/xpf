//go:build !linux

package pcp

import (
	"net/netip"
	"syscall"
)

func armPktinfoControl(_ uintptr, _, _ string) error { return nil }

type pktinfo struct {
	ifindex int
	dst     netip.Addr
}

func parsePktinfo(_ []byte) pktinfo { return pktinfo{} }

func isUserspaceReinjectTUN(_ syscall.RawConn, _ int) bool { return false }

func (pktinfo) replyOOB(_ bool) []byte { return nil }
