package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunGenRejectsExplicitZeroIPv4Flags20799(t *testing.T) {
	t.Run("zero_src_ip_rejected", func(t *testing.T) {
		var out bytes.Buffer
		err := runGen(context.Background(), []string{
			"-backend", "udp",
			"-src-ip", "0.0.0.0",
			"-count", "1",
		}, &out)
		if err == nil || !strings.Contains(err.Error(), "-src-ip") {
			t.Fatalf("runGen(-src-ip 0.0.0.0) err = %v, want error naming -src-ip", err)
		}
	})

	t.Run("zero_dst_ip_rejected", func(t *testing.T) {
		var out bytes.Buffer
		err := runGen(context.Background(), []string{
			"-backend", "udp",
			"-dst-ip", "0.0.0.0",
			"-count", "1",
		}, &out)
		if err == nil || !strings.Contains(err.Error(), "-dst-ip") {
			t.Fatalf("runGen(-dst-ip 0.0.0.0) err = %v, want error naming -dst-ip", err)
		}
	})

	t.Run("nonzero_and_default_controls", func(t *testing.T) {
		src, err := parseNonZeroIPv4Flag("-src-ip", "10.0.1.1")
		if err != nil || src != 0x0a000101 {
			t.Fatalf("default src = (%#x, %v), want (0x0a000101, nil)", src, err)
		}
		dst, err := parseNonZeroIPv4Flag("-dst-ip", "192.0.2.9")
		if err != nil || dst != 0xc0000209 {
			t.Fatalf("override dst = (%#x, %v), want (0xc0000209, nil)", dst, err)
		}
	})
}
