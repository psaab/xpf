package main

import (
	"io"
	"strings"
	"testing"

	"github.com/chzyer/readline"
)

func TestRemoteRequestSystemZeroizeAbandonPublishedRecords_19369(t *testing.T) {
	t.Run("non-TTY refuses before RPC", func(t *testing.T) {
		fake := &fakeBpfrxClient{}
		c := &ctl{client: fake, rl: nil}
		var err error
		_ = captureStdout(t, func() {
			err = c.handleRequest([]string{"system", "zeroize", "abandon-published-records"})
		})
		if err == nil || !strings.Contains(err.Error(), "interactive confirmation") {
			t.Fatalf("expected interactive confirmation error in non-TTY mode, got %v", err)
		}
		if fake.systemActionCalls != 0 {
			t.Fatalf("expected 0 SystemAction RPCs in non-TTY mode, got %d", fake.systemActionCalls)
		}
	})

	t.Run("trailing extra arg rejected before confirmation", func(t *testing.T) {
		fake := &fakeBpfrxClient{}
		c := &ctl{client: fake, rl: nil}
		var err error
		_ = captureStdout(t, func() {
			err = c.handleRequest([]string{"system", "zeroize", "abandon-published-records", "extra"})
		})
		if err == nil {
			t.Fatal("expected error for extra arg after abandon-published-records")
		}
		if strings.Contains(err.Error(), "interactive confirmation") {
			t.Fatalf("extra arg must reject BEFORE confirmation prompt, got %v", err)
		}
		if fake.systemActionCalls != 0 {
			t.Fatalf("expected 0 SystemAction RPCs, got %d", fake.systemActionCalls)
		}
	})

	t.Run("abbreviated token rejected before confirmation", func(t *testing.T) {
		fake := &fakeBpfrxClient{}
		c := &ctl{client: fake, rl: nil}
		var err error
		_ = captureStdout(t, func() {
			err = c.handleRequest([]string{"system", "zeroize", "ab"})
		})
		if err == nil {
			t.Fatal("expected error for uncanonicalized abbreviated token 'ab'")
		}
		if strings.Contains(err.Error(), "interactive confirmation") {
			t.Fatalf("abbreviated token must reject BEFORE confirmation prompt, got %v", err)
		}
		if fake.systemActionCalls != 0 {
			t.Fatalf("expected 0 SystemAction RPCs, got %d", fake.systemActionCalls)
		}
	})

	t.Run("confirmed TTY sends zeroize-abandon-published-records action", func(t *testing.T) {
		rl, err := readline.NewEx(&readline.Config{
			Stdin:  io.NopCloser(strings.NewReader("yes\n")),
			Stdout: io.Discard,
			Stderr: io.Discard,
		})
		if err != nil {
			t.Fatalf("readline.NewEx: %v", err)
		}
		defer rl.Close()

		fake := &fakeBpfrxClient{}
		c := &ctl{client: fake, rl: rl}
		var runErr error
		out := captureStdout(t, func() {
			runErr = c.handleRequest([]string{"system", "zeroize", "abandon-published-records"})
		})
		if runErr != nil {
			t.Fatalf("handleRequest confirmed abandon zeroize: %v", runErr)
		}
		if fake.systemActionCalls != 1 {
			t.Fatalf("expected 1 SystemAction RPC, got %d", fake.systemActionCalls)
		}
		if fake.lastSystemAction != "zeroize-abandon-published-records" {
			t.Fatalf("SystemAction action = %q, want %q", fake.lastSystemAction, "zeroize-abandon-published-records")
		}
		if !strings.Contains(out, "abandon any locally tracked dynamic-DNS records") {
			t.Fatalf("expected abandon warning in stdout, got:\n%s", out)
		}
	})

	t.Run("cancelled TTY issues no RPC", func(t *testing.T) {
		rl, err := readline.NewEx(&readline.Config{
			Stdin:  io.NopCloser(strings.NewReader("no\n")),
			Stdout: io.Discard,
			Stderr: io.Discard,
		})
		if err != nil {
			t.Fatalf("readline.NewEx: %v", err)
		}
		defer rl.Close()

		fake := &fakeBpfrxClient{}
		c := &ctl{client: fake, rl: rl}
		var runErr error
		out := captureStdout(t, func() {
			runErr = c.handleRequest([]string{"system", "zeroize", "abandon-published-records"})
		})
		if runErr != nil {
			t.Fatalf("cancelled abandon zeroize returned err: %v", runErr)
		}
		if fake.systemActionCalls != 0 {
			t.Fatalf("cancelled abandon zeroize issued %d RPCs, want 0", fake.systemActionCalls)
		}
		if !strings.Contains(out, "Zeroize cancelled") {
			t.Fatalf("expected cancellation message, got:\n%s", out)
		}
	})
}
