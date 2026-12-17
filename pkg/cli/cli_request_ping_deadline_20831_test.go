package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestLocalDiagnosticDistinguishesDeadlineFromCancel20831 verifies #20831:
// local ping/traceroute execution must keep explicit Ctrl-C cancellation quiet
// while surfacing a contextual timeout error when the deadline expires and
// preserving ordinary child failures and healthy completion.
func TestLocalDiagnosticDistinguishesDeadlineFromCancel20831(t *testing.T) {
	for _, cmdName := range []string{"ping", "traceroute"} {
		t.Run(cmdName+"/deadline_expired_returns_timeout_error", func(t *testing.T) {
			c := &CLI{}
			err := c.runLocalDiagnostic(cmdName, []string{cmdName, "192.0.2.1"}, time.Nanosecond, func(ctx context.Context, _ []string) error {
				<-ctx.Done()
				return errors.New("signal: killed")
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s deadline err = %v, want context.DeadlineExceeded", cmdName, err)
			}
			if !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), cmdName) {
				t.Fatalf("%s deadline err = %q, want contextual timeout message", cmdName, err.Error())
			}
		})

		t.Run(cmdName+"/explicit_cancel_stays_quiet", func(t *testing.T) {
			c := &CLI{}
			err := c.runLocalDiagnostic(cmdName, []string{cmdName, "192.0.2.1"}, 5*time.Second, func(ctx context.Context, _ []string) error {
				c.cmdMu.Lock()
				cancel := c.cmdCancel
				c.cmdMu.Unlock()
				cancel()
				<-ctx.Done()
				return errors.New("signal: killed")
			})
			if err != nil {
				t.Fatalf("%s explicit cancel err = %v, want nil", cmdName, err)
			}
		})

		t.Run(cmdName+"/healthy_completion_returns_nil", func(t *testing.T) {
			c := &CLI{}
			err := c.runLocalDiagnostic(cmdName, []string{cmdName, "192.0.2.1"}, 5*time.Second, func(ctx context.Context, _ []string) error {
				return nil
			})
			if err != nil {
				t.Fatalf("%s healthy err = %v, want nil", cmdName, err)
			}
		})

		t.Run(cmdName+"/ordinary_child_error_preserved", func(t *testing.T) {
			c := &CLI{}
			childErr := errors.New("exit status 1")
			err := c.runLocalDiagnostic(cmdName, []string{cmdName, "192.0.2.1"}, 5*time.Second, func(ctx context.Context, _ []string) error {
				return childErr
			})
			if !errors.Is(err, childErr) {
				t.Fatalf("%s child err = %v, want %v", cmdName, err, childErr)
			}
		})
	}
}
