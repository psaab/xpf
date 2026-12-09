package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/factoryreset"
)

func TestConsoleZeroizeAbandonPublishedRecords_19369(t *testing.T) {
	t.Run("gated console path passes abandon context, journals distinctly, and uses abandon pending wipe", func(t *testing.T) {
		origPending, origPendingAbandon := zeroizeFullWipePending, zeroizeFullWipePendingAbandon
		origStop := zeroizeStopDaemon
		t.Cleanup(func() {
			zeroizeFullWipePending, zeroizeFullWipePendingAbandon = origPending, origPendingAbandon
			zeroizeStopDaemon = origStop
		})

		defaultCalls, abandonCalls := 0, 0
		zeroizeFullWipePending = func(string, string, string, zeroizeLogInventory, string) error {
			defaultCalls++
			return nil
		}
		zeroizeFullWipePendingAbandon = func(string, string, string, zeroizeLogInventory, string) error {
			abandonCalls++
			return nil
		}
		stopped := false
		zeroizeStopDaemon = func() error { stopped = true; return nil }

		dir := t.TempDir()
		store := newConfigStore(t, filepath.Join(dir, "xpf.conf"))
		var sawAbandonCtx bool
		var journalAtWipe string
		c := &CLI{
			store:      store,
			readLineFn: func() (string, error) { return "yes", nil },
			factoryResetFn: func(ctx context.Context, wipe func() error) error {
				sawAbandonCtx = factoryreset.AbandonPublishedRecordsFromContext(ctx)
				data, _ := os.ReadFile(filepath.Join(dir, ".config.journal"))
				journalAtWipe = string(data)
				return wipe()
			},
		}

		var err error
		out := captureStdout(t, func() {
			err = c.handleRequestSystem([]string{"zeroize", "abandon-published-records"})
		})
		if err != nil {
			t.Fatalf("handleRequestSystem(zeroize abandon-published-records): %v", err)
		}
		if !sawAbandonCtx {
			t.Fatal("console abandon zeroize must pass factoryreset.WithAbandonPublishedRecords(ctx) to factoryResetFn")
		}
		if abandonCalls != 1 || defaultCalls != 0 {
			t.Fatalf("wipe calls: abandon=%d default=%d, want 1/0", abandonCalls, defaultCalls)
		}
		if !strings.Contains(journalAtWipe, "zeroize abandon-published-records") {
			t.Fatalf("console abandon zeroize must journal 'zeroize abandon-published-records' before wipe; got:\n%s", journalAtWipe)
		}
		if !stopped {
			t.Fatal("successful console abandon zeroize must stop daemon")
		}
		if !strings.Contains(out, "abandon any locally tracked dynamic-DNS records") || !strings.Contains(out, "abandoned locally") {
			t.Fatalf("console output missing abandon warning/confirmation:\n%s", out)
		}
	})

	t.Run("offline console path invokes ungated abandon wipe", func(t *testing.T) {
		origFull, origFullAbandon := zeroizeFullWipe, zeroizeFullWipeAbandon
		origStop := zeroizeStopDaemon
		t.Cleanup(func() {
			zeroizeFullWipe, zeroizeFullWipeAbandon = origFull, origFullAbandon
			zeroizeStopDaemon = origStop
		})
		defaultCalls, abandonCalls := 0, 0
		zeroizeFullWipe = func(string, string, string, zeroizeLogInventory, string) error {
			defaultCalls++
			return nil
		}
		zeroizeFullWipeAbandon = func(string, string, string, zeroizeLogInventory, string) error {
			abandonCalls++
			return nil
		}
		zeroizeStopDaemon = func() error { return nil }

		c := &CLI{
			store:      newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf")),
			readLineFn: func() (string, error) { return "yes", nil },
		}
		var err error
		captureStdout(t, func() {
			err = c.handleRequestSystem([]string{"zeroize", "abandon-published-records"})
		})
		if err != nil {
			t.Fatalf("offline abandon zeroize: %v", err)
		}
		if abandonCalls != 1 || defaultCalls != 0 {
			t.Fatalf("offline wipe calls: abandon=%d default=%d, want 1/0", abandonCalls, defaultCalls)
		}
	})

	t.Run("cancelled prompt and trailing extra arguments are rejected safely", func(t *testing.T) {
		origFull, origFullAbandon := zeroizeFullWipe, zeroizeFullWipeAbandon
		t.Cleanup(func() { zeroizeFullWipe, zeroizeFullWipeAbandon = origFull, origFullAbandon })
		calls := 0
		zeroizeFullWipe = func(string, string, string, zeroizeLogInventory, string) error { calls++; return nil }
		zeroizeFullWipeAbandon = func(string, string, string, zeroizeLogInventory, string) error { calls++; return nil }

		prompts := 0
		c := &CLI{
			store: newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf")),
			readLineFn: func() (string, error) {
				prompts++
				return "no", nil
			},
		}

		// Trailing extra token rejected BEFORE confirmation.
		var err error
		captureStdout(t, func() {
			err = c.handleRequestSystem([]string{"zeroize", "abandon-published-records", "extra"})
		})
		if err == nil || prompts != 0 || calls != 0 {
			t.Fatalf("trailing extra arg must reject before prompting: err=%v prompts=%d calls=%d", err, prompts, calls)
		}

		// Uncanonicalized abbreviation ("ab") passed directly to handler fails closed BEFORE prompting.
		captureStdout(t, func() {
			err = c.handleRequestSystem([]string{"zeroize", "ab"})
		})
		if err == nil || prompts != 0 || calls != 0 {
			t.Fatalf("abbreviated 'ab' passed directly must reject before prompting: err=%v prompts=%d calls=%d", err, prompts, calls)
		}

		// Cancelled confirmation does not wipe.
		captureStdout(t, func() {
			err = c.handleRequestSystem([]string{"zeroize", "abandon-published-records"})
		})
		if err != nil || prompts != 1 || calls != 0 {
			t.Fatalf("cancelled abandon zeroize: err=%v prompts=%d calls=%d", err, prompts, calls)
		}
	})

	t.Run("RBAC requires PermMaint and honors anchored and option-scoped deny-commands", func(t *testing.T) {
		if !requestSubcommandIsMaintenance([]string{"system", "zeroize", "abandon-published-records"}) {
			t.Fatal("request system zeroize abandon-published-records must require PermMaint")
		}
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if _, err := store.SyncApply(`
system {
    login {
        class ops-anchored {
            permissions all;
            deny-commands "^request system zeroize$";
        }
        class ops-no-abandon {
            permissions all;
            deny-commands "abandon-published-records";
        }
    }
}`, nil); err != nil {
			t.Fatalf("SyncApply login classes: %v", err)
		}

		c := &CLI{
			userClass: "operator",
			store:     store,
		}
		if err := c.checkPermission([]string{"request", "system", "zeroize", "abandon-published-records"}); err == nil {
			t.Fatal("operator class must be denied request system zeroize abandon-published-records")
		}
		c.userClass = "super-user"
		if err := c.checkPermission([]string{"request", "system", "zeroize", "abandon-published-records"}); err != nil {
			t.Fatalf("super-user class must be allowed request system zeroize abandon-published-records: %v", err)
		}

		// #19369 fold-1: anchored deny-commands "^request system zeroize$" MUST
		// block both default zeroize and abandon-published-records on console CLI.
		c.userClass = "ops-anchored"
		if err := c.checkCommandRegex("request system zeroize"); err == nil {
			t.Fatal("anchored deny-commands \"^request system zeroize$\" must deny default zeroize on console")
		}
		if err := c.checkCommandRegex("request system zeroize abandon-published-records"); err == nil {
			t.Fatal("anchored deny-commands \"^request system zeroize$\" must deny abandon-published-records on console")
		}

		// Narrower deny-commands "abandon-published-records" denies ONLY the
		// abandon option while permitting default zeroize.
		c.userClass = "ops-no-abandon"
		if err := c.checkCommandRegex("request system zeroize abandon-published-records"); err == nil {
			t.Fatal("deny-commands \"abandon-published-records\" must deny abandon-published-records on console")
		}
		if err := c.checkCommandRegex("request system zeroize"); err != nil {
			t.Fatalf("deny-commands \"abandon-published-records\" must still permit default zeroize on console, got %v", err)
		}
	})
}
