package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/upgrade/lock"
)

func TestPublishGenerationBoundsPackageQueryAndReleasesLock20922(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "upgrade.lock")
	stagedDir := filepath.Join(dir, "staged")
	stagedGenDir := filepath.Join(dir, "staged-gen")
	journalPath := filepath.Join(dir, "journal.json")
	floorPath := filepath.Join(dir, "binary-floor")

	// Pre-populate a prior generation directory to prove timeout aborts BEFORE
	// staging or GC touches staged-gen.
	priorGen := filepath.Join(stagedGenDir, "gen-prior-untouched")
	if err := os.MkdirAll(stagedDir, 0o755); err != nil {
		t.Fatalf("mkdir staged: %v", err)
	}
	if err := os.MkdirAll(priorGen, 0o755); err != nil {
		t.Fatalf("mkdir prior gen: %v", err)
	}

	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := runPublishGeneration(
		[]string{
			"--staged-dir", stagedDir,
			"--staged-gen-dir", stagedGenDir,
			"--journal", journalPath,
		},
		&stdout,
		&stderr,
		publishGenerationDeps{
			acquireLock: func(subcommand, target string) (*lock.Handle, error) {
				return lock.AcquireAt(lockPath, subcommand, target)
			},
			queryVersion: func(ctx context.Context) (string, error) {
				return queryInstalledPackageVersionCmd(ctx, "sh", "-c", "sleep 30")
			},
			queryTimeout: 150 * time.Millisecond,
			floorPath:    floorPath,
		},
	)
	elapsed := time.Since(start)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr.String())
	}
	if elapsed > 5*time.Second {
		t.Fatalf("stalled package query took %s; expected bounded timeout", elapsed)
	}
	if !strings.Contains(stderr.String(), "deadline exceeded") {
		t.Fatalf("stderr missing timeout diagnostic: %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no publish output on timeout, got %q", stdout.String())
	}

	// Verify lock was released cleanly and can be acquired immediately.
	h, err := lock.AcquireAt(lockPath, "post-timeout-check", "")
	if err != nil {
		t.Fatalf("upgrade lock remained held after query timeout: %v", err)
	}
	if err := h.Release(); err != nil {
		t.Fatalf("release lock: %v", err)
	}

	// Verify no new generation was published and priorGen was not GC'd.
	entries, err := os.ReadDir(stagedGenDir)
	if err != nil {
		t.Fatalf("readdir staged-gen: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "gen-prior-untouched" {
		t.Fatalf("staged-gen mutated on timeout: entries=%v", entries)
	}
}

func TestQueryInstalledPackageVersionCmdCases20922(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	ver, err := queryInstalledPackageVersionCmd(ctx, "sh", "-c", "printf '2.4.1-1\\n'")
	if err != nil {
		t.Fatalf("valid version query failed: %v", err)
	}
	if ver != "2.4.1-1" {
		t.Fatalf("got version %q, want %q", ver, "2.4.1-1")
	}

	if _, err := queryInstalledPackageVersionCmd(ctx, "sh", "-c", "printf '!!!bad!!!\\n'"); err == nil || !strings.Contains(err.Error(), "not orderable") {
		t.Fatalf("malformed version = %v, want not orderable error", err)
	}

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer shortCancel()
	_, err = queryInstalledPackageVersionCmd(shortCtx, "sh", "-c", "sleep 30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v, want context.DeadlineExceeded", err)
	}
}
