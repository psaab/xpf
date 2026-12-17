package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/tailscale"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		listen := fs.String("listen", ":9001", "TCP listen address for counting sink")
		_ = fs.Parse(os.Args[2:])
		if err := runServe(ctx, *listen, os.Stdout, tailscale.RunCountingSink); err != nil {
			fmt.Fprintf(os.Stderr, "tsswarm serve: %v\n", err)
			os.Exit(1)
		}

	case "load", "bench":
		fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
		controlURL := fs.String("control", "", "Control plane URL (empty = embedded local lab control server)")
		target := fs.String("target", "", "host:port of tsswarm serve sink (empty = embedded loopback sink)")
		nodes := fs.Int("n", 20, "Number of concurrent ephemeral tailnet clients")
		prefix := fs.String("prefix", "swarm", "Hostname prefix")
		duration := fs.Duration("duration", 5*time.Second, "Measurement duration after all nodes are up")
		upConc := fs.Int("up-concurrency", 8, "Concurrent node registrations")
		payload := fs.Int("payload", 1280, "Plaintext payload bytes per encrypted frame")
		authKey := fs.String("auth-key", "", "Optional tailnet auth key (prefer -auth-key-file or XPF_TAILSCALE_AUTH_KEY)")
		authKeyFile := fs.String("auth-key-file", "", "Path to file containing tailnet auth key")
		asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
		_ = fs.Parse(os.Args[2:])

		resolvedAuth, err := resolveSwarmAuthKey(*authKeyFile, *authKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "tsswarm: %v\n", err)
			os.Exit(1)
		}

		res, err := tailscale.RunSwarm(ctx, tailscale.SwarmConfig{
			ControlURL:    *controlURL,
			TargetAddr:    *target,
			Nodes:         *nodes,
			Prefix:        *prefix,
			Duration:      *duration,
			UpConcurrency: *upConc,
			PayloadBytes:  *payload,
			AuthKey:       resolvedAuth,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "tsswarm: %v\n", err)
			os.Exit(1)
		}
		if err := emitSwarmResult(os.Stdout, res, *asJSON); err != nil {
			fmt.Fprintf(os.Stderr, "tsswarm output: %v\n", err)
			os.Exit(1)
		}

	default:
		usage()
		os.Exit(2)
	}
}

type countingSinkStarter func(ctx context.Context, listenAddr string) (addr string, counter *atomic.Uint64, stop func(), err error)

func runServe(ctx context.Context, listen string, out io.Writer, startSink countingSinkStarter) error {
	if startSink == nil {
		startSink = tailscale.RunCountingSink
	}
	addr, counter, stop, err := startSink(ctx, listen)
	if err != nil {
		return err
	}
	var stopOnce sync.Once
	stopSink := func() {
		if stop != nil {
			stopOnce.Do(stop)
		}
	}
	defer stopSink()
	if _, err := fmt.Fprintf(out, "tsswarm sink listening on %s\n", addr); err != nil {
		return err
	}
	<-ctx.Done()
	// #20845: join sink readers before loading the final byte counter so bytes
	// already returned by Read are accounted before the total line is printed.
	stopSink()
	_, err = fmt.Fprintf(out, "tsswarm sink total bytes received: %d\n", counter.Load())
	return err
}

func resolveSwarmAuthKey(filePath, flagVal string) (string, error) {
	if filePath != "" {
		f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", fmt.Errorf("auth-key-file %q: %w", filePath, err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("auth-key-file %q must be a regular file", filePath)
		}
		raw, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			return "", err
		}
		defer clear(raw)
		if len(raw) > 4096 {
			return "", fmt.Errorf("auth-key-file %q exceeds 4096 bytes", filePath)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal), nil
	}
	return strings.TrimSpace(os.Getenv("XPF_TAILSCALE_AUTH_KEY")), nil
}

func emitSwarmResult(w io.Writer, res *tailscale.SwarmResult, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	if _, err := fmt.Fprintf(w, "%-16s %-18s %8s\n", "node", "tailnet addr", "Gbit/s"); err != nil {
		return err
	}
	for _, n := range res.PerNode {
		if _, err := fmt.Fprintf(w, "%-16s %-18s %8.3f\n", n.Hostname, n.TailnetAddr, n.Gbps); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "aggregate %.3f Gbit/s across %d nodes (%.2fs)\n", res.AggregateGbps, res.Nodes, res.DurationSec); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "per node  slowest %.3f  median %.3f  fastest %.3f  (spread %.2fx)\n",
		res.SlowestGbps, res.MedianGbps, res.FastestGbps, res.Spread)
	return err
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: tsswarm <serve|load|bench> [flags]")
}
