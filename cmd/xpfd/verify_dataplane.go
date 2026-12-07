package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/psaab/xpf/pkg/dataplane"
)

// #16701 / #19418: exit codes for `xpfd verify-dataplane` beyond the
// historic 0 PASS / 3 verifier REJECT / 1 other / 2 usage.
//
// In default (deploy/upgrade/bake pre-flight) mode:
//   - Exit 0: PASS (measured headroom >= UserspaceShimMinVerifierHeadroomPct)
//   - Exit 1: operational / ABI / load error
//   - Exit 2: usage error (unknown flag or unexpected positional args)
//   - Exit 3: kernel BPF verifier REJECT
//   - Exit 4: loads on THIS kernel but below the 15% headroom floor
//   - Exit 5: loads on THIS kernel but headroom could not be measured
//
// In `--boot` (every-boot ExecStartPre) mode (#19418):
//   - Exit 3 (kernel verifier REJECT) and exit 1 (hard error / live-pin ABI
//     mismatch) STILL fail closed and abort xpfd.service start.
//   - When the running kernel ACCEPTS the shim (`BPF_PROG_LOAD` succeeded),
//     below-floor headroom (would exit 4 in deploy mode) and unmeasured stats
//     (would exit 5 in deploy mode) emit a loud WARNING ALARM on stderr
//     (preserving kernel, counts, headroom and floor) and exit 0 so
//     xpfd.service starts and opens the early boot fences (xpf_input_barrier /
//     xpf_transit_barrier) instead of wedging SSH/management/HA after a
//     routine kernel update or an explicit XPF_SHIM_ALLOW_LOW_HEADROOM=1
//     build. No ambient env var override is honoured: boot vs deploy mode is
//     an explicit CLI flag so deploy pre-flight stays strictly fail-closed.
const (
	verifyDataplaneExitOK          = 0
	verifyDataplaneExitOther       = 1
	verifyDataplaneExitUsage       = 2
	verifyDataplaneExitReject      = 3
	verifyDataplaneExitLowHeadroom = 4
	verifyDataplaneExitUnmeasured  = 5
)

type verifyDataplaneOptions struct {
	boot bool
}

func parseVerifyDataplaneOptions(args []string) (verifyDataplaneOptions, error) {
	fs := flag.NewFlagSet("verify-dataplane", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	boot := fs.Bool("boot", false, "boot ExecStartPre mode: warn and exit 0 on kernel-accepted low-headroom/unmeasured shims; still fail closed on verifier REJECT or error")
	if err := fs.Parse(args); err != nil {
		return verifyDataplaneOptions{}, fmt.Errorf("verify-dataplane: %w", err)
	}
	if fs.NArg() != 0 {
		return verifyDataplaneOptions{}, fmt.Errorf("verify-dataplane: unexpected argument(s) %v; this command takes no positional arguments", fs.Args())
	}
	return verifyDataplaneOptions{boot: *boot}, nil
}

// verifyDataplaneGate is the production verifier invoked by
// runVerifyDataplaneCmd; overridden only in unit tests.
var verifyDataplaneGate = func() (dataplane.ShimVerifierStats, string, error) {
	return dataplane.VerifyEmbeddedUserspaceShimStats()
}

func runVerifyDataplaneGate(stdout, stderr io.Writer, gate func() (dataplane.ShimVerifierStats, string, error)) int {
	return runVerifyDataplaneGateWithOptions(stdout, stderr, verifyDataplaneOptions{}, gate)
}

// runVerifyDataplaneGateWithOptions prints and enforces target-kernel headroom
// (#16701, #19418). In default deploy mode (opts.boot == false), PASS requires
// a measured headroom at or above the floor on the running kernel, not merely
// verifier acceptance. In --boot mode (opts.boot == true), kernel REJECT
// (exit 3) and hard errors (exit 1) still fail closed, while kernel-accepted
// below-floor and unmeasured shims emit a loud stderr WARNING ALARM and exit 0
// so xpfd.service starts and opens early boot fences. The kernel release,
// processed count, headroom and floor are printed on every measured arm so a
// refusal, warning, or thinning PASS is self-describing without re-running.
func runVerifyDataplaneGateWithOptions(stdout, stderr io.Writer, opts verifyDataplaneOptions, gate func() (dataplane.ShimVerifierStats, string, error)) int {
	stats, kernel, err := gate()
	if err != nil {
		if errors.Is(err, dataplane.ErrUserspaceShimVerifierReject) {
			fmt.Fprintf(stdout, "REJECT embedded userspace shim\n%v\n", err)
			return verifyDataplaneExitReject
		}
		fmt.Fprintf(stderr, "verify-dataplane: %v\n", err)
		return verifyDataplaneExitOther
	}
	label := kernel
	if label == "" {
		label = "unknown"
	}
	if !stats.Measured() {
		if opts.boot {
			fmt.Fprintf(stderr, "verify-dataplane: WARNING ALARM: UNMEASURED-HEADROOM embedded userspace shim on kernel %s (verifier accepted but processed-insn stats unavailable; the %.1f%% headroom floor could not be applied; --boot allowing xpfd start so boot fences can open; deploy pre-flight would refuse with exit %d; no production state touched)\n",
				label, dataplane.UserspaceShimMinVerifierHeadroomPct, verifyDataplaneExitUnmeasured)
			return verifyDataplaneExitOK
		}
		fmt.Fprintf(stdout, "UNMEASURED-HEADROOM embedded userspace shim on kernel %s (verifier accepted but processed-insn stats unavailable; the %.1f%% headroom floor could not be applied; no production state touched)\n", label, dataplane.UserspaceShimMinVerifierHeadroomPct)
		return verifyDataplaneExitUnmeasured
	}
	summary := fmt.Sprintf("processed %d insns (limit %d) on kernel %s, headroom %.2f%%, floor %.1f%%",
		stats.ProcessedInsns, stats.InsnLimit, label, stats.HeadroomPct(),
		dataplane.UserspaceShimMinVerifierHeadroomPct)
	if stats.HeadroomPct() < dataplane.UserspaceShimMinVerifierHeadroomPct {
		if opts.boot {
			fmt.Fprintf(stderr, "verify-dataplane: WARNING ALARM: LOW-HEADROOM embedded userspace shim (%s; below the %.1f%% floor on this kernel; --boot allowing xpfd start so boot fences can open; deploy pre-flight would refuse with exit %d; no production state touched)\n",
				summary, dataplane.UserspaceShimMinVerifierHeadroomPct, verifyDataplaneExitLowHeadroom)
			return verifyDataplaneExitOK
		}
		fmt.Fprintf(stdout, "LOW-HEADROOM embedded userspace shim (%s; below the %.1f%% floor on this kernel; no production state touched)\n",
			summary, dataplane.UserspaceShimMinVerifierHeadroomPct)
		return verifyDataplaneExitLowHeadroom
	}
	fmt.Fprintf(stdout, "PASS embedded userspace shim (%s; verifier accepted; no production state touched)\n", summary)
	return verifyDataplaneExitOK
}

// runVerifyDataplaneCLI is the single CLI entrypoint for `xpfd
// verify-dataplane`, parsing argv and dispatching to the gate so tests
// exercise the exact production flag handling and exit codes.
func runVerifyDataplaneCLI(args []string, stdout, stderr io.Writer, gate func() (dataplane.ShimVerifierStats, string, error)) int {
	opts, err := parseVerifyDataplaneOptions(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return verifyDataplaneExitUsage
	}
	return runVerifyDataplaneGateWithOptions(stdout, stderr, opts, gate)
}

// runVerifyDataplaneCmd adapts runVerifyDataplaneCLI's exit code for
// main(): codes 0/3 keep their historic os.Exit values; 4/5 exit with
// their own codes in deploy mode so deploy tooling can distinguish a
// below-floor refusal from a verifier REJECT; --boot warns and exits 0
// on kernel-accepted 4/5 while keeping 3/1 fail-closed.
func runVerifyDataplaneCmd(args []string) {
	os.Exit(runVerifyDataplaneCLI(args, os.Stdout, os.Stderr, verifyDataplaneGate))
}
