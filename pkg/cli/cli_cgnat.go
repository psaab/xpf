package cli

import (
	"fmt"
	"os"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/grpcapi"
	"github.com/psaab/xpf/pkg/termsafe"
)

// SetCGNATCallbacks wires the CGNAT live consistency audit and RFC 8158
// test-logging handlers into the local CLI (#19581).
func (c *CLI) SetCGNATCallbacks(
	auditFn func() (*dpuserspace.NATConsistencyReportWire, error),
	testLogFn func() (string, error),
) {
	c.natConsistencyFn = auditFn
	c.natTestLoggingFn = testLogFn
}

func (c *CLI) showNATConsistency() error {
	if c.natConsistencyFn == nil {
		fmt.Println("NAT consistency audit not available")
		return nil
	}
	rep, err := c.natConsistencyFn()
	if err != nil {
		return fmt.Errorf("NAT consistency audit failed: %s", termsafe.SanitizeForDisplay(err.Error()))
	}
	fmt.Print(grpcapi.FormatNATConsistencyReport(rep))
	return nil
}

func (c *CLI) handleRequestSecurityNAT(args []string) error {
	if len(args) == 0 {
		fmt.Println("request security nat:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["request"].Children["security"].Children["nat"].Children))
		return nil
	}
	if args[0] != "test-logging" {
		return fmt.Errorf("unknown request security nat target: %s", args[0])
	}
	if len(args) > 1 {
		return fmt.Errorf("usage: request security nat test-logging")
	}
	if c.natTestLoggingFn == nil {
		return fmt.Errorf("NAT attribution logging not available")
	}
	msg, err := c.natTestLoggingFn()
	if err != nil {
		return err
	}
	fmt.Println(termsafe.SanitizeForDisplay(msg))
	return nil
}

func (c *CLI) printNATSourceCGNATSummary(occ map[string]dpuserspace.SourceNATPoolStatus) {
	if out := grpcapi.FormatNATSourceCGNATSummary(occ); out != "" {
		fmt.Print(out)
	}
}
