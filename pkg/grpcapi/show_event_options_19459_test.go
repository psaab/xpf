package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestShowEventOptionsWarnsOnNonExecutableCommands19459(t *testing.T) {
	const (
		secretDeactivate = "GRPC-SHOW-SECRET-DEACT-19459"
		secretSplitURL   = "GRPC-SHOW-SECRET-SPLITURL-19459"
		secretSNMPComm   = "GRPC-SHOW-SECRET-SNMPCOMM-19459"
		secretSNMPTrap   = "GRPC-SHOW-SECRET-SNMPTRAP-19459"
		secretGroupTrap  = "GRPC-SHOW-SECRET-GRPTRAP-19459"
		secretADPass     = "GRPC-SHOW-SECRET-ADPASS-19459"
		secretRPMURL     = "GRPC-SHOW-SECRET-RPMURL-19459"
	)
	src := `
event-options {
    policy p-bad {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    "deactivate security ike policy p1 pre-shared-key ascii-text ` + secretDeactivate + `";
                    "set security dynamic-address feed-server fs1 url https://user:HEAD ` + secretSplitURL + `@feeds.example/list";
                    "snmp community ` + secretSNMPComm + ` authorization read-only";
                    "snmp trap-group ` + secretSNMPTrap + ` targets 192.0.2.1";
                    "groups g1 snmp trap-group ` + secretGroupTrap + `";
                    "services user-identification active-directory-access domain d1 user-password ` + secretADPass + `";
                    "rpm probe p1 test t1 target \"https://user:` + secretRPMURL + `@probe.example/list\"";
                }
            }
        }
    }
    policy p-ok {
        events ping_test_failed;
        then {
            change-configuration {
                commands "set system host-name ok";
            }
        }
    }
}
`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	var buf strings.Builder
	(&Server{}).showEventOptions(cfg, &buf)
	out := buf.String()

	for _, secret := range []string{
		secretDeactivate, secretSplitURL, secretSNMPComm,
		secretSNMPTrap, secretGroupTrap, secretADPass, secretRPMURL,
	} {
		if strings.Contains(out, secret) {
			t.Errorf("gRPC show event-options leaked secret %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "Warning: remediation non-executable") {
		t.Errorf("gRPC show event-options missing non-executable warning:\n%s", out)
	}
	if !strings.Contains(out, config.SecretDataPlaceholder) {
		t.Errorf("gRPC show event-options missing redacted placeholder:\n%s", out)
	}
	parts := strings.Split(out, "Policy: p-ok")
	if len(parts) != 2 {
		t.Fatalf("expected Policy: p-ok section in output:\n%s", out)
	}
	if strings.Contains(parts[1], "Warning: remediation non-executable") {
		t.Errorf("gRPC show event-options printed non-executable warning for valid p-ok:\n%s", parts[1])
	}
}
