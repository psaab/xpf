package networkd

import (
	"strings"
	"testing"
)

func TestGenerateNetdevBalanceXorAnd8023adSysPrio_20932(t *testing.T) {
	m := New()

	xorGot := m.generateNetdev(InterfaceConfig{
		Name:               "ae0",
		IsBond:             true,
		BondMode:           "balance-xor",
		LACPRate:           "fast",
		LACPSystemPriority: 4096,
		MinLinks:           2,
	})
	for _, want := range []string{"Mode=balance-xor\n", "MIIMonitorSec=100ms\n", "TransmitHashPolicy=layer3+4\n", "MinLinks=2\n"} {
		if !strings.Contains(xorGot, want) {
			t.Errorf("balance-xor netdev missing %q:\n%s", want, xorGot)
		}
	}
	for _, forbid := range []string{"LACPTransmitRate=", "AdActorSystemPriority="} {
		if strings.Contains(xorGot, forbid) {
			t.Errorf("balance-xor netdev must not contain %q:\n%s", forbid, xorGot)
		}
	}

	lacpGot := m.generateNetdev(InterfaceConfig{
		Name:               "ae1",
		IsBond:             true,
		BondMode:           "802.3ad",
		LACPRate:           "slow",
		LACPSystemPriority: 4096,
		MinLinks:           2,
	})
	for _, want := range []string{"Mode=802.3ad\n", "MIIMonitorSec=100ms\n", "LACPTransmitRate=slow\n", "TransmitHashPolicy=layer3+4\n", "AdActorSystemPriority=4096\n", "MinLinks=2\n"} {
		if !strings.Contains(lacpGot, want) {
			t.Errorf("802.3ad netdev missing %q:\n%s", want, lacpGot)
		}
	}
}
