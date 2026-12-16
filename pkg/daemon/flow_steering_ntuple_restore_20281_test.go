package daemon

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/sys/unix"
)

func TestFlowSteeringRestoresNtupleFeatureBit20281(t *testing.T) {
	countOp := func(calls []fakeNICCall, op, iface string) int {
		n := 0
		for _, c := range calls {
			if c.op == op && c.iface == iface {
				n++
			}
		}
		return n
	}

	t.Run("disable_restores_only_initially_off_interface_after_rule_delete", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		// ge-0-0-1 starts OFF (needsEnable=true); ge-0-0-2 starts ON (needsEnable=false).
		nic.setSupported("ge-0-0-1", 2, true)
		nic.setSupported("ge-0-0-2", 2, false)

		now := time.Date(2026, 12, 16, 10, 20, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1", "ge-0-0-2"})

		bindings := append(makeBoundBindings("ge-0-0-1", 2), makeBoundBindings("ge-0-0-2", 2)...)
		status = healthyStatus(bindings, []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 41001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 41002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(bindings, []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 41001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 41002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("expected 1 rule on ge-0-0-1, got %d", got)
		}

		// Disable balancer -> next tick deletes rule FIRST, then disables rx-ntuple-filter
		// on ge-0-0-1 ONLY (ge-0-0-2 was already ON before xpfd and must stay untouched).
		b.Reconcile(false, 2, []string{"ge-0-0-1", "ge-0-0-2"})
		b.tick(context.Background())

		calls := nic.snapshotCalls()
		if got := countOp(calls, "disable", "ge-0-0-1"); got != 1 {
			t.Fatalf("expected ge-0-0-1 disable=1, got %d (calls=%+v)", got, calls)
		}
		if got := countOp(calls, "disable", "ge-0-0-2"); got != 0 {
			t.Fatalf("initially-on ge-0-0-2 must never be disabled, got %d", got)
		}
		// Verify delete occurred strictly before disable on ge-0-0-1.
		delIdx, disIdx := -1, -1
		for i, c := range calls {
			if c.iface == "ge-0-0-1" && c.op == "delete" {
				delIdx = i
			}
			if c.iface == "ge-0-0-1" && c.op == "disable" {
				disIdx = i
			}
		}
		if delIdx < 0 || disIdx < 0 || delIdx >= disIdx {
			t.Fatalf("expected rule delete before ntuple disable: delIdx=%d disIdx=%d", delIdx, disIdx)
		}
	})

	t.Run("interface_release_and_shutdown_restore_only_owned_bit", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, true)
		nic.setSupported("ge-0-0-2", 2, true)
		nic.setSupported("ge-0-0-3", 2, false) // already on

		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return healthyStatus(nil, nil), nil
		})
		b.Reconcile(true, 2, []string{"ge-0-0-1", "ge-0-0-2", "ge-0-0-3"})
		b.tick(context.Background())

		// Release ge-0-0-1 from allowlist -> restores ge-0-0-1 only.
		b.Reconcile(true, 2, []string{"ge-0-0-2", "ge-0-0-3"})
		b.tick(context.Background())

		calls := nic.snapshotCalls()
		if countOp(calls, "disable", "ge-0-0-1") != 1 || countOp(calls, "disable", "ge-0-0-2") != 0 || countOp(calls, "disable", "ge-0-0-3") != 0 {
			t.Fatalf("unexpected disable counts after release: %+v", calls)
		}

		// Shutdown -> restores ge-0-0-2 within budget, leaves initially-on ge-0-0-3 untouched.
		if !b.StopWithBudget(time.Second) {
			t.Fatal("StopWithBudget returned false")
		}
		calls = nic.snapshotCalls()
		if countOp(calls, "disable", "ge-0-0-2") != 1 || countOp(calls, "disable", "ge-0-0-3") != 0 {
			t.Fatalf("unexpected disable counts after StopWithBudget: %+v", calls)
		}
	})

	t.Run("ioctl_mid_probe_failure_rolls_back_off_to_on_transition", func(t *testing.T) {
		active := false
		var sfeaturesReqs []uint32

		nic := &ioctlFlowSteerNIC{
			ioctlFn: func(_ string, payload []byte) (uintptr, error) {
				cmd := binary.NativeEndian.Uint32(payload[0:4])
				switch cmd {
				case ethtoolGSSetInfo:
					binary.NativeEndian.PutUint64(payload[ethtoolSSetInfoMaskOff:ethtoolSSetInfoMaskOff+8], uint64(1)<<ethSSFeatures)
					binary.NativeEndian.PutUint32(payload[ethtoolSSetInfoDataOff:ethtoolSSetInfoDataOff+4], 1)
					return 0, nil
				case ethtoolGStrings:
					copy(payload[ethtoolGStringsDataOff:], ntupleFeatureName)
					return 0, nil
				case ethtoolGFeatures:
					base := ethtoolGFeaturesHdrSize
					binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatAvailOff:base+ethtoolGFeatAvailOff+4], 1)
					if active {
						binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatActiveOff:base+ethtoolGFeatActiveOff+4], 1)
					} else {
						binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatActiveOff:base+ethtoolGFeatActiveOff+4], 0)
					}
					return 0, nil
				case ethtoolSFeatures:
					base := ethtoolSFeaturesHdrSize
					req := binary.NativeEndian.Uint32(payload[base+ethtoolSFeatReqOff : base+ethtoolSFeatReqOff+4])
					sfeaturesReqs = append(sfeaturesReqs, req)
					active = (req & 1) != 0
					return 0, nil
				case ethtoolGRxClsRlCnt:
					// Fail after SFEATURES turned the bit on.
					return 0, unix.EOPNOTSUPP
				default:
					return 0, unix.EOPNOTSUPP
				}
			},
		}

		status, err := nic.probeAndEnableNtuple(context.Background(), "ge-0-0-1", nil)
		if status != flowSteerProbeUnsupportedPermanent || err == nil {
			t.Fatalf("probeAndEnableNtuple = (%v, %v), want UnsupportedPermanent", status, err)
		}
		if active {
			t.Fatal("rx-ntuple-filter remained ON after mid-probe GRXCLSRLCNT failure")
		}
		if len(sfeaturesReqs) != 2 || sfeaturesReqs[0] != 1 || sfeaturesReqs[1] != 0 {
			t.Fatalf("expected SFEATURES enable(1) then rollback disable(0), got %v", sfeaturesReqs)
		}
		if nic.ntupleEnabledByUs("ge-0-0-1") {
			t.Fatal("ntupleEnabledByUs should be false after successful mid-probe rollback")
		}
	})

	t.Run("ioctl_confirm_getFeatureBit_failure_rolls_back_or_records_debt", func(t *testing.T) {
		for _, failRollback := range []bool{false, true} {
			name := "rollback_succeeds"
			if failRollback {
				name = "rollback_fails_records_debt"
			}
			t.Run(name, func(t *testing.T) {
				active := false
				gfeatCalls := 0
				sfeatCalls := 0
				nic := &ioctlFlowSteerNIC{
					ioctlFn: func(_ string, payload []byte) (uintptr, error) {
						cmd := binary.NativeEndian.Uint32(payload[0:4])
						switch cmd {
						case ethtoolGSSetInfo:
							binary.NativeEndian.PutUint64(payload[ethtoolSSetInfoMaskOff:ethtoolSSetInfoMaskOff+8], uint64(1)<<ethSSFeatures)
							binary.NativeEndian.PutUint32(payload[ethtoolSSetInfoDataOff:ethtoolSSetInfoDataOff+4], 1)
							return 0, nil
						case ethtoolGStrings:
							copy(payload[ethtoolGStringsDataOff:], ntupleFeatureName)
							return 0, nil
						case ethtoolGFeatures:
							gfeatCalls++
							if gfeatCalls == 2 {
								return 0, unix.EAGAIN
							}
							base := ethtoolGFeaturesHdrSize
							binary.NativeEndian.PutUint32(payload[base+ethtoolGFeatAvailOff:base+ethtoolGFeatAvailOff+4], 1)
							return 0, nil
						case ethtoolSFeatures:
							sfeatCalls++
							base := ethtoolSFeaturesHdrSize
							req := binary.NativeEndian.Uint32(payload[base+ethtoolSFeatReqOff : base+ethtoolSFeatReqOff+4])
							if sfeatCalls == 2 && failRollback {
								return 0, unix.EBUSY
							}
							active = (req & 1) != 0
							return 0, nil
						default:
							return 0, unix.EOPNOTSUPP
						}
					},
				}

				status, err := nic.probeAndEnableNtuple(context.Background(), "ge-0-0-1", nil)
				if status != flowSteerProbeTransientFail || err == nil {
					t.Fatalf("probeAndEnableNtuple = (%v, %v), want TransientFail", status, err)
				}
				if sfeatCalls != 2 {
					t.Fatalf("expected 2 SFEATURES calls (enable + rollback), got %d", sfeatCalls)
				}
				if failRollback {
					if !nic.ntupleEnabledByUs("ge-0-0-1") {
						t.Fatal("expected ntupleEnabledByUs=true when rollback SFEATURES fails")
					}
				} else {
					if active || nic.ntupleEnabledByUs("ge-0-0-1") {
						t.Fatalf("expected active=false and owned=false after rollback, got active=%v owned=%v",
							active, nic.ntupleEnabledByUs("ge-0-0-1"))
					}
				}
			})
		}
	})
}
