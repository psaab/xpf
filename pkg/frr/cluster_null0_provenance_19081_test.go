package frr

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const clusterNull0ActiveV4JSON19081 = `{
	"0.0.0.0/0": [{
		"prefix": "0.0.0.0/0",
		"protocol": "static",
		"vrfId": 0,
		"vrfName": "default",
		"selected": true,
		"destSelected": true,
		"distance": 250,
		"metric": 0,
		"installed": true,
		"tag": 2500,
		"table": 254,
		"nexthops": [{"flags": 1, "fib": true, "unreachable": true, "blackhole": true, "active": true}]
	}]
}`

const clusterNull0ActiveV6JSON19081 = `{
	"::/0": [{
		"prefix": "::/0",
		"protocol": "static",
		"vrfId": 0,
		"vrfName": "default",
		"selected": true,
		"destSelected": true,
		"distance": 250,
		"metric": 0,
		"installed": true,
		"tag": 2500,
		"table": 254,
		"nexthops": [{"flags": 1, "fib": true, "unreachable": true, "blackhole": true, "active": true}]
	}]
}`

const operatorDiscardWinsV4JSON19081 = `{
	"0.0.0.0/0": [
		{
			"prefix": "0.0.0.0/0",
			"protocol": "static",
			"vrfId": 0,
			"vrfName": "default",
			"selected": true,
			"destSelected": true,
			"distance": 5,
			"metric": 0,
			"installed": true,
			"table": 254,
			"nexthops": [{"flags": 1, "fib": true, "unreachable": true, "blackhole": true, "active": true}]
		},
		{
			"prefix": "0.0.0.0/0",
			"protocol": "static",
			"vrfId": 0,
			"vrfName": "default",
			"selected": false,
			"distance": 250,
			"metric": 0,
			"installed": false,
			"tag": 2500,
			"table": 254,
			"nexthops": [{"unreachable": true, "blackhole": true, "active": true}]
		}
	]
}`

const operatorRejectWinsV6JSON19081 = `{
	"::/0": [
		{
			"prefix": "::/0",
			"protocol": "static",
			"vrfName": "default",
			"selected": true,
			"destSelected": true,
			"distance": 5,
			"metric": 0,
			"installed": true,
			"table": 254,
			"nexthops": [{"fib": true, "unreachable": true, "reject": true, "active": true}]
		},
		{
			"prefix": "::/0",
			"protocol": "static",
			"vrfName": "default",
			"selected": false,
			"distance": 250,
			"metric": 0,
			"installed": false,
			"tag": 2500,
			"table": 254,
			"nexthops": [{"unreachable": true, "blackhole": true, "active": true}]
		}
	]
}`

// Covering-discard-resolved default static (#19050 / #19081):
// `0.0.0.0/0 next-hop 192.0.2.1` (AD 5, untagged) resolved recursively through
// `192.0.2.0/23 discard`, which zebra installs as `blackhole default proto
// static metric 20` — bit-for-bit identical in netlink to the cluster Null0.
const coveringDiscardResolvedDefaultV4JSON19081 = `{
	"0.0.0.0/0": [
		{
			"prefix": "0.0.0.0/0",
			"protocol": "static",
			"vrfName": "default",
			"selected": true,
			"destSelected": true,
			"distance": 5,
			"metric": 0,
			"installed": true,
			"table": 254,
			"nexthops": [
				{"ip": "192.0.2.1", "active": true, "recursive": true},
				{"fib": true, "unreachable": true, "blackhole": true, "active": true}
			]
		},
		{
			"prefix": "0.0.0.0/0",
			"protocol": "static",
			"vrfName": "default",
			"selected": false,
			"distance": 250,
			"metric": 0,
			"installed": false,
			"tag": 2500,
			"table": 254,
			"nexthops": [{"unreachable": true, "blackhole": true, "active": true}]
		}
	]
}`

const kernelManualBlackholeV4JSON19081 = `{
	"0.0.0.0/0": [{
		"prefix": "0.0.0.0/0",
		"protocol": "kernel",
		"vrfName": "default",
		"selected": true,
		"installed": true,
		"distance": 0,
		"table": 254,
		"nexthops": [{"fib": true, "unreachable": true, "blackhole": true, "active": true}]
	}]
}`

func TestClusterNull0DefaultInstalled19081(t *testing.T) {
	tests := []struct {
		name    string
		family  int
		cmd     string
		payload string
		err     error
		want    bool
		wantErr bool
	}{
		{
			name:    "genuine v4 cluster Null0 installed",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: clusterNull0ActiveV4JSON19081,
			want:    true,
		},
		{
			name:    "genuine v6 cluster Null0 installed",
			family:  unix.AF_INET6,
			cmd:     "show ipv6 route ::/0 json",
			payload: clusterNull0ActiveV6JSON19081,
			want:    true,
		},
		{
			name:   "genuine v4 cluster Null0 selected mid-ACK before installed flips",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"type": "blackhole"}]
			}]}`,
			want: true,
		},
		{
			name:   "nested default VRF shape accepted",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"default": {"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"blackhole": true}]
			}]}}`,
			want: true,
		},
		{
			name:    "operator v4 static discard wins over cluster Null0",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: operatorDiscardWinsV4JSON19081,
			want:    false,
		},
		{
			name:    "operator v6 static reject wins over cluster Null0",
			family:  unix.AF_INET6,
			cmd:     "show ipv6 route ::/0 json",
			payload: operatorRejectWinsV6JSON19081,
			want:    false,
		},
		{
			name:    "covering discard resolved default static is not cluster Null0",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: coveringDiscardResolvedDefaultV4JSON19081,
			want:    false,
		},
		{
			name:    "manual kernel blackhole default is not cluster Null0",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: kernelManualBlackholeV4JSON19081,
			want:    false,
		},
		{
			name:   "isolated tag check: distance 250 with missing tag rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "table": 254,
				"nexthops": [{"unreachable": true, "blackhole": true}]
			}]}`,
			want: false,
		},
		{
			name:   "isolated tag check: distance 250 with wrong tag 2501 rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2501, "table": 254,
				"nexthops": [{"unreachable": true, "blackhole": true}]
			}]}`,
			want: false,
		},
		{
			name:   "isolated distance check: tag 2500 with distance 5 rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 5, "tag": 2500, "table": 254,
				"nexthops": [{"unreachable": true, "blackhole": true}]
			}]}`,
			want: false,
		},
		{
			name:   "isolated main-table check: flat 0.0.0.0/0 in table 100 rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 100, "vrfName": "default",
				"nexthops": [{"unreachable": true, "blackhole": true}]
			}]}`,
			want: false,
		},
		{
			name:   "isolated vrfName check: flat 0.0.0.0/0 in vrfName vrf-blue rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254, "vrfName": "vrf-blue",
				"nexthops": [{"unreachable": true, "blackhole": true}]
			}]}`,
			want: false,
		},
		{
			name:   "isolated vrf check: flat 0.0.0.0/0 in vrf vrf-blue rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254, "vrf": "vrf-blue",
				"nexthops": [{"unreachable": true, "blackhole": true}]
			}]}`,
			want: false,
		},
		{
			name:   "nested non-default VRF tagged route ignored",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"vrf-blue": {"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 100, "vrfName": "vrf-blue",
				"nexthops": [{"blackhole": true}]
			}]}}`,
			want: false,
		},
		{
			name:   "reject nexthop rejected even with tag 2500 and distance 250",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"unreachable": true, "reject": true}]
			}]}`,
			want: false,
		},
		{
			name:   "adminProhibited nexthop rejected even with tag 2500 and distance 250",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"unreachable": true, "adminProhibited": true}]
			}]}`,
			want: false,
		},
		{
			name:   "bare unreachable nexthop without blackhole rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"unreachable": true}]
			}]}`,
			want: false,
		},
		{
			name:   "mixed blackhole plus interface-only nexthops rejected",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"unreachable": true, "blackhole": true}, {"interfaceName": "eth0"}]
			}]}`,
			want: false,
		},
		{
			name:   "unicast gateway nexthop rejected even with tag 2500",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": [{"ip": "192.0.2.1"}]
			}]}`,
			want: false,
		},
		{
			name:   "empty nexthops rejected even with tag 2500",
			family: unix.AF_INET,
			cmd:    "show ip route 0.0.0.0/0 json",
			payload: `{"0.0.0.0/0": [{
				"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
				"distance": 250, "tag": 2500, "table": 254,
				"nexthops": []
			}]}`,
			want: false,
		},
		{
			name:    "empty stdout returns false without error",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: "   \n",
			want:    false,
		},
		{
			name:    "empty table JSON returns false without error",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: `{}`,
			want:    false,
		},
		{
			name:    "non-JSON zebra text fails closed",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: "% Network not in table\n",
			want:    false,
			wantErr: true,
		},
		{
			name:    "vtysh error fails closed",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			err:     errors.New("zebra unreachable"),
			want:    false,
			wantErr: true,
		},
		{
			name:    "malformed JSON fails closed",
			family:  unix.AF_INET,
			cmd:     "show ip route 0.0.0.0/0 json",
			payload: `{bad json`,
			want:    false,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeExecutor{
				vtyshResp: map[string]string{},
				vtyshErr:  tc.err,
			}
			if tc.err == nil {
				fake.vtyshResp[tc.cmd] = tc.payload
			}
			m := &Manager{exec: fake}
			got, err := m.ClusterNull0DefaultInstalled19081(context.Background(), tc.family)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ClusterNull0DefaultInstalled19081() err = %v, wantErr=%v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("ClusterNull0DefaultInstalled19081() = %v, want %v", got, tc.want)
			}
		})
	}
}

type deadlineCaptureExecutor19081 struct {
	fakeExecutor
	calls    int
	deadline time.Time
	hasDL    bool
}

func (e *deadlineCaptureExecutor19081) Vtysh(ctx context.Context, cmd string) (string, error) {
	e.calls++
	e.deadline, e.hasDL = ctx.Deadline()
	return e.fakeExecutor.Vtysh(ctx, cmd)
}

func TestClusterNull0ManagerLifecycleAndBounds19081(t *testing.T) {
	// nil Manager receiver must return (false, nil) safely.
	var nilMgr *Manager
	if ok, err := nilMgr.ClusterNull0DefaultInstalled19081(context.Background(), unix.AF_INET); ok || err != nil {
		t.Fatalf("nil Manager ClusterNull0DefaultInstalled19081 = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := nilMgr.ClusterNull0DefaultInstalledForLifetime19081(unix.AF_INET); ok || err != nil {
		t.Fatalf("nil Manager ClusterNull0DefaultInstalledForLifetime19081 = (%v, %v), want (false, nil)", ok, err)
	}

	// Pre-cancelled context must fail closed without invoking Vtysh.
	capExec := &deadlineCaptureExecutor19081{
		fakeExecutor: fakeExecutor{vtyshResp: map[string]string{"show ip route 0.0.0.0/0 json": clusterNull0ActiveV4JSON19081}},
	}
	m := NewForTest(t.TempDir()+"/frr.conf", capExec)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := m.ClusterNull0DefaultInstalled19081(cancelled, unix.AF_INET); ok || err == nil {
		t.Fatalf("cancelled ctx = (%v, %v), want (false, non-nil err)", ok, err)
	}
	if capExec.calls != 0 {
		t.Fatalf("cancelled ctx invoked Vtysh %d times, want 0", capExec.calls)
	}

	// Active Manager must attach a bounded deadline (<= clusterNull0QueryTimeout19081).
	before := time.Now()
	ok, err := m.ClusterNull0DefaultInstalledForLifetime19081(unix.AF_INET)
	if err != nil || !ok {
		t.Fatalf("active Manager query = (%v, %v), want (true, nil)", ok, err)
	}
	if !capExec.hasDL {
		t.Fatal("Vtysh query context had no deadline")
	}
	if rem := capExec.deadline.Sub(before); rem <= 0 || rem > clusterNull0QueryTimeout19081+time.Second {
		t.Fatalf("Vtysh deadline offset = %v, want in (0, %v]", rem, clusterNull0QueryTimeout19081)
	}

	// Stopped Manager must fail closed via lifetimeCtx without invoking Vtysh.
	callsBeforeStop := capExec.calls
	m.Stop()
	if ok, err := m.ClusterNull0DefaultInstalledForLifetime19081(unix.AF_INET); ok || err == nil {
		t.Fatalf("stopped Manager query = (%v, %v), want (false, non-nil err)", ok, err)
	}
	if capExec.calls != callsBeforeStop {
		t.Fatalf("stopped Manager invoked Vtysh (%d -> %d), want 0 new calls", callsBeforeStop, capExec.calls)
	}
}
