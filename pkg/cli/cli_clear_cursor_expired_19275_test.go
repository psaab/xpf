package cli

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/dataplane"
)

type cliCursorExpiryDP19275 struct {
	*dataplane.Manager

	v4Order []dataplane.SessionKey
	v4Vals  map[dataplane.SessionKey]dataplane.SessionValue
	v6Order []dataplane.SessionKeyV6
	v6Vals  map[dataplane.SessionKeyV6]dataplane.SessionValueV6

	expireOnCall int
	alwaysExpire bool
	v4FromCalls  int
	v6FromCalls  int
}

func newCLICursorExpiryDP19275(nV4, nV6 int) *cliCursorExpiryDP19275 {
	d := &cliCursorExpiryDP19275{
		Manager: dataplane.New(),
		v4Vals:  make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6Vals:  make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}
	for i := 1; i <= nV4; i++ {
		var k dataplane.SessionKey
		binary.BigEndian.PutUint32(k.SrcIP[:], 0x0a000000|uint32(i))
		k.Protocol = 6
		k.SrcPort = uint16(10000 + i)
		d.v4Order = append(d.v4Order, k)
		d.v4Vals[k] = dataplane.SessionValue{}
	}
	for i := 1; i <= nV6; i++ {
		var k dataplane.SessionKeyV6
		binary.BigEndian.PutUint32(k.SrcIP[12:], uint32(i))
		k.Protocol = 6
		k.SrcPort = uint16(20000 + i)
		d.v6Order = append(d.v6Order, k)
		d.v6Vals[k] = dataplane.SessionValueV6{}
	}
	return d
}

func (d *cliCursorExpiryDP19275) IsLoaded() bool { return true }

func (d *cliCursorExpiryDP19275) IterateSessionsFrom(cursor *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.v4FromCalls++
	if d.alwaysExpire || (d.expireOnCall > 0 && d.v4FromCalls == d.expireOnCall) {
		return dataplane.ErrSessionCursorExpired
	}
	start := 0
	if cursor != nil {
		found := false
		for i, k := range d.v4Order {
			if k == *cursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return dataplane.ErrSessionCursorExpired
		}
	}
	for _, k := range d.v4Order[start:] {
		if !fn(k, d.v4Vals[k]) {
			return nil
		}
	}
	return nil
}

func (d *cliCursorExpiryDP19275) IterateSessionsV6From(cursor *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.v6FromCalls++
	if d.alwaysExpire || (d.expireOnCall > 0 && d.v6FromCalls == d.expireOnCall) {
		return dataplane.ErrSessionCursorExpired
	}
	start := 0
	if cursor != nil {
		found := false
		for i, k := range d.v6Order {
			if k == *cursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return dataplane.ErrSessionCursorExpired
		}
	}
	for _, k := range d.v6Order[start:] {
		if !fn(k, d.v6Vals[k]) {
			return nil
		}
	}
	return nil
}

func (d *cliCursorExpiryDP19275) DeleteSession(k dataplane.SessionKey) error {
	if _, ok := d.v4Vals[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(d.v4Vals, k)
	for i, existing := range d.v4Order {
		if existing == k {
			d.v4Order = append(d.v4Order[:i], d.v4Order[i+1:]...)
			break
		}
	}
	return nil
}

func (d *cliCursorExpiryDP19275) DeleteSessionV6(k dataplane.SessionKeyV6) error {
	if _, ok := d.v6Vals[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(d.v6Vals, k)
	for i, existing := range d.v6Order {
		if existing == k {
			d.v6Order = append(d.v6Order[:i], d.v6Order[i+1:]...)
			break
		}
	}
	return nil
}

func TestCLIClearFilteredRecoversFromCursorExpiry19275(t *testing.T) {
	origBatch := cliClearFilteredBatch
	cliClearFilteredBatch = 4
	t.Cleanup(func() { cliClearFilteredBatch = origBatch })

	t.Run("recovers cleanly when anchor expires mid-clear", func(t *testing.T) {
		dp := newCLICursorExpiryDP19275(12, 12)
		dp.expireOnCall = 2
		c := newClearCLI(t, dp)

		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleClearSecurity([]string{"flow", "session", "protocol", "tcp"})
		})
		if callErr != nil {
			t.Fatalf("handleClearSecurity: %v", callErr)
		}
		if strings.Contains(out, "WARNING") {
			t.Fatalf("unexpected WARNING after anchor-expiry recovery:\n%s", out)
		}
		if len(dp.v4Vals) != 0 || len(dp.v6Vals) != 0 {
			t.Fatalf("remaining sessions = (%d, %d), want (0, 0)", len(dp.v4Vals), len(dp.v6Vals))
		}
	})

	t.Run("terminates boundedly on persistent cursor expiry", func(t *testing.T) {
		dp := newCLICursorExpiryDP19275(8, 8)
		dp.alwaysExpire = true
		c := newClearCLI(t, dp)

		var callErr error
		out := captureStdout(t, func() {
			callErr = c.handleClearSecurity([]string{"flow", "session", "protocol", "tcp"})
		})
		if callErr != nil {
			t.Fatalf("handleClearSecurity: %v", callErr)
		}
		if !strings.Contains(out, "WARNING") {
			t.Fatalf("expected WARNING on persistent cursor expiry:\n%s", out)
		}
		if dp.v4FromCalls != maxCLIClearCursorExpiredRetries || dp.v6FromCalls != maxCLIClearCursorExpiredRetries {
			t.Fatalf("fromCalls = (%d, %d), want (%d, %d)", dp.v4FromCalls, dp.v6FromCalls, maxCLIClearCursorExpiredRetries, maxCLIClearCursorExpiredRetries)
		}
	})
}
