package daemon

import (
	"fmt"
	"sync/atomic"
	"testing"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
)

type stubInterimPager19749 struct {
	total    int
	pageSize int
}

func (s *stubInterimPager19749) EmitNATLogInterimPaged(onPage func([]dpuserspace.NATLogEventWire) error) (uint64, uint64, error) {
	for start := 0; start < s.total; start += s.pageSize {
		end := start + s.pageSize
		if end > s.total {
			end = s.total
		}
		page := make([]dpuserspace.NATLogEventWire, 0, end-start)
		for i := start; i < end; i++ {
			page = append(page, dpuserspace.NATLogEventWire{
				Kind:         "block-active",
				PoolName:     "cgnat-pba",
				SubscriberIP: fmt.Sprintf("10.0.%d.%d", (i>>8)&0xff, i&0xff),
				ExternalIP:   "198.51.100.1",
				PortLow:      uint16(1024 + i),
				PortHigh:     uint16(1024 + i),
				TimestampNS:  1_765_750_000_000_000_000,
			})
		}
		if err := onPage(page); err != nil {
			return uint64(s.total), 0, err
		}
	}
	return uint64(s.total), 0, nil
}

func TestDaemonEmitInterimNATLogsDeliversAllPagesWithoutExporterDrops19749(t *testing.T) {
	// 5000 active blocks exceeds both a single 2048-event page AND the
	// 4096-slot async NATAttributionExporter channel capacity.
	const totalBlocks = 5000

	exp := flowexport.NewNATAttributionExporter("router", 1, 4096)
	var delivered atomic.Int64
	exp.SetSyslogHook(func(string) {
		delivered.Add(1)
	})

	d := &Daemon{
		natAttrExporter: exp,
	}
	d.emitInterimNATLogsFrom(&stubInterimPager19749{
		total:    totalBlocks,
		pageSize: 2048,
	})

	if got := delivered.Load(); got != totalBlocks {
		t.Fatalf("delivered %d interim events, want %d", got, totalBlocks)
	}
	if stats := exp.Stats(); stats.Dropped != 0 {
		t.Fatalf("exporter silently dropped %d events on >4096 interim refresh", stats.Dropped)
	}
}
