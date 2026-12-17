// Package sysinfo provides shared host-system information renderers.
package sysinfo

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// cpuSample is one parsed aggregate "cpu " line from /proc/stat.
// Fields are jiffies in kernel order; guest/guestNice are already
// included in user/nice by the kernel and are not double-counted.
type cpuSample struct {
	user, nice, system, idle, iowait, irq, softirq, steal float64
}

func (s cpuSample) total() float64 {
	return s.user + s.nice + s.system + s.idle + s.iowait + s.irq + s.softirq + s.steal
}
func (s cpuSample) busy() float64 { return s.user + s.nice }
func (s cpuSample) sys() float64  { return s.system + s.irq + s.softirq }

// parseCPUSample parses the aggregate cpu line; extra fields beyond
// steal are ignored, missing trailing fields stay zero.
func parseCPUSample(data []byte) (cpuSample, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuSample{}, false
		}
		vals := make([]float64, 8)
		for i := 0; i < 8 && 1+i < len(fields); i++ {
			v, err := strconv.ParseFloat(fields[1+i], 64)
			if err != nil {
				return cpuSample{}, false
			}
			vals[i] = v
		}
		return cpuSample{user: vals[0], nice: vals[1], system: vals[2], idle: vals[3], iowait: vals[4], irq: vals[5], softirq: vals[6], steal: vals[7]}, true
	}
	return cpuSample{}, false
}

// cpuPercents renders interval percentages from two samples. All
// fields are in the denominator; iowait/steal count toward neither
// bucket but dilute both, matching top's interval view.
func cpuPercents(a, b cpuSample) (userPct, sysPct, idlePct float64) {
	u, s, i, _ := cpuPercentsValid(a, b)
	return u, s, i
}

func cpuPercentsValid(a, b cpuSample) (userPct, sysPct, idlePct float64, ok bool) {
	dt := b.total() - a.total()
	if dt <= 0 {
		return 0, 0, 0, false
	}
	return (b.busy() - a.busy()) / dt * 100, (b.sys() - a.sys()) / dt * 100, (b.idle - a.idle) / dt * 100, true
}

var (
	readProcStat = func() ([]byte, error) { return os.ReadFile("/proc/stat") }
	cpuSleep     = func(d time.Duration) { time.Sleep(d) }
)

// cpuInterval is the sampling interval for the CPU delta.
const cpuInterval = 500 * time.Millisecond

func sampleCPUInterval() (userPct, sysPct, idlePct float64, ok bool) {
	first, err := readProcStat()
	if err != nil {
		return 0, 0, 0, false
	}
	a, ok := parseCPUSample(first)
	if !ok {
		return 0, 0, 0, false
	}
	cpuSleep(cpuInterval)
	second, err := readProcStat()
	if err != nil {
		return 0, 0, 0, false
	}
	b, ok := parseCPUSample(second)
	if !ok {
		return 0, 0, 0, false
	}
	return cpuPercentsValid(a, b)
}

// WriteProcessesSummary writes the Junos-style process summary shared by the
// embedded and remote CLIs. psOutput is captured by each caller's bounded
// process-execution path.
func WriteProcessesSummary(w io.Writer, psOutput []byte) {
	loadAvg := "0.00, 0.00, 0.00"
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			loadAvg = fmt.Sprintf("%s, %s, %s", fields[0], fields[1], fields[2])
		}
	}

	uptimeStr := ""
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 1 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				days := int(secs) / 86400
				hours := (int(secs) % 86400) / 3600
				mins := (int(secs) % 3600) / 60
				if days > 0 {
					uptimeStr = fmt.Sprintf("up %d+%02d:%02d", days, hours, mins)
				} else {
					uptimeStr = fmt.Sprintf("up %02d:%02d", hours, mins)
				}
			}
		}
	}

	var memTotal, memFree, memAvailable, memBuffers, memCached, swapTotal, swapFree uint64
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, _ := strconv.ParseUint(fields[1], 10, 64)
			val *= 1024
			switch strings.TrimSuffix(fields[0], ":") {
			case "MemTotal":
				memTotal = val
			case "MemFree":
				memFree = val
			case "MemAvailable":
				memAvailable = val
			case "Buffers":
				memBuffers = val
			case "Cached":
				memCached = val
			case "SwapTotal":
				swapTotal = val
			case "SwapFree":
				swapFree = val
			}
		}
	}
	memUsed := memTotal - memFree - memBuffers - memCached
	if memTotal < memFree+memBuffers+memCached {
		memUsed = memTotal - memAvailable
	}

	userPct, sysPct, idlePct, cpuOK := sampleCPUInterval()

	var running, sleeping, stopped, zombie int
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			if _, err := strconv.Atoi(entry.Name()); err != nil {
				continue
			}
			data, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
			if err != nil {
				continue
			}
			line := string(data)
			idx := strings.LastIndex(line, ") ")
			if idx < 0 || idx+2 >= len(line) {
				continue
			}
			switch line[idx+2 : idx+3] {
			case "R":
				running++
			case "S", "D", "I":
				sleeping++
			case "T", "t":
				stopped++
			case "Z":
				zombie++
			}
		}
	}
	totalTasks := running + sleeping + stopped + zombie

	fmt.Fprintf(w, "load averages: %s  %s    %s\n", loadAvg, uptimeStr, time.Now().Format("15:04:05"))
	fmt.Fprintf(w, "%d processes: %d running, %d sleeping, %d stopped, %d zombie\n",
		totalTasks, running, sleeping, stopped, zombie)
	if cpuOK {
		fmt.Fprintf(w, "CPU: %.1f%% user, %.1f%% system, %.1f%% idle\n", userPct, sysPct, idlePct)
	} else {
		fmt.Fprintln(w, "CPU: unavailable (interval sampling failed)")
	}
	fmt.Fprintf(w, "Mem: %s Active, %s Buf, %s Cached, %s Free\n",
		formatBytes(memUsed), formatBytes(memBuffers), formatBytes(memCached), formatBytes(memFree))
	fmt.Fprintf(w, "Swap: %s Total, %s Free\n\n", formatBytes(swapTotal), formatBytes(swapFree))

	lines := strings.Split(strings.TrimSpace(string(psOutput)), "\n")
	fmt.Fprintln(w, "  PID USERNAME    PRI NICE   SIZE    RES STATE   TIME    WCPU COMMAND")
	limit := 20
	if len(lines)-1 < limit {
		limit = len(lines) - 1
	}
	for i := 1; i <= limit; i++ {
		prefix, comm, ok := parsePSProcessRow(lines[i])
		if !ok {
			continue
		}
		vsz, _ := strconv.ParseUint(prefix[4], 10, 64)
		rss, _ := strconv.ParseUint(prefix[5], 10, 64)
		fmt.Fprintf(w, "%5s %-11s %4s %4s %7s %7s %-7s %8s %6s%% %s\n",
			prefix[0], prefix[1], prefix[2], prefix[3],
			formatBytes(vsz*1024), formatBytes(rss*1024), prefix[6], prefix[7], prefix[8], comm)
	}
}

// parsePSProcessRow consumes the nine fixed ps prefix columns
// (pid, user, pri, ni, vsz, rss, stat, time, pcpu) and returns the remainder of
// the line as the full COMMAND (comm) value so multiword process names such as
// "worker east" or "tmux: server" are never truncated (#19778).
func parsePSProcessRow(line string) (prefix [9]string, comm string, ok bool) {
	i, n := 0, len(line)
	for col := range prefix {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		if i == start {
			return prefix, "", false
		}
		prefix[col] = line[start:i]
	}
	comm = strings.TrimSpace(line[i:])
	if comm == "" {
		return prefix, "", false
	}
	return prefix, comm, true
}

func formatBytes(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}
