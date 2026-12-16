package nfqueue

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/internal/testguard"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	harnessUDPPort = 39506
	harnessTable   = "xpf_9506_harness"
)

type trafficHarness struct {
	conn *net.UDPConn
	mu   sync.Mutex
}

var activeTraffic trafficHarness

// requireNetNS runs the current test in an isolated user/network namespace.
// Tests in the child are root in that namespace, so nftables and netlink can
// be used without host privileges. It returns true in the netns child, where
// the caller must run the test body, and false in the parent, where the
// caller must return at once: the parent only reports the child result, and
// returning normally (not t.Skip) makes a passing child report PASS.
func requireNetNS(t *testing.T) bool {
	t.Helper()
	if os.Getenv("XPF_NFQUEUE_IN_NETNS") != "" {
		bringLoopbackUp(t)
		return true
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-Urn"), self,
		"-test.run", "^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), "XPF_NFQUEUE_IN_NETNS=1")
	out, err := cmd.CombinedOutput()
	t.Logf("netns re-exec output:\n%s", out)
	testguard.RequireChildPass(t, t.Name(), out, err)
	// Success: report PASS, not Skip. A skip is indistinguishable from a
	// pass in every summary line (engineering-style "Time in tests (#8218)"
	// clause 2), so a green netns child must end by the caller returning.
	return false
}

func bringLoopbackUp(t *testing.T) {
	t.Helper()
	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find loopback: %v", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("bring loopback up: %v", err)
	}
}

// divertTestTraffic installs an inet OUTPUT queue rule for the harness UDP
// destination and opens its local receiver. The synthetic pair exercises the
// NFQUEUE transport through OUTPUT->INPUT; it deliberately does not claim the
// r4 FORWARD/iif==stN XFRM shape, which remains cluster-gated.
func divertTestTraffic(t *testing.T, queueID uint16) (func(), error) {
	bringLoopbackUp(t)
	t.Helper()
	activeTraffic.mu.Lock()
	defer activeTraffic.mu.Unlock()
	if activeTraffic.conn != nil {
		return nil, errors.New("nfqueue harness: traffic receiver already active")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: harnessUDPPort})
	if err != nil {
		return nil, fmt.Errorf("listen UDP4: %w", err)
	}
	c, err := nftables.New()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("nftables.New: %w", err)
	}
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: harnessTable})
	priority := nftables.ChainPriority(0)
	policy := nftables.ChainPolicyAccept
	chain := c.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: &priority,
		Policy:   &policy,
	})
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2, DestRegister: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(harnessUDPPort)},
			&expr.Queue{Num: queueID, Total: 1},
		},
	})
	if err := c.Flush(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("install queue rule: %w", err)
	}
	activeTraffic.conn = conn
	var once sync.Once
	release := func() {
		once.Do(func() {
			activeTraffic.mu.Lock()
			defer activeTraffic.mu.Unlock()
			c.DelTable(table)
			if err := c.Flush(); err != nil {
				t.Errorf("remove queue rule/table: %v", err)
			}
			tables, err := c.ListTables()
			if err != nil {
				t.Errorf("list ruleset after release: %v", err)
			} else if len(tables) != 0 {
				t.Errorf("ruleset not empty after release: %d tables", len(tables))
			}
		})
	}
	return release, nil
}

func closeTestReceiver() {
	activeTraffic.mu.Lock()
	defer activeTraffic.mu.Unlock()
	if activeTraffic.conn != nil {
		_ = activeTraffic.conn.Close()
		activeTraffic.conn = nil
	}
}
func sendTestDatagram(deadline time.Time) error {
	activeTraffic.mu.Lock()
	conn := activeTraffic.conn
	activeTraffic.mu.Unlock()
	if conn == nil {
		return errors.New("nfqueue harness: receiver is not active")
	}
	dialer := net.Dialer{Timeout: time.Until(deadline)}
	udp, err := dialer.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", harnessUDPPort))
	if err != nil {
		return fmt.Errorf("dial UDP4: %w", err)
	}
	defer udp.Close()
	if _, err := udp.Write([]byte("9506-nfqueue-phase0")); err != nil {
		return fmt.Errorf("write UDP4: %w", err)
	}
	return nil
}

// openTestSender opens a plain harness sender with the netns-default
// SO_SNDBUF. Callers must not hold many unverdicted datagrams through it:
// packets queued in NFQUEUE stay charged to the sending socket until a
// verdict frees them, so with the fresh-netns default (wmem_default
// 212992) a write stalls after ~141 datagrams — long before a
// multi-thousand-packet hold completes. The one harness test that holds
// that much traffic uses openMeasuredMemorySender instead (#18846);
// every other caller (M1 flow senders, M3's single held packet) keeps
// these default-buffer conditions deliberately.
func openTestSender() (net.Conn, error) {
	return net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", harnessUDPPort))
}

// errMeasuredSenderSndBuf marks only a successfully requested/read-back
// sender whose effective SO_SNDBUF is below the M2 acceptance floor.
// TestMeasureMemory9506 turns this condition into a Skip before traffic;
// inability to read wmem_max or configure/read the socket remains fatal.
var errMeasuredSenderSndBuf = errors.New("nfqueue harness: insufficient SO_SNDBUF for measured sender")

const (
	// measuredMemorySndBufRequest is the SO_SNDBUF the M2 measured
	// sender asks for: the common wmem_max ceiling. The kernel doubles
	// the requested value for its own bookkeeping, so the effective
	// buffer (what SO_SNDBUF reads back) is ~2x the request. The
	// request is capped at the host's actual wmem_max, never above it:
	// an unprivileged setsockopt past wmem_max is silently clamped,
	// and SO_SNDBUFFORCE is deliberately not used.
	measuredMemorySndBufRequest = 4194304
	// measuredMemoryMinSndBuf is the smallest effective SO_SNDBUF the
	// M2 sender accepts. The full M2 workload passed with the request
	// at 4194304 and the kernel's 8388608 effective read-back; require
	// that same tested budget so a host capped lower skips before
	// traffic instead of timing out while packets remain unverdicted.
	measuredMemoryMinSndBuf = measuredMemorySndBufRequest * 2
)

// openMeasuredMemorySender opens the sender for TestMeasureMemory9506
// (M2) only, with a send buffer sized to hold every unverdicted
// datagram M2 queues (#18846). Queued NFQUEUE skbs stay charged to the
// SENDER until verdict, so under a fresh netns's default wmem_default
// (212992) the M2 hold writes stall at ~212 KB before any assertion
// runs; the production queue fd's own 1<<22 buffers (Open) are not the
// constraint and are not touched. The buffer is requested through the
// dialer's Control (pre-connect) and again via SetWriteBuffer, then the
// effective value is read back. Socket setup/read-back errors are fatal;
// only a verified effective value below measuredMemoryMinSndBuf returns
// errMeasuredSenderSndBuf, which lets the caller Skip before traffic rather
// than stalling or silently measuring under different conditions. Do not
// route other tests through here: M1's flow senders and M3's single-held
// packet sender keep default buffers on purpose.
func openMeasuredMemorySender() (net.Conn, int, error) {
	wmemMax, err := readWmemMax()
	if err != nil {
		return nil, 0, fmt.Errorf("read /proc/sys/net/core/wmem_max: %w", err)
	}
	request := measuredMemorySndBufRequest
	if wmemMax < request {
		request = wmemMax
	}
	dialer := net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var opErr error
			if err := c.Control(func(fd uintptr) {
				opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, request)
			}); err != nil {
				return fmt.Errorf("set SO_SNDBUF within wmem_max %d: %w", wmemMax, err)
			}
			if opErr != nil {
				return fmt.Errorf("set SO_SNDBUF request %d within wmem_max %d: %w", request, wmemMax, opErr)
			}
			return nil
		},
	}
	conn, err := dialer.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", harnessUDPPort))
	if err != nil {
		return nil, 0, fmt.Errorf("dial measured sender: %w", err)
	}
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("dial measured sender: unexpected connection type %T", conn)
	}
	// SetWriteBuffer issues the same SO_SNDBUF request on the
	// connected socket; the read-back below is what is trusted.
	if err := udpConn.SetWriteBuffer(request); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("measured sender SO_SNDBUF request %d within wmem_max %d: %w", request, wmemMax, err)
	}
	effective, err := socketSndBuf(udpConn)
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("measured sender SO_SNDBUF read-back (requested %d, wmem_max %d): %w", request, wmemMax, err)
	}
	if effective < measuredMemoryMinSndBuf {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("measured sender effective SO_SNDBUF %d below required %d (requested %d, wmem_max %d): %w", effective, measuredMemoryMinSndBuf, request, wmemMax, errMeasuredSenderSndBuf)
	}
	return conn, effective, nil
}

// readWmemMax returns net.core.wmem_max, failing if its value cannot be read
// or parsed; a missing ceiling must not silently turn M2 into a skipped pass.
func readWmemMax() (int, error) {
	data, err := os.ReadFile("/proc/sys/net/core/wmem_max")
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("parse /proc/sys/net/core/wmem_max: %w", err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("invalid /proc/sys/net/core/wmem_max value %d", n)
	}
	return n, nil
}

func socketSndBuf(conn *net.UDPConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var value int
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		value, opErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	return value, opErr
}

func sendTestDatagramConn(conn net.Conn, size, index int, deadline time.Time) error {
	if conn == nil {
		return errors.New("nfqueue harness: sender is nil")
	}
	if size < 1 {
		return errors.New("nfqueue harness: invalid datagram size")
	}
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(index + i)
	}
	return sendTestPayloadConn(conn, payload, deadline)
}

func sendTestPayloadConn(conn net.Conn, payload []byte, deadline time.Time) error {
	if conn == nil {
		return errors.New("nfqueue harness: sender is nil")
	}
	if len(payload) < 1 {
		return errors.New("nfqueue harness: empty datagram")
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	n, err := conn.Write(payload)
	if err != nil {
		return err
	}
	if n != len(payload) {
		return fmt.Errorf("short UDP write: %d/%d", n, len(payload))
	}
	return nil
}

func openTestFlowSenders(count int) ([]net.Conn, error) {
	if count <= 0 {
		return nil, errors.New("nfqueue harness: flow count must be positive")
	}
	senders := make([]net.Conn, 0, count)
	for i := 0; i < count; i++ {
		conn, err := openTestSender()
		if err != nil {
			for _, sender := range senders {
				_ = sender.Close()
			}
			return nil, err
		}
		senders = append(senders, conn)
	}
	return senders, nil
}

func sendTestDatagramFlowConn(conn net.Conn, size, flow, index int, deadline time.Time) error {
	if size < 4 {
		return errors.New("nfqueue harness: flow datagram size must be at least 4")
	}
	payload := make([]byte, size)
	binary.BigEndian.PutUint32(payload[:4], uint32(flow))
	for i := 4; i < len(payload); i++ {
		payload[i] = byte(index + i)
	}
	return sendTestPayloadConn(conn, payload, deadline)
}

func awaitTestDatagram(deadline time.Time) error {
	return awaitTestDatagramPayload(deadline, "9506-nfqueue-phase0")
}

func awaitTestDatagramPayload(deadline time.Time, want string) error {
	activeTraffic.mu.Lock()
	conn := activeTraffic.conn
	activeTraffic.mu.Unlock()
	if conn == nil {
		return errors.New("nfqueue harness: receiver is not active")
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != want {
		return fmt.Errorf("unexpected UDP payload %q, want %q", buf[:n], want)
	}
	return nil
}

func assertNoTestDatagram(timeout time.Duration) error {
	activeTraffic.mu.Lock()
	conn := activeTraffic.conn
	activeTraffic.mu.Unlock()
	if conn == nil {
		return errors.New("nfqueue harness: receiver is not active")
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, unix.EAGAIN) {
			return nil
		}
		return err
	}
	return fmt.Errorf("unexpected UDP payload %q", buf[:n])
}
