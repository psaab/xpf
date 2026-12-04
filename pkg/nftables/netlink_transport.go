package nftables

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// SO_RCVBUF and SO_SNDBUF values are doubled by Linux. Requesting 2 MiB gives
// each socket a bounded 4 MiB effective buffer, matching the maximum reported
// on the affected hosts without changing namespace or host-wide sysctls.
const netlinkSocketBufferRequest = 2 << 20
const netlinkSocketBufferEffective = 4 << 20

func newNetlinkConn(sockOpt func(*netlink.Conn) error) (*nftables.Conn, error) {
	return nftables.New(nftables.WithSockOptions(sockOpt))
}

func newBoundedNetlinkConn() (*nftables.Conn, error) {
	return newNetlinkConn(configureNetlinkSocket)
}

// newProbeNetlinkConn opens a netlink connection for small read-only probes
// (such as ProbeNFTablesAvailable). It requests the 2 MiB socket buffers on a
// best-effort basis without enforcing the 4 MiB batch-writer floor, so an
// unprivileged namespace with stock net.core.rmem_max still reaches nf_tables.
func newProbeNetlinkConn() (*nftables.Conn, error) {
	return newNetlinkConn(configureProbeNetlinkSocket)
}

func configureProbeNetlinkSocket(conn *netlink.Conn) error {
	_ = conn.SetReadBuffer(netlinkSocketBufferRequest)
	_ = conn.SetWriteBuffer(netlinkSocketBufferRequest)
	return nil
}

func configureNetlinkSocket(conn *netlink.Conn) error {
	// google/nftables v0.3.0 does not close conn when a WithSockOptions
	// callback returns an error, so close it on every error path to prevent
	// leaking open AF_NETLINK file descriptors.
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if err := conn.SetReadBuffer(netlinkSocketBufferRequest); err != nil {
		return fmt.Errorf("set nftables netlink receive buffer: %w", err)
	}
	if err := conn.SetWriteBuffer(netlinkSocketBufferRequest); err != nil {
		return fmt.Errorf("set nftables netlink send buffer: %w", err)
	}
	readBuffer, writeBuffer, err := netlinkSocketBuffers(conn)
	if err != nil {
		return fmt.Errorf("read nftables netlink socket buffers: %w", err)
	}
	if readBuffer < netlinkSocketBufferEffective || writeBuffer < netlinkSocketBufferEffective {
		return fmt.Errorf("nftables netlink buffers are too small: receive=%d send=%d, require at least %d bytes",
			readBuffer, writeBuffer, netlinkSocketBufferEffective)
	}
	ok = true
	return nil
}

func netlinkSocketBuffers(conn *netlink.Conn) (readBuffer, writeBuffer int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		readBuffer, socketErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if socketErr != nil {
			return
		}
		writeBuffer, socketErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	}); err != nil {
		return 0, 0, err
	}
	if socketErr != nil {
		return 0, 0, socketErr
	}
	return readBuffer, writeBuffer, nil
}

// hasDefiniteNetlinkRejection reports whether err (or any wrapped/joined
// child) is a send-side failure or a kernel NLMSG_ERROR rejection.
// mdlayher/netlink stores a raw syscall.Errno in OpError{Op:"receive"}.Err
// for kernel NLMSG_ERROR replies, whereas socket-level recvmsg failures wrap
// the errno in *os.SyscallError. ENOBUFS is excluded because a receive-buffer
// overflow leaves commit outcome uncertain (#12128).
func hasDefiniteNetlinkRejection(err error) bool {
	if err == nil {
		return false
	}
	if opErr, ok := err.(*netlink.OpError); ok {
		if opErr.Op == "send" || opErr.Op == "send-messages" {
			return true
		}
		if opErr.Op == "receive" && opErr.Err != nil {
			var sysErr *os.SyscallError
			if !errors.As(opErr.Err, &sysErr) {
				var errno syscall.Errno
				if errors.As(opErr.Err, &errno) && errno != syscall.ENOBUFS {
					return true
				}
			}
		}
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range joined.Unwrap() {
			if hasDefiniteNetlinkRejection(child) {
				return true
			}
		}
		return false
	}
	if unwrapped := errors.Unwrap(err); unwrapped != nil {
		return hasDefiniteNetlinkRejection(unwrapped)
	}
	return false
}

// isUncertainAckError reports whether a netlink Flush error leaves commit
// outcome uncertain: the kernel may have committed the atomic batch even
// though its ACK could not be read cleanly (#12128). Definite kernel
// rejections (NLMSG_ERROR errnos such as EINVAL/EPERM/EOPNOTSUPP/EAGAIN/
// ETIMEDOUT), send-side errors, and ErrGenerationChanged return false so
// callers do not run a readback or mask a real rejection when a prior table
// happens to match.
func isUncertainAckError(err error) bool {
	if err == nil ||
		errors.Is(err, ErrGenerationChanged) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES) ||
		hasDefiniteNetlinkRejection(err) {
		return false
	}
	if errors.Is(err, unix.ENOBUFS) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, unix.ETIMEDOUT) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// A socket-level receive syscall error (e.g. recvmsg returning an errno)
	// arrives wrapped in *os.SyscallError inside *netlink.OpError{Op:"receive"},
	// whereas a kernel NLMSG_ERROR rejection places a raw syscall.Errno there.
	var opErr *netlink.OpError
	if errors.As(err, &opErr) && opErr.Op == "receive" {
		var sysErr *os.SyscallError
		if errors.As(opErr.Err, &sysErr) {
			return true
		}
	}
	return false
}

// commit flushes c as a single atomic nf_tables transaction. On Flush success
// it returns nil with zero extra netlink round-trips. On an uncertain-ACK
// Flush error (e.g. ENOBUFS, #12128), when verify is non-nil, it reads back
// kernel state via verify and reports success only when kernel state matches
// the intended transaction; otherwise it preserves the Flush error (joining
// any readback error). Non-uncertain Flush errors return immediately without
// invoking verify.
func (in *netlinkInstaller) commit(c *nftables.Conn, table string, verify func() (bool, error)) error {
	err := c.Flush()
	if err == nil {
		return nil
	}
	if verify == nil || !isUncertainAckError(err) {
		return err
	}
	installed, readbackErr := verify()
	if readbackErr != nil {
		return errors.Join(err, fmt.Errorf("nftables readback %s: %w", table, readbackErr))
	}
	if installed {
		// #18746: recovery used to be silent, so a lost ACK left no trace.
		// It is rare (a large replace with an overflowed ACK socket), and
		// it fires once per affected install.
		slog.Info("nftables flush ACK lost; kernel readback matches the plan", "table", table, "flush_err", err)
		return nil
	}
	return err
}

// findTable looks up a single nftables table by family and name. ENOENT means
// no tables exist in that family yet and returns (nil, nil). For
// TableFamilyBridge, EOPNOTSUPP and EAFNOSUPPORT also read as absent so kernels
// without bridge netfilter treat bridge lookups and removals as a clean no-op
// (#7191).
func findTable(c *nftables.Conn, family nftables.TableFamily, name string) (*nftables.Table, error) {
	tables, err := c.ListTablesOfFamily(family)
	if err != nil {
		if errors.Is(err, unix.ENOENT) ||
			(family == nftables.TableFamilyBridge && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT))) {
			return nil, nil
		}
		return nil, fmt.Errorf("nftables list tables: %w", err)
	}
	for _, t := range tables {
		if t != nil && t.Name == name {
			return t, nil
		}
	}
	return nil, nil
}

// readNamedCountersWith opens a netlink connection via newConn, finds
// tableName in family, and reads its named counter objects. present=false
// means the table is absent (including ENOENT between lookup and GetObjects).
func readNamedCountersWith(newConn func() (*nftables.Conn, error), family nftables.TableFamily, tableName string) ([]*nftables.CounterObj, bool, error) {
	c, err := newConn()
	if err != nil {
		return nil, false, fmt.Errorf("nftables conn: %w", err)
	}
	table, err := findTable(c, family, tableName)
	if err != nil || table == nil {
		return nil, false, err
	}
	return readNamedCountersForTable(c, table)
}

// isNftObjectsNotExist reports whether an error from google/nftables's
// GetObjects/GetNamedObjects/ResetObjects indicates ENOENT (table vanished
// mid-read). google/nftables v0.3.0 formats receiveAckAware errors with %v
// rather than %w, breaking errors.Is(err, unix.ENOENT), so match both the
// wrapped errno and the formatted receive error string.
func isNftObjectsNotExist(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, unix.ENOENT) || strings.Contains(err.Error(), unix.ENOENT.Error())
}

// readNamedCountersForTable reads the named CounterObj entries from an already
// resolved table on c. present=false means the table vanished (ENOENT) before
// the object dump ran.
func readNamedCountersForTable(c *nftables.Conn, table *nftables.Table) ([]*nftables.CounterObj, bool, error) {
	objs, err := c.GetObjects(table)
	if err != nil {
		if isNftObjectsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("nftables list objects %s: %w", table.Name, err)
	}
	var out []*nftables.CounterObj
	for _, o := range objs {
		if co, ok := o.(*nftables.CounterObj); ok {
			out = append(out, co)
		}
	}
	return out, true, nil
}

func (in *netlinkInstaller) tableMatchesPlan(name string, plan *nlPlan) (bool, error) {
	return in.tableMatchesPlanInFamily(nftables.TableFamilyINet, name, plan)
}

func (in *netlinkInstaller) tablesMatchPlans(name string, plans []*nlPlan) (bool, error) {
	if len(plans) == 0 {
		return false, errors.New("incomplete planned tables: empty plan set")
	}
	for _, plan := range plans {
		if plan == nil || plan.table == nil {
			return false, errors.New("incomplete planned table")
		}
		matched, err := in.tableMatchesPlanInFamily(plan.table.Family, name, plan)
		if err != nil || !matched {
			return false, err
		}
	}
	return true, nil
}

func (in *netlinkInstaller) tableMatchesPlanInFamily(family nftables.TableFamily, name string, plan *nlPlan) (bool, error) {
	if plan == nil {
		return false, errors.New("incomplete planned table")
	}
	c, err := in.newConn()
	if err != nil {
		return false, fmt.Errorf("nftables readback conn: %w", err)
	}
	table, err := findTable(c, family, name)
	if err != nil {
		return false, fmt.Errorf("list %s tables: %w", familyName(family), err)
	}
	if table == nil {
		return false, nil
	}
	if len(plan.rules) != len(plan.ruleChains) {
		return false, fmt.Errorf("incomplete planned rule-chain mapping: %d rules, %d chains", len(plan.rules), len(plan.ruleChains))
	}

	plannedChains := make(map[string]*nftables.Chain, len(plan.chains))
	for _, chain := range plan.chains {
		if chain == nil || chain.Name == "" {
			return false, errors.New("incomplete planned chain")
		}
		if _, exists := plannedChains[chain.Name]; exists {
			return false, fmt.Errorf("duplicate planned chain %q", chain.Name)
		}
		plannedChains[chain.Name] = chain
	}
	chains, err := c.ListChainsOfTableFamily(family)
	if err != nil {
		return false, fmt.Errorf("list %s chains: %w", familyName(family), err)
	}
	installedChains := make(map[string]*nftables.Chain)
	for _, chain := range chains {
		if chain != nil && chain.Table != nil && chain.Table.Name == name {
			installedChains[chain.Name] = chain
		}
	}
	if len(installedChains) != len(plannedChains) {
		return false, fmt.Errorf("installed table has %d chains, planned %d", len(installedChains), len(plannedChains))
	}
	setNames, setsMatch, err := setsMatchPlan(c, table, plan)
	if err != nil {
		return false, err
	}
	if !setsMatch {
		return false, errors.New("installed table sets differ from plan")
	}
	for chainName, wantChain := range plannedChains {
		gotChain := installedChains[chainName]
		if !chainsMatch(gotChain, wantChain) {
			return false, fmt.Errorf("installed chain %s differs from plan", chainName)
		}
		rules, err := c.GetRules(table, &nftables.Chain{Name: chainName, Table: table})
		if errors.Is(err, unix.ENOENT) {
			return false, fmt.Errorf("installed chain %s is absent", chainName)
		}
		if err != nil {
			return false, fmt.Errorf("read chain %s rules: %w", chainName, err)
		}
		wantRules := make([][]expr.Any, 0)
		wantRuleIndices := make([]int, 0)
		for i, plannedChain := range plan.ruleChains {
			if plannedChain == chainName {
				wantRules = append(wantRules, plan.rules[i])
				wantRuleIndices = append(wantRuleIndices, i)
			}
		}
		if len(rules) != len(wantRules) {
			return false, fmt.Errorf("installed chain %s has %d rules, planned %d", chainName, len(rules), len(wantRules))
		}
		// #18746: GetRules drops the expressions google/nftables cannot type,
		// byteorder among them, so the #16841 zero-hop rule never compared equal
		// and an uncertain-ACK recovery could never succeed. Judge those
		// expressions against the kernel's own names instead.
		namesByHandle, err := readRuleExprNames(c, table, chainName)
		if err != nil {
			return false, fmt.Errorf("read chain %s rule expressions: %w", chainName, err)
		}
		for i, rule := range rules {
			kernelNames, ok := namesByHandle[rule.Handle]
			if !ok {
				return false, fmt.Errorf("installed chain %s rule %d (handle %d) absent from the expression dump", chainName, i, rule.Handle)
			}
			matches, err := ruleMatchesPlan(byte(family), wantRules[i], rule.Exprs, kernelNames, setNames)
			if err != nil {
				return false, fmt.Errorf("compare chain %s rule %d: %w", chainName, i, err)
			}
			if !matches {
				return false, fmt.Errorf("installed chain %s rule %d differs from plan", chainName, i)
			}
			if !bytes.Equal(plan.ruleUserData[wantRuleIndices[i]], rule.UserData) {
				return false, fmt.Errorf("installed chain %s rule %d userdata differs from plan", chainName, i)
			}
		}
	}

	objectsMatch, err := countersMatchPlan(c, table, plan)
	if err != nil {
		return false, err
	}
	if !objectsMatch {
		return false, errors.New("installed table objects differ from plan")
	}
	return true, nil
}

func chainsMatch(got, want *nftables.Chain) bool {
	if got == nil || want == nil || got.Name != want.Name || got.Type != want.Type || got.Device != want.Device {
		return false
	}
	if got.Table == nil || want.Table == nil || got.Table.Name != want.Table.Name || got.Table.Family != want.Table.Family {
		return false
	}
	return optionalChainHookEqual(got.Hooknum, want.Hooknum) &&
		optionalChainPriorityEqual(got.Priority, want.Priority) &&
		optionalChainPolicyEqual(got.Policy, want.Policy)
}

func optionalChainHookEqual(a, b *nftables.ChainHook) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func optionalChainPriorityEqual(a, b *nftables.ChainPriority) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func optionalChainPolicyEqual(a, b *nftables.ChainPolicy) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// decoderDroppedExprNames are the kernel expression kinds that google/nftables
// v0.3.0 drops on readback: expr.exprFromName has no case for them, so
// exprsFromBytes skips them without trace (#18721). A planned expression of
// one of these kinds can never appear in GetRules' rule.Exprs.
var decoderDroppedExprNames = map[string]bool{
	"byteorder": true, "dup": true, "tproxy": true, "socket": true, "rt": true,
}

// decoderDroppedExprName returns the kernel name of a planned expression whose
// kind the decoder drops (see decoderDroppedExprNames), or "" for a kind the
// decoder keeps.
func decoderDroppedExprName(e expr.Any) string {
	switch e.(type) {
	case *expr.Byteorder:
		return "byteorder"
	case *expr.Dup:
		return "dup"
	case *expr.TProxy:
		return "tproxy"
	case *expr.Socket:
		return "socket"
	case *expr.Rt:
		return "rt"
	}
	return ""
}

// ruleMatchesPlan compares one installed rule with its planned expressions
// (#18746). want is the plan. got is GetRules' typed decode, which lacks every
// decoder-dropped expression. kernelNames is the kernel's own expression list
// for the same rule (readRuleExprNames).
//
// The kernel list must have one entry per planned expression. At each
// position where the plan holds a decoder-dropped kind, the kernel must name
// exactly that kind. That is fail-closed: a dropped expression the kernel does
// not hold is a mismatch, not a pass. No other position may name a dropped
// kind. Every remaining planned expression is then compared byte-for-byte with
// the typed decode.
func ruleMatchesPlan(family byte, want, got []expr.Any, kernelNames []string, setNames map[uint32]string) (bool, error) {
	if len(kernelNames) != len(want) {
		return false, nil
	}
	decodable := make([]expr.Any, 0, len(want))
	for i, w := range want {
		if dropped := decoderDroppedExprName(w); dropped != "" {
			// Only the kind and position are compared, not the dropped
			// expression's parameters (they are not decoded). That is safe:
			// xpf plans only CONSTANT dropped-kind expressions
			// (fibAddrTypeHton, the rst_suppress.go socket matches), so a
			// parameter mismatch needs a writer outside xpf.
			if kernelNames[i] != dropped {
				return false, nil
			}
			continue
		}
		if decoderDroppedExprNames[kernelNames[i]] {
			return false, nil
		}
		decodable = append(decodable, w)
	}
	return expressionsMatch(family, decodable, got, setNames)
}

func expressionsMatch(family byte, want, got []expr.Any, setNames map[uint32]string) (bool, error) {
	if len(want) != len(got) {
		return false, nil
	}
	for i := range want {
		normalized, ok := normalizeSetReference(want[i], got[i], setNames)
		if !ok {
			return false, nil
		}
		wantBytes, err := expr.Marshal(family, normalized)
		if err != nil {
			return false, fmt.Errorf("marshal planned expression %d: %w", i, err)
		}
		gotBytes, err := expr.Marshal(family, got[i])
		if err != nil {
			return false, fmt.Errorf("marshal installed expression %d: %w", i, err)
		}
		if !bytes.Equal(wantBytes, gotBytes) {
			return false, nil
		}
	}
	return true, nil
}

func normalizeSetReference(want, got expr.Any, setNames map[uint32]string) (expr.Any, bool) {
	switch want := want.(type) {
	case *expr.Lookup:
		got, ok := got.(*expr.Lookup)
		if !ok || setNames[want.SetID] == "" || setNames[want.SetID] != got.SetName {
			return nil, false
		}
		normalized := *want
		normalized.SetID = got.SetID
		normalized.SetName = got.SetName
		return &normalized, true
	case *expr.Dynset:
		got, ok := got.(*expr.Dynset)
		if !ok || setNames[want.SetID] == "" || setNames[want.SetID] != got.SetName {
			return nil, false
		}
		normalized := *want
		normalized.SetID = got.SetID
		normalized.SetName = got.SetName
		return &normalized, true
	default:
		return want, reflect.TypeOf(want) == reflect.TypeOf(got)
	}
}

func setsMatchPlan(c *nftables.Conn, table *nftables.Table, plan *nlPlan) (map[uint32]string, bool, error) {
	sets, err := c.GetSets(table)
	expectedCount := len(plan.setDefs) + len(plan.screenFloodSets)
	if errors.Is(err, unix.ENOENT) && expectedCount == 0 {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read table sets: %w", err)
	}
	if len(sets) != expectedCount {
		return nil, false, fmt.Errorf("installed table has %d sets, planned %d", len(sets), expectedCount)
	}

	wantAnonymous := make([]*nftables.Set, 0, len(plan.setDefs))
	for _, set := range plan.setDefs {
		wantAnonymous = append(wantAnonymous, set)
	}
	sort.Slice(wantAnonymous, func(i, j int) bool { return wantAnonymous[i].ID < wantAnonymous[j].ID })
	gotAnonymous := make([]*nftables.Set, 0, len(plan.setDefs))
	setNames := make(map[uint32]string, len(sets))
	for _, got := range sets {
		if got.Anonymous {
			gotAnonymous = append(gotAnonymous, got)
			continue
		}
		want := plan.screenFloodSets[got.Name]
		if !setsMatch(got, want) {
			return nil, false, fmt.Errorf("installed named set %q differs from plan", got.Name)
		}
		setNames[want.ID] = got.Name
	}
	if len(gotAnonymous) != len(wantAnonymous) {
		return nil, false, fmt.Errorf("installed table has %d anonymous sets, planned %d", len(gotAnonymous), len(wantAnonymous))
	}
	sort.Slice(gotAnonymous, func(i, j int) bool {
		leftPrefix, leftIndex := anonymousSetOrder(gotAnonymous[i].Name)
		rightPrefix, rightIndex := anonymousSetOrder(gotAnonymous[j].Name)
		if leftPrefix != rightPrefix {
			return leftPrefix < rightPrefix
		}
		return leftIndex < rightIndex
	})
	for i, want := range wantAnonymous {
		got := gotAnonymous[i]
		if !setsMatch(got, want) {
			return nil, false, fmt.Errorf("installed anonymous set %q differs from planned set id %d: got=%#v want=%#v", got.Name, want.ID, got, want)
		}
		gotElements, err := c.GetSetElements(got)
		if err != nil {
			return nil, false, fmt.Errorf("read anonymous set %q elements: %w", got.Name, err)
		}
		if !setElementsMatch(plan.sets[want.ID], gotElements) {
			return nil, false, fmt.Errorf("installed anonymous set %q elements differ from plan", got.Name)
		}
		setNames[want.ID] = got.Name
	}
	return setNames, true, nil
}

func anonymousSetOrder(name string) (string, int) {
	i := len(name)
	for i > 0 && name[i-1] >= '0' && name[i-1] <= '9' {
		i--
	}
	index, _ := strconv.Atoi(name[i:])
	return name[:i], index
}

func setsMatch(got, want *nftables.Set) bool {
	if got == nil || want == nil ||
		got.Anonymous != want.Anonymous || got.Constant != want.Constant ||
		got.Interval != want.Interval || got.AutoMerge != want.AutoMerge ||
		got.IsMap != want.IsMap || got.HasTimeout != want.HasTimeout ||
		got.Timeout != want.Timeout ||
		got.KeyType.Name != want.KeyType.Name || got.KeyType.Bytes != want.KeyType.Bytes ||
		got.KeyType.GetNFTMagic() != want.KeyType.GetNFTMagic() ||
		got.DataType.Name != want.DataType.Name || got.DataType.Bytes != want.DataType.Bytes ||
		got.DataType.GetNFTMagic() != want.DataType.GetNFTMagic() {
		return false
	}
	if !want.Anonymous && (got.Name != want.Name || got.Size != want.Size) {
		return false
	}
	return got.Table != nil && want.Table != nil && got.Table.Name == want.Table.Name && got.Table.Family == want.Table.Family
}

func setElementsMatch(want, got []nftables.SetElement) bool {
	if len(want) != len(got) {
		return false
	}
	want = append([]nftables.SetElement(nil), want...)
	got = append([]nftables.SetElement(nil), got...)
	sort.Slice(want, func(i, j int) bool { return setElementLess(want[i], want[j]) })
	sort.Slice(got, func(i, j int) bool { return setElementLess(got[i], got[j]) })
	return reflect.DeepEqual(want, got)
}

func setElementLess(a, b nftables.SetElement) bool {
	if cmp := bytes.Compare(a.Key, b.Key); cmp != 0 {
		return cmp < 0
	}
	if cmp := bytes.Compare(a.KeyEnd, b.KeyEnd); cmp != 0 {
		return cmp < 0
	}
	if cmp := bytes.Compare(a.Val, b.Val); cmp != 0 {
		return cmp < 0
	}
	if a.IntervalEnd != b.IntervalEnd {
		return !a.IntervalEnd
	}
	if a.Timeout != b.Timeout {
		return a.Timeout < b.Timeout
	}
	if a.Expires != b.Expires {
		return a.Expires < b.Expires
	}
	return a.Comment < b.Comment
}

func countersMatchPlan(c *nftables.Conn, table *nftables.Table, plan *nlPlan) (bool, error) {
	objects, err := c.GetNamedObjects(table)
	if isNftObjectsNotExist(err) && len(plan.counters) == 0 {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read table objects: %w", err)
	}
	want := make(map[string]struct{}, len(plan.counters))
	for _, name := range plan.counters {
		want[name] = struct{}{}
	}
	if len(objects) != len(want) {
		return false, fmt.Errorf("installed table has %d named objects, planned %d", len(objects), len(want))
	}
	for _, object := range objects {
		named, ok := object.(*nftables.NamedObj)
		if !ok || named.Type != nftables.ObjTypeCounter {
			return false, fmt.Errorf("installed table has unexpected object %T", object)
		}
		if _, exists := want[named.Name]; !exists {
			return false, fmt.Errorf("installed table has unexpected counter %q", named.Name)
		}
		delete(want, named.Name)
	}
	return len(want) == 0, nil
}
