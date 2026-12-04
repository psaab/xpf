package nftables

import (
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	gnft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

const googleNftablesImportPath17321 = "github.com/google/nftables"

// checkNftablesSourceGuards17321 statically enforces the #17321 invariants
// across every non-test Go source file in files (filename -> Go source):
//   - dot-imports of github.com/google/nftables are forbidden;
//   - any Flush selector (call, method expression, or method value) across ALL
//     declarations (including package-level var initializers) appears ONLY
//     inside netlink_transport.go:(*netlinkInstaller).commit;
//   - any reference to <nftAlias>.New (call or function value) appears ONLY
//     inside netlink_transport.go:newNetlinkConn;
//   - raw <nftAlias>.Conn construction (&Conn{}, Conn{}, new(Conn)) is
//     forbidden outside netlink_transport.go:newNetlinkConn;
//   - banned duplicate helpers (rstTableExists, tableExists,
//     tableExistsInFamily) must not exist as func or var declarations.
func checkNftablesSourceGuards17321(files map[string]string) ([]string, error) {
	fset := token.NewFileSet()
	bannedNames := map[string]bool{
		"rstTableExists":      true,
		"tableExists":         true,
		"tableExistsInFamily": true,
	}
	var (
		violations   []string
		flushSites   []string
		newConnSites []string
		rawConnSites []string
	)

	for file, src := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, src, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}

		// Resolve local aliases for github.com/google/nftables dynamically.
		nftAliases := make(map[string]bool)
		for _, imp := range parsed.Imports {
			pathVal, err := strconv.Unquote(imp.Path.Value)
			if err != nil || pathVal != googleNftablesImportPath17321 {
				continue
			}
			if imp.Name == nil {
				nftAliases["nftables"] = true
				continue
			}
			switch imp.Name.Name {
			case ".":
				violations = append(violations, fmt.Sprintf("%s: dot-import of %q is forbidden", file, googleNftablesImportPath17321))
			case "_":
				// side-effect import has no identifier binding
			default:
				nftAliases[imp.Name.Name] = true
			}
		}

		for _, decl := range parsed.Decls {
			scope := file + ":<package-init>"
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if bannedNames[d.Name.Name] {
					violations = append(violations, fmt.Sprintf("%s: banned duplicate helper func %s (use findTable)", file, d.Name.Name))
				}
				recvName := ""
				if d.Recv != nil && len(d.Recv.List) > 0 {
					recvName = fmt.Sprintf("(%s).", exprTypeName17321(d.Recv.List[0].Type))
				}
				scope = file + ":" + recvName + d.Name.Name
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, ident := range vs.Names {
							if bannedNames[ident.Name] {
								violations = append(violations, fmt.Sprintf("%s: banned duplicate helper var %s (use findTable)", file, ident.Name))
							}
						}
					}
				}
			}

			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.SelectorExpr:
					if node.Sel.Name == "Flush" {
						flushSites = append(flushSites, scope)
					}
					if ident, ok := node.X.(*ast.Ident); ok && nftAliases[ident.Name] && node.Sel.Name == "New" {
						newConnSites = append(newConnSites, scope)
					}
				case *ast.CompositeLit:
					if isNftConnTypeExpr17321(node.Type, nftAliases) {
						rawConnSites = append(rawConnSites, scope)
					}
				case *ast.CallExpr:
					if ident, ok := node.Fun.(*ast.Ident); ok && ident.Name == "new" && len(node.Args) == 1 {
						if isNftConnTypeExpr17321(node.Args[0], nftAliases) {
							rawConnSites = append(rawConnSites, scope)
						}
					}
				}
				return true
			})
		}
	}

	const wantFlush = "netlink_transport.go:(*netlinkInstaller).commit"
	if len(flushSites) != 1 || flushSites[0] != wantFlush {
		violations = append(violations, fmt.Sprintf("non-test .Flush references = %v, want [%s]", flushSites, wantFlush))
	}
	const wantNew = "netlink_transport.go:newNetlinkConn"
	if len(newConnSites) != 1 || newConnSites[0] != wantNew {
		violations = append(violations, fmt.Sprintf("non-test nftables.New references = %v, want [%s]", newConnSites, wantNew))
	}
	for _, site := range rawConnSites {
		if site != wantNew {
			violations = append(violations, fmt.Sprintf("raw nftables.Conn construction at %s", site))
		}
	}
	return violations, nil
}

func isNftConnTypeExpr17321(e ast.Expr, nftAliases map[string]bool) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Conn" {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && nftAliases[ident.Name]
}

func exprTypeName17321(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return "*" + exprTypeName17321(x.X)
	case *ast.Ident:
		return x.Name
	default:
		return fmt.Sprintf("%T", e)
	}
}

func TestSingleFlushSiteAndHelpersGuard_17321(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob pkg/nftables/*.go: %v", err)
	}
	files := make(map[string]string, len(paths))
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		files[p] = string(raw)
	}
	violations, err := checkNftablesSourceGuards17321(files)
	if err != nil {
		t.Fatalf("guard parse error: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("pkg/nftables source guard violations:\n%s", strings.Join(violations, "\n"))
	}
}

// TestSingleFlushSiteGuardKillsMutants_17321 proves every bypass vector is
// caught by checkNftablesSourceGuards17321 (aliased import, dot-import,
// var-bound closure/function value, method expression, method value, raw
// Conn construction, and banned func/var names).
func TestSingleFlushSiteGuardKillsMutants_17321(t *testing.T) {
	baseTransport := `package nftables
import "github.com/google/nftables"
type netlinkInstaller struct{}
func newNetlinkConn() (*nftables.Conn, error) { return nftables.New() }
func (in *netlinkInstaller) commit(c *nftables.Conn) error { return c.Flush() }
`
	if v, err := checkNftablesSourceGuards17321(map[string]string{"netlink_transport.go": baseTransport}); err != nil || len(v) != 0 {
		t.Fatalf("baseline fixture unexpectedly failed guard: v=%v err=%v", v, err)
	}

	mutants := map[string]string{
		"aliased_import_raw_new": `package nftables
import mynft "github.com/google/nftables"
func bad() { _, _ = mynft.New() }
`,
		"dot_import_forbidden": `package nftables
import . "github.com/google/nftables"
var _ *Conn
`,
		"var_bound_flush_closure": `package nftables
import "github.com/google/nftables"
var sneak = func(c *nftables.Conn) error { return c.Flush() }
`,
		"var_bound_new_func_value": `package nftables
import mynft "github.com/google/nftables"
var openFn = mynft.New
`,
		"method_expression_flush": `package nftables
import "github.com/google/nftables"
func bad(c *nftables.Conn) error { return (*nftables.Conn).Flush(c) }
`,
		"method_value_flush": `package nftables
import "github.com/google/nftables"
func bad(c *nftables.Conn) func() error { fn := c.Flush; return fn }
`,
		"raw_conn_composite_literal": `package nftables
import mynft "github.com/google/nftables"
func bad() *mynft.Conn { return &mynft.Conn{} }
`,
		"raw_conn_new_builtin": `package nftables
import mynft "github.com/google/nftables"
func bad() *mynft.Conn { return new(mynft.Conn) }
`,
		"banned_func_rstTableExists": `package nftables
func rstTableExists() bool { return false }
`,
		"banned_var_tableExists": `package nftables
var tableExists = func() bool { return false }
`,
	}

	for name, mutantSrc := range mutants {
		t.Run(name, func(t *testing.T) {
			violations, err := checkNftablesSourceGuards17321(map[string]string{
				"netlink_transport.go": baseTransport,
				"mutant.go":            mutantSrc,
			})
			if err != nil {
				t.Fatalf("mutant %s failed to parse: %v", name, err)
			}
			if len(violations) == 0 {
				t.Fatalf("mutant %s escaped checkNftablesSourceGuards17321", name)
			}
		})
	}
}

func nlErrReply17321(errno unix.Errno, req []netlink.Message) ([]netlink.Message, error) {
	msgs, err := nltest.Error(int(errno), req)
	if err == nil && len(msgs) > 0 {
		// Clear request flags (Dump shares bit 0x200 with AcknowledgeTLVs,
		// which would otherwise make mdlayher/netlink expect an extack header).
		msgs[0].Header.Flags = 0
	}
	return msgs, err
}

func newTestConnForFlush17321(t *testing.T, fn nltest.Func) *gnft.Conn {
	t.Helper()
	c, err := gnft.New(gnft.WithTestDial(fn))
	if err != nil {
		t.Fatalf("new test nftables conn: %v", err)
	}
	c.AddTable(&gnft.Table{Family: gnft.TableFamilyINet, Name: "xpf_test_commit"})
	return c
}

func TestCommitBehavior_17321(t *testing.T) {
	in := &netlinkInstaller{}

	t.Run("success_zero_verify_calls", func(t *testing.T) {
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, nil
		})
		verifyCalls := 0
		if err := in.commit(c, HostInboundTableName, func() (bool, error) {
			verifyCalls++
			return true, nil
		}); err != nil {
			t.Fatalf("commit success returned error: %v", err)
		}
		if verifyCalls != 0 {
			t.Fatalf("verify called %d times on Flush success, want 0", verifyCalls)
		}
	})

	t.Run("uncertain_ack_enobufs_recovered", func(t *testing.T) {
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, unix.ENOBUFS
		})
		verifyCalls := 0
		if err := in.commit(c, HostInboundTableName, func() (bool, error) {
			verifyCalls++
			return true, nil
		}); err != nil {
			t.Fatalf("commit uncertain-ACK with matching readback failed: %v", err)
		}
		if verifyCalls != 1 {
			t.Fatalf("verify called %d times, want 1", verifyCalls)
		}
	})

	t.Run("uncertain_ack_enobufs_mismatch", func(t *testing.T) {
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, unix.ENOBUFS
		})
		verifyCalls := 0
		err := in.commit(c, HostInboundTableName, func() (bool, error) {
			verifyCalls++
			return false, nil
		})
		if !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("commit error = %v, want errors.Is ENOBUFS", err)
		}
		if verifyCalls != 1 {
			t.Fatalf("verify called %d times, want 1", verifyCalls)
		}
	})

	t.Run("uncertain_ack_verify_true_with_non_nil_err_fails_closed", func(t *testing.T) {
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, unix.ENOBUFS
		})
		err := in.commit(c, HostInboundTableName, func() (bool, error) {
			return true, unix.EIO
		})
		if !errors.Is(err, unix.ENOBUFS) || !errors.Is(err, unix.EIO) {
			t.Fatalf("commit error = %v, want joined ENOBUFS + EIO", err)
		}
	})

	t.Run("uncertain_ack_enobufs_readback_err_preserves_gen_changed", func(t *testing.T) {
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, unix.ENOBUFS
		})
		genErr := &GenerationChangedError{CommitsObserved: 2, Before: 5, After: 7}
		err := in.commit(c, HostInboundTableName, func() (bool, error) {
			return false, genErr
		})
		if !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("commit error = %v, want errors.Is ENOBUFS", err)
		}
		if !errors.Is(err, ErrGenerationChanged) {
			t.Fatalf("commit error = %v, want errors.Is ErrGenerationChanged", err)
		}
		var moved *GenerationChangedError
		if !errors.As(err, &moved) || moved.CommitsObserved != 2 {
			t.Fatalf("errors.As(*GenerationChangedError) = %#v, want CommitsObserved=2", moved)
		}
	})

	t.Run("uncertain_ack_nil_verify", func(t *testing.T) {
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, unix.ENOBUFS
		})
		err := in.commit(c, HostInboundTableName, nil)
		if !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("commit error = %v, want errors.Is ENOBUFS", err)
		}
	})

	t.Run("non_uncertain_kernel_rejections_skip_verify", func(t *testing.T) {
		for _, errno := range []unix.Errno{
			unix.EINVAL, unix.EPERM, unix.EACCES, unix.EOPNOTSUPP, unix.EAFNOSUPPORT,
			unix.EAGAIN, unix.ETIMEDOUT,
		} {
			c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
				return nlErrReply17321(errno, req)
			})
			verifyCalls := 0
			err := in.commit(c, HostInboundTableName, func() (bool, error) {
				verifyCalls++
				return true, nil
			})
			if !errors.Is(err, errno) {
				t.Errorf("errno %v: commit error = %v, want errors.Is %v", errno, err, errno)
			}
			if verifyCalls != 0 {
				t.Errorf("errno %v: verify called %d times on definite rejection, want 0", errno, verifyCalls)
			}
		}
	})

	t.Run("non_uncertain_generation_changed_skips_verify", func(t *testing.T) {
		genErr := &GenerationChangedError{CommitsObserved: 1, Before: 10, After: 11}
		c := newTestConnForFlush17321(t, func(req []netlink.Message) ([]netlink.Message, error) {
			return nil, genErr
		})
		verifyCalls := 0
		err := in.commit(c, HostInboundTableName, func() (bool, error) {
			verifyCalls++
			return true, nil
		})
		if !errors.Is(err, ErrGenerationChanged) {
			t.Fatalf("commit error = %v, want errors.Is ErrGenerationChanged", err)
		}
		if verifyCalls != 0 {
			t.Fatalf("verify called %d times on ErrGenerationChanged, want 0", verifyCalls)
		}
	})

	t.Run("uncertain_ack_error_classifier", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
			want bool
		}{
			{"nil", nil, false},
			{"recvmsg_enobufs", &netlink.OpError{Op: "receive", Err: os.NewSyscallError("recvmsg", unix.ENOBUFS)}, true},
			{"raw_enobufs", unix.ENOBUFS, true},
			{"nlmsg_enobufs", &netlink.OpError{Op: "receive", Err: unix.ENOBUFS}, true},
			{"io_eof", io.EOF, true},
			{"unexpected_eof", io.ErrUnexpectedEOF, true},
			{"etimedout_syscall", &netlink.OpError{Op: "receive", Err: os.NewSyscallError("recvmsg", unix.ETIMEDOUT)}, true},
			{"deadline_exceeded", os.ErrDeadlineExceeded, true},
			{"recvmsg_syscall_err", &netlink.OpError{Op: "receive", Err: os.NewSyscallError("recvmsg", unix.ECONNRESET)}, true},
			{"send_emsgsize", &netlink.OpError{Op: "send-messages", Err: os.NewSyscallError("sendmsg", unix.EMSGSIZE)}, false},
			{"send_enobufs", &netlink.OpError{Op: "send", Err: os.NewSyscallError("sendmsg", unix.ENOBUFS)}, false},
			{"nlmsg_einval", &netlink.OpError{Op: "receive", Err: unix.EINVAL}, false},
			{"nlmsg_eperm", &netlink.OpError{Op: "receive", Err: unix.EPERM}, false},
			{"nlmsg_eacces", &netlink.OpError{Op: "receive", Err: unix.EACCES}, false},
			{"nlmsg_eopnotsupp", &netlink.OpError{Op: "receive", Err: unix.EOPNOTSUPP}, false},
			{"nlmsg_eagain_not_timeout", &netlink.OpError{Op: "receive", Err: unix.EAGAIN}, false},
			{"nlmsg_etimedout_not_uncertain", &netlink.OpError{Op: "receive", Err: unix.ETIMEDOUT}, false},
			{"joined_nlmsg_einval_and_eof", errors.Join(&netlink.OpError{Op: "receive", Err: unix.EINVAL}, io.EOF), false},
			{"gen_changed", &GenerationChangedError{CommitsObserved: 1, Before: 1, After: 2}, false},
		}
		for _, tc := range cases {
			if got := isUncertainAckError(tc.err); got != tc.want {
				t.Errorf("isUncertainAckError(%s) = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("tablesMatchPlans_and_tableMatchesPlanInFamily_nil_empty_fail_closed", func(t *testing.T) {
		if ok, err := in.tablesMatchPlans(IpsecDivertTableName, nil); err == nil || ok {
			t.Fatalf("tablesMatchPlans(nil) = (%v, %v), want (false, err)", ok, err)
		}
		if ok, err := in.tablesMatchPlans(IpsecDivertTableName, []*nlPlan{nil}); err == nil || ok {
			t.Fatalf("tablesMatchPlans([nil]) = (%v, %v), want (false, err)", ok, err)
		}
		if ok, err := in.tableMatchesPlanInFamily(gnft.TableFamilyINet, HostInboundTableName, nil); err == nil || ok {
			t.Fatalf("tableMatchesPlanInFamily(nil) = (%v, %v), want (false, err)", ok, err)
		}
	})

	t.Run("probe_conn_socket_options_best_effort", func(t *testing.T) {
		nlc := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) { return nil, nil })
		defer nlc.Close()
		if err := configureProbeNetlinkSocket(nlc); err != nil {
			t.Fatalf("configureProbeNetlinkSocket failed on test conn without strict buffer floor: %v", err)
		}
	})
}

func TestFindTable_17321(t *testing.T) {
	newTableMsg := func(family gnft.TableFamily, name string, req netlink.Message) netlink.Message {
		attrs := nltest.MustMarshalAttributes([]netlink.Attribute{
			{Type: unix.NFTA_TABLE_NAME, Data: []byte(name + "\x00")},
		})
		return netlink.Message{
			Header: netlink.Header{
				Type:     netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_NEWTABLE),
				Sequence: req.Header.Sequence,
				PID:      req.Header.PID,
			},
			Data: append([]byte{byte(family), unix.NFNETLINK_V0, 0, 0}, attrs...),
		}
	}

	t.Run("present_and_missing", func(t *testing.T) {
		c, err := gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			return []netlink.Message{newTableMsg(gnft.TableFamilyINet, HostInboundTableName, req[0])}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		got, err := findTable(c, gnft.TableFamilyINet, HostInboundTableName)
		if err != nil || got == nil || got.Name != HostInboundTableName {
			t.Fatalf("findTable(present) = (%#v, %v), want table %q", got, err, HostInboundTableName)
		}
		got, err = findTable(c, gnft.TableFamilyINet, Lo0TableName)
		if err != nil || got != nil {
			t.Fatalf("findTable(missing) = (%#v, %v), want (nil, nil)", got, err)
		}
	})

	t.Run("enoent_absent_for_all_families", func(t *testing.T) {
		for _, fam := range []gnft.TableFamily{gnft.TableFamilyINet, gnft.TableFamilyBridge} {
			c, err := gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
				return nlErrReply17321(unix.ENOENT, req)
			}))
			if err != nil {
				t.Fatal(err)
			}
			got, err := findTable(c, fam, HostInboundTableName)
			if err != nil || got != nil {
				t.Fatalf("findTable(family=%v, ENOENT) = (%#v, %v), want (nil, nil)", fam, got, err)
			}
		}
	})

	t.Run("bridge_tolerates_eopnotsupp_and_eafnosupport_inet_fails_closed", func(t *testing.T) {
		for _, errno := range []unix.Errno{unix.EOPNOTSUPP, unix.EAFNOSUPPORT} {
			c, err := gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
				return nlErrReply17321(errno, req)
			}))
			if err != nil {
				t.Fatal(err)
			}
			got, err := findTable(c, gnft.TableFamilyBridge, TransitBarrierTableName)
			if err != nil || got != nil {
				t.Fatalf("findTable(bridge, %v) = (%#v, %v), want (nil, nil)", errno, got, err)
			}
			got, err = findTable(c, gnft.TableFamilyINet, HostInboundTableName)
			if !errors.Is(err, errno) || got != nil {
				t.Fatalf("findTable(inet, %v) = (%#v, %v), want (nil, %v)", errno, got, err, errno)
			}
		}
	})

	t.Run("eperm_fails_closed_for_both_families", func(t *testing.T) {
		for _, fam := range []gnft.TableFamily{gnft.TableFamilyINet, gnft.TableFamilyBridge} {
			c, err := gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
				return nlErrReply17321(unix.EPERM, req)
			}))
			if err != nil {
				t.Fatal(err)
			}
			got, err := findTable(c, fam, TransitBarrierTableName)
			if !errors.Is(err, unix.EPERM) || got != nil {
				t.Fatalf("findTable(family=%v, EPERM) = (%#v, %v), want (nil, EPERM)", fam, got, err)
			}
		}
	})
}

// fakeNftTableKey17321 identifies one table in the in-memory netlink simulator.
type fakeNftTableKey17321 struct {
	family byte
	name   string
}

type fakeNftTableState17321 struct {
	tableMsg  netlink.Message
	chains    []netlink.Message
	rules     map[string][]netlink.Message
	sets      []netlink.Message
	setElems  map[string][]netlink.Message
	objects   []netlink.Message
	setByID   map[uint32]string
	nextSetID uint32
}

// fakeNftBackend17321 is an in-memory nf_tables netlink simulator for hermetic
// uncertain-ACK readback and counter-reader unit tests. It stores batches as
// wire netlink messages and replays them for GETTABLE/GETCHAIN/GETRULE/GETSET/
// GETSETELEM/GETOBJ/GETOBJ_RESET queries (including raw rule expression dumps).
type fakeNftBackend17321 struct {
	tables                 map[fakeNftTableKey17321]*fakeNftTableState17321
	nextHandle             uint64
	nextFlushErr           error
	commitBeforeFlushErr   bool
	skipBridgeOnCommit     bool
	nextPostFlushReadErr   error
	activePostFlushReadErr error
	postFlushActive        bool
	postFlushGetRuleCount  int
	flushCount             int
	resetObjCount          int
	nextResetObjErr        error
}

func newFakeNftBackend17321() *fakeNftBackend17321 {
	return &fakeNftBackend17321{
		tables: make(map[fakeNftTableKey17321]*fakeNftTableState17321),
	}
}

func (b *fakeNftBackend17321) dial(req []netlink.Message) ([]netlink.Message, error) {
	if len(req) == 0 {
		return nil, nil
	}
	if req[0].Header.Type == netlink.HeaderType(unix.NFNL_MSG_BATCH_BEGIN) {
		b.flushCount++
		b.postFlushGetRuleCount = 0
		b.postFlushActive = true
		b.activePostFlushReadErr = b.nextPostFlushReadErr
		b.nextPostFlushReadErr = nil
		err := b.nextFlushErr
		commit := err == nil || b.commitBeforeFlushErr
		skipBridge := b.skipBridgeOnCommit
		b.nextFlushErr = nil
		b.commitBeforeFlushErr = false
		b.skipBridgeOnCommit = false
		if commit {
			if applyErr := b.applyBatch(req, skipBridge); applyErr != nil {
				return nil, applyErr
			}
		}
		if err != nil {
			var errno unix.Errno
			if errors.As(err, &errno) && !isUncertainAckError(err) {
				return nlErrReply17321(errno, req)
			}
			return nil, err
		}
		return nil, nil
	}

	m := req[0]
	msgType := uint16(m.Header.Type) & 0xff
	fam := byte(0)
	if len(m.Data) >= 1 {
		fam = m.Data[0]
	}

	switch msgType {
	case unix.NFT_MSG_GETTABLE:
		if b.postFlushActive && b.activePostFlushReadErr != nil {
			err := b.activePostFlushReadErr
			b.activePostFlushReadErr = nil
			var errno unix.Errno
			if errors.As(err, &errno) {
				return nlErrReply17321(errno, req)
			}
			return nil, err
		}
		var out []netlink.Message
		for key, tbl := range b.tables {
			if fam == 0 || key.family == fam {
				out = append(out, stampSeqPID17321(tbl.tableMsg, m))
			}
		}
		return out, nil
	case unix.NFT_MSG_GETCHAIN:
		tblName, chainName := decodeStringAttr17321(m.Data, unix.NFTA_CHAIN_TABLE), decodeStringAttr17321(m.Data, unix.NFTA_CHAIN_NAME)
		var out []netlink.Message
		for key, tbl := range b.tables {
			if fam != 0 && key.family != fam {
				continue
			}
			if tblName != "" && key.name != tblName {
				continue
			}
			for _, ch := range tbl.chains {
				if chainName != "" && decodeStringAttr17321(ch.Data, unix.NFTA_CHAIN_NAME) != chainName {
					continue
				}
				out = append(out, stampSeqPID17321(ch, m))
			}
		}
		if chainName != "" && len(out) == 0 {
			return nlErrReply17321(unix.ENOENT, req)
		}
		return out, nil
	case unix.NFT_MSG_GETRULE:
		if b.postFlushActive {
			b.postFlushGetRuleCount++
			if b.activePostFlushReadErr != nil {
				err := b.activePostFlushReadErr
				b.activePostFlushReadErr = nil
				var errno unix.Errno
				if errors.As(err, &errno) {
					return nlErrReply17321(errno, req)
				}
				return nil, err
			}
		}
		tblName := decodeStringAttr17321(m.Data, unix.NFTA_RULE_TABLE)
		chainName := decodeStringAttr17321(m.Data, unix.NFTA_RULE_CHAIN)
		tbl, ok := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
		if !ok {
			return nlErrReply17321(unix.ENOENT, req)
		}
		var out []netlink.Message
		for _, r := range tbl.rules[chainName] {
			out = append(out, stampSeqPID17321(r, m))
		}
		return out, nil
	case unix.NFT_MSG_GETSET:
		tblName := decodeStringAttr17321(m.Data, unix.NFTA_SET_TABLE)
		tbl, ok := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
		if !ok {
			return nlErrReply17321(unix.ENOENT, req)
		}
		var out []netlink.Message
		for _, s := range tbl.sets {
			out = append(out, stampSeqPID17321(s, m))
		}
		return out, nil
	case unix.NFT_MSG_GETSETELEM:
		tblName := decodeStringAttr17321(m.Data, unix.NFTA_SET_ELEM_LIST_TABLE)
		setName := decodeStringAttr17321(m.Data, unix.NFTA_SET_ELEM_LIST_SET)
		tbl, ok := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
		if !ok {
			return nlErrReply17321(unix.ENOENT, req)
		}
		var out []netlink.Message
		for _, se := range tbl.setElems[setName] {
			out = append(out, stampSeqPID17321(se, m))
		}
		return out, nil
	case unix.NFT_MSG_GETOBJ:
		tblName := decodeStringAttr17321(m.Data, unix.NFTA_OBJ_TABLE)
		tbl, ok := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
		if !ok {
			return nlErrReply17321(unix.ENOENT, req)
		}
		var out []netlink.Message
		for _, obj := range tbl.objects {
			out = append(out, stampSeqPID17321(obj, m))
		}
		return out, nil
	case unix.NFT_MSG_GETOBJ_RESET:
		b.resetObjCount++
		if b.nextResetObjErr != nil {
			err := b.nextResetObjErr
			b.nextResetObjErr = nil
			var errno unix.Errno
			if errors.As(err, &errno) {
				return nlErrReply17321(errno, req)
			}
			return nil, err
		}
		tblName := decodeStringAttr17321(m.Data, unix.NFTA_OBJ_TABLE)
		tbl, ok := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
		if !ok {
			return nlErrReply17321(unix.ENOENT, req)
		}
		var out []netlink.Message
		for _, obj := range tbl.objects {
			out = append(out, stampSeqPID17321(obj, m))
		}
		return out, nil
	default:
		return nil, nil
	}
}

func (b *fakeNftBackend17321) applyBatch(req []netlink.Message, skipBridge bool) error {
	for _, m := range req {
		if m.Header.Type == netlink.HeaderType(unix.NFNL_MSG_BATCH_BEGIN) ||
			m.Header.Type == netlink.HeaderType(unix.NFNL_MSG_BATCH_END) {
			continue
		}
		if len(m.Data) < 4 {
			continue
		}
		fam := m.Data[0]
		if skipBridge && fam == byte(gnft.TableFamilyBridge) {
			continue
		}
		msgType := uint16(m.Header.Type) & 0xff
		switch msgType {
		case unix.NFT_MSG_DELTABLE:
			name := decodeStringAttr17321(m.Data, unix.NFTA_TABLE_NAME)
			delete(b.tables, fakeNftTableKey17321{family: fam, name: name})
		case unix.NFT_MSG_NEWTABLE:
			name := decodeStringAttr17321(m.Data, unix.NFTA_TABLE_NAME)
			key := fakeNftTableKey17321{family: fam, name: name}
			if _, exists := b.tables[key]; !exists {
				b.tables[key] = &fakeNftTableState17321{
					tableMsg: cloneMsg17321(m),
					rules:    make(map[string][]netlink.Message),
					setElems: make(map[string][]netlink.Message),
					setByID:  make(map[uint32]string),
				}
			}
		case unix.NFT_MSG_NEWCHAIN:
			tblName := decodeStringAttr17321(m.Data, unix.NFTA_CHAIN_TABLE)
			tbl := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
			if tbl != nil {
				tbl.chains = append(tbl.chains, cloneMsg17321(m))
			}
		case unix.NFT_MSG_NEWSET:
			tblName := decodeStringAttr17321(m.Data, unix.NFTA_SET_TABLE)
			tbl := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
			if tbl != nil {
				stored, setName, setID, err := normalizeFakeSetMsg17321(m, tbl)
				if err != nil {
					return err
				}
				if setID != 0 {
					tbl.setByID[setID] = setName
				}
				tbl.sets = append(tbl.sets, stored)
			}
		case unix.NFT_MSG_NEWSETELEM:
			tblName := decodeStringAttr17321(m.Data, unix.NFTA_SET_ELEM_LIST_TABLE)
			tbl := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
			if tbl != nil {
				stored, setName, err := normalizeFakeSetElemMsg17321(m, tbl)
				if err != nil {
					return err
				}
				tbl.setElems[setName] = append(tbl.setElems[setName], stored)
			}
		case unix.NFT_MSG_NEWRULE:
			tblName := decodeStringAttr17321(m.Data, unix.NFTA_RULE_TABLE)
			chainName := decodeStringAttr17321(m.Data, unix.NFTA_RULE_CHAIN)
			tbl := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
			if tbl != nil {
				b.nextHandle++
				stored, err := normalizeFakeRuleMsg17321(m, b.nextHandle, tbl.setByID)
				if err != nil {
					return err
				}
				tbl.rules[chainName] = append(tbl.rules[chainName], stored)
			}
		case unix.NFT_MSG_NEWOBJ:
			tblName := decodeStringAttr17321(m.Data, unix.NFTA_OBJ_TABLE)
			tbl := b.tables[fakeNftTableKey17321{family: fam, name: tblName}]
			if tbl != nil {
				tbl.objects = append(tbl.objects, cloneMsg17321(m))
			}
		}
	}
	return nil
}

func cloneMsg17321(m netlink.Message) netlink.Message {
	cp := m
	cp.Data = append([]byte(nil), m.Data...)
	return cp
}

func stampSeqPID17321(m, req netlink.Message) netlink.Message {
	cp := cloneMsg17321(m)
	cp.Header.Sequence = req.Header.Sequence
	cp.Header.PID = req.Header.PID
	cp.Header.Flags = 0
	return cp
}

func decodeStringAttr17321(data []byte, attrType uint16) string {
	if len(data) < 4 {
		return ""
	}
	ad, err := netlink.NewAttributeDecoder(data[4:])
	if err != nil {
		return ""
	}
	for ad.Next() {
		if ad.Type() == attrType {
			return ad.String()
		}
	}
	return ""
}

const nlaTypeMask17321 uint16 = 0x3fff

func normalizeFakeSetMsg17321(m netlink.Message, tbl *fakeNftTableState17321) (netlink.Message, string, uint32, error) {
	attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
	if err != nil {
		return netlink.Message{}, "", 0, err
	}
	var setID uint32
	var setName string
	for _, a := range attrs {
		switch a.Type & nlaTypeMask17321 {
		case unix.NFTA_SET_ID:
			if len(a.Data) == 4 {
				setID = binary.BigEndian.Uint32(a.Data)
			}
		case unix.NFTA_SET_NAME:
			setName = strings.TrimRight(string(a.Data), "\x00")
		}
	}
	if setName == "__set%d" || setName == "" {
		tbl.nextSetID++
		setName = fmt.Sprintf("__set%d", tbl.nextSetID)
		for i := range attrs {
			if attrs[i].Type&nlaTypeMask17321 == unix.NFTA_SET_NAME {
				attrs[i].Data = []byte(setName + "\x00")
			}
		}
	}
	for i := range attrs {
		if attrs[i].Type&nlaTypeMask17321 == unix.NFTA_SET_DESC {
			attrs[i].Type |= unix.NLA_F_NESTED
		}
	}
	encoded, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return netlink.Message{}, "", 0, err
	}
	out := cloneMsg17321(m)
	out.Data = append(append([]byte(nil), m.Data[:4]...), encoded...)
	return out, setName, setID, nil
}

func normalizeFakeSetElemMsg17321(m netlink.Message, tbl *fakeNftTableState17321) (netlink.Message, string, error) {
	attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
	if err != nil {
		return netlink.Message{}, "", err
	}
	var setName string
	var setID uint32
	for _, a := range attrs {
		switch a.Type & nlaTypeMask17321 {
		case unix.NFTA_SET_ELEM_LIST_SET:
			setName = strings.TrimRight(string(a.Data), "\x00")
		case unix.NFTA_SET_ELEM_LIST_SET_ID:
			if len(a.Data) == 4 {
				setID = binary.BigEndian.Uint32(a.Data)
			}
		}
	}
	if resolved, ok := tbl.setByID[setID]; ok && (setName == "" || setName == "__set%d") {
		setName = resolved
		replaced := false
		for i := range attrs {
			if attrs[i].Type&nlaTypeMask17321 == unix.NFTA_SET_ELEM_LIST_SET {
				attrs[i].Data = []byte(setName + "\x00")
				replaced = true
			}
		}
		if !replaced {
			attrs = append(attrs, netlink.Attribute{Type: unix.NFTA_SET_ELEM_LIST_SET, Data: []byte(setName + "\x00")})
		}
	}
	for i := range attrs {
		if attrs[i].Type&nlaTypeMask17321 == unix.NFTA_SET_ELEM_LIST_ELEMENTS {
			// Linux GETSETELEM emits NFTA_LIST_ELEM (1) for every element,
			// whereas google/nftables's NEWSETELEM numbers them 1..N.
			elems, err := netlink.UnmarshalAttributes(attrs[i].Data)
			if err != nil {
				return netlink.Message{}, "", err
			}
			for j := range elems {
				elems[j].Type = unix.NFTA_LIST_ELEM | unix.NLA_F_NESTED
			}
			rewritten, err := netlink.MarshalAttributes(elems)
			if err != nil {
				return netlink.Message{}, "", err
			}
			attrs[i].Data = rewritten
			attrs[i].Type = unix.NFTA_SET_ELEM_LIST_ELEMENTS | unix.NLA_F_NESTED
		}
	}
	encoded, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return netlink.Message{}, "", err
	}
	out := cloneMsg17321(m)
	out.Data = append(append([]byte(nil), m.Data[:4]...), encoded...)
	return out, setName, nil
}

func normalizeFakeRuleMsg17321(m netlink.Message, handle uint64, setByID map[uint32]string) (netlink.Message, error) {
	attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
	if err != nil {
		return netlink.Message{}, err
	}
	hasHandle := false
	for i := range attrs {
		switch attrs[i].Type & nlaTypeMask17321 {
		case unix.NFTA_RULE_HANDLE:
			hasHandle = true
		case unix.NFTA_RULE_EXPRESSIONS:
			rewritten, err := rewriteFakeExprListSetNames17321(attrs[i].Data, setByID)
			if err != nil {
				return netlink.Message{}, err
			}
			attrs[i].Data = rewritten
			attrs[i].Type = unix.NLA_F_NESTED | unix.NFTA_RULE_EXPRESSIONS
		}
	}
	if !hasHandle {
		attrs = append(attrs, netlink.Attribute{
			Type: unix.NFTA_RULE_HANDLE,
			Data: binaryutil.BigEndian.PutUint64(handle),
		})
	}
	encoded, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return netlink.Message{}, err
	}
	out := cloneMsg17321(m)
	out.Data = append(append([]byte(nil), m.Data[:4]...), encoded...)
	return out, nil
}

func rewriteFakeExprListSetNames17321(listData []byte, setByID map[uint32]string) ([]byte, error) {
	elems, err := netlink.UnmarshalAttributes(listData)
	if err != nil {
		return nil, err
	}
	for i := range elems {
		if elems[i].Type&nlaTypeMask17321 != unix.NFTA_LIST_ELEM {
			continue
		}
		exprAttrs, err := netlink.UnmarshalAttributes(elems[i].Data)
		if err != nil {
			return nil, err
		}
		var name string
		for _, ea := range exprAttrs {
			if ea.Type&nlaTypeMask17321 == unix.NFTA_EXPR_NAME {
				name = strings.TrimRight(string(ea.Data), "\x00")
			}
		}
		if name == "lookup" || name == "dynset" {
			for j := range exprAttrs {
				if exprAttrs[j].Type&nlaTypeMask17321 != unix.NFTA_EXPR_DATA {
					continue
				}
				sub, err := netlink.UnmarshalAttributes(exprAttrs[j].Data)
				if err != nil {
					return nil, err
				}
				idType := uint16(unix.NFTA_LOOKUP_SET_ID)
				nameType := uint16(unix.NFTA_LOOKUP_SET)
				if name == "dynset" {
					idType = unix.NFTA_DYNSET_SET_ID
					nameType = unix.NFTA_DYNSET_SET_NAME
				}
				var setID uint32
				for _, sa := range sub {
					if sa.Type&nlaTypeMask17321 == idType && len(sa.Data) == 4 {
						setID = binary.BigEndian.Uint32(sa.Data)
					}
				}
				if resolved, ok := setByID[setID]; ok {
					replaced := false
					for k := range sub {
						if sub[k].Type&nlaTypeMask17321 == nameType {
							sub[k].Data = []byte(resolved + "\x00")
							replaced = true
						}
					}
					if !replaced {
						sub = append(sub, netlink.Attribute{Type: nameType, Data: []byte(resolved + "\x00")})
					}
					encodedSub, err := netlink.MarshalAttributes(sub)
					if err != nil {
						return nil, err
					}
					exprAttrs[j].Data = encodedSub
					exprAttrs[j].Type = unix.NLA_F_NESTED | unix.NFTA_EXPR_DATA
				}
			}
			encodedExpr, err := netlink.MarshalAttributes(exprAttrs)
			if err != nil {
				return nil, err
			}
			elems[i].Data = encodedExpr
		}
		elems[i].Type = unix.NLA_F_NESTED | unix.NFTA_LIST_ELEM
	}
	return netlink.MarshalAttributes(elems)
}

func (b *fakeNftBackend17321) installer() *netlinkInstaller {
	return newNetlinkInstallerConn(func() (*gnft.Conn, error) {
		return gnft.New(gnft.WithTestDial(b.dial))
	})
}

func TestUncertainAckHostInbound_17321(t *testing.T) {
	backend := newFakeNftBackend17321()
	in := backend.installer()

	specOld := HostInboundSpec{Views: []HostInboundZoneView{{
		Zone: "trust", SystemServices: []string{"ssh"}, V4Addrs: []string{"192.0.2.1"},
	}}}
	if err := in.InstallHostInbound(specOld); err != nil {
		t.Fatalf("install initial host-inbound: %v", err)
	}
	if backend.postFlushGetRuleCount != 0 {
		t.Fatalf("success path issued %d post-flush GetRule readbacks, want 0", backend.postFlushGetRuleCount)
	}

	// Uncertain ACK after kernel committed the new plan -> recovers cleanly.
	specNew := HostInboundSpec{Views: []HostInboundZoneView{{
		Zone: "untrust", SystemServices: []string{"ssh", "ping"}, V4Addrs: []string{"198.51.100.1"},
	}}}
	backend.nextFlushErr = unix.ENOBUFS
	backend.commitBeforeFlushErr = true
	if err := in.InstallHostInbound(specNew); err != nil {
		t.Fatalf("host-inbound uncertain-ACK recovery failed: %v", err)
	}
	if backend.postFlushGetRuleCount == 0 {
		t.Fatal("host-inbound uncertain-ACK recovery did not invoke post-flush readback")
	}

	// Uncertain ACK + committed + readback error -> fails closed preserving BOTH ENOBUFS and readback errno.
	backend.nextFlushErr = unix.ENOBUFS
	backend.commitBeforeFlushErr = true
	backend.nextPostFlushReadErr = unix.EIO
	err := in.InstallHostInbound(specNew)
	if !errors.Is(err, unix.ENOBUFS) || !errors.Is(err, unix.EIO) {
		t.Fatalf("host-inbound verify-error err = %v, want joined ENOBUFS + EIO", err)
	}

	// Uncertain ACK when kernel did NOT commit -> fails closed preserving ENOBUFS.
	specNext := HostInboundSpec{Views: []HostInboundZoneView{{
		Zone: "dmz", SystemServices: []string{"https"}, V4Addrs: []string{"203.0.113.1"},
	}}}
	backend.nextFlushErr = unix.ENOBUFS
	backend.commitBeforeFlushErr = false
	if err := in.InstallHostInbound(specNext); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("uncommitted host-inbound uncertain-ACK err = %v, want ENOBUFS", err)
	}

	// Definite kernel rejection on already-installed specNew -> skips readback and preserves EINVAL.
	backend.nextFlushErr = unix.EINVAL
	backend.commitBeforeFlushErr = false
	if err := in.InstallHostInbound(specNew); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("host-inbound EINVAL err = %v, want EINVAL", err)
	}
	if backend.postFlushGetRuleCount != 0 {
		t.Fatalf("definite rejection triggered %d post-flush readbacks, want 0", backend.postFlushGetRuleCount)
	}
}

func TestUncertainAckIpsecDivert_17321(t *testing.T) {
	t.Run("atomic_two_family_divert", func(t *testing.T) {
		backend := newFakeNftBackend17321()
		in := backend.installer()

		spec1 := IpsecDivertSpec{
			InetForward:     []IpsecDivertRule{{Ifname: "st0", Queue: 1001}},
			InetInput:       []IpsecDivertRule{{Ifname: "st0", Queue: 1002}},
			BridgeForward:   []IpsecDivertRule{{Ifname: "st0", Queue: 1003}},
			BridgeInput:     []IpsecDivertRule{{Ifname: "st0", Queue: 1004}},
			RunID:           "run-17321",
			InstallSequence: 1,
			LabelSchema:     IpsecDivertLabelSchema9506,
		}
		if err := in.InstallIpsecDivert(spec1); err != nil {
			t.Fatalf("initial ipsec divert install: %v", err)
		}
		if backend.postFlushGetRuleCount != 0 {
			t.Fatalf("success path issued %d post-flush GetRule readbacks, want 0", backend.postFlushGetRuleCount)
		}

		// Uncertain ACK with commit landed -> verifies BOTH inet & bridge plans (including metadata UserData).
		spec2 := spec1
		spec2.InetForward = []IpsecDivertRule{{Ifname: "st0", Master: "vrf-wan", Queue: 2001}}
		spec2.InstallSequence = 2
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		if err := in.InstallIpsecDivert(spec2); err != nil {
			t.Fatalf("ipsec divert two-family uncertain-ACK recovery failed: %v", err)
		}
		if backend.postFlushGetRuleCount == 0 {
			t.Fatal("ipsec divert uncertain-ACK recovery did not invoke post-flush readback")
		}

		// Uncertain ACK + committed + readback error -> fails closed preserving BOTH ENOBUFS and EIO.
		spec2Retry := spec2
		spec2Retry.InstallSequence = 3
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		backend.nextPostFlushReadErr = unix.EIO
		if err := in.InstallIpsecDivert(spec2Retry); !errors.Is(err, unix.ENOBUFS) || !errors.Is(err, unix.EIO) {
			t.Fatalf("two-family divert verify-error err = %v, want joined ENOBUFS + EIO", err)
		}

		// UserData-only mismatch: SAME InstallSequence (so metadata chain name matches!)
		// and SAME rules/exprs, ONLY RunID in rule.UserData differs -> fails closed
		// directly exercising the ruleUserData comparison in tableMatchesPlanInFamily.
		spec3WrongRun := spec2Retry
		spec3WrongRun.RunID = "run-17321-other"
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = false
		if err := in.InstallIpsecDivert(spec3WrongRun); !errors.Is(err, unix.ENOBUFS) || !strings.Contains(err.Error(), "userdata differs from plan") {
			t.Fatalf("UserData-only mismatch err = %v, want ENOBUFS + userdata differs from plan", err)
		}

		// Definite rejection on already-installed spec2Retry -> skips post-flush readback and preserves EINVAL.
		backend.nextFlushErr = unix.EINVAL
		backend.commitBeforeFlushErr = false
		if err := in.InstallIpsecDivert(spec2Retry); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("rejected ipsec divert err = %v, want EINVAL", err)
		}
		if backend.postFlushGetRuleCount != 0 {
			t.Fatalf("definite rejection triggered %d post-flush readbacks, want 0", backend.postFlushGetRuleCount)
		}

		// Two-family bridge-mismatch cell: inet receives spec4 while bridge stays stale -> fails closed
		// (kills mutating tablesMatchPlans to check only plans[0]).
		spec4 := spec2Retry
		spec4.InstallSequence = 4
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		backend.skipBridgeOnCommit = true
		if err := in.InstallIpsecDivert(spec4); !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("two-family bridge-mismatch err = %v, want ENOBUFS", err)
		}
	})

	t.Run("single_family_inet_divert", func(t *testing.T) {
		backend := newFakeNftBackend17321()
		in := backend.installer()
		spec := IpsecDivertSpec{
			InetForward:     []IpsecDivertRule{{Ifname: "st1", Queue: 3001}},
			InetInput:       []IpsecDivertRule{{Ifname: "st1", Queue: 3002}},
			RunID:           "run-17321-inet",
			InstallSequence: 1,
			LabelSchema:     IpsecDivertLabelSchema9506,
		}
		// Success path -> zero post-flush readbacks.
		if err := in.installIpsecDivertFamily(gnft.TableFamilyINet, spec.InetForward, spec.InetInput, spec); err != nil {
			t.Fatalf("initial single-family ipsec divert install: %v", err)
		}
		if backend.postFlushGetRuleCount != 0 {
			t.Fatalf("success path issued %d post-flush readbacks, want 0", backend.postFlushGetRuleCount)
		}

		// Uncertain ACK + committed -> recovers cleanly.
		spec2 := spec
		spec2.InstallSequence = 2
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		if err := in.installIpsecDivertFamily(gnft.TableFamilyINet, spec2.InetForward, spec2.InetInput, spec2); err != nil {
			t.Fatalf("single-family ipsec divert uncertain-ACK recovery failed: %v", err)
		}
		if backend.postFlushGetRuleCount == 0 {
			t.Fatal("single-family uncertain-ACK recovery did not invoke post-flush readback")
		}

		// Uncertain ACK + committed + readback error -> fails closed preserving BOTH ENOBUFS and EIO.
		spec3 := spec2
		spec3.InstallSequence = 3
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		backend.nextPostFlushReadErr = unix.EIO
		if err := in.installIpsecDivertFamily(gnft.TableFamilyINet, spec3.InetForward, spec3.InetInput, spec3); !errors.Is(err, unix.ENOBUFS) || !errors.Is(err, unix.EIO) {
			t.Fatalf("single-family verify-error err = %v, want joined ENOBUFS + EIO", err)
		}

		// Uncommitted uncertain ACK -> fails closed preserving ENOBUFS.
		spec4 := spec3
		spec4.InstallSequence = 4
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = false
		if err := in.installIpsecDivertFamily(gnft.TableFamilyINet, spec4.InetForward, spec4.InetInput, spec4); !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("uncommitted single-family ipsec divert err = %v, want ENOBUFS", err)
		}

		// Definite rejection on already-installed spec3 -> 0 post-flush readbacks.
		backend.nextFlushErr = unix.EINVAL
		backend.commitBeforeFlushErr = false
		if err := in.installIpsecDivertFamily(gnft.TableFamilyINet, spec3.InetForward, spec3.InetInput, spec3); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("rejected single-family ipsec divert err = %v, want EINVAL", err)
		}
		if backend.postFlushGetRuleCount != 0 {
			t.Fatalf("definite rejection triggered %d post-flush readbacks, want 0", backend.postFlushGetRuleCount)
		}
	})

	t.Run("quarantine_two_family_table", func(t *testing.T) {
		backend := newFakeNftBackend17321()
		in := backend.installer()
		spec := normalizeIpsecQuarantineSpec(IpsecDivertSpec{
			QuarantineAll:        true,
			QuarantineGeneration: 4,
			RunID:                "run-17321-q",
			InstallSequence:      1,
			LabelSchema:          IpsecDivertLabelSchema9506,
			CandidateIfindices:   []uint32{11, 22},
			LifelineNetdevs:      []string{"fxp0", "fab0"},
		})
		// Success path -> 0 post-flush readbacks.
		if err := in.installIpsecQuarantineTableAtomic(spec, IpsecQuarantineTableName, IpsecQuarantinePriority); err != nil {
			t.Fatalf("initial quarantine install: %v", err)
		}
		if backend.postFlushGetRuleCount != 0 {
			t.Fatalf("success path issued %d post-flush readbacks, want 0", backend.postFlushGetRuleCount)
		}

		// Uncertain ACK + committed -> recovers cleanly.
		spec2 := spec
		spec2.QuarantineGeneration = 5
		spec2.InstallSequence = 2
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		if err := in.installIpsecQuarantineTableAtomic(spec2, IpsecQuarantineTableName, IpsecQuarantinePriority); err != nil {
			t.Fatalf("ipsec quarantine uncertain-ACK recovery failed: %v", err)
		}
		if backend.postFlushGetRuleCount == 0 {
			t.Fatal("quarantine uncertain-ACK recovery did not invoke post-flush readback")
		}

		// Uncertain ACK + committed + readback error -> fails closed preserving BOTH ENOBUFS and EIO.
		spec3 := spec2
		spec3.QuarantineGeneration = 6
		spec3.InstallSequence = 3
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = true
		backend.nextPostFlushReadErr = unix.EIO
		if err := in.installIpsecQuarantineTableAtomic(spec3, IpsecQuarantineTableName, IpsecQuarantinePriority); !errors.Is(err, unix.ENOBUFS) || !errors.Is(err, unix.EIO) {
			t.Fatalf("quarantine verify-error err = %v, want joined ENOBUFS + EIO", err)
		}

		// Stale generation must not falsely match a newer uncommitted quarantine spec.
		specNext := spec3
		specNext.QuarantineGeneration = 7
		specNext.InstallSequence = 4
		backend.nextFlushErr = unix.ENOBUFS
		backend.commitBeforeFlushErr = false
		if err := in.installIpsecQuarantineTableAtomic(specNext, IpsecQuarantineTableName, IpsecQuarantinePriority); !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("uncommitted ipsec quarantine err = %v, want ENOBUFS", err)
		}

		// Definite rejection on already-installed spec3 -> 0 post-flush readbacks.
		backend.nextFlushErr = unix.EINVAL
		backend.commitBeforeFlushErr = false
		if err := in.installIpsecQuarantineTableAtomic(spec3, IpsecQuarantineTableName, IpsecQuarantinePriority); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("rejected ipsec quarantine err = %v, want EINVAL", err)
		}
		if backend.postFlushGetRuleCount != 0 {
			t.Fatalf("definite rejection triggered %d post-flush readbacks, want 0", backend.postFlushGetRuleCount)
		}
	})
}

func makeFakeCounterObjMsg17321(tableName, objName string, packets, bytes uint64, req netlink.Message) netlink.Message {
	counterData := nltest.MustMarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_COUNTER_BYTES, Data: binaryutil.BigEndian.PutUint64(bytes)},
		{Type: unix.NFTA_COUNTER_PACKETS, Data: binaryutil.BigEndian.PutUint64(packets)},
	})
	attrs := nltest.MustMarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_OBJ_TABLE, Data: []byte(tableName + "\x00")},
		{Type: unix.NFTA_OBJ_NAME, Data: []byte(objName + "\x00")},
		{Type: unix.NFTA_OBJ_TYPE, Data: binaryutil.BigEndian.PutUint32(uint32(gnft.ObjTypeCounter))},
		{Type: unix.NLA_F_NESTED | unix.NFTA_OBJ_DATA, Data: counterData},
	})
	return netlink.Message{
		Header: netlink.Header{
			Type:     netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_NEWOBJ),
			Sequence: req.Header.Sequence,
			PID:      req.Header.PID,
		},
		Data: append([]byte{byte(gnft.TableFamilyINet), unix.NFNETLINK_V0, 0, 0}, attrs...),
	}
}

func makeFakeQuotaObjMsg17321(tableName, objName string, req netlink.Message) netlink.Message {
	quotaData := nltest.MustMarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_QUOTA_BYTES, Data: binaryutil.BigEndian.PutUint64(1024)},
	})
	attrs := nltest.MustMarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_OBJ_TABLE, Data: []byte(tableName + "\x00")},
		{Type: unix.NFTA_OBJ_NAME, Data: []byte(objName + "\x00")},
		{Type: unix.NFTA_OBJ_TYPE, Data: binaryutil.BigEndian.PutUint32(uint32(gnft.ObjTypeQuota))},
		{Type: unix.NLA_F_NESTED | unix.NFTA_OBJ_DATA, Data: quotaData},
	})
	return netlink.Message{
		Header: netlink.Header{
			Type:     netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_NEWOBJ),
			Sequence: req.Header.Sequence,
			PID:      req.Header.PID,
		},
		Data: append([]byte{byte(gnft.TableFamilyINet), unix.NFNETLINK_V0, 0, 0}, attrs...),
	}
}

func TestReadNamedCountersAndReaders_17321(t *testing.T) {
	t.Run("absent_table_and_errors", func(t *testing.T) {
		emptyDial := func() (*gnft.Conn, error) {
			return gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
				return nlErrReply17321(unix.ENOENT, req)
			}))
		}
		if got, present, err := readNamedCountersWith(emptyDial, gnft.TableFamilyINet, HostInboundTableName); err != nil || present || len(got) != 0 {
			t.Fatalf("readNamedCountersWith(ENOENT) = (%v, %v, %v), want (nil, false, nil)", got, present, err)
		}
		if got, err := readLo0CountersWith(emptyDial); err != nil || len(got) != 0 {
			t.Fatalf("readLo0CountersWith(absent) = (%v, %v), want (nil, nil)", got, err)
		}
		if got, err := readHostInboundAcceptCountersWith(emptyDial); err != nil || len(got) != 0 {
			t.Fatalf("readHostInboundAcceptCountersWith(absent) = (%v, %v), want (nil, nil)", got, err)
		}
		if got, state, err := readHostInboundDenyCountersWith(emptyDial); err != nil || state != HostInboundTableAbsent || len(got) != 0 {
			t.Fatalf("readHostInboundDenyCountersWith(absent) = (%v, %v, %v), want (nil, Absent, nil)", got, state, err)
		}
		if got, err := readHostInboundJunosHostDenyCountersWith(emptyDial); err != nil || len(got) != 0 {
			t.Fatalf("readHostInboundJunosHostDenyCountersWith(absent) = (%v, %v), want (nil, nil)", got, err)
		}
		if got, ok, err := readTransitFenceCounterWith(emptyDial); err != nil || ok || got != (TransitFenceCounter{}) {
			t.Fatalf("readTransitFenceCounterWith(absent) = (%+v, %v, %v), want zero/false/nil", got, ok, err)
		}

		errDial := func() (*gnft.Conn, error) {
			return gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
				return nlErrReply17321(unix.EPERM, req)
			}))
		}
		if _, err := readLo0CountersWith(errDial); !errors.Is(err, unix.EPERM) {
			t.Fatalf("readLo0CountersWith(EPERM) err = %v, want EPERM", err)
		}
		if _, _, err := readHostInboundDenyCountersWith(errDial); !errors.Is(err, unix.EPERM) {
			t.Fatalf("readHostInboundDenyCountersWith(EPERM) err = %v, want EPERM", err)
		}
		if _, _, err := readTransitFenceCounterWith(errDial); !errors.Is(err, unix.EPERM) {
			t.Fatalf("readTransitFenceCounterWith(EPERM) err = %v, want EPERM", err)
		}
	})

	t.Run("getobj_mid_read_enoent_and_eperm", func(t *testing.T) {
		tbl := &gnft.Table{Family: gnft.TableFamilyINet, Name: HostInboundTableName}
		cENOENT, err := gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			return nlErrReply17321(unix.ENOENT, req)
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got, present, err := readNamedCountersForTable(cENOENT, tbl); err != nil || present || len(got) != 0 {
			t.Fatalf("readNamedCountersForTable(ENOENT) = (%v, %v, %v), want (nil, false, nil)", got, present, err)
		}

		cEPERM, err := gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			return nlErrReply17321(unix.EPERM, req)
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got, present, err := readNamedCountersForTable(cEPERM, tbl); err == nil || !strings.Contains(err.Error(), unix.EPERM.Error()) || present || len(got) != 0 {
			t.Fatalf("readNamedCountersForTable(EPERM) = (%v, %v, %v), want (nil, false, EPERM error)", got, present, err)
		}
	})

	t.Run("reset_lo0_counters_with", func(t *testing.T) {
		backend := newFakeNftBackend17321()
		in := backend.installer()

		// Absent table -> clean no-op without calling ResetObjects.
		if err := resetLo0CountersWith(in.newConn); err != nil {
			t.Fatalf("resetLo0CountersWith(absent) = %v, want nil", err)
		}
		if backend.resetObjCount != 0 {
			t.Fatalf("resetObjCount = %d on absent table, want 0", backend.resetObjCount)
		}

		// Present table -> invokes ResetObjects.
		if _, err := in.InstallLo0(Lo0FilterSpec{}); err != nil {
			t.Fatalf("install lo0 table: %v", err)
		}
		if err := resetLo0CountersWith(in.newConn); err != nil {
			t.Fatalf("resetLo0CountersWith(present) = %v, want nil", err)
		}
		if backend.resetObjCount != 1 {
			t.Fatalf("resetObjCount = %d on present table, want 1", backend.resetObjCount)
		}

		// Table vanished mid-reset (ENOENT) -> nil.
		backend.nextResetObjErr = unix.ENOENT
		if err := resetLo0CountersWith(in.newConn); err != nil {
			t.Fatalf("resetLo0CountersWith(ENOENT) = %v, want nil", err)
		}

		// Real netlink error (EPERM) -> wrapped error.
		backend.nextResetObjErr = unix.EPERM
		if err := resetLo0CountersWith(in.newConn); err == nil || !strings.Contains(err.Error(), unix.EPERM.Error()) {
			t.Fatalf("resetLo0CountersWith(EPERM) = %v, want EPERM error", err)
		}
	})

	t.Run("host_inbound_and_lo0_readers_parity", func(t *testing.T) {
		newConn := func(tableName string, objs func(req netlink.Message) []netlink.Message) func() (*gnft.Conn, error) {
			return func() (*gnft.Conn, error) {
				return gnft.New(gnft.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
					m := req[0]
					switch uint16(m.Header.Type) & 0xff {
					case unix.NFT_MSG_GETTABLE:
						attrs := nltest.MustMarshalAttributes([]netlink.Attribute{
							{Type: unix.NFTA_TABLE_NAME, Data: []byte(tableName + "\x00")},
						})
						return []netlink.Message{{
							Header: netlink.Header{
								Type:     netlink.HeaderType((unix.NFNL_SUBSYS_NFTABLES << 8) | unix.NFT_MSG_NEWTABLE),
								Sequence: m.Header.Sequence,
								PID:      m.Header.PID,
							},
							Data: append([]byte{byte(gnft.TableFamilyINet), unix.NFNETLINK_V0, 0, 0}, attrs...),
						}}, nil
					case unix.NFT_MSG_GETOBJ:
						return objs(m), nil
					default:
						return nil, nil
					}
				}))
			}
		}

		// Counterless table (present with only a non-counter quota object) -> HostInboundTableCounterless.
		counterlessConn := newConn(HostInboundTableName, func(req netlink.Message) []netlink.Message {
			return []netlink.Message{makeFakeQuotaObjMsg17321(HostInboundTableName, "not_a_counter", req)}
		})
		if got, state, err := readHostInboundDenyCountersWith(counterlessConn); err != nil || state != HostInboundTableCounterless || len(got) != 0 {
			t.Fatalf("counterless deny read = (%v, %v, %v), want (nil, Counterless, nil)", got, state, err)
		}

		// Mixed host-inbound table with deny, accept, junos-host, and foreign counters.
		hiConn := newConn(HostInboundTableName, func(req netlink.Message) []netlink.Message {
			return []netlink.Message{
				makeFakeCounterObjMsg17321(HostInboundTableName, HostInboundDenyCounterName("wan", "ip"), 7, 700, req),
				makeFakeCounterObjMsg17321(HostInboundTableName, HostInboundAcceptCounterName(HostInboundAcceptICMP6ND), 11, 1100, req),
				makeFakeCounterObjMsg17321(HostInboundTableName, HostInboundJunosHostDenyCounterName("dmz", "ip6"), 3, 300, req),
				makeFakeCounterObjMsg17321(HostInboundTableName, "foreign_counter", 99, 9999, req),
			}
		})
		deny, state, err := readHostInboundDenyCountersWith(hiConn)
		if err != nil || state != HostInboundTableCounted || len(deny) != 1 || deny[0] != (HostInboundDenyCount{Zone: "wan", Family: "ip", Packets: 7, Bytes: 700}) {
			t.Fatalf("deny read = (%+v, %v, %v)", deny, state, err)
		}
		acc, err := readHostInboundAcceptCountersWith(hiConn)
		if err != nil || len(acc) != 1 || acc[0] != (HostInboundAcceptCount{Type: HostInboundAcceptICMP6ND, Packets: 11, Bytes: 1100}) {
			t.Fatalf("accept read = (%+v, %v)", acc, err)
		}
		jh, err := readHostInboundJunosHostDenyCountersWith(hiConn)
		if err != nil || len(jh) != 1 || jh[0] != (HostInboundJunosHostDenyCount{Scope: "dmz", Family: "ip6", Packets: 3, Bytes: 300}) {
			t.Fatalf("junos-host read = (%+v, %v)", jh, err)
		}

		// lo0 counters: regular + implicit discard + foreign skipped.
		lo0Conn := newConn(Lo0TableName, func(req netlink.Message) []netlink.Message {
			return []netlink.Message{
				makeFakeCounterObjMsg17321(Lo0TableName, Lo0CounterName("ssh-hits"), 5, 500, req),
				makeFakeCounterObjMsg17321(Lo0TableName, Lo0ImplicitDiscardCounterName("inet6"), 2, 200, req),
				makeFakeCounterObjMsg17321(Lo0TableName, "unrelated", 1, 10, req),
			}
		})
		lo0, err := readLo0CountersWith(lo0Conn)
		if err != nil || len(lo0) != 2 {
			t.Fatalf("lo0 read = (%+v, %v), want 2 entries", lo0, err)
		}
		if lo0[0] != (Lo0Count{Counter: "ssh-hits", Packets: 5, Bytes: 500}) ||
			lo0[1] != (Lo0Count{ImplicitDiscardFamily: "inet6", Packets: 2, Bytes: 200}) {
			t.Fatalf("lo0 entries = %+v", lo0)
		}
	})

	t.Run("transit_fence_counter_requires_witness_rule", func(t *testing.T) {
		backend := newFakeNftBackend17321()
		in := backend.installer()
		spec := witnessForwardFenceSpec10478(HostInboundDelegatedIfname)
		if err := in.InstallArmedTransitFence(spec); err != nil {
			t.Fatalf("install armed transit fence: %v", err)
		}
		// Seed non-zero packet/byte values on the stored witness counter object.
		tbl := backend.tables[fakeNftTableKey17321{family: byte(gnft.TableFamilyINet), name: TransitBarrierTableName}]
		if tbl == nil || len(tbl.objects) != 1 {
			t.Fatalf("expected 1 witness counter object in inet %s", TransitBarrierTableName)
		}
		tbl.objects[0] = makeFakeCounterObjMsg17321(TransitBarrierTableName, TransitFenceDeliveredCounterName, 42, 4200, netlink.Message{})

		got, ok, err := readTransitFenceCounterWith(in.newConn)
		if err != nil || !ok || got != (TransitFenceCounter{Packets: 42, Bytes: 4200}) {
			t.Fatalf("readTransitFenceCounterWith(armed) = (%+v, %v, %v), want ({42 4200}, true, nil)", got, ok, err)
		}

		// Removing the witness rule makes the counter unavailable even if the object still exists.
		tbl.rules["forward"] = nil
		got, ok, err = readTransitFenceCounterWith(in.newConn)
		if err != nil || ok || got != (TransitFenceCounter{}) {
			t.Fatalf("readTransitFenceCounterWith(no witness rule) = (%+v, %v, %v), want zero/false/nil", got, ok, err)
		}
	})
}

func TestInstallRSTSuppressionUsesCommitAndFindTable_17321(t *testing.T) {
	backend := newFakeNftBackend17321()
	in := backend.installer()

	// Empty addrs on absent table -> no Flush.
	if err := in.installRSTSuppression(nil, nil); err != nil {
		t.Fatalf("empty install on absent table: %v", err)
	}
	if backend.flushCount != 0 {
		t.Fatalf("flushCount = %d for empty absent table, want 0", backend.flushCount)
	}

	// Install v4 + v6 addresses -> single atomic Flush.
	v4 := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	v6 := []netip.Addr{netip.MustParseAddr("2001:db8::10")}
	if err := in.installRSTSuppression(v4, v6); err != nil {
		t.Fatalf("install RST suppression: %v", err)
	}
	if backend.flushCount != 1 {
		t.Fatalf("flushCount = %d after install, want 1", backend.flushCount)
	}
	key := fakeNftTableKey17321{family: byte(gnft.TableFamilyINet), name: rstTableName}
	if _, ok := backend.tables[key]; !ok {
		t.Fatal("RST suppression table missing after install")
	}

	// Empty addrs on existing table -> deletes table in one atomic Flush.
	if err := in.installRSTSuppression(nil, nil); err != nil {
		t.Fatalf("clear RST suppression: %v", err)
	}
	if backend.flushCount != 2 {
		t.Fatalf("flushCount = %d after clear, want 2", backend.flushCount)
	}
	if _, ok := backend.tables[key]; ok {
		t.Fatal("RST suppression table remained after empty clear")
	}

	// Flush error propagates cleanly.
	backend.nextFlushErr = unix.EPERM
	if err := in.installRSTSuppression(v4, nil); !errors.Is(err, unix.EPERM) {
		t.Fatalf("RST suppression EPERM err = %v, want EPERM", err)
	}
}
