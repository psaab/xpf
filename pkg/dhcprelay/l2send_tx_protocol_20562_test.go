//go:build linux

package dhcprelay

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestL2SenderTxProtocolNotRXTap20562 is the #20562 regression pinning the
// #15235 A51-04 invariant on DHCP relay's TX-only AF_PACKET sender:
// newL2Sender must open AF_PACKET/SOCK_RAW with l2TxProtocol (0), never with
// ETH_P_IP or ETH_P_ALL, and must not Bind (which would register an unread
// RX packet tap on the interface).
func TestL2SenderTxProtocolNotRXTap20562(t *testing.T) {
	if l2TxProtocol != 0 {
		t.Fatalf("l2TxProtocol = %d, want 0", l2TxProtocol)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "l2send_linux.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "newL2Sender" {
			continue
		}
		foundSocket := false
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "Socket":
				for _, a := range call.Args {
					if id, ok := a.(*ast.Ident); ok && id.Name == "l2TxProtocol" {
						foundSocket = true
					}
					ast.Inspect(a, func(sub ast.Node) bool {
						if s, ok := sub.(*ast.SelectorExpr); ok && (s.Sel.Name == "ETH_P_IP" || s.Sel.Name == "ETH_P_ALL") {
							t.Fatalf("newL2Sender still creates TX-only AF_PACKET socket with %s (RX tap)", s.Sel.Name)
						}
						return true
					})
				}
			case "Bind":
				t.Fatal("newL2Sender still calls Bind on TX-only AF_PACKET socket (registers RX tap)")
			}
			return true
		})
		if !foundSocket {
			t.Fatal("newL2Sender does not pass l2TxProtocol to linuxsock.Socket")
		}
		return
	}
	t.Fatal("newL2Sender not found in l2send_linux.go")
}
