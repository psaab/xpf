package daemon

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
)

var forbiddenHostStatePrefixes19084 = []string{
	"/etc/",
	"/var/lib/xpf",
	"/var/log/",
	"/run/xpf",
}

// TestProductionStatePathsRedirectedUnderTest19084 pins the defence-in-depth
// redirects wired by pkg/daemon's TestMain and redirectProductionStatePaths19084
// (#19084, #19102). Whole-root containment on root runs comes from
// scripts/testguard-root-view.sh; this cell verifies what TestMain itself
// redirects:
//   - every in-package and configstore seam set by TestMain /
//     redirectProductionStatePaths19084 points inside testMainTempDir19084 and
//     never names a host path under /etc/, /var/lib/xpf, /var/log/, or /run/xpf;
//   - the cross-package cluster (SetStateDirForTesting) and API TLS
//     (SetDefaultTLSSelfSignedDirForTesting) hooks took effect at runtime;
//   - reset_handoff_testmain_test.go still wires TestMain ->
//     redirectProductionStatePaths19084 + installShadowUtilsTestGuard19102 and
//     calls every cross-package hook (cluster, api, dataplane), and every path
//     var assigned in redirectProductionStatePaths19084 is listed here.
func TestProductionStatePathsRedirectedUnderTest19084(t *testing.T) {
	paths := currentRedirectedProductionPaths19084()
	for _, p := range checkRedirectedStatePaths19102(testMainTempDir19084, paths) {
		t.Error(p)
	}

	tmSrc, err := os.ReadFile("reset_handoff_testmain_test.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := make(map[string]bool, len(paths))
	for name := range paths {
		checked[name] = true
	}
	for _, p := range auditDaemonTestMainHooks19102(string(tmSrc), checked) {
		t.Error(p)
	}
}

func currentRedirectedProductionPaths19084() map[string]string {
	paths := map[string]string{
		"chronySourcesPath":                      chronySourcesPath,
		"chronyThresholdPath":                    chronyThresholdPath,
		"chronyAcquisitionPath":                  chronyAcquisitionPath,
		"localtimePath":                          localtimePath,
		"timezoneFilePath":                       timezoneFilePath,
		"sshKnownHostsPath":                      sshKnownHostsPath,
		"sshdConfPath":                           sshdConfPath,
		"rsyslogConfDir":                         rsyslogConfDir,
		"transitOwnershipRecordFile":             transitOwnershipRecordFile,
		"configstore.TransitOwnershipRecordPath": configstore.TransitOwnershipRecordPath,
		"feedShrinkHistoryPath":                  feedShrinkHistoryPath,
		"defaultSNMPBootsPath":                   defaultSNMPBootsPath,
		"defaultSNMPEngineIDPath":                defaultSNMPEngineIDPath,
		"ipsecQuarantineIdentityPath9506":        ipsecQuarantineIdentityPath9506,
		"redirectKnobSnapshotFile":               redirectKnobSnapshotFile,
		"eventModeSecurityLogPath":               eventModeSecurityLogPath,
		"sudoersDir":                             sudoersDir,
		"provisionedUsersDir":                    provisionedUsersDir,
		"configstore.ResetHandoffPath":           configstore.ResetHandoffPath,
		"applianceMarkerFile":                    applianceMarkerFile,
		"sshdPAMCommonAuthPath":                  sshdPAMCommonAuthPath,
		"hostnamePath":                           hostnamePath,
		"bootNamingModeMarkerPath":               bootNamingModeMarkerPath,
		"api.defaultTLSSelfSignedDir":            api.DefaultTLSSelfSignedDirForTesting(),
	}
	for name, p := range cluster.StateDirPathsForTesting() {
		paths["cluster."+name] = p
	}
	return paths
}

func checkRedirectedStatePaths19102(tempDir string, paths map[string]string) []string {
	var problems []string
	if tempDir == "" {
		problems = append(problems, "testMainTempDir19084 is empty; TestMain did not record its temp dir")
	}
	cleanTemp := filepath.Clean(tempDir)
	tempPrefix := cleanTemp + string(os.PathSeparator)

	names := make([]string, 0, len(paths))
	for name := range paths {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := paths[name]
		if p == "" {
			problems = append(problems, fmt.Sprintf("%s = %q under test; TestMain must point it at the package temp dir (#19084)", name, p))
			continue
		}
		for _, bad := range forbiddenHostStatePrefixes19084 {
			if strings.HasPrefix(p, bad) {
				problems = append(problems, fmt.Sprintf("%s = %q under test (forbidden host prefix %q); TestMain must point it at the package temp dir (#19084)", name, p, bad))
				break
			}
		}
		if tempDir != "" && !strings.HasPrefix(filepath.Clean(p), tempPrefix) {
			problems = append(problems, fmt.Sprintf("%s = %q is outside TestMain temp dir %q (#19102)", name, p, cleanTemp))
		}
	}
	return problems
}

func exprKey19102(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if pkg, ok := x.X.(*ast.Ident); ok {
			return pkg.Name + "." + x.Sel.Name
		}
	}
	return ""
}

// auditDaemonTestMainHooks19102 parses reset_handoff_testmain_test.go and
// verifies:
//  1. TestMain calls redirectProductionStatePaths19084 and
//     installShadowUtilsTestGuard19102 before testguard.Run(m);
//  2. redirectProductionStatePaths19084 calls cluster.SetStateDirForTesting,
//     api.SetDefaultTLSSelfSignedDirForTesting, and
//     dataplane.SetRSSBootKeyPathForTest;
//  3. every path seam assigned in redirectProductionStatePaths19084 is present
//     in checkedSeams so a new redirect cannot silently omit its assertion.
func auditDaemonTestMainHooks19102(src string, checkedSeams map[string]bool) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "reset_handoff_testmain_test.go", src, 0)
	if err != nil {
		return []string{fmt.Sprintf("parse reset_handoff_testmain_test.go: %v", err)}
	}
	var testMainBody, redirectBody *ast.BlockStmt
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		switch fn.Name.Name {
		case "TestMain":
			testMainBody = fn.Body
		case "redirectProductionStatePaths19084":
			redirectBody = fn.Body
		}
	}
	var problems []string
	if testMainBody == nil {
		return []string{"pkg/daemon TestMain not found"}
	}
	if redirectBody == nil {
		return []string{"redirectProductionStatePaths19084 not found"}
	}

	// 1. Check TestMain calls both hooks before testguard.Run(m).
	callPos := map[string]token.Pos{}
	ast.Inspect(testMainBody, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		key := exprKey19102(call.Fun)
		if key != "" {
			if _, seen := callPos[key]; !seen {
				callPos[key] = call.Pos()
			}
		}
		return true
	})
	runPos := callPos["testguard.Run"]
	for _, req := range []string{"redirectProductionStatePaths19084", "installShadowUtilsTestGuard19102"} {
		pos := callPos[req]
		if pos == token.NoPos {
			problems = append(problems, fmt.Sprintf("TestMain does not call %s", req))
		} else if runPos != token.NoPos && pos > runPos {
			problems = append(problems, fmt.Sprintf("TestMain calls %s after testguard.Run", req))
		}
	}

	// 2. Check redirectProductionStatePaths19084 invokes every cross-package hook.
	redirectCalls := map[string]bool{}
	ast.Inspect(redirectBody, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if key := exprKey19102(call.Fun); key != "" {
				redirectCalls[key] = true
			}
		}
		return true
	})
	for _, hook := range []string{
		"cluster.SetStateDirForTesting",
		"api.SetDefaultTLSSelfSignedDirForTesting",
		"dataplane.SetRSSBootKeyPathForTest",
	} {
		if !redirectCalls[hook] {
			problems = append(problems, fmt.Sprintf("redirectProductionStatePaths19084 does not call %s", hook))
		}
	}

	// 3. Check every non-local assignment in redirectProductionStatePaths19084
	// is covered by TestProductionStatePathsRedirectedUnderTest19084.
	ignoredTargets := map[string]bool{
		"_":                            true,
		"productionStateDefaults19084": true,
	}
	ast.Inspect(redirectBody, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || assign.Tok != token.ASSIGN {
			return true
		}
		for _, lhs := range assign.Lhs {
			key := exprKey19102(lhs)
			if key == "" || ignoredTargets[key] {
				continue
			}
			if !checkedSeams[key] {
				problems = append(problems, fmt.Sprintf(
					"redirectProductionStatePaths19084 assigns %s, which is missing from TestProductionStatePathsRedirectedUnderTest19084",
					key))
			}
		}
		return true
	})
	return problems
}

// TestProductionStatePathGuardsKillMutants19102 proves that removing any
// TestMain hook call (daemon redirect, shadow-utils guard, cluster state dir,
// API TLS dir, dataplane RSS boot key), omitting a seam from the checked map,
// or leaving any runtime path on a production prefix is caught.
func TestProductionStatePathGuardsKillMutants19102(t *testing.T) {
	tmBytes, err := os.ReadFile("reset_handoff_testmain_test.go")
	if err != nil {
		t.Fatal(err)
	}
	tmSrc := string(tmBytes)
	basePaths := currentRedirectedProductionPaths19084()
	checked := make(map[string]bool, len(basePaths))
	for name := range basePaths {
		checked[name] = true
	}

	if probs := auditDaemonTestMainHooks19102(tmSrc, checked); len(probs) != 0 {
		t.Fatalf("clean control failed hook audit: %v", probs)
	}

	hookMutants := []struct {
		name       string
		target     string
		replace    string
		wantSubstr string
	}{
		{
			name:       "remove redirectProductionStatePaths19084 from TestMain",
			target:     "redirectProductionStatePaths19084(dir)",
			replace:    "// removed",
			wantSubstr: "redirectProductionStatePaths19084",
		},
		{
			name:       "remove installShadowUtilsTestGuard19102 from TestMain",
			target:     "installShadowUtilsTestGuard19102()",
			replace:    "// removed",
			wantSubstr: "installShadowUtilsTestGuard19102",
		},
		{
			name:       "remove cluster.SetStateDirForTesting from redirect helper",
			target:     "_ = cluster.SetStateDirForTesting(state)",
			replace:    "// removed",
			wantSubstr: "cluster.SetStateDirForTesting",
		},
		{
			name:       "remove api.SetDefaultTLSSelfSignedDirForTesting from redirect helper",
			target:     `_ = api.SetDefaultTLSSelfSignedDirForTesting(filepath.Join(etc, "xpf/tls"))`,
			replace:    "// removed",
			wantSubstr: "api.SetDefaultTLSSelfSignedDirForTesting",
		},
		{
			name:       "remove dataplane.SetRSSBootKeyPathForTest from redirect helper",
			target:     `_ = dataplane.SetRSSBootKeyPathForTest(filepath.Join(dir, "run-xpf", "rss-hash-key"))`,
			replace:    "// removed",
			wantSubstr: "dataplane.SetRSSBootKeyPathForTest",
		},
		{
			name:       "add unlisted seam assignment to redirect helper",
			target:     `eventModeSecurityLogPath = filepath.Join(dir, "var-log-xpf", "security.log")`,
			replace:    "eventModeSecurityLogPath = filepath.Join(dir, \"var-log-xpf\", \"security.log\")\n\tunlistedSeam19102 = filepath.Join(state, \"unlisted\")",
			wantSubstr: "unlistedSeam19102",
		},
	}

	for _, tc := range hookMutants {
		t.Run(tc.name, func(t *testing.T) {
			mut := strings.Replace(tmSrc, tc.target, tc.replace, 1)
			if mut == tmSrc {
				t.Fatalf("mutant setup failed: target %q not found in reset_handoff_testmain_test.go", tc.target)
			}
			probs := auditDaemonTestMainHooks19102(mut, checked)
			matched := false
			for _, p := range probs {
				if strings.Contains(p, tc.wantSubstr) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("mutant %q survived: problems=%v, want substring %q", tc.name, probs, tc.wantSubstr)
			}
		})
	}

	// Runtime-value mutants: verify that unredirected cluster, TLS, or daemon
	// paths are rejected by checkRedirectedStatePaths19102.
	runtimeMutants := []struct {
		name string
		key  string
		val  string
	}{
		{"cluster hook skipped", "cluster.bootEpochPath", "/var/lib/xpf/ha-boot-epoch"},
		{"api TLS hook skipped", "api.defaultTLSSelfSignedDir", "/etc/xpf/tls"},
		{"event mode security log unredirected", "eventModeSecurityLogPath", "/var/log/xpf/security.log"},
		{"run path unredirected", "redirectKnobSnapshotFile", "/run/xpf/no-redirects.json"},
		{"path outside TestMain temp dir", "feedShrinkHistoryPath", "/tmp/outside-testmain/feed.json"},
	}
	for _, tc := range runtimeMutants {
		t.Run(tc.name, func(t *testing.T) {
			mut := make(map[string]string, len(basePaths))
			for k, v := range basePaths {
				mut[k] = v
			}
			mut[tc.key] = tc.val
			probs := checkRedirectedStatePaths19102(testMainTempDir19084, mut)
			matched := false
			for _, p := range probs {
				if strings.Contains(p, tc.key) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("runtime mutant %q survived: problems=%v", tc.name, probs)
			}
		})
	}
}
