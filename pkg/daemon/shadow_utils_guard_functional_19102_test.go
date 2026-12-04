//go:build functional1944

package daemon

// Under -tags functional1944, login_password_functional_test.go intentionally
// exercises real shadow-utils against /etc/shadow in a disposable environment,
// so the ordinary-test shadow-utils guard (#19102) is a no-op.
func installShadowUtilsTestGuard19102() {}

func shadowUtilsGuardViolations19102() string { return "" }
