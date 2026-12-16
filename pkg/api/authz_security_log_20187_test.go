package api

import "testing"

// TestSecurityEventsAndSSEChargeShowSecurityLog_20187 verifies that
// deny-commands "^show security log$" refuses unfiltered and filtered
// GET /api/v1/security/events as well as both SSE event feeds
// (/api/v1/events/stream and /api/v1/logs/stream), while a daemon-log-only
// deny ("^show log$") does not falsely block security events (#20187).
func TestSecurityEventsAndSSEChargeShowSecurityLog_20187(t *testing.T) {
	denySecLog := cfg14146(t, "^show security log$", "")
	for _, path := range []string{
		"/api/v1/security/events",
		"/api/v1/security/events?protocol=tcp",
		"/api/v1/events/stream",
		"/api/v1/logs/stream",
	} {
		if err := call9952(t, denySecLog, "limited", "GET", path, ""); err == nil {
			t.Errorf("GET %s ALLOWED under deny-commands ^show security log$ (#20187)", path)
		}
	}

	// Control: daemon-log deny (`^show log$`) must not block security event endpoints.
	denyDaemonLog := cfg14146(t, "^show log$", "")
	for _, path := range []string{
		"/api/v1/security/events",
		"/api/v1/events/stream",
		"/api/v1/logs/stream",
	} {
		if err := call9952(t, denyDaemonLog, "limited", "GET", path, ""); err != nil {
			t.Errorf("GET %s unexpectedly refused by daemon-log-only deny ^show log$: %v", path, err)
		}
	}
}
