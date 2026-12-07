package daemon

// #5011/#19483 render-side belt (defense-in-depth): applyTimezone builds the
// /etc/localtime symlink target from the operator-supplied `system time-zone`
// value. Even if a traversal or invalid value slips past strict commit-check
// (config.ValidateTimeZone) on the tolerant load / peer-sync path (#1960),
// zoneinfoTargetUnder must refuse any target that escapes /usr/share/zoneinfo
// or fails canonical IANA validation, so applyTimezone never corrupts
// /etc/localtime.
//
// Fail-on-revert: bypass config.ValidateTimeZoneInRoot inside
// zoneinfoTargetUnder and the "escapes" assertions below fire.

import "testing"

func TestZoneinfoTarget_ContainsValid_5011(t *testing.T) {
	cases := map[string]string{
		"UTC":                 "/usr/share/zoneinfo/UTC",
		"America/Los_Angeles": "/usr/share/zoneinfo/America/Los_Angeles",
		"Etc/GMT+5":           "/usr/share/zoneinfo/Etc/GMT+5",
	}
	for tz, want := range cases {
		got, err := zoneinfoTargetUnder(zoneinfoRoot, tz)
		if err != nil {
			t.Errorf("zoneinfoTargetUnder(%q) err=%v, want nil", tz, err)
			continue
		}
		if got != want {
			t.Errorf("zoneinfoTargetUnder(%q) = %q, want %q", tz, got, want)
		}
	}
}

func TestZoneinfoTarget_RejectsEscape_5011(t *testing.T) {
	escapes := []string{
		"",                  // root itself, not a zone file
		".",                 // root itself
		"..",                // parent of root
		"../../etc/shadow",  // traversal to an arbitrary file
		"/etc/localtime",    // absolute path -> outside root
		"Foo/../../etc/pwd", // interior traversal escaping root
		"./UTC",             // relative dot component
		"America/./New_York",
		"America//New_York",
	}
	for _, tz := range escapes {
		if got, err := zoneinfoTargetUnder(zoneinfoRoot, tz); err == nil {
			t.Errorf("zoneinfoTargetUnder(%q) = (%q, nil), want error", tz, got)
		}
	}
}
