package grpcapi

import (
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestStampSessionAppFieldsCategoryAndID20368 verifies that GetSessions stamps
// AppId and ApplicationCategory authoritatively from (cfg, application, appID):
//   - L4 apps named like built-in DPI protocols ("ssh", "dns", "http") with a
//     non-L7 AppID or AppID 0 receive an empty ApplicationCategory;
//   - Built-in L7 DPI AppIDs receive their canonical built-in category;
//   - Custom L7 apps receive their configured category (or default "custom"),
//     memoized per AppID in sessionFilter.appCategories (#20368).
func TestStampSessionAppFieldsCategoryAndID20368(t *testing.T) {
	cfg := &config.Config{
		Services: config.ServicesConfig{
			AppID: &config.AppIDConfig{
				CustomApps: map[string]*config.AppIDCustomApp{
					"corp-rpc": {
						Name:      "corp-rpc",
						Category:  "internal-rpc",
						Hostnames: []string{"rpc.corp.example"},
					},
					"corp-default": {
						Name:      "corp-default",
						Hostnames: []string{"misc.corp.example"},
					},
				},
			},
		},
	}

	customByName := make(map[string]config.AssignedAppID)
	appNames := map[config.AssignedAppID]string{
		12:    "ssh", // L4 application named like built-in L7 protocol
		60006: "junos:SSH",
	}
	for _, c := range appid.CustomL7Assignments(cfg) {
		customByName[c.Name] = c.AppID
		appNames[c.AppID] = c.Name
	}

	f := &sessionFilter{
		cfg:      cfg,
		appNames: appNames,
	}

	t.Run("l4_app_named_ssh_has_no_l7_category", func(t *testing.T) {
		se := &pb.SessionEntry{}
		f.stampSessionAppFields(se, 6, 50000, 22, 12)
		if se.AppId != 12 {
			t.Errorf("AppId = %d, want 12", se.AppId)
		}
		if se.Application != "ssh" {
			t.Errorf("Application = %q, want ssh", se.Application)
		}
		if se.ApplicationCategory != "" {
			t.Errorf("L4 app named ssh got false L7 category %q, want empty", se.ApplicationCategory)
		}
	})

	t.Run("unclassified_port_fallback_has_no_l7_category", func(t *testing.T) {
		se := &pb.SessionEntry{}
		f.stampSessionAppFields(se, 6, 50000, 22, 0)
		if se.AppId != 0 {
			t.Errorf("AppId = %d, want 0", se.AppId)
		}
		if se.ApplicationCategory != "" {
			t.Errorf("AppID=0 port-fallback got false L7 category %q, want empty", se.ApplicationCategory)
		}
	})

	t.Run("builtin_l7_ssh_gets_remote_access", func(t *testing.T) {
		se := &pb.SessionEntry{}
		f.stampSessionAppFields(se, 6, 50000, 22, 60006)
		if se.AppId != 60006 {
			t.Errorf("AppId = %d, want 60006", se.AppId)
		}
		if se.ApplicationCategory != "remote-access" {
			t.Errorf("built-in L7 SSH ApplicationCategory = %q, want remote-access", se.ApplicationCategory)
		}
	})

	t.Run("custom_l7_apps_preserve_explicit_and_default_categories", func(t *testing.T) {
		rpcID := customByName["corp-rpc"]
		if rpcID == 0 {
			t.Fatal("corp-rpc custom L7 assignment missing")
		}
		se1 := &pb.SessionEntry{}
		f.stampSessionAppFields(se1, 6, 50000, 443, rpcID)
		if se1.AppId != uint32(rpcID) || se1.Application != "corp-rpc" || se1.ApplicationCategory != "internal-rpc" {
			t.Errorf("corp-rpc entry = {id=%d app=%q cat=%q}, want {id=%d app=corp-rpc cat=internal-rpc}",
				se1.AppId, se1.Application, se1.ApplicationCategory, rpcID)
		}

		defID := customByName["corp-default"]
		if defID == 0 {
			t.Fatal("corp-default custom L7 assignment missing")
		}
		se2 := &pb.SessionEntry{}
		f.stampSessionAppFields(se2, 6, 50000, 443, defID)
		if se2.AppId != uint32(defID) || se2.Application != "corp-default" || se2.ApplicationCategory != appid.DefaultDPICustomCategory {
			t.Errorf("corp-default entry = {id=%d app=%q cat=%q}, want {id=%d app=corp-default cat=%q}",
				se2.AppId, se2.Application, se2.ApplicationCategory, defID, appid.DefaultDPICustomCategory)
		}
	})
}
