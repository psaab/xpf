package grpcapi

import (
	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// stampSessionAppFields resolves and stamps Application, AppId, and
// ApplicationCategory on se from (f, proto, srcPort, dstPort, appID) (#20368).
// L7 category lookups are memoized per non-zero AppID on f so custom L7
// catalogs are never rescanned per session row, and L4 sessions (whether
// assigned a non-L7 AppID or unclassified with AppID 0) never inherit a
// built-in L7 category.
func (f *sessionFilter) stampSessionAppFields(se *pb.SessionEntry, proto uint8, srcPort, dstPort uint16, appID config.AssignedAppID) {
	se.AppId = uint32(appID)
	se.Application = appid.ResolveSessionNameWithIndex(f.appNames, f.cfg, f.appFallback, proto, srcPort, dstPort, appID)
	if appID == 0 {
		se.ApplicationCategory = ""
		return
	}
	if f.appCategories == nil {
		f.appCategories = make(map[config.AssignedAppID]string)
	}
	if cat, cached := f.appCategories[appID]; cached {
		se.ApplicationCategory = cat
		return
	}
	cat := appid.CategoryForApp(f.cfg, se.Application, appID)
	f.appCategories[appID] = cat
	se.ApplicationCategory = cat
}
