package grpcapi

import "github.com/psaab/xpf/pkg/config"

// survivorZoneNames16 projects the u32 survivor reverse map onto the u16
// session/event id space (#16557, #19506) via the canonical SSOT in
// config.SurvivorZoneNames16.
func survivorZoneNames16(zoneIDs map[string]uint32, cfg *config.Config) map[uint16]string {
	return config.SurvivorZoneNames16(zoneIDs, cfg)
}
