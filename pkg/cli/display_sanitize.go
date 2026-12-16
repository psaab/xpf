package cli

// coreDumpDirs, thermalZoneGlob, and powerSupplyGlob are the filesystem
// locations the shared core-dump and chassis-environment renderers read from.
// They are package vars so unit tests can point them at a temp tree and drive
// the real renderers (#8321, #20469).
var (
	coreDumpDirs    = []string{"/var/crash", "/var/lib/systemd/coredump"}
	thermalZoneGlob = "/sys/class/thermal/thermal_zone*/temp"
	powerSupplyGlob = "/sys/class/power_supply/*/status"
)
