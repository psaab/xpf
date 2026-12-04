package configstore

// FactoryResetConfigDir is the in-package test shorthand for
// FactoryResetConfigDirWithSync using the package rbSyncDir seam.
// Production callers invoke FactoryResetConfigDirWithSync directly.
func FactoryResetConfigDir(configDir, configBase string) error {
	return FactoryResetConfigDirWithSync(configDir, configBase, rbSyncDir)
}
