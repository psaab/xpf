package journal

import (
	"os"
	"path/filepath"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// readFinalByte returns the last byte of a non-empty open journal segment
// (#19601). Production uses ReadAt at size-1; tests may inject readTailByte to
// simulate a transient observation failure.
func (j *Journal) readFinalByte(f *os.File, size int64) (byte, error) {
	if j.readTailByte != nil {
		return j.readTailByte(f, size)
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], size-1); err != nil {
		return 0, err
	}
	return last[0], nil
}

// ensureDirSynced guarantees that a directory fsync which started at or after
// namespace generation needGen has succeeded before returning nil (#19600).
//
// Lock discipline (#4829): syncDir runs with j.mu RELEASED so concurrent Tail
// and appendLocked calls never stall behind a directory fsync. j.dirSyncMu
// serializes concurrent directory-barrier waiters/retriers without ever being
// acquired while holding j.mu (lock order is strictly dirSyncMu -> mu).
//
// Because snapGen is captured BEFORE syncDir begins, a directory fsync that
// was already in flight when a later rotation bumped j.nsGen only certifies
// snapGen, never the newer mutation. If a writer's syncDir fails, nsSyncedGen
// does not advance, so any concurrent or subsequent writer depending on that
// namespace generation retries the barrier instead of returning success.
func (j *Journal) ensureDirSynced(needGen int64) error {
	if needGen <= 0 {
		return nil
	}
	j.mu.Lock()
	if j.nsSyncedGen >= needGen {
		j.mu.Unlock()
		return nil
	}
	j.mu.Unlock()

	j.dirSyncMu.Lock()
	defer j.dirSyncMu.Unlock()

	j.mu.Lock()
	if j.nsSyncedGen >= needGen {
		j.mu.Unlock()
		return nil
	}
	snapGen := j.nsGen
	syncdir := j.syncDir
	if syncdir == nil {
		syncdir = fsatomic.SyncDir
	}
	j.mu.Unlock()

	if err := syncdir(filepath.Dir(j.path)); err != nil {
		return err
	}

	j.mu.Lock()
	if snapGen > j.nsSyncedGen {
		j.nsSyncedGen = snapGen
	}
	j.mu.Unlock()
	return nil
}
