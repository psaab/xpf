package geoip

import (
	"os"
	"syscall"
	"time"
)

type pendingETag struct {
	update bool
	etag   string
	url    string
	scope  etagScope
	stamp  fileStamp
}

// sameFileIdentity reports whether two valid stamps refer to the same
// underlying file object with the same byte size (ignoring mtime), so an
// atomic rename replacement during an in-flight conditional request or
// os.Chtimes call is always detected (#20720).
func (s fileStamp) sameFileIdentity(other fileStamp) bool {
	if !s.valid || !other.valid {
		return false
	}
	if s.path != other.path || s.size != other.size {
		return false
	}
	if s.hasInode && other.hasInode {
		return s.dev == other.dev && s.ino == other.ino
	}
	return true
}

func fillFileStampIdentity(st os.FileInfo, out *fileStamp) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys != nil {
		out.dev = uint64(sys.Dev)
		out.ino = uint64(sys.Ino)
		out.hasInode = true
	}
}

// finalizeRefreshDownload reconciles on-disk file identity, mtime freshness,
// loaded stamps, and pending ETag updates after a successful download or 304
// response for either the country or ASN database (#20720).
//
// When a 304 Not Modified completes against a destination that was externally
// replaced or removed while the conditional request was in flight, this helper
// refuses to touch mtime, refuses to advance the in-memory loaded stamp, drops
// the stale validator (so the old ETag is never bound to the replacement file),
// and signals needsReload=true so the replacement is loaded cleanly.
func (m *Manager) finalizeRefreshDownload(
	dest string,
	isCountry bool,
	curStamp fileStamp,
	scope etagScope,
	res DownloadResult,
	now time.Time,
) (pend pendingETag, needsReload bool) {
	newStamp := statFileStamp(dest)
	if !res.NotModified {
		return pendingETag{
			update: true,
			etag:   res.ETag,
			url:    res.URL,
			scope:  scope,
			stamp:  newStamp,
		}, true
	}

	// #20720: A NotModified result (HTTP 304 or identical-SHA HTTP 200)
	// validates ONLY the pre-request file curStamp. If the file was replaced or
	// vanished while the request was in flight, drop the validator
	// unconditionally, keep the in-memory loaded stamp unchanged, and force
	// reconciliation so the replacement is loaded and future refreshes
	// revalidate unconditionally.
	if !curStamp.valid || !newStamp.valid || newStamp != curStamp {
		return pendingETag{update: true, etag: ""}, true
	}

	// Confirmed unchanged file: refresh on-disk mtime (#20045), then verify
	// file identity did not swap across os.Chtimes before advancing the loaded
	// stamp or binding the validator.
	if os.Chtimes(dest, now, now) == nil {
		if updated := statFileStamp(dest); updated.valid && updated.sameFileIdentity(curStamp) {
			m.mu.Lock()
			if isCountry {
				if m.countryStamp == curStamp {
					m.countryStamp = updated
				}
				if m.asn == m.country && m.asnStamp == curStamp {
					m.asnStamp = updated
				}
			} else {
				if m.asnStamp == curStamp {
					m.asnStamp = updated
				}
			}
			m.mu.Unlock()
			newStamp = updated
		} else {
			return pendingETag{update: true, etag: ""}, true
		}
	}

	return pendingETag{
		update: true,
		etag:   res.ETag,
		url:    res.URL,
		scope:  scope,
		stamp:  newStamp,
	}, false
}
