package fsatomic

import (
	"fmt"
	"os"
	"syscall"
)

// NotRegularFileError reports that OpenRegularNoFollow refused path because
// fstat classified the opened descriptor as non-regular (FIFO, directory,
// device, or socket). Callers can match it with errors.As to inspect Mode.
type NotRegularFileError struct {
	Path string
	Mode os.FileMode
}

func (e *NotRegularFileError) Error() string {
	return fmt.Sprintf("%s: not a regular file", e.Path)
}

// OpenRegularNoFollow opens path read-only without following a final-component
// symlink (O_NOFOLLOW) and without blocking on a FIFO (O_NONBLOCK), then
// verifies via fstat on the opened descriptor that it refers to a regular
// file before returning it (#6753, #7469, #17287).
//
// On any error (including non-regular files) the descriptor is closed before
// returning. Non-regular files return *NotRegularFileError; open errors such
// as os.ErrNotExist or syscall.ELOOP pass through unwrapped so callers can
// classify absence or symlink refusal with os.IsNotExist / errors.Is.
func OpenRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		mode := fi.Mode()
		_ = f.Close()
		return nil, nil, &NotRegularFileError{Path: path, Mode: mode}
	}
	return f, fi, nil
}
