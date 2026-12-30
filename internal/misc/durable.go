package misc

import (
	"errors"
	"os"
	"runtime"
)

// SyncDirectory fsyncs a directory so a preceding rename is durable. Windows
// does not support fsync on directory handles, so it is a no-op there.
func SyncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, errOpen := os.Open(path)
	if errOpen != nil {
		return errOpen
	}
	errSync := dir.Sync()
	errClose := dir.Close()
	return errors.Join(errSync, errClose)
}
