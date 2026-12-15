package updater

import (
	"os"
	"path/filepath"
	"time"
)

// FileStamp captures file metadata for fast-path change detection.
type FileStamp struct {
	ModTime time.Time
	Size    int64
}

// UpdateTrigger detects whether a module's bundle source may have changed.
type UpdateTrigger interface {
	HasChanged(bundlePath string, last FileStamp) (FileStamp, bool, error)
}

// OnCallStatTrigger checks os.Stat(bundlePath) for ModTime or Size changes.
type OnCallStatTrigger struct{}

// HasChanged returns true when the bundle file's ModTime or Size differs from last.
func (OnCallStatTrigger) HasChanged(bundlePath string, last FileStamp) (FileStamp, bool, error) {
	info, err := os.Stat(filepath.Clean(bundlePath))
	if err != nil {
		return last, false, err
	}
	cur := FileStamp{
		ModTime: info.ModTime(),
		Size:    info.Size(),
	}
	changed := !cur.ModTime.Equal(last.ModTime) || cur.Size != last.Size
	return cur, changed, nil
}
