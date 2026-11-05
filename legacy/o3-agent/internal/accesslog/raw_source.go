package accesslog

import (
	"fmt"
	"os"
	"syscall"
)

func openRawSource(path string, private bool) (*os.File, error) {
	flags := os.O_RDONLY
	if private {
		flags |= syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	}
	file, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	if private {
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, fmt.Errorf("private raw source must be a regular file")
		}
	}
	return file, nil
}

func hasRetainedSource(path string, previous cursor) bool {
	if previous.Inode == 0 {
		return false
	}
	info, err := os.Stat(path + ".1")
	return err == nil && info.Mode().IsRegular() && fileInode(info) == previous.Inode && info.Size() >= previous.Offset
}
