package main

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
)

// recordLog appends records (JSON lines) to a file that logpush ships. When
// the file is rotated (newsyslog renames it), the next check opens a new one
// under the path: records written in between go to the renamed file, which
// logpush still reads to its end.
type recordLog struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

func openRecordLog(path string) (*recordLog, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return nil, fmt.Errorf("record log: %w", err)
	}
	return &recordLog{path: path, f: f}, nil
}

func (l *recordLog) write(b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.f.Write(b)
	return err
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// reopenIfMoved opens the file under the path again if it is not the one
// being written (rotated or removed).
func (l *recordLog) reopenIfMoved() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, err := l.f.Stat()
	if err != nil {
		return fmt.Errorf("record log: %w", err)
	}
	at, err := os.Stat(l.path)
	if err == nil && inode(at) == inode(cur) {
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("record log: %w", err)
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return fmt.Errorf("record log: %w", err)
	}
	l.f.Close()
	l.f = f
	return nil
}
