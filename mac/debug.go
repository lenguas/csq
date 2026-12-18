package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const debugPath = "/var/log/csq-mac/debug.log"
const debugLimit = 2 << 20

// One session owns the launcher lock. The monitor, diagnostic checks and
// supervisor can write concurrently even after the startup pipe closes.
type debugLog struct {
	mu    sync.Mutex
	file  *os.File
	size  int64
	limit int64
}

func openDebug(path string, limit int64) (*debugLog, error) {
	dir := filepath.Dir(path)
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	d, e := os.Lstat(dir)
	if e != nil || !d.IsDir() || d.Mode().Perm() != 0700 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe debug log directory")
	}
	l := &debugLog{limit: limit}
	if err := l.open(path); err != nil {
		return nil, err
	}
	return l, nil
}
func (l *debugLog) open(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	s, err := f.Stat()
	if err != nil || !s.Mode().IsRegular() || s.Mode().Perm() != 0600 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || s.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return errors.New("unsafe debug log file")
	}
	l.file, l.size = f, s.Size()
	return nil
}
func (l *debugLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}

// Callers supply fixed labels, counters and local interface names only.
// Never pass engine lines, credentials, command arguments or raw errors here.
func (l *debugLog) event(format string, args ...any) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return
	}
	line := time.Now().Format(time.RFC3339Nano) + " " + fmt.Sprintf(format, args...) + "\n"
	if l.size+int64(len(line)) > l.limit {
		path := l.file.Name()
		if err := os.Rename(path, path+".1"); err != nil {
			return
		}
		l.file.Close()
		l.file = nil
		if err := l.open(path); err != nil {
			return
		}
	}
	n, _ := l.file.WriteString(line)
	l.size += int64(n)
}

// Do not serialize arbitrary errors: they can include server addresses,
// launch parameters, or untrusted text from a helper.
func debugReason(err error) string {
	if err == nil {
		return "normal"
	}
	if errors.Is(err, errWakeTimeout) {
		return errWakeTimeout.Error()
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("errno_%d", errno)
	}
	var auth authFailure
	if errors.As(err, &auth) {
		return "authentication_or_protocol_rejected"
	}
	switch err.Error() {
	case "engine failed during setup. Check your server link and network":
		return "engine_setup_failure"
	case "engine stopped", "engine output error", "session changed, reconnect", "connection timed out", "physical network changed or unavailable", "no return traffic after three tunnel probes", "no return traffic during diagnostics, disconnecting":
		return err.Error()
	default:
		return "other_failure"
	}
}
