package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const controlPath = "/var/run/csq-mac/control.sock"

// Called only while holding the exclusive launcher lock in /var/run.
func serveControl(path string, summary func() string, stop context.CancelFunc) (func(), error) {
	dir := filepath.Dir(path)
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	d, e := os.Lstat(dir)
	if e != nil || !d.IsDir() || d.Mode().Perm() != 0700 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe control directory")
	}
	if f, e := os.Lstat(path); e == nil {
		if f.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unexpected control file")
		}
		if e = os.Remove(path); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(path, 0600); e != nil {
		l.Close()
		return nil, e
	}
	go func() {
		for {
			c, e := l.AcceptUnix()
			if e != nil {
				return
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			data, e := io.ReadAll(io.LimitReader(c, 16))
			if e == nil {
				switch string(data) {
				case "status":
					fmt.Fprintln(c, summary())
				case "down":
					fmt.Fprintln(c, "Disconnect requested.")
					stop()
				}
			}
			c.Close()
		}
	}()
	return func() { l.Close() }, nil
}

func control(path, op string) (string, error) {
	c, e := net.DialTimeout("unix", path, 2*time.Second)
	if errors.Is(e, syscall.ENOENT) || errors.Is(e, syscall.ECONNREFUSED) {
		return "No active csq-mac tunnel.", nil
	}
	if e != nil {
		return "", e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = io.WriteString(c, op); e != nil {
		return "", e
	}
	if e = c.(*net.UnixConn).CloseWrite(); e != nil {
		return "", e
	}
	msg, e := io.ReadAll(io.LimitReader(c, 512))
	if e == nil && len(msg) == 0 {
		return "", errors.New("no reply from tunnel")
	}
	return strings.TrimSpace(string(msg)), e
}
