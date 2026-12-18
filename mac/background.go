package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

const started = "CSQ running in background. You can close Terminal. Use Stop.command or csq-socks down to disconnect."

type startup struct {
	Profile profile
	UserID  string
	Save    bool
	Debug   bool
}

// Keep credentials off the command line and pass the existing flock to the
// session leader. The engine is started by that leader and keeps its parent.
func background(cmd *exec.Cmd, lock *os.File, data startup, out io.Writer) error {
	input, send, err := os.Pipe()
	if err != nil {
		return err
	}
	defer input.Close()
	defer send.Close()
	read, report, err := os.Pipe()
	if err != nil {
		return err
	}
	defer read.Close()
	defer report.Close()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Dir = "/"
	cmd.Stdin = input
	cmd.ExtraFiles = []*os.File{lock, report}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	if err = cmd.Start(); err != nil {
		return err
	}
	input.Close()
	report.Close()
	stopForwarding := context.AfterFunc(ctx, func() { cmd.Process.Signal(syscall.SIGTERM) })
	defer stopForwarding()
	err = json.NewEncoder(send).Encode(data)
	send.Close()
	if err != nil {
		cmd.Wait()
		return err
	}
	lines := bufio.NewScanner(read)
	for lines.Scan() {
		line := lines.Text()
		fmt.Fprintln(out, line)
		if line == started {
			return cmd.Process.Release()
		}
	}
	if err := lines.Err(); err != nil {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("VPN startup failed: %w", err)
	}
	return errors.New("VPN startup cancelled")
}

func workerFiles(lockPath string) (*os.File, error) {
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	lock := os.NewFile(3, "session lock")
	info, err := lock.Stat()
	expected, e := os.Stat(lockPath)
	if err != nil || e != nil || !os.SameFile(info, expected) {
		return nil, errors.New("missing session lock")
	}
	report := os.NewFile(4, "startup messages")
	if f, e := report.Stat(); e != nil || f.Mode()&os.ModeNamedPipe == 0 {
		return nil, errors.New("missing startup pipe")
	}
	os.Stdout, os.Stderr = report, report
	return lock, nil
}
