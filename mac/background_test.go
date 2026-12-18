package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Run the actual launcher in a short-lived process so the worker must
// continue serving after its parent exits. No root, Keychain or utun needed.
func TestBackground(t *testing.T) {
	dir := os.Getenv("CSQ_TEST_DIR")
	sock := filepath.Join(dir, "control.sock")
	path := filepath.Join(dir, "lock")
	switch os.Getenv("CSQ_TEST_ROLE") {
	case "worker":
		lock, e := workerFiles(path)
		if e != nil {
			t.Fatal(e)
		}
		defer lock.Close()
		var cfg startup
		if json.NewDecoder(os.Stdin).Decode(&cfg) != nil || !cfg.Debug || cfg.Profile.Token != "dummy" || syscall.Getpgrp() != os.Getpid() {
			t.Fatal("worker handoff failed")
		}
		if !cfg.Save {
			fmt.Fprintln(os.Stdout, "simulated startup failure")
			os.Exit(1)
		}
		ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		closeControl, e := serveControl(sock, func() string { return "test session" }, stop)
		if e != nil {
			t.Fatal(e)
		}
		defer closeControl()
		log, e := openDebug(filepath.Join(dir, "debug.log"), debugLimit)
		if e != nil {
			t.Fatal(e)
		}
		defer log.close()
		fmt.Fprintln(os.Stdout, "diagnostics complete")
		fmt.Fprintln(os.Stdout, started)
		os.Stdout.Close()
		<-ctx.Done()
		log.event("post-detach disconnect")
		return
	case "launcher":
		lock, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer lock.Close()
		if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
			t.Fatal(e)
		}
		for _, ok := range []bool{false, true} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestBackground$")
			cmd.Env = append(os.Environ(), "CSQ_TEST_ROLE=worker")
			var out bytes.Buffer
			e = background(cmd, lock, startup{Profile: profile{Token: "dummy"}, Save: ok, Debug: true}, &out)
			if !ok {
				if e == nil || !strings.Contains(out.String(), "simulated startup failure") {
					t.Fatal(e, out.String())
				}
			} else if e != nil || out.String() != "diagnostics complete\n"+started+"\n" {
				t.Fatal(e, out.String())
			}
		}
		return
	}
	dir, e := os.MkdirTemp("/tmp", "csq-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command(os.Args[0], "-test.run=^TestBackground$")
	cmd.Env = append(os.Environ(), "CSQ_TEST_ROLE=launcher", "CSQ_TEST_DIR="+dir, "GORACE=atexit_sleep_ms=0")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("%v %s", e, b)
	}
	sock = filepath.Join(dir, "control.sock")
	if msg, e := control(sock, "status"); e != nil || msg != "test session" {
		t.Fatal(msg, e)
	}
	lock, e := os.Open(filepath.Join(dir, "lock"))
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	try := func() error { return syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
	if try() != syscall.EWOULDBLOCK {
		t.Fatal("worker lost its lock")
	}
	if msg, e := control(sock, "down"); e != nil || msg != "Disconnect requested." {
		t.Fatal(msg, e)
	}
	for i := 0; i < 200; i++ {
		if try() == nil {
			data, e := os.ReadFile(filepath.Join(dir, "debug.log"))
			if e != nil || !strings.Contains(string(data), "post-detach disconnect") {
				t.Fatal("no post-detach log", e)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("worker failed to release lock")
}
