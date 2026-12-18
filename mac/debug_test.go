package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDebugRecoveryRedaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "debug.log")
	log, err := openDebug(path, debugLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	stats := engineStats{log: log}
	secret := "csqtt://sensitive #access_token=" + exampleToken
	stats.observe("[TURN][RETRY] " + secret)
	stats.observe("__CSQTT_EVENT__|NETWORK_SUSPECT|" + secret)
	stats.observe(`__CSQTT_EVENT__|STATS|{"active":2,"bytes_up":11,"bytes_down":22}`)
	log.event("workers=%s", stats.summary())
	r := recovery{log: log, connected: true}
	r.supervise(context.Background(), false, func() error {
		switch r.attempts {
		case 0:
			return errors.New("no return traffic after three tunnel probes")
		case 1:
			return errors.New(secret)
		default:
			return authFailure(secret)
		}
	}, func(context.Context, time.Duration) {})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"relay retry", "repeated network timeouts", "workers=2", "bytes_down=22", "no return traffic", "reconnect attempt=1 delay=1s", "other_failure", "authentication_or_protocol_rejected"} {
		if !strings.Contains(string(data), expected) {
			t.Error("missing", expected)
		}
	}
	for _, blocked := range []string{"csqtt://", "sensitive", "access_token", exampleToken} {
		if strings.Contains(string(data), blocked) {
			t.Fatal("sensitive engine output reached debug file")
		}
	}
}

func TestDebugRotationAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "debug.log")
	l, err := openDebug(path, 256)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				l.event("counter %d", j)
			}
		}()
	}
	wg.Wait()
	l.close()
	for _, p := range []string{path, path + ".1"} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0600 || info.Size() > 256 || info.Size() == 0 {
			t.Fatal(info, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal(entries, err)
	}
	if err = os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err = openDebug(path+".link", 256); err == nil {
		t.Fatal("followed symlink")
	}
	if err = os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = openDebug(path, 256); err == nil {
		t.Fatal("accepted unsafe directory")
	}
}
