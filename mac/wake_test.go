package main

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestMacSleepClock(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("requires Darwin clocks")
	}
	var w wakeCheck
	for i := 0; i < 100; i++ {
		total, ok := sleepTotal()
		if !ok || w.observe(total, ok) != 0 {
			t.Fatal("unavailable clock or spurious wake")
		}
	}
}

func TestWakeHealthyAndRepeat(t *testing.T) {
	var w wakeCheck
	if w.observe(time.Hour, true) != 0 || w.observe(0, false) != 0 || w.observe(time.Hour+time.Millisecond, true) != 0 {
		t.Fatal("false wake")
	}
	now := time.Now()
	for _, total := range []time.Duration{time.Hour + 513*time.Second, time.Hour + 1276*time.Second} {
		if w.observe(total, true) <= 0 {
			t.Fatal("missed wake")
		}
		if send, ok, err := w.step(now, 1095590); !send || ok || err != nil {
			t.Fatal("pre-sleep traffic counted as reply")
		}
		if send, ok, err := w.step(now.Add(time.Second), 1095591); send || !ok || err != nil || w.sent != 0 {
			t.Fatal("live tunnel restarted")
		}
		now = now.Add(time.Hour)
	}
}

func TestWakeStalledRestartsEngine(t *testing.T) {
	var w wakeCheck
	w.observe(0, true)
	w.observe(513*time.Second, true)
	now := time.Now()
	r := recovery{connected: true}
	calls := 0
	err := r.supervise(context.Background(), false, func() error {
		calls++
		if calls > 1 {
			return nil
		}
		for second := 0; second <= 6; second++ {
			send, ok, err := w.step(now.Add(time.Duration(second)*time.Second), 1095590)
			if ok || send != (second == 0 || second == 2 || second == 4) {
				t.Fatal(second, send, ok)
			}
			if second == 6 {
				if err != errWakeTimeout {
					t.Fatal("did not detect outage")
				}
				return err
			}
			if err != nil {
				t.Fatal("premature restart", second)
			}
		}
		return nil
	}, func(_ context.Context, d time.Duration) {
		if d != time.Second {
			t.Fatal(d)
		}
	})
	if err != nil || calls != 2 || r.attempts != 1 {
		t.Fatal(calls, err)
	}
}

func TestSleepDuringWakeProbes(t *testing.T) {
	var w wakeCheck
	w.observe(0, true)
	w.observe(time.Minute, true)
	now := time.Now()
	for i := 0; i < 3; i++ {
		w.step(now.Add(time.Duration(i)*2*time.Second), 10)
	}
	w.observe(2*time.Minute, true)
	if send, ok, err := w.step(now.Add(6*time.Second), 10); err != nil || !send || ok || w.sent != 1 {
		t.Fatal("new wake inherited old deadline")
	}
}
