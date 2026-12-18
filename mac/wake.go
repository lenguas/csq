package main

import (
	"errors"
	"time"
)

var errWakeTimeout = errors.New("no return traffic after wake probes")

type wakeCheck struct {
	total       time.Duration
	initialized bool
	baseline    uint64
	sent        int
	next        time.Time
}

// Discard the pre-sleep packet baseline. The first sample after waking
// can include replies received between the last regular check and sleep.
func (w *wakeCheck) observe(total time.Duration, ok bool) time.Duration {
	if !ok {
		return 0
	}
	delta := total - w.total
	w.total = total
	if !w.initialized {
		w.initialized = true
		return 0
	}
	if delta < time.Second {
		return 0
	}
	w.sent = 0
	return delta
}

func (w *wakeCheck) step(now time.Time, rx uint64) (send, healthy bool, err error) {
	if w.sent == 0 {
		w.baseline = rx
	} else if rx != w.baseline {
		w.sent = 0
		return false, true, nil
	} else if now.Before(w.next) {
		return false, false, nil
	}
	if w.sent == 3 {
		return false, false, errWakeTimeout
	}
	w.sent++
	w.next = now.Add(2 * time.Second)
	return true, false, nil
}
