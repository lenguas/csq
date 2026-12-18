package main

import (
	"golang.org/x/sys/unix"
	"time"
)

// On Darwin the raw monotonic clock advances during sleep, while raw
// uptime pauses. Neither clock jumps when the wall clock is corrected.
func sleepTotal() (time.Duration, bool) {
	var elapsed, awake unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &elapsed) != nil ||
		unix.ClockGettime(unix.CLOCK_UPTIME_RAW, &awake) != nil {
		return 0, false
	}
	return time.Duration(elapsed.Nano() - awake.Nano()), true
}
